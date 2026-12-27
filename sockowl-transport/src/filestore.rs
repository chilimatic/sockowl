//! A [`TimestampStore`] in one file, shared under `flock` by every
//! process that uses the same Noise key.
//!
//! The UI and `sockowl-notify` of one person may use one Noise key. If
//! each kept its own last timestamp, both could send the same value, and
//! the hub would refuse the second as a replay. So they share one file:
//!
//! - [`TimestampStore::last`] reads the file under a shared lock.
//! - [`TimestampStore::store`] takes the exclusive lock, reads the file
//!   again and refuses (`io::ErrorKind::AlreadyExists`) a value that is
//!   not greater than the one in the file: another process sent it or a
//!   later one. [`crate::Initiator::start`] then sends nothing, and the
//!   caller starts again, which reads the new value.
//! - The lock is on a separate file `<name>.lock`, because the data file
//!   is replaced by a rename (written to a temporary file, fsynced,
//!   renamed, directory fsynced).
//!
//! File format v1: the 8 bytes `sowlts\0\x01`, then per peer the 32-byte
//! public key and the 12 bytes of [`Tai64N::to_bytes`], sorted by key,
//! each key once, at most [`MAX_PEERS`] peers. Anything else is refused.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::handshake::{Tai64N, TimestampStore};

/// Most peers in one file. An initiator has one per responder (the hub,
/// later an aggregator).
pub const MAX_PEERS: usize = 1024;

const MAGIC: &[u8; 8] = b"sowlts\0\x01";
const ENTRY: usize = 32 + 12;
const MAX_FILE: usize = MAGIC.len() + MAX_PEERS * ENTRY;

/// The last sent timestamp per responder key, in one file shared by the
/// processes of one Noise key.
#[derive(Debug, Clone)]
pub struct FileTimestampStore {
    path: PathBuf,
    lock: PathBuf,
}

impl FileTimestampStore {
    /// The store in `path`. Nothing is read or made until it is used. The
    /// directory must exist; the files are made with mode 0600.
    pub fn new(path: impl Into<PathBuf>) -> FileTimestampStore {
        let path = path.into();
        let mut lock = path.clone().into_os_string();
        lock.push(".lock");
        FileTimestampStore {
            path,
            lock: lock.into(),
        }
    }

    fn lock_file(&self) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.lock)
            .and_then(|f| own(f, &self.lock))
    }

    /// Reads the map. A missing file is empty.
    fn read(&self) -> io::Result<BTreeMap<[u8; 32], Tai64N>> {
        let f = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path)
        {
            Ok(f) => own(f, &self.path)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(e),
        };
        let mut data = Vec::new();
        f.take(MAX_FILE as u64 + 1).read_to_end(&mut data)?;
        parse(&data).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: not a timestamp file", self.path.display()),
            )
        })
    }

    /// Writes the map: a temporary file, fsync, rename, directory fsync.
    fn write(&self, map: &BTreeMap<[u8; 32], Tai64N>) -> io::Result<()> {
        if map.len() > MAX_PEERS {
            return Err(io::Error::other(format!("more than {MAX_PEERS} peers")));
        }
        let mut data = Vec::with_capacity(MAGIC.len() + map.len() * ENTRY);
        data.extend_from_slice(MAGIC);
        for (k, ts) in map {
            data.extend_from_slice(k);
            data.extend_from_slice(&ts.to_bytes());
        }
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        // Only the holder of the exclusive lock writes, so the name is
        // free; a left-over file of a crash is replaced.
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        let done = f
            .write_all(&data)
            .and_then(|()| f.sync_all())
            .and_then(|()| fs::rename(&tmp, &self.path));
        if done.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        done?;
        File::open(dir)?.sync_all()
    }

    /// Runs `f` on the map under the exclusive lock and writes the result.
    fn update(
        &self,
        f: impl FnOnce(&mut BTreeMap<[u8; 32], Tai64N>) -> io::Result<()>,
    ) -> io::Result<()> {
        let lock = self.lock_file()?;
        lock.lock()?;
        let mut map = self.read()?;
        f(&mut map)?;
        self.write(&map)
        // The lock ends when `lock` is closed.
    }
}

/// The file `f` at `path` must be a regular file owned by this user that
/// the group and others cannot write: another user must not be able to
/// set the timestamps of this key.
fn own(f: File, path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = f.metadata()?;
    let me = rustix::process::geteuid().as_raw();
    if !meta.file_type().is_file() || meta.uid() != me || meta.permissions().mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: not a regular file of this user that only it may write",
                path.display()
            ),
        ));
    }
    Ok(f)
}

fn parse(data: &[u8]) -> Option<BTreeMap<[u8; 32], Tai64N>> {
    let body = data.strip_prefix(MAGIC)?;
    if body.len() % ENTRY != 0 || body.len() / ENTRY > MAX_PEERS {
        return None;
    }
    let mut map = BTreeMap::new();
    let mut prev: Option<[u8; 32]> = None;
    for e in body.as_chunks::<ENTRY>().0 {
        let key: [u8; 32] = e[..32].try_into().ok()?;
        if prev.is_some_and(|p| p >= key) {
            return None;
        }
        prev = Some(key);
        map.insert(key, Tai64N::from_bytes(&e[32..]).ok()?);
    }
    Some(map)
}

impl TimestampStore for FileTimestampStore {
    /// The value in the file. A file that cannot be read gives None; then
    /// `store` fails, because it reads the file again.
    fn last(&self, peer: &[u8; 32]) -> Option<Tai64N> {
        let lock = self.lock_file().ok()?;
        lock.lock_shared().ok()?;
        self.read().ok()?.get(peer).copied()
    }

    fn store(&mut self, peer: &[u8; 32], ts: Tai64N) -> io::Result<()> {
        self.update(|map| {
            if map.get(peer).is_some_and(|old| *old >= ts) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "another process with this key sent this timestamp or a later one: start again",
                ));
            }
            map.insert(*peer, ts);
            Ok(())
        })
    }

    fn reset(&mut self, peer: &[u8; 32]) -> io::Result<()> {
        self.update(|map| {
            map.remove(peer);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{Initiator, StaticKey};
    use sockowl_fleet::Secret;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    struct Dir(PathBuf);

    impl Dir {
        /// A new directory under the temp dir, removed on drop. Each test
        /// uses its own name.
        fn new(name: &str) -> Dir {
            let p = std::env::temp_dir().join(format!("sockowl-ts-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir(&p).unwrap();
            Dir(p)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn at(secs: u64) -> Tai64N {
        Tai64N::from_system_time(UNIX_EPOCH + Duration::from_secs(secs))
    }

    /// Two processes of one key (two stores on one file): the second
    /// cannot store the value the first sent; it starts again and sends
    /// a greater one.
    #[test]
    fn two_users_of_one_key_never_send_the_same_timestamp() {
        let d = Dir::new("share");
        let path = d.0.join("noise.ts");
        let (mut ui, mut notify) = (
            FileTimestampStore::new(&path),
            FileTimestampStore::new(&path),
        );
        let hub = [9u8; 32];
        assert_eq!(ui.last(&hub), None);
        ui.store(&hub, at(100)).unwrap();
        let seen = notify.last(&hub).unwrap();
        assert_eq!(seen, at(100));
        // Both read the same value and want to send its successor.
        let next = seen.succ();
        ui.store(&hub, next).unwrap();
        let err = notify.store(&hub, next).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        notify
            .store(&hub, notify.last(&hub).unwrap().succ())
            .unwrap();
        assert_eq!(ui.last(&hub), Some(next.succ()));
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Another peer is kept apart; a reset forgets one.
        ui.store(&[1; 32], at(5)).unwrap();
        notify.reset(&hub).unwrap();
        assert_eq!(ui.last(&hub), None);
        assert_eq!(ui.last(&[1; 32]), Some(at(5)));
    }

    /// The initiator with a value another process already used sends
    /// nothing; its next start works.
    #[test]
    fn an_initiator_starts_again_after_a_conflict() {
        let d = Dir::new("init");
        let path = d.0.join("noise.ts");
        let me = StaticKey::new(Secret::from_bytes([3; 32])).unwrap();
        let hub = StaticKey::new(Secret::from_bytes([4; 32])).unwrap();
        let (mut a, mut b) = (
            FileTimestampStore::new(&path),
            FileTimestampStore::new(&path),
        );
        let wall = at(1_000);
        Initiator::start(&me, hub.public(), &mut a, wall, Instant::now()).unwrap();
        // `b` read nothing before `a` stored: it would send `wall` too.
        struct Stale<'a>(&'a mut FileTimestampStore);
        impl TimestampStore for Stale<'_> {
            fn last(&self, _: &[u8; 32]) -> Option<Tai64N> {
                None
            }
            fn store(&mut self, p: &[u8; 32], ts: Tai64N) -> io::Result<()> {
                self.0.store(p, ts)
            }
            fn reset(&mut self, p: &[u8; 32]) -> io::Result<()> {
                self.0.reset(p)
            }
        }
        assert!(
            Initiator::start(&me, hub.public(), &mut Stale(&mut b), wall, Instant::now()).is_err()
        );
        Initiator::start(&me, hub.public(), &mut b, wall, Instant::now()).unwrap();
        assert_eq!(a.last(hub.public()), Some(wall.succ()));
    }

    #[test]
    fn bad_files_are_refused() {
        let d = Dir::new("bad");
        let path = d.0.join("noise.ts");
        let mut s = FileTimestampStore::new(&path);
        let entry = |k: u8, t: Tai64N| {
            let mut e = vec![k; 32];
            e.extend_from_slice(&t.to_bytes());
            e
        };
        let good = [MAGIC.to_vec(), entry(1, at(1)), entry(2, at(2))].concat();
        let unsorted = [MAGIC.to_vec(), entry(2, at(1)), entry(1, at(2))].concat();
        let twice = [MAGIC.to_vec(), entry(1, at(1)), entry(1, at(2))].concat();
        let mut bad_nanos = good.clone();
        bad_nanos[MAGIC.len() + 32 + 8..MAGIC.len() + ENTRY].copy_from_slice(&[0xff; 4]);
        assert_eq!(parse(&good).map(|m| m.len()), Some(2));
        assert_eq!(parse(MAGIC), Some(BTreeMap::new()));
        for bad in [
            unsorted,
            twice,
            bad_nanos,
            good[..good.len() - 1].to_vec(),
            b"sowlts\0\x02".to_vec(),
            Vec::new(),
        ] {
            assert!(parse(&bad).is_none());
            fs::write(&path, &bad).unwrap();
            assert!(
                s.store(&[1; 32], at(9)).is_err(),
                "store refuses a bad file"
            );
        }
        fs::write(&path, [MAGIC.to_vec(), vec![0; MAX_FILE]].concat()).unwrap();
        assert!(s.store(&[1; 32], at(9)).is_err(), "too large");
        // A file the group or others may write is refused, data and lock.
        fs::remove_file(&path).unwrap();
        s.store(&[1; 32], at(1)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o622)).unwrap();
        assert!(
            s.store(&[1; 32], at(9)).is_err(),
            "data file open to others"
        );
        assert_eq!(s.last(&[1; 32]), None);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let lock = d.0.join("noise.ts.lock");
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(
            s.store(&[1; 32], at(9)).is_err(),
            "lock file open to the group"
        );
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
        s.store(&[1; 32], at(9)).unwrap();
        // A symlink is not followed.
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(d.0.join("elsewhere"), &path).unwrap();
        assert!(s.store(&[1; 32], at(9)).is_err());
        assert!(!d.0.join("elsewhere").exists());
    }
}
