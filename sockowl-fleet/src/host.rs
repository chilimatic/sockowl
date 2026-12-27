//! The fleet state that `sockowld` keeps on a host: the pinned fleet and
//! the manifest head it verified itself.
//!
//! - The pin: `/etc/sockowl/fleet/fleet.pin`, the fleet fingerprint as 64
//!   lowercase hex digits. Without this file the host is in no fleet and
//!   `sockowld` behaves as before. In phase 1 the admin writes it from the
//!   output of `sockowl fleet init`; `fleet join` (phase 1b) will.
//! - The head: `/var/lib/sockowl/fleet/head.manifest` (directory root
//!   0700, file 0600), a genesis file. `sockowld` writes it only after the
//!   signature, the rules of the manifest and the pinned fleet check.
//! - A first head can come from `/etc/sockowl/fleet/genesis.manifest`,
//!   which the admin copies there, or from the relay (`DeliverManifest`).
//!
//! Every file is read only if this process owns it (root for
//! `sockowld`), it is a regular file and not a symlink, and the group and
//! others cannot write it. So root never reads a file the relay owns.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sockowl_proto::Hash;
use sockowl_proto::limits::MAX_MANIFEST;
use sockowl_proto::local::{Bytes, VerifiedHeadV1};

use crate::keyfile::{self, Replace};
use crate::keys::{self, HUB_NOISE_KEY, SYSTEM_DIR};
use crate::manifest::{Genesis, ManifestError, MemberKind, UnpinnedGenesis};

/// The file with the pinned fleet fingerprint, in [`SYSTEM_DIR`].
pub const PIN_FILE: &str = "fleet.pin";

/// A genesis file the admin put in [`SYSTEM_DIR`] as the first head.
pub const SEED_FILE: &str = crate::init::GENESIS_FILE;

/// The state directory of the fleet on a host. Root only (0700).
pub const STATE_DIR: &str = "/var/lib/sockowl/fleet";

/// The verified head, in [`STATE_DIR`].
pub const HEAD_FILE: &str = "head.manifest";

/// The TCP port of the hub (and of an aggregator).
pub const FLEET_PORT: u16 = 7466;

/// Longest pin file: 64 hex digits and a newline, with room to spare.
const MAX_PIN_FILE: usize = 128;

/// Where the fleet files of a host are. Tests use temporary directories.
#[derive(Debug, Clone)]
pub struct HostPaths {
    /// `/etc/sockowl/fleet`: the pin, the seed and the key files.
    pub config: PathBuf,
    /// `/var/lib/sockowl/fleet`: the verified head.
    pub state: PathBuf,
}

impl Default for HostPaths {
    fn default() -> Self {
        HostPaths {
            config: SYSTEM_DIR.into(),
            state: STATE_DIR.into(),
        }
    }
}

/// Why fleet data was refused.
#[derive(Debug)]
pub enum HostError {
    /// The pin file is not 64 lowercase hex digits.
    BadPin,
    /// A file or directory is not safe to read: a symlink, not a regular
    /// file, owned by another user, or the group or others may write it.
    Unsafe {
        path: PathBuf,
        why: String,
    },
    /// More than [`MAX_MANIFEST`] bytes.
    TooLarge(usize),
    /// The manifest is not valid, not signed by its controller, or not the
    /// pinned fleet.
    Manifest(ManifestError),
    /// This host is in no fleet: there is no pin file.
    NoFleet,
    Io {
        path: PathBuf,
        err: io::Error,
    },
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::BadPin => write!(f, "{PIN_FILE}: not 64 lowercase hex digits"),
            HostError::Unsafe { path, why } => write!(f, "{}: {why}", path.display()),
            HostError::TooLarge(n) => {
                write!(f, "manifest data of {n} bytes, at most {MAX_MANIFEST}")
            }
            HostError::Manifest(e) => e.fmt(f),
            HostError::NoFleet => f.write_str("this host is in no fleet"),
            HostError::Io { path, err } => write!(f, "{}: {err}", path.display()),
        }
    }
}

impl std::error::Error for HostError {}

impl From<ManifestError> for HostError {
    fn from(e: ManifestError) -> Self {
        HostError::Manifest(e)
    }
}

/// What a delivery did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivered {
    /// The manifest is the head already.
    Unchanged,
    /// The manifest is the new head and is stored.
    NewHead,
}

/// The fleet of this host: the pinned fingerprint and the verified head.
#[derive(Debug)]
pub struct HostFleet {
    paths: HostPaths,
    pin: Hash,
    head: Option<Genesis>,
    hub_machine: bool,
}

impl HostFleet {
    /// Reads the pin and the head. `Ok(None)`: there is no pin file, so
    /// this host is in no fleet. A stored head or a seed that does not
    /// check is skipped with a message; the host then waits for the relay.
    pub fn load(paths: HostPaths) -> Result<Option<(HostFleet, Vec<String>)>, HostError> {
        let pin_path = paths.config.join(PIN_FILE);
        let pin = match read_own(&pin_path, MAX_PIN_FILE) {
            Err(HostError::Io { err, .. }) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            r => parse_pin(&r?)?,
        };
        let hub_machine = fs::symlink_metadata(paths.config.join(HUB_NOISE_KEY)).is_ok();
        let mut fleet = HostFleet {
            paths,
            pin,
            head: None,
            hub_machine,
        };
        let mut notes = Vec::new();
        let stored = fleet.paths.state.join(HEAD_FILE);
        let seed = fleet.paths.config.join(SEED_FILE);
        for (path, store) in [(stored, false), (seed, true)] {
            if fleet.head.is_some() {
                break;
            }
            let bytes = match read_own(&path, MAX_MANIFEST) {
                Ok(b) => b,
                Err(HostError::Io { err, .. }) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    notes.push(format!("fleet: skipped {}: {e}", path.display()));
                    continue;
                }
            };
            match fleet.check(&bytes) {
                Ok(g) => {
                    // A verified seed is the head even when it cannot be
                    // stored: the next start reads the seed again.
                    if store && let Err(e) = fleet.store(&g) {
                        notes.push(format!("fleet: head not stored: {e}"));
                    }
                    fleet.head = Some(g);
                }
                Err(e) => notes.push(format!("fleet: skipped {}: {e}", path.display())),
            }
        }
        if fleet.head.is_none() {
            notes.push("fleet: no verified manifest yet; waiting for the relay".into());
        }
        Ok(Some((fleet, notes)))
    }

    /// The pinned fleet fingerprint.
    pub fn pin(&self) -> Hash {
        self.pin
    }

    /// Checks manifest data and pins it; stores nothing.
    fn check(&self, bytes: &[u8]) -> Result<Genesis, HostError> {
        if bytes.len() > MAX_MANIFEST {
            return Err(HostError::TooLarge(bytes.len()));
        }
        Ok(UnpinnedGenesis::from_file(bytes)?.pin(&self.pin)?)
    }

    /// Manifest data from the relay or the seed: checks the signature, the
    /// rules and the pinned fleet, then stores it as the head. Data that
    /// does not check changes nothing.
    pub fn deliver(&mut self, bytes: &[u8]) -> Result<Delivered, HostError> {
        let g = self.check(bytes)?;
        // In phase 1 the head is the genesis, whose hash is the pin: a
        // genesis that passes the pin has the same signed bytes.
        if self.head.as_ref().is_some_and(|h| h.raw() == g.raw()) {
            return Ok(Delivered::Unchanged);
        }
        self.store(&g)?;
        self.head = Some(g);
        Ok(Delivered::NewHead)
    }

    /// Writes a verified manifest as the stored head.
    fn store(&self, g: &Genesis) -> Result<(), HostError> {
        let file = g.to_file()?;
        keys::make_dir(&self.paths.state).map_err(|e| HostError::Unsafe {
            path: self.paths.state.clone(),
            why: e.to_string(),
        })?;
        let path = self.paths.state.join(HEAD_FILE);
        keyfile::write_file(&path, &file, 0o600, Replace::Yes).map_err(|e| HostError::Io {
            path,
            err: io::Error::other(e.to_string()),
        })
    }

    /// The verified head, as the relay reads it. None before the first
    /// verified manifest.
    pub fn verified_head(&self) -> Option<VerifiedHeadV1> {
        let g = self.head.as_ref()?;
        let hub = g
            .manifest()
            .members
            .iter()
            .find(|m| m.kind == MemberKind::Hub)?;
        Some(VerifiedHeadV1 {
            fleet: self.pin,
            head: g.fingerprint(),
            rev: 0,
            hub_noise: Bytes(hub.noise.0.to_vec()),
            hub_addrs: hub.addrs.iter().map(|a| a.0).collect(),
            port: FLEET_PORT,
        })
    }

    /// The hub addresses of the verified head, in manifest order. Empty
    /// before the first verified manifest.
    pub fn hub_addrs(&self) -> Vec<IpAddr> {
        self.verified_head()
            .map(|h| h.hub_addrs)
            .unwrap_or_default()
    }

    /// Local ports that take fleet connections: the hub port on the hub
    /// machine (it has `hub-noise.key`), else none. Only from a verified
    /// head.
    pub fn local_ports(&self) -> Vec<u16> {
        if self.hub_machine && self.head.is_some() {
            vec![FLEET_PORT]
        } else {
            Vec::new()
        }
    }
}

/// The pin: 64 lowercase hex digits, and at most one newline after them.
fn parse_pin(bytes: &[u8]) -> Result<Hash, HostError> {
    let text = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if text.len() != 64 || !text.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(HostError::BadPin);
    }
    let text = std::str::from_utf8(text).map_err(|_| HostError::BadPin)?;
    text.parse().map_err(|_| HostError::BadPin)
}

/// Reads a file of at most `max` bytes that this process owns: no
/// symlink, a regular file, owned by the effective user, not writable by
/// the group or others; its directory owned by the effective user and
/// not writable by the group or others.
fn read_own(path: &Path, max: usize) -> Result<Vec<u8>, HostError> {
    let io_err = |err| HostError::Io {
        path: path.to_owned(),
        err,
    };
    let unsafe_file = |why: String| HostError::Unsafe {
        path: path.to_owned(),
        why,
    };
    let me = rustix::process::geteuid().as_raw();
    let dir = path.parent().unwrap_or(Path::new("."));
    let dmeta = fs::metadata(dir).map_err(io_err)?;
    if dmeta.uid() != me || dmeta.permissions().mode() & 0o022 != 0 {
        return Err(HostError::Unsafe {
            path: dir.to_owned(),
            why: "the directory must be owned by this user and not writable by others".into(),
        });
    }
    // O_NONBLOCK: a FIFO does not block; it is refused below.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                unsafe_file("a symlink".into())
            } else {
                io_err(e)
            }
        })?;
    let meta = f.metadata().map_err(io_err)?;
    if !meta.file_type().is_file() {
        return Err(unsafe_file("not a regular file".into()));
    }
    if meta.uid() != me {
        return Err(unsafe_file(format!("owned by uid {}", meta.uid())));
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(unsafe_file("the group or others may write it".into()));
    }
    let mut data = Vec::new();
    f.take(max as u64 + 1)
        .read_to_end(&mut data)
        .map_err(io_err)?;
    if data.len() > max {
        return Err(HostError::TooLarge(data.len()));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tests::{TempDir, mode};
    use crate::manifest::tests::genesis;

    fn paths(t: &TempDir) -> HostPaths {
        let p = HostPaths {
            config: t.0.join("etc"),
            state: t.0.join("state"),
        };
        fs::create_dir(&p.config).unwrap();
        fs::set_permissions(&p.config, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn write_pin(p: &HostPaths, pin: &Hash) {
        fs::write(p.config.join(PIN_FILE), format!("{pin}\n")).unwrap();
    }

    #[test]
    fn no_pin_no_fleet() {
        let t = TempDir::new("host-nopin");
        let p = paths(&t);
        fs::write(p.config.join(SEED_FILE), genesis().to_file().unwrap()).unwrap();
        assert!(HostFleet::load(p.clone()).unwrap().is_none());
        assert!(!p.state.exists(), "nothing written");
    }

    #[test]
    fn a_bad_pin_is_an_error() {
        let t = TempDir::new("host-badpin");
        let p = paths(&t);
        for bad in [
            "x".repeat(64),
            "AB".repeat(32),
            "ab".repeat(31),
            format!("{}\n\n", "ab".repeat(32)),
            format!(" {}", "ab".repeat(32)),
        ] {
            fs::write(p.config.join(PIN_FILE), bad.as_bytes()).unwrap();
            assert!(
                matches!(HostFleet::load(p.clone()), Err(HostError::BadPin)),
                "{bad:?}"
            );
        }
        fs::write(p.config.join(PIN_FILE), "ab".repeat(100)).unwrap();
        assert!(HostFleet::load(p.clone()).is_err(), "too long");
        fs::write(p.config.join(PIN_FILE), "ab".repeat(32)).unwrap();
        assert!(HostFleet::load(p).unwrap().is_some(), "no newline is fine");
    }

    #[test]
    fn the_seed_becomes_the_stored_head() {
        let t = TempDir::new("host-seed");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (fleet, notes) = HostFleet::load(p.clone()).unwrap().unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        let head = fleet.verified_head().unwrap();
        assert_eq!(
            (head.fleet, head.head, head.rev),
            (g.fingerprint(), g.fingerprint(), 0)
        );
        assert_eq!(
            head.hub_addrs,
            [
                "192.0.2.10".parse::<IpAddr>().unwrap(),
                "2001:db8::10".parse().unwrap()
            ]
        );
        assert_eq!(head.port, FLEET_PORT);
        assert_eq!(head.hub_noise.0.len(), 32);
        assert_eq!(mode(&p.state), 0o700);
        assert_eq!(mode(&p.state.join(HEAD_FILE)), 0o600);
        assert!(fleet.local_ports().is_empty(), "not the hub machine");
        // The next start reads the stored head, also without the seed.
        fs::remove_file(p.config.join(SEED_FILE)).unwrap();
        let (again, notes) = HostFleet::load(p).unwrap().unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(again.verified_head(), Some(head));
    }

    /// A verified seed that cannot be stored is the head all the same; the
    /// store failure is a note.
    #[test]
    fn a_seed_that_cannot_be_stored_is_still_the_head() {
        let t = TempDir::new("host-nostore");
        let mut p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        // The state directory is a file: nothing can be stored there.
        p.state = t.0.join("not-a-dir");
        fs::write(&p.state, b"x").unwrap();
        let (fleet, notes) = HostFleet::load(p).unwrap().unwrap();
        assert!(
            notes.last().unwrap().starts_with("fleet: head not stored"),
            "{notes:?}"
        );
        assert!(!notes.iter().any(|n| n.contains("waiting for the relay")));
        assert_eq!(fleet.verified_head().unwrap().head, g.fingerprint());
    }

    #[test]
    fn a_bad_signature_or_another_fleet_is_not_stored() {
        let t = TempDir::new("host-bad");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        let (mut fleet, notes) = HostFleet::load(p.clone()).unwrap().unwrap();
        assert_eq!(notes.len(), 1, "waiting for the relay");
        let file = g.to_file().unwrap();
        // The signature is the last bytes of the file.
        let mut bad_sig = file.clone();
        *bad_sig.last_mut().unwrap() ^= 1;
        let mut bad_body = file.clone();
        bad_body[20] ^= 1;
        for bad in [
            bad_sig,
            bad_body,
            Vec::new(),
            vec![0xff; 10],
            file[..file.len() - 1].to_vec(),
        ] {
            assert!(fleet.deliver(&bad).is_err());
            assert!(fleet.verified_head().is_none());
            assert!(fleet.hub_addrs().is_empty(), "no guard entry");
            assert!(!p.state.join(HEAD_FILE).exists(), "not stored");
        }
        assert!(matches!(
            fleet.deliver(&vec![0; MAX_MANIFEST + 1]),
            Err(HostError::TooLarge(_))
        ));
        // A valid genesis of another fleet.
        let mut other = paths_pin(&t, Hash([7; 32]));
        assert!(matches!(
            other.deliver(&file),
            Err(HostError::Manifest(ManifestError::WrongFleet))
        ));
        assert!(other.verified_head().is_none());
        // The real one.
        assert_eq!(fleet.deliver(&file).unwrap(), Delivered::NewHead);
        assert_eq!(fleet.deliver(&file).unwrap(), Delivered::Unchanged);
        assert_eq!(fleet.hub_addrs().len(), 2);
        assert_eq!(fs::read(p.state.join(HEAD_FILE)).unwrap(), file);
    }

    fn paths_pin(t: &TempDir, pin: Hash) -> HostFleet {
        let base = t.0.join("other");
        fs::create_dir(&base).unwrap();
        let p = HostPaths {
            config: base.join("etc"),
            state: base.join("state"),
        };
        fs::create_dir(&p.config).unwrap();
        write_pin(&p, &pin);
        HostFleet::load(p).unwrap().unwrap().0
    }

    #[test]
    fn unsafe_files_are_not_read() {
        let t = TempDir::new("host-unsafe");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        let seed = p.config.join(SEED_FILE);
        // A symlink to a good file.
        let real = t.0.join("real.manifest");
        fs::write(&real, g.to_file().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &seed).unwrap();
        let (fleet, notes) = HostFleet::load(p.clone()).unwrap().unwrap();
        assert!(fleet.verified_head().is_none());
        assert!(notes[0].contains("symlink"), "{notes:?}");
        // Others may write it.
        fs::remove_file(&seed).unwrap();
        fs::write(&seed, g.to_file().unwrap()).unwrap();
        fs::set_permissions(&seed, fs::Permissions::from_mode(0o666)).unwrap();
        let (fleet, notes) = HostFleet::load(p.clone()).unwrap().unwrap();
        assert!(fleet.verified_head().is_none());
        assert!(notes[0].contains("may write"), "{notes:?}");
        // A directory others may write.
        fs::set_permissions(&seed, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&p.config, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            HostFleet::load(p.clone()),
            Err(HostError::Unsafe { .. })
        ));
        fs::set_permissions(&p.config, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            HostFleet::load(p)
                .unwrap()
                .unwrap()
                .0
                .verified_head()
                .is_some()
        );
    }

    #[test]
    fn the_hub_machine_takes_the_fleet_port() {
        let t = TempDir::new("host-hub");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(HUB_NOISE_KEY), b"").unwrap();
        let (mut fleet, _) = HostFleet::load(p).unwrap().unwrap();
        assert!(fleet.local_ports().is_empty(), "no verified head yet");
        fleet.deliver(&g.to_file().unwrap()).unwrap();
        assert_eq!(fleet.local_ports(), [FLEET_PORT]);
    }

    /// Random, truncated and bit-flipped manifest data never panics and
    /// never becomes the head.
    #[test]
    fn random_manifest_data_never_panics() {
        let t = TempDir::new("host-fuzz");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        let (mut fleet, _) = HostFleet::load(p).unwrap().unwrap();
        let file = g.to_file().unwrap();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for i in 0..2000 {
            let mut b = file.clone();
            match i % 3 {
                0 => b.truncate(next() as usize % file.len()),
                1 => {
                    let at = next() as usize % b.len();
                    b[at] ^= 1 << (next() % 8);
                }
                _ => b = (0..next() % 300).map(|_| next() as u8).collect(),
            }
            if b != file {
                assert!(fleet.deliver(&b).is_err());
                assert!(fleet.verified_head().is_none());
            }
        }
    }
}
