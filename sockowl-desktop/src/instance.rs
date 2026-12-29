//! One window per user: a second start raises the first window and ends.
//! See "Tray icon" in `docs/DESKTOP-UI.md`.
//!
//! The first instance holds a lock file (`flock`) and listens on a socket,
//! both in `$XDG_RUNTIME_DIR`. That directory must belong to the user and
//! be closed to others, so no other user can take the names first (block
//! the window) or reach the socket (raise it). The socket is mode 0600, and
//! the first instance also checks the peer's user id. The only message is
//! "raise": nothing else reaches the window.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// The only message.
const RAISE: &[u8] = b"raise\n";
const OK: &[u8] = b"ok\n";
/// How long a second start waits for the first one to listen (it may
/// still be starting) and to answer.
const WAIT: Duration = Duration::from_secs(3);
/// How long the first instance waits for a message.
const READ_TIMEOUT: Duration = Duration::from_secs(1);

/// The outcome of [`start`].
pub enum Start {
    /// This is the first instance; [`Instance::serve`] takes raise
    /// messages.
    First(Instance),
    /// Another instance runs and raised its window.
    Raised,
}

/// The lock and the socket of the first instance.
pub struct Instance {
    /// Held while the program runs; the kernel drops the lock at exit,
    /// also after a crash.
    _lock: File,
    listener: UnixListener,
}

/// `$XDG_RUNTIME_DIR`, if it is set and absolute.
pub fn runtime_dir() -> Result<PathBuf, String> {
    match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
        Some(p) if p.is_absolute() => Ok(p),
        Some(_) => Err("XDG_RUNTIME_DIR is not an absolute path".into()),
        None => Err("XDG_RUNTIME_DIR is not set".into()),
    }
}

/// The directory belongs to this user, and no other user can write in it.
fn check_dir(dir: &Path) -> Result<(), String> {
    let m = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let uid = rustix::process::geteuid().as_raw();
    if !m.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    if m.uid() != uid {
        return Err(format!(
            "{} belongs to user {}, not to {uid}",
            dir.display(),
            m.uid()
        ));
    }
    if m.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is writable by others (mode {:o})",
            dir.display(),
            m.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Takes the lock in `dir`, or raises the instance that holds it.
pub fn start(dir: &Path) -> Result<Start, String> {
    check_dir(dir)?;
    let lock_path = dir.join("sockowl-desktop.lock");
    let sock_path = dir.join("sockowl-desktop.sock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&lock_path)
        .map_err(|e| format!("{}: {e}", lock_path.display()))?;
    match lock.try_lock() {
        Ok(()) => {
            // A socket left by an instance that crashed.
            match std::fs::remove_file(&sock_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", sock_path.display())),
            }
            let listener = UnixListener::bind(&sock_path)
                .map_err(|e| format!("{}: {e}", sock_path.display()))?;
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("{}: {e}", sock_path.display()))?;
            Ok(Start::First(Instance {
                _lock: lock,
                listener,
            }))
        }
        Err(std::fs::TryLockError::WouldBlock) => raise(&sock_path).map(|()| Start::Raised),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("{}: {e}", lock_path.display())),
    }
}

/// Sends "raise" and waits for "ok".
fn raise(sock_path: &Path) -> Result<(), String> {
    let end = Instant::now() + WAIT;
    let mut stream = loop {
        match UnixStream::connect(sock_path) {
            Ok(s) => break s,
            // The first instance may hold the lock but not listen yet.
            Err(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                return Err(format!(
                    "another sockowl-desktop holds the lock but does not answer: {}: {e}",
                    sock_path.display()
                ));
            }
        }
    };
    if !same_user(&stream) {
        return Err(format!("{} belongs to another user", sock_path.display()));
    }
    let left = end
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(100));
    stream
        .set_read_timeout(Some(left))
        .and_then(|()| stream.write_all(RAISE))
        .map_err(|e| format!("raise the window: {e}"))?;
    let mut reply = [0u8; OK.len()];
    stream
        .read_exact(&mut reply)
        .map_err(|e| format!("raise the window: no answer: {e}"))?;
    if reply != OK {
        return Err("raise the window: wrong answer".into());
    }
    Ok(())
}

/// The peer runs as this user.
fn same_user(stream: &UnixStream) -> bool {
    rustix::net::sockopt::socket_peercred(stream).is_ok_and(|c| c.uid == rustix::process::geteuid())
}

impl Instance {
    /// Takes raise messages on a thread of its own; `on_raise` runs there
    /// and says whether the window took the raise. Only then the answer
    /// is "ok". A message from another user, or anything but "raise", is
    /// dropped.
    pub fn serve(self, on_raise: impl Fn() -> bool + Send + 'static) {
        let spawned = std::thread::Builder::new()
            .name("instance".into())
            .spawn(move || {
                let _lock = self._lock;
                for stream in self.listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    if !same_user(&stream) || stream.set_read_timeout(Some(READ_TIMEOUT)).is_err() {
                        continue;
                    }
                    let mut msg = [0u8; RAISE.len()];
                    if stream.read_exact(&mut msg).is_ok() && msg == RAISE && on_raise() {
                        let _ = stream.write_all(OK);
                    }
                }
            });
        if let Err(e) = spawned {
            eprintln!("sockowl-desktop: a second start cannot raise this window: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sockowl-desktop-instance-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn a_second_start_raises_the_first() {
        let d = dir("raise");
        let Start::First(first) = start(&d).unwrap() else {
            panic!("the first start must take the lock")
        };
        let mode = std::fs::metadata(d.join("sockowl-desktop.sock"))
            .unwrap()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let (tx, raised) = mpsc::channel();
        // The window takes the first two raises; then its event loop is
        // gone, and the second start hears no "ok".
        let taken = std::sync::atomic::AtomicUsize::new(0);
        first.serve(move || {
            tx.send(()).unwrap();
            taken.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2
        });
        for _ in 0..2 {
            assert!(matches!(start(&d).unwrap(), Start::Raised));
            raised.recv_timeout(WAIT).unwrap();
        }
        let e = start(&d).err().unwrap();
        assert!(e.contains("no answer"), "{e}");
        raised.recv_timeout(WAIT).unwrap();
        // Anything but "raise" reaches nothing.
        let mut s = UnixStream::connect(d.join("sockowl-desktop.sock")).unwrap();
        s.write_all(b"allow\n").unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        assert!(buf.is_empty());
        assert!(raised.recv_timeout(Duration::from_millis(200)).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_stale_socket_does_not_block() {
        let d = dir("stale");
        // An instance that crashed: its socket stays, its lock is gone.
        drop(UnixListener::bind(d.join("sockowl-desktop.sock")).unwrap());
        assert!(matches!(start(&d).unwrap(), Start::First(_)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_lock_holder_that_does_not_answer() {
        let d = dir("silent");
        let lock = File::create(d.join("sockowl-desktop.lock")).unwrap();
        lock.lock().unwrap();
        let t = Instant::now();
        let e = start(&d).err().unwrap();
        assert!(e.contains("does not answer"), "{e}");
        assert!(t.elapsed() >= WAIT);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_directory_must_be_private() {
        let d = dir("open");
        for mode in [0o777, 0o720, 0o702] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
            let e = start(&d).err().unwrap();
            assert!(e.contains("writable by others"), "{mode:o}: {e}");
        }
        // Readable by others is fine: they still cannot write the socket.
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(start(&d).unwrap(), Start::First(_)));
        // A symlink as the lock file is not followed.
        let d2 = dir("link");
        std::os::unix::fs::symlink(d2.join("elsewhere"), d2.join("sockowl-desktop.lock")).unwrap();
        assert!(start(&d2).is_err());
        assert!(!d2.join("elsewhere").exists());
        assert!(start(&d.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&d2);
    }
}
