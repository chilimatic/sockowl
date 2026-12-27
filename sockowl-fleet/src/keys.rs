//! New key pairs and the files they go into.
//!
//! Every key of the table "Keys and who holds them" of the design that is
//! a file gets made here, in the directory and with the file name of the
//! design: the host keys and the hub keys in [`SYSTEM_DIR`] (root), the
//! keys of a person in `~/.config/sockowl/fleet` ([`user_dir`]). The
//! directory is made with mode 0700 if it is missing. Every file is new:
//! a key file that exists is never replaced, and when one of the files of
//! a set cannot be written, the files of the set written so far are
//! removed again.
//!
//! Not here: the host ledger key (`sockowld` makes it, step S21), the
//! aggregator Noise key (phase 3b) and the epoch keys (never a file).

use std::fmt;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use curve25519_dalek::montgomery::MontgomeryPoint;

use crate::keyfile::{self, Cost, KeyFileError, Replace, Secret};
use crate::sign::{KeyKind, SecretKey};

/// The directory of the keys of root processes (host, relay, hub).
pub const SYSTEM_DIR: &str = "/etc/sockowl/fleet";

/// Host key (Ed25519) of `sockowld`, plain, root 0600.
pub const HOST_KEY: &str = "host.key";
/// Noise key (X25519) of the host relay, plain, root 0600.
pub const RELAY_NOISE_KEY: &str = "relay-noise.key";
/// Noise key (X25519) of the hub, plain, root 0600.
pub const HUB_NOISE_KEY: &str = "hub-noise.key";
/// Disk key of the hub: with a passphrase, or plain on a LUKS volume.
pub const HUB_DISK_KEY: &str = "hub-disk.key";
/// Noise key (X25519) of a person (UI, `sockowl-notify`), plain 0600.
pub const USER_NOISE_KEY: &str = "noise.key";
/// Request key (Ed25519) of a person, plain 0600.
pub const REQUEST_KEY: &str = "request.key";
/// Controller key (Ed25519), always with a passphrase.
pub const CONTROLLER_KEY: &str = "controller.key";
/// Data key (X25519, HPKE), always with a passphrase.
pub const DATA_KEY: &str = "data.key";

/// The key directory of a person: `$HOME/.config/sockowl/fleet`.
pub fn user_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty())?;
    Some(PathBuf::from(home).join(".config/sockowl/fleet"))
}

/// The X25519 public key of `secret` (clamped, as X25519 does).
pub fn x25519_public(secret: &Secret) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret.expose()).to_bytes()
}

/// The Curve25519 points of low order, as in libsodium: 0, 1, the two
/// points of order 8, p - 1, p and p + 1 (little endian). Bit 255 is
/// ignored when comparing, as X25519 ignores it.
pub const LOW_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    low_order_near_p(0xec),
    low_order_near_p(0xed),
    low_order_near_p(0xee),
];

/// `p - 1`, `p` or `p + 1` for a first byte of 0xec, 0xed or 0xee.
const fn low_order_near_p(first: u8) -> [u8; 32] {
    let mut b = [0xff; 32];
    b[0] = first;
    b[31] = 0x7f;
    b
}

/// True if the X25519 public key `key` is zero or another point of low
/// order, also in a non-canonical encoding (bit 255 set, or `p` and
/// `p + 1`). Such a key gives a known shared secret.
pub fn x25519_low_order(key: &[u8; 32]) -> bool {
    let mut k = *key;
    k[31] &= 0x7f;
    LOW_ORDER.contains(&k)
}

/// Why a set of keys was not made.
#[derive(Debug)]
pub enum KeysError {
    /// A file of the set exists already. Nothing was written.
    Exists(PathBuf),
    /// The key directory (or, for root, one of its parents) is not a
    /// directory, or the group or others may write it.
    BadDir { path: PathBuf, mode: u32 },
    /// The key directory is not owned by this user, or (for root) one of
    /// its parents is not owned by root.
    DirNotOwned { path: PathBuf, uid: u32 },
    /// A key file could not be written. Files of the set written before
    /// were removed again.
    File { path: PathBuf, err: KeyFileError },
    /// The directory could not be made or read, or no random bytes.
    Io { path: PathBuf, err: io::Error },
}

impl fmt::Display for KeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeysError::Exists(p) => write!(
                f,
                "{} exists: refusing to replace a key (remove it first if it is not used)",
                p.display()
            ),
            KeysError::BadDir { path, mode } => write!(
                f,
                "{}: not a directory only its owner may write (mode {mode:04o})",
                path.display()
            ),
            KeysError::DirNotOwned { path, uid } => write!(
                f,
                "{}: owned by uid {uid}, not by this user (or root for a parent)",
                path.display()
            ),
            KeysError::File { path, err } => write!(f, "{}: {err}", path.display()),
            KeysError::Io { path, err } => write!(f, "{}: {err}", path.display()),
        }
    }
}

impl std::error::Error for KeysError {}

/// One key file of a set.
pub struct NewKey<'a> {
    /// The file name in the key directory.
    pub name: &'static str,
    pub kind: KeyKind,
    pub secret: Secret,
    /// `Some` writes a passphrase file.
    pub passphrase: Option<&'a [u8]>,
}

/// Makes `dir` with mode 0700 if it is missing, and refuses a directory
/// that is a symlink, that the group or others may write, or that another
/// user owns. For root, every parent of `dir` (after symlinks are
/// resolved) must also be owned by root and not writable by the group or
/// others, as `sshd` checks with `StrictModes`: otherwise another user
/// could swap the directory.
pub fn make_dir(dir: &Path) -> Result<(), KeysError> {
    let io_err = |err| KeysError::Io {
        path: dir.to_owned(),
        err,
    };
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io_err)?;
    let meta = fs::symlink_metadata(dir).map_err(io_err)?;
    let me = rustix::process::geteuid().as_raw();
    check_dir(dir, &meta, me)?;
    if me == 0 {
        check_parents(dir, 0)?;
    }
    Ok(())
}

/// A key directory: a real directory (not a symlink), owned by `uid`,
/// not writable by the group or others.
fn check_dir(path: &Path, meta: &fs::Metadata, uid: u32) -> Result<(), KeysError> {
    let mode = meta.permissions().mode() & 0o7777;
    if !meta.file_type().is_dir() || mode & 0o022 != 0 {
        return Err(KeysError::BadDir {
            path: path.to_owned(),
            mode,
        });
    }
    if meta.uid() != uid {
        return Err(KeysError::DirNotOwned {
            path: path.to_owned(),
            uid: meta.uid(),
        });
    }
    Ok(())
}

/// Every parent of `dir` (resolved) is owned by `owner` and not writable
/// by the group or others.
fn check_parents(dir: &Path, owner: u32) -> Result<(), KeysError> {
    let real = fs::canonicalize(dir).map_err(|err| KeysError::Io {
        path: dir.to_owned(),
        err,
    })?;
    for p in real.ancestors().skip(1) {
        let meta = fs::metadata(p).map_err(|err| KeysError::Io {
            path: p.to_owned(),
            err,
        })?;
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o022 != 0 {
            return Err(KeysError::BadDir {
                path: p.to_owned(),
                mode,
            });
        }
        if meta.uid() != owner {
            return Err(KeysError::DirNotOwned {
                path: p.to_owned(),
                uid: meta.uid(),
            });
        }
    }
    Ok(())
}

/// Writes every key of `keys` as a new file in `dir`, or none of them.
pub fn write_new_keys(dir: &Path, keys: &[NewKey<'_>]) -> Result<(), KeysError> {
    write_new_keys_with(dir, keys, keyfile::DEFAULT_COST)
}

/// [`write_new_keys`] with the Argon2id cost of passphrase files, so that
/// tests run fast.
pub(crate) fn write_new_keys_with(
    dir: &Path,
    keys: &[NewKey<'_>],
    cost: Cost,
) -> Result<(), KeysError> {
    make_dir(dir)?;
    refuse_existing(keys.iter().map(|k| dir.join(k.name)))?;
    let mut written: Vec<PathBuf> = Vec::with_capacity(keys.len());
    for k in keys {
        let path = dir.join(k.name);
        let got = match k.passphrase {
            None => keyfile::write_plain_new(&path, k.kind, &k.secret),
            Some(pass) => {
                keyfile::write_locked_with(&path, k.kind, &k.secret, pass, cost, Replace::No)
            }
        };
        if let Err(err) = got {
            // The file is in place, only the directory sync failed.
            if matches!(err, KeyFileError::ReplacedNotSynced(_)) {
                written.push(path.clone());
            }
            // Only files this run made; never a file that was there.
            remove_all(&written);
            return Err(match err {
                KeyFileError::Exists => KeysError::Exists(path),
                err => KeysError::File { path, err },
            });
        }
        written.push(path);
    }
    Ok(())
}

/// Refuses if any of `paths` exists (also as a dangling symlink).
pub(crate) fn refuse_existing(paths: impl IntoIterator<Item = PathBuf>) -> Result<(), KeysError> {
    for p in paths {
        match fs::symlink_metadata(&p) {
            Ok(_) => return Err(KeysError::Exists(p)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(KeysError::Io { path: p, err }),
        }
    }
    Ok(())
}

/// Removes files this run wrote. Best effort: only regular files owned by
/// this user.
pub(crate) fn remove_all(paths: &[PathBuf]) {
    let me = rustix::process::geteuid().as_raw();
    for p in paths {
        if let Ok(m) = fs::symlink_metadata(p)
            && m.file_type().is_file()
            && m.uid() == me
        {
            let _ = fs::remove_file(p);
        }
    }
}

fn random() -> Result<Secret, KeysError> {
    Secret::random().map_err(|err| KeysError::Io {
        path: PathBuf::from("random source"),
        err,
    })
}

/// A new Ed25519 key of `kind` and its secret seed.
pub(crate) fn new_signing(kind: KeyKind) -> Result<(Secret, SecretKey), KeysError> {
    let secret = random()?;
    let key = SecretKey::new(kind, &secret).map_err(|_| KeysError::Io {
        path: PathBuf::from("key kind"),
        err: io::Error::other("this kind does not sign"),
    })?;
    Ok((secret, key))
}

/// A new X25519 secret and its public key. A key of low order cannot come
/// out of a clamped secret; it is checked anyway.
pub(crate) fn new_x25519() -> Result<(Secret, [u8; 32]), KeysError> {
    let secret = random()?;
    let public = x25519_public(&secret);
    if x25519_low_order(&public) {
        return Err(KeysError::Io {
            path: PathBuf::from("random source"),
            err: io::Error::other("low-order X25519 key"),
        });
    }
    Ok((secret, public))
}

/// The public keys of a new set, for the members file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Publics {
    pub noise: [u8; 32],
    pub host_key: Option<[u8; 32]>,
    pub request_key: Option<[u8; 32]>,
}

/// Makes the keys of a host in `dir` (normally [`SYSTEM_DIR`]): the host
/// key and the relay Noise key, both plain files with mode 0600.
pub fn host_keys(dir: &Path) -> Result<Publics, KeysError> {
    let (host_secret, host) = new_signing(KeyKind::Host)?;
    let (noise_secret, noise) = new_x25519()?;
    write_new_keys(
        dir,
        &[
            NewKey {
                name: HOST_KEY,
                kind: KeyKind::Host,
                secret: host_secret,
                passphrase: None,
            },
            NewKey {
                name: RELAY_NOISE_KEY,
                kind: KeyKind::Noise,
                secret: noise_secret,
                passphrase: None,
            },
        ],
    )?;
    Ok(Publics {
        noise,
        host_key: Some(host.public().to_bytes()),
        request_key: None,
    })
}

/// Makes the keys of the hub in `dir` (normally [`SYSTEM_DIR`]): the hub
/// Noise key (plain) and the hub disk key, with `disk_passphrase` or, for
/// a LUKS volume, plain.
pub fn hub_keys(dir: &Path, disk_passphrase: Option<&[u8]>) -> Result<Publics, KeysError> {
    hub_keys_with(dir, disk_passphrase, keyfile::DEFAULT_COST)
}

pub(crate) fn hub_keys_with(
    dir: &Path,
    disk_passphrase: Option<&[u8]>,
    cost: Cost,
) -> Result<Publics, KeysError> {
    let (noise_secret, noise) = new_x25519()?;
    write_new_keys_with(
        dir,
        &[
            NewKey {
                name: HUB_NOISE_KEY,
                kind: KeyKind::Noise,
                secret: noise_secret,
                passphrase: None,
            },
            NewKey {
                name: HUB_DISK_KEY,
                kind: KeyKind::Disk,
                secret: random()?,
                passphrase: disk_passphrase,
            },
        ],
        cost,
    )?;
    Ok(Publics {
        noise,
        host_key: None,
        request_key: None,
    })
}

/// Makes the keys of a person without `control` in `dir` (normally
/// [`user_dir`]): the Noise key and the request key, plain with mode
/// 0600.
pub fn user_keys(dir: &Path) -> Result<Publics, KeysError> {
    let (noise_secret, noise) = new_x25519()?;
    let (request_secret, request) = new_signing(KeyKind::Request)?;
    write_new_keys(
        dir,
        &[
            NewKey {
                name: USER_NOISE_KEY,
                kind: KeyKind::Noise,
                secret: noise_secret,
                passphrase: None,
            },
            NewKey {
                name: REQUEST_KEY,
                kind: KeyKind::Request,
                secret: request_secret,
                passphrase: None,
            },
        ],
    )?;
    Ok(Publics {
        noise,
        host_key: None,
        request_key: Some(request.public().to_bytes()),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keyfile::{MIN_COST, read_locked, read_plain};

    /// A fresh directory with mode 0700 under the temp dir, removed on
    /// drop.
    pub(crate) struct TempDir(pub(crate) PathBuf);

    impl TempDir {
        pub(crate) fn new(name: &str) -> TempDir {
            let mut rnd = [0u8; 8];
            getrandom::fill(&mut rnd).unwrap();
            let p = std::env::temp_dir().join(format!(
                "sockowl-fleet-{name}-{}",
                sockowl_proto::cbor::hex(&rnd)
            ));
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn low_order_points_are_found() {
        for p in LOW_ORDER {
            assert!(x25519_low_order(&p));
            let mut high = p;
            high[31] |= 0x80;
            assert!(x25519_low_order(&high));
        }
        let public = x25519_public(&Secret::from_bytes([7; 32]));
        assert!(!x25519_low_order(&public));
    }

    #[test]
    fn host_keys_are_new_files_with_mode_0600() {
        let d = TempDir::new("hostkeys");
        let dir = d.0.join("etc/sockowl/fleet");
        let p = host_keys(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
        for name in [HOST_KEY, RELAY_NOISE_KEY] {
            assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
        }
        let host = read_plain(&dir.join(HOST_KEY), KeyKind::Host).unwrap();
        let host = SecretKey::new(KeyKind::Host, &host).unwrap();
        assert_eq!(Some(host.public().to_bytes()), p.host_key);
        let noise = read_plain(&dir.join(RELAY_NOISE_KEY), KeyKind::Noise).unwrap();
        assert_eq!(x25519_public(&noise), p.noise);
        // A second run refuses and changes nothing.
        let before = fs::read(dir.join(HOST_KEY)).unwrap();
        assert!(matches!(host_keys(&dir), Err(KeysError::Exists(_))));
        assert_eq!(fs::read(dir.join(HOST_KEY)).unwrap(), before);
    }

    #[test]
    fn one_existing_file_stops_the_whole_set() {
        let d = TempDir::new("partial");
        fs::write(d.0.join(RELAY_NOISE_KEY), b"old").unwrap();
        assert!(
            matches!(host_keys(&d.0), Err(KeysError::Exists(p)) if p.ends_with(RELAY_NOISE_KEY))
        );
        assert!(!d.0.join(HOST_KEY).exists());
        assert_eq!(fs::read(d.0.join(RELAY_NOISE_KEY)).unwrap(), b"old");
    }

    #[test]
    fn a_failed_file_removes_the_set() {
        let d = TempDir::new("rollback");
        // The second file fails: its passphrase is too short.
        let got = write_new_keys_with(
            &d.0,
            &[
                NewKey {
                    name: HOST_KEY,
                    kind: KeyKind::Host,
                    secret: Secret::from_bytes([1; 32]),
                    passphrase: None,
                },
                NewKey {
                    name: CONTROLLER_KEY,
                    kind: KeyKind::Controller,
                    secret: Secret::from_bytes([2; 32]),
                    passphrase: Some(b"short"),
                },
            ],
            MIN_COST,
        );
        assert!(matches!(
            got,
            Err(KeysError::File {
                err: KeyFileError::ShortPassphrase,
                ..
            })
        ));
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 0);
    }

    #[test]
    fn hub_and_user_keys() {
        let d = TempDir::new("hubkeys");
        let p = hub_keys_with(&d.0, Some(b"disk passphrase"), MIN_COST).unwrap();
        let noise = read_plain(&d.0.join(HUB_NOISE_KEY), KeyKind::Noise).unwrap();
        assert_eq!(x25519_public(&noise), p.noise);
        read_locked(&d.0.join(HUB_DISK_KEY), KeyKind::Disk, b"disk passphrase").unwrap();
        assert_eq!(mode(&d.0.join(HUB_DISK_KEY)), 0o600);

        let plain = TempDir::new("hubplain");
        hub_keys_with(&plain.0, None, MIN_COST).unwrap();
        read_plain(&plain.0.join(HUB_DISK_KEY), KeyKind::Disk).unwrap();

        let u = TempDir::new("userkeys");
        let p = user_keys(&u.0).unwrap();
        let req = read_plain(&u.0.join(REQUEST_KEY), KeyKind::Request).unwrap();
        let req = SecretKey::new(KeyKind::Request, &req).unwrap();
        assert_eq!(p.request_key, Some(req.public().to_bytes()));
        assert_eq!(mode(&u.0.join(USER_NOISE_KEY)), 0o600);
    }

    #[test]
    fn a_failed_dir_sync_removes_the_set() {
        let d = TempDir::new("syncfail");
        // The second file of the set.
        keyfile::FAIL_DIR_SYNC.with(|f| f.set(2));
        let got = host_keys(&d.0);
        keyfile::FAIL_DIR_SYNC.with(|f| f.set(0));
        assert!(matches!(
            got,
            Err(KeysError::File {
                err: KeyFileError::ReplacedNotSynced(_),
                ..
            })
        ));
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 0);
    }

    #[test]
    fn a_symlinked_or_foreign_dir_is_refused() {
        let d = TempDir::new("linkdir");
        let real = d.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = d.0.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(host_keys(&link), Err(KeysError::BadDir { .. })));
        assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
        // Owned by another user.
        let me = rustix::process::geteuid().as_raw();
        let meta = fs::symlink_metadata(&real).unwrap();
        check_dir(&real, &meta, me).unwrap();
        assert!(matches!(
            check_dir(&real, &meta, me + 1),
            Err(KeysError::DirNotOwned { uid, .. }) if uid == me
        ));
        // For root, a parent not owned by root is refused.
        if me != 0 {
            assert!(matches!(
                check_parents(&real, 0),
                Err(KeysError::DirNotOwned { path, .. }) if path == d.0
            ));
        }
        // A parent that others may write is refused.
        fs::set_permissions(&d.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            check_parents(&real, me),
            Err(KeysError::BadDir { mode: 0o777, .. })
        ));
    }

    #[test]
    fn an_open_dir_is_refused() {
        let d = TempDir::new("opendir");
        fs::set_permissions(&d.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            host_keys(&d.0),
            Err(KeysError::BadDir { mode: 0o777, .. })
        ));
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 0);
    }
}
