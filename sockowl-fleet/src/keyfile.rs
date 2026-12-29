//! Secret key files.
//!
//! Two formats, both binary and versioned:
//!
//! - plain (host and request keys):
//!   `"sockowlk"`, version 1, kind, 32 secret bytes (42 bytes).
//! - passphrase (controller, data and recovery keys, or any other kind):
//!   `"sockowlp"`, version 1, kind, Argon2id `m` (KiB), `t`, `p` (each a
//!   big-endian u32), salt (16), XChaCha20-Poly1305 nonce (24), the
//!   encrypted secret (32) and its tag (16) (110 bytes). The key is
//!   Argon2id of the passphrase and the salt. Everything before the
//!   encrypted secret is the associated data, so the kind and the cost
//!   cannot be changed without the tag failing.
//!
//! Reading refuses a symlink (`O_NOFOLLOW`), anything that is not a
//! regular file, a file that the group or others may read or write, a
//! file that the effective user does not own, and a file in a directory
//! that the group or others may write or that is owned by another user
//! than the effective user or root (they could replace the file). Only
//! the file and its own directory are checked.
//!
//! Writing is atomic: a new temporary file `.<name>.<16 hex>.tmp` with
//! mode 0600 in the same directory, fsync, rename, fsync of the
//! directory. The `_new` writers ([`write_plain_new`],
//! [`write_locked_new`]) never replace a file: they put the temporary
//! file in place with a hard link, which fails if the name exists (also
//! as a symlink), and then remove the temporary name.
//!
//! A passphrase file needs a passphrase of at least
//! [`MIN_PASSPHRASE`] bytes. A crash before the rename can leave a temporary file with
//! the secret, so every write first removes the stale temporary files of
//! the same key name: only names of exactly that pattern, and only
//! regular files owned by the effective user.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

use crate::sign::KeyKind;

/// 32 secret bytes: an Ed25519 seed or an X25519 secret. Zeroed on drop;
/// `Debug` never shows the bytes.
pub struct Secret(Zeroizing<[u8; 32]>);

impl Secret {
    /// 32 bytes from the operating system's random source.
    pub fn random() -> io::Result<Secret> {
        let mut s = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut s[..]).map_err(io::Error::other)?;
        Ok(Secret(s))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Secret {
        Secret(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// The bytes to fill in place, for a secret read into locked memory
    /// (the host ledger key).
    pub fn expose_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Why a key file was refused.
#[derive(Debug)]
pub enum KeyFileError {
    Io(io::Error),
    /// The path is a symlink.
    Symlink,
    /// The path is not a regular file.
    NotAFile,
    /// The group or others may read or write the file.
    OpenToOthers {
        mode: u32,
    },
    /// The group or others may write the directory of the file.
    DirOpenToOthers {
        mode: u32,
    },
    /// The file is owned by `uid`, not by the effective user.
    NotOwner {
        uid: u32,
    },
    /// The directory is owned by `uid`, neither the effective user nor
    /// root.
    DirNotOwned {
        uid: u32,
    },
    /// Not a key file of a known format and version.
    Format,
    /// A key file of another kind.
    WrongKind,
    /// This kind is only stored with a passphrase.
    NeedsPassphrase,
    /// Argon2 cost below the minimum or above the maximum.
    BadCost,
    /// Wrong passphrase, or the file was changed.
    BadPassphrase,
    /// The rename succeeded, so the new key is in place and the old one
    /// is gone, but the fsync of the directory failed: the rename may be
    /// lost on a crash.
    ReplacedNotSynced(io::Error),
    /// The file exists, and this write never replaces a file.
    Exists,
    /// The passphrase is shorter than [`MIN_PASSPHRASE`] bytes.
    ShortPassphrase,
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyFileError::Io(e) => write!(f, "key file: {e}"),
            KeyFileError::Symlink => f.write_str("key file is a symlink"),
            KeyFileError::NotAFile => f.write_str("key file is not a regular file"),
            KeyFileError::OpenToOthers { mode } => {
                write!(f, "key file mode {mode:04o}: group or others have access")
            }
            KeyFileError::DirOpenToOthers { mode } => {
                write!(
                    f,
                    "key file directory mode {mode:04o}: group or others may write"
                )
            }
            KeyFileError::Format => f.write_str("not a sockowl key file"),
            KeyFileError::WrongKind => f.write_str("key file holds another kind of key"),
            KeyFileError::NeedsPassphrase => f.write_str("this key needs a passphrase file"),
            KeyFileError::BadCost => f.write_str("passphrase cost out of range"),
            KeyFileError::BadPassphrase => f.write_str("wrong passphrase or changed file"),
            KeyFileError::NotOwner { uid } => {
                write!(f, "key file owned by uid {uid}, not by this user")
            }
            KeyFileError::DirNotOwned { uid } => {
                write!(
                    f,
                    "key file directory owned by uid {uid}, not by this user or root"
                )
            }
            KeyFileError::ReplacedNotSynced(e) => {
                write!(f, "key file replaced, but the directory sync failed: {e}")
            }
            KeyFileError::Exists => f.write_str("file exists, refusing to replace it"),
            KeyFileError::ShortPassphrase => {
                write!(f, "passphrase too short: at least {MIN_PASSPHRASE} bytes")
            }
        }
    }
}

impl std::error::Error for KeyFileError {}

impl From<io::Error> for KeyFileError {
    fn from(e: io::Error) -> Self {
        KeyFileError::Io(e)
    }
}

/// Argon2id cost: memory in KiB, iterations, lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// The cost of new passphrase files.
pub const DEFAULT_COST: Cost = Cost {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};

// The default never drops below 64 MiB and 3 iterations.
const _: () = assert!(DEFAULT_COST.m_kib >= 64 * 1024 && DEFAULT_COST.t >= 3);

/// The shortest passphrase a new passphrase file accepts, in bytes.
pub const MIN_PASSPHRASE: usize = 12;

/// The lowest cost a file may have: 64 MiB and 3 iterations.
#[cfg(not(test))]
const MIN_COST: Cost = DEFAULT_COST;
/// Unit tests only: a low cost, so that tests run fast.
#[cfg(test)]
pub(crate) const MIN_COST: Cost = Cost {
    m_kib: 8,
    t: 1,
    p: 1,
};

/// The highest cost a file may ask for, so a crafted file cannot make a
/// reader use all memory: 1 GiB, 64 iterations, 64 lanes.
const MAX_COST: Cost = Cost {
    m_kib: 1024 * 1024,
    t: 64,
    p: 64,
};

const PLAIN_MAGIC: &[u8; 8] = b"sockowlk";
const LOCKED_MAGIC: &[u8; 8] = b"sockowlp";
const FORMAT_VERSION: u8 = 1;
const PLAIN_LEN: usize = 8 + 1 + 1 + 32;
/// Magic, version, kind, cost, salt, nonce.
const LOCKED_HEAD: usize = 8 + 1 + 1 + 12 + 16 + 24;
const LOCKED_LEN: usize = LOCKED_HEAD + 32 + 16;

/// The kinds that are only stored with a passphrase.
fn needs_passphrase(kind: KeyKind) -> bool {
    matches!(
        kind,
        KeyKind::Controller | KeyKind::Data | KeyKind::Recovery
    )
}

/// Whether a write may replace an existing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replace {
    Yes,
    No,
}

/// Writes a plain key file (mode 0600).
pub fn write_plain(path: &Path, kind: KeyKind, secret: &Secret) -> Result<(), KeyFileError> {
    write_plain_with(path, kind, secret, Replace::Yes)
}

/// Writes a new plain key file (mode 0600). Refuses with
/// [`KeyFileError::Exists`] if `path` exists.
pub fn write_plain_new(path: &Path, kind: KeyKind, secret: &Secret) -> Result<(), KeyFileError> {
    write_plain_with(path, kind, secret, Replace::No)
}

fn write_plain_with(
    path: &Path,
    kind: KeyKind,
    secret: &Secret,
    replace: Replace,
) -> Result<(), KeyFileError> {
    if needs_passphrase(kind) {
        return Err(KeyFileError::NeedsPassphrase);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(PLAIN_LEN));
    out.extend_from_slice(PLAIN_MAGIC);
    out.push(FORMAT_VERSION);
    out.push(kind.code());
    out.extend_from_slice(secret.expose());
    write_file(path, &out, 0o600, replace)
}

/// Reads a plain key file of `kind`.
pub fn read_plain(path: &Path, kind: KeyKind) -> Result<Secret, KeyFileError> {
    if needs_passphrase(kind) {
        return Err(KeyFileError::NeedsPassphrase);
    }
    let data = read_secret_file(path, PLAIN_LEN)?;
    plain_secret(&data, kind)
}

/// [`read_plain`] for a key file that systemd passed with
/// `LoadCredential=`: systemd makes it owned by root, mode 0400 with an ACL
/// for the service user, so its mode shows 0440. Accepted: owner root or
/// the effective user, no write bit for anyone, no access for others. Only
/// for files in `$CREDENTIALS_DIRECTORY`; a key path given by the user goes
/// through [`read_plain`].
pub fn read_credential(path: &Path, kind: KeyKind) -> Result<Secret, KeyFileError> {
    if needs_passphrase(kind) {
        return Err(KeyFileError::NeedsPassphrase);
    }
    let data = read_file_checked(path, PLAIN_LEN, euid(), Check::Credential)?;
    plain_secret(&data, kind)
}

fn plain_secret(data: &[u8], kind: KeyKind) -> Result<Secret, KeyFileError> {
    check_head(data, PLAIN_MAGIC, PLAIN_LEN, kind)?;
    let mut s = Zeroizing::new([0u8; 32]);
    s.copy_from_slice(&data[10..]);
    Ok(Secret(s))
}

/// Writes a passphrase key file (mode 0600) with [`DEFAULT_COST`].
/// Refuses a passphrase shorter than [`MIN_PASSPHRASE`].
pub fn write_locked(
    path: &Path,
    kind: KeyKind,
    secret: &Secret,
    passphrase: &[u8],
) -> Result<(), KeyFileError> {
    write_locked_with(path, kind, secret, passphrase, DEFAULT_COST, Replace::Yes)
}

/// [`write_locked`] for a new file: refuses with [`KeyFileError::Exists`]
/// if `path` exists.
pub fn write_locked_new(
    path: &Path,
    kind: KeyKind,
    secret: &Secret,
    passphrase: &[u8],
) -> Result<(), KeyFileError> {
    write_locked_with(path, kind, secret, passphrase, DEFAULT_COST, Replace::No)
}

pub(crate) fn write_locked_with(
    path: &Path,
    kind: KeyKind,
    secret: &Secret,
    passphrase: &[u8],
    cost: Cost,
    replace: Replace,
) -> Result<(), KeyFileError> {
    if passphrase.len() < MIN_PASSPHRASE {
        return Err(KeyFileError::ShortPassphrase);
    }
    check_cost(cost)?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt).map_err(io::Error::other)?;
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;

    let mut out = Vec::with_capacity(LOCKED_LEN);
    out.extend_from_slice(LOCKED_MAGIC);
    out.push(FORMAT_VERSION);
    out.push(kind.code());
    for n in [cost.m_kib, cost.t, cost.p] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);

    let cipher = cipher(passphrase, &salt, cost)?;
    let mut buf = Zeroizing::new(*secret.expose());
    let tag = cipher
        .encrypt_inout_detached(&XNonce::from(nonce), &out, (&mut buf[..]).into())
        .map_err(|_| KeyFileError::Format)?;
    out.extend_from_slice(&buf[..]);
    out.extend_from_slice(&tag);
    write_file(path, &out, 0o600, replace)
}

/// Reads a passphrase key file of `kind`.
pub fn read_locked(path: &Path, kind: KeyKind, passphrase: &[u8]) -> Result<Secret, KeyFileError> {
    let data = read_secret_file(path, LOCKED_LEN)?;
    open_locked(&data, kind, passphrase)
}

/// [`read_locked`] for a key file that systemd passed with
/// `LoadCredential=`, with the checks of [`read_credential`].
pub fn read_locked_credential(
    path: &Path,
    kind: KeyKind,
    passphrase: &[u8],
) -> Result<Secret, KeyFileError> {
    let data = read_file_checked(path, LOCKED_LEN, euid(), Check::Credential)?;
    open_locked(&data, kind, passphrase)
}

fn open_locked(data: &[u8], kind: KeyKind, passphrase: &[u8]) -> Result<Secret, KeyFileError> {
    check_head(data, LOCKED_MAGIC, LOCKED_LEN, kind)?;
    // The length is checked, so these slices have their sizes.
    let be = |at: usize| u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
    let cost = Cost {
        m_kib: be(10),
        t: be(14),
        p: be(18),
    };
    check_cost(cost)?;
    let salt = &data[22..38];
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&data[38..62]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&data[LOCKED_HEAD + 32..]);
    let mut s = Zeroizing::new([0u8; 32]);
    s.copy_from_slice(&data[LOCKED_HEAD..LOCKED_HEAD + 32]);
    cipher(passphrase, salt, cost)?
        .decrypt_inout_detached(
            &XNonce::from(nonce),
            &data[..LOCKED_HEAD],
            (&mut s[..]).into(),
            &Tag::from(tag),
        )
        .map_err(|_| KeyFileError::BadPassphrase)?;
    Ok(Secret(s))
}

fn check_cost(c: Cost) -> Result<(), KeyFileError> {
    let ok = (MIN_COST.m_kib..=MAX_COST.m_kib).contains(&c.m_kib)
        && (MIN_COST.t..=MAX_COST.t).contains(&c.t)
        && (MIN_COST.p..=MAX_COST.p).contains(&c.p)
        && c.m_kib >= 8 * c.p;
    if ok {
        Ok(())
    } else {
        Err(KeyFileError::BadCost)
    }
}

/// The AEAD keyed with Argon2id of the passphrase.
fn cipher(passphrase: &[u8], salt: &[u8], cost: Cost) -> Result<XChaCha20Poly1305, KeyFileError> {
    let params =
        Params::new(cost.m_kib, cost.t, cost.p, Some(32)).map_err(|_| KeyFileError::BadCost)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut key[..])
        .map_err(|_| KeyFileError::BadCost)?;
    XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| KeyFileError::Format)
}

/// Checks magic, version, length and kind.
fn check_head(data: &[u8], magic: &[u8; 8], len: usize, kind: KeyKind) -> Result<(), KeyFileError> {
    if data.len() != len || &data[..8] != magic || data[8] != FORMAT_VERSION {
        return Err(KeyFileError::Format);
    }
    if data[9] != kind.code() {
        return Err(KeyFileError::WrongKind);
    }
    Ok(())
}

/// Opens `path` without following a symlink, checks the file and its
/// directory, and reads at most `max` + 1 bytes.
fn read_secret_file(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>, KeyFileError> {
    read_secret_file_as(path, max, euid())
}

/// The effective uid of this process.
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The file must be owned by `uid`, its directory by `uid` or root.
fn check_owner(file_uid: u32, dir_uid: u32, uid: u32) -> Result<(), KeyFileError> {
    if file_uid != uid {
        return Err(KeyFileError::NotOwner { uid: file_uid });
    }
    if dir_uid != uid && dir_uid != 0 {
        return Err(KeyFileError::DirNotOwned { uid: dir_uid });
    }
    Ok(())
}

/// The checks of a key file's owner and mode.
#[derive(Clone, Copy, PartialEq)]
enum Check {
    /// Owned by the user, no access for group or others.
    Strict,
    /// A systemd credential: owned by root or the user, no write bits,
    /// no access for others (the group bits show the ACL).
    Credential,
}

/// [`read_secret_file`] for the user `uid`.
fn read_secret_file_as(
    path: &Path,
    max: usize,
    uid: u32,
) -> Result<Zeroizing<Vec<u8>>, KeyFileError> {
    read_file_checked(path, max, uid, Check::Strict)
}

fn read_file_checked(
    path: &Path,
    max: usize,
    uid: u32,
    check: Check,
) -> Result<Zeroizing<Vec<u8>>, KeyFileError> {
    // O_NONBLOCK: opening a FIFO does not wait for a writer; it is then
    // refused as not a regular file.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                KeyFileError::Symlink
            } else {
                KeyFileError::Io(e)
            }
        })?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(KeyFileError::NotAFile);
    }
    let mode = meta.permissions().mode() & 0o7777;
    let refused = match check {
        Check::Strict => 0o077,
        Check::Credential => 0o7227,
    };
    if mode & refused != 0 {
        return Err(KeyFileError::OpenToOthers { mode });
    }
    let dir = fs::metadata(parent(path))?;
    let dir_mode = dir.permissions().mode() & 0o7777;
    if dir_mode & 0o022 != 0 {
        return Err(KeyFileError::DirOpenToOthers { mode: dir_mode });
    }
    match check {
        Check::Strict => check_owner(meta.uid(), dir.uid(), uid)?,
        Check::Credential => {
            if meta.uid() != uid && meta.uid() != 0 {
                return Err(KeyFileError::NotOwner { uid: meta.uid() });
            }
            if dir.uid() != uid && dir.uid() != 0 {
                return Err(KeyFileError::DirNotOwned { uid: dir.uid() });
            }
        }
    }
    let mut data = Zeroizing::new(Vec::with_capacity(max + 1));
    f.take(max as u64 + 1).read_to_end(&mut data)?;
    Ok(data)
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Writes `data` to `path` atomically with mode 0600.
#[cfg(test)]
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), KeyFileError> {
    write_file(path, data, 0o600, Replace::Yes)
}

/// Writes `data` to `path` atomically with `mode` (before the umask). With
/// [`Replace::No`] an existing `path` is never replaced.
pub fn write_file(
    path: &Path,
    data: &[u8],
    mode: u32,
    replace: Replace,
) -> Result<(), KeyFileError> {
    write_atomic_with(path, data, mode, replace, |dir| {
        #[cfg(test)]
        if FAIL_DIR_SYNC.with(|f| {
            let n = f.get();
            f.set(n.saturating_sub(1));
            n == 1
        }) {
            return Err(io::Error::other("injected directory sync failure"));
        }
        File::open(dir)?.sync_all()
    })
}

#[cfg(test)]
thread_local! {
    /// Tests only: when set to n > 0, the n-th directory fsync of
    /// [`write_file`] on this thread from now fails.
    pub(crate) static FAIL_DIR_SYNC: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// [`write_file`] with the directory fsync as a parameter, so a test
/// can make it fail.
fn write_atomic_with(
    path: &Path,
    data: &[u8],
    mode: u32,
    replace: Replace,
    sync_dir: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<(), KeyFileError> {
    let name = path.file_name().ok_or(KeyFileError::NotAFile)?;
    let dir = parent(path);
    remove_stale_temps(dir, name.as_bytes(), euid());
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(io::Error::other)?;
    let mut tmp_name = OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}.tmp", sockowl_proto::cbor::hex(&rnd)));
    let tmp = dir.join(tmp_name);

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let done = (|| {
        f.write_all(data)?;
        f.sync_all()?;
        match replace {
            Replace::Yes => fs::rename(&tmp, path),
            // link(2) fails with EEXIST if `path` exists, also as a
            // dangling symlink, so a racing writer is never replaced.
            Replace::No => {
                let linked = fs::hard_link(&tmp, path);
                let _ = fs::remove_file(&tmp);
                linked
            }
        }
    })();
    if let Err(e) = done {
        let _ = fs::remove_file(&tmp);
        if e.kind() == io::ErrorKind::AlreadyExists {
            return Err(KeyFileError::Exists);
        }
        return Err(e.into());
    }
    sync_dir(dir).map_err(KeyFileError::ReplacedNotSynced)
}

/// True for `.<name>.<16 lowercase hex>.tmp`, the temporary files of
/// [`write_atomic`] for the key `name`.
fn is_temp_of(file: &[u8], name: &[u8]) -> bool {
    let Some(rest) = file.strip_prefix(b".") else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(name) else {
        return false;
    };
    match rest
        .strip_prefix(b".")
        .and_then(|r| r.strip_suffix(b".tmp"))
    {
        Some(hex) => hex.len() == 16 && hex.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        None => false,
    }
}

/// Removes the temporary files a crash left for the key `name` in `dir`:
/// only regular files (not followed through a symlink) owned by `uid`.
/// Best effort: errors are ignored, the write goes on.
fn remove_stale_temps(dir: &Path, name: &[u8], uid: u32) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        if !is_temp_of(e.file_name().as_bytes(), name) {
            continue;
        }
        let p = e.path();
        if let Ok(m) = fs::symlink_metadata(&p)
            && m.file_type().is_file()
            && m.uid() == uid
        {
            let _ = fs::remove_file(&p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    const TEST_COST: Cost = MIN_COST;
    const PASS: &[u8] = b"twelve bytes ok";

    /// A fresh directory with mode 0700, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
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

    fn secret() -> Secret {
        Secret::from_bytes([0x5a; 32])
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn plain_file_round_trips_with_mode_0600() {
        let d = TempDir::new("plain");
        let p = d.0.join("host.key");
        write_plain(&p, KeyKind::Host, &secret()).unwrap();
        assert_eq!(mode(&p), 0o600);
        assert_eq!(fs::metadata(&p).unwrap().len(), PLAIN_LEN as u64);
        let back = read_plain(&p, KeyKind::Host).unwrap();
        assert_eq!(back.expose(), secret().expose());
        assert!(matches!(
            read_plain(&p, KeyKind::Request),
            Err(KeyFileError::WrongKind)
        ));
        // Writing again replaces the file and leaves no temporary file.
        write_plain(&p, KeyKind::Host, &Secret::from_bytes([1; 32])).unwrap();
        assert_eq!(read_plain(&p, KeyKind::Host).unwrap().expose(), &[1; 32]);
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
    }

    #[test]
    fn passphrase_kinds_are_never_plain() {
        let d = TempDir::new("needs");
        let p = d.0.join("controller.key");
        for kind in [KeyKind::Controller, KeyKind::Data, KeyKind::Recovery] {
            assert!(matches!(
                write_plain(&p, kind, &secret()),
                Err(KeyFileError::NeedsPassphrase)
            ));
            assert!(matches!(
                read_plain(&p, kind),
                Err(KeyFileError::NeedsPassphrase)
            ));
        }
    }

    #[test]
    fn a_file_others_can_read_is_refused() {
        let d = TempDir::new("mode");
        let p = d.0.join("host.key");
        write_plain(&p, KeyKind::Host, &secret()).unwrap();
        for m in [0o644, 0o640, 0o604, 0o620, 0o602] {
            fs::set_permissions(&p, fs::Permissions::from_mode(m)).unwrap();
            assert!(
                matches!(
                    read_plain(&p, KeyKind::Host),
                    Err(KeyFileError::OpenToOthers { mode }) if mode == m
                ),
                "{m:o}"
            );
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
        read_plain(&p, KeyKind::Host).unwrap();
    }

    /// A systemd credential shows mode 0440 (0400 and an ACL for the
    /// service user): only `read_credential` takes it, and only without
    /// write bits or access for others.
    #[test]
    fn a_credential_may_have_group_read_but_no_write_or_others() {
        let d = TempDir::new("cred");
        let p = d.0.join("relay-noise.key");
        write_plain(&p, KeyKind::Noise, &secret()).unwrap();
        for m in [0o440, 0o400] {
            fs::set_permissions(&p, fs::Permissions::from_mode(m)).unwrap();
            let back = read_credential(&p, KeyKind::Noise).unwrap();
            assert_eq!(back.expose(), secret().expose(), "{m:o}");
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o440)).unwrap();
        assert!(matches!(
            read_plain(&p, KeyKind::Noise),
            Err(KeyFileError::OpenToOthers { mode: 0o440 })
        ));
        for m in [0o640, 0o460, 0o444, 0o404, 0o600, 0o4400] {
            fs::set_permissions(&p, fs::Permissions::from_mode(m)).unwrap();
            assert!(
                matches!(
                    read_credential(&p, KeyKind::Noise),
                    Err(KeyFileError::OpenToOthers { mode }) if mode == m
                ),
                "{m:o}"
            );
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(matches!(
            read_credential(&p, KeyKind::Controller),
            Err(KeyFileError::NeedsPassphrase)
        ));
    }

    #[test]
    fn a_locked_credential_needs_its_passphrase() {
        let d = TempDir::new("cred-locked");
        let p = d.0.join("hub-disk.key");
        let pass = b"correct horse battery";
        write_locked_with(&p, KeyKind::Disk, &secret(), pass, MIN_COST, Replace::Yes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o440)).unwrap();
        let back = read_locked_credential(&p, KeyKind::Disk, pass).unwrap();
        assert_eq!(back.expose(), secret().expose());
        assert!(matches!(
            read_locked_credential(&p, KeyKind::Disk, b"wrong passphrase!"),
            Err(KeyFileError::BadPassphrase)
        ));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            read_locked_credential(&p, KeyKind::Disk, pass),
            Err(KeyFileError::OpenToOthers { .. })
        ));
    }

    #[test]
    fn a_symlink_is_refused() {
        let d = TempDir::new("link");
        let p = d.0.join("host.key");
        write_plain(&p, KeyKind::Host, &secret()).unwrap();
        let link = d.0.join("link.key");
        symlink(&p, &link).unwrap();
        assert!(matches!(
            read_plain(&link, KeyKind::Host),
            Err(KeyFileError::Symlink)
        ));
    }

    #[test]
    fn a_directory_is_refused() {
        let d = TempDir::new("notfile");
        let sub = d.0.join("dir.key");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            read_plain(&sub, KeyKind::Host),
            Err(KeyFileError::NotAFile)
        ));
    }

    #[test]
    fn a_file_in_a_dir_others_can_write_is_refused() {
        let d = TempDir::new("dir");
        let p = d.0.join("host.key");
        write_plain(&p, KeyKind::Host, &secret()).unwrap();
        fs::set_permissions(&d.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            read_plain(&p, KeyKind::Host),
            Err(KeyFileError::DirOpenToOthers { mode: 0o777 })
        ));
        // A directory others may only read and enter is fine.
        fs::set_permissions(&d.0, fs::Permissions::from_mode(0o755)).unwrap();
        read_plain(&p, KeyKind::Host).unwrap();
    }

    #[test]
    fn a_broken_file_is_refused() {
        let d = TempDir::new("format");
        let p = d.0.join("host.key");
        write_plain(&p, KeyKind::Host, &secret()).unwrap();
        let good = fs::read(&p).unwrap();
        let mut cases = vec![good[..PLAIN_LEN - 1].to_vec(), good.clone()];
        cases[1].push(0);
        let mut bad_version = good.clone();
        bad_version[8] = 2;
        cases.push(bad_version);
        for bad in cases {
            write_atomic(&p, &bad).unwrap();
            assert!(matches!(
                read_plain(&p, KeyKind::Host),
                Err(KeyFileError::Format)
            ));
        }
    }

    #[test]
    fn passphrase_file_round_trips() {
        let d = TempDir::new("locked");
        let p = d.0.join("controller.key");
        write_locked_with(
            &p,
            KeyKind::Controller,
            &secret(),
            b"correct horse",
            TEST_COST,
            Replace::Yes,
        )
        .unwrap();
        assert_eq!(mode(&p), 0o600);
        assert_eq!(fs::metadata(&p).unwrap().len(), LOCKED_LEN as u64);
        let raw = fs::read(&p).unwrap();
        assert!(!raw.windows(32).any(|w| w == secret().expose()));
        let back = read_locked(&p, KeyKind::Controller, b"correct horse").unwrap();
        assert_eq!(back.expose(), secret().expose());
        assert!(matches!(
            read_locked(&p, KeyKind::Data, b"correct horse"),
            Err(KeyFileError::WrongKind)
        ));
    }

    #[test]
    fn wrong_passphrase_fails() {
        let d = TempDir::new("wrongpass");
        let p = d.0.join("recovery.key");
        write_locked_with(
            &p,
            KeyKind::Recovery,
            &secret(),
            PASS,
            TEST_COST,
            Replace::Yes,
        )
        .unwrap();
        assert!(matches!(
            read_locked(&p, KeyKind::Recovery, b"wrong passphrase"),
            Err(KeyFileError::BadPassphrase)
        ));
    }

    #[test]
    fn changed_header_fails() {
        let d = TempDir::new("aad");
        let p = d.0.join("data.key");
        write_locked_with(&p, KeyKind::Data, &secret(), PASS, TEST_COST, Replace::Yes).unwrap();
        let good = fs::read(&p).unwrap();
        // One more iteration: a valid cost, but the tag covers the head.
        let mut t = good.clone();
        t[17] += 1;
        write_atomic(&p, &t).unwrap();
        assert!(matches!(
            read_locked(&p, KeyKind::Data, PASS),
            Err(KeyFileError::BadPassphrase)
        ));
        // A flipped salt byte.
        let mut s = good.clone();
        s[30] ^= 1;
        write_atomic(&p, &s).unwrap();
        assert!(matches!(
            read_locked(&p, KeyKind::Data, PASS),
            Err(KeyFileError::BadPassphrase)
        ));
    }

    #[test]
    fn cost_is_bounded() {
        assert!(check_cost(DEFAULT_COST).is_ok());
        let too_big = Cost {
            m_kib: MAX_COST.m_kib + 1,
            ..DEFAULT_COST
        };
        assert!(matches!(check_cost(too_big), Err(KeyFileError::BadCost)));
        let no_lanes = Cost {
            p: 0,
            ..DEFAULT_COST
        };
        assert!(matches!(check_cost(no_lanes), Err(KeyFileError::BadCost)));
        // A file that asks for too much memory is refused before Argon2
        // runs.
        let d = TempDir::new("cost");
        let p = d.0.join("controller.key");
        write_locked_with(
            &p,
            KeyKind::Controller,
            &secret(),
            PASS,
            TEST_COST,
            Replace::Yes,
        )
        .unwrap();
        let mut f = fs::read(&p).unwrap();
        f[10..14].copy_from_slice(&u32::MAX.to_be_bytes());
        write_atomic(&p, &f).unwrap();
        assert!(matches!(
            read_locked(&p, KeyKind::Controller, PASS),
            Err(KeyFileError::BadCost)
        ));
    }

    #[test]
    fn a_file_of_another_user_is_refused() {
        let d = TempDir::new("owner");
        let p = d.0.join("host.key");
        write_plain(&p, KeyKind::Host, &secret()).unwrap();
        let me = euid();
        read_secret_file_as(&p, PLAIN_LEN, me).unwrap();
        assert!(matches!(
            read_secret_file_as(&p, PLAIN_LEN, me + 1),
            Err(KeyFileError::NotOwner { uid }) if uid == me
        ));
        // The directory may be owned by the user or by root only.
        check_owner(1000, 1000, 1000).unwrap();
        check_owner(1000, 0, 1000).unwrap();
        assert!(matches!(
            check_owner(1000, 1001, 1000),
            Err(KeyFileError::DirNotOwned { uid: 1001 })
        ));
        assert!(matches!(
            check_owner(0, 0, 1000),
            Err(KeyFileError::NotOwner { uid: 0 })
        ));
    }

    #[test]
    fn a_failed_dir_sync_says_the_key_was_replaced() {
        let d = TempDir::new("sync");
        let p = d.0.join("host.key");
        write_plain(&p, KeyKind::Host, &secret()).unwrap();
        let got = write_atomic_with(&p, b"new", 0o600, Replace::Yes, |_| {
            Err(io::Error::other("injected"))
        });
        assert!(matches!(got, Err(KeyFileError::ReplacedNotSynced(_))));
        assert_eq!(fs::read(&p).unwrap(), b"new");
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
    }

    #[test]
    fn stale_temp_files_are_removed() {
        let d = TempDir::new("stale");
        let p = d.0.join("host.key");
        let stale = d.0.join(".host.key.0123456789abcdef.tmp");
        let keep = [
            ".other.key.0123456789abcdef.tmp",
            ".host.key.0123456789abcde.tmp",
            ".host.key.0123456789ABCDEF.tmp",
            "host.key.0123456789abcdef.tmp",
            "notes.txt",
        ];
        fs::write(&stale, b"old secret").unwrap();
        for k in keep {
            fs::write(d.0.join(k), b"x").unwrap();
        }
        // A symlink with the pattern is not followed and not removed.
        let link = d.0.join(".host.key.fedcba9876543210.tmp");
        symlink(d.0.join("notes.txt"), &link).unwrap();
        write_plain(&p, KeyKind::Host, &secret()).unwrap();
        assert!(!stale.exists());
        for k in keep {
            assert!(d.0.join(k).exists(), "{k}");
        }
        assert!(fs::symlink_metadata(&link).is_ok());
        assert!(is_temp_of(b".host.key.0123456789abcdef.tmp", b"host.key"));
        assert!(!is_temp_of(b".host.key..tmp", b"host.key"));
    }

    #[test]
    fn short_passphrases_are_refused() {
        let d = TempDir::new("short");
        let p = d.0.join("controller.key");
        for pass in [&b""[..], b"x", &PASS[..MIN_PASSPHRASE - 1]] {
            assert!(matches!(
                write_locked(&p, KeyKind::Controller, &secret(), pass),
                Err(KeyFileError::ShortPassphrase)
            ));
            assert!(matches!(
                write_locked_new(&p, KeyKind::Controller, &secret(), pass),
                Err(KeyFileError::ShortPassphrase)
            ));
        }
        assert!(!p.exists());
        write_locked_with(
            &p,
            KeyKind::Controller,
            &secret(),
            &PASS[..MIN_PASSPHRASE],
            TEST_COST,
            Replace::No,
        )
        .unwrap();
    }

    #[test]
    fn new_files_never_replace() {
        let d = TempDir::new("new");
        let p = d.0.join("host.key");
        write_plain_new(&p, KeyKind::Host, &secret()).unwrap();
        assert_eq!(mode(&p), 0o600);
        assert!(matches!(
            write_plain_new(&p, KeyKind::Host, &Secret::from_bytes([1; 32])),
            Err(KeyFileError::Exists)
        ));
        assert_eq!(
            read_plain(&p, KeyKind::Host).unwrap().expose(),
            secret().expose()
        );
        // A dangling symlink is not followed and not replaced.
        let link = d.0.join("request.key");
        symlink(d.0.join("missing"), &link).unwrap();
        assert!(matches!(
            write_plain_new(&link, KeyKind::Request, &secret()),
            Err(KeyFileError::Exists)
        ));
        assert!(!d.0.join("missing").exists());
        // link(2) refuses, and no temporary file is left.
        let q = d.0.join("noise.key");
        write_atomic_with(&q, b"new", 0o600, Replace::No, |_| Ok(())).unwrap();
        let got = write_atomic_with(&q, b"other", 0o600, Replace::No, |_| Ok(()));
        assert!(matches!(got, Err(KeyFileError::Exists)));
        assert_eq!(fs::read(&q).unwrap(), b"new");
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 3);
    }

    #[test]
    fn secret_debug_hides_the_bytes() {
        let s = Secret::from_bytes([0xab; 32]);
        let shown = format!("{s:?}");
        assert_eq!(shown, "Secret(..)");
    }
}
