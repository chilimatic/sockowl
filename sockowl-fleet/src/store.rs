//! The encrypted event store on fjall (design "Storage").
//!
//! - One fjall keyspace per partition (stream kind). The key is the
//!   stream id (32 bytes) and the `seq` as a big-endian `u64`
//!   ([`Key`], [`KEY_LEN`] bytes), so a prefix scan reads one stream in
//!   order and the next `seq` is the last key plus 1.
//! - The value is deterministic CBOR (checked with the strict decoder on
//!   every write and every read), encrypted on its own with
//!   XChaCha20-Poly1305: a random 192-bit nonce, then the ciphertext and
//!   its tag. The associated data is the partition name (with its length
//!   before it) and the key, so a valid ciphertext cannot be moved to
//!   another key or another partition.
//! - The store key is a subkey of a root key (the hub disk key, later
//!   the host ledger key), derived with BLAKE3 `derive_key` and a fixed
//!   context ([`StoreKey::derive`], for example [`HUB_STORE_CONTEXT`]).
//!   A root key is never used directly; each use has its own context.
//! - Writes go in batches ([`Batch`]); each batch is one atomic fjall
//!   batch with one durable commit (`PersistMode::SyncAll`).
//!
//! A value whose tag does not verify, a key of the wrong length and a
//! value that is not deterministic CBOR are errors of that entry
//! ([`StoreError::is_damage`]): the caller shows a red problem for it.
//!
//! The directory must be owned by this user and closed to the group and
//! others (mode 0700); [`Store::open`] makes it with that mode when it
//! does not exist, and refuses a symlink. fjall's lock file keeps a
//! second process out. Keys, sizes and fjall's own metadata are not
//! encrypted: LUKS under the state directory is still recommended.

use std::fmt;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};
use sockowl_proto::cbor::{self, CborError};
use sockowl_proto::limits::MAX_UPDATE;
use zeroize::Zeroizing;

use crate::keyfile::Secret;

/// The context of the hub store key, derived from the hub disk key.
pub const HUB_STORE_CONTEXT: &str = "sockowl hub store v1";

/// The context of the hub model MAC key (phase 4b), derived from the hub
/// disk key. Never the store key.
pub const HUB_MODEL_MAC_CONTEXT: &str = "sockowl hub model-mac v1";

/// Bytes of a stream id.
pub const STREAM_ID_LEN: usize = 32;

/// Bytes of a key: the stream id and the `seq`.
pub const KEY_LEN: usize = STREAM_ID_LEN + 8;

/// Bytes of the nonce in front of each value.
pub const NONCE_LEN: usize = 24;

/// Bytes of the tag after each value.
pub const TAG_LEN: usize = 16;

/// The largest plain value: one transport update.
pub const MAX_VALUE: usize = MAX_UPDATE;

/// The longest partition name.
pub const MAX_PARTITION_NAME: usize = 32;

/// Background threads of fjall (flush and compaction).
const WORKER_THREADS: usize = 2;

/// A key of the store: a stream and a position in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    pub stream: [u8; STREAM_ID_LEN],
    pub seq: u64,
}

impl Key {
    pub fn new(stream: [u8; STREAM_ID_LEN], seq: u64) -> Key {
        Key { stream, seq }
    }

    /// The stream id, then the `seq` big endian.
    pub fn to_bytes(&self) -> [u8; KEY_LEN] {
        let mut out = [0u8; KEY_LEN];
        out[..STREAM_ID_LEN].copy_from_slice(&self.stream);
        out[STREAM_ID_LEN..].copy_from_slice(&self.seq.to_be_bytes());
        out
    }

    /// A key read from the store: exactly [`KEY_LEN`] bytes.
    pub fn from_bytes(b: &[u8]) -> Option<Key> {
        let b: &[u8; KEY_LEN] = b.try_into().ok()?;
        let (stream, seq) = b.split_at(STREAM_ID_LEN);
        Some(Key {
            stream: stream.try_into().ok()?,
            seq: u64::from_be_bytes(seq.try_into().ok()?),
        })
    }
}

/// The key of one store, derived from a root key. Zeroed on drop.
pub struct StoreKey(Zeroizing<[u8; 32]>);

impl StoreKey {
    /// The subkey of `root` for `context` (BLAKE3 `derive_key`).
    pub fn derive(root: &Secret, context: &str) -> StoreKey {
        StoreKey(Zeroizing::new(blake3::derive_key(context, root.expose())))
    }
}

impl fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreKey(..)")
    }
}

/// Why the store or one of its entries failed.
#[derive(Debug)]
pub enum StoreError {
    /// The directory is not safe: a symlink, not a directory, owned by
    /// another user, or open to the group or others.
    Unsafe {
        path: PathBuf,
        why: String,
    },
    Io(io::Error),
    /// fjall failed (also: another process has the store open).
    Db(fjall::Error),
    /// A partition name that is empty, too long or not `[a-z0-9_]`, or
    /// one that was not opened.
    Partition(String),
    /// A stored key that is not [`KEY_LEN`] bytes.
    BadKey {
        partition: String,
        len: usize,
    },
    /// A stored value whose tag does not verify (changed, moved or of
    /// another key).
    Tag {
        partition: String,
        key: Key,
    },
    /// A value over [`MAX_VALUE`], or a stored one too short to hold a
    /// nonce and a tag (also: a decrypted value of a wrong length for
    /// its use). `key` names the entry, so the caller can mark its stream.
    Size {
        partition: String,
        key: Key,
        len: usize,
    },
    /// A value that is not deterministic CBOR.
    Cbor {
        partition: String,
        key: Key,
        err: CborError,
    },
    /// The random source failed.
    Random,
}

impl StoreError {
    /// True for an error of one stored entry (a red problem for that
    /// stream), false for an error of the whole store.
    pub fn is_damage(&self) -> bool {
        matches!(
            self,
            StoreError::BadKey { .. }
                | StoreError::Tag { .. }
                | StoreError::Size { .. }
                | StoreError::Cbor { .. }
        )
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Unsafe { path, why } => write!(f, "store {}: {why}", path.display()),
            StoreError::Io(e) => write!(f, "store: {e}"),
            StoreError::Db(e) => write!(f, "store: {e}"),
            StoreError::Partition(p) => write!(f, "store: bad partition {p:?}"),
            StoreError::BadKey { partition, len } => {
                write!(f, "store {partition}: key of {len} bytes, not {KEY_LEN}")
            }
            StoreError::Tag { partition, key } => write!(
                f,
                "store {partition}: value of {} seq {} fails its tag",
                cbor::hex(&key.stream),
                key.seq
            ),
            StoreError::Size {
                partition,
                key,
                len,
            } => write!(
                f,
                "store {partition}: value of {} seq {} has {len} bytes",
                cbor::hex(&key.stream),
                key.seq
            ),
            StoreError::Cbor {
                partition,
                key,
                err,
            } => write!(
                f,
                "store {partition}: value of {} seq {}: {err}",
                cbor::hex(&key.stream),
                key.seq
            ),
            StoreError::Random => f.write_str("store: no random bytes"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}

impl From<fjall::Error> for StoreError {
    fn from(e: fjall::Error) -> Self {
        StoreError::Db(e)
    }
}

/// One entry of a scan: its key and the plain value, or the error of
/// that entry.
pub type Entry = Result<(Key, Zeroizing<Vec<u8>>), StoreError>;

/// An open store. See the module documentation.
pub struct Store {
    db: Database,
    parts: Vec<(&'static str, Keyspace)>,
    cipher: XChaCha20Poly1305,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<_> = self.parts.iter().map(|(n, _)| *n).collect();
        f.debug_struct("Store")
            .field("partitions", &names)
            .finish_non_exhaustive()
    }
}

fn valid_name(name: &str) -> bool {
    (1..=MAX_PARTITION_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Makes `dir` with mode 0700 if it does not exist, then checks it: a
/// directory (not a symlink), owned by this user, no access for the group
/// or others.
fn check_dir(dir: &Path) -> Result<(), StoreError> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let unsafe_dir = |why: String| StoreError::Unsafe {
        path: dir.to_path_buf(),
        why,
    };
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() {
        return Err(unsafe_dir("a symlink".into()));
    }
    if !meta.is_dir() {
        return Err(unsafe_dir("not a directory".into()));
    }
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(unsafe_dir(format!(
            "owned by uid {}, not {euid}",
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(unsafe_dir(format!(
            "mode {mode:04o}: group or others have access"
        )));
    }
    Ok(())
}

impl Store {
    /// Opens the store in `dir` (made with mode 0700 if it does not
    /// exist) with the given partitions. Error [`StoreError::Db`] if
    /// another process has it open.
    pub fn open(
        dir: &Path,
        key: StoreKey,
        partitions: &[&'static str],
    ) -> Result<Store, StoreError> {
        if let Some(bad) = partitions.iter().find(|p| !valid_name(p)) {
            return Err(StoreError::Partition((*bad).into()));
        }
        check_dir(dir)?;
        let db = Database::builder(dir)
            .worker_threads(WORKER_THREADS)
            .open()?;
        let mut parts = Vec::with_capacity(partitions.len());
        for &name in partitions {
            if parts.iter().any(|(n, _)| *n == name) {
                return Err(StoreError::Partition(name.into()));
            }
            parts.push((name, db.keyspace(name, KeyspaceCreateOptions::default)?));
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&key.0[..])
            .map_err(|_| StoreError::Partition("key".into()))?;
        Ok(Store { db, parts, cipher })
    }

    fn part(&self, name: &str) -> Result<&Keyspace, StoreError> {
        self.parts
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, k)| k)
            .ok_or_else(|| StoreError::Partition(name.into()))
    }

    /// The associated data of a value: the partition name with its length
    /// before it, then the key.
    fn aad(partition: &str, key: &[u8; KEY_LEN]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(1 + partition.len() + KEY_LEN);
        // valid_name keeps the name under 256 bytes.
        aad.push(partition.len() as u8);
        aad.extend_from_slice(partition.as_bytes());
        aad.extend_from_slice(key);
        aad
    }

    fn seal(&self, partition: &str, key: &Key, plain: &[u8]) -> Result<Vec<u8>, StoreError> {
        if plain.len() > MAX_VALUE {
            return Err(StoreError::Size {
                partition: partition.into(),
                key: *key,
                len: plain.len(),
            });
        }
        cbor::check(plain).map_err(|err| StoreError::Cbor {
            partition: partition.into(),
            key: *key,
            err,
        })?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| StoreError::Random)?;
        let mut buf = Zeroizing::new(plain.to_vec());
        let tag = self
            .cipher
            .encrypt_inout_detached(
                &XNonce::from(nonce),
                &Store::aad(partition, &key.to_bytes()),
                (&mut buf[..]).into(),
            )
            .map_err(|_| StoreError::Size {
                partition: partition.into(),
                key: *key,
                len: plain.len(),
            })?;
        let mut out = Vec::with_capacity(NONCE_LEN + buf.len() + TAG_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buf);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn open_value(
        &self,
        partition: &str,
        raw_key: &[u8],
        sealed: &[u8],
    ) -> Result<(Key, Zeroizing<Vec<u8>>), StoreError> {
        let key = Key::from_bytes(raw_key).ok_or_else(|| StoreError::BadKey {
            partition: partition.into(),
            len: raw_key.len(),
        })?;
        let size = || StoreError::Size {
            partition: partition.into(),
            key,
            len: sealed.len(),
        };
        if sealed.len() < NONCE_LEN + TAG_LEN || sealed.len() > NONCE_LEN + MAX_VALUE + TAG_LEN {
            return Err(size());
        }
        let (nonce, rest) = sealed.split_at(NONCE_LEN);
        let (body, tag) = rest.split_at(rest.len() - TAG_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| size())?;
        let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| size())?;
        let mut buf = Zeroizing::new(body.to_vec());
        self.cipher
            .decrypt_inout_detached(
                &XNonce::from(nonce),
                &Store::aad(partition, &key.to_bytes()),
                (&mut buf[..]).into(),
                &Tag::from(tag),
            )
            .map_err(|_| StoreError::Tag {
                partition: partition.into(),
                key,
            })?;
        cbor::check(&buf).map_err(|err| StoreError::Cbor {
            partition: partition.into(),
            key,
            err,
        })?;
        Ok((key, buf))
    }

    /// The plain value at `key`, if any.
    pub fn get(
        &self,
        partition: &str,
        key: &Key,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let ks = self.part(partition)?;
        let raw = key.to_bytes();
        match ks.get(raw)? {
            None => Ok(None),
            Some(v) => self.open_value(partition, &raw, &v).map(|(_, v)| Some(v)),
        }
    }

    /// At most `limit` entries of a partition in key order, of one stream
    /// or of all. An entry that fails ([`StoreError::is_damage`]) is
    /// returned as its error; the scan goes on. An I/O error ends it.
    pub fn scan(
        &self,
        partition: &str,
        stream: Option<&[u8; STREAM_ID_LEN]>,
        limit: usize,
    ) -> Result<Vec<Entry>, StoreError> {
        let ks = self.part(partition)?;
        let iter = match stream {
            Some(s) => ks.prefix(s),
            None => ks.iter(),
        };
        let mut out = Vec::new();
        for g in iter.take(limit) {
            let (k, v) = g.into_inner()?;
            out.push(self.open_value(partition, &k, &v));
        }
        Ok(out)
    }

    /// The entry with the highest `seq` of `stream`, if any.
    pub fn last(
        &self,
        partition: &str,
        stream: &[u8; STREAM_ID_LEN],
    ) -> Result<Option<Entry>, StoreError> {
        let ks = self.part(partition)?;
        match ks.prefix(stream).next_back() {
            None => Ok(None),
            Some(g) => {
                let (k, v) = g.into_inner()?;
                Ok(Some(self.open_value(partition, &k, &v)))
            }
        }
    }

    /// A new batch of writes.
    pub fn batch(&self) -> Batch<'_> {
        Batch {
            store: self,
            inner: self.db.batch().durability(Some(PersistMode::SyncAll)),
        }
    }

    /// Bytes of the store on disk.
    pub fn disk_space(&self) -> u64 {
        self.db.disk_space().unwrap_or(0)
    }

    /// Writes `raw` at the raw key `key` as it is, without encryption or
    /// checks. Only for tests of damaged stores.
    #[doc(hidden)]
    pub fn insert_raw_for_tests(
        &self,
        partition: &str,
        key: &[u8],
        raw: &[u8],
    ) -> Result<(), StoreError> {
        let ks = self.part(partition)?;
        let mut b = self.db.batch().durability(Some(PersistMode::SyncAll));
        b.insert(ks, key, raw);
        Ok(b.commit()?)
    }

    /// Flips one bit of the stored value at `key` (byte `at`, counted
    /// from the end if it is past it). Only for tests of damaged stores.
    #[doc(hidden)]
    pub fn flip_for_tests(&self, partition: &str, key: &Key, at: usize) -> Result<(), StoreError> {
        let ks = self.part(partition)?;
        let raw = key.to_bytes();
        let Some(v) = ks.get(raw)? else {
            return Ok(());
        };
        let mut v = v.to_vec();
        if v.is_empty() {
            return Ok(());
        }
        let i = at.min(v.len() - 1);
        v[i] ^= 1;
        self.insert_raw_for_tests(partition, &raw, &v)
    }
}

/// Writes that are committed together, with one `fsync` of the journal.
pub struct Batch<'a> {
    store: &'a Store,
    inner: fjall::OwnedWriteBatch,
}

impl Batch<'_> {
    /// Puts the plain value `plain` (deterministic CBOR, at most
    /// [`MAX_VALUE`] bytes) at `key`, encrypted.
    pub fn put(&mut self, partition: &str, key: &Key, plain: &[u8]) -> Result<(), StoreError> {
        let ks = self.store.part(partition)?;
        let sealed = self.store.seal(partition, key, plain)?;
        self.inner.insert(ks, key.to_bytes(), sealed);
        Ok(())
    }

    /// Removes the value at `key`.
    pub fn remove(&mut self, partition: &str, key: &Key) -> Result<(), StoreError> {
        let ks = self.store.part(partition)?;
        self.inner.remove(ks, key.to_bytes());
        Ok(())
    }

    /// Writes the batch: all or nothing, durable when this returns `Ok`.
    pub fn commit(self) -> Result<(), StoreError> {
        Ok(self.inner.commit()?)
    }
}

#[cfg(test)]
mod tests;
