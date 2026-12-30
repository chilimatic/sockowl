//! The fleet state that `sockowld` keeps on a host: the pinned fleet and
//! the manifest chain it verified itself.
//!
//! - The pin: `/etc/sockowl/fleet/fleet.pin`, the fleet fingerprint as 64
//!   lowercase hex digits. Without this file the host is in no fleet and
//!   `sockowld` behaves as before. In phase 1 the admin writes it from the
//!   output of `sockowl fleet init`; `fleet join` (phase 1b) will.
//! - The genesis: `/var/lib/sockowl/fleet/head.manifest` (directory root
//!   0700, file 0600), a genesis file. `sockowld` writes it only after the
//!   signature, the rules of the manifest and the pinned fleet check.
//! - A first genesis can come from `/etc/sockowl/fleet/genesis.manifest`,
//!   which the admin copies there, or from the relay (`DeliverManifest`).
//! - The versions after the genesis ([`crate::chain`]): one file per
//!   version in `/var/lib/sockowl/fleet/chain/` (0700), named by its `seq`
//!   (20 digits), 0600, the event bytes as received. A version is stored
//!   only after it checked against the head, and before it becomes the
//!   head; so the head does not go back over a restart. (If a stored file
//!   is lost or damaged, the chain stops at the last good one and the
//!   versions after it come again from the hub; another version at that
//!   `seq` still needs the controllers' signatures.)
//! - The relay delivers a genesis file or a segment of versions
//!   ([`SegmentV1`]). A version after a gap waits in memory (at most
//!   [`MAX_PENDING`] versions, [`MAX_CANDIDATES`] per `seq`, and
//!   [`MAX_PENDING_BYTES`]) until the gap is filled; nothing after a gap is
//!   applied before it. A kept version that does not check when its turn
//!   comes is dropped, and the other kept ones for its `seq` are tried.
//!   For a full `seq`, a new version whose `prev` fits nothing kept (nor
//!   the head) is dropped, and a fitting one replaces the first one that does
//!   not fit, else the oldest. This bounds memory; a relay or hub that
//!   sends many fitting fakes can still push the real one out, as it can
//!   withhold it anyway (it comes again after a reconnect).
//! - A version whose time is more than [`MAX_FUTURE_MS`] ahead of this
//!   clock is not applied yet (it would hold the chain to that time: the
//!   times of versions only grow). It is kept and tried again by
//!   [`HostFleet::retry`] and with each delivery, so it applies once this
//!   clock reaches it (the hub clock was ahead, or this clock is behind).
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

use std::collections::BTreeMap;

use sockowl_proto::cbor::Signed;
use sockowl_proto::hello::SUPPORTED;
use sockowl_proto::limits::MAX_MANIFEST;
use sockowl_proto::local::{Bytes, VerifiedHeadV1};
use sockowl_proto::{Event, Hash};

pub use crate::chain::MAX_FUTURE_MS;
use crate::chain::{Chain, ChainError, SegmentV1, VERSION_TYPE};
use crate::keyfile::{self, Replace};
use crate::keys::{self, HUB_NOISE_KEY, SYSTEM_DIR};
use crate::manifest::{Genesis, GenesisFileV1, ManifestError, UnpinnedGenesis};

/// The file with the pinned fleet fingerprint, in [`SYSTEM_DIR`].
pub const PIN_FILE: &str = "fleet.pin";

/// A genesis file the admin put in [`SYSTEM_DIR`] as the first head.
pub const SEED_FILE: &str = crate::init::GENESIS_FILE;

/// The state directory of the fleet on a host. Root only (0700).
pub const STATE_DIR: &str = "/var/lib/sockowl/fleet";

/// The verified genesis, in [`STATE_DIR`]. (The name is from phase 1,
/// when the genesis was the head.)
pub const HEAD_FILE: &str = "head.manifest";

/// The directory of the versions after the genesis, in [`STATE_DIR`].
pub const CHAIN_DIR: &str = "chain";

/// Versions after a gap kept in memory, and their bytes at most.
pub const MAX_PENDING: usize = 64;
pub const MAX_PENDING_BYTES: usize = 4 * MAX_MANIFEST;

/// Different versions kept for one `seq` after a gap. A later one
/// replaces the oldest, so junk cannot hold the place of the real one.
pub const MAX_CANDIDATES: usize = 4;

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
    /// A version of the chain was refused.
    Chain(ChainError),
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
            HostError::Chain(e) => e.fmt(f),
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

impl From<ChainError> for HostError {
    fn from(e: ChainError) -> Self {
        HostError::Chain(e)
    }
}

/// What a delivery did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivered {
    /// Nothing new: the head has it already.
    Unchanged,
    /// A new head, stored. `refused`: a later version of the same
    /// delivery that was refused, with the reason.
    NewHead { refused: Option<String> },
    /// Versions after a gap wait; the head needs version `need` first.
    Gap { need: u64 },
}

/// The fleet of this host: the pinned fingerprint and the verified chain.
#[derive(Debug)]
pub struct HostFleet {
    paths: HostPaths,
    pin: Hash,
    chain: Option<Chain>,
    /// Versions after a gap, by `seq` (up to [`MAX_CANDIDATES`] each),
    /// their count and their bytes.
    pending: BTreeMap<u64, Vec<Event>>,
    pending_count: usize,
    pending_bytes: usize,
    /// Why the last kept version was dropped, for the delivery reply.
    dropped: Option<HostError>,
    /// This clock, ms since the Unix epoch (a fixed one in tests).
    clock: fn() -> u64,
    /// The version this build cannot read: the chain stops there.
    stuck: Option<String>,
    hub_machine: bool,
}

impl HostFleet {
    /// Reads the pin, the genesis and the stored versions. `Ok(None)`:
    /// there is no pin file, so this host is in no fleet. A stored
    /// genesis or a seed that does not check is skipped with a message;
    /// the host then waits for the relay. The stored versions are applied
    /// in order up to the first that is missing or does not check (a
    /// message).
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
            chain: None,
            pending: BTreeMap::new(),
            pending_count: 0,
            pending_bytes: 0,
            dropped: None,
            clock: wall_ms,
            stuck: None,
            hub_machine,
        };
        let mut notes = Vec::new();
        let stored = fleet.paths.state.join(HEAD_FILE);
        let seed = fleet.paths.config.join(SEED_FILE);
        for (path, store) in [(stored, false), (seed, true)] {
            if fleet.chain.is_some() {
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
                    // A verified seed is the genesis even when it cannot be
                    // stored: the next start reads the seed again.
                    if store && let Err(e) = fleet.store_genesis(&g) {
                        notes.push(format!("fleet: head not stored: {e}"));
                    }
                    fleet.chain = Some(Chain::new(g)?);
                }
                Err(e) => notes.push(format!("fleet: skipped {}: {e}", path.display())),
            }
        }
        match &mut fleet.chain {
            None => notes.push("fleet: no verified manifest yet; waiting for the relay".into()),
            Some(chain) => {
                if let Some(n) = load_versions(&fleet.paths.state, chain) {
                    notes.push(n);
                }
            }
        }
        notes.extend(fleet.outdated());
        Ok(Some((fleet, notes)))
    }

    /// The pinned fleet fingerprint.
    pub fn pin(&self) -> Hash {
        self.pin
    }

    /// Checks a genesis file and pins it; stores nothing.
    fn check(&self, bytes: &[u8]) -> Result<Genesis, HostError> {
        if bytes.len() > MAX_MANIFEST {
            return Err(HostError::TooLarge(bytes.len()));
        }
        Ok(UnpinnedGenesis::from_file(bytes)?.pin(&self.pin)?)
    }

    /// Manifest data from the relay or the seed: a genesis file or a
    /// segment of versions. Each part is checked (signatures, the rules,
    /// the pinned fleet, the head it extends) and stored before it becomes
    /// the head; data that does not check changes nothing. A segment is
    /// applied in order up to its first refused version.
    pub fn deliver(&mut self, bytes: &[u8]) -> Result<Delivered, HostError> {
        if bytes.len() > MAX_MANIFEST {
            return Err(HostError::TooLarge(bytes.len()));
        }
        let before = self.chain.as_ref().map(|c| (c.seq(), c.head()));
        // Kept versions whose time has come.
        self.drain();
        let refused = if Signed::<GenesisFileV1>::decode(bytes.to_vec()).is_ok() {
            let g = self.check(bytes)?;
            if self.chain.is_none() {
                self.store_genesis(&g)?;
                self.chain = Some(Chain::new(g)?);
                self.drain();
                None
            } else {
                // The genesis is pinned: the same bytes as the one held.
                None
            }
        } else {
            let mut refused = None;
            for ev in SegmentV1::decode(bytes)? {
                if refused.is_some() {
                    // After a refused version: kept, in case it comes
                    // again (or its time comes).
                    self.keep(ev);
                } else if let Err(e) = self.offer(ev) {
                    refused = Some(e);
                }
            }
            refused
        };
        let refused = refused.or(self.dropped.take());
        let after = self.chain.as_ref().map(|c| (c.seq(), c.head()));
        if after != before {
            return Ok(Delivered::NewHead {
                refused: refused.map(|e| e.to_string()),
            });
        }
        if let Some(e) = refused {
            return Err(e);
        }
        match (&self.chain, self.pending.is_empty()) {
            (Some(c), false) => Ok(Delivered::Gap { need: c.seq() + 1 }),
            (None, false) => Ok(Delivered::Gap { need: 0 }),
            _ => Ok(Delivered::Unchanged),
        }
    }

    /// One version of a delivery: applied if it is the next one, kept if
    /// it comes after a gap, dropped if the chain has it.
    fn offer(&mut self, ev: Event) -> Result<(), HostError> {
        let Some(chain) = &self.chain else {
            self.keep(ev);
            return Ok(());
        };
        let seq = ev.envelope().seq;
        if seq <= chain.seq() {
            if chain.hash_at(seq) == Some(ev.hash()) {
                return Ok(());
            }
            return Err(ChainError::Conflict { seq }.into());
        }
        if seq > chain.seq() + 1 {
            self.keep(ev);
            return Ok(());
        }
        if let Some(e) = self.ahead(&ev) {
            // Its time may come: kept, tried again later.
            self.keep(ev);
            return Err(e);
        }
        self.append(&ev)?;
        self.drain();
        Ok(())
    }

    /// Why `ev` is not applied yet: its time is more than [`MAX_FUTURE_MS`]
    /// ahead of this clock.
    fn ahead(&self, ev: &Event) -> Option<HostError> {
        let now = (self.clock)();
        let at = ev.envelope().issued_at;
        (at > now.saturating_add(MAX_FUTURE_MS)).then(|| {
            ChainError::Invalid {
                seq: ev.envelope().seq,
                why: format!(
                    "its time is {} s ahead of this clock (the hub clock is ahead, or this one is behind); kept, tried again later",
                    (at - now) / 1000
                ),
            }
            .into()
        })
    }

    /// Tries the kept versions again (for versions whose time was ahead of
    /// this clock). Returns the new head if one was applied, with the
    /// reason of a refused kept version.
    pub fn retry(&mut self) -> Option<Delivered> {
        let before = self.chain.as_ref().map(|c| (c.seq(), c.head()));
        self.drain();
        let after = self.chain.as_ref().map(|c| (c.seq(), c.head()));
        let refused = self.dropped.take().map(|e| e.to_string());
        (after != before).then_some(Delivered::NewHead { refused })
    }

    /// Keeps a version after a gap, within the bounds. Only an event that
    /// can be a version is kept; a different one for a `seq` that has
    /// [`MAX_CANDIDATES`] replaces the oldest. Over the bounds the highest
    /// `seq` goes first.
    fn keep(&mut self, ev: Event) {
        let e = ev.envelope();
        if e.stream != sockowl_proto::StreamId::Manifest
            || e.kind != VERSION_TYPE
            || e.sig.is_some()
        {
            return;
        }
        // Whether the `prev` of a version at `seq` can fit: the head's for
        // the next one, the hash of a kept version before it, or anything
        // when nothing before it is known yet.
        let parent_ok = |pending: &BTreeMap<u64, Vec<Event>>, x: &Event| {
            let e = x.envelope();
            if let Some(c) = self.chain.as_ref().filter(|c| e.seq == c.seq() + 1) {
                return e.prev == if e.seq == 1 { Hash::ZERO } else { c.head() };
            }
            pending
                .get(&e.seq.wrapping_sub(1))
                .is_none_or(|l| l.iter().any(|p| p.hash() == e.prev))
        };
        let list = self.pending.get(&e.seq).map_or(&[][..], |l| &l[..]);
        if list.iter().any(|x| x.hash() == ev.hash()) {
            return;
        }
        if list.len() >= MAX_CANDIDATES {
            if !parent_ok(&self.pending, &ev) {
                return;
            }
            let at = list
                .iter()
                .position(|x| !parent_ok(&self.pending, x))
                .unwrap_or(0);
            if let Some(old) = self.pending.get_mut(&e.seq).map(|l| l.remove(at)) {
                self.pending_count -= 1;
                self.pending_bytes -= old.raw().len();
            }
        }
        let list = self.pending.entry(e.seq).or_default();
        self.pending_count += 1;
        self.pending_bytes += ev.raw().len();
        list.push(ev);
        while self.pending_count > MAX_PENDING || self.pending_bytes > MAX_PENDING_BYTES {
            let Some(mut last) = self.pending.last_entry() else {
                break;
            };
            if let Some(x) = last.get_mut().pop() {
                self.pending_count -= 1;
                self.pending_bytes -= x.raw().len();
            }
            if last.get().is_empty() {
                last.remove();
            }
        }
    }

    /// Applies the kept versions that now follow the head. For each `seq`
    /// the kept versions are tried in turn; the ones that do not check
    /// are dropped (the last reason is kept for the reply), so they never
    /// stop the delivery that filled the gap.
    fn drain(&mut self) {
        loop {
            let Some(head) = self.chain.as_ref().map(Chain::seq) else {
                return;
            };
            let Some(entry) = self.pending.first_entry() else {
                return;
            };
            let seq = *entry.key();
            if seq > head + 1 {
                return;
            }
            let list = entry.remove();
            self.pending_count -= list.len();
            self.pending_bytes -= list.iter().map(|e| e.raw().len()).sum::<usize>();
            if seq <= head {
                // Old ones; one with another hash is a conflict.
                if list
                    .iter()
                    .any(|e| self.chain.as_ref().and_then(|c| c.hash_at(seq)) != Some(e.hash()))
                {
                    self.dropped = Some(ChainError::Conflict { seq }.into());
                }
                continue;
            }
            let mut later = Vec::new();
            let mut applied = false;
            for ev in list {
                if self.ahead(&ev).is_some() {
                    later.push(ev);
                    continue;
                }
                match self.append(&ev) {
                    Ok(()) => {
                        applied = true;
                        break;
                    }
                    Err(e) => self.dropped = Some(e),
                }
            }
            if !applied && !later.is_empty() {
                // Their time has not come: kept, and nothing after them.
                for ev in later {
                    self.keep(ev);
                }
                return;
            }
        }
    }

    /// Checks the next version, stores it, then makes it the head. A
    /// version this build cannot read stops the chain there.
    fn append(&mut self, ev: &Event) -> Result<(), HostError> {
        let Some(chain) = &mut self.chain else {
            return Ok(());
        };
        let p = match chain.prepare(ev) {
            Ok(p) => p,
            Err(e) => {
                if let ChainError::Undecodable { .. } = &e {
                    // Its signatures cannot be checked before it is read:
                    // the hub says this comes next, nothing more.
                    self.stuck = Some(format!(
                        "{e} (not verified: its signatures are not checked)"
                    ));
                }
                return Err(e.into());
            }
        };
        let dir = self.paths.state.join(CHAIN_DIR);
        let new_dir = !dir.exists();
        keys::make_dir(&self.paths.state)
            .and_then(|()| keys::make_dir(&dir))
            .map_err(|e| HostError::Unsafe {
                path: dir.clone(),
                why: e.to_string(),
            })?;
        if new_dir {
            // The entry of the new directory is durable before a version
            // in it counts as stored.
            fs::File::open(&self.paths.state)
                .and_then(|d| d.sync_all())
                .map_err(|err| HostError::Io {
                    path: self.paths.state.clone(),
                    err,
                })?;
        }
        let path = dir.join(version_file(p.seq()));
        keyfile::write_file(&path, ev.raw(), 0o600, Replace::Yes).map_err(|e| HostError::Io {
            path,
            err: io::Error::other(e.to_string()),
        })?;
        chain.commit(p)?;
        self.stuck = None;
        Ok(())
    }

    /// Writes a verified genesis as the stored one.
    fn store_genesis(&self, g: &Genesis) -> Result<(), HostError> {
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

    /// The verified chain; None before the first verified genesis.
    pub fn chain(&self) -> Option<&Chain> {
        self.chain.as_ref()
    }

    /// Why the chain stops at a version this build cannot read.
    pub fn stuck(&self) -> Option<&str> {
        self.stuck.as_deref()
    }

    /// Messages for each type this build writes below the floor of the
    /// head: it is outdated and read-only for that type.
    pub fn outdated(&self) -> Vec<String> {
        let Some(c) = &self.chain else {
            return Vec::new();
        };
        c.state()
            .outdated(
                SUPPORTED
                    .iter()
                    .map(|s| (s.name, s.highest))
                    .chain(sockowl_proto::ledger::SUPPORTED),
            )
            .into_iter()
            .map(|(t, floor, have)| {
                format!(
                    "fleet: this build is outdated for {} (floor v{floor}, it writes v{have}): read-only for that type until it is updated",
                    t.as_str()
                )
            })
            .collect()
    }

    /// The member name of the host whose host key is `key`, in the
    /// verified head: only a host member that is not removed. None before
    /// the first verified manifest.
    pub fn host_named(&self, key: &[u8; 32]) -> Option<sockowl_proto::event::ActorId> {
        let c = self.chain.as_ref()?;
        c.state()
            .members()
            .find(|e| {
                !e.is_removed()
                    && e.member().kind == crate::manifest::MemberKind::Host
                    && e.member().host_key.is_some_and(|k| &k.0 == key)
            })
            .map(|e| e.member().name.clone())
    }

    /// The paths of this host's fleet files.
    pub fn paths(&self) -> &HostPaths {
        &self.paths
    }

    /// The verified head, as the relay reads it. None before the first
    /// verified manifest.
    pub fn verified_head(&self) -> Option<VerifiedHeadV1> {
        let c = self.chain.as_ref()?;
        let hub = c.state().hub()?;
        Some(VerifiedHeadV1 {
            fleet: self.pin,
            head: c.head(),
            rev: c.seq(),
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
        if self.hub_machine && self.chain.is_some() {
            vec![FLEET_PORT]
        } else {
            Vec::new()
        }
    }
}

/// This clock, ms since the Unix epoch.
fn wall_ms() -> u64 {
    crate::clock::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The file name of version `seq` in [`CHAIN_DIR`].
pub fn version_file(seq: u64) -> String {
    format!("{seq:020}.version")
}

/// Applies the stored versions after the head of `chain` in order; a
/// message if one is there but cannot be read or does not check.
fn load_versions(state: &Path, chain: &mut Chain) -> Option<String> {
    let dir = state.join(CHAIN_DIR);
    loop {
        let path = dir.join(version_file(chain.seq() + 1));
        let bytes = match read_own(&path, MAX_MANIFEST) {
            Ok(b) => b,
            // No chain directory (or no state directory) yet: nothing stored.
            Err(HostError::Io { err, .. })
                if err.kind() == io::ErrorKind::NotFound
                    || err.raw_os_error() == Some(libc::ENOTDIR) =>
            {
                return None;
            }
            Err(e) => {
                return Some(format!(
                    "fleet: stored chain stops at {}: {e}",
                    path.display()
                ));
            }
        };
        let r = Event::decode(bytes)
            .map_err(ChainError::from)
            .and_then(|ev| chain.apply(&ev));
        if let Err(e) = r {
            return Some(format!(
                "fleet: stored chain stops at {}: {e}",
                path.display()
            ));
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
pub fn read_own(path: &Path, max: usize) -> Result<Vec<u8>, HostError> {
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
    use crate::chain::tests::chain3;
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
        assert_eq!(
            fleet.deliver(&file).unwrap(),
            Delivered::NewHead { refused: None }
        );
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

    fn loaded(p: &HostPaths) -> HostFleet {
        HostFleet::load(p.clone()).unwrap().unwrap().0
    }

    fn segment(evs: &[Event]) -> Vec<u8> {
        SegmentV1::encode(evs.iter().map(|e| e.raw())).unwrap()
    }

    #[test]
    fn a_segment_becomes_the_stored_head() {
        let t = TempDir::new("host-chain");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (c, evs) = chain3();
        let mut fleet = loaded(&p);
        assert_eq!(
            fleet.deliver(&segment(&evs)).unwrap(),
            Delivered::NewHead { refused: None }
        );
        let head = fleet.verified_head().unwrap();
        assert_eq!((head.head, head.rev), (c.head(), 3));
        // The hub moved in version 2: the guard entries follow.
        assert_eq!(
            fleet.hub_addrs(),
            ["198.51.100.7".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(mode(&p.state.join(CHAIN_DIR)), 0o700);
        assert_eq!(mode(&p.state.join(CHAIN_DIR).join(version_file(1))), 0o600);
        // The same again, or a part of it: nothing new.
        assert_eq!(fleet.deliver(&segment(&evs)).unwrap(), Delivered::Unchanged);
        assert_eq!(
            fleet.deliver(&segment(&evs[1..2])).unwrap(),
            Delivered::Unchanged
        );
        assert_eq!(
            fleet.deliver(&g.to_file().unwrap()).unwrap(),
            Delivered::Unchanged
        );
        // A restart reads the stored chain.
        let again = loaded(&p);
        assert_eq!(again.verified_head(), Some(head));
    }

    #[test]
    fn a_gap_is_filled_before_anything_is_applied() {
        let t = TempDir::new("host-gap");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        let (c, evs) = chain3();
        let mut fleet = loaded(&p);
        // Versions before the genesis: kept.
        assert_eq!(
            fleet.deliver(&segment(&evs[2..])).unwrap(),
            Delivered::Gap { need: 0 }
        );
        assert!(fleet.verified_head().is_none());
        assert_eq!(
            fleet.deliver(&g.to_file().unwrap()).unwrap(),
            Delivered::NewHead { refused: None }
        );
        assert_eq!(fleet.verified_head().unwrap().rev, 0, "v3 waits for v1, v2");
        assert!(!p.state.join(CHAIN_DIR).join(version_file(3)).exists());
        assert_eq!(
            fleet.deliver(&segment(&evs[1..2])).unwrap(),
            Delivered::Gap { need: 1 }
        );
        assert_eq!(fleet.verified_head().unwrap().rev, 0);
        // Version 1 fills the gap: 1, 2 and 3 apply in order.
        assert_eq!(
            fleet.deliver(&segment(&evs[..1])).unwrap(),
            Delivered::NewHead { refused: None }
        );
        assert_eq!(fleet.verified_head().unwrap().head, c.head());
    }

    #[test]
    fn rollback_and_another_chain_are_refused() {
        let t = TempDir::new("host-rollback");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (c, evs) = chain3();
        let mut fleet = loaded(&p);
        fleet.deliver(&segment(&evs)).unwrap();
        // Another version 2 on our version 1.
        let mut short = Chain::new(genesis()).unwrap();
        short.apply(&evs[0]).unwrap();
        let ch = crate::chain::tests::change(
            &short,
            77,
            &["web7"],
            vec![crate::chain::Diff::MemberAdded(
                crate::chain::MemberAddedV1 {
                    member: crate::chain::tests::host("web7", 0x40),
                },
            )],
        );
        let alt = crate::chain::tests::version(&short, &ch).unwrap();
        assert!(matches!(
            fleet.deliver(&segment(&[alt])),
            Err(HostError::Chain(ChainError::Conflict { seq: 2 }))
        ));
        assert_eq!(fleet.verified_head().unwrap().head, c.head());
        // A stored version file that was changed stops the chain there at
        // the next start; nothing after it is applied.
        let f = p.state.join(CHAIN_DIR).join(version_file(2));
        let mut b = fs::read(&f).unwrap();
        let n = b.len();
        b[n - 70] ^= 1;
        fs::write(&f, b).unwrap();
        let (again, notes) = HostFleet::load(p).unwrap().unwrap();
        assert_eq!(again.verified_head().unwrap().rev, 1);
        assert!(
            notes.iter().any(|n| n.contains("stored chain stops")),
            "{notes:?}"
        );
    }

    #[test]
    fn a_partly_refused_segment_keeps_its_good_versions() {
        let t = TempDir::new("host-partial");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (_, evs) = chain3();
        let mut env = evs[2].envelope().clone();
        env.causation = Some(Hash([5; 32]));
        let bad = Event::encode(env).unwrap();
        let mut fleet = loaded(&p);
        match fleet
            .deliver(&segment(&[evs[0].clone(), evs[1].clone(), bad]))
            .unwrap()
        {
            Delivered::NewHead { refused: Some(why) } => assert!(why.contains("v3"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(fleet.verified_head().unwrap().rev, 2);
        assert!(!p.state.join(CHAIN_DIR).join(version_file(3)).exists());
    }

    #[test]
    fn a_version_this_build_cannot_read_stops_the_chain() {
        let t = TempDir::new("host-stuck");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (_, evs) = chain3();
        let mut env = evs[0].envelope().clone();
        env.version = 2;
        let newer = Event::encode(env).unwrap();
        let mut fleet = loaded(&p);
        assert!(matches!(
            fleet.deliver(&segment(&[newer])),
            Err(HostError::Chain(ChainError::Undecodable { seq: 1, .. }))
        ));
        let stuck = fleet.stuck().unwrap();
        assert!(stuck.contains("cannot read manifest v1"), "{stuck}");
        assert!(stuck.contains("not verified"), "{stuck}");
        assert_eq!(fleet.verified_head().unwrap().rev, 0);
        // The real version 1 (a fixed build) moves on.
        fleet.deliver(&segment(&evs[..1])).unwrap();
        assert!(fleet.stuck().is_none());
    }

    #[test]
    fn the_pending_versions_are_bounded() {
        let t = TempDir::new("host-pending");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        let mut fleet = loaded(&p);
        let (_, evs) = chain3();
        for seq in 2..(MAX_PENDING as u64 + 20) {
            let mut env = evs[2].envelope().clone();
            env.seq = seq;
            fleet
                .deliver(&segment(&[Event::encode(env).unwrap()]))
                .unwrap();
        }
        assert_eq!(fleet.pending_count, MAX_PENDING);
        assert_eq!(*fleet.pending.keys().next().unwrap(), 2, "the lowest stay");
        assert!(fleet.pending_bytes <= MAX_PENDING_BYTES);
    }

    #[test]
    fn a_bad_kept_version_does_not_hold_its_place() {
        let t = TempDir::new("host-gap-junk");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (c, evs) = chain3();
        let mut fleet = loaded(&p);
        // More bad versions 3 than a seq keeps, then the real one: it
        // replaces the oldest.
        for n in 0..=MAX_CANDIDATES as u8 {
            let mut env = evs[2].envelope().clone();
            env.causation = Some(Hash([n + 5; 32]));
            let bad = Event::encode(env).unwrap();
            assert_eq!(
                fleet.deliver(&segment(&[bad])).unwrap(),
                Delivered::Gap { need: 1 }
            );
        }
        fleet.deliver(&segment(&evs[2..])).unwrap();
        assert_eq!(fleet.pending[&3].len(), MAX_CANDIDATES);
        assert_eq!(fleet.pending_count, MAX_CANDIDATES);
        // An event of another stream is not kept.
        let mut env = evs[2].envelope().clone();
        env.stream = sockowl_proto::StreamId::Ledger(crate::chain::tests::id("web1"));
        env.seq = 9;
        fleet
            .deliver(&segment(&[Event::encode(env).unwrap()]))
            .unwrap();
        assert!(!fleet.pending.contains_key(&9));
        // Versions 1 and 2 fill the gap: the bad ones are dropped, the
        // real one applies, and the delivery is not an error.
        match fleet.deliver(&segment(&evs[..2])).unwrap() {
            Delivered::NewHead { refused: Some(why) } => assert!(why.contains("v3"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(fleet.verified_head().unwrap().head, c.head());
        assert!(fleet.pending.is_empty());
        assert_eq!((fleet.pending_count, fleet.pending_bytes), (0, 0));
    }

    #[test]
    fn only_a_bad_kept_version_leaves_the_head_before_it() {
        let t = TempDir::new("host-gap-bad");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (_, evs) = chain3();
        let mut fleet = loaded(&p);
        let mut env = evs[2].envelope().clone();
        env.causation = Some(Hash([5; 32]));
        fleet
            .deliver(&segment(&[Event::encode(env).unwrap()]))
            .unwrap();
        match fleet.deliver(&segment(&evs[..2])).unwrap() {
            Delivered::NewHead { refused: Some(_) } => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(fleet.verified_head().unwrap().rev, 2);
        assert!(fleet.pending.is_empty());
        // The real version 3 still comes.
        fleet.deliver(&segment(&evs[2..])).unwrap();
        assert_eq!(fleet.verified_head().unwrap().rev, 3);
    }

    static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn test_now() -> u64 {
        NOW.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[test]
    fn a_version_far_ahead_of_this_clock_waits_for_its_time() {
        let t = TempDir::new("host-future");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (c, evs) = chain3();
        let mut fleet = loaded(&p);
        fleet.clock = test_now;
        // This clock is 2 h behind version 1.
        let v1 = evs[0].envelope().issued_at;
        NOW.store(v1 - 2 * MAX_FUTURE_MS, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            fleet.deliver(&segment(&evs)),
            Err(HostError::Chain(ChainError::Invalid { why, .. })) if why.contains("ahead")
        ));
        assert_eq!(fleet.verified_head().unwrap().rev, 0);
        assert_eq!(fleet.pending_count, 3, "kept, all three");
        // Not yet.
        assert_eq!(fleet.retry(), None);
        // The clock reaches it: a retry applies all three, without a new
        // delivery from the hub.
        let v3 = evs[2].envelope().issued_at;
        NOW.store(v1 - MAX_FUTURE_MS, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(fleet.retry(), Some(Delivered::NewHead { refused: None }));
        assert_eq!(fleet.verified_head().unwrap().rev, 1, "v2 is still ahead");
        NOW.store(v3 - MAX_FUTURE_MS, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(fleet.retry(), Some(Delivered::NewHead { refused: None }));
        assert_eq!(fleet.verified_head().unwrap().head, c.head());
        assert!(fleet.pending.is_empty());
    }

    #[test]
    fn a_full_seq_keeps_the_versions_that_fit() {
        let t = TempDir::new("host-fit");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (c, evs) = chain3();
        let mut fleet = loaded(&p);
        // Version 2 is kept: version 3 fits on it.
        fleet.deliver(&segment(&evs[1..2])).unwrap();
        fleet.deliver(&segment(&evs[2..])).unwrap();
        // Fakes for seq 3 whose prev fits nothing kept: dropped once the
        // seq is full, and they never push the real one out.
        for n in 0..(2 * MAX_CANDIDATES as u8) {
            let mut env = evs[2].envelope().clone();
            env.prev = Hash([n + 1; 32]);
            fleet
                .deliver(&segment(&[Event::encode(env).unwrap()]))
                .unwrap();
        }
        assert_eq!(fleet.pending[&3].len(), MAX_CANDIDATES);
        assert!(fleet.pending[&3].iter().any(|e| e.hash() == evs[2].hash()));
        // A fitting fake replaces a fake that does not fit first.
        let mut env = evs[2].envelope().clone();
        env.causation = Some(Hash([5; 32]));
        fleet
            .deliver(&segment(&[Event::encode(env).unwrap()]))
            .unwrap();
        assert!(fleet.pending[&3].iter().any(|e| e.hash() == evs[2].hash()));
        fleet.deliver(&segment(&evs[..1])).unwrap();
        assert_eq!(fleet.verified_head().unwrap().head, c.head());
    }

    #[test]
    fn an_outdated_build_is_named() {
        let t = TempDir::new("host-outdated");
        let p = paths(&t);
        let g = genesis();
        write_pin(&p, &g.fingerprint());
        fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
        let (mut c, evs) = chain3();
        let mut fleet = loaded(&p);
        fleet.deliver(&segment(&evs)).unwrap();
        assert!(
            fleet.outdated().is_empty(),
            "floor v1, this build writes v1"
        );
        let ch = crate::chain::tests::change(
            &c,
            90,
            &[],
            vec![crate::chain::Diff::FloorRaised(
                crate::chain::FloorRaisedV1 {
                    floor: [
                        (
                            sockowl_proto::hello::TypeName::new("sockowl/net/host-to-hub").unwrap(),
                            u16::MAX,
                        ),
                        // The ledger types count too (S21).
                        (
                            sockowl_proto::hello::TypeName::new("sockowl/ledger/rule-added")
                                .unwrap(),
                            2,
                        ),
                    ]
                    .into(),
                },
            )],
        );
        let v4 = crate::chain::tests::version(&c, &ch).unwrap();
        c.apply(&v4).unwrap();
        fleet.deliver(&segment(&[v4])).unwrap();
        let out = fleet.outdated();
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(
            out.iter().any(|o| o.contains("sockowl/net/host-to-hub")),
            "{out:?}"
        );
        assert!(
            out.iter()
                .any(|o| o.contains("sockowl/ledger/rule-added (floor v2, it writes v1)")),
            "{out:?}"
        );
        let (_, notes) = HostFleet::load(p).unwrap().unwrap();
        assert!(notes.iter().any(|n| n.contains("outdated")), "{notes:?}");
    }
}
