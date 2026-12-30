//! The host ledger on disk: the stream `ledger/<host>` in an encrypted
//! store ([`crate::store`]) in `/var/lib/sockowl/fleet/ledger/` (design
//! "Storage").
//!
//! - One partition [`PARTITION`]; the key is the stream id (BLAKE3 of
//!   `ledger/<host>`) and the `seq`; the value is the event as it was
//!   signed, never encoded again.
//! - The store key is the subkey [`STORE_CONTEXT`] of the host ledger
//!   key. Every value is encrypted on its own, so no rule text, exe path
//!   or address is on the disk in plain.
//! - Each entry is an event of the types of [`sockowl_proto::ledger`],
//!   signed with the host key (context `sockowl/ledger/v1`) and hash
//!   chained (`seq` and `prev`). [`HostLedger::append`] commits one
//!   entry with one durable commit (`PersistMode::SyncAll`) before it
//!   returns, so the caller writes the kernel table only after the entry
//!   is on the disk.
//! - [`HostLedger::open`] reads every entry from `seq` 1 and checks each
//!   one before it is folded: the strict decoder, the stream (this host's
//!   `ledger/<host>`), `seq` = previous + 1 and `prev` = hash of the
//!   previous event (invariant 4), a type and version this build reads,
//!   the signature with this host's key from the manifest
//!   ([`crate::sign::verify_actor_event`]), the fleet, and the fold (each
//!   change starts from the state and gives the revision it names). A
//!   value whose tag does not verify (a wrong key, a changed or moved
//!   value) is damage too. Any of these is a [`LedgerError`]: the caller
//!   shows the red problem and refuses fleet writes; it never panics.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use sockowl_proto::event::{ActorId, EnvelopeV1};
use sockowl_proto::ledger::{self, Change, Class, Entry, LedgerFold, RevisionV1, RuleSetV2};
use sockowl_proto::local::Origin;
use sockowl_proto::{Event, Hash, StreamId, cbor::Bytes};

use crate::keyfile::Secret;
use crate::sign::{self, Context, PublicKey, SecretKey};
use crate::store::{Key, STREAM_ID_LEN, Store, StoreError, StoreKey};

/// The context of the store key of the host ledger, derived from the
/// host ledger key. Other host fleet stores use their own contexts.
pub const STORE_CONTEXT: &str = "sockowl host ledger v1";

/// The partition of the ledger.
pub const PARTITION: &str = "ledger";

/// The directory of the ledger store in the fleet state directory.
pub const LEDGER_DIR: &str = "ledger";

/// Why the ledger cannot be used. Each is a red problem.
#[derive(Debug)]
pub enum LedgerError {
    /// The store cannot be opened (I/O, another process, an unsafe
    /// directory).
    Store(StoreError),
    /// An entry at `seq` fails a check: a wrong key, a changed value, a
    /// broken chain, a bad signature, a fold that does not match.
    Damaged { seq: u64, why: String },
    /// An entry at `seq` of a type or version this build cannot read.
    /// The ledger stops there; a newer build may go on.
    Unreadable { seq: u64, why: String },
    /// A new entry could not be made (encoding, signing, the clock).
    Append(String),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Store(e) => write!(f, "ledger cannot be opened: {e}"),
            LedgerError::Damaged { seq, why } => {
                write!(f, "ledger damaged at entry {seq}: {why}")
            }
            LedgerError::Unreadable { seq, why } => {
                write!(f, "ledger stops at entry {seq}: {why}")
            }
            LedgerError::Append(why) => write!(f, "ledger entry not written: {why}"),
        }
    }
}

impl std::error::Error for LedgerError {}

impl From<StoreError> for LedgerError {
    fn from(e: StoreError) -> Self {
        LedgerError::Store(e)
    }
}

/// True if `dir` does not exist or holds no file: the only state in which
/// a new host ledger key may be made. A directory that cannot be read
/// counts as holding data.
pub fn dir_is_empty(dir: &Path) -> bool {
    match fs::read_dir(dir) {
        Ok(mut entries) => entries.next().is_none(),
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
}

/// The store key of `stream`: BLAKE3 of its text.
fn stream_key(stream: &StreamId) -> [u8; STREAM_ID_LEN] {
    *Hash::of(stream.to_string().as_bytes()).as_bytes()
}

/// The open ledger of this host.
pub struct HostLedger {
    store: Store,
    stream: StreamId,
    key: [u8; STREAM_ID_LEN],
    host: ActorId,
    signer: SecretKey,
    public: PublicKey,
    fleet: Hash,
    fold: LedgerFold,
    /// The revision of `fold`, kept: hashing the rule set is not free.
    rev: RevisionV1,
    seq: u64,
    head: Hash,
    /// ms since the Unix epoch, for `issued_at` (information only).
    clock: fn() -> u64,
}

impl fmt::Debug for HostLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostLedger")
            .field("stream", &self.stream)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

fn wall_ms() -> u64 {
    crate::clock::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// One checked entry of a replay.
struct Replayed {
    event: Event,
    entry: Entry,
}

impl HostLedger {
    /// Opens the ledger of `host` in `dir` (made 0700 if missing) with the
    /// host ledger key `root`, and replays it. `signer` is this host's
    /// key; its public key must be the host key of `host` in the
    /// manifest (the caller checks that). Every entry is checked before
    /// it is folded; see the module documentation.
    pub fn open(
        dir: &Path,
        root: &Secret,
        fleet: Hash,
        host: ActorId,
        signer: SecretKey,
    ) -> Result<HostLedger, LedgerError> {
        let store = Store::open(dir, StoreKey::derive(root, STORE_CONTEXT), &[PARTITION])?;
        let stream = StreamId::Ledger(host.clone());
        let public = signer.public();
        let mut l = HostLedger {
            store,
            key: stream_key(&stream),
            stream,
            host,
            signer,
            public,
            fleet,
            fold: LedgerFold::default(),
            rev: RevisionV1 {
                counter: 0,
                hash: Hash::ZERO,
            },
            seq: 0,
            head: Hash::ZERO,
            clock: wall_ms,
        };
        let mut fold = LedgerFold::default();
        let (seq, head) = l.replay(|r| {
            fold.apply(&r.entry).map_err(|e| e.to_string())?;
            Ok(())
        })?;
        l.rev = fold.revision().map_err(|e| LedgerError::Damaged {
            seq,
            why: e.to_string(),
        })?;
        l.fold = fold;
        l.seq = seq;
        l.head = head;
        Ok(l)
    }

    /// Reads and checks each entry from `seq` 1 and gives it to `each`
    /// (an `Err` of `each` is damage at that entry). The last `seq` and
    /// its hash.
    fn replay(
        &self,
        mut each: impl FnMut(&Replayed) -> Result<(), String>,
    ) -> Result<(u64, Hash), LedgerError> {
        let mut seq = 0u64;
        let mut head = Hash::ZERO;
        loop {
            let next = seq + 1;
            let damaged = |why: String| LedgerError::Damaged { seq: next, why };
            let raw = match self.store.get(PARTITION, &Key::new(self.key, next)) {
                Ok(Some(raw)) => raw,
                Ok(None) => break,
                Err(e) if e.is_damage() => return Err(damaged(e.to_string())),
                Err(e) => return Err(e.into()),
            };
            let event = Event::decode(raw.to_vec()).map_err(|e| damaged(e.to_string()))?;
            let env = event.envelope();
            if env.stream != self.stream {
                return Err(damaged(format!(
                    "an event of {} in {}",
                    env.stream, self.stream
                )));
            }
            if env.seq != next {
                return Err(damaged(format!(
                    "an event with seq {} at seq {next}",
                    env.seq
                )));
            }
            if env.prev != head {
                return Err(damaged(
                    "prev is not the hash of the entry before it".into(),
                ));
            }
            if !ledger::known(&env.kind, env.version) {
                return Err(LedgerError::Unreadable {
                    seq: next,
                    why: format!(
                        "{} needs version {} of {}",
                        self.stream, env.version, env.kind
                    ),
                });
            }
            sign::verify_actor_event(
                &self.public,
                Context::Ledger,
                &self.fleet,
                &self.host,
                &event,
            )
            .map_err(|e| damaged(format!("signature: {e}")))?;
            let entry = Entry::decode(&env.kind, env.version, &env.body.0)
                .map_err(|e| damaged(e.to_string()))?;
            if entry.fleet != self.fleet {
                return Err(damaged("another fleet".into()));
            }
            let r = Replayed { event, entry };
            each(&r).map_err(damaged)?;
            head = r.event.hash();
            seq = next;
        }
        // A gap: entries after the first missing one.
        match self.store.last(PARTITION, &self.key)? {
            Some(Ok((k, _))) if k.seq > seq => Err(LedgerError::Damaged {
                seq: seq + 1,
                why: format!("entry missing, the ledger has entries up to {}", k.seq),
            }),
            Some(Err(e)) if e.is_damage() => Err(LedgerError::Damaged {
                seq: seq + 1,
                why: e.to_string(),
            }),
            Some(Err(e)) => Err(e.into()),
            _ => Ok((seq, head)),
        }
    }

    /// The rule set and the counter of the ledger.
    pub fn fold(&self) -> &LedgerFold {
        &self.fold
    }

    /// The revision of the ledger.
    pub fn revision(&self) -> RevisionV1 {
        self.rev
    }

    /// The number of entries.
    pub fn len(&self) -> u64 {
        self.seq
    }

    /// True before the first entry.
    pub fn is_empty(&self) -> bool {
        self.seq == 0
    }

    /// The stream of this ledger.
    pub fn stream(&self) -> &StreamId {
        &self.stream
    }

    /// Records the change from the ledger's rule set to `after`, made by
    /// `origin`: one entry, durable when this returns. `Ok(None)` if
    /// nothing changed. On an error nothing was written and the ledger is
    /// as before.
    pub fn record(
        &mut self,
        origin: &Origin,
        after: &RuleSetV2,
    ) -> Result<Option<RevisionV1>, LedgerError> {
        match ledger::diff(&self.fold.set, after) {
            None => Ok(None),
            Some(change) => self.append(origin, change).map(Some),
        }
    }

    /// Appends one entry of `change` by `origin` (its class follows the
    /// origin): signed, hash chained, one durable commit. The new
    /// revision.
    pub fn append(&mut self, origin: &Origin, change: Change) -> Result<RevisionV1, LedgerError> {
        let class = Class::of(origin);
        let next = self
            .fold
            .after(class, &change)
            .map_err(|e| LedgerError::Append(e.to_string()))?;
        let rev = next
            .revision()
            .map_err(|e| LedgerError::Append(e.to_string()))?;
        let entry = Entry {
            fleet: self.fleet,
            class,
            origin: origin.clone(),
            rev,
            change,
        };
        let (kind, version, body) = entry
            .encode()
            .map_err(|e| LedgerError::Append(e.to_string()))?;
        let seq = self.seq + 1;
        let env = EnvelopeV1 {
            kind: kind.into(),
            version,
            stream: self.stream.clone(),
            seq,
            prev: self.head,
            causation: None,
            issued_at: (self.clock)(),
            body: Bytes(body),
            sig: None,
        };
        let event =
            sign::sign_event(&self.signer, env).map_err(|e| LedgerError::Append(e.to_string()))?;
        let mut b = self.store.batch();
        b.put(PARTITION, &Key::new(self.key, seq), event.raw())?;
        b.commit()?;
        self.fold = next;
        self.rev = rev;
        self.seq = seq;
        self.head = event.hash();
        Ok(rev)
    }

    /// The rule set at revision `rev`, if the ledger had it after one of
    /// its entries (for a `rules.toml` whose first line names `rev`).
    /// Replays the ledger again.
    pub fn set_at(&self, rev: &RevisionV1) -> Result<Option<RuleSetV2>, LedgerError> {
        let mut fold = LedgerFold::default();
        let mut found = None;
        self.replay(|r| {
            fold.apply(&r.entry).map_err(|e| e.to_string())?;
            if found.is_none() && fold.counter == rev.counter && r.entry.rev.hash == rev.hash {
                found = Some(fold.set.clone());
            }
            Ok(())
        })?;
        Ok(found)
    }

    /// The entries in order, as the fold read them (for `fleet diff` and
    /// tests).
    pub fn entries(&self) -> Result<Vec<Entry>, LedgerError> {
        let mut out = Vec::new();
        self.replay(|r| {
            out.push(r.entry.clone());
            Ok(())
        })?;
        Ok(out)
    }

    /// The signed events after revision counter `base` (from the first
    /// entry that raised the counter above it), as stored, oldest first;
    /// at most the newest `max`. Whether older ones were left out. For a
    /// `conflict` answer (step S24): a controller checks their signatures
    /// and their hash chain. Replays the ledger again.
    pub fn events_since(&self, base: u64, max: usize) -> Result<(Vec<Vec<u8>>, bool), LedgerError> {
        let mut out = std::collections::VecDeque::new();
        let mut more = false;
        self.replay(|r| {
            if r.entry.rev.counter > base || !out.is_empty() {
                if out.len() == max {
                    out.pop_front();
                    more = true;
                }
                if max > 0 {
                    out.push_back(r.event.raw().to_vec());
                } else {
                    more = true;
                }
            }
            Ok(())
        })?;
        Ok((out.into(), more))
    }

    /// Signs `value` with the host key: only the host contexts of a write
    /// answer, `sockowl/ack/v1` and `sockowl/conflict/v1` (`crate::ack`),
    /// and the state statement `sockowl/state/v1` (`crate::statement`)
    /// may be signed here. The signed map and the signature.
    pub(crate) fn sign_answer<T: serde::Serialize>(
        &self,
        value: T,
    ) -> Result<(Vec<u8>, [u8; 64]), sign::SignError> {
        let s = sign::sign(&self.signer, value)?;
        let ctx = sign::context_of(s.raw())?;
        if !matches!(ctx, Context::Ack | Context::Conflict | Context::State) {
            return Err(sign::SignError::WrongContext);
        }
        Ok((s.raw().to_vec(), *s.sig()))
    }

    /// Tests only: the store, to damage it.
    #[doc(hidden)]
    pub fn store_for_tests(&self) -> (&Store, [u8; STREAM_ID_LEN]) {
        (&self.store, self.key)
    }
}

#[cfg(test)]
mod tests;
