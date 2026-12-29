//! The manifest chain: versions on top of the genesis that only grow.
//!
//! The genesis ([`Genesis`]) is version 0; its hash is the fleet
//! fingerprint. Every later version is one event of the stream
//! `manifest` ([`EnvelopeV1`], type [`VERSION_TYPE`] v1): `seq` is the
//! version number, `prev` the hash of the version before it ([`Hash::ZERO`]
//! for version 1, as for every first event of a stream; version 1 is tied
//! to the genesis by the `fleet` of its change). The hash of the newest
//! version is the head.
//!
//! The body of a version ([`VersionV1`]) is one manifest change
//! ([`ChangeV1`], context `sockowl/manifest/v1`) and the signatures of the
//! controllers. The hub builds the envelope ([`Chain::build`]); it does not
//! sign it, and nothing in it is trusted: every member checks each version
//! itself ([`Chain::prepare`]) against the state of its parent:
//!
//! - it extends the head: `seq` is the head's plus one and `prev` is the
//!   head. A version at a `seq` the member has, with another hash, is
//!   refused (a rollback, a second chain or a fork; forks are step S32);
//! - its encoded event has at most [`MAX_VERSION_BYTES`], so every version
//!   fits in a segment;
//! - its time (`issued_at`) is not before the time of its parent (the
//!   genesis time for version 1): the times of the chain only grow, so a
//!   version cannot claim a time before what the chain already shows;
//! - the change has the context `sockowl/manifest/v1` and the pinned
//!   fleet, its id was never applied, its expiry is not before the time of
//!   the envelope, and the envelope names it as its cause. The expiry is
//!   compared with the envelope time only, never with a clock: the chain
//!   is checked the same way on every member and at any later time. The
//!   hub sets the envelope time from its clock, but never below the time
//!   of the head ([`ManifestState::issued_at`]); so a change that expired
//!   before the hub got it is refused, and, because times only grow, a
//!   kept change cannot be applied after a later version showed a time
//!   past its expiry;
//! - it carries exactly one valid signature of each controller of the
//!   parent that may sign ([`StateWord::may_sign`]), and no other;
//! - the preconditions (`pre`, the hash of each member entry the diff
//!   reads or changes, or none for a member that must not exist) hold on
//!   the parent, and every member the diff changes is named there;
//! - each diff item is of a type and version this build reads (else
//!   [`ChainError::Undecodable`]: the member stops at that version), and
//!   is allowed by its rules and by the member state machine of S06;
//! - the result keeps the rules of the manifest: one hub, at least one
//!   controller that may sign, no key used twice (also not a key of a
//!   removed member), the names members give of each other.
//!
//! Diff types (each `sockowl/manifest/<name>` v1):
//!
//! - `member-added`: a new host or user (not a controller, not a hub).
//!   Its state word goes Invited, Pending, Active through the Member
//!   machine; the signatures of all controllers are the approval.
//! - `member-changed`: a new entry for a member (only the fields that may
//!   change: `capture`, `binding`, `valid_until`, `aggregator`,
//!   `forwards`, `addrs`) and or a membership event (`suspend`, `resume`,
//!   `remove`) through the Member machine. Not for a controller (its
//!   suspension and removal have their own rules, steps S31) and no event
//!   for the hub (a hub moves by new addresses). Names, kinds, roles and
//!   keys never change here: new keys are a new registration (S28).
//! - `floor-raised`: per type the lowest version members may still
//!   write. Every entry must be higher than the floor of its type; a
//!   lower or equal one refuses the version. A member that writes a type
//!   below its floor is outdated and read-only for that type
//!   ([`ManifestState::outdated`]).
//!
//! The liveness bit of a folded state word is always Offline: liveness is
//! not part of the manifest.
//!
//! Members get versions in segments ([`SegmentV1`]): consecutive versions
//! in one delivery, so a member that lags gets what it misses at once.

use serde::{Deserialize, Serialize};
use sockowl_proto::cbor::{self, Bytes, CborError, Signed};
use sockowl_proto::event::{ActorId, EnvelopeV1, Event};
use sockowl_proto::fsm::{Liveness, MemberEvent, Membership, Role as FsmRole, StateWord};
use sockowl_proto::hello::TypeName;
use sockowl_proto::limits::{MAX_HELLO_TYPES, MAX_MANIFEST};
use sockowl_proto::{Hash, StreamId, Versioned};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

use crate::manifest::{
    Genesis, Key32, MAX_MEMBERS, ManifestError, MemberKind, MemberV1, Role, check_member,
    check_refs, member_keys,
};
use crate::sign::{self, Context, KeyKind, PublicKey, SecretKey, SignError};

/// The event type of a manifest version.
pub const VERSION_TYPE: &str = "sockowl/manifest/version";

/// Most diff items in one change.
pub const MAX_DIFF: usize = 256;

/// Most a version's time may be ahead of a clock: a host does not apply
/// such a version yet, and the hub does not write one.
pub const MAX_FUTURE_MS: u64 = 3600 * 1000;

/// Most bytes of one encoded version event: with the segment around it,
/// one version always fits in a segment of [`MAX_SEGMENT_BYTES`].
pub const MAX_VERSION_BYTES: usize = MAX_SEGMENT_BYTES - 64;

/// Most versions in one segment.
pub const MAX_SEGMENT: usize = 1024;

/// Most member entries, removed ones included (their keys stay used).
pub const MAX_ENTRIES: usize = 4 * MAX_MEMBERS;

/// A manifest change, signed with `sockowl/manifest/v1` by every
/// controller of the parent that may sign. The parent is not signed, so
/// the hub can put the change on the head it has (see "Signatures and
/// confirmations" in the design); the preconditions keep it safe there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeV1 {
    /// Always `sockowl/manifest/v1`.
    pub ctx: Context,
    pub fleet: Hash,
    /// The proposal id. A change id is applied at most once.
    pub id: Hash,
    /// After this time (ms since the Unix epoch) the hub may not put the
    /// change in a version.
    pub expiry: u64,
    /// The hash of each member entry the diff reads or changes
    /// ([`Entry::hash`]), or null for a member that must not exist yet.
    pub pre: BTreeMap<ActorId, Option<Hash>>,
    /// 1 to [`MAX_DIFF`] items, applied in order.
    pub diff: Vec<DiffItemV1>,
}

impl Versioned for ChangeV1 {
    const TYPE: &'static str = "sockowl/manifest/change";
    const VERSION: u16 = 1;
}

/// One item of a diff: its type, its version and its body in
/// deterministic CBOR. A reader that does not know the type in that
/// version cannot read the change ([`ChainError::Undecodable`]); it never
/// reads it as a broken change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffItemV1 {
    #[serde(rename = "type")]
    pub kind: String,
    pub version: u16,
    pub body: Bytes,
}

/// A new member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberAddedV1 {
    pub member: MemberV1,
}

impl Versioned for MemberAddedV1 {
    const TYPE: &'static str = "sockowl/manifest/member-added";
    const VERSION: u16 = 1;
}

/// A membership event of `member-changed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberOp {
    Suspend,
    Resume,
    Remove,
}

/// A change of one member: a new entry, an event, or both (entry first).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberChangedV1 {
    pub name: ActorId,
    pub entry: Option<MemberV1>,
    pub op: Option<MemberOp>,
}

impl Versioned for MemberChangedV1 {
    const TYPE: &'static str = "sockowl/manifest/member-changed";
    const VERSION: u16 = 1;
}

/// New floors: per type the lowest version members may still write.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorRaisedV1 {
    pub floor: BTreeMap<TypeName, u16>,
}

impl Versioned for FloorRaisedV1 {
    const TYPE: &'static str = "sockowl/manifest/floor-raised";
    const VERSION: u16 = 1;
}

/// A diff item of a type and version this build reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Diff {
    MemberAdded(MemberAddedV1),
    MemberChanged(MemberChangedV1),
    FloorRaised(FloorRaisedV1),
}

impl DiffItemV1 {
    fn of<T: Versioned + Serialize>(body: &T) -> Result<DiffItemV1, CborError> {
        Ok(DiffItemV1 {
            kind: T::TYPE.into(),
            version: T::VERSION,
            body: Bytes(cbor::to_vec(body)?),
        })
    }

    /// The item of a diff.
    pub fn new(d: &Diff) -> Result<DiffItemV1, CborError> {
        match d {
            Diff::MemberAdded(x) => Self::of(x),
            Diff::MemberChanged(x) => Self::of(x),
            Diff::FloorRaised(x) => Self::of(x),
        }
    }

    /// Reads the body. `None`: a type or version this build does not
    /// know.
    pub fn decode(&self) -> Option<Result<Diff, CborError>> {
        fn body<T: serde::de::DeserializeOwned + Serialize>(b: &Bytes) -> Result<T, CborError> {
            Ok(Signed::<T>::decode(b.0.clone())?.into_parts().1)
        }
        let v = self.version;
        Some(match self.kind.as_str() {
            MemberAddedV1::TYPE if v == MemberAddedV1::VERSION => {
                body(&self.body).map(Diff::MemberAdded)
            }
            MemberChangedV1::TYPE if v == MemberChangedV1::VERSION => {
                body(&self.body).map(Diff::MemberChanged)
            }
            FloorRaisedV1::TYPE if v == FloorRaisedV1::VERSION => {
                body(&self.body).map(Diff::FloorRaised)
            }
            _ => return None,
        })
    }
}

/// One signature of a change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigV1 {
    /// The controller key that signed.
    pub key: Key32,
    pub sig: Bytes,
}

/// The body of a version event: the signed change bytes, as signed, and
/// the signatures, sorted by key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionV1 {
    pub change: Bytes,
    pub sigs: Vec<SigV1>,
}

impl Versioned for VersionV1 {
    const TYPE: &'static str = VERSION_TYPE;
    const VERSION: u16 = 1;
}

/// Consecutive versions in one delivery: each one the bytes of its event,
/// 1 to [`MAX_SEGMENT`] of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentV1 {
    pub versions: Vec<Bytes>,
}

impl Versioned for SegmentV1 {
    const TYPE: &'static str = "sockowl/manifest/segment";
    const VERSION: u16 = 1;
}

impl SegmentV1 {
    /// Reads a segment and its events. Every event must decode; their
    /// order is checked when they are applied.
    pub fn decode(bytes: &[u8]) -> Result<Vec<Event>, ChainError> {
        let seg: Signed<SegmentV1> = Signed::decode(bytes.to_vec())?;
        let (_, seg) = seg.into_parts();
        if seg.versions.is_empty() || seg.versions.len() > MAX_SEGMENT {
            return Err(ChainError::Invalid {
                seq: 0,
                why: format!("a segment has 1 to {MAX_SEGMENT} versions"),
            });
        }
        seg.versions
            .into_iter()
            .map(|b| Event::decode(b.0).map_err(ChainError::from))
            .collect()
    }

    /// The bytes of a segment of `events`.
    pub fn encode<'a>(events: impl IntoIterator<Item = &'a [u8]>) -> Result<Vec<u8>, CborError> {
        cbor::to_vec(&SegmentV1 {
            versions: events.into_iter().map(|e| Bytes(e.to_vec())).collect(),
        })
    }
}

/// What a member entry is hashed as for the preconditions: the entry and
/// its folded state word.
#[derive(Serialize)]
struct EntryV1<'a> {
    member: &'a MemberV1,
    state: u32,
}

impl Versioned for EntryV1<'_> {
    const TYPE: &'static str = "sockowl/manifest/entry";
    const VERSION: u16 = 1;
}

/// A member of the folded manifest: its entry and its state word.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    member: MemberV1,
    word: StateWord,
}

impl Entry {
    pub fn member(&self) -> &MemberV1 {
        &self.member
    }

    pub fn word(&self) -> StateWord {
        self.word
    }

    pub fn is_removed(&self) -> bool {
        self.word.membership() == Membership::Removed
    }

    /// The hash a precondition names: BLAKE3 of
    /// `sockowl/manifest/entry` v1, `{member, state}` in deterministic
    /// CBOR.
    pub fn hash(&self) -> Result<Hash, CborError> {
        Ok(Hash::of(&cbor::to_vec(&EntryV1 {
            member: &self.member,
            state: self.word.bits(),
        })?))
    }
}

/// Why a version was refused. Nothing of a refused version is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// Not the version after the head.
    NotNext {
        head: u64,
        got: u64,
    },
    /// `prev` is not the hash of the head.
    WrongParent {
        seq: u64,
    },
    /// Another version at a `seq` this member has: a rollback, a second
    /// chain or a fork.
    Conflict {
        seq: u64,
    },
    /// A type or version this build does not read: the member stops at
    /// this version until it is updated.
    Undecodable {
        seq: u64,
        what: String,
    },
    /// The signatures do not meet the rules of the parent.
    Signatures {
        seq: u64,
        why: String,
    },
    /// The version breaks a rule of the manifest.
    Invalid {
        seq: u64,
        why: String,
    },
    Cbor(CborError),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::NotNext { head, got } => {
                write!(f, "manifest v{got} does not extend the head v{head}")
            }
            ChainError::WrongParent { seq } => {
                write!(f, "manifest v{seq}: its parent is not the head")
            }
            ChainError::Conflict { seq } => write!(
                f,
                "manifest v{seq}: another version than the one this member has (rollback, second chain or fork)"
            ),
            ChainError::Undecodable { seq, what } => {
                write!(f, "cannot read manifest v{seq}: {what}")
            }
            ChainError::Signatures { seq, why } => write!(f, "manifest v{seq}: {why}"),
            ChainError::Invalid { seq, why } => write!(f, "manifest v{seq}: {why}"),
            ChainError::Cbor(e) => write!(f, "manifest version: {e}"),
        }
    }
}

impl std::error::Error for ChainError {}

impl From<CborError> for ChainError {
    fn from(e: CborError) -> Self {
        ChainError::Cbor(e)
    }
}

/// The fold of the chain up to one version.
#[derive(Clone, Debug)]
pub struct ManifestState {
    fleet: Hash,
    recovery: Key32,
    members: BTreeMap<ActorId, Entry>,
    floor: BTreeMap<TypeName, u16>,
    /// Every key ever named, the recovery key and the keys of removed
    /// members included: none is accepted again.
    keys: BTreeSet<Key32>,
    /// The ids of the applied changes.
    applied: HashSet<Hash>,
    /// The time of the newest version (of the genesis before any).
    issued_at: u64,
}

impl ManifestState {
    fn of_genesis(g: &Genesis) -> Result<ManifestState, ChainError> {
        let m = g.manifest();
        let mut members = BTreeMap::new();
        let mut keys = BTreeSet::from([m.recovery]);
        for x in &m.members {
            let role = if x.role == Role::Control {
                FsmRole::Controller
            } else {
                FsmRole::Member
            };
            let word =
                StateWord::new(role, Membership::Active, Liveness::Offline).map_err(|_| {
                    ChainError::Invalid {
                        seq: 0,
                        why: "genesis state word".into(),
                    }
                })?;
            keys.extend(member_keys(x));
            members.insert(
                x.name.clone(),
                Entry {
                    member: x.clone(),
                    word,
                },
            );
        }
        Ok(ManifestState {
            fleet: g.fingerprint(),
            recovery: m.recovery,
            members,
            floor: BTreeMap::new(),
            keys,
            applied: HashSet::new(),
            issued_at: m.issued_at,
        })
    }

    /// The time of the newest version, ms since the Unix epoch: the next
    /// version may not have an earlier one.
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// The fleet fingerprint.
    pub fn fleet(&self) -> Hash {
        self.fleet
    }

    pub fn recovery(&self) -> Key32 {
        self.recovery
    }

    /// Every member entry, removed ones included, sorted by name.
    pub fn members(&self) -> impl Iterator<Item = &Entry> {
        self.members.values()
    }

    pub fn member(&self, name: &ActorId) -> Option<&Entry> {
        self.members.get(name)
    }

    /// The hub entry.
    pub fn hub(&self) -> Option<&MemberV1> {
        self.members
            .values()
            .find(|e| !e.is_removed() && e.member.kind == MemberKind::Hub)
            .map(|e| &e.member)
    }

    /// The floor: per type the lowest version members may still write.
    pub fn floor(&self) -> &BTreeMap<TypeName, u16> {
        &self.floor
    }

    /// The types for which a member that writes `writes` (type and the
    /// highest version it writes) is outdated: it writes the type, but
    /// below its floor. Each with the floor and the member's version. A
    /// type the member does not write is not outdated.
    pub fn outdated<'a>(
        &self,
        writes: impl IntoIterator<Item = (&'a str, u16)>,
    ) -> Vec<(TypeName, u16, u16)> {
        let mut out = Vec::new();
        for (name, have) in writes {
            if let Ok(t) = TypeName::new(name)
                && let Some(&floor) = self.floor.get(&t)
                && have < floor
            {
                out.push((t, floor, have));
            }
        }
        out.sort();
        out
    }

    /// The controller keys that must sign a change on this state: of every
    /// controller whose state word may sign.
    pub fn signers(&self) -> BTreeSet<Key32> {
        self.members
            .values()
            .filter(|e| e.word.role() == FsmRole::Controller && e.word.may_sign())
            .filter_map(|e| e.member.controller_key)
            .collect()
    }
}

/// A checked version, not applied yet ([`Chain::commit`]).
#[derive(Debug)]
pub struct Prepared {
    seq: u64,
    /// The head it was checked on.
    parent: Hash,
    hash: Hash,
    issued_at: u64,
    id: Hash,
    changed: BTreeMap<ActorId, Entry>,
    new_keys: BTreeSet<Key32>,
    floor: BTreeMap<TypeName, u16>,
}

impl Prepared {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }
}

/// The genesis, the fold of the versions after it, and the hash of each
/// version.
#[derive(Clone, Debug)]
pub struct Chain {
    genesis: Genesis,
    state: ManifestState,
    /// `hashes[i]`: the hash of version `i + 1`.
    hashes: Vec<Hash>,
}

impl Chain {
    pub fn new(genesis: Genesis) -> Result<Chain, ChainError> {
        let state = ManifestState::of_genesis(&genesis)?;
        Ok(Chain {
            genesis,
            state,
            hashes: Vec::new(),
        })
    }

    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    pub fn state(&self) -> &ManifestState {
        &self.state
    }

    /// The `seq` of the head: 0 for the genesis.
    pub fn seq(&self) -> u64 {
        self.hashes.len() as u64
    }

    /// The hash of the head: the fleet fingerprint for the genesis.
    pub fn head(&self) -> Hash {
        self.hashes
            .last()
            .copied()
            .unwrap_or(self.genesis.fingerprint())
    }

    /// The hash of version `seq` (0: the fingerprint), if this chain has
    /// it.
    pub fn hash_at(&self, seq: u64) -> Option<Hash> {
        if seq == 0 {
            return Some(self.genesis.fingerprint());
        }
        let i = usize::try_from(seq - 1).ok()?;
        self.hashes.get(i).copied()
    }

    /// Checks `ev` as the next version (see the module documentation).
    /// Changes nothing.
    pub fn prepare(&self, ev: &Event) -> Result<Prepared, ChainError> {
        let env = ev.envelope();
        let seq = env.seq;
        let head = self.seq();
        if seq <= head {
            if self.hash_at(seq) == Some(ev.hash()) {
                return Err(ChainError::NotNext { head, got: seq });
            }
            return Err(ChainError::Conflict { seq });
        }
        if seq != head + 1 {
            return Err(ChainError::NotNext { head, got: seq });
        }
        let invalid = |why: String| ChainError::Invalid { seq, why };
        if ev.raw().len() > MAX_VERSION_BYTES {
            return Err(invalid(format!(
                "a version has at most {MAX_VERSION_BYTES} bytes"
            )));
        }
        if env.stream != StreamId::Manifest {
            return Err(invalid(format!("an event of stream {}", env.stream)));
        }
        if env.kind != VERSION_TYPE || env.version != VersionV1::VERSION {
            return Err(ChainError::Undecodable {
                seq,
                what: format!("{} v{}", show(&env.kind), env.version),
            });
        }
        let parent = if seq == 1 { Hash::ZERO } else { self.head() };
        if env.prev != parent {
            return Err(ChainError::WrongParent { seq });
        }
        if env.sig.is_some() {
            return Err(invalid("a version has no signature of its own".into()));
        }
        let body: Signed<VersionV1> = Signed::decode(env.body.0.clone())?;
        let (_, v) = body.into_parts();
        let change: Signed<ChangeV1> = Signed::decode(v.change.0.clone())?;
        let c = change.value();
        if c.ctx != Context::Manifest {
            return Err(invalid("not a manifest change".into()));
        }
        if c.fleet != self.state.fleet {
            return Err(invalid("a change of another fleet".into()));
        }
        if env.causation != Some(c.id) {
            return Err(invalid("the version does not name its change".into()));
        }
        if self.state.applied.contains(&c.id) {
            return Err(invalid(format!("change {} is applied already", c.id)));
        }
        if env.issued_at < self.state.issued_at {
            return Err(invalid("its time is before the time of its parent".into()));
        }
        if c.expiry < env.issued_at {
            return Err(invalid("the change expired before this version".into()));
        }
        self.check_sigs(seq, &v)?;
        let mut p = Prepared {
            seq,
            parent: self.head(),
            hash: ev.hash(),
            issued_at: env.issued_at,
            id: c.id,
            changed: BTreeMap::new(),
            new_keys: BTreeSet::new(),
            floor: self.state.floor.clone(),
        };
        self.check_pre(seq, c)?;
        if c.diff.is_empty() || c.diff.len() > MAX_DIFF {
            return Err(invalid(format!("a diff has 1 to {MAX_DIFF} items")));
        }
        for item in &c.diff {
            let d = match item.decode() {
                None => {
                    return Err(ChainError::Undecodable {
                        seq,
                        what: format!("diff {} v{}", show(&item.kind), item.version),
                    });
                }
                Some(d) => d?,
            };
            self.apply_diff(&mut p, c, d).map_err(invalid)?;
        }
        self.check_result(&p).map_err(invalid)?;
        Ok(p)
    }

    /// Applies a version that [`Chain::prepare`] checked on this head.
    /// One checked on another head is refused.
    pub fn commit(&mut self, p: Prepared) -> Result<(), ChainError> {
        if p.seq != self.seq() + 1 || p.parent != self.head() {
            return Err(ChainError::NotNext {
                head: self.seq(),
                got: p.seq,
            });
        }
        let s = &mut self.state;
        s.members.extend(p.changed);
        s.keys.extend(p.new_keys);
        s.floor = p.floor;
        s.applied.insert(p.id);
        s.issued_at = p.issued_at;
        self.hashes.push(p.hash);
        Ok(())
    }

    /// Checks and applies the next version.
    pub fn apply(&mut self, ev: &Event) -> Result<(), ChainError> {
        let p = self.prepare(ev)?;
        self.commit(p)
    }

    /// The hub: makes the next version of a signed change, checked as a
    /// member checks it. `change` are the signed map bytes, `sigs` the
    /// signatures (sorted here).
    pub fn build(
        &self,
        change: Vec<u8>,
        mut sigs: Vec<SigV1>,
        issued_at: u64,
    ) -> Result<Event, ChainError> {
        let c: Signed<ChangeV1> = Signed::decode(change.clone())?;
        sigs.sort_by_key(|s| s.key);
        let seq = self.seq() + 1;
        let env = EnvelopeV1 {
            kind: VERSION_TYPE.into(),
            version: VersionV1::VERSION,
            stream: StreamId::Manifest,
            seq,
            prev: if seq == 1 { Hash::ZERO } else { self.head() },
            causation: Some(c.value().id),
            issued_at,
            body: Bytes(cbor::to_vec(&VersionV1 {
                change: Bytes(change),
                sigs,
            })?),
            sig: None,
        };
        let ev = Event::encode(env)?;
        self.prepare(&ev)?;
        Ok(ev)
    }

    fn check_sigs(&self, seq: u64, v: &VersionV1) -> Result<(), ChainError> {
        let bad = |why: String| ChainError::Signatures { seq, why };
        let need = self.state.signers();
        if need.is_empty() {
            return Err(bad("no controller of the parent may sign".into()));
        }
        if v.sigs.len() > need.len() || !v.sigs.is_sorted_by(|a, b| a.key < b.key) {
            return Err(bad(
                "signatures must be sorted by key, one per controller".into()
            ));
        }
        for s in &v.sigs {
            if !need.contains(&s.key) {
                return Err(bad(format!(
                    "key {} is not a controller of the parent that may sign",
                    s.key.hex()
                )));
            }
            let key = PublicKey::from_bytes(KeyKind::Controller, &s.key.0)
                .map_err(|e| bad(e.to_string()))?;
            sign::verify::<ChangeV1>(
                &key,
                Context::Manifest,
                &self.state.fleet,
                v.change.0.clone(),
                &s.sig.0,
            )
            .map_err(|e| bad(format!("signature of {}: {e}", s.key.hex())))?;
        }
        if v.sigs.len() != need.len() {
            return Err(bad(format!(
                "{} of {} controllers signed",
                v.sigs.len(),
                need.len()
            )));
        }
        Ok(())
    }

    fn check_pre(&self, seq: u64, c: &ChangeV1) -> Result<(), ChainError> {
        if c.pre.len() > MAX_ENTRIES {
            return Err(ChainError::Invalid {
                seq,
                why: "too many preconditions".into(),
            });
        }
        for (name, want) in &c.pre {
            let have = match self.state.members.get(name) {
                Some(e) => Some(e.hash()?),
                None => None,
            };
            if have != *want {
                return Err(ChainError::Invalid {
                    seq,
                    why: format!("precondition of {} does not hold", name.as_str()),
                });
            }
        }
        Ok(())
    }

    /// The entry of `name` with the changes of this version so far.
    fn entry<'a>(&'a self, p: &'a Prepared, name: &ActorId) -> Option<&'a Entry> {
        p.changed.get(name).or_else(|| self.state.members.get(name))
    }

    fn apply_diff(&self, p: &mut Prepared, c: &ChangeV1, d: Diff) -> Result<(), String> {
        let named = |n: &ActorId| {
            c.pre
                .get(n)
                .ok_or_else(|| format!("{} is not in the preconditions", n.as_str()))
        };
        match d {
            Diff::MemberAdded(MemberAddedV1 { member: m }) => {
                let who = m.name.as_str().to_owned();
                if named(&m.name)?.is_some() || self.entry(p, &m.name).is_some() {
                    return Err(format!("member {who} exists"));
                }
                if m.role == Role::Control {
                    return Err(format!(
                        "member {who}: a new controller is not added with member-added"
                    ));
                }
                if m.kind == MemberKind::Hub {
                    return Err(format!("member {who}: the fleet has one hub"));
                }
                check_member(&m).map_err(|e| e.to_string())?;
                for k in member_keys(&m) {
                    if self.state.keys.contains(&k) || !p.new_keys.insert(k) {
                        return Err(format!("member {who}: key {} is used already", k.hex()));
                    }
                }
                let fail = |_| format!("member {who}: state machine refused");
                let word = StateWord::new(FsmRole::Member, Membership::Invited, Liveness::Offline)
                    .and_then(|w| w.on_member(MemberEvent::Join))
                    .and_then(|w| w.on_member(MemberEvent::Approve))
                    .map_err(fail)?;
                p.changed.insert(m.name.clone(), Entry { member: m, word });
            }
            Diff::MemberChanged(MemberChangedV1 { name, entry, op }) => {
                let who = name.as_str().to_owned();
                if named(&name)?.is_none() {
                    return Err(format!("member {who}: the precondition says it is new"));
                }
                let mut e = self
                    .entry(p, &name)
                    .cloned()
                    .ok_or_else(|| format!("no member {who}"))?;
                if e.is_removed() {
                    return Err(format!("member {who} is removed"));
                }
                if e.word.role() == FsmRole::Controller {
                    return Err(format!(
                        "member {who}: a controller is not changed with member-changed"
                    ));
                }
                if entry.is_none() && op.is_none() {
                    return Err(format!("member {who}: nothing changes"));
                }
                if let Some(new) = entry {
                    let old = &e.member;
                    let same = new.name == old.name
                        && new.kind == old.kind
                        && new.role == old.role
                        && new.noise == old.noise
                        && new.host_key == old.host_key
                        && new.request_key == old.request_key
                        && new.controller_key == old.controller_key
                        && new.data_key == old.data_key;
                    if !same {
                        return Err(format!(
                            "member {who}: name, kind, role and keys never change"
                        ));
                    }
                    if new == *old {
                        return Err(format!("member {who}: the entry is the same"));
                    }
                    check_member(&new).map_err(|e| e.to_string())?;
                    e.member = new;
                }
                if let Some(op) = op {
                    if e.member.kind == MemberKind::Hub {
                        return Err(format!("member {who}: the hub is not suspended or removed"));
                    }
                    let ev = match op {
                        MemberOp::Suspend => MemberEvent::Suspend,
                        MemberOp::Resume => MemberEvent::Resume,
                        MemberOp::Remove => MemberEvent::Remove,
                    };
                    e.word = e.word.on_member(ev).map_err(|_| {
                        format!(
                            "member {who}: {op:?} is not allowed in state {:?}",
                            e.word.membership()
                        )
                    })?;
                }
                p.changed.insert(name, e);
            }
            Diff::FloorRaised(FloorRaisedV1 { floor }) => {
                if floor.is_empty() {
                    return Err("floor-raised names no type".into());
                }
                for (t, v) in floor {
                    let now = p.floor.get(&t).copied().unwrap_or(0);
                    if v <= now {
                        return Err(format!(
                            "floor of {} to v{v}: not above v{now} (a floor only rises)",
                            t.as_str()
                        ));
                    }
                    p.floor.insert(t, v);
                }
                if p.floor.len() > MAX_HELLO_TYPES {
                    return Err(format!("a floor of at most {MAX_HELLO_TYPES} types"));
                }
            }
        }
        Ok(())
    }

    /// The rules of the whole manifest after the diff.
    fn check_result(&self, p: &Prepared) -> Result<(), String> {
        let mut all: BTreeMap<&ActorId, &Entry> = self.state.members.iter().collect();
        for (k, e) in &p.changed {
            all.insert(k, e);
        }
        if all.len() > MAX_ENTRIES {
            return Err(format!("at most {MAX_ENTRIES} member entries"));
        }
        let live: Vec<&Entry> = all.into_values().filter(|e| !e.is_removed()).collect();
        if live.len() > MAX_MEMBERS {
            return Err(format!("at most {MAX_MEMBERS} members"));
        }
        if live
            .iter()
            .filter(|e| e.member.kind == MemberKind::Hub)
            .count()
            != 1
        {
            return Err("the fleet has exactly one hub".into());
        }
        let signers = live
            .iter()
            .filter(|e| e.word.role() == FsmRole::Controller && e.word.may_sign())
            .count();
        if signers == 0 {
            return Err("no controller could sign any more".into());
        }
        let members: Vec<&MemberV1> = live.iter().map(|e| &e.member).collect();
        check_refs(&members).map_err(|e| match e {
            ManifestError::Invalid(s) => s,
            e => e.to_string(),
        })
    }
}

/// A type name from untrusted bytes, for a message.
fn show(s: &str) -> String {
    let mut t = crate::show_path(s.as_bytes());
    t.truncate(80);
    t
}

/// Signs a change with each key (controller keys), for a version.
pub fn sign_change(
    change: &ChangeV1,
    keys: &[&SecretKey],
) -> Result<(Vec<u8>, Vec<SigV1>), SignError> {
    let mut raw = None;
    let mut sigs = Vec::with_capacity(keys.len());
    for k in keys {
        let s = sign::sign(k, change.clone())?;
        sigs.push(SigV1 {
            key: Key32(k.public().to_bytes()),
            sig: Bytes(s.sig().to_vec()),
        });
        raw.get_or_insert_with(|| s.raw().to_vec());
    }
    let raw = match raw {
        Some(r) => r,
        None => cbor::to_vec(change)?,
    };
    Ok((raw, sigs))
}

/// Most bytes of the versions in one segment, with room for the segment
/// around them.
pub const MAX_SEGMENT_BYTES: usize = MAX_MANIFEST - 4096;

// A segment is one delivery: it fits the host's limit of MAX_MANIFEST.
const _: () = assert!(MAX_VERSION_BYTES < MAX_SEGMENT_BYTES && MAX_SEGMENT_BYTES < MAX_MANIFEST);

#[cfg(test)]
pub(crate) mod tests;
