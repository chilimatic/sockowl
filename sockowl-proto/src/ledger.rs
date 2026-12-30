//! The host ledger `ledger/<host>`: every change of a host's rules, as
//! one signed event (design "The ledger and concurrent changes").
//!
//! - Each entry is an [`EntryV1`]: the signed structure of context
//!   `sockowl/ledger/v1` ([`LEDGER_CTX`]), with the fleet, the
//!   [`Class`], the [`Origin`] of the change, the [`RevisionV1`] after it,
//!   and the change itself. The change has its own type and version, the
//!   type of the event envelope: `sockowl/ledger/rule-added`,
//!   `rule-removed`, `rule-changed`, `default-set`, `limit-set`,
//!   `host-block-set`, `blocklist-set` and `baseline-accepted`, each
//!   version 1, and `rules-replaced` version 2 (version 1 has no host
//!   blocks and lists; it is read and upcast).
//! - The state is the fold of the entries ([`LedgerFold`]): the rules
//!   ([`RuleSetV2`]: `rules`, `default`, `limits`, and since step S24 the
//!   host blocks `hosts` and the host block lists `lists`) and the counter of
//!   the entries whose class is not `auto`. Each change names what it
//!   changes before and after, and the fold refuses a change whose
//!   "before" is not the state it folds into, and an entry whose revision
//!   is not the one the fold computes ([`FoldError`]). So a ledger that
//!   folds without an error gives exactly the rule set its last entry
//!   names.
//! - The revision is the counter and the BLAKE3 hash of the deterministic
//!   CBOR of the rule set ([`RuleSetV2::hash`]). A set without host blocks
//!   and lists has the hash of its version 1 form, so the revisions of a
//!   ledger written before S24 stay the same.
//! - No floats: a bandwidth limit is in bytes per second.
//!
//! The ledger is a forever stream: every build keeps the decoders of
//! every version of these types.

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;

use crate::cbor::{self, CborError};
use crate::local::{Action, Match, Origin};
use crate::version::{Refused, Upcast, Versioned};
use crate::{Hash, RawStr};

/// The context of a ledger entry: its signed structure.
pub const LEDGER_CTX: &str = "sockowl/ledger/v1";

/// Most rules a ledger rule set may hold. The kernel table holds fewer
/// (256); this bounds what a damaged or hostile ledger can make the
/// fold hold.
pub const MAX_LEDGER_RULES: usize = 4096;

/// Most limits a ledger rule set may hold.
pub const MAX_LEDGER_LIMITS: usize = 4096;

/// Most host blocks a ledger rule set may hold.
pub const MAX_LEDGER_HOSTS: usize = 4096;

/// Most host block lists a ledger rule set may hold.
pub const MAX_LEDGER_LISTS: usize = 256;

/// The context field: always [`LEDGER_CTX`]. Any other string is refused
/// when it is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LedgerCtx;

impl Serialize for LedgerCtx {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(LEDGER_CTX)
    }
}

impl<'de> Deserialize<'de> for LedgerCtx {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s == LEDGER_CTX {
            Ok(LedgerCtx)
        } else {
            Err(de::Error::custom(format!("ledger context {s:?}")))
        }
    }
}

/// Who or what made a change (design "The ledger and concurrent
/// changes").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// A signed write of a controller, also its ask answers and
    /// `AcceptBaseline`.
    Control,
    /// A change in the local UI or on the socket, a local ask answer, a
    /// rule that learn mode adds.
    Local,
    /// An edit of `rules.toml` outside sockowl.
    File,
    /// Only the end of a timed rule and a blocklist reload. It does not
    /// raise the counter.
    Auto,
}

impl Class {
    /// The class of a change of this origin.
    pub fn of(origin: &Origin) -> Class {
        match origin {
            Origin::Local { .. } | Origin::Ask { .. } | Origin::Learn { .. } => Class::Local,
            Origin::File => Class::File,
            Origin::Controller { .. } => Class::Control,
            Origin::Auto { .. } => Class::Auto,
        }
    }

    /// Whether an entry of this class raises the counter.
    pub fn counts(self) -> bool {
        self != Class::Auto
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Class::Control => "control",
            Class::Local => "local",
            Class::File => "file",
            Class::Auto => "auto",
        })
    }
}

/// The revision of a host: the counter of its entries that are not
/// `auto`, and the hash of its rule set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionV1 {
    pub counter: u64,
    pub hash: Hash,
}

impl Versioned for RevisionV1 {
    const TYPE: &'static str = "sockowl/ledger/revision";
    const VERSION: u16 = 1;
}
crate::versions!(RevisionV1);

/// One rule as the ledger keeps it: everything that says what the rule
/// is and does, without the id and the hit counters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerRuleV1 {
    pub action: Action,
    pub m: Match,
    pub comment: RawStr,
    /// Ends when `sockowld` stops.
    pub temporary: bool,
    /// Unix seconds when the rule ends.
    pub until: Option<u64>,
    /// Who made the rule.
    pub origin: Origin,
}

/// A bandwidth limit of one program, in bytes per second.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerLimitV1 {
    pub exe: RawStr,
    pub up_bps: Option<u64>,
    pub down_bps: Option<u64>,
    pub comment: RawStr,
}

/// What the revision covered before step S24: the rules in match order,
/// the default action and the limits sorted by exe. Read in old
/// `rules-replaced` entries and upcast to [`RuleSetV2`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetV1 {
    pub rules: Vec<LedgerRuleV1>,
    pub default: Action,
    /// Sorted by `exe`, one per exe.
    pub limits: Vec<LedgerLimitV1>,
}

impl Versioned for RuleSetV1 {
    const TYPE: &'static str = "sockowl/ledger/rule-set";
    const VERSION: u16 = 1;
}

impl Default for RuleSetV1 {
    fn default() -> Self {
        RuleSetV1 {
            rules: Vec::new(),
            default: Action::Allow,
            limits: Vec::new(),
        }
    }
}

impl Upcast for RuleSetV1 {
    type Next = RuleSetV2;
    fn upcast(self) -> Result<RuleSetV2, Refused> {
        Ok(self.into())
    }
}

impl From<RuleSetV1> for RuleSetV2 {
    fn from(s: RuleSetV1) -> Self {
        RuleSetV2 {
            rules: s.rules,
            default: s.default,
            limits: s.limits,
            hosts: Vec::new(),
            lists: Vec::new(),
        }
    }
}

/// A blocked hostname pattern (`name` or `*.domain`, normal form).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerHostV1 {
    pub pattern: RawStr,
    pub comment: RawStr,
}

/// A host block list: the file, not its names. A reload of the names
/// changes no rule set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerListV1 {
    /// Absolute path of the file.
    pub path: RawStr,
    pub comment: RawStr,
    /// Download URL, empty if none.
    pub url: RawStr,
}

/// What the revision covers: the rules in match order, the default
/// action, the limits sorted by exe, the host blocks sorted by pattern
/// and the host block lists sorted by path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetV2 {
    pub rules: Vec<LedgerRuleV1>,
    pub default: Action,
    /// Sorted by `exe`, one per exe.
    pub limits: Vec<LedgerLimitV1>,
    /// Sorted by `pattern`, one per pattern.
    pub hosts: Vec<LedgerHostV1>,
    /// Sorted by `path`, one per path.
    pub lists: Vec<LedgerListV1>,
}

impl Versioned for RuleSetV2 {
    const TYPE: &'static str = "sockowl/ledger/rule-set";
    const VERSION: u16 = 2;
}
crate::versions!(RuleSetV1 => RuleSetV2);

impl Default for RuleSetV2 {
    fn default() -> Self {
        RuleSetV1::default().into()
    }
}

impl RuleSetV2 {
    /// The BLAKE3 hash of the deterministic CBOR of `[type, version,
    /// set]`. A set without host blocks and lists is hashed in its version
    /// 1 form, so the revisions of a ledger from before S24 stay valid.
    /// Fails only for a set that breaks the CBOR limits.
    pub fn hash(&self) -> Result<Hash, CborError> {
        let bytes = if self.hosts.is_empty() && self.lists.is_empty() {
            let v1 = RuleSetV1 {
                rules: self.rules.clone(),
                default: self.default.clone(),
                limits: self.limits.clone(),
            };
            cbor::to_vec(&(RuleSetV1::TYPE, RuleSetV1::VERSION, &v1))?
        } else {
            cbor::to_vec(&(Self::TYPE, Self::VERSION, self))?
        };
        Ok(Hash::of(&bytes))
    }

    /// The limits sorted by exe, with one limit per exe: the form the
    /// set keeps them in.
    pub fn sort_limits(limits: &mut [LedgerLimitV1]) {
        limits.sort_by(|a, b| a.exe.cmp(&b.exe));
    }

    /// The host blocks and lists in the form the set keeps them.
    pub fn sort_hosts(hosts: &mut [LedgerHostV1], lists: &mut [LedgerListV1]) {
        hosts.sort_by(|a, b| a.pattern.cmp(&b.pattern));
        lists.sort_by(|a, b| a.path.cmp(&b.path));
    }

    /// Whether the set keeps the limits of its kind: the sizes, and the
    /// keyed parts sorted with one entry per key.
    pub fn well_formed(&self) -> bool {
        self.rules.len() <= MAX_LEDGER_RULES
            && self.limits.len() <= MAX_LEDGER_LIMITS
            && self.hosts.len() <= MAX_LEDGER_HOSTS
            && self.lists.len() <= MAX_LEDGER_LISTS
            && self.limits.windows(2).all(|w| w[0].exe < w[1].exe)
            && self.hosts.windows(2).all(|w| w[0].pattern < w[1].pattern)
            && self.lists.windows(2).all(|w| w[0].path < w[1].path)
    }
}

/// A rule was put into the table at position `at` (0: on top).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleAddedV1 {
    pub at: u32,
    pub after: LedgerRuleV1,
}

/// The rule at position `at` was removed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRemovedV1 {
    pub at: u32,
    pub before: LedgerRuleV1,
}

/// The rule at position `at` changed (for example its end time).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleChangedV1 {
    pub at: u32,
    pub before: LedgerRuleV1,
    pub after: LedgerRuleV1,
}

/// The default action changed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultSetV1 {
    pub before: Action,
    pub after: Action,
}

/// The limit of `exe` was set, changed or removed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitSetV1 {
    pub exe: RawStr,
    pub before: Option<LedgerLimitV1>,
    pub after: Option<LedgerLimitV1>,
}

/// The host block of `pattern` was added or removed (a change of its
/// comment has both).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBlockSetV1 {
    pub pattern: RawStr,
    pub before: Option<LedgerHostV1>,
    pub after: Option<LedgerHostV1>,
}

/// The host block list of `path` was added, changed or removed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlocklistSetV1 {
    pub path: RawStr,
    pub before: Option<LedgerListV1>,
    pub after: Option<LedgerListV1>,
}

/// The whole rule set changed at once, before step S24 (no host blocks
/// and lists).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesReplacedV1 {
    pub before: RuleSetV1,
    pub after: RuleSetV1,
}

/// The whole rule set changed at once: a profile, a rules file, several
/// rules in one request, `ReplaceRules`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesReplacedV2 {
    pub before: RuleSetV2,
    pub after: RuleSetV2,
}

impl From<RulesReplacedV1> for RulesReplacedV2 {
    fn from(c: RulesReplacedV1) -> Self {
        RulesReplacedV2 {
            before: c.before.into(),
            after: c.after.into(),
        }
    }
}

/// A controller accepted the rules at revision `accepted` as the new
/// baseline. No rule changes; the class is `control` and the counter
/// grows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineAcceptedV1 {
    pub accepted: RevisionV1,
}

/// One ledger entry: the signed body of a ledger event. `C` is the
/// change; its type and version are the event's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryV1<C> {
    pub ctx: LedgerCtx,
    pub fleet: Hash,
    pub class: Class,
    pub origin: Origin,
    /// The revision after this entry.
    pub rev: RevisionV1,
    pub change: C,
}

macro_rules! entry_type {
    ($change:ty, $name:literal) => {
        impl Versioned for EntryV1<$change> {
            const TYPE: &'static str = $name;
            const VERSION: u16 = 1;
        }
        crate::versions!(EntryV1<$change>);
    };
}

entry_type!(RuleAddedV1, "sockowl/ledger/rule-added");
entry_type!(RuleRemovedV1, "sockowl/ledger/rule-removed");
entry_type!(RuleChangedV1, "sockowl/ledger/rule-changed");
entry_type!(DefaultSetV1, "sockowl/ledger/default-set");
entry_type!(LimitSetV1, "sockowl/ledger/limit-set");
entry_type!(HostBlockSetV1, "sockowl/ledger/host-block-set");
entry_type!(BlocklistSetV1, "sockowl/ledger/blocklist-set");
entry_type!(BaselineAcceptedV1, "sockowl/ledger/baseline-accepted");

impl Versioned for EntryV1<RulesReplacedV1> {
    const TYPE: &'static str = "sockowl/ledger/rules-replaced";
    const VERSION: u16 = 1;
}

impl Versioned for EntryV1<RulesReplacedV2> {
    const TYPE: &'static str = "sockowl/ledger/rules-replaced";
    const VERSION: u16 = 2;
}

impl Upcast for EntryV1<RulesReplacedV1> {
    type Next = EntryV1<RulesReplacedV2>;
    fn upcast(self) -> Result<EntryV1<RulesReplacedV2>, Refused> {
        Ok(EntryV1 {
            ctx: self.ctx,
            fleet: self.fleet,
            class: self.class,
            origin: self.origin,
            rev: self.rev,
            change: self.change.into(),
        })
    }
}
crate::versions!(EntryV1<RulesReplacedV1> => EntryV1<RulesReplacedV2>);

/// The ledger types and the highest version this build writes and reads
/// (for the floor of the manifest).
pub const SUPPORTED: [(&str, u16); 9] = [
    (<EntryV1<RuleAddedV1>>::TYPE, 1),
    (<EntryV1<RuleRemovedV1>>::TYPE, 1),
    (<EntryV1<RuleChangedV1>>::TYPE, 1),
    (<EntryV1<DefaultSetV1>>::TYPE, 1),
    (<EntryV1<LimitSetV1>>::TYPE, 1),
    (<EntryV1<HostBlockSetV1>>::TYPE, 1),
    (<EntryV1<BlocklistSetV1>>::TYPE, 1),
    (<EntryV1<RulesReplacedV2>>::TYPE, 2),
    (<EntryV1<BaselineAcceptedV1>>::TYPE, 1),
];

/// Whether this build reads ledger events of `kind` in `version`.
pub fn known(kind: &str, version: u16) -> bool {
    SUPPORTED
        .iter()
        .any(|(t, v)| *t == kind && (1..=*v).contains(&version))
}

/// A change in its current version.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    RuleAdded(RuleAddedV1),
    RuleRemoved(RuleRemovedV1),
    RuleChanged(RuleChangedV1),
    DefaultSet(DefaultSetV1),
    LimitSet(LimitSetV1),
    HostBlockSet(HostBlockSetV1),
    BlocklistSet(BlocklistSetV1),
    RulesReplaced(RulesReplacedV2),
    BaselineAccepted(BaselineAcceptedV1),
}

/// A ledger entry in its current form.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub fleet: Hash,
    pub class: Class,
    pub origin: Origin,
    pub rev: RevisionV1,
    pub change: Change,
}

/// Why an entry could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryError {
    /// A type or version this build does not read.
    Unknown {
        kind: String,
        version: u16,
    },
    Cbor(CborError),
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryError::Unknown { kind, version } => {
                write!(f, "this build cannot read {kind:?} v{version}")
            }
            EntryError::Cbor(e) => write!(f, "ledger entry: {e}"),
        }
    }
}

impl std::error::Error for EntryError {}

fn head<C>(e: EntryV1<C>, change: fn(C) -> Change) -> Entry {
    Entry {
        fleet: e.fleet,
        class: e.class,
        origin: e.origin,
        rev: e.rev,
        change: change(e.change),
    }
}

impl Entry {
    /// Reads the body of an event of type `kind` in `version`.
    pub fn decode(kind: &str, version: u16, body: &[u8]) -> Result<Entry, EntryError> {
        fn read<C>(body: &[u8], change: fn(C) -> Change) -> Result<Entry, EntryError>
        where
            EntryV1<C>: serde::de::DeserializeOwned,
        {
            let e: EntryV1<C> = cbor::from_slice(body).map_err(EntryError::Cbor)?;
            Ok(head(e, change))
        }
        if !known(kind, version) {
            return Err(EntryError::Unknown {
                kind: kind.into(),
                version,
            });
        }
        match kind {
            k if k == <EntryV1<RuleAddedV1>>::TYPE => read(body, Change::RuleAdded),
            k if k == <EntryV1<RuleRemovedV1>>::TYPE => read(body, Change::RuleRemoved),
            k if k == <EntryV1<RuleChangedV1>>::TYPE => read(body, Change::RuleChanged),
            k if k == <EntryV1<DefaultSetV1>>::TYPE => read(body, Change::DefaultSet),
            k if k == <EntryV1<LimitSetV1>>::TYPE => read(body, Change::LimitSet),
            k if k == <EntryV1<HostBlockSetV1>>::TYPE => read(body, Change::HostBlockSet),
            k if k == <EntryV1<BlocklistSetV1>>::TYPE => read(body, Change::BlocklistSet),
            k if k == <EntryV1<RulesReplacedV2>>::TYPE && version == 1 => {
                read(body, |c: RulesReplacedV1| Change::RulesReplaced(c.into()))
            }
            k if k == <EntryV1<RulesReplacedV2>>::TYPE => read(body, Change::RulesReplaced),
            _ => read(body, Change::BaselineAccepted),
        }
    }

    /// The event type and version, and the deterministic CBOR of the
    /// body.
    pub fn encode(&self) -> Result<(&'static str, u16, Vec<u8>), CborError> {
        fn write<C: Serialize>(e: &Entry, change: &C) -> Result<Vec<u8>, CborError> {
            cbor::to_vec(&EntryV1 {
                ctx: LedgerCtx,
                fleet: e.fleet,
                class: e.class,
                origin: e.origin.clone(),
                rev: e.rev,
                change,
            })
        }
        Ok(match &self.change {
            Change::RuleAdded(c) => (<EntryV1<RuleAddedV1>>::TYPE, 1, write(self, c)?),
            Change::RuleRemoved(c) => (<EntryV1<RuleRemovedV1>>::TYPE, 1, write(self, c)?),
            Change::RuleChanged(c) => (<EntryV1<RuleChangedV1>>::TYPE, 1, write(self, c)?),
            Change::DefaultSet(c) => (<EntryV1<DefaultSetV1>>::TYPE, 1, write(self, c)?),
            Change::LimitSet(c) => (<EntryV1<LimitSetV1>>::TYPE, 1, write(self, c)?),
            Change::HostBlockSet(c) => (<EntryV1<HostBlockSetV1>>::TYPE, 1, write(self, c)?),
            Change::BlocklistSet(c) => (<EntryV1<BlocklistSetV1>>::TYPE, 1, write(self, c)?),
            Change::RulesReplaced(c) => (<EntryV1<RulesReplacedV2>>::TYPE, 2, write(self, c)?),
            Change::BaselineAccepted(c) => {
                (<EntryV1<BaselineAcceptedV1>>::TYPE, 1, write(self, c)?)
            }
        })
    }
}

/// Why an entry does not fold into the state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoldError {
    /// The "before" of the change is not the state.
    WrongBefore,
    /// A position past the end of the rules.
    OutOfRange,
    /// The entry names another revision than the fold computes.
    WrongRevision { want: RevisionV1, got: RevisionV1 },
    /// The result breaks the limits of a rule set, or a change that
    /// changes nothing.
    Malformed(&'static str),
}

impl fmt::Display for FoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FoldError::WrongBefore => {
                f.write_str("the change does not start from the ledger's rules")
            }
            FoldError::OutOfRange => f.write_str("a rule position past the end of the rules"),
            FoldError::WrongRevision { want, got } => write!(
                f,
                "the entry names revision {} {}, the fold gives {} {}",
                got.counter, got.hash, want.counter, want.hash
            ),
            FoldError::Malformed(why) => write!(f, "malformed change: {why}"),
        }
    }
}

impl std::error::Error for FoldError {}

/// The state of a ledger: the rule set and the counter.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LedgerFold {
    pub set: RuleSetV2,
    pub counter: u64,
}

impl LedgerFold {
    /// The revision of the state.
    pub fn revision(&self) -> Result<RevisionV1, CborError> {
        Ok(RevisionV1 {
            counter: self.counter,
            hash: self.set.hash()?,
        })
    }

    /// The state after `change` of `class`, without changing this one.
    pub fn after(&self, class: Class, change: &Change) -> Result<LedgerFold, FoldError> {
        let mut next = self.clone();
        let rules = &mut next.set.rules;
        let pos = |at: u32, len: usize| -> Result<usize, FoldError> {
            let i = at as usize;
            if i < len {
                Ok(i)
            } else {
                Err(FoldError::OutOfRange)
            }
        };
        match change {
            Change::RuleAdded(c) => {
                if c.at as usize > rules.len() {
                    return Err(FoldError::OutOfRange);
                }
                rules.insert(c.at as usize, c.after.clone());
            }
            Change::RuleRemoved(c) => {
                let i = pos(c.at, rules.len())?;
                if rules[i] != c.before {
                    return Err(FoldError::WrongBefore);
                }
                rules.remove(i);
            }
            Change::RuleChanged(c) => {
                let i = pos(c.at, rules.len())?;
                if rules[i] != c.before {
                    return Err(FoldError::WrongBefore);
                }
                if c.before == c.after {
                    return Err(FoldError::Malformed("a rule changed to itself"));
                }
                rules[i] = c.after.clone();
            }
            Change::DefaultSet(c) => {
                if next.set.default != c.before {
                    return Err(FoldError::WrongBefore);
                }
                next.set.default = c.after.clone();
            }
            Change::LimitSet(c) => set_keyed(
                &mut next.set.limits,
                &c.exe,
                |l| &l.exe,
                &c.before,
                &c.after,
            )?,
            Change::HostBlockSet(c) => set_keyed(
                &mut next.set.hosts,
                &c.pattern,
                |h| &h.pattern,
                &c.before,
                &c.after,
            )?,
            Change::BlocklistSet(c) => set_keyed(
                &mut next.set.lists,
                &c.path,
                |l| &l.path,
                &c.before,
                &c.after,
            )?,
            Change::RulesReplaced(c) => {
                if next.set != c.before {
                    return Err(FoldError::WrongBefore);
                }
                next.set = c.after.clone();
            }
            Change::BaselineAccepted(_) => {}
        }
        if !next.set.well_formed() {
            return Err(FoldError::Malformed(
                "too many rules, limits or host blocks, or a keyed part out of order",
            ));
        }
        // `auto` is sockowl's own change: the end of a timed rule or of
        // the session rules of the last run. It may only take such rules
        // away; anything else must raise the counter.
        if class == Class::Auto && !only_ending_rules_removed(&self.set, &next.set) {
            return Err(FoldError::Malformed(
                "an auto entry may only remove timed or session rules",
            ));
        }
        if class.counts() {
            next.counter = next
                .counter
                .checked_add(1)
                .ok_or(FoldError::Malformed("counter overflow"))?;
        }
        Ok(next)
    }

    /// Folds `entry` in: the change must start from this state and give
    /// the revision the entry names. On an error nothing changes.
    pub fn apply(&mut self, entry: &Entry) -> Result<(), FoldError> {
        let next = self.after(entry.class, &entry.change)?;
        let want = next
            .revision()
            .map_err(|_| FoldError::Malformed("rule set breaks the CBOR limits"))?;
        if want != entry.rev {
            return Err(FoldError::WrongRevision {
                want,
                got: entry.rev,
            });
        }
        *self = next;
        Ok(())
    }
}

/// Sets the entry of `key` in `v` (sorted by `key_of`) from `before` to
/// `after`: `before` must be what `v` has, and `after` must have `key`.
fn set_keyed<T: Clone + PartialEq>(
    v: &mut Vec<T>,
    key: &RawStr,
    key_of: fn(&T) -> &RawStr,
    before: &Option<T>,
    after: &Option<T>,
) -> Result<(), FoldError> {
    let found = v.binary_search_by(|x| key_of(x).cmp(key));
    if found.ok().map(|i| &v[i]) != before.as_ref() {
        return Err(FoldError::WrongBefore);
    }
    if after.as_ref().is_some_and(|a| key_of(a) != key) {
        return Err(FoldError::Malformed("an entry of another key"));
    }
    match (found, after) {
        (Ok(i), Some(a)) => v[i] = a.clone(),
        (Ok(i), None) => {
            v.remove(i);
        }
        (Err(i), Some(a)) => v.insert(i, a.clone()),
        (Err(_), None) => return Err(FoldError::Malformed("no entry before or after")),
    }
    Ok(())
}

/// True if `after` is `before` with only timed or session rules taken
/// away (in order), the default, the limits, the host blocks and the
/// lists unchanged.
fn only_ending_rules_removed(before: &RuleSetV2, after: &RuleSetV2) -> bool {
    if before.default != after.default
        || before.limits != after.limits
        || before.hosts != after.hosts
        || before.lists != after.lists
    {
        return false;
    }
    let mut kept = after.rules.iter().peekable();
    for r in &before.rules {
        if kept.peek() == Some(&r) {
            kept.next();
        } else if !(r.temporary || r.until.is_some()) {
            return false;
        }
    }
    kept.next().is_none()
}

/// The one entry of a keyed part (limits, host blocks, lists) that
/// differs between `before` and `after`; None if more than one differs.
fn one_keyed<T: Clone + PartialEq>(
    before: &[T],
    after: &[T],
    key_of: fn(&T) -> &RawStr,
) -> Option<(RawStr, Option<T>, Option<T>)> {
    let mut keys: Vec<&RawStr> = before.iter().chain(after).map(key_of).collect();
    keys.sort();
    keys.dedup();
    let of = |set: &[T], k: &RawStr| set.iter().find(|x| key_of(x) == k).cloned();
    let mut changed = keys.into_iter().filter(|k| of(before, k) != of(after, k));
    let k = changed.next()?;
    if changed.next().is_some() {
        return None;
    }
    Some((k.clone(), of(before, k), of(after, k)))
}

/// The one change that turns `before` into `after`, or None if they are
/// the same. A single rule added, removed or changed, only the default,
/// only one limit, only one host block or only one list get their own
/// type; everything else is `rules-replaced`.
pub fn diff(before: &RuleSetV2, after: &RuleSetV2) -> Option<Change> {
    if before == after {
        return None;
    }
    let replaced = || {
        Change::RulesReplaced(RulesReplacedV2 {
            before: before.clone(),
            after: after.clone(),
        })
    };
    let parts = [
        before.rules != after.rules,
        before.default != after.default,
        before.limits != after.limits,
        before.hosts != after.hosts,
        before.lists != after.lists,
    ];
    if parts.iter().filter(|p| **p).count() > 1 {
        return Some(replaced());
    }
    if parts[0] {
        let (b, a) = (&before.rules, &after.rules);
        // The first and the last position that differ.
        let first = b.iter().zip(a).take_while(|(x, y)| x == y).count();
        let tail = b[first..]
            .iter()
            .rev()
            .zip(a[first..].iter().rev())
            .take_while(|(x, y)| x == y)
            .count();
        let (nb, na) = (b.len() - first - tail, a.len() - first - tail);
        let at = u32::try_from(first).ok()?;
        return Some(match (nb, na) {
            (0, 1) => Change::RuleAdded(RuleAddedV1 {
                at,
                after: a[first].clone(),
            }),
            (1, 0) => Change::RuleRemoved(RuleRemovedV1 {
                at,
                before: b[first].clone(),
            }),
            (1, 1) => Change::RuleChanged(RuleChangedV1 {
                at,
                before: b[first].clone(),
                after: a[first].clone(),
            }),
            _ => replaced(),
        });
    }
    if parts[1] {
        return Some(Change::DefaultSet(DefaultSetV1 {
            before: before.default.clone(),
            after: after.default.clone(),
        }));
    }
    let one = if parts[2] {
        one_keyed(&before.limits, &after.limits, |l| &l.exe)
            .map(|(exe, before, after)| Change::LimitSet(LimitSetV1 { exe, before, after }))
    } else if parts[3] {
        one_keyed(&before.hosts, &after.hosts, |h| &h.pattern).map(|(pattern, before, after)| {
            Change::HostBlockSet(HostBlockSetV1 {
                pattern,
                before,
                after,
            })
        })
    } else {
        one_keyed(&before.lists, &after.lists, |l| &l.path).map(|(path, before, after)| {
            Change::BlocklistSet(BlocklistSetV1 {
                path,
                before,
                after,
            })
        })
    };
    Some(one.unwrap_or_else(replaced))
}

#[cfg(test)]
mod tests;
