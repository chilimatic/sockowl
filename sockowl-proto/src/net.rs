//! Messages on the network between a host's relay, the hub and the UIs.
//!
//! # Framing
//!
//! An update of the transport (`sockowl-transport`, the body of one or
//! more frames) holds one or more envelopes. Each envelope is a 4-byte
//! big-endian length ([`ENVELOPE_LEN_PREFIX`]) and then one
//! [`NetEnvelopeV1`] in deterministic CBOR ([`crate::cbor`]): the type,
//! its version and the body, itself deterministic CBOR. The length is
//! checked against the rest of the update before any byte of the envelope
//! is decoded. There is no JSON on the network; the relay converts the
//! JSON lines of the local socket.
//!
//! # Four message types, one per direction
//!
//! - [`HostToHubV1`]: snapshots and deltas, log events, usage, alerts,
//!   listeners, problem reports, acks and state statements.
//! - [`HubToHostV1`]: signed requests, manifest data, beacons.
//! - [`UiToHubV1`]: subscriptions, signed writes, proposals, signatures,
//!   beacons, attestations.
//! - [`HubToUiV1`]: updates per host, state statements, problems,
//!   proposals, acks and conflicts.
//!
//! Each type decodes only from an envelope of its own type
//! ([`HostToHubV1::from_envelope`]), so the hub, which reads only that one
//! on a host session, cannot decode anything else from a host. A host has
//! no message that asks the hub or a UI to do something.
//!
//! The first envelope of each side is the hello ([`crate::hello`]); after
//! it each side writes the negotiated version of each type, and an
//! envelope of another version is refused.
//!
//! Signed structures (writes, acks, state statements, beacons, manifest
//! versions) travel as the CBOR bytes that were signed ([`Bytes`]); the
//! steps that make them decode and check them.
//!
//! # Times
//!
//! Hosts send ages (milliseconds before the send), never their clock. The
//! receiver stamps its own time.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::time::Instant;
use zeroize::Zeroizing;

use crate::cbor::{self, Bytes, CborError};
use crate::delta::UpdateV1;
use crate::event::ActorId;
use crate::hello::{HelloV1, TypeName};
use crate::limits::{ENVELOPE_LEN_PREFIX, MAX_LIST, MAX_UPDATE};
use crate::local::{Dir, LogEventV1, LogKind, NewListener, UsageV1};
use crate::rawstr::RawStr;
use crate::version::Versioned;

/// The current version of each network message type.
pub mod current {
    pub type HostToHub = super::HostToHubV1;
    pub type HubToHost = super::HubToHostV1;
    pub type UiToHub = super::UiToHubV1;
    pub type HubToUi = super::HubToUiV1;
    pub type Hello = crate::hello::HelloV1;
    pub type Envelope = super::NetEnvelopeV1;
}

/// One envelope in an update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetEnvelopeV1 {
    /// The message type, for example `sockowl/net/host-to-hub`.
    #[serde(rename = "type")]
    pub kind: TypeName,
    /// The version of that type.
    pub version: u16,
    /// The message, in deterministic CBOR.
    pub body: Bytes,
}

impl Versioned for NetEnvelopeV1 {
    const TYPE: &'static str = "sockowl/net/envelope";
    const VERSION: u16 = 1;
}
crate::versions!(NetEnvelopeV1);

/// Why an update or a message is refused. Each one closes the connection
/// and is a red problem for the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    /// The update is over [`MAX_UPDATE`] bytes.
    TooLarge,
    /// No envelope, or an envelope of length 0.
    Empty,
    /// The update ends inside a length or an envelope.
    Truncated,
    /// More than [`MAX_LIST`] envelopes.
    TooMany,
    /// An envelope of another message type.
    WrongType(TypeName),
    /// An envelope of another version than the negotiated one.
    WrongVersion { got: u16, want: u16 },
    /// A version this build cannot read or write.
    UnknownVersion(u16),
    /// More than one snapshot update in one transport update (per host,
    /// for `HubToUi`).
    TooManyUpdates,
    /// Snapshot updates faster than the [`UpdateBudget`] allows.
    UpdateRate,
    /// Bytes that are not deterministic CBOR or not the message type.
    Cbor(CborError),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::TooLarge => f.write_str("update too large"),
            NetError::Empty => f.write_str("empty update or envelope"),
            NetError::Truncated => f.write_str("update ends inside an envelope"),
            NetError::TooMany => f.write_str("too many envelopes"),
            NetError::WrongType(t) => write!(f, "unexpected message type {}", t.as_str()),
            NetError::WrongVersion { got, want } => {
                write!(f, "version {got}, negotiated {want}")
            }
            NetError::UnknownVersion(v) => write!(f, "unknown version {v}"),
            NetError::TooManyUpdates => f.write_str("more than one snapshot update"),
            NetError::UpdateRate => f.write_str("snapshot updates too often"),
            NetError::Cbor(e) => write!(f, "message: {e}"),
        }
    }
}

impl std::error::Error for NetError {}

impl From<CborError> for NetError {
    fn from(e: CborError) -> NetError {
        NetError::Cbor(e)
    }
}

/// The bytes of one update: each envelope with its length before it.
/// The result is cleared on drop.
pub fn write_update(envelopes: &[NetEnvelopeV1]) -> Result<Zeroizing<Vec<u8>>, NetError> {
    if envelopes.is_empty() {
        return Err(NetError::Empty);
    }
    if envelopes.len() > MAX_LIST {
        return Err(NetError::TooMany);
    }
    let parts = envelopes
        .iter()
        .map(|e| cbor::to_vec(e).map(Zeroizing::new))
        .collect::<Result<Vec<_>, _>>()?;
    let total = parts.iter().try_fold(0usize, |acc, p| {
        acc.checked_add(ENVELOPE_LEN_PREFIX + p.len())
            .filter(|&t| t <= MAX_UPDATE)
            .ok_or(NetError::TooLarge)
    })?;
    // One allocation of the final size: no copy is left behind by growth.
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    for p in &parts {
        let len = u32::try_from(p.len()).map_err(|_| NetError::TooLarge)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(p);
    }
    Ok(out)
}

/// The envelopes of one update. Each length is checked against the rest
/// of the update before its envelope is decoded; each envelope and its
/// body must be deterministic CBOR within the limits.
pub fn read_update(update: &[u8]) -> Result<Vec<NetEnvelopeV1>, NetError> {
    if update.len() > MAX_UPDATE {
        return Err(NetError::TooLarge);
    }
    if update.is_empty() {
        return Err(NetError::Empty);
    }
    let mut out = Vec::new();
    let mut rest = update;
    while !rest.is_empty() {
        if out.len() >= MAX_LIST {
            return Err(NetError::TooMany);
        }
        let (len, tail) = rest
            .split_first_chunk::<ENVELOPE_LEN_PREFIX>()
            .ok_or(NetError::Truncated)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| NetError::TooLarge)?;
        if len == 0 {
            return Err(NetError::Empty);
        }
        if len > tail.len() {
            return Err(NetError::Truncated);
        }
        let (raw, tail) = tail.split_at(len);
        let env: NetEnvelopeV1 = cbor::from_slice(raw)?;
        cbor::check(&env.body.0)?;
        out.push(env);
        rest = tail;
    }
    Ok(out)
}

fn to_envelope<T: Versioned + Serialize>(msg: &T, version: u16) -> Result<NetEnvelopeV1, NetError> {
    if version != T::VERSION {
        return Err(NetError::UnknownVersion(version));
    }
    Ok(NetEnvelopeV1 {
        kind: TypeName::new(T::TYPE).map_err(|e| NetError::Cbor(CborError::Encode(e)))?,
        version,
        body: Bytes(cbor::to_vec(msg)?),
    })
}

fn from_envelope<T: Versioned + DeserializeOwned>(
    env: &NetEnvelopeV1,
    version: u16,
) -> Result<T, NetError> {
    if env.kind.as_str() != T::TYPE {
        return Err(NetError::WrongType(env.kind.clone()));
    }
    if env.version != version {
        return Err(NetError::WrongVersion {
            got: env.version,
            want: version,
        });
    }
    if env.version != T::VERSION {
        return Err(NetError::UnknownVersion(env.version));
    }
    Ok(cbor::from_slice(&env.body.0)?)
}

macro_rules! envelope_fns {
    ($t:ty) => {
        impl $t {
            /// This message in an envelope of the negotiated `version`.
            pub fn to_envelope(&self, version: u16) -> Result<NetEnvelopeV1, NetError> {
                to_envelope(self, version)
            }

            /// The message in `env`, which must be of this type and of the
            /// negotiated `version`.
            pub fn from_envelope(env: &NetEnvelopeV1, version: u16) -> Result<Self, NetError> {
                from_envelope(env, version)
            }
        }
    };
}

envelope_fns!(HostToHubV1);
envelope_fns!(HubToHostV1);
envelope_fns!(UiToHubV1);
envelope_fns!(HubToUiV1);
envelope_fns!(HelloV1);

/// Most transport updates with a snapshot update per second, on average:
/// one per tick at the shortest tick of the transport (100 ms). A sender
/// sends at most one snapshot update per tick.
pub const UPDATES_PER_SECOND: u64 = 10;

/// Most transport updates with a snapshot update at once, after an idle
/// time: two seconds at the shortest tick. Updates that the network
/// holds back and then gives at once use it.
pub const UPDATES_BURST: u64 = 20;

/// The time budget of snapshot updates of one session: a token bucket of
/// [`UPDATES_PER_SECOND`] and [`UPDATES_BURST`], with the time from the
/// caller. [`host_to_hub`] and [`hub_to_ui`] take one token for each
/// transport update that has a snapshot update in it.
///
/// Each snapshot update can make the receiver copy and decode a whole
/// tree. One per transport update does not bound that work, because a
/// peer can send many small transport updates in one tick; this budget
/// does. A correct sender never goes over it.
#[derive(Debug, Clone)]
pub struct UpdateBudget {
    /// Nanoseconds of credit, at most `UPDATES_BURST` tokens.
    credit: u64,
    last: Instant,
}

/// Nanoseconds of credit one token costs.
const UPDATE_COST: u64 = 1_000_000_000 / UPDATES_PER_SECOND;

impl UpdateBudget {
    /// A full budget, for a new session.
    pub fn new(now: Instant) -> UpdateBudget {
        UpdateBudget {
            credit: UPDATE_COST * UPDATES_BURST,
            last: now,
        }
    }

    /// Refills, then takes one token, or gives [`NetError::UpdateRate`].
    fn take(&mut self, now: Instant) -> Result<(), NetError> {
        let gained = now.saturating_duration_since(self.last).as_nanos();
        let gained = u64::try_from(gained).unwrap_or(u64::MAX);
        self.credit = self
            .credit
            .saturating_add(gained)
            .min(UPDATE_COST * UPDATES_BURST);
        self.last = self.last.max(now);
        if self.credit < UPDATE_COST {
            return Err(NetError::UpdateRate);
        }
        self.credit -= UPDATE_COST;
        Ok(())
    }
}

/// The messages of one transport update from a host's relay, in order.
/// Every envelope must be a `HostToHub` of the negotiated `version` (the
/// caller takes the hello out of the first update before), and at most
/// one is an [`HostToHubV1::Update`]. An update takes a token of the
/// session's `budget` at `now`; with none left it is a protocol error.
pub fn host_to_hub(
    envelopes: &[NetEnvelopeV1],
    version: u16,
    budget: &mut UpdateBudget,
    now: Instant,
) -> Result<Vec<HostToHubV1>, NetError> {
    let mut out = Vec::with_capacity(envelopes.len());
    let mut updates = 0usize;
    for e in envelopes {
        let m = HostToHubV1::from_envelope(e, version)?;
        if matches!(m, HostToHubV1::Update(_)) {
            updates += 1;
            if updates > 1 {
                return Err(NetError::TooManyUpdates);
            }
        }
        out.push(m);
    }
    if updates > 0 {
        budget.take(now)?;
    }
    Ok(out)
}

/// The messages of one transport update from the hub to a UI, in order:
/// every envelope a `HubToUi` of the negotiated `version`, and at most one
/// [`HubToUiV1::Host`] per host. A transport update with any `Host` takes
/// one token of the session's `budget` at `now` (the hub sends the
/// updates of all hosts of one tick together); with none left it is a
/// protocol error.
pub fn hub_to_ui(
    envelopes: &[NetEnvelopeV1],
    version: u16,
    budget: &mut UpdateBudget,
    now: Instant,
) -> Result<Vec<HubToUiV1>, NetError> {
    let mut out = Vec::with_capacity(envelopes.len());
    let mut hosts = std::collections::HashSet::new();
    for e in envelopes {
        let m = HubToUiV1::from_envelope(e, version)?;
        if let HubToUiV1::Host { host, .. } = &m
            && !hosts.insert(host.clone())
        {
            return Err(NetError::TooManyUpdates);
        }
        out.push(m);
    }
    if !hosts.is_empty() {
        budget.take(now)?;
    }
    Ok(out)
}

/// From a host's relay to the hub.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HostToHubV1 {
    /// A full snapshot or a delta.
    Update(UpdateV1),
    /// New connection log events, oldest first.
    Log(Vec<NetLogEvent>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
    /// A rate, new-country or new-device alert.
    Alert(NetAlert),
    /// A program bound a port that other hosts can reach.
    Listener(NetListener),
    /// A problem the host found itself, for example a clock that is not
    /// synchronized. Shown only; it never changes the hub. Untrusted: it
    /// has no subject and no severity; the hub makes the [`ProblemV1`]
    /// with [`HostProblem::into_problem`].
    Problem(HostProblem),
    /// A signed ack of a write (step S24): the signed CBOR bytes.
    Ack(Bytes),
    /// A signed state statement, `sockowl/state/v1` (step S25): the
    /// signed CBOR bytes.
    State(Bytes),
}

impl Versioned for HostToHubV1 {
    const TYPE: &'static str = "sockowl/net/host-to-hub";
    const VERSION: u16 = 1;
}
crate::versions!(HostToHubV1);

/// From the hub to a host's relay, which passes the signed bytes to
/// `sockowld`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HubToHostV1 {
    /// A signed write request of a controller: the signed CBOR bytes.
    Request(Bytes),
    /// A manifest version: the signed CBOR bytes.
    Manifest(Bytes),
    /// A head beacon of a controller: the signed CBOR bytes.
    Beacon(Bytes),
    /// The hub has no tree for this host (it saw a gap): send a full
    /// snapshot.
    NeedSnapshot,
}

impl Versioned for HubToHostV1 {
    const TYPE: &'static str = "sockowl/net/hub-to-host";
    const VERSION: u16 = 1;
}
crate::versions!(HubToHostV1);

/// From a UI to the hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum UiToHubV1 {
    /// Send the updates of these hosts (a full snapshot first).
    Subscribe(Vec<ActorId>),
    /// Stop the updates of these hosts.
    Unsubscribe(Vec<ActorId>),
    /// The UI has no tree for this host (it saw a gap): send a full
    /// snapshot.
    NeedSnapshot(ActorId),
    /// A signed write request: the signed CBOR bytes.
    Write(Bytes),
    /// A signed manifest change proposal: the signed CBOR bytes.
    Proposal(Bytes),
    /// A signature of a proposal: the signed CBOR bytes.
    Signature(Bytes),
    /// A head beacon: the signed CBOR bytes.
    Beacon(Bytes),
    /// A liveness attestation: the signed CBOR bytes.
    Attestation(Bytes),
}

impl Versioned for UiToHubV1 {
    const TYPE: &'static str = "sockowl/net/ui-to-hub";
    const VERSION: u16 = 1;
}
crate::versions!(UiToHubV1);

/// From the hub to a UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum HubToUiV1 {
    /// An update of one host's snapshot. The UI keeps one
    /// [`crate::delta::Decoder`] per host.
    Host { host: ActorId, update: UpdateV1 },
    /// The host's signed state statement: the signed CBOR bytes.
    State { host: ActorId, statement: Bytes },
    /// A problem of the fleet, a host or a controller.
    Problem(ProblemV1),
    /// A proposal to sign: the signed CBOR bytes.
    Proposal(Bytes),
    /// A host's signed ack of a write: the signed CBOR bytes.
    Ack { host: ActorId, ack: Bytes },
    /// A write that was refused because its base is old: the signed
    /// CBOR bytes.
    Conflict { host: ActorId, conflict: Bytes },
}

impl Versioned for HubToUiV1 {
    const TYPE: &'static str = "sockowl/net/hub-to-ui";
    const VERSION: u16 = 1;
}
crate::versions!(HubToUiV1);

/// One event of the connection log, with an age in place of a time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetLogEvent {
    /// Milliseconds since the event, when it was sent.
    pub age_ms: u64,
    pub kind: LogKind,
    pub dir: Option<Dir>,
    pub proto: u8,
    pub remote: IpAddr,
    pub port: u16,
    pub host: RawStr,
    pub pid: u32,
    pub comm: RawStr,
    pub exe: RawStr,
    pub ppid: u32,
    pub parent: RawStr,
    pub up: u64,
    pub down: u64,
}

impl NetLogEvent {
    /// The event as the relay sends it; `now` is the host's clock in Unix
    /// seconds.
    pub fn from_local(e: LogEventV1, now: u64) -> NetLogEvent {
        NetLogEvent {
            age_ms: now.saturating_sub(e.time).saturating_mul(1000),
            kind: e.kind,
            dir: e.dir,
            proto: e.proto,
            remote: e.remote,
            port: e.port,
            host: e.host,
            pid: e.pid,
            comm: e.comm,
            exe: e.exe,
            ppid: e.ppid,
            parent: e.parent,
            up: e.up,
            down: e.down,
        }
    }

    /// The event with a time of the receiver: `received_ms` is the
    /// receiver's clock in Unix milliseconds when the message came.
    pub fn into_local(self, received_ms: u64) -> LogEventV1 {
        LogEventV1 {
            time: received_ms.saturating_sub(self.age_ms) / 1000,
            kind: self.kind,
            dir: self.dir,
            proto: self.proto,
            remote: self.remote,
            port: self.port,
            host: self.host,
            pid: self.pid,
            comm: self.comm,
            exe: self.exe,
            ppid: self.ppid,
            parent: self.parent,
            up: self.up,
            down: self.down,
        }
    }
}

/// An alert of a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetAlert {
    /// Milliseconds since the alert, when it was sent.
    pub age_ms: u64,
    pub text: RawStr,
}

/// A new listener on a host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetListener {
    /// Milliseconds since the bind was seen, when it was sent.
    pub age_ms: u64,
    pub listener: NewListener,
}

/// How a problem is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    /// Needs a person; raises an alert.
    Red,
    /// Needs attention; raises an alert.
    Yellow,
    /// A state, not a fault (sleeping, dormant); no alert.
    Grey,
}

/// What a problem is about. The design lists them in "Problems are shown,
/// never fixed in silence".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProblemKind {
    /// The host is offline.
    Offline,
    /// The host sleeps (grey; yellow after 7 days).
    Sleeping,
    /// The membership ends in less than 14 days.
    MembershipExpiring,
    /// The membership ended; the host is read-only.
    MembershipExpired,
    /// A manifest, approval or write with an invalid signature.
    InvalidSignature,
    /// The binding of a member changed.
    BindingChanged,
    /// The same key in two confirmed sessions with two bindings.
    KeyInTwoSessions,
    /// A connection from a new network.
    NewNetwork,
    /// A controller is suspended.
    ControllerSuspended,
    /// An objection: both controllers are suspended until recovery.
    Objection,
    /// A controller is dormant.
    ControllerDormant,
    /// An attestation is not in the chain after 1 hour.
    AttestationMissing,
    /// A manifest change waits for signatures.
    ManifestChangePending,
    /// A confirmation deadline passed, or a person refused a change.
    ConfirmationMissed,
    /// Two conflicting manifest versions on the same parent.
    Fork,
    /// The host's head lags the controller's head for more than 5 minutes.
    HeadLag,
    /// No head beacon on the host for 10 minutes.
    NoHeadBeacon,
    /// The rules shown do not match the host's state statement.
    RulesMismatch,
    /// A write rate limit was hit.
    WriteRateLimit,
    /// The ledger of a host was rolled back.
    LedgerRolledBack,
    /// A recovery is pending.
    RecoveryPending,
    /// The peer's protocol version is too old.
    ProtocolTooOld,
    /// A manifest version cannot be decoded.
    ManifestUndecodable,
    /// The clocks differ by more than 60 s.
    ClockSkew,
    /// Local rule changes since the baseline.
    Drift,
    /// A message broke a rule; the connection was closed.
    BadMessage,
    /// A telemetry message of an unknown version was dropped.
    UnknownVersion,
    /// A store was rolled back (for example the hub's timestamps).
    StoreRolledBack,
    /// The hub's clock is behind those of many members.
    HubClockBehind,
    /// The host's snapshot is over the size limits of an update: its relay
    /// sends it without the traffic part (flows and rate history), or not
    /// at all.
    SnapshotReduced,
    /// The host's relay dropped log events, alerts or listeners: its queue
    /// was full (the hub was not reachable, or the host makes more than
    /// the session carries).
    LogIncomplete,
    /// A value of the hub's store fails its tag or its format check: the
    /// store was changed or damaged. The subject is the member the value
    /// belongs to, or None for the fleet (the manifest).
    StoreDamaged,
}

impl ProblemKind {
    /// How the problem is shown when nothing else is known.
    pub fn default_severity(self) -> Severity {
        use ProblemKind::*;
        match self {
            Sleeping | ControllerDormant => Severity::Grey,
            MembershipExpiring
            | NewNetwork
            | ManifestChangePending
            | HeadLag
            | WriteRateLimit
            | ProtocolTooOld
            | ClockSkew
            | Drift
            | UnknownVersion
            | SnapshotReduced
            | LogIncomplete => Severity::Yellow,
            Offline | MembershipExpired | InvalidSignature | BindingChanged | KeyInTwoSessions
            | ControllerSuspended | Objection | AttestationMissing | ConfirmationMissed | Fork
            | NoHeadBeacon | RulesMismatch | LedgerRolledBack | RecoveryPending
            | ManifestUndecodable | BadMessage | StoreRolledBack | HubClockBehind
            | StoreDamaged => Severity::Red,
        }
    }
}

/// A problem, as all later steps show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProblemV1 {
    pub kind: ProblemKind,
    pub severity: Severity,
    /// The host or controller it is about; None for the whole fleet.
    pub subject: Option<ActorId>,
    /// Milliseconds since the problem started, when it was sent.
    pub age_ms: u64,
    /// More text, for example `cannot read manifest v4`. Untrusted when
    /// it comes from a host.
    pub detail: RawStr,
}

/// A problem a host reports about itself. It has no subject and no
/// severity: the hub sets the subject to the sending host and the
/// severity to the default of the kind ([`HostProblem::into_problem`]),
/// so a host cannot report a problem of another member or raise a color.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProblem {
    pub kind: ProblemKind,
    /// Milliseconds since the problem started, when it was sent.
    pub age_ms: u64,
    /// More text. Untrusted.
    pub detail: RawStr,
}

/// The kinds a host may report about itself. The hub finds the others
/// itself.
pub const HOST_REPORTABLE: [ProblemKind; 10] = [
    ProblemKind::ClockSkew,
    ProblemKind::Drift,
    ProblemKind::ManifestUndecodable,
    ProblemKind::ProtocolTooOld,
    ProblemKind::UnknownVersion,
    ProblemKind::BadMessage,
    ProblemKind::NoHeadBeacon,
    ProblemKind::LedgerRolledBack,
    ProblemKind::SnapshotReduced,
    ProblemKind::LogIncomplete,
];

impl HostProblem {
    /// The problem as the hub shows it: about `host` (the sender of the
    /// session), with the default severity of its kind. None for a kind
    /// a host may not report ([`HOST_REPORTABLE`]).
    pub fn into_problem(self, host: ActorId) -> Option<ProblemV1> {
        HOST_REPORTABLE
            .contains(&self.kind)
            .then(|| ProblemV1::new(self.kind, Some(host), self.age_ms, self.detail))
    }
}

impl ProblemV1 {
    /// A problem with the default severity of its kind.
    pub fn new(kind: ProblemKind, subject: Option<ActorId>, age_ms: u64, detail: RawStr) -> Self {
        ProblemV1 {
            kind,
            severity: kind.default_severity(),
            subject,
            age_ms,
            detail,
        }
    }
}

#[cfg(test)]
mod tests;
