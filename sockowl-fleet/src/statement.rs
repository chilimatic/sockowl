//! State statements and head beacons (step S25, design "Ordering and
//! forks").
//!
//! - [`StateV1`] (`sockowl/state/v1`): a host states its revision, its
//!   manifest head, its clock and a counter that never goes down, signed
//!   with its host key. `sockowld` sends one about once a minute
//!   ([`Timing::state_every`]) and after every change. The hub checks it, stores
//!   the newest of each host and passes it to the UIs; a host whose head
//!   lags the hub's for more than [`Timing::head_lag_limit`] is a yellow
//!   problem.
//! - [`BeaconV1`] (`sockowl/beacon/v1`): a running controller client
//!   states the manifest head it knows, its clock and a counter, signed
//!   with its request key, about once a minute ([`Timing::beacon_every`]).
//!   The
//!   hub forwards it to every host. A host refuses every write when no
//!   beacon of an active controller came in the last
//!   [`Timing::beacon_window`] (check 7 of the signed writes).
//!
//! Both travel as [`SignedStatementV1`]: the signed map and its
//! signature.
//!
//! Clocks. The beacon window is measured with the monotonic clock of the
//! host (`Instant`) from the arrival of a counted beacon, so a step of the
//! wall clock cannot open or close it. The wall clock bounds only which
//! beacons are counted: `time` at most [`Timing::max_ahead`] ahead of
//! the host's clock and at most [`Timing::max_beacon_age`] behind it
//! ([`Timing::beacon_time`]). A clock that is off by more than that makes the
//! host count no beacon, so it refuses writes (fail closed); it never
//! makes an old beacon count. A beacon can therefore keep writes open
//! for at most max beacon age + beacon window (+ max ahead) after it was
//! signed: 12 minutes (13 with the clock ahead) by default.
//!
//! Membership. Controllers have no `valid_until`: whether a controller is
//! active goes by its state word in the manifest
//! (`write::active_controller`), not by a clock. Only the host's own
//! `valid_until` is compared with the wall clock (its read-only test in
//! `sockowld`).
//!
//! Settings. The time values are local settings of each process
//! ([`Timing`], owner decision of 2026-12-30): `sockowld` reads them from
//! [`HOST_SETTINGS_FILE`] in its fleet directory, `sockowl-hub` from its
//! flags, `sockowl fleet beacon` from `--every`. They are not signed and
//! not the same on every host by force. The beacon window of the hosts
//! and the hub must be at least twice the beacon interval of the
//! controllers, or hosts refuse writes between two beacons.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sockowl_proto::cbor::{self, Bytes, CborError};
use sockowl_proto::event::ActorId;
use sockowl_proto::ledger::RevisionV1;
use sockowl_proto::{Hash, Versioned};

use crate::chain::ManifestState;
use crate::ledger::HostLedger;
use crate::manifest::MemberKind;
use crate::sign::{self, Context, KeyKind, PublicKey, SecretKey, SignError};
use crate::write;

/// Longest [`SignedStatementV1`] in bytes, checked before it is decoded.
pub const MAX_STATEMENT_BYTES: usize = 1024;

/// The file in the fleet directory of a host (`/etc/sockowl/fleet`) with
/// the local settings of `sockowld`: a `[timing]` table. No file: the
/// defaults.
pub const HOST_SETTINGS_FILE: &str = "fleet.toml";

/// The highest allowed `Timing::max_ahead`, in s. A host keeps the nonce
/// of a write until its expiry, at most this plus the life of a write
/// after now; at the relay's 4 writes a second that stays far below
/// `write::MAX_NONCES` (S25-R2-2).
pub const MAX_AHEAD_LIMIT_S: u64 = 120;

/// The time values of state statements, head beacons and writes. Local
/// settings of each process; [`Timing::validate`] holds their bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// A host sends a state statement this often, and after every
    /// change. 60 s, 10 s to 10 minutes.
    pub state_every: Duration,
    /// A controller client sends a head beacon this often. 60 s, 10 s
    /// to 10 minutes.
    pub beacon_every: Duration,
    /// A host refuses every write when no beacon of an active controller
    /// came in this time (check 7); the hub shows `NoHeadBeacon` after
    /// it. 10 minutes, 2 minutes to 1 hour. At least twice
    /// `beacon_every` of the controllers.
    pub beacon_window: Duration,
    /// A host whose head lags the hub's for longer is a yellow problem
    /// (hub only). 5 minutes, 1 minute to 1 hour.
    pub head_lag_limit: Duration,
    /// A beacon whose `time` is older than this by the receiver's clock
    /// is not counted: two beacon intervals, so a beacon that waited in a
    /// queue still counts, but one kept back and sent again later does
    /// not. 2 minutes, 30 s to 10 minutes, at most `beacon_window`.
    pub max_beacon_age: Duration,
    /// How far the `time` of a beacon and the `issued_at` of a write may
    /// be ahead of this clock. 60 s, 5 s to [`MAX_AHEAD_LIMIT_S`].
    pub max_ahead: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            state_every: Duration::from_secs(60),
            beacon_every: Duration::from_secs(60),
            beacon_window: Duration::from_secs(600),
            head_lag_limit: Duration::from_secs(300),
            max_beacon_age: Duration::from_secs(120),
            max_ahead: Duration::from_secs(60),
        }
    }
}

impl Timing {
    /// Err with a message when a value is out of its bounds (in s), or
    /// `max_beacon_age` is longer than `beacon_window`.
    pub fn validate(&self) -> Result<(), String> {
        let values = [
            ("state interval", self.state_every, 10, 600),
            ("beacon interval", self.beacon_every, 10, 600),
            ("beacon window", self.beacon_window, 120, 3600),
            ("head lag limit", self.head_lag_limit, 60, 3600),
            ("max beacon age", self.max_beacon_age, 30, 600),
            ("max ahead", self.max_ahead, 5, MAX_AHEAD_LIMIT_S),
        ];
        for (name, v, min, max) in values {
            if v < Duration::from_secs(min) || v > Duration::from_secs(max) {
                return Err(format!(
                    "{name} must be {min} to {max} s, not {} s",
                    v.as_secs()
                ));
            }
        }
        if self.max_beacon_age > self.beacon_window {
            return Err(format!(
                "max beacon age ({} s) must not be longer than the beacon window ({} s)",
                self.max_beacon_age.as_secs(),
                self.beacon_window.as_secs()
            ));
        }
        Ok(())
    }

    /// `max_ahead` in ms.
    pub fn max_ahead_ms(&self) -> u64 {
        u64::try_from(self.max_ahead.as_millis()).unwrap_or(u64::MAX)
    }

    /// Whether a beacon signed at `time` counts at `now_ms` (both ms since
    /// the Unix epoch): at most `max_ahead` ahead and at most
    /// `max_beacon_age` behind. Err with the reason.
    pub fn beacon_time(&self, time: u64, now_ms: u64) -> Result<(), &'static str> {
        if time > now_ms.saturating_add(self.max_ahead_ms()) {
            return Err("beacon time too far ahead of this clock");
        }
        let age = u64::try_from(self.max_beacon_age.as_millis()).unwrap_or(u64::MAX);
        if now_ms.saturating_sub(time) > age {
            return Err("beacon too old by this clock");
        }
        Ok(())
    }

    /// The settings of `sockowld` from the text of
    /// [`HOST_SETTINGS_FILE`]: a `[timing]` table with `state_every_s`,
    /// `beacon_window_s`, `max_beacon_age_s` and `max_ahead_s`. A missing
    /// key is its default; an unknown key or table is an error, and so is
    /// a value out of bounds.
    pub fn parse_host(text: &str) -> Result<Timing, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            #[serde(default)]
            timing: Table,
        }
        #[derive(Deserialize, Default)]
        #[serde(deny_unknown_fields)]
        struct Table {
            state_every_s: Option<u64>,
            beacon_window_s: Option<u64>,
            max_beacon_age_s: Option<u64>,
            max_ahead_s: Option<u64>,
        }
        let f: File = toml::from_str(text).map_err(|e| e.message().trim().to_string())?;
        let mut t = Timing::default();
        let set = |d: &mut Duration, v: Option<u64>| {
            if let Some(s) = v {
                *d = Duration::from_secs(s);
            }
        };
        set(&mut t.state_every, f.timing.state_every_s);
        set(&mut t.beacon_window, f.timing.beacon_window_s);
        set(&mut t.max_beacon_age, f.timing.max_beacon_age_s);
        set(&mut t.max_ahead, f.timing.max_ahead_s);
        t.validate()?;
        Ok(t)
    }
}

/// A state statement of a host, `sockowl/state/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateV1 {
    /// Always `sockowl/state/v1`.
    pub ctx: Context,
    pub fleet: Hash,
    /// The host that states it.
    pub host: ActorId,
    /// The host's revision: the counter and the rule-set hash.
    pub rev: RevisionV1,
    /// The host's verified manifest head.
    pub head: Hash,
    /// The host's clock, ms since the Unix epoch.
    pub time: u64,
    /// Grows with each statement and never goes down (stored on the
    /// host).
    pub counter: u64,
}

/// A head beacon of a controller client, `sockowl/beacon/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeaconV1 {
    /// Always `sockowl/beacon/v1`.
    pub ctx: Context,
    pub fleet: Hash,
    /// The controller that signs it with its request key.
    pub by: ActorId,
    /// The manifest head the client knows.
    pub head: Hash,
    /// The client's clock, ms since the Unix epoch.
    pub time: u64,
    /// Grows with each beacon of this member.
    pub counter: u64,
}

/// A state statement or a beacon as it travels: the signed map and its
/// signature. The bytes of `HostToHubV1::State`, `HubToUiV1::State`,
/// `UiToHubV1::Beacon` and `HubToHostV1::Beacon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStatementV1 {
    pub body: Bytes,
    pub sig: Bytes,
}

impl Versioned for SignedStatementV1 {
    const TYPE: &'static str = "sockowl/statement/signed";
    const VERSION: u16 = 1;
}
sockowl_proto::versions!(SignedStatementV1);

/// Why a state statement or a beacon was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementError {
    /// Over [`MAX_STATEMENT_BYTES`].
    TooLarge,
    Cbor(CborError),
    /// Not the expected context.
    WrongContext,
    /// The signer is not a member with the right key, or not the member
    /// expected.
    UnknownSigner,
    /// The signer of a beacon is not an active controller.
    NotController,
    Signature(SignError),
}

impl fmt::Display for StatementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StatementError::TooLarge => f.write_str("statement too large"),
            StatementError::Cbor(e) => write!(f, "statement: {e}"),
            StatementError::WrongContext => f.write_str("not the expected statement"),
            StatementError::UnknownSigner => {
                f.write_str("the signer is not the expected member of the fleet")
            }
            StatementError::NotController => {
                f.write_str("the signer of the beacon is not an active controller")
            }
            StatementError::Signature(e) => write!(f, "statement signature: {e}"),
        }
    }
}

impl std::error::Error for StatementError {}

impl From<CborError> for StatementError {
    fn from(e: CborError) -> Self {
        StatementError::Cbor(e)
    }
}

impl From<SignError> for StatementError {
    fn from(e: SignError) -> Self {
        match e {
            SignError::WrongContext => StatementError::WrongContext,
            e => StatementError::Signature(e),
        }
    }
}

fn wrap(raw: &[u8], sig: &[u8]) -> Result<Vec<u8>, SignError> {
    Ok(cbor::to_vec(&SignedStatementV1 {
        body: Bytes(raw.to_vec()),
        sig: Bytes(sig.to_vec()),
    })?)
}

/// Signs a state statement with the host key of `ledger`. The bytes of a
/// [`SignedStatementV1`].
pub fn sign_state(ledger: &HostLedger, s: StateV1) -> Result<Vec<u8>, SignError> {
    let (raw, sig) = ledger.sign_answer(s)?;
    wrap(&raw, &sig)
}

/// Signs a head beacon with the request key `key`. The bytes of a
/// [`SignedStatementV1`].
pub fn sign_beacon(key: &SecretKey, b: BeaconV1) -> Result<Vec<u8>, SignError> {
    if key.kind() != KeyKind::Request {
        return Err(SignError::WrongKeyType);
    }
    let s = sign::sign(key, b)?;
    wrap(s.raw(), s.sig())
}

fn decode(bytes: &[u8]) -> Result<SignedStatementV1, StatementError> {
    if bytes.len() > MAX_STATEMENT_BYTES {
        return Err(StatementError::TooLarge);
    }
    Ok(cbor::from_slice(bytes)?)
}

/// The signer and the `head` a beacon names, read without checking its
/// signature: only to decide whether the receiver should fetch a newer
/// head when the signer is not known at its own head (code review CR-1),
/// and to name the claimed signer of a bad signature.
pub fn unchecked_beacon_ref(bytes: &[u8]) -> Option<(ActorId, Hash)> {
    let s = decode(bytes).ok()?;
    #[derive(Deserialize)]
    struct Head {
        by: ActorId,
        head: Hash,
    }
    if sign::context_of(&s.body.0).ok()? != Context::Beacon {
        return None;
    }
    cbor::from_slice::<Head>(&s.body.0).ok().map(|h| (h.by, h.head))
}

/// The `head` a state statement or a beacon names, read without checking
/// its signature: a bad signature counts as one only for a frame on the
/// receiver's own head (code review CR-14).
pub fn unchecked_statement_head(bytes: &[u8]) -> Option<Hash> {
    let s = decode(bytes).ok()?;
    #[derive(Deserialize)]
    struct Head {
        head: Hash,
    }
    cbor::from_slice::<Head>(&s.body.0).ok().map(|h| h.head)
}

/// Checks a state statement against the manifest state `st`: the host it
/// names is a host member with a host key (`from`, if given, must be that
/// host), and the host key signature checks. The checked statement.
pub fn verify_state(
    st: &ManifestState,
    from: Option<&ActorId>,
    bytes: &[u8],
) -> Result<StateV1, StatementError> {
    let s = decode(bytes)?;
    #[derive(Deserialize)]
    struct Head {
        host: ActorId,
    }
    if sign::context_of(&s.body.0)? != Context::State {
        return Err(StatementError::WrongContext);
    }
    let head: Head = cbor::from_slice(&s.body.0)?;
    if from.is_some_and(|f| *f != head.host) {
        return Err(StatementError::UnknownSigner);
    }
    let key = st
        .member(&head.host)
        .filter(|e| !e.is_removed() && e.member().kind == MemberKind::Host)
        .and_then(|e| e.member().host_key)
        .ok_or(StatementError::UnknownSigner)?;
    let key = PublicKey::from_bytes(KeyKind::Host, &key.0)?;
    let v = sign::verify::<StateV1>(&key, Context::State, &st.fleet(), s.body.0, &s.sig.0)?;
    Ok(v.into_parts().1)
}

/// Checks a head beacon against the manifest state `st`: the member it
/// names has a request key (`from`, if given, must be that member), the
/// signature checks, and the member is an active controller. The checked
/// beacon. Its head, time and counter are the receiver's to judge.
pub fn verify_beacon(
    st: &ManifestState,
    from: Option<&ActorId>,
    bytes: &[u8],
) -> Result<BeaconV1, StatementError> {
    let s = decode(bytes)?;
    #[derive(Deserialize)]
    struct Head {
        by: ActorId,
    }
    if sign::context_of(&s.body.0)? != Context::Beacon {
        return Err(StatementError::WrongContext);
    }
    let head: Head = cbor::from_slice(&s.body.0)?;
    if from.is_some_and(|f| *f != head.by) {
        return Err(StatementError::UnknownSigner);
    }
    let entry = st
        .member(&head.by)
        .filter(|e| !e.is_removed())
        .ok_or(StatementError::UnknownSigner)?;
    let rk = entry
        .member()
        .request_key
        .ok_or(StatementError::UnknownSigner)?;
    let key = PublicKey::from_bytes(KeyKind::Request, &rk.0)?;
    let v = sign::verify::<BeaconV1>(&key, Context::Beacon, &st.fleet(), s.body.0, &s.sig.0)?;
    if !write::active_controller(entry) {
        return Err(StatementError::NotController);
    }
    Ok(v.into_parts().1)
}

#[cfg(test)]
mod tests;
