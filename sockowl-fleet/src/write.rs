//! Signed writes: `sockowl/write/v1` (design "Signed writes").
//!
//! A controller's UI signs a [`WriteV1`] map with its request key, and
//! with its controller key too for a write that is not narrowing. The
//! map, its signatures and the signer's name travel together as one
//! [`SignedWriteV1`] (the bytes of `UiToHubV1::Write` and
//! `HubToHostV1::Request`). The hub checks the request key signature and
//! the role ([`check_at_hub`]) and forwards the bytes; the relay passes
//! them unchanged; `sockowld` on the target host checks them itself.
//!
//! [`check`] runs the checks 1 to 7 of the design on a host, in order:
//!
//! 1. the request key signature, against the host's own verified head;
//! 2. the signer is an active controller (not suspended, not dormant),
//!    with the `capture` right for `StartCapture` and `StopCapture`; a
//!    controller key
//!    signature, if there is one, must be valid too;
//! 3. the target host id;
//! 4. the times: `issued_at` not before the floor (the start of
//!    `sockowld`, or later, see [`read_floor`]), not more than
//!    [`HostCheck::max_ahead_ms`] after this clock; `expiry` not past and at most
//!    [`MAX_LIFETIME_MS`] after `issued_at`;
//! 5. the nonce was not seen since the start ([`Nonces`]);
//! 6. the signer's head: the host's head, else "stale head" (an older
//!    version of this chain) or "unknown head" (the host does not have
//!    it yet). An unknown head is found before check 5 and does not use
//!    the nonce: the host fetches that head and checks the write again;
//! 7. a head beacon of an active controller in the beacon window
//!    (`crate::statement::Timing::beacon_window`). The caller measures
//!    this window with a monotonic clock.
//!
//! The class (check 8), the content binding (9), the rate limit (10,
//! [`RateLimit`]) and `base_rev` (11) need the rules of the host: the
//! daemon checks them.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::Path;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use sockowl_proto::cbor::{self, Bytes, CborError};
use sockowl_proto::event::ActorId;
use sockowl_proto::fsm::Role as FsmRole;
use sockowl_proto::ledger::{RevisionV1, RuleSetV2};
use sockowl_proto::local::{
    Action, Answer, AskId, BlockTarget, DestId, Match, Place, RuleTime, Scope, Target,
};
use sockowl_proto::{Hash, RawStr, Versioned};

use crate::chain::{Chain, Entry, ManifestState};
use crate::keyfile::{self, Replace};
use crate::manifest::{MemberKind, MemberV1, Role};
use crate::sign::{self, Context, KeyKind, PublicKey, SecretKey, SignError};

/// Longest time from `issued_at` to `expiry`.
pub const MAX_LIFETIME_MS: u64 = 5 * 60 * 1000;

/// Longest [`SignedWriteV1`] in bytes, checked before it is decoded.
pub const MAX_WRITE_BYTES: usize = 64 * 1024;

/// Rule changes per request key and host in one minute (a setting of
/// the design; this is its default). A write counts as one; a write with
/// only the request key counts the rules it adds ([`RateLimit::take`]),
/// so a controller-signed write of many rules is not refused for ever.
pub const WRITES_PER_MINUTE: usize = 30;

/// Most rules in one write that has only the request key. More rules in
/// one write need the controller key too.
pub const MAX_NARROWING_RULES: usize = 16;

/// Most nonces a host keeps. Each is kept until its write expires, so at
/// most [`WRITES_PER_MINUTE`] times 5 per request key: this is room for
/// many controllers. When it is full, new writes are refused (fail
/// closed) until old nonces expire.
pub const MAX_NONCES: usize = 4096;

/// The file in the fleet state directory with the newest `issued_at` of
/// an accepted write.
pub const FLOOR_FILE: &str = "write.floor";

/// 16 random bytes. In CBOR a byte string.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nonce(pub [u8; 16]);

impl Nonce {
    /// A new random nonce.
    pub fn random() -> Result<Nonce, getrandom::Error> {
        let mut n = [0u8; 16];
        getrandom::fill(&mut n)?;
        Ok(Nonce(n))
    }
}

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Nonce({})", cbor::hex(&self.0))
    }
}

impl Serialize for Nonce {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Nonce {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Nonce;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("16 bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Nonce, E> {
                Ok(Nonce(
                    v.try_into()
                        .map_err(|_| E::invalid_length(v.len(), &self))?,
                ))
            }
        }
        d.deserialize_bytes(V)
    }
}

/// The request of a write: the requests of the local socket that a
/// controller may send to a host. No floats (deterministic CBOR): a
/// bandwidth limit is in bytes per second. The requests of root and the
/// fleet processes (manifest delivery, head, restart, ledger open) are
/// never writes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WriteRequestV1 {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    /// Remove rule `id` if its hash is `hash`.
    RemoveRule { id: u32, hash: Hash },
    /// Rule `id`, if its hash is `hash`, ends `secs` from now; None: it
    /// never ends.
    SetRuleTimer {
        id: u32,
        hash: Hash,
        secs: Option<u64>,
    },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost { pattern: RawStr, comment: RawStr },
    /// Remove the host block or host block list `id` if its pattern (or
    /// the list's path) is `name`.
    RemoveHost { id: u32, name: RawStr },
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Answer a question for one of its destinations, if `exe` and `dest`
    /// are those of the open question.
    Answer {
        question: AskId,
        exe: RawStr,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    /// Start a capture; `replace` is the id of the running capture it
    /// ends.
    StartCapture {
        target: Target,
        replace: Option<u64>,
    },
    /// Stop the capture with this id.
    StopCapture { id: u64 },
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the limit of an exe, in bytes per
    /// second.
    SetLimit {
        exe: RawStr,
        up_bps: Option<u64>,
        down_bps: Option<u64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, RawStr)>,
        time: RuleTime,
        place: Place,
    },
    /// Puts this full rule set in place of the host's (step S24; a revert
    /// to a baseline): the rules with their origins and end times, the
    /// default, the limits, the host blocks and the lists. Whatever is not
    /// in it goes, timed and learned rules too. Needs the controller key.
    ReplaceRules { rules: RuleSetV2 },
    /// Accepts the host's rules at revision `rev` (counter and hash) as
    /// the new baseline (step S24). Needs the controller key.
    AcceptBaseline { rev: RevisionV1 },
}

/// The signed map of a write. Every key is always written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteV1 {
    /// Always `sockowl/write/v1`.
    pub ctx: Context,
    pub fleet: Hash,
    /// The target host's member name.
    pub host: ActorId,
    /// The revision counter the write is based on; None for a write that
    /// changes no rules (capture, port check, scan, wake, an answer once).
    pub base_rev: Option<u64>,
    /// The signer's manifest head.
    pub head: Hash,
    /// When it was signed, ms since the Unix epoch.
    pub issued_at: u64,
    pub nonce: Nonce,
    /// Not valid after this time, ms since the Unix epoch.
    pub expiry: u64,
    pub request: WriteRequestV1,
}

/// A write as it travels: the signer, the signed map and its
/// signatures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedWriteV1 {
    /// The member that signed it; its keys come from the manifest.
    pub by: ActorId,
    /// The [`WriteV1`] map, as signed.
    pub write: Bytes,
    /// The request key signature over `write`.
    pub sig: Bytes,
    /// The controller key signature over the same bytes; None for a
    /// narrowing write.
    pub controller_sig: Option<Bytes>,
}

impl Versioned for SignedWriteV1 {
    const TYPE: &'static str = "sockowl/write/signed";
    const VERSION: u16 = 1;
}
sockowl_proto::versions!(SignedWriteV1);

/// Signs `write` with the request key, and with the controller key if
/// one is given, for the member `by`. The bytes of a [`SignedWriteV1`].
pub fn sign(
    by: ActorId,
    write: WriteV1,
    request: &SecretKey,
    controller: Option<&SecretKey>,
) -> Result<Vec<u8>, SignError> {
    if request.kind() != KeyKind::Request
        || controller.is_some_and(|c| c.kind() != KeyKind::Controller)
    {
        return Err(SignError::WrongKeyType);
    }
    let signed = sign::sign(request, write)?;
    let controller_sig = match controller {
        Some(c) => Some(Bytes(sign::sign_bytes(c, signed.raw())?.to_vec())),
        None => None,
    };
    let out = SignedWriteV1 {
        by,
        write: Bytes(signed.raw().to_vec()),
        sig: Bytes(signed.sig().to_vec()),
        controller_sig,
    };
    Ok(cbor::to_vec(&out)?)
}

/// Why a write was refused. Nothing of it was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// Over [`MAX_WRITE_BYTES`].
    TooLarge,
    /// Not a [`SignedWriteV1`] with a [`WriteV1`] in it.
    Cbor(CborError),
    /// Check 1: the signer is not a member with a request key.
    UnknownSigner,
    /// Check 1 or 2: a signature does not check.
    Signature(SignError),
    /// Check 2: the signer is not an active controller.
    NotController,
    /// Check 2: `StartCapture` or `StopCapture` without the `capture`
    /// right.
    NoCaptureRight,
    /// Check 3: another host.
    WrongHost,
    /// Check 4: a time rule.
    Time(&'static str),
    /// Check 5: the nonce was seen since the start.
    Replay,
    /// Check 5: the nonce table is full.
    Busy,
    /// Check 6: the signer's head is older than the host's.
    StaleHead,
    /// Check 6: the host does not have the signer's head.
    UnknownHead,
    /// Check 1 or 2 failed (the signer is not known, has another key or
    /// is no controller at the host's head) and the write names a head
    /// the host does not have: the signer may be new in that head. The
    /// host asks for that head and drops the write without a signed
    /// answer (its signature could not be checked); the hub sends it
    /// again once the host states that head (owner decision 2026-12-30).
    SignerAtUnknownHead,
    /// Check 7: no recent head beacon.
    NoBeacon,
    /// Hub: the session's member is not the signer.
    NotSigner,
    /// Hub: the target is not a host member.
    UnknownHost,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::TooLarge => f.write_str("write too large"),
            WriteError::Cbor(e) => write!(f, "write: {e}"),
            WriteError::UnknownSigner => {
                f.write_str("the signer is not a member with a request key")
            }
            WriteError::Signature(e) => write!(f, "write signature: {e}"),
            WriteError::NotController => f.write_str("the signer is not an active controller"),
            WriteError::NoCaptureRight => f.write_str("the signer has no capture right"),
            WriteError::WrongHost => f.write_str("the write is for another host"),
            WriteError::Time(why) => write!(f, "write time: {why}"),
            WriteError::Replay => f.write_str("the write was seen before (replay)"),
            WriteError::Busy => f.write_str("too many recent writes: try again later"),
            WriteError::StaleHead => f.write_str(
                "stale head: the signer's manifest is older than the host's; sync and sign again",
            ),
            WriteError::UnknownHead => f.write_str(
                "unknown head: the host does not have the signer's manifest version yet",
            ),
            WriteError::SignerAtUnknownHead => f.write_str(
                "signer not known at this host's head; asked the hub for the newer head",
            ),
            WriteError::NoBeacon => {
                f.write_str("no head beacon of an active controller in the beacon window")
            }
            WriteError::NotSigner => {
                f.write_str("the write is not signed by this session's member")
            }
            WriteError::UnknownHost => f.write_str("the target is not a host of the fleet"),
        }
    }
}

impl std::error::Error for WriteError {}

impl From<CborError> for WriteError {
    fn from(e: CborError) -> Self {
        WriteError::Cbor(e)
    }
}

impl From<SignError> for WriteError {
    fn from(e: SignError) -> Self {
        WriteError::Signature(e)
    }
}

/// A write that passed checks 1 to 3 (signature, signer, decoded map).
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub by: ActorId,
    pub write: WriteV1,
    /// The controller key signed it too, and that signature checks.
    pub controller: bool,
    /// The signer's request key: the rate limit counts per key.
    pub request_key: [u8; 32],
}

/// Checks 1 and 2 on the manifest state `st`: decodes the bytes, finds
/// the signer, checks its signatures and that it is an active controller.
fn verify_signer(
    st: &ManifestState,
    fleet: &Hash,
    bytes: &[u8],
) -> Result<(Verified, MemberV1), WriteError> {
    if bytes.len() > MAX_WRITE_BYTES {
        return Err(WriteError::TooLarge);
    }
    let w: SignedWriteV1 = cbor::from_slice(bytes)?;
    let entry = st
        .member(&w.by)
        .filter(|e| !e.is_removed())
        .ok_or(WriteError::UnknownSigner)?;
    let m = entry.member();
    let rk = m.request_key.ok_or(WriteError::UnknownSigner)?;
    let key = PublicKey::from_bytes(KeyKind::Request, &rk.0)?;
    let write = sign::verify::<WriteV1>(&key, Context::Write, fleet, w.write.0.clone(), &w.sig.0)?
        .into_parts()
        .1;
    if !active_controller(entry) {
        return Err(WriteError::NotController);
    }
    let controller = match &w.controller_sig {
        None => false,
        Some(sig) => {
            let ck = m.controller_key.ok_or(WriteError::NotController)?;
            let key = PublicKey::from_bytes(KeyKind::Controller, &ck.0)?;
            sign::verify::<WriteV1>(&key, Context::Write, fleet, w.write.0, &sig.0)?;
            true
        }
    };
    let capture = matches!(
        write.request,
        WriteRequestV1::StartCapture { .. } | WriteRequestV1::StopCapture { .. }
    );
    if capture && !m.capture {
        return Err(WriteError::NoCaptureRight);
    }
    Ok((
        Verified {
            by: w.by,
            write,
            controller,
            request_key: rk.0,
        },
        m.clone(),
    ))
}

/// Whether `e` is an active controller: a user with the role `control`
/// whose state word is a controller that may sign (not suspended, not
/// dormant, not removed). Writes and head beacons count only from one.
pub fn active_controller(e: &Entry) -> bool {
    let m = e.member();
    !e.is_removed()
        && m.kind == MemberKind::User
        && m.role == Role::Control
        && e.word().role() == FsmRole::Controller
        && e.word().may_sign()
}

/// The hub's check before it forwards a write: the signer is the member
/// of the session (`session`), its request key signature checks against
/// the hub's head, it is an active controller, and the target is a host
/// member. The target host.
pub fn check_at_hub(
    st: &ManifestState,
    session: &ActorId,
    bytes: &[u8],
) -> Result<ActorId, WriteError> {
    let (v, _) = verify_signer(st, &st.fleet(), bytes)?;
    if &v.by != session {
        return Err(WriteError::NotSigner);
    }
    let host = v.write.host;
    match st.member(&host) {
        Some(e) if !e.is_removed() && e.member().kind == MemberKind::Host => Ok(host),
        _ => Err(WriteError::UnknownHost),
    }
}

/// What a host checks a write against.
pub struct HostCheck<'a> {
    /// The host's verified chain.
    pub chain: &'a Chain,
    /// This host's member name.
    pub host: &'a ActorId,
    /// The lowest `issued_at` accepted: the start of `sockowld`, or the
    /// newest accepted `issued_at` of the last run plus one.
    pub floor_ms: u64,
    /// This clock, ms since the Unix epoch.
    pub now_ms: u64,
    /// How far `issued_at` may be ahead of this clock
    /// (`crate::statement::Timing::max_ahead`). Without this bound a write
    /// signed with a clock far ahead would pass check 4 again after a
    /// restart of `sockowld`.
    pub max_ahead_ms: u64,
    /// Check 7: a head beacon of an active controller arrived in the
    /// beacon window. `sockowld` measures it with `Instant`, so a step of
    /// the wall clock does not open or close the window.
    pub beacon: &'a dyn Fn(u64) -> bool,
}

/// Checks 1 to 7 of a write on its target host, in order. The nonce goes
/// into `nonces` at check 5, so a later refusal does not free it.
pub fn check(c: &HostCheck<'_>, nonces: &mut Nonces, bytes: &[u8]) -> Result<Verified, WriteError> {
    let st = c.chain.state();
    let (v, _) = match verify_signer(st, &st.fleet(), bytes) {
        Ok(x) => x,
        // The signer may be new (or have a new key) in a head this host
        // does not have yet: it fetches that head (step S25, code review
        // CR-1). Before check 5, so the nonce is not used.
        Err(e @ (WriteError::UnknownSigner | WriteError::NotController | WriteError::Signature(_))) => {
            return Err(match unchecked_head(bytes) {
                Some(h) if !knows_head(c.chain, &h) => WriteError::SignerAtUnknownHead,
                _ => e,
            });
        }
        Err(e) => return Err(e),
    };
    let w = &v.write;
    if &w.host != c.host {
        return Err(WriteError::WrongHost);
    }
    if w.issued_at < c.floor_ms {
        return Err(WriteError::Time("issued before the start of sockowld"));
    }
    if w.issued_at > c.now_ms.saturating_add(c.max_ahead_ms) {
        return Err(WriteError::Time("issued too far ahead of this clock"));
    }
    if w.expiry < w.issued_at || w.expiry - w.issued_at > MAX_LIFETIME_MS {
        return Err(WriteError::Time(
            "expiry not within 5 minutes after issued_at",
        ));
    }
    if c.now_ms > w.expiry {
        return Err(WriteError::Time("expired"));
    }
    // Check 6 for a head the host does not have runs before check 5: the
    // host fetches that head and checks the write again (step S25), so
    // its nonce is not used yet. A stale head uses it.
    let older =
        w.head != c.chain.head() && (0..c.chain.seq()).any(|s| c.chain.hash_at(s) == Some(w.head));
    if w.head != c.chain.head() && !older {
        return Err(WriteError::UnknownHead);
    }
    nonces.insert(w.nonce, w.expiry, c.now_ms)?;
    if older {
        return Err(WriteError::StaleHead);
    }
    if !(c.beacon)(c.now_ms) {
        return Err(WriteError::NoBeacon);
    }
    Ok(v)
}

/// The `head` a write names, read without checking its signature: only
/// to decide whether the host should fetch a newer head, or (for a write
/// the hub checked) when the hub sends it again.
pub fn unchecked_head(bytes: &[u8]) -> Option<Hash> {
    let w: SignedWriteV1 = cbor::from_slice(bytes).ok()?;
    cbor::from_slice::<WriteV1>(&w.write.0).ok().map(|w| w.head)
}

/// Whether `head` is a version of `chain` (the head or an older one).
pub fn knows_head(chain: &Chain, head: &Hash) -> bool {
    (0..=chain.seq()).any(|s| chain.hash_at(s) == Some(*head))
}

/// A beacon check that refuses every write (no beacon seen).
pub fn no_beacons(_now_ms: u64) -> bool {
    false
}

/// The nonces seen since the start of `sockowld` (check 5). Each is kept
/// until its write expires: after that, check 4 refuses the write anyway.
#[derive(Debug, Default)]
pub struct Nonces {
    seen: HashMap<Nonce, u64>,
}

impl Nonces {
    /// Adds `nonce` of a write that expires at `expiry`. Refused if it
    /// was seen, or if the table is full of unexpired nonces.
    pub fn insert(&mut self, nonce: Nonce, expiry: u64, now_ms: u64) -> Result<(), WriteError> {
        if self.seen.contains_key(&nonce) {
            return Err(WriteError::Replay);
        }
        if self.seen.len() >= MAX_NONCES {
            self.seen.retain(|_, e| *e >= now_ms);
            if self.seen.len() >= MAX_NONCES {
                return Err(WriteError::Busy);
            }
        }
        self.seen.insert(nonce, expiry);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Check 10: at most `per_minute` rule changes per request key in any
/// minute.
#[derive(Debug)]
pub struct RateLimit {
    per_minute: usize,
    times: HashMap<[u8; 32], VecDeque<u64>>,
}

impl RateLimit {
    pub fn new(per_minute: usize) -> RateLimit {
        RateLimit {
            per_minute,
            times: HashMap::new(),
        }
    }

    /// Takes `n` rule changes (at least 1) of `key` at `now_ms`; false
    /// (nothing taken) when they do not fit in `per_minute` with those of
    /// the last minute.
    pub fn take(&mut self, key: &[u8; 32], n: usize, now_ms: u64) -> bool {
        let n = n.max(1);
        self.times.retain(|_, t| {
            t.back()
                .is_some_and(|&last| now_ms.saturating_sub(last) < 60_000)
        });
        let t = self.times.entry(*key).or_default();
        while t
            .front()
            .is_some_and(|&first| now_ms.saturating_sub(first) >= 60_000)
        {
            t.pop_front();
        }
        if t.len().saturating_add(n) > self.per_minute {
            return false;
        }
        t.extend(std::iter::repeat_n(now_ms, n));
        true
    }
}

/// The floor of `issued_at` for this run: the start time `start_ms`, or
/// the newest `issued_at` accepted before plus one if that is later (a
/// clock that was behind at the start, or a write signed ahead of this
/// clock). A missing file is no floor; a damaged one is an error.
pub fn read_floor(dir: &Path, start_ms: u64) -> Result<u64, String> {
    let path = dir.join(FLOOR_FILE);
    match std::fs::read_to_string(&path) {
        Ok(t) => {
            let last: u64 = t
                .trim()
                .parse()
                .map_err(|_| format!("{}: not a number", path.display()))?;
            Ok(start_ms.max(last.saturating_add(1)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(start_ms),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Stores `issued_at` of an accepted write as the newest one, durable
/// before the write is applied.
pub fn save_floor(dir: &Path, issued_at: u64) -> Result<(), String> {
    let path = dir.join(FLOOR_FILE);
    keyfile::write_file(
        &path,
        format!("{issued_at}\n").as_bytes(),
        0o600,
        Replace::Yes,
    )
    .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests;
