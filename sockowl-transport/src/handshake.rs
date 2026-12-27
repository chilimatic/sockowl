//! The Noise `IK` handshake of the fleet transport, format version 1.
//!
//! Pattern `Noise_IK_25519_ChaChaPoly_BLAKE2s`, prologue [`PROLOGUE`]. The
//! initiator (a relay or a UI) knows the static public key of the
//! responder (the hub) before it connects.
//!
//! # Wire format v1
//!
//! Message 1, initiator to responder, exactly [`MSG1_LEN`] (128) bytes:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | type, [`TYPE_INITIATION`] (1) |
//! | 1 | 1 | format version, [`FORMAT_VERSION`] (1) |
//! | 2 | 2 | reserved, both bytes zero |
//! | 4 | 108 | Noise message 1: `e` (32), encrypted `s` (32 + 16 tag), encrypted payload (12 + 16 tag) |
//! | 112 | 16 | `mac1` |
//!
//! Message 2, responder to initiator, exactly [`MSG2_LEN`] (52) bytes:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | type, [`TYPE_RESPONSE`] (2) |
//! | 1 | 1 | format version, [`FORMAT_VERSION`] (1) |
//! | 2 | 2 | reserved, both bytes zero |
//! | 4 | 48 | Noise message 2: `e` (32), encrypted empty payload (16 tag) |
//!
//! There is no sender index: one TCP connection carries one session. The
//! length prefix of a message on the TCP stream is part of the frame
//! format (step S13), not of this format.
//!
//! # `mac1`
//!
//! As in WireGuard: `mac1 = BLAKE2s-128(key, bytes 0..112)` in keyed mode,
//! with `key = BLAKE2s-256("mac1----" || responder static public key)`.
//! The responder checks it in constant time before it builds any Noise
//! state, so a message 1 with a wrong `mac1` costs no curve operation. It
//! only proves that the sender knows the responder's public key; it is not
//! an authentication.
//!
//! # Payloads
//!
//! The payload of message 1 is only a TAI64N timestamp ([`Tai64N`], 12
//! bytes). The responder refuses a timestamp that is not greater than the
//! last one it accepted from the same initiator key ([`TimestampStore`]),
//! so a recorded message 1 cannot be replayed. The initiator sends
//! `max(now, last sent + 1)`, so a clock that steps back does not lock it
//! out. The payload of message 2 is empty. So no application data moves
//! before message 2.
//!
//! # Key confirmation
//!
//! The initiator knows the responder after message 2. The responder knows
//! that the initiator holds the session keys (and not only replayed a
//! message 1) only after it decrypted the first transport message of the
//! initiator. Until then [`Session::is_confirmed`] is false and the
//! responder session refuses to send. The initiator must send first.
//!
//! # Limits
//!
//! - [`HANDSHAKE_TIMEOUT`]: from message 1 to the first transport message
//!   of the initiator (responder) or from message 1 to message 2
//!   (initiator).
//! - [`RateLimiter`]: handshakes per source address, checked before
//!   anything else.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blake2::digest::consts::U16;
use blake2::digest::{Digest, KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac};
use snow::params::{CipherChoice, DHChoice, HashChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash as NoiseHash, Random};
use snow::{Builder, HandshakeState, TransportState};
use sockowl_fleet::Secret;
use sockowl_proto::Versioned;
use zeroize::Zeroizing;

/// The Noise protocol name.
pub const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// The Noise prologue. It binds the format version into the handshake
/// hash, so a later version cannot be mixed with this one.
pub const PROLOGUE: &[u8] = b"sockowl/transport/handshake/v1";

/// The format version in byte 1 of every handshake message.
pub const FORMAT_VERSION: u8 = 1;

/// Type byte of message 1.
pub const TYPE_INITIATION: u8 = 1;

/// Type byte of message 2.
pub const TYPE_RESPONSE: u8 = 2;

/// Bytes before the Noise message: type, version, two reserved bytes.
pub const HEADER_LEN: usize = 4;

/// Length of a TAI64N timestamp.
pub const TAI64N_LEN: usize = 12;

/// Length of the Noise part of message 1: `e`, encrypted `s`, encrypted
/// timestamp.
pub const NOISE_MSG1_LEN: usize = 32 + (32 + 16) + (TAI64N_LEN + 16);

/// Length of the Noise part of message 2: `e`, encrypted empty payload.
pub const NOISE_MSG2_LEN: usize = 32 + 16;

/// Length of `mac1`.
pub const MAC1_LEN: usize = 16;

/// Length of message 1.
pub const MSG1_LEN: usize = HEADER_LEN + NOISE_MSG1_LEN + MAC1_LEN;

/// Length of message 2.
pub const MSG2_LEN: usize = HEADER_LEN + NOISE_MSG2_LEN;

/// Label of the `mac1` key, as in WireGuard.
pub const MAC1_LABEL: &[u8; 8] = b"mac1----";

/// Longest time from message 1 to the end of the handshake (see the module
/// documentation).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Handshakes that one source address may start at once (the bucket size).
pub const RATE_BURST: u64 = 8;

/// Handshakes per second that one source address may start after the
/// burst is used up.
pub const RATE_PER_SECOND: u64 = 2;

/// Most source addresses the rate limiter tracks. When the table is full
/// and no idle entry can be removed, a new address is refused.
pub const RATE_MAX_SOURCES: usize = 65_536;

/// Shortest time between two sweeps of a full rate limiter table.
pub const RATE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

const _: () = assert!(MSG1_LEN == 128);
const _: () = assert!(MSG2_LEN == 52);
const _: () = assert!(MSG1_LEN <= sockowl_proto::limits::MAX_NOISE_MESSAGE);

/// Message 1 in format version 1, as a versioned wire type.
pub struct InitiationV1;

impl Versioned for InitiationV1 {
    const TYPE: &'static str = "sockowl/transport/initiation";
    const VERSION: u16 = FORMAT_VERSION as u16;
}

/// Message 2 in format version 1, as a versioned wire type.
pub struct ResponseV1;

impl Versioned for ResponseV1 {
    const TYPE: &'static str = "sockowl/transport/response";
    const VERSION: u16 = FORMAT_VERSION as u16;
}

/// Why a handshake or a session step failed. No variant carries key
/// material or attacker bytes.
#[derive(Debug)]
pub enum HandshakeError {
    /// The source address started too many handshakes.
    RateLimited,
    /// Wrong length, type, version or reserved bytes.
    Malformed,
    /// `mac1` does not match. No curve operation was done.
    BadMac1,
    /// A Noise message did not decrypt, or a key was not valid.
    Decrypt,
    /// The timestamp is not a valid TAI64N label.
    BadTimestamp,
    /// The timestamp is not greater than the last one of this initiator.
    Replay,
    /// The handshake took longer than [`HANDSHAKE_TIMEOUT`].
    Timeout,
    /// A message 2 with a payload.
    UnexpectedPayload,
    /// The responder session may not send before key confirmation.
    NotConfirmed,
    /// The session had an error before and is closed.
    Closed,
    /// The timestamp store failed.
    Store(io::Error),
    /// The Noise library refused an operation that cannot fail with valid
    /// input (for example a buffer that is too small).
    Internal,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::RateLimited => f.write_str("too many handshakes from this address"),
            HandshakeError::Malformed => f.write_str("malformed handshake message"),
            HandshakeError::BadMac1 => f.write_str("wrong mac1"),
            HandshakeError::Decrypt => f.write_str("handshake message did not decrypt"),
            HandshakeError::BadTimestamp => f.write_str("invalid TAI64N timestamp"),
            HandshakeError::Replay => f.write_str("timestamp not newer than the last one"),
            HandshakeError::Timeout => f.write_str("handshake timed out"),
            HandshakeError::UnexpectedPayload => f.write_str("payload in message 2"),
            HandshakeError::NotConfirmed => f.write_str("session not confirmed yet"),
            HandshakeError::Closed => f.write_str("session closed after an error"),
            HandshakeError::Store(e) => write!(f, "timestamp store: {e}"),
            HandshakeError::Internal => f.write_str("internal Noise error"),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// A TAI64N label: seconds as TAI64 (`2^62 + 10 +` Unix seconds, as in
/// WireGuard) and nanoseconds. On the wire: 8 bytes seconds and 4 bytes
/// nanoseconds, both big endian, so the byte order is the time order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tai64N {
    secs: u64,
    nanos: u32,
}

const TAI64_BASE: u64 = (1 << 62) + 10;
const NANOS_PER_SEC: u32 = 1_000_000_000;
/// The low 24 bits of the nanoseconds are cleared (about 16.7 ms), as in
/// WireGuard, so the timestamp does not show the exact clock of the
/// initiator.
const NANOS_WHITEN_MASK: u32 = !0x00ff_ffff;

impl Tai64N {
    /// The current time from [`sockowl_fleet::clock::now`] (with the test
    /// offset under the feature `test-clock`).
    pub fn now() -> Tai64N {
        Tai64N::from_system_time(sockowl_fleet::clock::now())
    }

    /// The label of a wall clock time, with whitened nanoseconds. A time
    /// before 1970 counts as 1970.
    pub fn from_system_time(t: SystemTime) -> Tai64N {
        let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
        Tai64N {
            secs: TAI64_BASE.saturating_add(d.as_secs()),
            nanos: d.subsec_nanos() & NANOS_WHITEN_MASK,
        }
    }

    /// The next label: one nanosecond later. Saturates at the largest
    /// valid label.
    pub fn succ(self) -> Tai64N {
        if self.nanos + 1 < NANOS_PER_SEC {
            Tai64N {
                secs: self.secs,
                nanos: self.nanos + 1,
            }
        } else if self.secs < TAI64_MAX_SECS {
            Tai64N {
                secs: self.secs + 1,
                nanos: 0,
            }
        } else {
            self
        }
    }

    /// The 12 wire bytes.
    pub fn to_bytes(self) -> [u8; TAI64N_LEN] {
        let mut b = [0u8; TAI64N_LEN];
        b[..8].copy_from_slice(&self.secs.to_be_bytes());
        b[8..].copy_from_slice(&self.nanos.to_be_bytes());
        b
    }

    /// Reads the 12 wire bytes. Refuses nanoseconds of a second or more
    /// and seconds of `2^63` or more (not a TAI64 label).
    pub fn from_bytes(b: &[u8]) -> Result<Tai64N, HandshakeError> {
        let b: &[u8; TAI64N_LEN] = b.try_into().map_err(|_| HandshakeError::BadTimestamp)?;
        let (secs, nanos) = b.split_at(8);
        let secs: [u8; 8] = secs.try_into().map_err(|_| HandshakeError::BadTimestamp)?;
        let nanos: [u8; 4] = nanos.try_into().map_err(|_| HandshakeError::BadTimestamp)?;
        let t = Tai64N {
            secs: u64::from_be_bytes(secs),
            nanos: u32::from_be_bytes(nanos),
        };
        if t.secs > TAI64_MAX_SECS || t.nanos >= NANOS_PER_SEC {
            return Err(HandshakeError::BadTimestamp);
        }
        Ok(t)
    }
}

const TAI64_MAX_SECS: u64 = (1 << 63) - 1;

/// The last TAI64N timestamp per peer static public key.
///
/// The responder keeps the last accepted timestamp per initiator key; the
/// hub persists it (step S18), so a restart does not allow a replay. The
/// initiator keeps the last sent timestamp per responder key.
pub trait TimestampStore {
    /// The last timestamp of `peer`, if any.
    fn last(&self, peer: &[u8; 32]) -> Option<Tai64N>;

    /// Records `ts` as the last timestamp of `peer`. It must be durable
    /// when this returns `Ok`.
    fn store(&mut self, peer: &[u8; 32], ts: Tai64N) -> io::Result<()>;
}

/// A [`TimestampStore`] in memory. It forgets everything on restart.
#[derive(Debug, Default)]
pub struct MemoryTimestampStore {
    last: HashMap<[u8; 32], Tai64N>,
}

impl TimestampStore for MemoryTimestampStore {
    fn last(&self, peer: &[u8; 32]) -> Option<Tai64N> {
        self.last.get(peer).copied()
    }

    fn store(&mut self, peer: &[u8; 32], ts: Tai64N) -> io::Result<()> {
        self.last.insert(*peer, ts);
        Ok(())
    }
}

/// An X25519 static key pair. The secret is zeroed on drop; `Debug` shows
/// only the public key.
pub struct StaticKey {
    secret: Secret,
    public: [u8; 32],
}

impl StaticKey {
    /// The key pair of an X25519 secret (for example from a key file).
    pub fn new(secret: Secret) -> Result<StaticKey, HandshakeError> {
        let mut dh = DefaultResolver
            .resolve_dh(&DHChoice::Curve25519)
            .ok_or(HandshakeError::Internal)?;
        dh.set(secret.expose());
        let public: [u8; 32] = dh
            .pubkey()
            .try_into()
            .map_err(|_| HandshakeError::Internal)?;
        Ok(StaticKey { secret, public })
    }

    /// A new random key pair.
    pub fn random() -> Result<StaticKey, HandshakeError> {
        StaticKey::new(Secret::random().map_err(HandshakeError::Store)?)
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }
}

impl fmt::Debug for StaticKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// The `mac1` key of a responder: `BLAKE2s-256("mac1----" || public)`.
fn mac1_key(responder_public: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(MAC1_LABEL);
    h.update(responder_public);
    h.finalize().into()
}

fn mac1_state(key: &[u8; 32]) -> Result<Blake2sMac<U16>, HandshakeError> {
    <Blake2sMac<U16> as KeyInit>::new_from_slice(key).map_err(|_| HandshakeError::Internal)
}

fn compute_mac1(key: &[u8; 32], covered: &[u8]) -> Result<[u8; MAC1_LEN], HandshakeError> {
    let mut m = mac1_state(key)?;
    m.update(covered);
    Ok(m.finalize().into_bytes().into())
}

/// Constant-time check of `mac1` (through `subtle` in the `digest` crate).
fn verify_mac1(key: &[u8; 32], covered: &[u8], mac1: &[u8]) -> Result<(), HandshakeError> {
    let mut m = mac1_state(key)?;
    m.update(covered);
    m.verify_slice(mac1).map_err(|_| HandshakeError::BadMac1)
}

fn header(kind: u8) -> [u8; HEADER_LEN] {
    [kind, FORMAT_VERSION, 0, 0]
}

/// The parts of a message 1 before any cryptography: the header is valid,
/// the length is exact. `mac1` is not checked yet.
#[derive(Debug, Clone, Copy)]
pub struct Initiation<'a> {
    covered: &'a [u8],
    noise: &'a [u8],
    mac1: &'a [u8],
}

impl<'a> Initiation<'a> {
    /// Splits a message 1. Checks only the length and the header; never
    /// panics.
    pub fn parse(msg: &'a [u8]) -> Result<Initiation<'a>, HandshakeError> {
        if msg.len() != MSG1_LEN {
            return Err(HandshakeError::Malformed);
        }
        let (covered, mac1) = msg.split_at(MSG1_LEN - MAC1_LEN);
        let (head, noise) = covered.split_at(HEADER_LEN);
        if head != header(TYPE_INITIATION) {
            return Err(HandshakeError::Malformed);
        }
        Ok(Initiation {
            covered,
            noise,
            mac1,
        })
    }

    /// The Noise message 1.
    pub fn noise(&self) -> &'a [u8] {
        self.noise
    }
}

/// Wraps the default resolver and counts curve operations: every DH, every
/// key generation and every set of a private key (which computes the
/// public key). Tests use the count to show that a message 1 with a wrong
/// `mac1` costs no curve operation.
struct CountingResolver {
    ops: Arc<AtomicU64>,
}

impl CryptoResolver for CountingResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        let inner = DefaultResolver.resolve_dh(choice)?;
        Some(Box::new(CountingDh {
            inner,
            ops: Arc::clone(&self.ops),
        }))
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn NoiseHash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

struct CountingDh {
    inner: Box<dyn Dh>,
    ops: Arc<AtomicU64>,
}

impl CountingDh {
    fn count(&self) {
        self.ops.fetch_add(1, Ordering::Relaxed);
    }
}

impl Dh for CountingDh {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn pub_len(&self) -> usize {
        self.inner.pub_len()
    }

    fn priv_len(&self) -> usize {
        self.inner.priv_len()
    }

    fn set(&mut self, privkey: &[u8]) {
        self.count();
        self.inner.set(privkey);
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        self.count();
        self.inner.generate(rng)
    }

    fn pubkey(&self) -> &[u8] {
        self.inner.pubkey()
    }

    fn privkey(&self) -> &[u8] {
        self.inner.privkey()
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        self.count();
        self.inner.dh(pubkey, out)
    }

    fn dh_len(&self) -> usize {
        self.inner.dh_len()
    }
}

fn params() -> Result<NoiseParams, HandshakeError> {
    NOISE_PARAMS.parse().map_err(|_| HandshakeError::Internal)
}

/// A Noise builder with the prologue, the counting resolver and the local
/// static key. `fixed_e` is only set by the golden test.
fn build(
    initiator: bool,
    local: &StaticKey,
    remote: Option<&[u8; 32]>,
    ops: &Arc<AtomicU64>,
    fixed_e: Option<&[u8; 32]>,
) -> Result<HandshakeState, HandshakeError> {
    let resolver = Box::new(CountingResolver {
        ops: Arc::clone(ops),
    });
    let mut b = Builder::with_resolver(params()?, resolver)
        .prologue(PROLOGUE)
        .and_then(|b| b.local_private_key(local.secret.expose()))
        .map_err(|_| HandshakeError::Internal)?;
    if let Some(rs) = remote {
        b = b
            .remote_public_key(rs)
            .map_err(|_| HandshakeError::Internal)?;
    }
    if let Some(e) = fixed_e {
        b = b.fixed_ephemeral_key_for_testing_only(e);
    }
    let r = if initiator {
        b.build_initiator()
    } else {
        b.build_responder()
    };
    r.map_err(|_| HandshakeError::Internal)
}

fn hash32(hs: &HandshakeState) -> Result<[u8; 32], HandshakeError> {
    hs.get_handshake_hash()
        .try_into()
        .map_err(|_| HandshakeError::Internal)
}

/// The initiator side between message 1 and message 2.
pub struct Initiator {
    hs: HandshakeState,
    started: Instant,
    ops: Arc<AtomicU64>,
}

impl Initiator {
    /// Starts a handshake to `responder` and returns message 1.
    ///
    /// The timestamp is `max(now, last sent + 1)` from `store`, keyed by
    /// the responder key. It is stored before message 1 is returned, so a
    /// store error sends nothing.
    pub fn start(
        local: &StaticKey,
        responder: &[u8; 32],
        store: &mut dyn TimestampStore,
        wall: Tai64N,
        now: Instant,
    ) -> Result<(Initiator, [u8; MSG1_LEN]), HandshakeError> {
        Initiator::start_inner(local, responder, store, wall, now, None)
    }

    fn start_inner(
        local: &StaticKey,
        responder: &[u8; 32],
        store: &mut dyn TimestampStore,
        wall: Tai64N,
        now: Instant,
        fixed_e: Option<&[u8; 32]>,
    ) -> Result<(Initiator, [u8; MSG1_LEN]), HandshakeError> {
        let ts = match store.last(responder) {
            Some(last) => wall.max(last.succ()),
            None => wall,
        };
        let ops = Arc::new(AtomicU64::new(0));
        let mut hs = build(true, local, Some(responder), &ops, fixed_e)?;
        let mut msg = [0u8; MSG1_LEN];
        msg[..HEADER_LEN].copy_from_slice(&header(TYPE_INITIATION));
        let n = hs
            .write_message(
                &ts.to_bytes(),
                &mut msg[HEADER_LEN..HEADER_LEN + NOISE_MSG1_LEN],
            )
            .map_err(|_| HandshakeError::Internal)?;
        if n != NOISE_MSG1_LEN {
            return Err(HandshakeError::Internal);
        }
        let mac1 = compute_mac1(&mac1_key(responder), &msg[..MSG1_LEN - MAC1_LEN])?;
        msg[MSG1_LEN - MAC1_LEN..].copy_from_slice(&mac1);
        store.store(responder, ts).map_err(HandshakeError::Store)?;
        Ok((
            Initiator {
                hs,
                started: now,
                ops,
            },
            msg,
        ))
    }

    /// Reads message 2 and gives the session. The initiator session is
    /// confirmed: message 2 proved the responder key.
    pub fn finish(mut self, msg: &[u8], now: Instant) -> Result<Session, HandshakeError> {
        if now.saturating_duration_since(self.started) > HANDSHAKE_TIMEOUT {
            return Err(HandshakeError::Timeout);
        }
        if msg.len() != MSG2_LEN || msg[..HEADER_LEN] != header(TYPE_RESPONSE) {
            return Err(HandshakeError::Malformed);
        }
        let mut payload = [0u8; NOISE_MSG2_LEN];
        let n = self
            .hs
            .read_message(&msg[HEADER_LEN..], &mut payload)
            .map_err(|_| HandshakeError::Decrypt)?;
        if n != 0 {
            return Err(HandshakeError::UnexpectedPayload);
        }
        Session::new(self.hs, true, self.started)
    }

    /// Curve operations this handshake did so far.
    pub fn curve_ops(&self) -> u64 {
        self.ops.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for Initiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Initiator").finish_non_exhaustive()
    }
}

/// The responder (the hub side): its static key, the rate limiter and the
/// curve operation counter.
pub struct Responder {
    local: StaticKey,
    mac1_key: [u8; 32],
    limiter: RateLimiter,
    ops: Arc<AtomicU64>,
}

impl Responder {
    pub fn new(local: StaticKey) -> Responder {
        let mac1_key = mac1_key(&local.public);
        Responder {
            local,
            mac1_key,
            limiter: RateLimiter::default(),
            ops: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.local.public
    }

    /// Curve operations of all handshakes of this responder so far.
    pub fn curve_ops(&self) -> u64 {
        self.ops.load(Ordering::Relaxed)
    }

    /// Reads message 1 from `src`.
    ///
    /// Order: rate limit, length and header, `mac1` (constant time), then
    /// the Noise message (curve operations), then the timestamp against
    /// `store`. Nothing is stored here: the caller checks the initiator
    /// key (for example against the manifest) and then calls
    /// [`Incoming::accept`].
    pub fn read_initiation(
        &mut self,
        msg: &[u8],
        src: IpAddr,
        now: Instant,
        store: &dyn TimestampStore,
    ) -> Result<Incoming, HandshakeError> {
        self.read_initiation_inner(msg, src, now, store, None)
    }

    fn read_initiation_inner(
        &mut self,
        msg: &[u8],
        src: IpAddr,
        now: Instant,
        store: &dyn TimestampStore,
        fixed_e: Option<&[u8; 32]>,
    ) -> Result<Incoming, HandshakeError> {
        if !self.limiter.allow(src, now) {
            return Err(HandshakeError::RateLimited);
        }
        let init = Initiation::parse(msg)?;
        verify_mac1(&self.mac1_key, init.covered, init.mac1)?;
        let mut hs = build(false, &self.local, None, &self.ops, fixed_e)?;
        let mut payload = Zeroizing::new([0u8; NOISE_MSG1_LEN]);
        let n = hs
            .read_message(init.noise, &mut payload[..])
            .map_err(|_| HandshakeError::Decrypt)?;
        let ts = Tai64N::from_bytes(payload.get(..n).ok_or(HandshakeError::Internal)?)?;
        let peer: [u8; 32] = hs
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
            .ok_or(HandshakeError::Internal)?;
        check_newer(store, &peer, ts)?;
        Ok(Incoming {
            hs,
            peer,
            ts,
            started: now,
        })
    }

    /// The rate limiter, for its counters.
    pub fn limiter(&self) -> &RateLimiter {
        &self.limiter
    }
}

impl fmt::Debug for Responder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Responder")
            .field("public", &self.local.public)
            .finish_non_exhaustive()
    }
}

fn check_newer(
    store: &dyn TimestampStore,
    peer: &[u8; 32],
    ts: Tai64N,
) -> Result<(), HandshakeError> {
    match store.last(peer) {
        Some(last) if ts <= last => Err(HandshakeError::Replay),
        _ => Ok(()),
    }
}

/// A valid message 1 that is not accepted yet.
pub struct Incoming {
    hs: HandshakeState,
    peer: [u8; 32],
    ts: Tai64N,
    started: Instant,
}

impl Incoming {
    /// The static public key of the initiator. It is proved only after key
    /// confirmation: a replayed message 1 also shows it.
    pub fn peer(&self) -> &[u8; 32] {
        &self.peer
    }

    pub fn timestamp(&self) -> Tai64N {
        self.ts
    }

    /// Stores the timestamp and returns message 2 and the session, which
    /// is not confirmed yet. Checks the timestamp again, because another
    /// handshake of the same key may have been accepted since
    /// [`Responder::read_initiation`].
    pub fn accept(
        mut self,
        store: &mut dyn TimestampStore,
        now: Instant,
    ) -> Result<([u8; MSG2_LEN], Session), HandshakeError> {
        if now.saturating_duration_since(self.started) > HANDSHAKE_TIMEOUT {
            return Err(HandshakeError::Timeout);
        }
        check_newer(store, &self.peer, self.ts)?;
        store
            .store(&self.peer, self.ts)
            .map_err(HandshakeError::Store)?;
        let mut msg = [0u8; MSG2_LEN];
        msg[..HEADER_LEN].copy_from_slice(&header(TYPE_RESPONSE));
        let n = self
            .hs
            .write_message(&[], &mut msg[HEADER_LEN..])
            .map_err(|_| HandshakeError::Internal)?;
        if n != NOISE_MSG2_LEN {
            return Err(HandshakeError::Internal);
        }
        let session = Session::new(self.hs, false, self.started)?;
        Ok((msg, session))
    }
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("peer", &self.peer)
            .field("ts", &self.ts)
            .finish_non_exhaustive()
    }
}

/// An established Noise session. Any error closes it.
pub struct Session {
    ts: TransportState,
    initiator: bool,
    confirmed: bool,
    closed: bool,
    started: Instant,
    hash: [u8; 32],
    peer: [u8; 32],
}

impl Session {
    fn new(
        hs: HandshakeState,
        initiator: bool,
        started: Instant,
    ) -> Result<Session, HandshakeError> {
        let hash = hash32(&hs)?;
        let peer: [u8; 32] = hs
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
            .ok_or(HandshakeError::Internal)?;
        let ts = hs
            .into_transport_mode()
            .map_err(|_| HandshakeError::Internal)?;
        Ok(Session {
            ts,
            initiator,
            confirmed: initiator,
            closed: false,
            started,
            hash,
            peer,
        })
    }

    /// True on the initiator; on the responder after the first transport
    /// message of the initiator decrypted.
    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// The Noise handshake hash. The hello of step S14 is bound to it.
    pub fn handshake_hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The static public key of the peer.
    pub fn peer(&self) -> &[u8; 32] {
        &self.peer
    }

    /// True if the responder session is not confirmed within
    /// [`HANDSHAKE_TIMEOUT`] of message 1. The caller closes it then.
    pub fn is_expired(&self, now: Instant) -> bool {
        !self.confirmed && now.saturating_duration_since(self.started) > HANDSHAKE_TIMEOUT
    }

    /// Encrypts one transport message into `out` (plaintext length plus
    /// 16). A responder session refuses before key confirmation.
    pub fn write(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, HandshakeError> {
        if self.closed {
            return Err(HandshakeError::Closed);
        }
        if !self.confirmed {
            return Err(HandshakeError::NotConfirmed);
        }
        self.ts.write_message(plaintext, out).map_err(|_| {
            self.closed = true;
            HandshakeError::Internal
        })
    }

    /// Decrypts one transport message into `out`. The first one that
    /// decrypts on a responder session confirms it. An unconfirmed session
    /// after [`HANDSHAKE_TIMEOUT`] refuses.
    pub fn read(
        &mut self,
        msg: &[u8],
        out: &mut [u8],
        now: Instant,
    ) -> Result<usize, HandshakeError> {
        if self.closed {
            return Err(HandshakeError::Closed);
        }
        if self.is_expired(now) {
            self.closed = true;
            return Err(HandshakeError::Timeout);
        }
        match self.ts.read_message(msg, out) {
            Ok(n) => {
                self.confirmed = true;
                Ok(n)
            }
            Err(_) => {
                self.closed = true;
                Err(HandshakeError::Decrypt)
            }
        }
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("initiator", &self.initiator)
            .field("confirmed", &self.confirmed)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// A token bucket per source address: [`RATE_BURST`] handshakes at once,
/// then [`RATE_PER_SECOND`]. IPv6 addresses count per `/64`, because one
/// host usually has a whole `/64`; an IPv4-mapped IPv6 address counts as
/// its IPv4 address. Every message 1 counts, also one with a wrong `mac1`.
#[derive(Debug, Default)]
pub struct RateLimiter {
    buckets: HashMap<SourceKey, Bucket>,
    last_sweep: Option<Instant>,
    refused: u64,
}

/// An IPv4 address or the `/64` prefix of an IPv6 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SourceKey {
    V4(u32),
    V6(u64),
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Credit in nanoseconds; one handshake costs [`TOKEN_NANOS`].
    credit: u64,
    last: Instant,
}

const TOKEN_NANOS: u64 = 1_000_000_000 / RATE_PER_SECOND;
const MAX_CREDIT: u64 = TOKEN_NANOS * RATE_BURST;

impl RateLimiter {
    fn key(src: IpAddr) -> SourceKey {
        match src {
            IpAddr::V4(v4) => SourceKey::V4(u32::from(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => SourceKey::V4(u32::from(v4)),
                None => SourceKey::V6((u128::from(v6) >> 64) as u64),
            },
        }
    }

    fn refill(b: &mut Bucket, now: Instant) {
        let gained = now.saturating_duration_since(b.last).as_nanos();
        let gained = u64::try_from(gained).unwrap_or(u64::MAX);
        b.credit = b.credit.saturating_add(gained).min(MAX_CREDIT);
        b.last = b.last.max(now);
    }

    /// True if `src` may start a handshake now; takes one token.
    pub fn allow(&mut self, src: IpAddr, now: Instant) -> bool {
        let key = RateLimiter::key(src);
        if !self.buckets.contains_key(&key) && self.buckets.len() >= RATE_MAX_SOURCES {
            self.sweep(now);
            if self.buckets.len() >= RATE_MAX_SOURCES {
                self.refused += 1;
                return false;
            }
        }
        let b = self.buckets.entry(key).or_insert(Bucket {
            credit: MAX_CREDIT,
            last: now,
        });
        RateLimiter::refill(b, now);
        if b.credit >= TOKEN_NANOS {
            b.credit -= TOKEN_NANOS;
            true
        } else {
            self.refused += 1;
            false
        }
    }

    /// Removes the full (idle) buckets, at most once per
    /// [`RATE_SWEEP_INTERVAL`].
    fn sweep(&mut self, now: Instant) {
        if let Some(t) = self.last_sweep
            && now.saturating_duration_since(t) < RATE_SWEEP_INTERVAL
        {
            return;
        }
        self.last_sweep = Some(now);
        self.buckets.retain(|_, b| {
            RateLimiter::refill(b, now);
            b.credit < MAX_CREDIT
        });
    }

    /// Handshakes refused so far.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// Source addresses tracked now.
    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests;
