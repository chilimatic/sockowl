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
//!   anything else, and a global budget for the work after `mac1`.
//! - [`MAX_FUTURE_SKEW`]: how far a timestamp may be ahead of the
//!   responder clock.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blake2::digest::consts::U16;
use blake2::digest::{Digest, KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac};
use curve25519_dalek::montgomery::MontgomeryPoint;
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

/// Most source addresses with their own bucket. When the table is full
/// and a sweep frees no idle entry, one entry is removed to make room (the
/// first in the order of the hash table, which is random per process). So
/// a new address always gets a bucket at once and is never locked out by
/// a full table; the attacker that filled it gains fresh buckets, which
/// the budgets after `mac1` (per prefix and global) limit.
pub const RATE_MAX_SOURCES: usize = 65_536;

/// Shortest time between two sweeps of a full table.
pub const RATE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Most source addresses that completed a confirmed session. When full,
/// expired entries go first, then the oldest one.
pub const RATE_MAX_CONFIRMED: usize = 16_384;

/// Most confirmed source addresses per member key. A member over it loses
/// its own oldest entry, never one of another key.
pub const RATE_CONFIRMED_PER_KEY: usize = 4;

/// How long a source address stays in the confirmed table after its last
/// confirmed session.
pub const RATE_CONFIRMED_TTL: Duration = Duration::from_secs(24 * 3600);

/// Message 1 per second that may reach the curve operations, over all
/// sources that are not confirmed.
///
/// Measured (`bench_x25519_and_responder_handshake`, release build, AMD
/// Ryzen 7 5800X, one core, two runs): X25519 about 23 000 to 25 000
/// operations per second, a full responder handshake (read message 1 and
/// write message 2, about five curve operations) about 4 400 to 4 500
/// per second. Formula: half of one core (about 2 200), divided by 4 for
/// slower hub hardware (ARM boards), is about 550; rounded down to 512.
/// At this rate the work after `mac1` uses about 12 % of one such core.
pub const GLOBAL_WORK_PER_SECOND: u64 = 512;

/// Message 1 that may reach the curve operations at once (2 seconds of
/// [`GLOBAL_WORK_PER_SECOND`]).
pub const GLOBAL_WORK_BURST: u64 = 1024;

/// Work per second of one prefix (an IPv4 `/24` or an IPv6 `/48`): 1/16 of
/// [`GLOBAL_WORK_PER_SECOND`]. So at least 16 prefixes are needed to use
/// the whole global budget, and one prefix never takes more than 1/16.
pub const PREFIX_WORK_PER_SECOND: u64 = GLOBAL_WORK_PER_SECOND / 16;

/// Work of one prefix at once.
pub const PREFIX_WORK_BURST: u64 = GLOBAL_WORK_BURST / 16;

/// Most prefixes with their own work bucket; when full, the same eviction
/// as [`RATE_MAX_SOURCES`].
pub const RATE_MAX_PREFIXES: usize = 16_384;

/// Work per second of all confirmed sources together. It is separate and
/// smaller than the global budget, because one confirmed address can be
/// shared by many machines (carrier NAT, one `/64`). When it is used up, a
/// confirmed source takes from the general budgets like any other.
pub const EXEMPT_WORK_PER_SECOND: u64 = 128;

/// Work of all confirmed sources at once.
pub const EXEMPT_WORK_BURST: u64 = 256;

/// Largest amount by which the timestamp of a message 1 may be ahead of
/// the responder clock. A larger one is refused and not stored, so an
/// initiator with a wrong clock cannot push its stored value far ahead.
pub const MAX_FUTURE_SKEW: Duration = Duration::from_secs(3600);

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
    /// Too many handshakes over all source addresses reached the curve
    /// operations.
    Busy,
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
    /// The timestamp is more than [`MAX_FUTURE_SKEW`] ahead of the
    /// responder clock. The clock of one side is wrong.
    ClockAhead,
    /// The initiator static key is zero or of low order.
    WeakKey,
    /// The membership check refused the initiator key.
    NotMember,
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
            HandshakeError::Busy => f.write_str("too many handshakes in total"),
            HandshakeError::Malformed => f.write_str("malformed handshake message"),
            HandshakeError::BadMac1 => f.write_str("wrong mac1"),
            HandshakeError::Decrypt => f.write_str("handshake message did not decrypt"),
            HandshakeError::BadTimestamp => f.write_str("invalid TAI64N timestamp"),
            HandshakeError::Replay => f.write_str("timestamp not newer than the last one"),
            HandshakeError::ClockAhead => f.write_str("timestamp too far ahead of this clock"),
            HandshakeError::WeakKey => f.write_str("weak initiator static key"),
            HandshakeError::NotMember => f.write_str("initiator key is not a member"),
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

    /// This label plus `d` (whole seconds), saturating.
    fn plus_secs(self, d: Duration) -> Tai64N {
        Tai64N {
            secs: self.secs.saturating_add(d.as_secs()).min(TAI64_MAX_SECS),
            nanos: self.nanos,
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

    /// Forgets the last timestamp of `peer`. An admin action after a clock
    /// that was far ahead: on the initiator when the responder keeps
    /// refusing with `ClockAhead` and [`Initiator::clock_warning`] is
    /// true; on the responder (S18) for one member whose stored value is
    /// far ahead. Never as a routine step: on the responder it allows a
    /// replay of older message 1. It must be durable when this returns
    /// `Ok`.
    fn reset(&mut self, peer: &[u8; 32]) -> io::Result<()>;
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

    fn reset(&mut self, peer: &[u8; 32]) -> io::Result<()> {
        self.last.remove(peer);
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
        let public = MontgomeryPoint::mul_base_clamped(*secret.expose()).to_bytes();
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

/// The resolver of all Noise state: the default hash, cipher and random
/// source, and our own X25519 ([`CountingDh`]).
struct CountingResolver {
    ops: Arc<AtomicU64>,
}

impl CryptoResolver for CountingResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            DHChoice::Curve25519 => Some(Box::new(CountingDh {
                privkey: Zeroizing::new([0u8; 32]),
                pubkey: [0u8; 32],
                ops: Arc::clone(&self.ops),
            })),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn NoiseHash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

/// X25519 for snow, in place of snow's own one:
///
/// - The private key is in [`Zeroizing`], so it is cleared on drop. (The
///   one in snow is a plain array and stays in freed memory.)
/// - A DH result of all zeros (a peer key of low order) is an error.
/// - It counts curve operations: every DH, every key generation and every
///   set of a private key (which computes the public key). Tests use the
///   count to show that a message 1 with a wrong `mac1` costs none.
struct CountingDh {
    privkey: Zeroizing<[u8; 32]>,
    pubkey: [u8; 32],
    ops: Arc<AtomicU64>,
}

impl CountingDh {
    fn count(&self) {
        self.ops.fetch_add(1, Ordering::Relaxed);
    }

    fn derive_pubkey(&mut self) {
        self.pubkey = MontgomeryPoint::mul_base_clamped(*self.privkey).to_bytes();
    }
}

impl Dh for CountingDh {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        32
    }

    fn priv_len(&self) -> usize {
        32
    }

    fn set(&mut self, privkey: &[u8]) {
        self.count();
        let n = privkey.len().min(32);
        self.privkey.fill(0);
        self.privkey[..n].copy_from_slice(&privkey[..n]);
        self.derive_pubkey();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        self.count();
        rng.try_fill_bytes(&mut self.privkey[..])?;
        self.derive_pubkey();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey[..]
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        self.count();
        let peer: [u8; 32] = pubkey
            .get(..32)
            .and_then(|p| p.try_into().ok())
            .ok_or(snow::Error::Dh)?;
        let shared = Zeroizing::new(MontgomeryPoint(peer).mul_clamped(*self.privkey).to_bytes());
        // Not an early exit: every byte is read.
        if shared.iter().fold(0u8, |acc, b| acc | b) == 0 {
            return Err(snow::Error::Dh);
        }
        out.get_mut(..32)
            .ok_or(snow::Error::Dh)?
            .copy_from_slice(&shared[..]);
        Ok(())
    }
}

/// The Curve25519 points of low order, as in libsodium: 0, 1, the two
/// points of order 8, p - 1, p and p + 1 (little endian). Bit 255 is
/// ignored when comparing, as X25519 ignores it.
const LOW_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    low_order_near_p(0xec),
    low_order_near_p(0xed),
    low_order_near_p(0xee),
];

/// `p - 1`, `p` or `p + 1` for a first byte of 0xec, 0xed or 0xee.
const fn low_order_near_p(first: u8) -> [u8; 32] {
    let mut b = [0xff; 32];
    b[0] = first;
    b[31] = 0x7f;
    b
}

/// True if `key` is zero or another point of low order, also in a
/// non-canonical encoding (bit 255 set, or `p` and `p + 1`).
fn is_low_order(key: &[u8; 32]) -> bool {
    let mut k = *key;
    k[31] &= 0x7f;
    LOW_ORDER.contains(&k)
}

fn params() -> Result<NoiseParams, HandshakeError> {
    NOISE_PARAMS.parse().map_err(|_| HandshakeError::Internal)
}

#[cfg(test)]
thread_local! {
    /// The ephemeral key of the next Noise state built on this thread. Only
    /// the golden test sets it.
    static FIXED_E: std::cell::Cell<Option<[u8; 32]>> = const { std::cell::Cell::new(None) };
}

/// Sets [`FIXED_E`] until dropped, also when a test panics.
#[cfg(test)]
struct FixedE;

#[cfg(test)]
impl FixedE {
    fn set(e: [u8; 32]) -> FixedE {
        FIXED_E.with(|c| c.set(Some(e)));
        FixedE
    }
}

#[cfg(test)]
impl Drop for FixedE {
    fn drop(&mut self) {
        FIXED_E.with(|c| c.set(None));
    }
}

/// A Noise builder with the prologue, the counting resolver and the local
/// static key.
fn build(
    initiator: bool,
    local: &StaticKey,
    remote: Option<&[u8; 32]>,
    ops: &Arc<AtomicU64>,
) -> Result<HandshakeState, HandshakeError> {
    #[cfg(test)]
    let fixed_e = FIXED_E.with(|c| c.get());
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
    #[cfg(test)]
    if let Some(e) = fixed_e.as_ref() {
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
    clock_warning: bool,
}

impl Initiator {
    /// Starts a handshake to `responder` and returns message 1.
    ///
    /// The timestamp is `max(now, last sent + 1)` from `store`, keyed by
    /// the responder key. It is stored before message 1 is returned, so a
    /// store error sends nothing. The initiator never refuses because of
    /// its clock: a clock that stepped back is not locked out, and the
    /// responder decides with its own clock ([`HandshakeError::ClockAhead`]).
    /// If the sent value is more than [`MAX_FUTURE_SKEW`] ahead of `wall`,
    /// [`Initiator::clock_warning`] is true, so the caller can show a
    /// clock note.
    pub fn start(
        local: &StaticKey,
        responder: &[u8; 32],
        store: &mut dyn TimestampStore,
        wall: Tai64N,
        now: Instant,
    ) -> Result<(Initiator, [u8; MSG1_LEN]), HandshakeError> {
        let ts = match store.last(responder) {
            Some(last) => wall.max(last.succ()),
            None => wall,
        };
        let clock_warning = ts > wall.plus_secs(MAX_FUTURE_SKEW);
        let ops = Arc::new(AtomicU64::new(0));
        let mut hs = build(true, local, Some(responder), &ops)?;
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
                clock_warning,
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

    /// True if the sent timestamp (the stored last value plus one) is more
    /// than [`MAX_FUTURE_SKEW`] ahead of this clock. Either this clock is
    /// slow (the responder accepts), or it was fast before and is now
    /// fixed: then the responder refuses with
    /// [`HandshakeError::ClockAhead`] until its clock passes the stored
    /// value, and [`TimestampStore::reset`] on this side ends it at once.
    pub fn clock_warning(&self) -> bool {
        self.clock_warning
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
/// curve operation counter. All methods take `&self`; the rate limiter has
/// its own short lock, so handshakes can run on several threads.
pub struct Responder {
    local: StaticKey,
    mac1_key: [u8; 32],
    limiter: Mutex<RateLimiter>,
    ops: Arc<AtomicU64>,
}

impl Responder {
    pub fn new(local: StaticKey) -> Responder {
        let mac1_key = mac1_key(&local.public);
        Responder {
            local,
            mac1_key,
            limiter: Mutex::new(RateLimiter::default()),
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

    fn limiter(&self) -> MutexGuard<'_, RateLimiter> {
        // The limiter has no invariant that a panic could break.
        self.limiter.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads message 1 from `src`.
    ///
    /// Order: rate limit per source, length and header, `mac1` (constant
    /// time), the global budget (not for a source in the confirmed table),
    /// then the Noise message (curve operations), then the timestamp
    /// against `wall` (the responder clock) and `store`, and the initiator
    /// key. Nothing is stored here: [`Incoming::accept`] checks
    /// membership and stores.
    pub fn read_initiation(
        &self,
        msg: &[u8],
        src: IpAddr,
        now: Instant,
        wall: Tai64N,
        store: &dyn TimestampStore,
    ) -> Result<Incoming, HandshakeError> {
        let admission = self
            .limiter()
            .admit(src, now)
            .ok_or(HandshakeError::RateLimited)?;
        let init = Initiation::parse(msg)?;
        verify_mac1(&self.mac1_key, init.covered, init.mac1)?;
        if !self.limiter().take_work(src, admission, now) {
            return Err(HandshakeError::Busy);
        }
        let mut hs = build(false, &self.local, None, &self.ops)?;
        let mut payload = Zeroizing::new([0u8; NOISE_MSG1_LEN]);
        let n = hs
            .read_message(init.noise, &mut payload[..])
            .map_err(|_| HandshakeError::Decrypt)?;
        let ts = Tai64N::from_bytes(payload.get(..n).ok_or(HandshakeError::Internal)?)?;
        if ts > wall.plus_secs(MAX_FUTURE_SKEW) {
            return Err(HandshakeError::ClockAhead);
        }
        let peer: [u8; 32] = hs
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
            .ok_or(HandshakeError::Internal)?;
        if is_low_order(&peer) {
            return Err(HandshakeError::WeakKey);
        }
        check_newer(store, &peer, ts)?;
        Ok(Incoming {
            hs,
            peer,
            ts,
            started: now,
        })
    }

    /// Tells the rate limiter that `src` completed a confirmed session of
    /// `member` (call it when [`Session::is_confirmed`] becomes true, with
    /// [`Session::peer`]). See [`RateLimiter`].
    pub fn confirmed(&self, src: IpAddr, member: &[u8; 32], now: Instant) {
        self.limiter().confirmed(src, member, now);
    }

    /// Message 1 refused by the rate limit per source so far.
    pub fn rate_refused(&self) -> u64 {
        self.limiter().refused()
    }

    /// Message 1 refused by the global budget so far.
    pub fn busy_refused(&self) -> u64 {
        self.limiter().busy()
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

    /// Checks membership, stores the timestamp and returns message 2 and
    /// the session, which is not confirmed yet.
    ///
    /// `is_member` gets the initiator key (for example a manifest lookup);
    /// on `false` nothing is stored and the error is
    /// [`HandshakeError::NotMember`], so a key that is not a member cannot
    /// fill the store. The timestamp is checked again, because another
    /// handshake of the same key may have been accepted since
    /// [`Responder::read_initiation`].
    pub fn accept(
        mut self,
        store: &mut dyn TimestampStore,
        now: Instant,
        is_member: impl FnOnce(&[u8; 32]) -> bool,
    ) -> Result<([u8; MSG2_LEN], Session), HandshakeError> {
        if now.saturating_duration_since(self.started) > HANDSHAKE_TIMEOUT {
            return Err(HandshakeError::Timeout);
        }
        if !is_member(&self.peer) {
            return Err(HandshakeError::NotMember);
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

    /// The end of [`HANDSHAKE_TIMEOUT`] for a session that is not
    /// confirmed yet; `None` once it is confirmed. A timer uses it to call
    /// [`Session::is_expired`] in time.
    pub fn unconfirmed_deadline(&self) -> Option<Instant> {
        if self.confirmed {
            None
        } else {
            self.started.checked_add(HANDSHAKE_TIMEOUT)
        }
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

/// The handshake limits.
///
/// Before `mac1`:
///
/// - Per source address, a token bucket: [`RATE_BURST`] handshakes at
///   once, then [`RATE_PER_SECOND`]. IPv6 addresses count per `/64`,
///   because one host usually has a whole `/64`; an IPv4-mapped IPv6
///   address counts as its IPv4 address. Every message 1 counts, also one
///   with a wrong `mac1`. At most [`RATE_MAX_SOURCES`] buckets; see there
///   for a full table.
/// - Sources that completed a confirmed session ([`Self::confirmed`]) are
///   in a separate table: at most [`RATE_MAX_CONFIRMED`] entries,
///   [`RATE_CONFIRMED_PER_KEY`] per member key, for
///   [`RATE_CONFIRMED_TTL`]. They are checked first and have their own
///   bucket with the same limits.
///
/// After `mac1`, before the curve operations (the work):
///
/// - A confirmed source takes from the exempt budget
///   ([`EXEMPT_WORK_PER_SECOND`]); when it is used up, from the budgets
///   below like any other source.
/// - Every other source takes from the bucket of its prefix (IPv4 `/24`,
///   IPv6 `/48`, [`PREFIX_WORK_PER_SECOND`]) and then from the global
///   budget ([`GLOBAL_WORK_PER_SECOND`]). A valid message 1 replayed from
///   many addresses cannot use more CPU than that, and one prefix cannot
///   use the whole budget.
#[derive(Debug, Default)]
pub struct RateLimiter {
    sources: Table,
    prefixes: Table,
    confirmed: HashMap<SourceKey, Confirmed>,
    exempt: Option<Bucket>,
    global: Option<Bucket>,
    refused: u64,
    busy: u64,
}

/// Which table let a message 1 through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The source completed a confirmed session recently.
    Exempt,
    /// Any other source.
    General,
}

/// An IPv4 address or the `/64` prefix of an IPv6 address; also used for
/// the work prefixes (`/24`, `/48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SourceKey {
    V4(u32),
    V6(u64),
}

impl SourceKey {
    fn prefix(self) -> SourceKey {
        match self {
            SourceKey::V4(a) => SourceKey::V4(a & 0xffff_ff00),
            SourceKey::V6(p) => SourceKey::V6(p & !0xffff),
        }
    }
}

/// A token bucket: one token costs `cost` nanoseconds of credit, at most
/// `max` credit.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    credit: u64,
    last: Instant,
}

#[derive(Debug, Clone, Copy)]
struct Confirmed {
    at: Instant,
    member: [u8; 32],
    bucket: Bucket,
}

/// Cost and most credit of a bucket.
#[derive(Debug, Clone, Copy)]
struct Rate {
    cost: u64,
    max: u64,
}

impl Rate {
    const fn new(per_second: u64, burst: u64) -> Rate {
        let cost = 1_000_000_000 / per_second;
        Rate {
            cost,
            max: cost * burst,
        }
    }
}

const SOURCE_RATE: Rate = Rate::new(RATE_PER_SECOND, RATE_BURST);
const PREFIX_RATE: Rate = Rate::new(PREFIX_WORK_PER_SECOND, PREFIX_WORK_BURST);
const GLOBAL_RATE: Rate = Rate::new(GLOBAL_WORK_PER_SECOND, GLOBAL_WORK_BURST);
const EXEMPT_RATE: Rate = Rate::new(EXEMPT_WORK_PER_SECOND, EXEMPT_WORK_BURST);

const _: () = assert!(EXEMPT_WORK_PER_SECOND < GLOBAL_WORK_PER_SECOND);
const _: () = assert!(PREFIX_WORK_PER_SECOND > 0 && PREFIX_WORK_BURST > 0);

impl Bucket {
    fn full(now: Instant, rate: Rate) -> Bucket {
        Bucket {
            credit: rate.max,
            last: now,
        }
    }

    fn refill(&mut self, now: Instant, rate: Rate) {
        let gained = now.saturating_duration_since(self.last).as_nanos();
        let gained = u64::try_from(gained).unwrap_or(u64::MAX);
        self.credit = self.credit.saturating_add(gained).min(rate.max);
        self.last = self.last.max(now);
    }

    /// Refills, then takes one token if there is one.
    fn take(&mut self, now: Instant, rate: Rate) -> bool {
        self.refill(now, rate);
        if self.credit >= rate.cost {
            self.credit -= rate.cost;
            true
        } else {
            false
        }
    }
}

/// A bounded table of buckets. When full: a sweep of idle (full) buckets
/// at most once per [`RATE_SWEEP_INTERVAL`], then one arbitrary entry is
/// removed.
#[derive(Debug, Default)]
struct Table {
    buckets: HashMap<SourceKey, Bucket>,
    last_sweep: Option<Instant>,
}

impl Table {
    fn take(&mut self, key: SourceKey, now: Instant, rate: Rate, max_entries: usize) -> bool {
        if !self.buckets.contains_key(&key) && self.buckets.len() >= max_entries {
            self.sweep(now, rate);
            if self.buckets.len() >= max_entries
                && let Some(victim) = self.buckets.keys().next().copied()
            {
                self.buckets.remove(&victim);
            }
        }
        self.buckets
            .entry(key)
            .or_insert_with(|| Bucket::full(now, rate))
            .take(now, rate)
    }

    fn sweep(&mut self, now: Instant, rate: Rate) {
        if let Some(t) = self.last_sweep
            && now.saturating_duration_since(t) < RATE_SWEEP_INTERVAL
        {
            return;
        }
        self.last_sweep = Some(now);
        self.buckets.retain(|_, b| {
            b.refill(now, rate);
            b.credit < rate.max
        });
    }
}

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

    /// Takes one token for `src` before `mac1`; `None` if it has none left.
    pub fn admit(&mut self, src: IpAddr, now: Instant) -> Option<Admission> {
        let key = RateLimiter::key(src);
        if let Some(c) = self.confirmed.get_mut(&key) {
            if now.saturating_duration_since(c.at) <= RATE_CONFIRMED_TTL {
                if c.bucket.take(now, SOURCE_RATE) {
                    return Some(Admission::Exempt);
                }
                self.refused += 1;
                return None;
            }
            self.confirmed.remove(&key);
        }
        if self.sources.take(key, now, SOURCE_RATE, RATE_MAX_SOURCES) {
            Some(Admission::General)
        } else {
            self.refused += 1;
            None
        }
    }

    /// True if `src` may start a handshake now; takes one token.
    pub fn allow(&mut self, src: IpAddr, now: Instant) -> bool {
        self.admit(src, now).is_some()
    }

    /// Takes one token of work after `mac1` (see [`RateLimiter`]).
    pub fn take_work(&mut self, src: IpAddr, admission: Admission, now: Instant) -> bool {
        if admission == Admission::Exempt
            && self
                .exempt
                .get_or_insert_with(|| Bucket::full(now, EXEMPT_RATE))
                .take(now, EXEMPT_RATE)
        {
            return true;
        }
        let prefix = RateLimiter::key(src).prefix();
        let ok = self
            .prefixes
            .take(prefix, now, PREFIX_RATE, RATE_MAX_PREFIXES)
            && self
                .global
                .get_or_insert_with(|| Bucket::full(now, GLOBAL_RATE))
                .take(now, GLOBAL_RATE);
        if !ok {
            self.busy += 1;
        }
        ok
    }

    /// Records that `src` completed a confirmed session of `member`.
    pub fn confirmed(&mut self, src: IpAddr, member: &[u8; 32], now: Instant) {
        let key = RateLimiter::key(src);
        if let Some(c) = self.confirmed.get_mut(&key) {
            c.at = c.at.max(now);
            c.member = *member;
            return;
        }
        // At most RATE_CONFIRMED_PER_KEY per member: drop its own oldest.
        let own: Vec<(SourceKey, Instant)> = self
            .confirmed
            .iter()
            .filter(|(_, c)| c.member == *member)
            .map(|(k, c)| (*k, c.at))
            .collect();
        if own.len() >= RATE_CONFIRMED_PER_KEY
            && let Some((oldest, _)) = own.iter().min_by_key(|(_, at)| *at)
        {
            self.confirmed.remove(oldest);
        }
        if self.confirmed.len() >= RATE_MAX_CONFIRMED {
            self.confirmed
                .retain(|_, c| now.saturating_duration_since(c.at) <= RATE_CONFIRMED_TTL);
        }
        if self.confirmed.len() >= RATE_MAX_CONFIRMED
            && let Some(oldest) = self
                .confirmed
                .iter()
                .min_by_key(|(_, c)| c.at)
                .map(|(k, _)| *k)
        {
            self.confirmed.remove(&oldest);
        }
        // Keep the credit the source has in the general table, so a
        // confirmation does not refill it.
        let bucket = self
            .sources
            .buckets
            .remove(&key)
            .unwrap_or_else(|| Bucket::full(now, SOURCE_RATE));
        self.confirmed.insert(
            key,
            Confirmed {
                at: now,
                member: *member,
                bucket,
            },
        );
    }

    /// Message 1 refused by the limit per source so far.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// Message 1 refused by a work budget so far.
    pub fn busy(&self) -> u64 {
        self.busy
    }

    /// Source addresses with their own bucket in the general table now.
    pub fn tracked(&self) -> usize {
        self.sources.buckets.len()
    }

    /// Source addresses in the confirmed table now.
    pub fn tracked_confirmed(&self) -> usize {
        self.confirmed.len()
    }
}

#[cfg(test)]
mod tests;
