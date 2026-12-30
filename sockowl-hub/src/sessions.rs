//! Noise sessions of relays and UIs.
//!
//! # Connections and threads
//!
//! The hub accepts TCP connections on port 7466 (relays and remote UIs)
//! and connections on a unix socket (local UIs); both carry the same
//! Noise session. Each connection gets one thread, which reads with a
//! short timeout and writes the ticks of its [`Channel`]. A thread that
//! cannot start ends its connection, without a panic.
//!
//! Before the end of the handshake (key confirmation) a connection holds
//! a pending slot. TCP: at most [`Limits::pending_total`] in total and
//! [`Limits::pending_per_source`] per source (an IPv4 address or an IPv6
//! /64). The last [`Limits::pending_reserved`] slots are only for sources
//! in the responder's confirmed table (members that had a session from
//! there), and an unknown source also counts against
//! [`Limits::pending_per_net`] per IPv4 /24 or IPv6 /48. So idle
//! connections from many unknown networks cannot lock the members out.
//! The unix socket has its own table: [`Limits::unix_pending_total`] and
//! [`Limits::unix_pending_per_uid`] per peer uid (`SO_PEERCRED`, the
//! full 32-bit uid), and the last [`Limits::unix_pending_reserved`] of
//! its slots are only for uids whose [`unix_source`] is in the
//! confirmed table. That source is the uid's own /64 for the transport's
//! rate limits. A connection over a cap is closed at once. A pending connection
//! must send message 1 within the accept timeout of the transport (3 s)
//! and confirm within the handshake timeout (5 s), so a full cap frees
//! itself. After confirmation the sessions are bounded by the members of
//! the manifest and [`MemberSessions`] (2 per key).
//!
//! # Members
//!
//! Message 1 is accepted only for a Noise key of an active host or user
//! member of the manifest (not invited, suspended or removed) whose
//! stored timestamp is not damaged. The responder's
//! rate limits and the TAI64N check of the hub store (durable before
//! message 2) come first. When a session is confirmed, the hub tells the
//! responder's rate limiter and stores the address, so a restart seeds
//! the confirmed table again.
//!
//! # Host sessions
//!
//! The relay's hello is the first envelope of its first update, exactly
//! once ([`HELLO_TIMEOUT`]); the hub answers with its own hello. When the
//! relay's head is not in the hub's chain (or it has none) the genesis
//! file goes first; then the versions the relay lacks, as segments of at
//! most [`MAX_SEGMENT_BYTES`] and one per [`SEGMENT_EVERY`], also each new
//! version the hub appends ([`Hub::append_change`]). A segment that does
//! not fit in the send queue goes again later; only a queued one counts as
//! sent. A stored version that can never fit in a segment is a red
//! `StoreDamaged` problem and ends the session. A relay head that is not in
//! the hub's chain (ahead of it, or another chain at a `seq` the hub has)
//! is a red `Fork` problem of that member: the hub may be rolled back. A
//! member whose types are below the floor of the head is shown as
//! `ProtocolTooOld`. A session of a key that a new version removed or
//! suspended ends; the first check is at the start of the session, so a
//! change during the handshake counts too. After it every
//! update decodes only with [`net::host_to_hub`] and one
//! [`UpdateBudget`] per session; [`net::NetError::UpdateRate`] closes it. Each
//! session has its own [`Decoder`]: a reconnect starts with a full
//! update. At most [`Limits::updates_per_tick`] snapshot updates are
//! applied per tick; more wait in the socket until the next tick. A gap
//! asks the relay for a full snapshot. A host's problem becomes a
//! [`ProblemV1`] only through [`HostProblem::into_problem`]; it is shown
//! until it has not come again for [`HOST_PROBLEM_HOLD`] (a problem has
//! no "gone" message).
//!
//! # UI sessions
//!
//! A user member subscribes to hosts. At each tick, once its channel has
//! sent what it had, the hub encodes the latest snapshot of each
//! subscribed host that changed with one [`Encoder`] per host and UI
//! (a full update first) and sends it with the active problems in one
//! update of at most [`Limits::ui_update_bytes`] ([`UI_UPDATE_BYTES`]).
//! A host that does not fit goes first at the next tick, as a full
//! update; one that does not fit even alone is skipped, counted as
//! dropped and shown as `SnapshotReduced`. Each problem goes again every
//! [`PROBLEM_REPEAT`] while it is active, so a UI can show it the same
//! way.
//!
//! # Signed writes
//!
//! A UI's `Write` is checked with [`write::check_at_hub`] against the
//! hub's head: the signature of the request key (and of the controller
//! key if it is there), an active controller, the session's own member as
//! signer, and a host of the fleet as target. The host itself checks all
//! of it again, and the rest (times, nonce, head, class, content). A
//! write that fails is counted as dropped; a failed signature is also a
//! red `InvalidSignature` problem of the member, at most once per
//! [`SIG_PROBLEM_EVERY`]. A checked write waits in a queue of its target
//! host until a session of that host has room for it; it then goes as
//! `HubToHostV1::Request` with the same bytes, at most
//! [`HOST_WRITES_PER_SECOND`] per session (the rate the relay passes).
//! A UI session sends at most [`UI_WRITES_PER_SECOND`]; more are dropped
//! before the signature checks. The queues are bounded:
//! [`MAX_QUEUED_WRITES`] per host, [`MAX_QUEUED_PER_SIGNER`] of one signer
//! per host (so one key cannot take a host's queue from the other
//! controllers), [`MAX_SIGNER_QUEUE_BYTES`] of one signer for all hosts,
//! and [`MAX_WRITE_QUEUE_BYTES`] for all hosts together (the oldest write
//! of the signer with the most bytes goes first). Each write waits at most [`WRITE_HOLD`], the longest
//! life of a write; the sessions and the status drop older ones every
//! [`WRITE_SWEEP_EVERY`]. A dropped write is counted, a full queue shows
//! `WriteRateLimit` for the host, and the write is not answered: the UI
//! sees the result in the host's snapshot.
//!
//! # Write answers
//!
//! A host answers each write it got with a signed ack or conflict
//! (`HostToHubV1::Ack`, step S24). When the hub passes a write on, it
//! keeps a record of it for [`WRITE_HOLD`]: the host, the signer, the
//! hash of the signed map and the UI session that sent it. An answer is
//! taken only for such a record, at most one per record (the record goes
//! with it): the hub checks it with [`ack::verify_reply`] against its
//! head, with the host of the session as the only signer it takes, and
//! its write must be the record's. It is kept for the UI session that
//! sent the write: at most [`MAX_ANSWERS_PER_SESSION`] (the oldest goes
//! first), [`MAX_ANSWER_BYTES_PER_HOST`] from one host and
//! [`MAX_ANSWER_BYTES`] for all together (a new one that does not fit is
//! dropped), each for [`WRITE_HOLD`]. The next tick of that session
//! sends each as `HubToUiV1::Ack` or `Conflict`, one update each; so a
//! session gets only the answers to its own writes, and the other
//! sessions of the member lose none. When the session ends, its answers
//! go. An answer without a record, a second one, one that fails its
//! check, or one that is dropped is counted as dropped.
//!
//! A write whose head the host had not stated (or a later one) when the
//! write went may be dropped by the host unchecked: `sockowld` drops a
//! write of a signer it does not know at its own head, and asks for the
//! newer head. The record then keeps the write's bytes (all such bytes
//! together at most [`MAX_RESEND_BYTES`]), and when the host states that
//! head or a later one the write is queued for it again, once, within
//! [`WRITE_HOLD`] of its first queueing and the host's queue limits
//! (owner decision 2026-12-30).
//!
//! A write, head beacon or state statement with a bad signature gives a
//! red `InvalidSignature` problem for its member and a journal warning,
//! at most once per [`SIG_PROBLEM_EVERY`] (owner decision 2026-12-30).
//!
//! # State statements, head beacons and head lag (S25)
//!
//! A host's `HostToHubV1::State` is checked with
//! [`statement::verify_state`] against the hub's head, with the host of
//! the session as the only signer; its counter must be above the last one
//! stored for that member, and the hub takes at most one per
//! [`STATE_MIN_GAP`] of a host. It is stored (the newest per member) and
//! sent to the UIs subscribed to the host as `HubToUiV1::State`. Its head
//! sets the member's `head` (`current`, `behind`, `other`). A head that is
//! behind the hub's makes the session send the versions after it again:
//! that is how a host fetches a newer head (it sends an early statement).
//! A host behind the hub's head for the head lag limit
//! ([`Timing::head_lag_limit`], `--head-lag-limit`) is shown as `HeadLag`
//! while it has a session. A session sends the versions again for a
//! stated head only when that head changed since its last resend, or
//! [`RESEND_EVERY`] after it (review S25-SEC-5), and for any head at most
//! every [`RESEND_MIN_GAP`] (S25-R2-5): a host that names old heads in its
//! statements does not get the whole chain every 2 s. A host session gets
//! one statement checked per [`STATE_MIN_GAP`], before its decode.
//!
//! A controller's `UiToHubV1::Beacon` is checked with
//! [`statement::verify_beacon`] (the session's member, an active
//! controller), its time against the hub clock, and its counter above the
//! stored one (stored before it is used); at most one per
//! [`BEACON_MIN_GAP`] of a member, and of a UI session before its
//! signature is checked (review S25-SEC-1). The hub keeps the newest of
//! each controller and sends each new one to every host session, sharing
//! the rate of the writes, while its own time passes the bounds a host
//! checks (S25-R2-1); beacons go before writes and leave one of the
//! [`HOST_WRITES_PER_SECOND`] to them, so a flood of writes cannot hold
//! them back and they cannot hold back writes (S25-SEC-3). A host that has
//! had a session for the beacon window ([`Timing::beacon_window`],
//! `--beacon-window`) without a beacon passed in that time is shown as
//! `NoHeadBeacon`: it refuses every write. A beacon or statement that
//! fails is counted as dropped. The time values are in [`Limits::timing`].

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, UNIX_EPOCH};

use sockowl_fleet::chain::{
    Chain, ChangeV1, Diff, MAX_FUTURE_MS, MAX_SEGMENT, MAX_SEGMENT_BYTES, SegmentV1, SigV1,
};
use sockowl_fleet::manifest::{Genesis, HubAddr, MemberKind};
use sockowl_fleet::statement::{self, SignedStatementV1, StateV1, Timing};
use sockowl_fleet::{ack, write};
use sockowl_proto::Event;
use sockowl_proto::Hash;
use sockowl_proto::Versioned;
use sockowl_proto::cbor;
use sockowl_proto::delta::{self, Decoder, DeltaError, Encoder, Snapshot};
use sockowl_proto::event::ActorId;
use sockowl_proto::fsm::Membership;
use sockowl_proto::hello::{
    self, HOST_SESSION, HelloV1, MAX_CLOCK_SKEW_MS, ManifestHead, SUPPORTED, UI_SESSION,
};
use sockowl_proto::limits::MAX_UPDATE;
use sockowl_proto::net::{
    self, HostToHubV1, HubToHostV1, HubToUiV1, NetEnvelopeV1, ProblemKind, ProblemV1, UiToHubV1,
    UpdateBudget,
};
use sockowl_proto::rawstr::RawStr;
use sockowl_transport::frame::{self, FrameError};
use sockowl_transport::{
    Channel, HandshakeError, MemberSessions, Responder, SessionId, Settings, StreamReader, Tai64N,
    TimestampStore,
};

use crate::metrics::{MemberStatus, ProblemStatus, Rate, StatusV1, TotalStatus};
use crate::store::{Damage, HubStore};

/// Room for the envelope and update around a manifest delivery in the
/// send queue.
const UPDATE_ROOM: usize = 1024;

/// The checked writes that wait for one host.
const MAX_QUEUED_WRITES: usize = 16;

/// The checked writes of one signer that wait for one host.
const MAX_QUEUED_PER_SIGNER: usize = 4;

/// The bytes of all queued writes together: room for 256 writes of the
/// largest size.
const MAX_WRITE_QUEUE_BYTES: usize = 16 * 1024 * 1024;

/// The bytes of the queued writes of one signer, for all hosts together.
const MAX_SIGNER_QUEUE_BYTES: usize = MAX_WRITE_QUEUE_BYTES / 4;

/// The bytes of all forwarded writes kept to send again once their host
/// states their head (owner decision 2026-12-30): room for 64 writes of
/// the largest size. One that does not fit is not kept for that.
const MAX_RESEND_BYTES: usize = MAX_WRITE_QUEUE_BYTES / 4;

/// Writes a UI session may send per second; more are dropped before the
/// signature check (the rate a host session sends at).
const UI_WRITES_PER_SECOND: usize = HOST_WRITES_PER_SECOND;

/// Writes a host session sends per second at most: the rate the relay
/// passes to `sockowld` (`WRITES_PER_SECOND` in sockowl-relay).
const HOST_WRITES_PER_SECOND: usize = 4;

/// How often expired queued writes are dropped.
const WRITE_SWEEP_EVERY: Duration = Duration::from_secs(10);

/// An `InvalidSignature` problem of a member for a write is made again
/// at most this often.
const SIG_PROBLEM_EVERY: Duration = Duration::from_secs(60);

/// How long a checked write waits for its host: the longest life of a
/// write. After it the host would refuse it anyway. A write answer waits
/// as long for a UI session of its signer.
const WRITE_HOLD: Duration = Duration::from_millis(write::MAX_LIFETIME_MS);

/// The write answers kept for one UI session.
const MAX_ANSWERS_PER_SESSION: usize = 16;

/// The bytes of all kept write answers together: 16 of the largest.
const MAX_ANSWER_BYTES: usize = 16 * ack::MAX_REPLY_BYTES;

/// The bytes of the kept write answers of one host: 4 of the largest.
const MAX_ANSWER_BYTES_PER_HOST: usize = 4 * ack::MAX_REPLY_BYTES;

/// The hub takes at most one state statement of a host this often (the
/// host sends one a minute, and after a change at most every 5 s).
const STATE_MIN_GAP: Duration = Duration::from_secs(2);

/// The hub takes at most one head beacon of a member this often (a UI
/// sends one a minute), and of one UI session before its signature check.
const BEACON_MIN_GAP: Duration = Duration::from_secs(5);

/// A host session sends the versions after a stated head again at most
/// this often for the same head.
const RESEND_EVERY: Duration = Duration::from_secs(30);

/// A host session sends the versions again at most this often for any
/// head (S25-R2-5).
const RESEND_MIN_GAP: Duration = Duration::from_secs(5);

/// Longest time from key confirmation to the peer's hello.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// A host problem is shown until it has not come again for this long.
/// Relays send `SnapshotReduced` and `LogIncomplete` every 60 s while
/// they last.
pub const HOST_PROBLEM_HOLD: Duration = Duration::from_secs(120);

/// How long a problem the hub found itself (a bad message, a key in two
/// sessions, the hub clock) is shown after it was last seen.
pub const HUB_PROBLEM_HOLD: Duration = Duration::from_secs(600);

/// A UI gets each active problem again this often.
pub const PROBLEM_REPEAT: Duration = Duration::from_secs(60);

/// A host with no session for this long is shown offline (only after it
/// had one since the start of the hub).
pub const OFFLINE_AFTER: Duration = Duration::from_secs(30);

/// Most bytes of one update to a UI; the rest waits for the next tick.
pub const UI_UPDATE_BYTES: usize = MAX_UPDATE - 64 * 1024;

/// Evictions of one key within [`EVICTION_WINDOW`] that make the problem
/// "key in two sessions".
pub const EVICTIONS_SUSPICIOUS: usize = 3;
pub const EVICTION_WINDOW: Duration = Duration::from_secs(600);

/// Member keys refused with `ClockAhead` within [`CLOCK_WINDOW`] that
/// make the problem "hub clock behind". One member with a fast clock (or
/// a replay of its message 1 from many addresses) counts once.
pub const CLOCK_AHEAD_MEMBERS: usize = 3;
pub const CLOCK_WINDOW: Duration = Duration::from_secs(600);

/// A host session gets at most one segment of versions this often.
pub const SEGMENT_EVERY: Duration = Duration::from_secs(1);

/// Longest problem detail the hub keeps, in bytes.
pub const MAX_DETAIL: usize = 256;

/// Longest age a host may give a problem (30 days).
const MAX_PROBLEM_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

/// The read timeout of a connection: how often its thread looks at the
/// timers when nothing comes.
const POLL: Duration = Duration::from_millis(100);

/// Longest a write to a peer may block.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bytes read from the socket at once.
const READ_CHUNK: usize = 64 * 1024;

/// Reasons of recent session ends kept for the status.
const CLOSED_KEPT: usize = 16;

/// The caps of the hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// TCP connections before key confirmation, in total.
    pub pending_total: usize,
    /// Of [`Self::pending_total`], the slots only a source in the
    /// responder's confirmed table may take.
    pub pending_reserved: usize,
    /// TCP connections before key confirmation per source (an IPv4
    /// address or an IPv6 /64).
    pub pending_per_source: usize,
    /// TCP connections before key confirmation from unknown sources per
    /// network (an IPv4 /24 or an IPv6 /48).
    pub pending_per_net: usize,
    /// Unix socket connections before key confirmation, in total.
    pub unix_pending_total: usize,
    /// Of [`Self::unix_pending_total`], the slots only a uid whose
    /// [`unix_source`] is in the responder's confirmed table may take.
    pub unix_pending_reserved: usize,
    /// Unix socket connections before key confirmation per peer uid.
    pub unix_pending_per_uid: usize,
    /// Snapshot updates applied per host session and tick.
    pub updates_per_tick: u32,
    /// Most bytes of one update to a UI.
    pub ui_update_bytes: usize,
    /// The time values of statements and beacons (`--head-lag-limit`,
    /// `--beacon-window`, `--max-beacon-age`, `--max-ahead`).
    pub timing: Timing,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            pending_total: 256,
            pending_reserved: 64,
            pending_per_source: 8,
            pending_per_net: 32,
            unix_pending_total: 32,
            unix_pending_reserved: 8,
            unix_pending_per_uid: 4,
            updates_per_tick: 4,
            ui_update_bytes: UI_UPDATE_BYTES,
            timing: Timing::default(),
        }
    }
}

/// What the hub knows of a member from the manifest.
#[derive(Debug, Clone)]
pub struct Member {
    pub name: ActorId,
    pub kind: MemberKind,
}

/// The source key of the pending caps: an IPv4 address or an IPv6 /64.
fn source_key(src: IpAddr) -> IpAddr {
    match src {
        IpAddr::V4(_) => src,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// The network of a source for [`Limits::pending_per_net`]: an IPv4 /24
/// or an IPv6 /48.
fn net_key(src: IpAddr) -> IpAddr {
    match source_key(src) {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & 0xffff_ff00)),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
        }
    }
}

/// The source of a unix socket connection of `uid` for the transport's
/// rate limits and the confirmed table: `2001:db8:<uid high 16
/// bits>:<uid low 16 bits>::`, so every uid has its own /64 (the
/// transport counts IPv6 per /64). 2001:db8::/32 is the documentation
/// prefix (RFC 3849) and never the source of a TCP connection;
/// [`Hub::serve_tcp`] refuses it anyway, so a TCP peer cannot share the
/// bucket or the confirmed entry of a local uid.
pub fn unix_source(uid: u32) -> IpAddr {
    let [a, b, c, d] = uid.to_be_bytes();
    IpAddr::V6(Ipv6Addr::new(
        0x2001,
        0x0db8,
        u16::from_be_bytes([a, b]),
        u16::from_be_bytes([c, d]),
        0,
        0,
        0,
        0,
    ))
}

/// True for a TCP source in the range of [`unix_source`]
/// (2001:db8::/32).
fn is_unix_range(src: IpAddr) -> bool {
    matches!(src, IpAddr::V6(v6) if v6.segments()[..2] == [0x2001, 0x0db8])
}

#[derive(Debug, Default)]
struct PendingTable {
    total: usize,
    per: HashMap<IpAddr, usize>,
    nets: HashMap<IpAddr, usize>,
    refused: u64,
}

fn decrement(m: &mut HashMap<IpAddr, usize>, k: &IpAddr) {
    if let Some(n) = m.get_mut(k) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            m.remove(k);
        }
    }
}

/// A pending slot; released on drop.
struct PendingSlot {
    table: Arc<Mutex<PendingTable>>,
    key: IpAddr,
    /// The network it counts against (TCP only).
    net: Option<IpAddr>,
    held: bool,
}

impl PendingSlot {
    fn release(&mut self) {
        if !self.held {
            return;
        }
        self.held = false;
        let mut t = lock(&self.table);
        t.total = t.total.saturating_sub(1);
        decrement(&mut t.per, &self.key);
        if let Some(net) = &self.net {
            decrement(&mut t.nets, net);
        }
    }
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        self.release();
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // No state here has an invariant that a panic in another thread
    // could break half way: counters and maps of whole values.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An active problem.
#[derive(Debug, Clone)]
struct Active {
    severity_kind: ProblemKind,
    detail: RawStr,
    since: Instant,
    last: Instant,
    /// Shown until `last + hold`; None: until it is cleared.
    hold: Option<Duration>,
    /// The hub found it itself; a host's report never replaces it.
    from_hub: bool,
}

type ProblemKey = (Option<ActorId>, ProblemKind);

/// The latest snapshot of a host.
#[derive(Debug, Default)]
struct HostView {
    latest: Option<Arc<Snapshot>>,
    /// Counts the snapshots; a UI sends a host again when it changed.
    generation: u64,
    received: Option<Instant>,
    age_ms: u64,
    open: u64,
    last_end: Option<Instant>,
    /// Since when it has had a session without a break.
    online_since: Option<Instant>,
    /// The counter of its last state statement taken (from the store
    /// once, then here).
    state_counter: Option<u64>,
    /// When its last state statement was taken, and the statement.
    state_at: Option<Instant>,
    statement: Option<Arc<Vec<u8>>>,
    /// Counts the statements; a UI sends one again when it changed.
    state_gen: u64,
    /// Since when its head is behind the hub's; None when current or
    /// not known.
    behind_since: Option<Instant>,
    /// The head of its last state statement taken.
    stated_head: Option<Hash>,
    /// Its place in the hub's chain, if the hub has it.
    stated_seq: Option<u64>,
    /// When a head beacon for its stated head went to it last (code
    /// review CR-3: a beacon for another head does not count).
    beacon_passed: Option<Instant>,
}

/// The newest checked head beacon of a controller.
#[derive(Debug)]
struct Beacon {
    at: Instant,
    /// The manifest head it names (the hub's head when it was taken).
    head: Hash,
    /// The beacon's own time (ms since the Unix epoch): it goes to hosts
    /// only while it passes `Timing::beacon_time` on the hub clock, as
    /// the hosts check it.
    time: u64,
    /// Counts the beacons of all controllers; a host session sends those
    /// newer than the last it sent.
    seq_no: u64,
    bytes: Arc<Vec<u8>>,
}

/// The counters of a member.
#[derive(Debug, Clone)]
struct Counters {
    status: MemberStatus,
    rate: Rate,
    evicted_at: VecDeque<Instant>,
}

#[derive(Debug)]
struct State {
    sessions: MemberSessions,
    close: HashMap<SessionId, Arc<AtomicBool>>,
    hosts: HashMap<ActorId, HostView>,
    problems: BTreeMap<ProblemKey, Active>,
    members: HashMap<[u8; 32], Counters>,
    total: TotalStatus,
    closed: VecDeque<String>,
    /// Members refused with `ClockAhead`: when, and their key.
    clock_ahead: VecDeque<(Instant, [u8; 32])>,
    /// The clock of each member in its last hello, and when it came: the
    /// member's clock now is that plus the time since.
    member_clocks: HashMap<[u8; 32], (u64, Instant)>,
    /// Checked writes for each host, oldest first.
    writes: HashMap<ActorId, VecDeque<Queued>>,
    /// The bytes of all queued writes.
    write_bytes: usize,
    /// When the queues were last swept.
    writes_swept: Option<Instant>,
    /// When each member last got an `InvalidSignature` problem for a
    /// write, head beacon or state statement, and the bad signatures not
    /// logged since.
    bad_writes: HashMap<ActorId, (Instant, u64)>,
    /// The writes passed on to their host that wait for an answer, by
    /// host and hash of the signed map.
    forwarded: HashMap<(ActorId, Hash), Forwarded>,
    /// Checked write answers for the UI session that sent the write,
    /// oldest first.
    answers: HashMap<SessionId, VecDeque<Answer>>,
    /// The bytes of all kept answers.
    answer_bytes: usize,
    /// The newest head beacon of each controller.
    beacons: HashMap<ActorId, Beacon>,
    beacon_gen: u64,
    /// The time values of the hub ([`Limits::timing`]).
    timing: Timing,
}

/// What a member sent with a bad signature.
#[derive(Debug, Clone, Copy)]
enum Signed {
    Write,
    Beacon,
    State,
}

/// A write passed on to its host: who signed it and which UI session
/// sent it.
#[derive(Debug)]
struct Forwarded {
    at: Instant,
    by: ActorId,
    session: Option<SessionId>,
    /// Kept to send it again: its host had not stated its head (or a
    /// later one) when it went, so the host may drop it unchecked.
    resend: Option<Resend>,
}

/// A forwarded write to send again once its host states its head (owner
/// decision 2026-12-30): `sockowld` drops a write of a signer it does not
/// know at its own head, and asks for the newer head.
#[derive(Debug)]
struct Resend {
    /// When it was queued first: it waits [`WRITE_HOLD`] from then.
    queued: Instant,
    /// The place of its head in the hub's chain.
    head_seq: u64,
    bytes: Vec<u8>,
}

/// A checked write answer that waits for a UI session of its signer.
#[derive(Debug)]
struct Answer {
    at: Instant,
    host: ActorId,
    conflict: bool,
    bytes: Vec<u8>,
}

/// A checked write that waits for its host.
#[derive(Debug)]
struct Queued {
    at: Instant,
    by: ActorId,
    /// The hash of the signed map.
    write: Hash,
    /// The place of its head in the hub's chain when it was checked.
    head_seq: Option<u64>,
    /// The UI session that sent it.
    session: Option<SessionId>,
    bytes: Vec<u8>,
}

/// The bytes of the queued writes of each signer.
fn signer_bytes(st: &State) -> HashMap<ActorId, usize> {
    let mut by: HashMap<ActorId, usize> = HashMap::new();
    for w in st.writes.values().flatten() {
        *by.entry(w.by.clone()).or_default() += w.bytes.len();
    }
    by
}

/// Keeps all queued writes together within [`MAX_WRITE_QUEUE_BYTES`]:
/// the oldest write of the signer with the most bytes queued is dropped
/// first, and counted. So one signer cannot push out the writes of the
/// others.
fn write_budget(st: &mut State) {
    let mut evicted = 0u64;
    while st.write_bytes > MAX_WRITE_QUEUE_BYTES {
        let Some(largest) = signer_bytes(st)
            .into_iter()
            .max_by_key(|(_, n)| *n)
            .map(|(by, _)| by)
        else {
            break;
        };
        let Some((host, i)) = st
            .writes
            .iter()
            .flat_map(|(h, q)| {
                q.iter()
                    .enumerate()
                    .filter(|(_, w)| w.by == largest)
                    .map(move |(i, w)| (w.at, h.clone(), i))
            })
            .min_by_key(|(at, _, _)| *at)
            .map(|(_, h, i)| (h, i))
        else {
            break;
        };
        let Some(q) = st.writes.get_mut(&host) else {
            break;
        };
        let gone = q.remove(i).map_or(0, |w| w.bytes.len());
        if q.is_empty() {
            st.writes.remove(&host);
        }
        st.write_bytes = st.write_bytes.saturating_sub(gone);
        evicted += 1;
    }
    st.total.dropped = st.total.dropped.saturating_add(evicted);
}

/// Drops the queued writes older than [`WRITE_HOLD`], at most every
/// [`WRITE_SWEEP_EVERY`] unless `force`; counted as dropped.
fn sweep_writes(st: &mut State, now: Instant, force: bool) {
    if !force
        && st
            .writes_swept
            .is_some_and(|t| now.saturating_duration_since(t) < WRITE_SWEEP_EVERY)
    {
        return;
    }
    st.writes_swept = Some(now);
    let (mut n, mut bytes) = (0u64, 0usize);
    st.writes.retain(|_, q| {
        q.retain(|w| {
            let keep = now.saturating_duration_since(w.at) < WRITE_HOLD;
            if !keep {
                n += 1;
                bytes += w.bytes.len();
            }
            keep
        });
        !q.is_empty()
    });
    st.write_bytes = st.write_bytes.saturating_sub(bytes);
    st.total.dropped = st.total.dropped.saturating_add(n);
}

/// Queues again for `host` the forwarded writes kept to send again whose
/// head is at or before `stated` (the place of the head the host now
/// states), once each, within [`WRITE_HOLD`] of their first queueing and
/// the host's queue limits; one that does not fit is counted as dropped.
/// The record stays for the answer.
fn resend_writes(st: &mut State, host: &ActorId, stated: u64, now: Instant) {
    sweep_answers(st, now);
    let mut due: Vec<(Hash, ActorId, Option<SessionId>, Resend)> = Vec::new();
    for ((h, write), f) in st.forwarded.iter_mut() {
        if h == host
            && f.resend.as_ref().is_some_and(|r| r.head_seq <= stated)
            && let Some(r) = f.resend.take()
        {
            due.push((*write, f.by.clone(), f.session, r));
        }
    }
    due.sort_by_key(|(_, _, _, r)| r.queued);
    let mut dropped = 0u64;
    for (write, by, session, r) in due {
        if now.saturating_duration_since(r.queued) >= WRITE_HOLD {
            continue;
        }
        let signer_full = signer_bytes(st).get(&by).copied().unwrap_or(0) + r.bytes.len() > MAX_SIGNER_QUEUE_BYTES;
        let q = st.writes.entry(host.clone()).or_default();
        if signer_full || q.len() >= MAX_QUEUED_WRITES || q.iter().filter(|w| w.by == by).count() >= MAX_QUEUED_PER_SIGNER {
            if q.is_empty() {
                st.writes.remove(host);
            }
            dropped += 1;
            continue;
        }
        st.write_bytes += r.bytes.len();
        q.push_back(Queued {
            at: r.queued,
            by,
            write,
            head_seq: Some(r.head_seq),
            session,
            bytes: r.bytes,
        });
    }
    write_budget(st);
    st.total.dropped = st.total.dropped.saturating_add(dropped);
}

/// Drops the write answers older than [`WRITE_HOLD`]; counted as
/// dropped. Drops the records of forwarded writes as old.
fn sweep_answers(st: &mut State, now: Instant) {
    st.forwarded
        .retain(|_, f| now.saturating_duration_since(f.at) < WRITE_HOLD);
    let (mut n, mut bytes) = (0u64, 0usize);
    st.answers.retain(|_, q| {
        q.retain(|a| {
            let keep = now.saturating_duration_since(a.at) < WRITE_HOLD;
            if !keep {
                n += 1;
                bytes += a.bytes.len();
            }
            keep
        });
        !q.is_empty()
    });
    st.answer_bytes = st.answer_bytes.saturating_sub(bytes);
    st.total.dropped = st.total.dropped.saturating_add(n);
}

/// Keeps a checked answer of `host` to the write `(signer, write)` for
/// the UI session that sent it, if the hub passed that write on to
/// `host` and it has no answer yet, and the budgets have room (see the
/// module documentation). Returns the number of answers dropped.
fn keep_answer(
    st: &mut State,
    host: &ActorId,
    (signer, write): (&ActorId, &Hash),
    conflict: bool,
    bytes: Vec<u8>,
    now: Instant,
) -> u64 {
    sweep_answers(st, now);
    let key = (host.clone(), *write);
    // One answer per forwarded write, from its host, for its signer.
    let session = match st.forwarded.get(&key) {
        Some(f) if f.by == *signer => {
            let s = f.session;
            st.forwarded.remove(&key);
            s
        }
        _ => None,
    };
    let from_host: usize = st
        .answers
        .values()
        .flatten()
        .filter(|a| a.host == *host)
        .map(|a| a.bytes.len())
        .sum();
    let Some(session) = session.filter(|s| {
        st.answer_bytes + bytes.len() <= MAX_ANSWER_BYTES
            && from_host + bytes.len() <= MAX_ANSWER_BYTES_PER_HOST
            && st.close.contains_key(s)
    }) else {
        return 1;
    };
    st.answer_bytes += bytes.len();
    let q = st.answers.entry(session).or_default();
    q.push_back(Answer {
        at: now,
        host: host.clone(),
        conflict,
        bytes,
    });
    let (mut dropped, mut gone) = (0, 0);
    while q.len() > MAX_ANSWERS_PER_SESSION {
        gone += q.pop_front().map_or(0, |a| a.bytes.len());
        dropped += 1;
    }
    st.answer_bytes = st.answer_bytes.saturating_sub(gone);
    dropped
}

/// The hub. See the module documentation.
pub struct Hub {
    responder: Responder,
    settings: Settings,
    limits: Limits,
    genesis: Genesis,
    genesis_file: Vec<u8>,
    /// The verified chain; `None` in the second field while appends are
    /// refused (a stored version did not check).
    chain: Mutex<(Chain, Option<String>)>,
    /// The `seq` of the head, read by the sessions on each round.
    seq: AtomicU64,
    /// The host and user members of the head (not removed), by Noise key.
    members: Mutex<Arc<HashMap<[u8; 32], Member>>>,
    store: Mutex<HubStore>,
    state: Mutex<State>,
    pending: Arc<Mutex<PendingTable>>,
    unix_pending: Arc<Mutex<PendingTable>>,
    started: Instant,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("fleet", &self.genesis.fingerprint())
            .finish_non_exhaustive()
    }
}

/// Why a session ended.
#[derive(Debug)]
enum End {
    /// The peer broke a rule: a red problem for the member.
    Bad(String),
    /// The connection or the timers ended it.
    Normal(String),
}

impl End {
    fn text(&self) -> &str {
        match self {
            End::Bad(s) | End::Normal(s) => s,
        }
    }
}

fn frame_end(e: FrameError) -> End {
    match e {
        FrameError::KeepaliveTimeout
        | FrameError::Expired
        | FrameError::Closed
        | FrameError::Timeout
        | FrameError::UpdateTimeout
        | FrameError::Handshake(HandshakeError::Timeout) => End::Normal(e.to_string()),
        _ => End::Bad(e.to_string()),
    }
}

fn wall_ms() -> u64 {
    sockowl_fleet::clock::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Whether a host session sends the versions after the stated head `has`
/// again at `now`, after the last resend `resent` (its head and time):
/// never within [`RESEND_MIN_GAP`]; then for another head, or
/// [`RESEND_EVERY`] after it for the same head.
fn resend_due(resent: Option<(u64, Instant)>, has: u64, now: Instant) -> bool {
    resent.is_none_or(|(h, t)| {
        let d = now.saturating_duration_since(t);
        d >= RESEND_MIN_GAP && (h != has || d >= RESEND_EVERY)
    })
}

/// A detail of at most [`MAX_DETAIL`] bytes.
fn short(d: RawStr) -> RawStr {
    let mut b = d.into_bytes();
    b.truncate(MAX_DETAIL);
    RawStr::from_bytes(b)
}

impl Hub {
    /// A hub with its Noise responder, the pinned genesis and its store.
    /// `damage` are the damaged entries the store found at open; each is a
    /// red problem. The confirmed table of the rate limiter is seeded from
    /// the stored addresses.
    pub fn new(
        responder: Responder,
        genesis: Genesis,
        store: HubStore,
        damage: &[Damage],
        settings: Settings,
        limits: Limits,
    ) -> Result<Hub, String> {
        settings.check().map_err(|e| e.to_string())?;
        limits.timing.validate()?;
        let (chain, chain_damage) = load_chain(&genesis, &store)?;
        let hub = chain.state().hub().ok_or("the manifest names no hub")?;
        if hub.noise.0 != *responder.public() {
            return Err("the Noise key is not the hub's key in the manifest".into());
        }
        let members = members_of(&chain);
        let genesis_file = genesis.to_file().map_err(|e| e.to_string())?;
        let now = Instant::now();
        for (k, a) in store.confirmed() {
            if members.contains_key(k) {
                responder.confirmed(*a, k, now);
            }
        }
        let mut state = State {
            sessions: MemberSessions::default(),
            close: HashMap::new(),
            hosts: HashMap::new(),
            problems: BTreeMap::new(),
            members: members
                .iter()
                .map(|(k, x)| (*k, Counters::new(x, now)))
                .collect(),
            total: TotalStatus::default(),
            closed: VecDeque::new(),
            clock_ahead: VecDeque::new(),
            member_clocks: HashMap::new(),
            writes: HashMap::new(),
            write_bytes: 0,
            writes_swept: None,
            bad_writes: HashMap::new(),
            forwarded: HashMap::new(),
            answers: HashMap::new(),
            answer_bytes: 0,
            beacons: HashMap::new(),
            beacon_gen: 0,
            timing: limits.timing,
        };
        flag_suspended(&mut state, &chain, now);
        let name_of = |k: &[u8; 32]| members.get(k).map(|x| x.name.clone());
        for d in damage {
            let subject = d.stream.as_ref().and_then(name_of);
            report(
                &mut state,
                ProblemKind::StoreDamaged,
                subject,
                RawStr::from(format!("{}: {}", d.partition, d.why).as_str()),
                None,
                now,
                now,
            );
        }
        if let Some(d) = &chain_damage {
            report(
                &mut state,
                ProblemKind::StoreDamaged,
                None,
                RawStr::from(d.as_str()),
                None,
                now,
                now,
            );
        }
        Ok(Hub {
            responder,
            settings,
            limits,
            genesis,
            genesis_file,
            seq: AtomicU64::new(chain.seq()),
            chain: Mutex::new((chain, chain_damage)),
            members: Mutex::new(Arc::new(members)),
            store: Mutex::new(store),
            state: Mutex::new(state),
            pending: Arc::default(),
            unix_pending: Arc::default(),
            started: now,
        })
    }

    /// The pinned genesis.
    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    /// The head of the verified chain.
    pub fn head(&self) -> ManifestHead {
        let c = lock(&self.chain);
        ManifestHead {
            seq: c.0.seq(),
            hash: c.0.head(),
        }
    }

    /// The hub addresses of the head.
    pub fn hub_addrs(&self) -> Vec<HubAddr> {
        lock(&self.chain)
            .0
            .state()
            .hub()
            .map(|h| h.addrs.clone())
            .unwrap_or_default()
    }

    /// The host and user members of the head.
    fn members(&self) -> Arc<HashMap<[u8; 32], Member>> {
        lock(&self.members).clone()
    }

    /// Makes the next version of a signed change (`change`, the signed
    /// map bytes, and the signatures of the controllers), checks it as a
    /// member does, stores it and makes it the head. The host sessions
    /// send it on; sessions of keys it removed or suspended end. Returns
    /// the new `seq`.
    ///
    /// The time of the version is the hub clock, but never before the time
    /// of the head (times only grow in the chain). A floor above the
    /// highest version this build knows for its type is refused here (not
    /// a chain rule): a floor cannot be lowered, so a wrong one would make
    /// the fleet read-only for that type for good.
    pub fn append_change(&self, change: Vec<u8>, sigs: Vec<SigV1>) -> Result<u64, String> {
        check_floor(&change)?;
        self.append(change, sigs)
    }

    /// [`Hub::append_change`] without the floor check (the change may come
    /// from a newer build).
    fn append(&self, change: Vec<u8>, sigs: Vec<SigV1>) -> Result<u64, String> {
        let mut c = lock(&self.chain);
        if let Some(d) = &c.1 {
            return Err(format!("the stored chain is damaged ({d}); no new version"));
        }
        let wall = wall_ms();
        let head_at = c.0.state().issued_at();
        let now = Instant::now();
        if head_at > wall.saturating_add(MAX_FUTURE_MS) {
            // Times only grow: a version now would carry the head's time,
            // which hosts do not apply yet.
            let e = format!(
                "the head's time is {} s ahead of the hub clock (it was ahead when the head was made, or it is behind now): no new manifest version",
                (head_at - wall) / 1000
            );
            report(
                &mut lock(&self.state),
                ProblemKind::HubClockBehind,
                None,
                RawStr::from(e.as_str()),
                None,
                now,
                now,
            );
            return Err(e);
        }
        {
            let mut st = lock(&self.state);
            if let Some(lead) = clock_lead(&st, wall, now)
                && lead > MAX_FUTURE_MS / 2
            {
                let e = format!(
                    "the hub clock is {} s ahead of most members: no new manifest version until it is right",
                    lead / 1000
                );
                report(
                    &mut st,
                    ProblemKind::ClockSkew,
                    None,
                    RawStr::from(e.as_str()),
                    None,
                    now,
                    now,
                );
                return Err(e);
            }
            st.problems.remove(&(None, ProblemKind::ClockSkew));
        }
        let at = wall.max(head_at);
        let ev = c.0.build(change, sigs, at).map_err(|e| e.to_string())?;
        let p = c.0.prepare(&ev).map_err(|e| e.to_string())?;
        let seq = p.seq();
        lock(&self.store)
            .put_manifest(&self.genesis.fingerprint(), seq, ev.raw())
            .map_err(|e| e.to_string())?;
        c.0.commit(p).map_err(|e| e.to_string())?;
        let members = members_of(&c.0);
        let now = Instant::now();
        {
            let mut st = lock(&self.state);
            for (k, m) in &members {
                st.members
                    .entry(*k)
                    .or_insert_with(|| Counters::new(m, now));
            }
            // A new head: every host with a known head is behind now,
            // until its next statement.
            for h in st.hosts.values_mut() {
                if h.state_counter.is_some() && h.behind_since.is_none() {
                    h.behind_since = Some(now);
                }
            }
            for name in flag_suspended(&mut st, &c.0, now) {
                eprintln!(
                    "sockowl-hub: manifest v{seq} suspends {}: its sessions end and it is refused until it is resumed",
                    name.as_str()
                );
            }
        }
        *lock(&self.members) = Arc::new(members);
        self.seq.store(seq, Ordering::SeqCst);
        Ok(seq)
    }

    /// The versions from `from` on, as one segment of at most
    /// [`MAX_SEGMENT_BYTES`] and [`MAX_SEGMENT`] versions, and the `seq` of
    /// its last version. None when the hub has nothing from `from` on. A
    /// stored version that can never fit (the chain does not allow one,
    /// so the store is damaged) is an error.
    fn segment(&self, from: u64) -> Result<Option<(Vec<u8>, u64)>, String> {
        let head = self.seq.load(Ordering::SeqCst);
        let fleet = self.genesis.fingerprint();
        let mut evs = Vec::new();
        let mut size = 0;
        let mut seq = from.max(1);
        while seq <= head && evs.len() < MAX_SEGMENT {
            let raw = lock(&self.store)
                .manifest(&fleet, seq)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("manifest v{seq} is not in the store"))?;
            if size + raw.len() + 16 > MAX_SEGMENT_BYTES {
                break;
            }
            size += raw.len() + 16;
            evs.push(raw);
            seq += 1;
        }
        if evs.is_empty() {
            if seq <= head {
                return Err(format!(
                    "stored manifest v{seq} is too large for a segment of {MAX_SEGMENT_BYTES} bytes"
                ));
            }
            return Ok(None);
        }
        let bytes = SegmentV1::encode(evs.iter().map(|e| &e[..])).map_err(|e| e.to_string())?;
        Ok(Some((bytes, seq - 1)))
    }

    /// Stores a checked state statement of host `name` (Noise key `key`)
    /// with `counter` at `now`; false when it is dropped: too soon after
    /// the last one, a counter not above the stored one, or a store error.
    /// The check, the store and the kept counter are one step under the
    /// store lock, so two sessions of one host (a relay rekey) cannot
    /// store a lower counter (S25-SEC-4). Lock order: store, then state.
    fn store_state(
        &self,
        key: &[u8; 32],
        name: &ActorId,
        counter: u64,
        bytes: &[u8],
        now: Instant,
    ) -> bool {
        let mut store = lock(&self.store);
        let cached = {
            let st = lock(&self.state);
            let h = st.hosts.get(name);
            if h.and_then(|h| h.state_at)
                .is_some_and(|t| now.saturating_duration_since(t) < STATE_MIN_GAP)
            {
                return false;
            }
            h.and_then(|h| h.state_counter)
        };
        let last = match cached {
            Some(n) => Some(n),
            None => match store.state(key) {
                Ok(raw) => raw.and_then(|r| state_counter(&r)),
                Err(e) => {
                    drop(store);
                    self.report_fleet_problem(ProblemKind::StoreDamaged, &e.to_string());
                    return false;
                }
            },
        };
        if last.is_some_and(|n| counter <= n) {
            return false;
        }
        if let Err(e) = store.put_state(key, bytes) {
            drop(store);
            self.report_fleet_problem(ProblemKind::StoreDamaged, &e.to_string());
            return false;
        }
        let mut st = lock(&self.state);
        let h = st.hosts.entry(name.clone()).or_default();
        h.state_counter = Some(counter);
        h.state_at = Some(now);
        true
    }

    /// Shows a red problem of the whole fleet that the caller found (for
    /// example a damaged manifest in the store).
    pub fn report_fleet_problem(&self, kind: ProblemKind, detail: &str) {
        let now = Instant::now();
        report(
            &mut lock(&self.state),
            kind,
            None,
            RawStr::from(detail),
            None,
            now,
            now,
        );
    }

    /// Forgets the stored timestamp of the member `name` and clears its
    /// damage problem.
    pub fn reset_timestamp(&self, name: &str) -> Result<(), String> {
        let key = self
            .members()
            .iter()
            .find(|(_, m)| m.name.as_str() == name)
            .map(|(k, _)| *k)
            .ok_or_else(|| format!("no host or user member {name:?}"))?;
        lock(&self.store).reset(&key).map_err(|e| e.to_string())?;
        let id = ActorId::new(name).map_err(|e| e.to_string())?;
        lock(&self.state)
            .problems
            .retain(|(s, k), _| !(*k == ProblemKind::StoreDamaged && s.as_ref() == Some(&id)));
        eprintln!("sockowl-hub: the stored timestamp of {name} was reset");
        Ok(())
    }

    /// Takes a pending slot for a TCP connection from `src`, or None if
    /// a cap is full. An unknown source may not take the reserved slots
    /// and counts against the cap of its network.
    fn admit(&self, src: IpAddr, now: Instant) -> Option<PendingSlot> {
        let key = source_key(src);
        let confirmed = self.responder.is_confirmed_source(src, now);
        let net = (!confirmed).then(|| net_key(src));
        let l = &self.limits;
        let mut t = lock(&self.pending);
        let n = t.per.get(&key).copied().unwrap_or(0);
        let total_cap = if confirmed {
            l.pending_total
        } else {
            l.pending_total.saturating_sub(l.pending_reserved)
        };
        let net_full =
            net.is_some_and(|k| t.nets.get(&k).copied().unwrap_or(0) >= l.pending_per_net);
        if t.total >= total_cap || n >= l.pending_per_source || net_full {
            t.refused = t.refused.saturating_add(1);
            return None;
        }
        t.total += 1;
        t.per.insert(key, n + 1);
        if let Some(k) = net {
            *t.nets.entry(k).or_insert(0) += 1;
        }
        Some(PendingSlot {
            table: self.pending.clone(),
            key,
            net,
            held: true,
        })
    }

    /// Takes a pending slot of the unix socket for the peer `uid`. A uid
    /// that is not in the confirmed table may not take the reserved
    /// slots.
    fn admit_unix(&self, uid: u32, now: Instant) -> Option<PendingSlot> {
        let key = unix_source(uid);
        let l = &self.limits;
        let total_cap = if self.responder.is_confirmed_source(key, now) {
            l.unix_pending_total
        } else {
            l.unix_pending_total.saturating_sub(l.unix_pending_reserved)
        };
        let mut t = lock(&self.unix_pending);
        let n = t.per.get(&key).copied().unwrap_or(0);
        if t.total >= total_cap || n >= l.unix_pending_per_uid {
            t.refused = t.refused.saturating_add(1);
            return None;
        }
        t.total += 1;
        t.per.insert(key, n + 1);
        Some(PendingSlot {
            table: self.unix_pending.clone(),
            key,
            net: None,
            held: true,
        })
    }

    /// The metrics and the active problems.
    pub fn status(&self, now: Instant) -> StatusV1 {
        let (pending, pending_refused) = {
            let t = lock(&self.pending);
            let u = lock(&self.unix_pending);
            (
                (t.total + u.total) as u64,
                t.refused.saturating_add(u.refused),
            )
        };
        let (store_bytes, proposals) = {
            let s = lock(&self.store);
            (
                s.disk_space(),
                s.proposals().map(|p| p.len() as u64).unwrap_or(0),
            )
        };
        let mut st = lock(&self.state);
        sweep_writes(&mut st, now, false);
        let problems = active_problems(&mut st, now)
            .into_iter()
            .map(|p| ProblemStatus {
                kind: format!("{:?}", p.kind),
                severity: format!("{:?}", p.severity),
                subject: p.subject.map(|s| s.as_str().to_owned()),
                age_s: p.age_ms / 1000,
                detail: p.detail.shown(),
            })
            .collect();
        let mut members: Vec<MemberStatus> = st
            .members
            .values_mut()
            .map(|c| {
                let mut m = c.status.clone();
                m.bytes_per_second = c.rate.per_second(now);
                m
            })
            .collect();
        let secs = |t: Instant| now.saturating_duration_since(t).as_secs();
        for m in &mut members {
            let Ok(name) = ActorId::new(&m.name) else {
                continue;
            };
            let host = st.hosts.get(&name);
            m.last_beacon_s = if m.kind == "host" {
                host.and_then(|h| h.beacon_passed).map(secs)
            } else {
                st.beacons.get(&name).map(|b| secs(b.at))
            };
            m.head_lag_s = host.and_then(|h| h.behind_since).map(secs);
        }
        members.sort_by(|a, b| a.name.cmp(&b.name));
        let mut total = st.total.clone();
        total.sessions_open = members.iter().map(|m| m.sessions).sum();
        total.rate_refused = self.responder.rate_refused();
        total.busy_refused = self.responder.busy_refused();
        total.pending = pending;
        total.pending_refused = pending_refused;
        total.store_bytes = store_bytes;
        total.proposals_pending = proposals;
        StatusV1 {
            fleet: self.genesis.fingerprint().to_string(),
            uptime_s: now.saturating_duration_since(self.started).as_secs(),
            total,
            members,
            problems,
            closed: st.closed.iter().cloned().collect(),
        }
    }

    /// Accepts TCP connections until the listener fails.
    pub fn serve_tcp(self: &Arc<Hub>, listener: TcpListener) {
        for c in listener.incoming() {
            let s = match c {
                Ok(s) => s,
                Err(e) => {
                    // Out of file descriptors or a reset before accept:
                    // wait a little, so the loop does not spin.
                    if e.kind() != ErrorKind::ConnectionAborted {
                        std::thread::sleep(POLL);
                    }
                    continue;
                }
            };
            let Ok(src) = s.peer_addr().map(|a| a.ip()) else {
                continue;
            };
            self.start_tcp(s, src);
        }
    }

    /// Accepts connections of local UIs on a unix socket. Each peer uid
    /// has its own pending cap and, as [`unix_source`], its own source for
    /// the rate limits.
    pub fn serve_unix(self: &Arc<Hub>, listener: UnixListener) {
        for c in listener.incoming() {
            match c {
                Ok(s) => self.start_unix(s),
                Err(_) => std::thread::sleep(POLL),
            }
        }
    }

    fn start_tcp(self: &Arc<Hub>, s: TcpStream, src: IpAddr) {
        let slot = if is_unix_range(src) {
            None
        } else {
            self.admit(src, Instant::now())
        };
        match slot {
            Some(slot) => self.start_connection(Conn::Tcp(s), src, slot),
            None => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }

    fn start_unix(self: &Arc<Hub>, s: UnixStream) {
        let Ok(cred) = rustix::net::sockopt::socket_peercred(&s) else {
            let _ = s.shutdown(Shutdown::Both);
            return;
        };
        let uid = cred.uid.as_raw();
        match self.admit_unix(uid, Instant::now()) {
            Some(slot) => self.start_connection(Conn::Unix(s), unix_source(uid), slot),
            None => {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }

    fn start_connection(self: &Arc<Hub>, c: Conn, src: IpAddr, slot: PendingSlot) {
        let accepted = Instant::now();
        let hub = self.clone();
        let started = std::thread::Builder::new()
            .name("hub-conn".into())
            .spawn(move || hub.connection(c, src, slot, accepted));
        if let Err(e) = started {
            // The connection and its slot were moved into the closure and
            // are dropped with it.
            eprintln!("sockowl-hub: cannot start a connection thread: {e}");
        }
    }

    fn connection(
        self: Arc<Hub>,
        mut c: Conn,
        src: IpAddr,
        mut slot: PendingSlot,
        accepted: Instant,
    ) {
        let r = c.setup().map_err(|e| e.to_string());
        let r = r.and_then(|()| self.handshake(&mut c, src, accepted));
        let (key, member, channel, spare) = match r {
            Ok(x) => x,
            Err(why) => {
                // Counted before the close, so the count is there when
                // the peer sees the close.
                {
                    let mut st = lock(&self.state);
                    let n = st.total.refused.entry(why).or_insert(0);
                    *n = n.saturating_add(1);
                }
                c.shutdown();
                return;
            }
        };
        let mut sess = Sess {
            hub: &self,
            conn: c,
            src,
            key,
            member,
            channel,
            reader: StreamReader::transport(),
            spare,
            id: None,
            close: Arc::new(AtomicBool::new(false)),
            slot: Some(&mut slot),
            writes_in: VecDeque::new(),
            beacon_in: None,
            state_in: None,
        };
        let end = sess.run();
        // Ended before the close, so the peer that sees the close also
        // sees the counters and the problem.
        let (key, member, id) = (sess.key, sess.member.clone(), sess.id);
        self.ended(&key, &member, id, &end);
        sess.conn.shutdown();
    }

    /// Reads message 1, checks it and the member, stores the timestamp and
    /// sends message 2. The error is the reason for the metrics.
    fn handshake(
        &self,
        c: &mut Conn,
        src: IpAddr,
        accepted: Instant,
    ) -> Result<([u8; 32], Member, Channel, Vec<u8>), String> {
        let mut reader = StreamReader::initiation(accepted);
        let mut spare = Vec::new();
        let m1 = loop {
            match next_message(c, &mut reader, &mut spare) {
                Ok(Some(m)) => break m,
                Ok(None) => continue,
                Err(e) => return Err(format!("before message 1: {}", e.text())),
            }
        };
        let now = Instant::now();
        let incoming = {
            let store = lock(&self.store);
            self.responder
                .read_initiation(&m1, src, now, Tai64N::now(), &*store)
        };
        let incoming = match incoming {
            Ok(i) => i,
            Err(e) => {
                if let HandshakeError::ClockAhead(peer) = &e {
                    self.clock_ahead(peer, src, now);
                }
                return Err(handshake_reason(&e));
            }
        };
        let peer = *incoming.peer();
        let members = self.members();
        let accepted = {
            let mut store = lock(&self.store);
            let damaged = store.is_damaged(&peer);
            incoming.accept(&mut *store, Instant::now(), |k| {
                members.contains_key(k) && !damaged
            })
        };
        let (m2, session) = match accepted {
            Ok(x) => x,
            Err(e) => {
                if let Some(c) = lock(&self.state).members.get_mut(&peer) {
                    c.status.refused = c.status.refused.saturating_add(1);
                }
                return Err(handshake_reason(&e));
            }
        };
        let member = members.get(&peer).cloned().ok_or("member gone")?;
        let msg = frame::prefixed(&m2).map_err(|e| e.to_string())?;
        c.write_all(&msg)
            .map_err(|e| format!("write message 2: {e}"))?;
        let channel = Channel::new(session, self.settings.clone(), Instant::now())
            .map_err(|e| e.to_string())?;
        if let Some(x) = lock(&self.state).members.get_mut(&peer) {
            x.status.handshakes = x.status.handshakes.saturating_add(1);
        }
        let mut st = lock(&self.state);
        st.total.handshakes = st.total.handshakes.saturating_add(1);
        Ok((peer, member, channel, spare))
    }

    /// A message 1 of `peer` refused with `ClockAhead` from `src`: many
    /// members in a short time show the red problem "hub clock behind".
    /// Each member key counts once, from any number of addresses; a key
    /// that is not a member does not count.
    fn clock_ahead(&self, peer: &[u8; 32], src: IpAddr, now: Instant) {
        if !self.members().contains_key(peer) {
            return;
        }
        let mut st = lock(&self.state);
        st.clock_ahead
            .retain(|(t, k)| now.saturating_duration_since(*t) < CLOCK_WINDOW && k != peer);
        st.clock_ahead.push_back((now, *peer));
        // At most one entry per member key.
        if st.clock_ahead.len() >= CLOCK_AHEAD_MEMBERS {
            let n = st.clock_ahead.len();
            report(
                &mut st,
                ProblemKind::HubClockBehind,
                None,
                RawStr::from(
                    format!(
                        "{n} members refused with a clock ahead of the hub, the last from {}",
                        source_key(src)
                    )
                    .as_str(),
                ),
                Some(HUB_PROBLEM_HOLD),
                now,
                now,
            );
        }
    }

    /// The session of `key` is confirmed: tell the rate limiter, store the
    /// address, add it to the member sessions (and close the one it
    /// evicts).
    fn confirmed(
        &self,
        key: &[u8; 32],
        member: &Member,
        src: IpAddr,
        close: Arc<AtomicBool>,
    ) -> SessionId {
        let now = Instant::now();
        self.responder.confirmed(src, key, now);
        if let Err(e) = lock(&self.store).put_confirmed(key, src) {
            eprintln!("sockowl-hub: store: {e}");
        }
        let mut st = lock(&self.state);
        let (id, evicted) = st.sessions.add(key);
        st.close.insert(id, close);
        st.total.sessions_total = st.total.sessions_total.saturating_add(1);
        if let Some(c) = st.members.get_mut(key) {
            c.status.sessions = c.status.sessions.saturating_add(1);
            c.status.sessions_total = c.status.sessions_total.saturating_add(1);
        }
        if member.kind == MemberKind::Host {
            let h = st.hosts.entry(member.name.clone()).or_default();
            h.open = h.open.saturating_add(1);
            h.online_since.get_or_insert(now);
        }
        if let Some(old) = evicted {
            if let Some(f) = st.close.remove(&old) {
                f.store(true, Ordering::Relaxed);
            }
            let mut many = None;
            if let Some(c) = st.members.get_mut(key) {
                c.status.evictions = c.status.evictions.saturating_add(1);
                c.evicted_at
                    .retain(|t| now.saturating_duration_since(*t) < EVICTION_WINDOW);
                c.evicted_at.push_back(now);
                while c.evicted_at.len() > EVICTIONS_SUSPICIOUS {
                    c.evicted_at.pop_front();
                }
                if c.evicted_at.len() >= EVICTIONS_SUSPICIOUS {
                    many = Some(c.evicted_at.len());
                }
            }
            if let Some(n) = many {
                report(
                    &mut st,
                    ProblemKind::KeyInTwoSessions,
                    Some(member.name.clone()),
                    RawStr::from(
                        format!("{n} sessions of this key closed by newer ones within 10 minutes; the key is probably used on two machines").as_str(),
                    ),
                    Some(HUB_PROBLEM_HOLD),
                    now,
                    now,
                );
            }
        }
        id
    }

    fn ended(&self, key: &[u8; 32], member: &Member, id: Option<SessionId>, end: &End) {
        let now = Instant::now();
        let mut st = lock(&self.state);
        let why = format!("{}: {}", member.name.as_str(), end.text());
        st.closed.push_back(why);
        while st.closed.len() > CLOSED_KEPT {
            st.closed.pop_front();
        }
        if let Some(id) = id {
            st.sessions.remove(key, id);
            st.close.remove(&id);
            if let Some(q) = st.answers.remove(&id) {
                let bytes: usize = q.iter().map(|a| a.bytes.len()).sum();
                st.answer_bytes = st.answer_bytes.saturating_sub(bytes);
                st.total.dropped = st.total.dropped.saturating_add(q.len() as u64);
            }
            if let Some(c) = st.members.get_mut(key) {
                c.status.sessions = c.status.sessions.saturating_sub(1);
            }
            if member.kind == MemberKind::Host
                && let Some(h) = st.hosts.get_mut(&member.name)
            {
                h.open = h.open.saturating_sub(1);
                h.last_end = Some(now);
                if h.open == 0 {
                    h.online_since = None;
                }
            }
        }
        if let End::Bad(why) = end {
            st.total.bad_messages = st.total.bad_messages.saturating_add(1);
            if let Some(c) = st.members.get_mut(key) {
                c.status.bad_messages = c.status.bad_messages.saturating_add(1);
            }
            report(
                &mut st,
                ProblemKind::BadMessage,
                Some(member.name.clone()),
                RawStr::from(why.as_str()),
                Some(HUB_PROBLEM_HOLD),
                now,
                now,
            );
        }
    }
}

/// The chain of the pinned genesis with the versions of the store, in
/// order up to the first that is missing. A stored version that cannot be
/// read or does not check stops the chain there; it is the second value,
/// and the hub appends nothing until it is repaired (it would write over
/// it).
fn load_chain(genesis: &Genesis, store: &HubStore) -> Result<(Chain, Option<String>), String> {
    let mut chain = Chain::new(genesis.clone()).map_err(|e| e.to_string())?;
    let fleet = genesis.fingerprint();
    loop {
        let seq = chain.seq() + 1;
        let raw = match store.manifest(&fleet, seq) {
            Ok(Some(raw)) => raw,
            Ok(None) => return Ok((chain, None)),
            Err(e) if e.is_damage() => {
                return Ok((chain, Some(format!("stored manifest v{seq}: {e}"))));
            }
            Err(e) => return Err(e.to_string()),
        };
        let r = Event::decode(raw.to_vec())
            .map_err(|e| e.to_string())
            .and_then(|ev| chain.apply(&ev).map_err(|e| e.to_string()));
        if let Err(e) = r {
            return Ok((chain, Some(format!("stored manifest v{seq}: {e}"))));
        }
    }
}

/// How far the hub clock (`wall`) is ahead of the median clock of the
/// members, from their last hellos; None before any hello. A clock
/// behind a member's counts as 0.
fn clock_lead(st: &State, wall: u64, now: Instant) -> Option<u64> {
    let mut leads: Vec<u64> = st
        .member_clocks
        .values()
        .map(|(ms, at)| {
            let since =
                u64::try_from(now.saturating_duration_since(*at).as_millis()).unwrap_or(u64::MAX);
            wall.saturating_sub(ms.saturating_add(since))
        })
        .collect();
    if leads.is_empty() {
        return None;
    }
    leads.sort_unstable();
    Some(leads[leads.len() / 2])
}

/// Refuses a change that raises a floor above the highest version this
/// build knows for the type, or for a type it does not know.
fn check_floor(change: &[u8]) -> Result<(), String> {
    let c: cbor::Signed<ChangeV1> =
        cbor::Signed::decode(change.to_vec()).map_err(|e| e.to_string())?;
    for item in &c.value().diff {
        let Some(Ok(Diff::FloorRaised(f))) = item.decode() else {
            continue;
        };
        for (t, v) in &f.floor {
            let highest = SUPPORTED
                .iter()
                .find(|s| s.name == t.as_str())
                .map(|s| s.highest);
            match highest {
                Some(h) if *v <= h => {}
                Some(h) => {
                    return Err(format!(
                        "floor v{v} of {} is above v{h}, the highest this build knows",
                        t.as_str()
                    ));
                }
                None => {
                    return Err(format!(
                        "floor of {}: a type this build does not know",
                        t.as_str()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Shows each suspended host and user member of the head: listed with
/// the membership `suspended` and a red `MembershipExpired` problem (no
/// access until it is resumed). A member that is active again loses both.
/// Returns the members newly suspended.
fn flag_suspended(st: &mut State, chain: &Chain, now: Instant) -> Vec<ActorId> {
    let mut new = Vec::new();
    for e in chain.state().members() {
        let x = e.member();
        if !matches!(x.kind, MemberKind::Host | MemberKind::User) || e.is_removed() {
            continue;
        }
        let suspended = e.word().membership() == Membership::Suspended;
        let c = st.members.entry(x.noise.0).or_insert_with(|| {
            Counters::new(
                &Member {
                    name: x.name.clone(),
                    kind: x.kind,
                },
                now,
            )
        });
        let was = c.status.membership == "suspended";
        c.status.membership = if suspended { "suspended" } else { "active" }.into();
        let key = (Some(x.name.clone()), ProblemKind::MembershipExpired);
        if suspended {
            if !was {
                new.push(x.name.clone());
            }
            if !st.problems.contains_key(&key) {
                report(
                    st,
                    ProblemKind::MembershipExpired,
                    key.0,
                    RawStr::from("suspended by the manifest: no access until it is resumed"),
                    None,
                    now,
                    now,
                );
            }
        } else {
            st.problems.remove(&key);
        }
    }
    new
}

/// The active host and user members of the head (not invited, suspended
/// or removed), by Noise key.
fn members_of(chain: &Chain) -> HashMap<[u8; 32], Member> {
    chain
        .state()
        .members()
        // TODO(S30): Expiring members keep their access in the renewal
        // window (SIGN_STATES = ACTIVE | EXPIRING); S30, which makes
        // members expire, must accept Membership::Expiring here too.
        .filter(|e| e.word().membership() == Membership::Active)
        .map(|e| e.member())
        .filter(|x| matches!(x.kind, MemberKind::Host | MemberKind::User))
        .map(|x| {
            (
                x.noise.0,
                Member {
                    name: x.name.clone(),
                    kind: x.kind,
                },
            )
        })
        .collect()
}

impl Counters {
    fn new(x: &Member, now: Instant) -> Counters {
        Counters {
            status: MemberStatus {
                name: x.name.as_str().into(),
                kind: match x.kind {
                    MemberKind::Host => "host".into(),
                    _ => "user".into(),
                },
                ..MemberStatus::default()
            },
            rate: Rate::new(now),
            evicted_at: VecDeque::new(),
        }
    }
}

/// The metric name of a refused handshake.
fn handshake_reason(e: &HandshakeError) -> String {
    match e {
        HandshakeError::Store(_) => "timestamp store".into(),
        e => e.to_string(),
    }
}

/// The counter of a stored state statement (stored only after its
/// check).
fn state_counter(raw: &[u8]) -> Option<u64> {
    let s: SignedStatementV1 = cbor::from_slice(raw).ok()?;
    let st: StateV1 = cbor::from_slice(&s.body.0).ok()?;
    Some(st.counter)
}

/// Records a problem the hub found. `since` is when it started; `now`
/// when it was seen.
fn report(
    st: &mut State,
    kind: ProblemKind,
    subject: Option<ActorId>,
    detail: RawStr,
    hold: Option<Duration>,
    since: Instant,
    now: Instant,
) {
    put_problem(st, (subject, kind), detail, hold, since, now, true);
}

/// Records a problem a host reported, unless the hub has the same problem
/// about it: a host may not change or shorten what the hub shows.
fn report_host(st: &mut State, p: ProblemV1, since: Instant, now: Instant) {
    let key = (p.subject, p.kind);
    if st.problems.get(&key).is_some_and(|a| a.from_hub) {
        return;
    }
    put_problem(
        st,
        key,
        p.detail,
        Some(HOST_PROBLEM_HOLD),
        since,
        now,
        false,
    );
}

fn put_problem(
    st: &mut State,
    key: ProblemKey,
    detail: RawStr,
    hold: Option<Duration>,
    since: Instant,
    now: Instant,
    from_hub: bool,
) {
    let detail = short(detail);
    let kind = key.1;
    st.problems
        .entry(key)
        .and_modify(|a| {
            a.last = now;
            a.detail = detail.clone();
            a.hold = hold;
            a.from_hub = from_hub;
        })
        .or_insert(Active {
            severity_kind: kind,
            detail,
            since,
            last: now,
            hold,
            from_hub,
        });
}

/// The active problems at `now`, oldest first; expired ones are dropped.
/// Hosts with no session for [`OFFLINE_AFTER`] are shown offline.
fn active_problems(st: &mut State, now: Instant) -> Vec<ProblemV1> {
    st.problems.retain(|_, a| {
        a.hold
            .is_none_or(|h| now.saturating_duration_since(a.last) <= h)
    });
    let mut out: Vec<(Instant, ProblemV1)> = st
        .problems
        .iter()
        .map(|((subject, _), a)| {
            let age = now.saturating_duration_since(a.since).as_millis();
            (
                a.since,
                ProblemV1::new(
                    a.severity_kind,
                    subject.clone(),
                    u64::try_from(age).unwrap_or(u64::MAX),
                    a.detail.clone(),
                ),
            )
        })
        .collect();
    let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    for (name, h) in &st.hosts {
        if h.open > 0
            && let Some(t) = h.behind_since
            && now.saturating_duration_since(t) >= st.timing.head_lag_limit
        {
            let lag = now.saturating_duration_since(t);
            out.push((
                t,
                ProblemV1::new(
                    ProblemKind::HeadLag,
                    Some(name.clone()),
                    ms(lag),
                    RawStr::from(
                        format!(
                            "manifest head behind the hub's for {} min",
                            lag.as_secs() / 60
                        )
                        .as_str(),
                    ),
                ),
            ));
        }
        if h.open > 0
            && let Some(t) = h.online_since
            && now.saturating_duration_since(t) >= st.timing.beacon_window
            && h.beacon_passed
                .is_none_or(|b| now.saturating_duration_since(b) >= st.timing.beacon_window)
        {
            let since = h.beacon_passed.unwrap_or(t).max(t);
            out.push((
                since,
                ProblemV1::new(
                    ProblemKind::NoHeadBeacon,
                    Some(name.clone()),
                    ms(now.saturating_duration_since(since)),
                    RawStr::from(format!("no head beacon of a controller passed to it for {} s: it refuses every write", st.timing.beacon_window.as_secs()).as_str()),
                ),
            ));
        }
        if h.open == 0
            && let Some(t) = h.last_end
            && now.saturating_duration_since(t) >= OFFLINE_AFTER
        {
            let age =
                u64::try_from(now.saturating_duration_since(t).as_millis()).unwrap_or(u64::MAX);
            out.push((
                t,
                ProblemV1::new(
                    ProblemKind::Offline,
                    Some(name.clone()),
                    age,
                    RawStr::default(),
                ),
            ));
        }
    }
    out.sort_by_key(|(t, _)| *t);
    out.into_iter().map(|(_, p)| p).collect()
}

/// A connection: TCP or a local unix socket.
enum Conn {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Conn {
    fn setup(&self) -> io::Result<()> {
        match self {
            Conn::Tcp(s) => {
                s.set_nodelay(true)?;
                s.set_read_timeout(Some(POLL))?;
                s.set_write_timeout(Some(WRITE_TIMEOUT))
            }
            Conn::Unix(s) => {
                s.set_read_timeout(Some(POLL))?;
                s.set_write_timeout(Some(WRITE_TIMEOUT))
            }
        }
    }

    fn shutdown(&self) {
        let _ = match self {
            Conn::Tcp(s) => s.shutdown(Shutdown::Both),
            Conn::Unix(s) => s.shutdown(Shutdown::Both),
        };
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.read(buf),
            Conn::Unix(s) => s.read(buf),
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Conn::Tcp(s) => s.write_all(buf),
            Conn::Unix(s) => s.write_all(buf),
        }
    }
}

/// The next message of the stream, or None when no byte came within the
/// read timeout. `spare` keeps the bytes after a message; it never holds
/// more than one read.
fn next_message(
    c: &mut Conn,
    r: &mut StreamReader,
    spare: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, End> {
    if !spare.is_empty() {
        let (n, m) = r.feed(spare, Instant::now()).map_err(frame_end)?;
        spare.drain(..n);
        if m.is_some() {
            return Ok(m);
        }
    }
    let mut buf = [0u8; READ_CHUNK];
    match c.read(&mut buf) {
        Ok(0) => Err(End::Normal("the peer closed the connection".into())),
        Ok(n) => {
            let (used, m) = r.feed(&buf[..n], Instant::now()).map_err(frame_end)?;
            spare.extend_from_slice(&buf[used..n]);
            Ok(m)
        }
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
            ) =>
        {
            r.check(Instant::now()).map_err(frame_end)?;
            Ok(None)
        }
        Err(e) => Err(End::Normal(format!("read: {e}"))),
    }
}

/// What a UI gets of one host.
struct Subscription {
    encoder: Encoder,
    sent: u64,
    /// The `state_gen` of the host's last statement sent.
    state_sent: u64,
    /// It did not fit in the last update: it goes first in the next.
    deferred: bool,
}

/// One confirmed or unconfirmed session.
struct Sess<'a> {
    hub: &'a Hub,
    conn: Conn,
    src: IpAddr,
    key: [u8; 32],
    member: Member,
    channel: Channel,
    reader: StreamReader,
    spare: Vec<u8>,
    id: Option<SessionId>,
    close: Arc<AtomicBool>,
    slot: Option<&'a mut PendingSlot>,
    /// When the writes of the last second came from this UI session.
    writes_in: VecDeque<Instant>,
    /// When the last beacon of this UI session was taken for a check.
    beacon_in: Option<Instant>,
    /// When the last state statement of this host session was taken for a
    /// check.
    state_in: Option<Instant>,
}

impl Sess<'_> {
    fn run(&mut self) -> End {
        match self.member.kind {
            MemberKind::Host => self.host(),
            _ => self.ui(),
        }
    }

    /// Writes what the channel sends now.
    fn flush(&mut self, now: Instant) -> Result<(), End> {
        for w in self.channel.poll_send(now).map_err(frame_end)? {
            self.conn
                .write_all(&w)
                .map_err(|e| End::Normal(format!("write: {e}")))?;
        }
        Ok(())
    }

    /// The next complete update from the peer, or None. Confirms the
    /// session on the first transport message.
    fn receive(&mut self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, End> {
        let Some(m) = next_message(&mut self.conn, &mut self.reader, &mut self.spare)? else {
            return Ok(None);
        };
        let now = Instant::now();
        let len = m.len() as u64 + frame::LEN_PREFIX as u64;
        let u = self.channel.receive(&m, now).map_err(frame_end)?;
        if self.id.is_none() && self.channel.session().is_confirmed() {
            if let Some(s) = self.slot.take() {
                s.release();
            }
            self.id =
                Some(
                    self.hub
                        .confirmed(&self.key, &self.member, self.src, self.close.clone()),
                );
        }
        if let Some(c) = lock(&self.hub.state).members.get_mut(&self.key) {
            c.status.bytes = c.status.bytes.saturating_add(len);
            c.rate.add(len, now);
        }
        Ok(u)
    }

    fn evicted(&self) -> Result<(), End> {
        if self.close.load(Ordering::Relaxed) {
            Err(End::Normal("a newer session of the same key".into()))
        } else {
            Ok(())
        }
    }

    /// Reads the peer's hello from the first update and queues the hub's.
    fn hello(
        &mut self,
        update: &[u8],
        required: &[&'static str],
    ) -> Result<(HelloV1, hello::Negotiated, Vec<NetEnvelopeV1>), End> {
        let envs = net::read_update(update).map_err(|e| End::Bad(e.to_string()))?;
        let mut it = envs.into_iter();
        let first = it.next().ok_or(End::Bad("empty update".into()))?;
        let peer = HelloV1::from_envelope(&first, HelloV1::VERSION)
            .map_err(|e| End::Bad(format!("the first envelope is no hello: {e}")))?;
        let hash = *self.channel.session().handshake_hash();
        let n = hello::negotiate(&SUPPORTED, required, &peer, &hash)
            .map_err(|e| End::Bad(e.to_string()))?;
        let own =
            HelloV1::new(&SUPPORTED, &hash, Some(self.hub.head()), wall_ms()).map_err(End::Bad)?;
        let outdated = lock(&self.hub.chain)
            .0
            .state()
            .outdated(peer.versions.iter().map(|(t, v)| (t.as_str(), *v)));
        let env = own
            .to_envelope(HelloV1::VERSION)
            .map_err(|e| End::Bad(e.to_string()))?;
        self.queue(&[env])?;
        let now = Instant::now();
        let mut st = lock(&self.hub.state);
        st.total.hellos = st.total.hellos.saturating_add(1);
        st.member_clocks.insert(self.key, (peer.clock_ms, now));
        let skew = peer.skew_ms(wall_ms());
        let subject = Some(self.member.name.clone());
        if skew > MAX_CLOCK_SKEW_MS {
            report(
                &mut st,
                ProblemKind::ClockSkew,
                subject.clone(),
                RawStr::from(format!("clock differs from the hub by {} s", skew / 1000).as_str()),
                None,
                now,
                now,
            );
        } else {
            st.problems
                .remove(&(subject.clone(), ProblemKind::ClockSkew));
        }
        if outdated.is_empty() {
            st.problems.remove(&(subject, ProblemKind::ProtocolTooOld));
        } else {
            let list: Vec<String> = outdated
                .iter()
                .map(|(t, floor, have)| format!("{} v{have} (floor v{floor})", t.as_str()))
                .collect();
            report(
                &mut st,
                ProblemKind::ProtocolTooOld,
                subject,
                RawStr::from(format!("outdated, read-only for: {}", list.join(", ")).as_str()),
                None,
                now,
                now,
            );
        }
        Ok((peer, n, it.collect()))
    }

    fn queue(&mut self, envs: &[NetEnvelopeV1]) -> Result<(), End> {
        // The peer reads too slowly: it gets this later or asks again.
        self.try_queue(envs).map(|_| ())
    }

    /// Queues `envs`; false when the send queue is full (nothing queued).
    fn try_queue(&mut self, envs: &[NetEnvelopeV1]) -> Result<bool, End> {
        let u = net::write_update(envs).map_err(|e| End::Bad(e.to_string()))?;
        match self.channel.queue(&u) {
            Ok(()) => Ok(true),
            Err(FrameError::QueueFull) => Ok(false),
            Err(e) => Err(frame_end(e)),
        }
    }

    fn host(&mut self) -> End {
        match self.host_inner() {
            Ok(()) => End::Normal("ended".into()),
            Err(e) => e,
        }
    }

    fn host_inner(&mut self) -> Result<(), End> {
        let mut version = None;
        // The versions this relay has or was sent, whether it still needs
        // the genesis file, and when the last segment was tried.
        let mut sent: Option<u64> = None;
        let mut genesis_owed = false;
        let mut last_segment: Option<Instant> = None;
        // Checked at once: the key may have left during the handshake.
        let mut seen = u64::MAX;
        self.still_member(&mut seen)?;
        let mut budget = UpdateBudget::new(Instant::now());
        let mut decoder = Decoder::new();
        let mut asked_full = false;
        let mut hello_by = None;
        let mut tick_start = Instant::now();
        let mut applied = 0u32;
        // When the writes of the last second went to the relay.
        let mut writes_sent: VecDeque<Instant> = VecDeque::new();
        // The `seq_no` of the last beacon sent.
        let mut beacons_sent = 0u64;
        // The stated head the versions were last sent again for, and when.
        let mut resent: Option<(u64, Instant)> = None;
        loop {
            self.evicted()?;
            let now = Instant::now();
            if now.saturating_duration_since(tick_start) >= self.hub.settings.tick {
                tick_start = now;
                applied = 0;
            }
            if applied >= self.hub.limits.updates_per_tick {
                // Enough work for this tick: the rest waits in the socket.
                self.channel.check(now).map_err(frame_end)?;
                self.flush(now)?;
                std::thread::sleep(POLL);
                continue;
            }
            if let Some(u) = self.receive()? {
                let rest = if version.is_none() {
                    let (peer, n, rest) = self.hello(&u, &HOST_SESSION)?;
                    version = n.version(HostToHubV1::TYPE);
                    let has = self.host_head(peer.head);
                    genesis_owed = has.is_none();
                    sent = Some(has.unwrap_or(0));
                    rest
                } else {
                    net::read_update(&u).map_err(|e| End::Bad(e.to_string()))?
                };
                if !rest.is_empty() {
                    let v = version.ok_or(End::Bad("no version".into()))?;
                    let msgs = net::host_to_hub(&rest, v, &mut budget, Instant::now())
                        .map_err(|e| End::Bad(e.to_string()))?;
                    for m in msgs {
                        if matches!(m, HostToHubV1::Update(_)) {
                            applied += 1;
                        }
                        // The host's head is behind: the versions after
                        // it go again, for the same head at most every
                        // RESEND_EVERY (S25-SEC-5).
                        if let Some(has) = self.host_message(m, &mut decoder, &mut asked_full)?
                            && let Some(s) = &mut sent
                            && has < *s
                            && resend_due(resent, has, Instant::now())
                        {
                            *s = has;
                            resent = Some((has, Instant::now()));
                        }
                    }
                }
            }
            let now = Instant::now();
            if self.id.is_some() && version.is_none() {
                let start = *hello_by.get_or_insert(now);
                if now.saturating_duration_since(start) > HELLO_TIMEOUT {
                    return Err(End::Bad("no hello in time".into()));
                }
            }
            self.still_member(&mut seen)?;
            // No store read or encoding while the send queue has no room
            // for the result: a peer that does not read costs nothing.
            let room = self
                .hub
                .settings
                .max_queued
                .saturating_sub(self.channel.queued());
            if genesis_owed && room >= self.hub.genesis_file.len() + UPDATE_ROOM {
                let m = HubToHostV1::Manifest(cbor::Bytes(self.hub.genesis_file.clone()))
                    .to_envelope(HubToHostV1::VERSION)
                    .map_err(|e| End::Bad(e.to_string()))?;
                genesis_owed = !self.try_queue(&[m])?;
            }
            if !genesis_owed
                && room >= MAX_SEGMENT_BYTES + UPDATE_ROOM
                && let Some(s) = &mut sent
                && last_segment.is_none_or(|t| now.saturating_duration_since(t) >= SEGMENT_EVERY)
            {
                let seg = self.hub.segment(*s + 1).map_err(|e| {
                    self.hub.report_fleet_problem(ProblemKind::StoreDamaged, &e);
                    End::Normal(e)
                })?;
                if let Some((bytes, last)) = seg {
                    let m = HubToHostV1::Manifest(cbor::Bytes(bytes))
                        .to_envelope(HubToHostV1::VERSION)
                        .map_err(|e| End::Bad(e.to_string()))?;
                    // Only a queued segment counts as sent; a full queue
                    // tries again after SEGMENT_EVERY.
                    if self.try_queue(&[m])? {
                        *s = last;
                    }
                    last_segment = Some(now);
                }
            }
            // The rate the relay passes writes and beacons on.
            while let Some(t) = writes_sent.front()
                && now.saturating_duration_since(*t) >= Duration::from_secs(1)
            {
                writes_sent.pop_front();
            }
            // New head beacons first, at the same rate, but leaving one
            // of the rate to writes (S25-SEC-3): a flood of writes cannot
            // hold them back, nor many beacons the writes.
            if version.is_some() && writes_sent.len() < HOST_WRITES_PER_SECOND - 1 {
                for (seq_no, head, b) in self.new_beacons(beacons_sent) {
                    if writes_sent.len() >= HOST_WRITES_PER_SECOND - 1
                        || self
                            .hub
                            .settings
                            .max_queued
                            .saturating_sub(self.channel.queued())
                            < statement::MAX_STATEMENT_BYTES + UPDATE_ROOM
                    {
                        break;
                    }
                    let m = HubToHostV1::Beacon(cbor::Bytes(b.to_vec()))
                        .to_envelope(HubToHostV1::VERSION)
                        .map_err(|e| End::Bad(e.to_string()))?;
                    if !self.try_queue(&[m])? {
                        break;
                    }
                    writes_sent.push_back(now);
                    beacons_sent = seq_no;
                    // Passed only for the head the host stated: a host
                    // behind gets it for the fetch, but it does not count
                    // (code review CR-3).
                    if let Some(h) = lock(&self.hub.state).hosts.get_mut(&self.member.name)
                        && h.stated_head == Some(head)
                    {
                        h.beacon_passed = Some(now);
                    }
                }
            }
            // Checked writes for this host, while the queue has room.
            while version.is_some()
                && writes_sent.len() < HOST_WRITES_PER_SECOND
                && self
                    .hub
                    .settings
                    .max_queued
                    .saturating_sub(self.channel.queued())
                    >= write::MAX_WRITE_BYTES + UPDATE_ROOM
                && let Some(w) = self.next_write(now)
            {
                writes_sent.push_back(now);
                let m = HubToHostV1::Request(cbor::Bytes(w))
                    .to_envelope(HubToHostV1::VERSION)
                    .map_err(|e| End::Bad(e.to_string()))?;
                if !self.try_queue(&[m])? {
                    self.count_dropped(1);
                    break;
                }
            }
            self.flush(now)?;
        }
    }

    /// The oldest checked write for this session's host. Expired writes
    /// are dropped first.
    fn next_write(&self, now: Instant) -> Option<Vec<u8>> {
        let mut st = lock(&self.hub.state);
        sweep_writes(&mut st, now, false);
        let q = st.writes.get_mut(&self.member.name)?;
        let mut expired = (0u64, 0usize);
        while let Some(w) = q.front()
            && now.saturating_duration_since(w.at) >= WRITE_HOLD
        {
            expired = (expired.0 + 1, expired.1 + w.bytes.len());
            q.pop_front();
        }
        let w = q.pop_front();
        if q.is_empty() {
            st.writes.remove(&self.member.name);
        }
        // Kept to send again when the host had not stated the write's
        // head (or a later one), within MAX_RESEND_BYTES.
        let stated = st.hosts.get(&self.member.name).and_then(|h| h.stated_seq);
        let kept: usize = st
            .forwarded
            .values()
            .filter_map(|f| f.resend.as_ref())
            .map(|r| r.bytes.len())
            .sum();
        let w = w.map(|w| {
            let resend = w
                .head_seq
                .filter(|h| stated.is_none_or(|s| s < *h))
                .filter(|_| kept + w.bytes.len() <= MAX_RESEND_BYTES)
                .map(|head_seq| Resend {
                    queued: w.at,
                    head_seq,
                    bytes: w.bytes.clone(),
                });
            st.forwarded.insert(
                (self.member.name.clone(), w.write),
                Forwarded {
                    at: now,
                    by: w.by,
                    session: w.session,
                    resend,
                },
            );
            w.bytes
        });
        let sent = w.as_ref().map_or(0, Vec::len);
        st.write_bytes = st.write_bytes.saturating_sub(expired.1 + sent);
        st.total.dropped = st.total.dropped.saturating_add(expired.0);
        w
    }

    /// A UI's write: checked, then queued for its host (see the module
    /// documentation).
    fn ui_write(&mut self, bytes: Vec<u8>) {
        let now = Instant::now();
        // The rate of this session, before the signature checks.
        while let Some(t) = self.writes_in.front()
            && now.saturating_duration_since(*t) >= Duration::from_secs(1)
        {
            self.writes_in.pop_front();
        }
        if self.writes_in.len() >= UI_WRITES_PER_SECOND {
            let mut st = lock(&self.hub.state);
            report(
                &mut st,
                ProblemKind::WriteRateLimit,
                Some(self.member.name.clone()),
                RawStr::from("writes of this member dropped: more than 4 a second in one session"),
                Some(HOST_PROBLEM_HOLD),
                now,
                now,
            );
            drop(st);
            self.count_dropped(1);
            return;
        }
        self.writes_in.push_back(now);
        let (checked, head_seq) = {
            let c = lock(&self.hub.chain);
            let head = write::unchecked_head(&bytes);
            (
                write::check_at_hub(c.0.state(), &self.member.name, &bytes),
                head.and_then(|h| (0..=c.0.seq()).find(|q| c.0.hash_at(*q) == Some(h))),
            )
        };
        let host = match checked.map(|h| (h, ack::write_ref(&bytes))) {
            Ok((host, Some((_, write)))) => (host, write),
            Ok((_, None)) => {
                self.count_dropped(1);
                return;
            }
            Err(e) => {
                if matches!(e, write::WriteError::Signature(_)) {
                    self.bad_signature(Signed::Write, now);
                }
                self.count_dropped(1);
                return;
            }
        };
        let (host, write) = host;
        let mut st = lock(&self.hub.state);
        sweep_writes(&mut st, now, false);
        let by = self.member.name.clone();
        let signer_full =
            signer_bytes(&st).get(&by).copied().unwrap_or(0) + bytes.len() > MAX_SIGNER_QUEUE_BYTES;
        let q = st.writes.entry(host.clone()).or_default();
        let full = if signer_full {
            Some("this controller has the most bytes queued for all hosts")
        } else if q.len() >= MAX_QUEUED_WRITES {
            Some("the host's queue is full")
        } else if q.iter().filter(|w| w.by == by).count() >= MAX_QUEUED_PER_SIGNER {
            Some("this controller has the most writes queued for the host")
        } else {
            None
        };
        if let Some(why) = full {
            if q.is_empty() {
                st.writes.remove(&host);
            }
            report(
                &mut st,
                ProblemKind::WriteRateLimit,
                Some(host),
                RawStr::from(format!("write of {} dropped: {why}", by.as_str()).as_str()),
                Some(HOST_PROBLEM_HOLD),
                now,
                now,
            );
            drop(st);
            self.count_dropped(1);
            return;
        }
        q.push_back(Queued {
            at: now,
            by,
            write,
            head_seq,
            session: self.id,
            bytes,
        });
        let len = q.back().map_or(0, |w| w.bytes.len());
        st.write_bytes += len;
        write_budget(&mut st);
    }

    /// A write, head beacon or state statement of this session's member
    /// whose signature failed: a red `InvalidSignature` problem and a
    /// journal warning, at most once per `SIG_PROBLEM_EVERY` (the next
    /// warning counts the others).
    fn bad_signature(&self, what: Signed, now: Instant) {
        let mut st = lock(&self.hub.state);
        let name = self.member.name.clone();
        if let Some((t, n)) = st.bad_writes.get_mut(&name)
            && now.saturating_duration_since(*t) < SIG_PROBLEM_EVERY
        {
            *n += 1;
            return;
        }
        let more = st.bad_writes.insert(name.clone(), (now, 0)).map_or(0, |(_, n)| n);
        let why = match what {
            Signed::Write => "a write from this member's session has a bad signature: a broken UI or a stolen session key",
            Signed::Beacon => "a head beacon from this member's session has a bad signature: a broken UI or a stolen session key",
            Signed::State => "a state statement from this host has a bad signature: a broken sockowld or relay, or a stolen session key",
        };
        match more {
            0 => eprintln!("<4>sockowl-hub: warning: {}: {why}", name.as_str()),
            n => eprintln!("<4>sockowl-hub: warning: {}: {why} ({n} more not logged)", name.as_str()),
        }
        report(
            &mut st,
            ProblemKind::InvalidSignature,
            Some(name),
            RawStr::from(why),
            Some(HOST_PROBLEM_HOLD),
            now,
            now,
        );
    }

    /// Ends the session when a new version removed or suspended its key
    /// (or it left before the session started: `seen` starts at
    /// `u64::MAX`).
    fn still_member(&self, seen: &mut u64) -> Result<(), End> {
        let seq = self.hub.seq.load(Ordering::SeqCst);
        if seq != *seen {
            *seen = seq;
            if !self.hub.members().contains_key(&self.key) {
                return Err(End::Normal(
                    "no longer an active member of the manifest".into(),
                ));
            }
        }
        Ok(())
    }

    /// The relay's head against the hub's chain: the `seq` the relay has,
    /// from which the versions it lacks are sent, or None when it needs the
    /// genesis file first. A head that is not in the chain although the
    /// relay has one is a red `Fork` problem of the member (the hub may be
    /// rolled back, or the relay follows another chain); a member cannot
    /// stop the hub's appends with it, its head is only its word.
    fn host_head(&mut self, head: Option<ManifestHead>) -> Option<u64> {
        let (state, has, odd) = {
            let c = lock(&self.hub.chain);
            match head {
                Some(h) if c.0.hash_at(h.seq) == Some(h.hash) => {
                    let state = if h.seq == c.0.seq() {
                        "current"
                    } else {
                        "behind"
                    };
                    (state, Some(h.seq), None)
                }
                Some(h) if h.seq > c.0.seq() => (
                    "ahead",
                    None,
                    Some(format!(
                        "its head v{} is ahead of the hub's v{}: the hub may be rolled back",
                        h.seq,
                        c.0.seq()
                    )),
                ),
                Some(h) => (
                    "other",
                    None,
                    Some(format!(
                        "its head at v{} differs from the hub's: another chain",
                        h.seq
                    )),
                ),
                None => ("none", None, None),
            }
        };
        let now = Instant::now();
        let mut st = lock(&self.hub.state);
        if let Some(c) = st.members.get_mut(&self.key) {
            c.status.head = Some(state.into());
        }
        let subject = Some(self.member.name.clone());
        match odd {
            Some(d) => report(
                &mut st,
                ProblemKind::Fork,
                subject,
                RawStr::from(d.as_str()),
                None,
                now,
                now,
            ),
            None => {
                st.problems.remove(&(subject, ProblemKind::Fork));
            }
        }
        has
    }

    /// One message of the relay. A state statement whose head is behind
    /// the hub's gives the `seq` of that head.
    fn host_message(
        &mut self,
        m: HostToHubV1,
        decoder: &mut Decoder,
        asked_full: &mut bool,
    ) -> Result<Option<u64>, End> {
        let now = Instant::now();
        let name = self.member.name.clone();
        match m {
            HostToHubV1::Update(up) => match decoder.apply(&up) {
                Ok(snap) => {
                    *asked_full = false;
                    let mut st = lock(&self.hub.state);
                    st.total.updates = st.total.updates.saturating_add(1);
                    st.total.full = st.total.full.saturating_add(u64::from(up.full));
                    if let Some(c) = st.members.get_mut(&self.key) {
                        c.status.updates = c.status.updates.saturating_add(1);
                        c.status.full = c.status.full.saturating_add(u64::from(up.full));
                        c.status.update_lag_ms = Some(up.age_ms);
                    }
                    let h = st.hosts.entry(name).or_default();
                    h.latest = Some(Arc::new(snap));
                    h.generation = h.generation.wrapping_add(1);
                    h.received = Some(now);
                    h.age_ms = up.age_ms;
                }
                Err(DeltaError::Gap | DeltaError::NeedFull) => {
                    if !*asked_full {
                        *asked_full = true;
                        let need = HubToHostV1::NeedSnapshot
                            .to_envelope(HubToHostV1::VERSION)
                            .map_err(|e| End::Bad(e.to_string()))?;
                        self.queue(&[need])?;
                    }
                }
                Err(e) => return Err(End::Bad(format!("update: {e}"))),
            },
            HostToHubV1::Problem(p) => {
                let age = Duration::from_millis(p.age_ms).min(MAX_PROBLEM_AGE);
                if let Some(p) = p.into_problem(name) {
                    let since = now.checked_sub(age).unwrap_or(now);
                    let mut st = lock(&self.hub.state);
                    let since = st
                        .problems
                        .get(&(p.subject.clone(), p.kind))
                        .map_or(since, |a| a.since);
                    report_host(&mut st, p, since, now);
                } else {
                    self.count_dropped(1);
                }
            }
            HostToHubV1::Log(l) => {
                let n = l.len() as u64;
                let mut st = lock(&self.hub.state);
                st.total.log_events = st.total.log_events.saturating_add(n);
                if let Some(c) = st.members.get_mut(&self.key) {
                    c.status.log_events = c.status.log_events.saturating_add(n);
                }
            }
            HostToHubV1::Alert(_) => {
                if let Some(c) = lock(&self.hub.state).members.get_mut(&self.key) {
                    c.status.alerts = c.status.alerts.saturating_add(1);
                }
            }
            HostToHubV1::Listener(_) => {
                if let Some(c) = lock(&self.hub.state).members.get_mut(&self.key) {
                    c.status.listeners = c.status.listeners.saturating_add(1);
                }
            }
            HostToHubV1::Ack(b) => self.host_answer(&name, b.0, now),
            HostToHubV1::State(b) => return Ok(self.host_state(&name, b.0, now)),
            HostToHubV1::Usage(_) => {
                self.count_dropped(1);
            }
        }
        Ok(None)
    }

    /// A signed state statement of host `name` (see the module
    /// documentation). The `seq` of its head when that is behind the
    /// hub's: the session sends the versions after it again.
    fn host_state(&mut self, name: &ActorId, bytes: Vec<u8>, now: Instant) -> Option<u64> {
        // The rate of this session, before the decode, the signature check
        // and the chain lock (S25-R2-5).
        if self
            .state_in
            .is_some_and(|t| now.saturating_duration_since(t) < STATE_MIN_GAP)
        {
            self.count_dropped(1);
            return None;
        }
        self.state_in = Some(now);
        let (checked, on_head) = {
            let c = lock(&self.hub.chain);
            (
                statement::verify_state(c.0.state(), Some(name), &bytes).map(|s| {
                    let at = (0..=c.0.seq()).find(|q| c.0.hash_at(*q) == Some(s.head));
                    (s, at, c.0.seq())
                }),
                statement::unchecked_statement_head(&bytes) == Some(c.0.head()),
            )
        };
        let (s, at, head) = match checked {
            Ok(x) => x,
            Err(e) => {
                // Shown like a bad write (owner decision 2026-12-30), only
                // for a statement of the hub's head: one of an older head
                // may be signed with a key changed since (CR-14).
                if on_head && matches!(e, statement::StatementError::Signature(sockowl_fleet::sign::SignError::BadSignature)) {
                    self.bad_signature(Signed::State, now);
                }
                self.count_dropped(1);
                return None;
            }
        };
        if !self.hub.store_state(&self.key, name, s.counter, &bytes, now) {
            self.count_dropped(1);
            return None;
        }
        let mut st = lock(&self.hub.state);
        if let Some(q) = at {
            resend_writes(&mut st, name, q, now);
        }
        let h = st.hosts.entry(name.clone()).or_default();
        h.statement = Some(Arc::new(bytes));
        h.stated_head = Some(s.head);
        h.stated_seq = at;
        h.state_gen = h.state_gen.wrapping_add(1);
        let label = match at {
            Some(q) if q == head => {
                h.behind_since = None;
                "current"
            }
            Some(_) => {
                h.behind_since.get_or_insert(now);
                "behind"
            }
            None => "other",
        };
        if let Some(c) = st.members.get_mut(&self.key) {
            c.status.head = Some(label.into());
        }
        at.filter(|q| *q < head)
    }

    /// A controller's head beacon: checked, then kept as its newest and
    /// sent to the host sessions (see the module documentation).
    fn ui_beacon(&mut self, bytes: Vec<u8>) {
        let now = Instant::now();
        // The rate of this session, before the decode, the signature check
        // and the chain lock (S25-SEC-1).
        if self
            .beacon_in
            .is_some_and(|t| now.saturating_duration_since(t) < BEACON_MIN_GAP)
        {
            self.count_dropped(1);
            return;
        }
        self.beacon_in = Some(now);
        // A beacon for another head than the hub's is dropped as stale
        // (code review CR-3), before its signature check: hosts on the
        // hub's head would refuse it, and a bad signature of an older head
        // may come from a key changed since (CR-14).
        let checked = {
            let c = lock(&self.hub.chain);
            (statement::unchecked_statement_head(&bytes) == Some(c.0.head()))
                .then(|| statement::verify_beacon(c.0.state(), Some(&self.member.name), &bytes).map(|b| (b, c.0.head())))
        };
        let Some(checked) = checked else {
            self.count_dropped(1);
            return;
        };
        let b = match checked {
            Ok((b, head)) if b.head == head => b,
            Err(statement::StatementError::Signature(sockowl_fleet::sign::SignError::BadSignature)) => {
                // Shown like a bad write (owner decision 2026-12-30).
                self.bad_signature(Signed::Beacon, now);
                self.count_dropped(1);
                return;
            }
            _ => {
                self.count_dropped(1);
                return;
            }
        };
        let early = lock(&self.hub.state)
            .beacons
            .get(&b.by)
            .is_some_and(|x| now.saturating_duration_since(x.at) < BEACON_MIN_GAP);
        if early || self.hub.limits.timing.beacon_time(b.time, wall_ms()).is_err() {
            self.count_dropped(1);
            return;
        }
        {
            let mut store = lock(&self.hub.store);
            let fresh = match store.beacon_counter(&self.key) {
                Ok(last) => last.is_none_or(|n| b.counter > n),
                Err(e) => {
                    drop(store);
                    self.hub
                        .report_fleet_problem(ProblemKind::StoreDamaged, &e.to_string());
                    self.count_dropped(1);
                    return;
                }
            };
            if !fresh || store.put_beacon_counter(&self.key, b.counter).is_err() {
                drop(store);
                self.count_dropped(1);
                return;
            }
        }
        let mut st = lock(&self.hub.state);
        st.beacon_gen = st.beacon_gen.wrapping_add(1);
        let seq_no = st.beacon_gen;
        st.beacons.insert(
            b.by,
            Beacon {
                at: now,
                head: b.head,
                time: b.time,
                seq_no,
                bytes: Arc::new(bytes),
            },
        );
    }

    /// The beacons newer than `after` whose own time still passes the
    /// time bounds a host checks (S25-R2-1: an older one would be dropped
    /// by the host and must not count as passed), oldest first.
    fn new_beacons(&self, after: u64) -> Vec<(u64, Hash, Arc<Vec<u8>>)> {
        let st = lock(&self.hub.state);
        let wall = wall_ms();
        let mut v: Vec<(u64, Hash, Arc<Vec<u8>>)> = st
            .beacons
            .values()
            .filter(|b| b.seq_no > after && self.hub.limits.timing.beacon_time(b.time, wall).is_ok())
            .map(|b| (b.seq_no, b.head, b.bytes.clone()))
            .collect();
        v.sort_by_key(|(g, _, _)| *g);
        v
    }

    /// A signed write answer of host `name`: checked against the record
    /// of a write passed on to it, then kept for the UI session that sent
    /// the write (see the module documentation).
    fn host_answer(&self, name: &ActorId, bytes: Vec<u8>, now: Instant) {
        let checked = {
            let c = lock(&self.hub.chain);
            ack::verify_reply(c.0.state(), Some(name), &bytes)
        };
        let Ok(reply) = checked else {
            self.count_dropped(1);
            return;
        };
        let (signer, write) = reply.write();
        let conflict = matches!(reply, ack::Reply::Conflict(_));
        let dropped = keep_answer(
            &mut lock(&self.hub.state),
            name,
            (signer, write),
            conflict,
            bytes,
            now,
        );
        if dropped > 0 {
            self.count_dropped(dropped);
        }
    }

    fn count_dropped(&self, n: u64) {
        let mut st = lock(&self.hub.state);
        st.total.dropped = st.total.dropped.saturating_add(n);
        if let Some(c) = st.members.get_mut(&self.key) {
            c.status.dropped = c.status.dropped.saturating_add(n);
        }
    }

    /// A snapshot of `host` that cannot go to this UI: counted as dropped
    /// and shown as `SnapshotReduced` of that host.
    fn too_big(&self, host: &ActorId, why: &str, now: Instant) {
        self.count_dropped(1);
        report(
            &mut lock(&self.hub.state),
            ProblemKind::SnapshotReduced,
            Some(host.clone()),
            RawStr::from(format!("not sent to {}: {why}", self.member.name.as_str()).as_str()),
            Some(HOST_PROBLEM_HOLD),
            now,
            now,
        );
    }

    fn ui(&mut self) -> End {
        match self.ui_inner() {
            Ok(()) => End::Normal("ended".into()),
            Err(e) => e,
        }
    }

    fn ui_inner(&mut self) -> Result<(), End> {
        let mut version = None;
        let mut subs: BTreeMap<ActorId, Subscription> = BTreeMap::new();
        let mut problems_sent: HashMap<ProblemKey, (Instant, RawStr)> = HashMap::new();
        let mut hello_by = None;
        let mut next_tick = Instant::now();
        let host_names = |hub: &Hub| -> HashSet<ActorId> {
            hub.members()
                .values()
                .filter(|m| m.kind == MemberKind::Host)
                .map(|m| m.name.clone())
                .collect()
        };
        let mut hosts = host_names(self.hub);
        // Checked at once: the key may have left during the handshake.
        let mut seen = u64::MAX;
        self.still_member(&mut seen)?;
        loop {
            self.evicted()?;
            // Expired writes of offline hosts go even when no host reads.
            sweep_writes(&mut lock(&self.hub.state), Instant::now(), false);
            let was = seen;
            self.still_member(&mut seen)?;
            if seen != was {
                hosts = host_names(self.hub);
            }
            if let Some(u) = self.receive()? {
                let rest = if version.is_none() {
                    let (_, n, rest) = self.hello(&u, &UI_SESSION)?;
                    version = Some((
                        n.version(UiToHubV1::TYPE)
                            .ok_or(End::Bad("no version".into()))?,
                        n.version(HubToUiV1::TYPE)
                            .ok_or(End::Bad("no version".into()))?,
                    ));
                    rest
                } else {
                    net::read_update(&u).map_err(|e| End::Bad(e.to_string()))?
                };
                if let Some((v, _)) = version {
                    for e in &rest {
                        let m =
                            UiToHubV1::from_envelope(e, v).map_err(|e| End::Bad(e.to_string()))?;
                        self.ui_message(m, &mut subs, &hosts)?;
                    }
                }
            }
            let now = Instant::now();
            match version {
                None if self.id.is_some() => {
                    let start = *hello_by.get_or_insert(now);
                    if now.saturating_duration_since(start) > HELLO_TIMEOUT {
                        return Err(End::Bad("no hello in time".into()));
                    }
                }
                Some((_, out)) if now >= next_tick && self.channel.queued() == 0 => {
                    next_tick = now + self.hub.settings.tick;
                    self.ui_tick(out, &mut subs, &mut problems_sent, now)?;
                }
                _ => {}
            }
            self.flush(now)?;
        }
    }

    fn ui_message(
        &mut self,
        m: UiToHubV1,
        subs: &mut BTreeMap<ActorId, Subscription>,
        hosts: &HashSet<ActorId>,
    ) -> Result<(), End> {
        match m {
            UiToHubV1::Subscribe(list) => {
                for h in list {
                    if hosts.contains(&h) && !subs.contains_key(&h) {
                        let encoder = Encoder::new(delta::Settings::default())
                            .map_err(|e| End::Bad(e.to_string()))?;
                        subs.insert(
                            h,
                            Subscription {
                                encoder,
                                sent: 0,
                                state_sent: 0,
                                deferred: false,
                            },
                        );
                    }
                }
            }
            UiToHubV1::Unsubscribe(list) => {
                for h in list {
                    subs.remove(&h);
                }
            }
            UiToHubV1::NeedSnapshot(h) => {
                if let Some(s) = subs.get_mut(&h) {
                    s.encoder.force_full();
                    s.sent = 0;
                }
            }
            UiToHubV1::Write(b) => self.ui_write(b.0),
            UiToHubV1::Beacon(b) => self.ui_beacon(b.0),
            UiToHubV1::Proposal(_) | UiToHubV1::Signature(_) | UiToHubV1::Attestation(_) => {
                self.count_dropped(1)
            }
        }
        Ok(())
    }

    /// One update to the UI: the problems that are new, changed or due
    /// again, then the hosts whose snapshot changed, while they fit.
    fn ui_tick(
        &mut self,
        version: u16,
        subs: &mut BTreeMap<ActorId, Subscription>,
        sent: &mut HashMap<ProblemKey, (Instant, RawStr)>,
        now: Instant,
    ) -> Result<(), End> {
        self.send_answers(version, now)?;
        self.send_states(version, subs)?;
        let limit = self.hub.limits.ui_update_bytes;
        let (problems, latest) = {
            let mut st = lock(&self.hub.state);
            let problems = active_problems(&mut st, now);
            let latest: Vec<(ActorId, u64, Arc<Snapshot>, u64)> = subs
                .iter()
                .filter_map(|(h, s)| {
                    let v = st.hosts.get(h)?;
                    let snap = v.latest.clone()?;
                    (v.generation != s.sent).then(|| {
                        let since = v.received.map_or(0, |r| {
                            u64::try_from(now.saturating_duration_since(r).as_millis())
                                .unwrap_or(u64::MAX)
                        });
                        (
                            h.clone(),
                            v.generation,
                            snap,
                            v.age_ms.saturating_add(since),
                        )
                    })
                })
                .collect();
            (problems, latest)
        };
        // Hosts that did not fit last time go first, before the problems:
        // a problem due at every tick cannot keep them out.
        let (deferred, later): (Vec<_>, Vec<_>) = latest
            .into_iter()
            .partition(|(h, ..)| subs.get(h).is_some_and(|s| s.deferred));
        let mut envs = Vec::new();
        let mut size = 0usize;
        for (h, generation, snap, age_ms) in deferred {
            if let Some(s) = subs.get_mut(&h) {
                self.put_host(
                    version,
                    (h, s),
                    generation,
                    &snap,
                    age_ms,
                    &mut envs,
                    &mut size,
                    now,
                )?;
            }
        }
        let keys: HashSet<ProblemKey> = problems
            .iter()
            .map(|p| (p.subject.clone(), p.kind))
            .collect();
        sent.retain(|k, _| keys.contains(k));
        for p in problems {
            let k = (p.subject.clone(), p.kind);
            let due = sent.get(&k).is_none_or(|(t, d)| {
                now.saturating_duration_since(*t) >= PROBLEM_REPEAT || *d != p.detail
            });
            if !due {
                continue;
            }
            let detail = p.detail.clone();
            let e = HubToUiV1::Problem(p)
                .to_envelope(version)
                .map_err(|e| End::Bad(e.to_string()))?;
            let next = size.saturating_add(e.body.0.len() + 64);
            if next > limit {
                break;
            }
            size = next;
            envs.push(e);
            sent.insert(k, (now, detail));
        }
        for (h, generation, snap, age_ms) in later {
            if let Some(s) = subs.get_mut(&h) {
                self.put_host(
                    version,
                    (h, s),
                    generation,
                    &snap,
                    age_ms,
                    &mut envs,
                    &mut size,
                    now,
                )?;
            }
        }
        if !envs.is_empty() {
            self.queue(&envs)?;
        }
        Ok(())
    }

    /// Sends the write answers kept for this session (to the writes it
    /// sent), one update each, while the send queue has room; the rest
    /// wait for the next tick.
    fn send_answers(&mut self, version: u16, now: Instant) -> Result<(), End> {
        let Some(id) = self.id else {
            return Ok(());
        };
        loop {
            let next = {
                let mut st = lock(&self.hub.state);
                sweep_answers(&mut st, now);
                let a = st.answers.get_mut(&id).and_then(VecDeque::pop_front);
                if st.answers.get(&id).is_some_and(VecDeque::is_empty) {
                    st.answers.remove(&id);
                }
                if let Some(a) = &a {
                    st.answer_bytes = st.answer_bytes.saturating_sub(a.bytes.len());
                }
                a
            };
            let Some(a) = next else {
                return Ok(());
            };
            let bytes = cbor::Bytes(a.bytes.clone());
            let m = if a.conflict {
                HubToUiV1::Conflict {
                    host: a.host.clone(),
                    conflict: bytes,
                }
            } else {
                HubToUiV1::Ack {
                    host: a.host.clone(),
                    ack: bytes,
                }
            };
            let e = m
                .to_envelope(version)
                .map_err(|e| End::Bad(e.to_string()))?;
            if !self.try_queue(&[e])? {
                // No room now: it goes first at the next tick.
                let mut st = lock(&self.hub.state);
                st.answer_bytes += a.bytes.len();
                st.answers.entry(id).or_default().push_front(a);
                return Ok(());
            }
        }
    }

    /// Sends the newest state statement of each subscribed host that has
    /// a new one, while the send queue has room; the rest wait for the
    /// next tick.
    fn send_states(
        &mut self,
        version: u16,
        subs: &mut BTreeMap<ActorId, Subscription>,
    ) -> Result<(), End> {
        let new: Vec<(ActorId, u64, Arc<Vec<u8>>)> = {
            let st = lock(&self.hub.state);
            subs.iter()
                .filter_map(|(h, s)| {
                    let v = st.hosts.get(h)?;
                    let b = v.statement.clone()?;
                    (v.state_gen != s.state_sent).then(|| (h.clone(), v.state_gen, b))
                })
                .collect()
        };
        for (host, seq_no, b) in new {
            let e = HubToUiV1::State {
                host: host.clone(),
                statement: cbor::Bytes(b.to_vec()),
            }
            .to_envelope(version)
            .map_err(|e| End::Bad(e.to_string()))?;
            if !self.try_queue(&[e])? {
                return Ok(());
            }
            if let Some(s) = subs.get_mut(&host) {
                s.state_sent = seq_no;
            }
        }
        Ok(())
    }

    /// Adds the update of one subscribed host to `envs` if it fits in
    /// `size` of the update limit. One that does not fit is not sent and
    /// the next one of that host is a full update: it is deferred to the
    /// front of the next update, or skipped and shown as too big when it
    /// does not fit even alone.
    #[allow(clippy::too_many_arguments)]
    fn put_host(
        &self,
        version: u16,
        (h, s): (ActorId, &mut Subscription),
        generation: u64,
        snap: &Snapshot,
        age_ms: u64,
        envs: &mut Vec<NetEnvelopeV1>,
        size: &mut usize,
        now: Instant,
    ) -> Result<(), End> {
        let update = match s.encoder.encode(snap, age_ms, now) {
            Ok(u) => u,
            Err(e) => {
                // Over the limits of an update: skip this snapshot.
                s.sent = generation;
                s.deferred = false;
                self.too_big(&h, &e.to_string(), now);
                return Ok(());
            }
        };
        let bound = update.wire_len_bound();
        if size.saturating_add(bound) > self.hub.limits.ui_update_bytes {
            s.encoder.force_full();
            if envs.is_empty() {
                // It does not fit even alone: skip this snapshot.
                s.sent = generation;
                s.deferred = false;
                self.too_big(
                    &h,
                    &format!("{bound} bytes over the update limit to a UI"),
                    now,
                );
            } else {
                // Only deferred hosts or problems are before it: it goes
                // first next time, and smaller ones may still fit now.
                s.deferred = true;
            }
            return Ok(());
        }
        let e = HubToUiV1::Host { host: h, update }
            .to_envelope(version)
            .map_err(|e| End::Bad(e.to_string()))?;
        *size = size.saturating_add(bound);
        envs.push(e);
        s.sent = generation;
        s.deferred = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
