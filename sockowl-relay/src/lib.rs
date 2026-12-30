//! The fleet relay (`sockowl-relay`, step S17): it reads the local
//! `sockowld` like a UI and talks to the hub over one Noise session.
//!
//! ```text
//! hub --Noise over TCP--> sockowl-relay --unix socket--> sockowld (root)
//! ```
//!
//! This library holds the parts without I/O, so they are tested without a
//! network: [`Pending`] (what `sockowld` sent and is not sent to the hub
//! yet) and [`Link`] (one hub session: the hello, the version
//! negotiation, the snapshot updates and the messages of the hub). The
//! binary (`main.rs`) has the sockets and the threads.
//!
//! # The session
//!
//! - The relay's hello is the first envelope of its first update, and that
//!   update holds nothing else: the versions of the other types are known
//!   only after the hub's hello.
//! - The hub's hello must be the first envelope of its first update. It is
//!   read exactly once: after it, every envelope decodes only as a
//!   `HubToHost` of the negotiated version ([`HubToHostV1::from_envelope`]),
//!   so a second hello closes the session. Without a hello within
//!   [`HELLO_TIMEOUT`] the session closes too.
//! - At most one snapshot update per tick of the steady rate: after a tick
//!   with an empty send queue, the latest snapshot from `sockowld` (older
//!   ones were replaced) becomes one update, with the log events, alerts,
//!   listeners and usage that fit in the same transport update.
//! - When the encoder refuses a snapshot (too large: `TreeTooLarge`,
//!   `TooLarge`, `TooMany`, `TableFull`, `StringTooLong`, or any other
//!   error of [`delta::DeltaError`]), the relay sends it without the traffic part and reports the
//!   yellow problem [`ProblemKind::SnapshotReduced`]; it tries the whole
//!   snapshot again after [`REDUCED_RETRY`]. The session stays open: no
//!   reconnect loop.
//! - `NeedSnapshot` of the hub makes at most one full update per
//!   [`FULL_EVERY`]: a hub that asks in every update cannot make the relay
//!   convert and send the whole tree each second.
//! - Log events, alerts and listeners wait in [`Pending`] up to
//!   [`MAX_PENDING`] items and [`MAX_PENDING_BYTES`]; more drop the oldest,
//!   and the hub gets the yellow problem [`ProblemKind::LogIncomplete`].

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::time::{Duration, Instant};

use sockowl_proto::cbor;
use sockowl_proto::delta::{self, Encoder, Snapshot, UpdateV1};
use sockowl_proto::hello::{self, HOST_SESSION, HelloError, HelloV1, ManifestHead, SUPPORTED};
use sockowl_proto::limits::MAX_UPDATE;
use sockowl_proto::local::NewListener;
use sockowl_proto::local::current::{LogEvent, Usage};
use sockowl_proto::net::{
    self, HostProblem, HostToHubV1, HubToHostV1, NetAlert, NetEnvelopeV1, NetError, NetListener,
    NetLogEvent, ProblemKind,
};
use sockowl_proto::{RawStr, Versioned};
use sockowl_transport::{Channel, FrameError, Session, Settings};
use zeroize::Zeroizing;

/// Longest time from the start of a session to the hub's hello.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// Log events, alerts and listeners kept while they wait for the hub. More
/// drop the oldest.
pub const MAX_PENDING: usize = 16_384;

/// Bytes of the log events, alerts and listeners kept (counted by
/// [`item_size`]). More drop the oldest.
pub const MAX_PENDING_BYTES: usize = 8 * 1024 * 1024;

/// Log events in one `Log` message at most; an update holds more `Log`
/// messages while it has room.
pub const LOG_BATCH: usize = 1024;

/// A forced full update (the hub's `NeedSnapshot`) at most this often.
pub const FULL_EVERY: Duration = Duration::from_secs(30);

/// How long a reduced snapshot stays reduced before the relay tries the
/// whole snapshot again.
pub const REDUCED_RETRY: Duration = Duration::from_secs(60);

/// How often the problem of a reduced snapshot is sent while it lasts.
pub const PROBLEM_EVERY: Duration = Duration::from_secs(60);

/// Bytes of one transport update the relay fills at most: room below
/// [`MAX_UPDATE`] for the envelope heads.
const UPDATE_BUDGET: usize = MAX_UPDATE - 64 * 1024;

/// Bytes of an envelope around its body, and of a message around a log
/// event, at most (generous).
const OVERHEAD: usize = 64;

/// Why a hub session ends. Each one closes the session; the relay dials
/// again later.
#[derive(Debug)]
pub enum LinkError {
    /// The transport: keepalive, lifetime, a frame that does not decrypt.
    Frame(FrameError),
    /// An update or envelope that breaks the format.
    Net(NetError),
    /// The hub's hello.
    Hello(HelloError),
    /// No hello from the hub within [`HELLO_TIMEOUT`].
    HelloTimeout,
    /// The hub's first update did not start with its hello.
    NoHello,
    /// The relay could not make its own message.
    Internal(String),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkError::Frame(e) => write!(f, "transport: {e}"),
            LinkError::Net(e) => write!(f, "message from the hub: {e}"),
            LinkError::Hello(e) => write!(f, "hello of the hub: {e}"),
            LinkError::HelloTimeout => f.write_str("no hello from the hub in time"),
            LinkError::NoHello => f.write_str("the hub's first update has no hello"),
            LinkError::Internal(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LinkError {}

impl From<FrameError> for LinkError {
    fn from(e: FrameError) -> LinkError {
        LinkError::Frame(e)
    }
}

impl From<NetError> for LinkError {
    fn from(e: NetError) -> LinkError {
        LinkError::Net(e)
    }
}

impl From<HelloError> for LinkError {
    fn from(e: HelloError) -> LinkError {
        LinkError::Hello(e)
    }
}

/// A snapshot from `sockowld` and when it came.
struct Taken {
    snap: Box<Snapshot>,
    at: Instant,
    /// The host's clock in Unix seconds when it came.
    wall: u64,
}

/// One message from `sockowld` that waits for the hub.
enum Item {
    Log(LogEvent),
    Alert(RawStr),
    Listener(NewListener),
    /// The signed answer to a write (S24), as `sockowld` signed it.
    Ack(Vec<u8>),
}

/// The bytes an item holds in [`Pending`]: its strings and a fixed part.
fn item_size(item: &Item) -> usize {
    const FIXED: usize = 128;
    FIXED
        + match item {
            Item::Log(e) => [&e.host, &e.comm, &e.exe, &e.parent]
                .iter()
                .map(|s| s.as_bytes().len())
                .sum(),
            Item::Alert(t) => t.as_bytes().len(),
            Item::Listener(l) => l.comm.as_bytes().len() + l.exe.as_bytes().len(),
            Item::Ack(b) => b.len(),
        }
}

/// What `sockowld` sent and the hub has not got yet. Only the latest
/// snapshot, the latest usage and the latest state statement are kept;
/// log events, alerts, listeners and write answers queue up to
/// [`MAX_PENDING`] items and [`MAX_PENDING_BYTES`].
#[derive(Default)]
pub struct Pending {
    snapshot: Option<Taken>,
    usage: Option<Usage>,
    /// The newest signed state statement (S25).
    state: Option<Vec<u8>>,
    items: VecDeque<(Item, Instant)>,
    /// The [`item_size`] of all items.
    bytes: usize,
    dropped: u64,
}

impl Pending {
    /// A new snapshot; it replaces one that was not sent. `wall` is the
    /// host's clock in Unix seconds.
    pub fn snapshot(&mut self, snap: Box<Snapshot>, at: Instant, wall: u64) {
        self.snapshot = Some(Taken { snap, at, wall });
    }

    /// New connection log events, oldest first.
    pub fn log(&mut self, events: Vec<LogEvent>, at: Instant) {
        for e in events {
            self.push(Item::Log(e), at);
        }
    }

    pub fn alert(&mut self, text: RawStr, at: Instant) {
        self.push(Item::Alert(text), at);
    }

    pub fn listener(&mut self, l: NewListener, at: Instant) {
        self.push(Item::Listener(l), at);
    }

    /// The signed answer of `sockowld` to a write of the hub: it goes in
    /// order with the other items.
    pub fn ack(&mut self, bytes: Vec<u8>, at: Instant) {
        self.push(Item::Ack(bytes), at);
    }

    /// The host's signed state statement; it replaces one that was not
    /// sent (review S25-SEC-2): statements do not queue with the write
    /// answers, so in a hub outage they cannot push answers out, and only
    /// the newest goes when the hub is back. It goes before the queued
    /// items, so it is never starved by them (code review CR-2); one
    /// over the statement limit (1 KiB) is not kept, so that room is all
    /// it takes from the items.
    pub fn state(&mut self, bytes: Vec<u8>) {
        if bytes.len() <= sockowl_fleet::statement::MAX_STATEMENT_BYTES {
            self.state = Some(bytes);
        }
    }

    /// The usage; it replaces one that was not sent.
    pub fn usage(&mut self, u: Usage) {
        self.usage = Some(u);
    }

    fn push(&mut self, item: Item, at: Instant) {
        let size = item_size(&item);
        while !self.items.is_empty()
            && (self.items.len() >= MAX_PENDING || self.bytes + size > MAX_PENDING_BYTES)
        {
            self.pop();
            self.dropped += 1;
        }
        self.bytes += size;
        self.items.push_back((item, at));
    }

    /// Takes the oldest item off the queue.
    fn pop(&mut self) {
        if let Some((item, _)) = self.items.pop_front() {
            self.bytes -= item_size(&item);
        }
    }

    /// Items dropped because the queue was full and not reported to the
    /// hub yet. The count stays here until a `LogIncomplete` problem with
    /// it is in an update, so a closed session or a rekey loses nothing.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Items waiting.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// The [`item_size`] of the items waiting.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
            && self.snapshot.is_none()
            && self.usage.is_none()
            && self.state.is_none()
    }
}

/// The state of a snapshot over the limits.
struct Reduced {
    since: Instant,
    /// Not before this time is the whole snapshot tried again.
    retry_full: Instant,
    /// When the problem went out last.
    reported: Option<Instant>,
    /// The last reduced snapshot could not be sent either.
    nothing: bool,
}

/// One session with the hub, without I/O: the caller gives the transport
/// messages it read ([`Link::receive`]) and writes what [`Link::poll`]
/// gives.
pub struct Link {
    channel: Channel,
    hash: [u8; 32],
    /// The negotiated versions of `HostToHub` and `HubToHost`; None before
    /// the hub's hello.
    versions: Option<(u16, u16)>,
    hello_deadline: Instant,
    encoder: Encoder,
    /// An update is due as soon as the send queue is empty.
    send_next: bool,
    reduced: Option<Reduced>,
    /// The hub asked for a full update.
    full_wanted: bool,
    /// When the last full update for the hub was forced.
    full_forced: Option<Instant>,
    /// When the problem of dropped items went out last.
    lost_reported: Option<Instant>,
    notes: Vec<String>,
}

impl Link {
    /// A session over `session` (the initiator side, confirmed by message
    /// 2), with the relay's hello queued as its first update. `head` is the
    /// verified manifest head of the host, `clock_ms` its wall clock.
    pub fn new(
        session: Session,
        settings: Settings,
        head: Option<ManifestHead>,
        clock_ms: u64,
        now: Instant,
    ) -> Result<Link, LinkError> {
        let hash = *session.handshake_hash();
        let mut channel = Channel::new(session, settings, now)?;
        let hello = HelloV1::new(&SUPPORTED, &hash, head, clock_ms).map_err(LinkError::Internal)?;
        let update = net::write_update(&[hello.to_envelope(HelloV1::VERSION)?])?;
        channel.queue(&update)?;
        let encoder = Encoder::new(delta::Settings::default())
            .map_err(|e| LinkError::Internal(e.to_string()))?;
        Ok(Link {
            channel,
            hash,
            versions: None,
            hello_deadline: now.checked_add(HELLO_TIMEOUT).unwrap_or(now),
            encoder,
            send_next: false,
            reduced: None,
            full_wanted: false,
            full_forced: None,
            lost_reported: None,
            notes: Vec::new(),
        })
    }

    /// True after the hub's hello.
    pub fn is_ready(&self) -> bool {
        self.versions.is_some()
    }

    /// Bytes of updates not yet sent (see [`Channel::queued`]).
    pub fn queued(&self) -> usize {
        self.channel.queued()
    }

    /// The stream bytes to send now, without a new update: for an old
    /// session after a rekey, until [`Link::queued`] is 0.
    pub fn drain(&mut self, now: Instant) -> Result<Vec<Vec<u8>>, LinkError> {
        Ok(self.channel.poll_send(now)?)
    }

    /// True when the relay should make a new session (see
    /// [`Channel::needs_rekey`]).
    pub fn needs_rekey(&self, now: Instant) -> bool {
        self.channel.needs_rekey(now)
    }

    /// The next time [`Link::poll`] has something to do.
    pub fn next_wakeup(&self) -> Instant {
        let w = self.channel.next_wakeup();
        match self.versions {
            Some(_) => w,
            None => w.min(self.hello_deadline + Duration::from_nanos(1)),
        }
    }

    /// Messages for the log, since the last call.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    /// Reads one transport message of the hub. Returns the hub's messages
    /// that the caller handles: manifest data, requests and beacons.
    /// `NeedSnapshot` is handled here (a full update, at most one per
    /// [`FULL_EVERY`]).
    pub fn receive(&mut self, msg: &[u8], now: Instant) -> Result<Vec<HubToHostV1>, LinkError> {
        let Some(update) = self.channel.receive(msg, now)? else {
            return Ok(Vec::new());
        };
        let envelopes = net::read_update(&update)?;
        let mut rest: &[NetEnvelopeV1] = &envelopes;
        let (_, down) = match self.versions {
            Some(v) => v,
            None => {
                let (first, tail) = envelopes.split_first().ok_or(NetError::Empty)?;
                let hello =
                    HelloV1::from_envelope(first, HelloV1::VERSION).map_err(|e| match e {
                        NetError::WrongType(_) => LinkError::NoHello,
                        e => LinkError::Net(e),
                    })?;
                let n = hello::negotiate(&SUPPORTED, &HOST_SESSION, &hello, &self.hash)?;
                let up = n
                    .version(HostToHubV1::TYPE)
                    .ok_or(HelloError::Missing(HostToHubV1::TYPE))?;
                let down = n
                    .version(HubToHostV1::TYPE)
                    .ok_or(HelloError::Missing(HubToHostV1::TYPE))?;
                self.versions = Some((up, down));
                self.send_next = true;
                rest = tail;
                (up, down)
            }
        };
        let mut out = Vec::new();
        for e in rest {
            match HubToHostV1::from_envelope(e, down)? {
                HubToHostV1::NeedSnapshot => self.full_wanted = true,
                m => out.push(m),
            }
        }
        Ok(out)
    }

    /// The stream bytes to send now (see [`Channel::poll_send`]). After a
    /// tick, once the send queue is empty, it queues the next update from
    /// `pending`; `wall` is the host's clock in Unix seconds.
    pub fn poll(
        &mut self,
        now: Instant,
        pending: &mut Pending,
        wall: u64,
    ) -> Result<Vec<Vec<u8>>, LinkError> {
        if self.versions.is_none() && now > self.hello_deadline {
            return Err(LinkError::HelloTimeout);
        }
        let out = self.channel.poll_send(now)?;
        if !out.is_empty() {
            self.send_next = true;
        }
        if self.send_next && self.versions.is_some() && self.channel.queued() == 0 {
            self.send_next = false;
            if let Some(update) = self.next_update(now, pending, wall)? {
                self.channel.queue(&update)?;
            }
        }
        Ok(out)
    }

    /// One transport update: at most one snapshot update, the problem of a
    /// reduced snapshot when due, then usage and the queued items that fit.
    fn next_update(
        &mut self,
        now: Instant,
        pending: &mut Pending,
        wall: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, LinkError> {
        let Some((up, _)) = self.versions else {
            return Ok(None);
        };
        let mut envs = Vec::new();
        let mut size = 0usize;
        if self.full_wanted
            && self
                .full_forced
                .is_none_or(|t| now.saturating_duration_since(t) >= FULL_EVERY)
        {
            self.full_wanted = false;
            self.full_forced = Some(now);
            self.encoder.force_full();
        }
        if let Some(t) = pending.snapshot.take()
            && let Some(u) = self.encode(t, now)
        {
            // The encoder checked that it fits a transport update alone.
            add(&HostToHubV1::Update(u), up, &mut envs, &mut size, true)?;
        }
        if let Some(p) = self.problem(now)
            && add(&HostToHubV1::Problem(p), up, &mut envs, &mut size, false)?
            && let Some(r) = self.reduced.as_mut()
        {
            r.reported = Some(now);
        }
        let lost = pending.dropped;
        if lost > 0
            && self
                .lost_reported
                .is_none_or(|t| now.saturating_duration_since(t) >= PROBLEM_EVERY)
        {
            let detail = format!(
                "{lost} log events, alerts, listeners or write answers dropped: the relay's queue was full"
            );
            let p = HostProblem {
                kind: ProblemKind::LogIncomplete,
                age_ms: 0,
                detail: detail.as_str().into(),
            };
            if add(&HostToHubV1::Problem(p), up, &mut envs, &mut size, false)? {
                self.notes.push(detail);
                pending.dropped = 0;
                self.lost_reported = Some(now);
            }
        }
        if let Some(u) = pending.usage.take()
            && !add(
                &HostToHubV1::Usage(u.clone()),
                up,
                &mut envs,
                &mut size,
                false,
            )?
        {
            if envs.is_empty() {
                self.notes
                    .push("usage too large for an update, not sent".into());
            } else {
                pending.usage = Some(u);
            }
        }
        // The newest state statement (at most 1 KiB) before the queued
        // items, so a busy host whose items fill every update still sends
        // it (code review CR-2); one that does not fit waits.
        if let Some(b) = pending.state.take()
            && !add(
                &HostToHubV1::State(cbor::Bytes(b.clone())),
                up,
                &mut envs,
                &mut size,
                false,
            )?
        {
            if envs.is_empty() {
                self.notes
                    .push("state statement too large for an update, not sent".into());
            } else {
                pending.state = Some(b);
            }
        }
        // The items in order while they fit: log events in batches of up
        // to LOG_BATCH, alerts and listeners one each.
        let mut logs: Vec<NetLogEvent> = Vec::new();
        while let Some((item, at)) = pending.items.front() {
            let age_ms = millis(now.saturating_duration_since(*at));
            let msg = match item {
                Item::Log(e) => {
                    let ev = NetLogEvent::from_local(e.clone(), wall);
                    let len = cbor::to_vec(&ev).map_or(usize::MAX, |b| b.len()) + OVERHEAD;
                    if len > UPDATE_BUDGET {
                        // It fits no update: dropped, so it cannot stop
                        // the queue.
                        pending.pop();
                        self.notes
                            .push("log event too large for an update, not sent".into());
                        continue;
                    }
                    if size.saturating_add(len) > UPDATE_BUDGET {
                        break;
                    }
                    if logs.len() >= LOG_BATCH {
                        envs.push(HostToHubV1::Log(std::mem::take(&mut logs)).to_envelope(up)?);
                    }
                    size += len;
                    pending.pop();
                    logs.push(ev);
                    continue;
                }
                Item::Alert(text) => HostToHubV1::Alert(NetAlert {
                    age_ms,
                    text: text.clone(),
                }),
                Item::Listener(l) => HostToHubV1::Listener(NetListener {
                    age_ms,
                    listener: l.clone(),
                }),
                Item::Ack(b) => HostToHubV1::Ack(cbor::Bytes(b.clone())),
            };
            // The log batch before goes first: the order stays.
            if !logs.is_empty() {
                envs.push(HostToHubV1::Log(std::mem::take(&mut logs)).to_envelope(up)?);
            }
            if !add(&msg, up, &mut envs, &mut size, false)? {
                if !envs.is_empty() {
                    break;
                }
                self.notes.push(
                    "alert, listener or write answer too large for an update, not sent".into(),
                );
            }
            pending.pop();
        }
        if !logs.is_empty() {
            envs.push(HostToHubV1::Log(logs).to_envelope(up)?);
        }
        if envs.is_empty() {
            return Ok(None);
        }
        Ok(Some(net::write_update(&envs)?))
    }

    /// The update of a snapshot; on a snapshot over the limits, the
    /// snapshot without its traffic part (see the module documentation).
    fn encode(&mut self, t: Taken, now: Instant) -> Option<UpdateV1> {
        let Taken { mut snap, at, wall } = t;
        delta::to_ages(&mut snap, wall);
        let age_ms = millis(now.saturating_duration_since(at));
        let try_whole = self.reduced.as_ref().is_none_or(|r| now >= r.retry_full);
        let mut why = None;
        if try_whole {
            // Every error counts as too large (TreeTooLarge, TooLarge,
            // TooMany, TableFull, StringTooLong): the flows are the part
            // that grows; without them the snapshot goes, else the problem
            // says it went not at all.
            match self.encoder.encode(&snap, age_ms, now) {
                Ok(u) => {
                    if self.reduced.take().is_some() {
                        self.notes.push("snapshot fits again, sent whole".into());
                    }
                    return Some(u);
                }
                Err(e) => why = Some(e),
            }
        }
        snap.collector.flows.clear();
        snap.collector.total_history.clear();
        let r = self.encoder.encode(&snap, age_ms, now);
        let notes = &mut self.notes;
        let reduced = self.reduced.get_or_insert_with(|| {
            let why = why.as_ref().map_or_else(String::new, |e| format!(" ({e})"));
            notes.push(format!(
                "snapshot over the update limits{why}: sent without flows"
            ));
            Reduced {
                since: now,
                retry_full: now,
                reported: None,
                nothing: false,
            }
        });
        if try_whole {
            reduced.retry_full = now.checked_add(REDUCED_RETRY).unwrap_or(now);
        }
        match r {
            Ok(u) => {
                reduced.nothing = false;
                Some(u)
            }
            Err(e) => {
                if !reduced.nothing {
                    notes.push(format!("snapshot without flows not sent either: {e}"));
                }
                reduced.nothing = true;
                None
            }
        }
    }

    /// The problem of a reduced snapshot, at its start and then every
    /// [`PROBLEM_EVERY`] while it lasts (the caller marks it sent).
    fn problem(&self, now: Instant) -> Option<HostProblem> {
        let r = self.reduced.as_ref()?;
        if r.reported
            .is_some_and(|t| now.saturating_duration_since(t) < PROBLEM_EVERY)
        {
            return None;
        }
        let detail = if r.nothing {
            "snapshot over the update limits, not sent"
        } else {
            "snapshot over the update limits, sent without flows"
        };
        Some(HostProblem {
            kind: ProblemKind::SnapshotReduced,
            age_ms: millis(now.saturating_duration_since(r.since)),
            detail: detail.into(),
        })
    }
}

/// Puts `m` in `envs` if it fits the budget (or `force`). Its size is
/// added to `size`.
fn add(
    m: &HostToHubV1,
    version: u16,
    envs: &mut Vec<NetEnvelopeV1>,
    size: &mut usize,
    force: bool,
) -> Result<bool, NetError> {
    let e = m.to_envelope(version)?;
    let len = e.body.0.len() + OVERHEAD;
    if !force && size.saturating_add(len) > UPDATE_BUDGET {
        return Ok(false);
    }
    *size = size.saturating_add(len);
    envs.push(e);
    Ok(true)
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;
