//! The message layer of one session: frames, padding, the steady rate,
//! keepalive, the limits per session and the lifetime with rekey.
//!
//! A [`Channel`] wraps a confirmed or unconfirmed [`Session`] of the
//! handshake. Like the handshake it does no I/O: the caller gives the
//! messages it read from the stream ([`crate::frame::StreamReader`]) and
//! the time, and writes the bytes that [`Channel::poll_send`] gives.
//!
//! # Steady rate
//!
//! The channel sends at each tick ([`Settings::tick`], default 1 s) and
//! only then. With nothing queued it sends a heartbeat of the smallest
//! size class; with queued updates it sends their frames, up to
//! [`Settings::bytes_per_second`] times the tick per tick (at least one
//! frame), so it never sends more than the peer accepts. A large update
//! goes as full frames of the largest class and one padded rest, possibly
//! over several ticks. A missed tick is not made up: the next tick is one
//! tick after now.
//!
//! The initiator sends its first tick at once, which confirms the session
//! on the responder. A responder channel sends nothing before that.
//!
//! # Limits
//!
//! - Bytes per second from the peer ([`Settings::bytes_per_second`],
//!   [`Settings::bytes_burst`]), counted on the stream bytes before the
//!   decryption. Over it: [`FrameError::RateExceeded`].
//! - Keepalive: a full message from the peer at least every
//!   [`Settings::keepalive_timeout`]. A sender that drips the bytes of a
//!   message slower than that is closed too.
//! - One split update must be complete within
//!   [`Settings::update_timeout`] of its first frame
//!   ([`FrameError::UpdateTimeout`]), so a peer cannot keep one open for
//!   hours with tiny data frames.
//! - Lifetime: the initiator makes a new session (a new TCP connection
//!   and handshake) when [`Channel::needs_rekey`] is true, after
//!   [`Settings::rekey_after`] or [`REKEY_AFTER_MESSAGES`]. Both sides
//!   close a channel after [`Settings::lifetime`] or
//!   [`REJECT_AFTER_MESSAGES`] ([`FrameError::Expired`]).
//! - Sessions per member: [`MemberSessions`].
//!
//! Every error closes the channel, except [`FrameError::QueueFull`] from
//! [`Channel::queue`], which only refuses that update.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use sockowl_proto::limits::{FRAME_HEADER, MAX_UPDATE};
use zeroize::Zeroizing;

use crate::frame::{self, FrameError, Kind, LEN_PREFIX, MAX_TRANSPORT, MIN_TRANSPORT, TAG_LEN};
use crate::handshake::{HANDSHAKE_TIMEOUT, HandshakeError, Session};
use crate::pad::SizeClasses;

/// Default time between two ticks of the steady rate.
pub const DEFAULT_TICK: Duration = Duration::from_secs(1);

/// Shortest allowed tick.
pub const MIN_TICK: Duration = Duration::from_millis(100);

/// Longest allowed tick.
pub const MAX_TICK: Duration = Duration::from_secs(60);

/// Default keepalive time: 10 ticks without a message.
pub const DEFAULT_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest allowed keepalive time.
pub const MAX_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(600);

/// Default age after which the initiator makes a new session.
pub const DEFAULT_REKEY_AFTER: Duration = Duration::from_secs(3600);

/// Shortest allowed rekey age.
pub const MIN_REKEY_AFTER: Duration = Duration::from_secs(60);

/// Default age after which both sides close a session: the rekey age
/// plus 5 minutes for the new handshake and its retries.
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(3600 + 300);

/// Longest allowed lifetime.
pub const MAX_LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// Default bytes per second from the peer, and the send rate.
pub const DEFAULT_BYTES_PER_SECOND: u64 = 1024 * 1024;

/// Default bytes from the peer at once. It holds two full updates with
/// their frame overhead, so a full snapshot after a connect passes.
pub const DEFAULT_BYTES_BURST: u64 = 2 * (MAX_UPDATE as u64) + 1024 * 1024;

/// Default most bytes of queued updates.
pub const DEFAULT_MAX_QUEUED: usize = 2 * MAX_UPDATE;

/// Most allowed bytes of queued updates.
pub const MAX_MAX_QUEUED: usize = 16 * MAX_UPDATE;

/// Messages in one direction after which the initiator makes a new
/// session.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 40;

/// Messages in one direction after which a session is closed. Far below
/// the Noise nonce limit of `2^64 - 1`.
pub const REJECT_AFTER_MESSAGES: u64 = 1 << 48;

/// Default time from the first frame of a split update to its last.
/// An update of [`MAX_UPDATE`] bytes takes about 4 s at the default rate.
pub const DEFAULT_UPDATE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default most confirmed sessions of one member key at once: the old
/// and the new one during a rekey.
pub const DEFAULT_SESSIONS_PER_MEMBER: usize = 2;

/// Most allowed sessions per member.
pub const MAX_SESSIONS_PER_MEMBER: usize = 16;

/// The settings of a channel. Both sides should use the same values;
/// [`Settings::check`] tells if a set of values is allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The padding size classes.
    pub classes: SizeClasses,
    /// Time between two ticks of the steady rate.
    pub tick: Duration,
    /// Longest time without a full message from the peer.
    pub keepalive_timeout: Duration,
    /// Age after which the initiator makes a new session.
    pub rekey_after: Duration,
    /// Age after which both sides close the session.
    pub lifetime: Duration,
    /// Bytes per second that the peer may send, and that this side sends
    /// at most.
    pub bytes_per_second: u64,
    /// Bytes that the peer may send at once.
    pub bytes_burst: u64,
    /// Most bytes of queued updates.
    pub max_queued: usize,
    /// Longest time from the first frame of a split update to its last.
    pub update_timeout: Duration,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            classes: SizeClasses::default(),
            tick: DEFAULT_TICK,
            keepalive_timeout: DEFAULT_KEEPALIVE_TIMEOUT,
            rekey_after: DEFAULT_REKEY_AFTER,
            lifetime: DEFAULT_LIFETIME,
            bytes_per_second: DEFAULT_BYTES_PER_SECOND,
            bytes_burst: DEFAULT_BYTES_BURST,
            max_queued: DEFAULT_MAX_QUEUED,
            update_timeout: DEFAULT_UPDATE_TIMEOUT,
        }
    }
}

impl Settings {
    /// Checks the rules between the values. Error [`FrameError::Settings`]:
    ///
    /// - the tick is from [`MIN_TICK`] to [`MAX_TICK`];
    /// - the keepalive time is at least 3 ticks and at most
    ///   [`MAX_KEEPALIVE_TIMEOUT`];
    /// - the rekey age is at least [`MIN_REKEY_AFTER`], and the lifetime is
    ///   longer than the rekey age plus [`HANDSHAKE_TIMEOUT`] and at most
    ///   [`MAX_LIFETIME`];
    /// - the bytes of one tick hold the largest frame on the stream, and
    ///   the burst holds one tick and the largest message;
    /// - the queue holds a full update and is at most [`MAX_MAX_QUEUED`];
    /// - the update timeout is at most the lifetime, and at least the time
    ///   an update of [`MAX_UPDATE`] bytes (with its frame overhead) takes
    ///   at `bytes_per_second`, plus two ticks. A slow rate needs a longer
    ///   timeout.
    pub fn check(&self) -> Result<(), FrameError> {
        let largest_wire = (self.classes.largest() + TAG_LEN + LEN_PREFIX) as u64;
        let per_tick = tick_budget(self.bytes_per_second, self.tick);
        let frames = MAX_UPDATE.div_ceil(self.classes.largest() - FRAME_HEADER) as u64;
        let update_wire = frames.saturating_mul(largest_wire);
        let update_secs = update_wire.div_ceil(self.bytes_per_second.max(1));
        let update_min =
            Duration::from_secs(update_secs).saturating_add(self.tick.saturating_mul(2));
        let ok = (MIN_TICK..=MAX_TICK).contains(&self.tick)
            && self.keepalive_timeout >= self.tick.saturating_mul(3)
            && self.keepalive_timeout <= MAX_KEEPALIVE_TIMEOUT
            && self.rekey_after >= MIN_REKEY_AFTER
            && self.lifetime > self.rekey_after.saturating_add(HANDSHAKE_TIMEOUT)
            && self.lifetime <= MAX_LIFETIME
            && per_tick >= largest_wire
            && self.bytes_burst >= per_tick
            && self.bytes_burst >= (MAX_TRANSPORT + LEN_PREFIX) as u64
            && (MAX_UPDATE..=MAX_MAX_QUEUED).contains(&self.max_queued)
            && self.update_timeout >= update_min
            && self.update_timeout <= self.lifetime;
        if ok {
            Ok(())
        } else {
            Err(FrameError::Settings)
        }
    }
}

/// Bytes that `bytes_per_second` gives in `d`, saturating.
fn tick_budget(bytes_per_second: u64, d: Duration) -> u64 {
    let b = u128::from(bytes_per_second) * d.as_nanos() / 1_000_000_000;
    u64::try_from(b).unwrap_or(u64::MAX)
}

/// The message layer of one session. See the module documentation.
pub struct Channel {
    session: Session,
    s: Settings,
    created: Instant,
    last_rx: Instant,
    next_tick: Instant,
    tx_seq: u64,
    rx_seq: u64,
    /// The frames of an update that is not complete yet.
    partial: Zeroizing<Vec<u8>>,
    /// When the first frame of `partial` came.
    partial_since: Option<Instant>,
    queue: VecDeque<Zeroizing<Vec<u8>>>,
    queued: usize,
    /// Bytes of the first queued update that are sent.
    offset: usize,
    tokens: u64,
    tokens_at: Instant,
    closed: bool,
}

impl Channel {
    /// A channel over `session` from `now` on. Error
    /// [`FrameError::Settings`] if [`Settings::check`] fails.
    pub fn new(session: Session, settings: Settings, now: Instant) -> Result<Channel, FrameError> {
        settings.check()?;
        Ok(Channel {
            session,
            tokens: settings.bytes_burst,
            s: settings,
            created: now,
            last_rx: now,
            next_tick: now,
            tx_seq: 0,
            rx_seq: 0,
            partial: Zeroizing::new(Vec::new()),
            partial_since: None,
            queue: VecDeque::new(),
            queued: 0,
            offset: 0,
            tokens_at: now,
            closed: false,
        })
    }

    /// The Noise session (peer key, handshake hash, confirmation).
    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Bytes of updates that are queued and not sent yet.
    pub fn queued(&self) -> usize {
        self.queued.saturating_sub(self.offset)
    }

    /// Queues one update (1 to [`MAX_UPDATE`] bytes) for the next ticks.
    /// Error [`FrameError::QueueFull`] (the channel stays open) if the
    /// queue would hold more than [`Settings::max_queued`].
    pub fn queue(&mut self, update: &[u8]) -> Result<(), FrameError> {
        if self.closed {
            return Err(FrameError::Closed);
        }
        if update.is_empty() {
            return Err(FrameError::Malformed);
        }
        if update.len() > MAX_UPDATE {
            return Err(FrameError::TooLarge);
        }
        if self.queued.saturating_add(update.len()) > self.s.max_queued {
            return Err(FrameError::QueueFull);
        }
        self.queued += update.len();
        self.queue.push_back(Zeroizing::new(update.to_vec()));
        Ok(())
    }

    /// The stream bytes to send now: nothing before the next tick; at a
    /// tick the frames of the queue (up to the bytes of one tick) or one
    /// heartbeat. Each item is one length-prefixed message.
    pub fn poll_send(&mut self, now: Instant) -> Result<Vec<Vec<u8>>, FrameError> {
        self.check(now)?;
        if !self.session.is_confirmed() || now < self.next_tick {
            return Ok(Vec::new());
        }
        let next = self.next_tick.checked_add(self.s.tick);
        self.next_tick = match next {
            Some(t) if t > now => t,
            _ => now.checked_add(self.s.tick).unwrap_or(now),
        };
        let r = self.tick_frames();
        self.fail_on(r)
    }

    fn tick_frames(&mut self) -> Result<Vec<Vec<u8>>, FrameError> {
        if self.queue.is_empty() {
            let plain = Zeroizing::new(frame::encode(
                Kind::Heartbeat,
                false,
                self.tx_seq,
                &[],
                &self.s.classes,
            )?);
            return Ok(vec![self.encrypt(&plain)?]);
        }
        let budget = tick_budget(self.s.bytes_per_second, self.s.tick);
        let chunk_max = self.s.classes.largest() - FRAME_HEADER;
        let mut out = Vec::new();
        let mut spent = 0u64;
        while let Some(front) = self.queue.front() {
            let rest = front.get(self.offset..).unwrap_or(&[]);
            let take = rest.len().min(chunk_max);
            let class = self
                .s
                .classes
                .class_for(FRAME_HEADER + take)
                .ok_or(FrameError::TooLarge)?;
            let wire = (class + TAG_LEN + LEN_PREFIX) as u64;
            if !out.is_empty() && spent.saturating_add(wire) > budget {
                break;
            }
            let more = take < rest.len();
            let plain = Zeroizing::new(frame::encode(
                Kind::Data,
                more,
                self.tx_seq,
                &rest[..take],
                &self.s.classes,
            )?);
            out.push(self.encrypt(&plain)?);
            spent = spent.saturating_add(wire);
            if more {
                self.offset += take;
            } else if let Some(done) = self.queue.pop_front() {
                self.queued -= done.len();
                self.offset = 0;
            }
        }
        Ok(out)
    }

    fn encrypt(&mut self, plain: &[u8]) -> Result<Vec<u8>, FrameError> {
        if self.tx_seq >= REJECT_AFTER_MESSAGES {
            return Err(FrameError::Expired);
        }
        let mut buf = vec![0u8; plain.len() + TAG_LEN];
        let n = self.session.write(plain, &mut buf)?;
        buf.truncate(n);
        self.tx_seq += 1;
        frame::prefixed(&buf)
    }

    /// Reads one transport message (without its length prefix). Returns a
    /// complete update, or `None` for a heartbeat or a part of an update.
    pub fn receive(
        &mut self,
        msg: &[u8],
        now: Instant,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
        self.check(now)?;
        let r = self.receive_inner(msg, now);
        self.fail_on(r)
    }

    fn receive_inner(
        &mut self,
        msg: &[u8],
        now: Instant,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
        self.take_tokens(msg.len().saturating_add(LEN_PREFIX), now)?;
        if msg.len() > MAX_TRANSPORT {
            return Err(FrameError::TooLarge);
        }
        if msg.len() < MIN_TRANSPORT {
            return Err(FrameError::Malformed);
        }
        if self.rx_seq >= REJECT_AFTER_MESSAGES {
            return Err(FrameError::Expired);
        }
        let mut plain = Zeroizing::new(vec![0u8; msg.len()]);
        let n = self.session.read(msg, &mut plain, now)?;
        plain.truncate(n);
        let f = frame::decode(&plain)?;
        if f.seq != self.rx_seq {
            return Err(FrameError::Sequence);
        }
        self.rx_seq += 1;
        self.last_rx = now;
        match f.kind {
            Kind::Heartbeat if self.partial.is_empty() => Ok(None),
            Kind::Heartbeat => Err(FrameError::Malformed),
            Kind::Data => {
                if self.partial.len().saturating_add(f.body.len()) > MAX_UPDATE {
                    return Err(FrameError::TooLarge);
                }
                extend_zeroizing(&mut self.partial, f.body);
                if f.more {
                    self.partial_since.get_or_insert(now);
                    Ok(None)
                } else {
                    self.partial_since = None;
                    Ok(Some(std::mem::replace(
                        &mut self.partial,
                        Zeroizing::new(Vec::new()),
                    )))
                }
            }
        }
    }

    fn take_tokens(&mut self, n: usize, now: Instant) -> Result<(), FrameError> {
        let elapsed = now.saturating_duration_since(self.tokens_at);
        self.tokens_at = self.tokens_at.max(now);
        let add = tick_budget(self.s.bytes_per_second, elapsed);
        self.tokens = self.tokens.saturating_add(add).min(self.s.bytes_burst);
        let n = n as u64;
        if self.tokens < n {
            return Err(FrameError::RateExceeded);
        }
        self.tokens -= n;
        Ok(())
    }

    /// Checks the timers: the handshake timeout of an unconfirmed
    /// responder session, the keepalive time and the lifetime. Call it on
    /// a timer ([`Channel::next_wakeup`]); [`Channel::poll_send`] and
    /// [`Channel::receive`] call it too.
    pub fn check(&mut self, now: Instant) -> Result<(), FrameError> {
        if self.closed {
            return Err(FrameError::Closed);
        }
        let r = if self.session.is_expired(now) {
            Err(FrameError::Handshake(HandshakeError::Timeout))
        } else if now.saturating_duration_since(self.last_rx) > self.s.keepalive_timeout {
            Err(FrameError::KeepaliveTimeout)
        } else if now.saturating_duration_since(self.created) > self.s.lifetime {
            Err(FrameError::Expired)
        } else if self
            .partial_since
            .is_some_and(|t| now.saturating_duration_since(t) > self.s.update_timeout)
        {
            Err(FrameError::UpdateTimeout)
        } else {
            Ok(())
        };
        self.fail_on(r)
    }

    fn fail_on<T>(&mut self, r: Result<T, FrameError>) -> Result<T, FrameError> {
        if r.is_err() {
            self.closed = true;
            self.partial = Zeroizing::new(Vec::new());
            self.partial_since = None;
            self.queue.clear();
            self.queued = 0;
            self.offset = 0;
        }
        r
    }

    /// True on the initiator when it should make a new session: after
    /// [`Settings::rekey_after`] or [`REKEY_AFTER_MESSAGES`] in one
    /// direction. The old channel stays usable until the new one is
    /// confirmed or [`Settings::lifetime`] ends. The responder never
    /// starts a handshake.
    pub fn needs_rekey(&self, now: Instant) -> bool {
        self.session.is_initiator()
            && (now.saturating_duration_since(self.created) >= self.s.rekey_after
                || self.tx_seq >= REKEY_AFTER_MESSAGES
                || self.rx_seq >= REKEY_AFTER_MESSAGES)
    }

    /// The next time at which [`Channel::poll_send`] or [`Channel::check`]
    /// has something to do: the next tick (only once the session is
    /// confirmed; before that nothing is sent), and just after the
    /// handshake deadline of an unconfirmed session, the keepalive time,
    /// the lifetime and the deadline of a split update (the checks refuse
    /// only after these times).
    pub fn next_wakeup(&self) -> Instant {
        let after = |t: Option<Instant>| t.and_then(|t| t.checked_add(Duration::from_nanos(1)));
        let tick = self.session.is_confirmed().then_some(self.next_tick);
        let keepalive = after(self.last_rx.checked_add(self.s.keepalive_timeout));
        let end = after(self.created.checked_add(self.s.lifetime));
        let handshake = after(self.session.unconfirmed_deadline());
        let update = after(
            self.partial_since
                .and_then(|t| t.checked_add(self.s.update_timeout)),
        );
        [tick, keepalive, end, handshake, update]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(self.next_tick)
    }
}

/// Appends `data` to `buf`. When the capacity is too small it moves the
/// bytes to a new, larger buffer itself, so the old one is cleared on drop
/// (a plain `Vec` growth would leave a copy in freed memory).
fn extend_zeroizing(buf: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    let need = buf.len().saturating_add(data.len());
    if need > buf.capacity() {
        let mut grown = Zeroizing::new(Vec::with_capacity(need.max(buf.capacity() * 2)));
        grown.extend_from_slice(buf);
        *buf = grown;
    }
    buf.extend_from_slice(data);
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("session", &self.session)
            .field("tx_seq", &self.tx_seq)
            .field("rx_seq", &self.rx_seq)
            .field("queued", &self.queued)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// The id of a session in [`MemberSessions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(u64);

/// The confirmed sessions per member key, at most a fixed number each.
///
/// The responder adds a session after key confirmation, so only the
/// holder of the member key can add one. When a member is at its limit,
/// its oldest session is removed and returned, and the caller closes it:
/// a member that reconnects after a network loss (the old TCP connection
/// is still half open) is never locked out. A session of another member
/// is never removed. The number of keys is bounded by the members of the
/// manifest.
#[derive(Debug)]
pub struct MemberSessions {
    per_member: usize,
    next: u64,
    map: HashMap<[u8; 32], VecDeque<SessionId>>,
}

impl Default for MemberSessions {
    fn default() -> MemberSessions {
        MemberSessions {
            per_member: DEFAULT_SESSIONS_PER_MEMBER,
            next: 0,
            map: HashMap::new(),
        }
    }
}

impl MemberSessions {
    /// At most `per_member` sessions per key (1 to
    /// [`MAX_SESSIONS_PER_MEMBER`]).
    pub fn new(per_member: usize) -> Result<MemberSessions, FrameError> {
        if !(1..=MAX_SESSIONS_PER_MEMBER).contains(&per_member) {
            return Err(FrameError::Settings);
        }
        Ok(MemberSessions {
            per_member,
            ..MemberSessions::default()
        })
    }

    /// Adds a confirmed session of `member`. Returns its id and the id of
    /// the session that the caller must close, if the member was at its
    /// limit.
    pub fn add(&mut self, member: &[u8; 32]) -> (SessionId, Option<SessionId>) {
        let id = SessionId(self.next);
        self.next = self.next.wrapping_add(1);
        let list = self.map.entry(*member).or_default();
        let evicted = if list.len() >= self.per_member {
            list.pop_front()
        } else {
            None
        };
        list.push_back(id);
        (id, evicted)
    }

    /// Removes a session that ended. False if it was not there.
    pub fn remove(&mut self, member: &[u8; 32], id: SessionId) -> bool {
        let Some(list) = self.map.get_mut(member) else {
            return false;
        };
        let before = list.len();
        list.retain(|&x| x != id);
        let removed = list.len() != before;
        if list.is_empty() {
            self.map.remove(member);
        }
        removed
    }

    /// Sessions of `member`.
    pub fn count(&self, member: &[u8; 32]) -> usize {
        self.map.get(member).map_or(0, VecDeque::len)
    }
}

#[cfg(test)]
mod tests;
