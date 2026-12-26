//! Reading streams: order, gaps, duplicates and folds.
//!
//! A [`StreamReader`] keeps the last `seq` and the hash of the last event
//! per stream. It hands out each event once and in order:
//!
//! - the next event (`seq = last + 1` and the right `prev`) is applied,
//! - a gap applies nothing and asks for the missing events,
//! - a duplicate `(stream, seq)` is dropped; another event at a known
//!   `seq` is a fork and stops the stream,
//! - a wrong `prev` stops the stream,
//! - an event of an unknown type or version stops a forever stream at its
//!   `seq` and is kept; in the other streams it is dropped and counted.
//!
//! State is a fold over the events ([`Fold`]). A [`Snapshot`] is a cache
//! of that state and names the `seq` it includes.

use std::collections::{HashMap, VecDeque};
use std::ops::RangeInclusive;

use crate::event::{Event, Hash, StreamId};
use crate::limits::MAX_GAP;

/// How many hashes of the last events the reader keeps per stream, to
/// tell a duplicate from a fork.
///
/// An event whose `seq` is older than this window is dropped as a
/// duplicate without a check. Such a fork does not change what the reader
/// applies: the next events of the stream must chain to the events it
/// already has, or they stop it with a wrong `prev`.
pub const FORK_WINDOW: usize = 1024;

/// What the reader did with an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The next event of its stream: apply it.
    Apply(Event),
    /// The reader already has this event (same `(stream, seq)` and same
    /// hash); dropped.
    Duplicate,
    /// Events are missing. Nothing was applied: ask for `missing`, then
    /// offer them and this event again.
    ///
    /// `missing` holds at most [`MAX_GAP`] events, the first ones after
    /// the reader's head. A larger gap is asked for in parts: the event
    /// is offered again after each part and names the next part. So an
    /// event with a huge `seq` never makes a caller loop over a huge
    /// range.
    ///
    /// A stream that is not kept forever may have lost the missing events
    /// to retention. If the writer no longer has them, the caller skips
    /// forward with [`StreamReader::skip_to`]`(stream, seq - 1, prev)` of
    /// this event, offers it again, and starts its fold with
    /// [`Snapshot::at`]. A forever stream never joins in the middle.
    Gap {
        stream: StreamId,
        missing: RangeInclusive<u64>,
    },
    /// An event of an unknown type or version in a stream that is not
    /// kept forever: dropped and counted, the stream goes on.
    Dropped,
    /// The stream is stopped, now or before; nothing was applied. See
    /// [`StreamReader::stopped`].
    Stopped(StreamId),
}

/// Why a stream stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The event at `seq` has a `prev` that is not the hash of the event
    /// before it.
    WrongPrev { seq: u64 },
    /// An event of a forever stream that this build cannot read. It is
    /// kept, so that a newer build can go on from it.
    UnknownVersion(Box<Event>),
    /// Two different events at the same `seq`: `have` is the hash of the
    /// event the reader applied, `got` is the other one. Both are kept as
    /// evidence.
    Fork {
        seq: u64,
        have: Hash,
        got: Box<Event>,
    },
}

#[derive(Debug)]
struct Cursor {
    seq: u64,
    /// Hashes of the last events, up to [`FORK_WINDOW`]; the back one is
    /// the event at `seq`.
    recent: VecDeque<Hash>,
    stop: Option<Stop>,
}

impl Cursor {
    fn advance(&mut self, seq: u64, hash: Hash) {
        self.seq = seq;
        if self.recent.len() == FORK_WINDOW {
            self.recent.pop_front();
        }
        self.recent.push_back(hash);
    }

    fn head(&self) -> Hash {
        self.recent.back().copied().unwrap_or(Hash::ZERO)
    }

    /// The hash of the event at `seq`, if it is in the window.
    fn hash_at(&self, seq: u64) -> Option<Hash> {
        let back = usize::try_from(self.seq - seq).ok()?;
        let i = self.recent.len().checked_sub(1)?.checked_sub(back)?;
        self.recent.get(i).copied()
    }
}

/// Keeps the position of each stream. `known(type, version)` tells
/// whether this build can read an event type in a version.
pub struct StreamReader<K> {
    known: K,
    streams: HashMap<StreamId, Cursor>,
    dropped: u64,
}

impl<K: Fn(&str, u16) -> bool> StreamReader<K> {
    pub fn new(known: K) -> Self {
        StreamReader {
            known,
            streams: HashMap::new(),
            dropped: 0,
        }
    }

    /// Goes on after `seq`, whose event has the hash `head`, from the
    /// caller's own [`Snapshot`], which holds every event up to `seq`.
    /// Only for a stream that has applied nothing yet; otherwise it
    /// changes nothing and refuses (moving back would hand out applied
    /// events again, and a stopped stream keeps its [`Stop`] evidence).
    /// Never use it to skip events the reader has not seen: that is
    /// [`StreamReader::skip_to`], and only for retention streams.
    pub fn start_at(
        &mut self,
        stream: StreamId,
        seq: u64,
        head: Hash,
    ) -> Result<(), AlreadyStarted> {
        let fresh = |c: &Cursor| c.seq == 0 && c.recent.is_empty() && c.stop.is_none();
        if self.streams.get(&stream).is_some_and(|c| !fresh(c)) {
            return Err(AlreadyStarted);
        }
        self.set(stream, seq, head);
        Ok(())
    }

    /// Skips forward to after `seq`, whose event has the hash `head`: for a
    /// stream that is not kept forever, whose missing events are gone by
    /// retention. Refused for a forever stream, a stopped stream, and a
    /// `seq` that is not ahead of the reader.
    pub fn skip_to(
        &mut self,
        stream: StreamId,
        seq: u64,
        head: Hash,
    ) -> Result<(), AlreadyStarted> {
        let ok = !stream.is_forever()
            && match self.streams.get(&stream) {
                None => true,
                Some(c) => c.stop.is_none() && seq > c.seq,
            };
        if !ok {
            return Err(AlreadyStarted);
        }
        self.set(stream, seq, head);
        Ok(())
    }

    fn set(&mut self, stream: StreamId, seq: u64, head: Hash) {
        let recent = if seq == 0 {
            VecDeque::new()
        } else {
            VecDeque::from([head])
        };
        self.streams.insert(
            stream,
            Cursor {
                seq,
                recent,
                stop: None,
            },
        );
    }

    /// Takes one event and says what to do with it.
    ///
    /// The reader holds no keys. The caller must check the event's
    /// signature and writer before it offers the event; otherwise one
    /// forged event can stop a forever stream with a fork or a wrong
    /// `prev`.
    ///
    /// The reader keeps one cursor per stream that took a first event, so
    /// the number of streams is bounded by the writers the caller accepts.
    pub fn offer(&mut self, event: Event) -> Outcome {
        let e = event.envelope();
        let stream = e.stream.clone();
        // A new stream gets a cursor only when its first event comes, so
        // events that apply nothing do not grow the map.
        if e.seq > 1 && !self.streams.contains_key(&stream) {
            let last = (e.seq - 1).min(MAX_GAP as u64);
            return Outcome::Gap {
                stream,
                missing: 1..=last,
            };
        }
        let cur = self.streams.entry(stream.clone()).or_insert(Cursor {
            seq: 0,
            recent: VecDeque::new(),
            stop: None,
        });
        if cur.stop.is_some() {
            return Outcome::Stopped(stream);
        }
        if e.seq <= cur.seq {
            return match cur.hash_at(e.seq) {
                Some(have) if have != event.hash() => {
                    cur.stop = Some(Stop::Fork {
                        seq: e.seq,
                        have,
                        got: Box::new(event),
                    });
                    Outcome::Stopped(stream)
                }
                _ => Outcome::Duplicate,
            };
        }
        if e.seq > cur.seq + 1 {
            let first = cur.seq + 1;
            let last = (e.seq - 1).min(first.saturating_add(MAX_GAP as u64 - 1));
            return Outcome::Gap {
                stream,
                missing: first..=last,
            };
        }
        if e.prev != cur.head() {
            cur.stop = Some(Stop::WrongPrev { seq: e.seq });
            return Outcome::Stopped(stream);
        }
        if !(self.known)(&e.kind, e.version) {
            if stream.is_forever() {
                cur.stop = Some(Stop::UnknownVersion(Box::new(event)));
                return Outcome::Stopped(stream);
            }
            cur.advance(e.seq, event.hash());
            self.dropped += 1;
            return Outcome::Dropped;
        }
        cur.advance(e.seq, event.hash());
        Outcome::Apply(event)
    }

    /// The last `seq` handed out (or dropped) in `stream`; 0 for none.
    pub fn last_seq(&self, stream: &StreamId) -> u64 {
        self.streams.get(stream).map_or(0, |c| c.seq)
    }

    /// The hash of the event at [`StreamReader::last_seq`].
    pub fn head(&self, stream: &StreamId) -> Hash {
        self.streams.get(stream).map_or(Hash::ZERO, Cursor::head)
    }

    pub fn stopped(&self, stream: &StreamId) -> Option<&Stop> {
        self.streams.get(stream)?.stop.as_ref()
    }

    /// Events of unknown versions dropped from streams that are not kept
    /// forever.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// State that is a fold over the events of one stream.
pub trait Fold {
    /// Applies the next event. The caller gives the events in order and
    /// each one once (see [`Snapshot::apply`]).
    fn apply(&mut self, event: &Event);
}

/// Why [`Snapshot::apply`] refused an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotNext {
    WrongStream,
    WrongSeq { want: u64, got: u64 },
    WrongPrev,
}

/// [`StreamReader::start_at`] or [`StreamReader::skip_to`] was refused;
/// [`StreamReader::last_seq`] and [`StreamReader::stopped`] tell where the
/// stream is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlreadyStarted;

/// A cache of folded state: it includes the events up to `seq`, and
/// `head` is the hash of the event at `seq`. It can always be built again
/// from the events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot<S> {
    pub stream: StreamId,
    pub seq: u64,
    pub head: Hash,
    pub state: S,
}

impl<S: Fold> Snapshot<S> {
    /// The state before the first event.
    pub fn new(stream: StreamId, state: S) -> Self {
        Snapshot {
            stream,
            seq: 0,
            head: Hash::ZERO,
            state,
        }
    }

    /// State that already includes the events up to `seq`, for example
    /// after a reader joined a retention stream in the middle.
    pub fn at(stream: StreamId, seq: u64, head: Hash, state: S) -> Self {
        Snapshot {
            stream,
            seq,
            head,
            state,
        }
    }

    /// Folds the next event into the state.
    pub fn apply(&mut self, event: &Event) -> Result<(), NotNext> {
        self.next(event)?;
        self.state.apply(event);
        self.seq = event.envelope().seq;
        self.head = event.hash();
        Ok(())
    }

    /// Steps over the next event without folding it: for an event the
    /// reader answered with [`Outcome::Dropped`].
    pub fn skip(&mut self, event: &Event) -> Result<(), NotNext> {
        self.next(event)?;
        self.seq = event.envelope().seq;
        self.head = event.hash();
        Ok(())
    }

    fn next(&self, event: &Event) -> Result<(), NotNext> {
        let e = event.envelope();
        if e.stream != self.stream {
            return Err(NotNext::WrongStream);
        }
        // At seq u64::MAX no event can follow; `checked_add` keeps that
        // from overflowing.
        if self.seq.checked_add(1) != Some(e.seq) {
            return Err(NotNext::WrongSeq {
                want: self.seq.saturating_add(1),
                got: e.seq,
            });
        }
        if e.prev != self.head {
            return Err(NotNext::WrongPrev);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{self, Bytes};
    use crate::event::{ActorId, EnvelopeV1};

    const KIND: &str = "sockowl/test/thing";

    fn known(kind: &str, version: u16) -> bool {
        kind == KIND && version == 1
    }

    fn ledger() -> StreamId {
        StreamId::Ledger(ActorId::new("web1").unwrap())
    }

    fn telemetry() -> StreamId {
        StreamId::Telemetry(ActorId::new("web1").unwrap())
    }

    fn event(stream: &StreamId, seq: u64, prev: Hash, version: u16) -> Event {
        Event::encode(EnvelopeV1 {
            kind: KIND.into(),
            version,
            stream: stream.clone(),
            seq,
            prev,
            causation: None,
            issued_at: 1_700_000_000_000u64.wrapping_add(seq),
            body: Bytes(cbor::to_vec(&seq).unwrap()),
            sig: None,
        })
        .unwrap()
    }

    /// Events 1 to `n` of `stream`, chained by `prev`.
    fn chain(stream: &StreamId, n: u64) -> Vec<Event> {
        let mut out: Vec<Event> = Vec::new();
        for seq in 1..=n {
            let prev = out.last().map_or(Hash::ZERO, Event::hash);
            out.push(event(stream, seq, prev, 1));
        }
        out
    }

    fn seq_of(o: &Outcome) -> Option<u64> {
        match o {
            Outcome::Apply(e) => Some(e.envelope().seq),
            _ => None,
        }
    }

    #[test]
    fn events_in_order_are_applied() {
        let mut r = StreamReader::new(known);
        let c = chain(&ledger(), 5);
        for e in &c {
            assert!(matches!(r.offer(e.clone()), Outcome::Apply(_)));
        }
        assert_eq!(r.last_seq(&ledger()), 5);
        assert_eq!(r.head(&ledger()), c[4].hash());
    }

    #[test]
    fn a_duplicate_is_dropped() {
        let mut r = StreamReader::new(known);
        let c = chain(&ledger(), 3);
        r.offer(c[0].clone());
        r.offer(c[1].clone());
        assert_eq!(r.offer(c[1].clone()), Outcome::Duplicate);
        assert_eq!(r.offer(c[0].clone()), Outcome::Duplicate);
        assert_eq!(seq_of(&r.offer(c[2].clone())), Some(3));
    }

    #[test]
    fn same_seq_with_other_bytes_is_a_fork() {
        let mut r = StreamReader::new(known);
        let c = chain(&ledger(), 3);
        for e in &c {
            r.offer(e.clone());
        }
        // Same bytes: a duplicate, also for an older seq.
        assert_eq!(r.offer(c[2].clone()), Outcome::Duplicate);
        assert_eq!(r.offer(c[0].clone()), Outcome::Duplicate);
        // Same seq, other content.
        let mut other = c[1].envelope().clone();
        other.issued_at += 1;
        let other = Event::encode(other).unwrap();
        assert_eq!(r.offer(other.clone()), Outcome::Stopped(ledger()));
        assert_eq!(
            r.stopped(&ledger()),
            Some(&Stop::Fork {
                seq: 2,
                have: c[1].hash(),
                got: Box::new(other)
            })
        );
        assert_eq!(r.last_seq(&ledger()), 3);
    }

    #[test]
    fn a_fork_older_than_the_window_is_dropped() {
        let mut r = StreamReader::new(known);
        let c = chain(&telemetry(), FORK_WINDOW as u64 + 2);
        for e in &c {
            assert!(matches!(r.offer(e.clone()), Outcome::Apply(_)));
        }
        let mut old = c[0].envelope().clone();
        old.issued_at += 1;
        assert_eq!(r.offer(Event::encode(old).unwrap()), Outcome::Duplicate);
        let mut inside = c[2].envelope().clone();
        inside.issued_at += 1;
        let inside = Event::encode(inside).unwrap();
        assert_eq!(r.offer(inside), Outcome::Stopped(telemetry()));
    }

    #[test]
    fn a_huge_gap_is_asked_for_in_parts() {
        let mut r = StreamReader::new(known);
        let c = chain(&ledger(), 1);
        r.offer(c[0].clone());
        let far = event(&ledger(), u64::MAX, Hash([1; 32]), 1);
        assert_eq!(
            r.offer(far),
            Outcome::Gap {
                stream: ledger(),
                missing: 2..=MAX_GAP as u64 + 1
            }
        );
        let mut r = StreamReader::new(known);
        let far = event(&ledger(), u64::MAX, Hash([1; 32]), 1);
        assert_eq!(
            r.offer(far),
            Outcome::Gap {
                stream: ledger(),
                missing: 1..=MAX_GAP as u64
            }
        );
    }

    #[test]
    fn a_gap_asks_for_the_missing_events_and_applies_nothing() {
        let mut r = StreamReader::new(known);
        let c = chain(&ledger(), 5);
        r.offer(c[0].clone());
        assert_eq!(
            r.offer(c[4].clone()),
            Outcome::Gap {
                stream: ledger(),
                missing: 2..=4
            }
        );
        assert_eq!(r.last_seq(&ledger()), 1);
        for e in &c[1..] {
            assert!(matches!(r.offer(e.clone()), Outcome::Apply(_)));
        }
    }

    #[test]
    fn reordered_events_are_applied_in_order() {
        let mut r = StreamReader::new(known);
        let c = chain(&ledger(), 3);
        let mut applied = Vec::new();
        // 3, 1, 2, then 3 again after the gap answer.
        for i in [2, 0, 1, 2] {
            applied.extend(seq_of(&r.offer(c[i].clone())));
        }
        assert_eq!(applied, [1, 2, 3]);
    }

    #[test]
    fn a_wrong_prev_stops_the_stream() {
        let mut r = StreamReader::new(known);
        let c = chain(&ledger(), 3);
        r.offer(c[0].clone());
        let forged = event(&ledger(), 2, Hash([9; 32]), 1);
        assert_eq!(r.offer(forged), Outcome::Stopped(ledger()));
        assert_eq!(r.stopped(&ledger()), Some(&Stop::WrongPrev { seq: 2 }));
        assert_eq!(r.offer(c[1].clone()), Outcome::Stopped(ledger()));
        assert_eq!(r.last_seq(&ledger()), 1);
        // Other streams go on.
        let t = chain(&telemetry(), 1);
        assert!(matches!(r.offer(t[0].clone()), Outcome::Apply(_)));
    }

    #[test]
    fn an_unknown_version_stops_a_forever_stream_and_is_kept() {
        let mut r = StreamReader::new(known);
        let c = chain(&ledger(), 1);
        r.offer(c[0].clone());
        let newer = event(&ledger(), 2, c[0].hash(), 2);
        let next = event(&ledger(), 3, newer.hash(), 1);
        assert_eq!(r.offer(newer.clone()), Outcome::Stopped(ledger()));
        assert_eq!(
            r.stopped(&ledger()),
            Some(&Stop::UnknownVersion(Box::new(newer)))
        );
        assert_eq!(r.offer(next), Outcome::Stopped(ledger()));
        assert_eq!(r.last_seq(&ledger()), 1);
        assert_eq!(r.dropped(), 0);
    }

    #[test]
    fn an_unknown_version_in_telemetry_is_dropped_and_counted() {
        let mut r = StreamReader::new(known);
        let c = chain(&telemetry(), 1);
        r.offer(c[0].clone());
        let newer = event(&telemetry(), 2, c[0].hash(), 2);
        let next = event(&telemetry(), 3, newer.hash(), 1);
        assert_eq!(r.offer(newer), Outcome::Dropped);
        assert_eq!(r.dropped(), 1);
        assert_eq!(seq_of(&r.offer(next)), Some(3));
        assert_eq!(r.stopped(&telemetry()), None);
    }

    /// The seq of every folded event, in order.
    #[derive(Default, Debug, PartialEq, Eq)]
    struct Seqs(Vec<u64>);

    impl Fold for Seqs {
        fn apply(&mut self, event: &Event) {
            let seq: u64 = cbor::from_slice(&event.envelope().body.0).unwrap();
            self.0.push(seq);
        }
    }

    #[test]
    fn a_gap_near_the_last_seq_does_not_overflow() {
        let mut r = StreamReader::new(known);
        r.start_at(ledger(), u64::MAX - 10, Hash::ZERO).unwrap();
        let e = event(&ledger(), u64::MAX, Hash::ZERO, 1);
        match r.offer(e) {
            Outcome::Gap { missing, .. } => assert_eq!(missing, u64::MAX - 9..=u64::MAX - 1),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_retention_stream_can_be_joined_in_the_middle() {
        let s: StreamId = "telemetry/web1".parse().unwrap();
        let c = chain(&s, 6);
        let mut r = StreamReader::new(known);
        assert!(matches!(r.offer(c[4].clone()), Outcome::Gap { .. }));
        let e = c[4].envelope();
        r.skip_to(s.clone(), e.seq - 1, e.prev).unwrap();
        assert!(matches!(r.offer(c[4].clone()), Outcome::Apply(_)));
        assert!(matches!(r.offer(c[5].clone()), Outcome::Apply(_)));
    }

    #[test]
    fn a_retention_stream_skips_forward_after_falling_behind() {
        let s: StreamId = "telemetry/web1".parse().unwrap();
        let c = chain(&s, 8);
        let mut r = StreamReader::new(known);
        assert!(matches!(r.offer(c[0].clone()), Outcome::Apply(_)));
        assert!(matches!(r.offer(c[6].clone()), Outcome::Gap { .. }));
        // Back or to the same seq is refused, forward works.
        assert_eq!(r.skip_to(s.clone(), 1, c[0].hash()), Err(AlreadyStarted));
        let e = c[6].envelope();
        r.skip_to(s.clone(), e.seq - 1, e.prev).unwrap();
        assert!(matches!(r.offer(c[6].clone()), Outcome::Apply(_)));
        let mut snap = Snapshot::at(s, e.seq - 1, e.prev, Seqs::default());
        snap.apply(&c[6]).unwrap();
        assert_eq!(snap.state.0, [7]);
    }

    #[test]
    fn a_forever_stream_never_skips_forward() {
        let c = chain(&ledger(), 3);
        let mut r = StreamReader::new(known);
        assert!(matches!(r.offer(c[0].clone()), Outcome::Apply(_)));
        assert_eq!(r.skip_to(ledger(), 2, c[1].hash()), Err(AlreadyStarted));
        let mut fresh = StreamReader::new(known);
        assert_eq!(fresh.skip_to(ledger(), 2, c[1].hash()), Err(AlreadyStarted));
    }

    #[test]
    fn a_snapshot_skips_a_dropped_event() {
        let s: StreamId = "telemetry/web1".parse().unwrap();
        let mut c = chain(&s, 1);
        c.push(event(&s, 2, c[0].hash(), 99));
        c.push(event(&s, 3, c[1].hash(), 1));
        let mut r = StreamReader::new(known);
        let mut snap = Snapshot::new(s, Seqs::default());
        for e in &c {
            match r.offer(e.clone()) {
                Outcome::Apply(e) => snap.apply(&e).unwrap(),
                Outcome::Dropped => snap.skip(e).unwrap(),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!((snap.seq, snap.state.0.as_slice()), (3, &[1, 3][..]));
    }

    #[test]
    fn gaps_in_unknown_streams_keep_no_state() {
        let mut r = StreamReader::new(known);
        for i in 0..100 {
            let s: StreamId = format!("telemetry/h{i}").parse().unwrap();
            assert!(matches!(
                r.offer(event(&s, 5, Hash::ZERO, 1)),
                Outcome::Gap { .. }
            ));
        }
        assert!(r.streams.is_empty());
    }

    #[test]
    fn start_at_works_after_only_a_gap() {
        let c = chain(&ledger(), 5);
        let mut r = StreamReader::new(known);
        assert!(matches!(r.offer(c[4].clone()), Outcome::Gap { .. }));
        r.start_at(ledger(), 3, c[2].hash()).unwrap();
        assert!(matches!(r.offer(c[3].clone()), Outcome::Apply(_)));
        assert!(matches!(r.offer(c[4].clone()), Outcome::Apply(_)));
    }

    #[test]
    fn start_at_does_not_move_a_known_stream_back() {
        let c = chain(&ledger(), 5);
        let mut r = StreamReader::new(known);
        for e in &c {
            assert!(matches!(r.offer(e.clone()), Outcome::Apply(_)));
        }
        assert_eq!(r.start_at(ledger(), 2, c[1].hash()), Err(AlreadyStarted));
        assert!(matches!(r.offer(c[2].clone()), Outcome::Duplicate));
    }

    #[test]
    fn start_at_keeps_a_stopped_stream_stopped() {
        let c = chain(&ledger(), 2);
        let mut r = StreamReader::new(known);
        assert!(matches!(r.offer(c[0].clone()), Outcome::Apply(_)));
        let wrong = event(&ledger(), 2, Hash::ZERO, 1);
        assert!(matches!(r.offer(wrong), Outcome::Stopped(_)));
        assert_eq!(r.start_at(ledger(), 1, c[0].hash()), Err(AlreadyStarted));
        assert!(matches!(r.stopped(&ledger()), Some(Stop::WrongPrev { .. })));
        assert!(matches!(r.offer(c[1].clone()), Outcome::Stopped(_)));
    }

    #[test]
    fn a_snapshot_at_the_last_seq_takes_no_more_events() {
        let mut snap = Snapshot::new(ledger(), Seqs::default());
        snap.seq = u64::MAX;
        let e = event(&ledger(), 1, Hash::ZERO, 1);
        assert_eq!(
            snap.apply(&e),
            Err(NotNext::WrongSeq {
                want: u64::MAX,
                got: 1
            })
        );
    }

    #[test]
    fn a_snapshot_names_its_seq_and_goes_on_from_it() {
        let c = chain(&ledger(), 6);
        let mut full = Snapshot::new(ledger(), Seqs::default());
        for e in &c {
            full.apply(e).unwrap();
        }
        let mut snap = Snapshot::new(ledger(), Seqs::default());
        for e in &c[..3] {
            snap.apply(e).unwrap();
        }
        assert_eq!((snap.seq, snap.head), (3, c[2].hash()));

        // A reader starts after the snapshot and hands out the rest.
        let mut r = StreamReader::new(known);
        r.start_at(ledger(), snap.seq, snap.head).unwrap();
        for e in &c {
            if let Outcome::Apply(e) = r.offer(e.clone()) {
                snap.apply(&e).unwrap();
            }
        }
        assert_eq!(snap, full);
        assert_eq!(full.state.0, [1, 2, 3, 4, 5, 6]);

        assert_eq!(
            snap.apply(&c[0]),
            Err(NotNext::WrongSeq { want: 7, got: 1 })
        );
        let mut empty = Snapshot::new(ledger(), Seqs::default());
        assert_eq!(empty.apply(&event(&ledger(), 1, Hash::ZERO, 1)), Ok(()));
        assert_eq!(
            empty.apply(&event(&ledger(), 2, Hash([1; 32]), 1)),
            Err(NotNext::WrongPrev)
        );
        assert_eq!(
            empty.apply(&chain(&telemetry(), 1)[0]),
            Err(NotNext::WrongStream)
        );
    }

    /// A small PRNG (splitmix64) with a fixed seed, so that each run of
    /// the property test sees the same cases.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Invariant 4: every event a reader hands out of a forever stream has
    /// `seq = previous + 1` and the correct `prev` hash, whatever the
    /// network does: reorder, repeat, lose (and resend on a gap) or forge
    /// events. Without a forged event, every event is handed out.
    #[test]
    fn invariant_4_holds_for_any_delivery_order() {
        let mut rng = Rng(0x5eed_0f50_c001_4100);
        let streams = [
            StreamId::Manifest,
            ledger(),
            StreamId::Alive(ActorId::new("ctl").unwrap()),
        ];
        for _ in 0..300 {
            let chains: Vec<Vec<Event>> = streams
                .iter()
                .map(|s| chain(s, 1 + rng.below(20)))
                .collect();
            let mut net: Vec<Event> = chains.iter().flatten().cloned().collect();
            // Lose some events; the reader asks for them on a gap.
            net.retain(|_| rng.below(8) != 0);
            let forge = rng.below(4) == 0;
            let mut forged_stream = None;
            if forge {
                let i = rng.below(streams.len() as u64) as usize;
                let seq = 1 + rng.below(chains[i].len() as u64);
                // A fork: another event with the same seq. Its prev is
                // wrong, or for seq 1 its content differs.
                let mut fork = event(&streams[i], seq, Hash::ZERO, 1).envelope().clone();
                fork.causation = Some(Hash([0xee; 32]));
                if seq > 1 {
                    fork.prev = Hash([0xee; 32]);
                }
                net.push(Event::encode(fork).unwrap());
                forged_stream = Some(i);
            }

            let mut r = StreamReader::new(known);
            let mut applied: Vec<Vec<Event>> = vec![Vec::new(); streams.len()];
            let mut steps = 0;
            loop {
                if net.is_empty() {
                    // The writer sends what is after the reader's head,
                    // as when the reader asks for news.
                    for (i, s) in streams.iter().enumerate() {
                        if r.stopped(s).is_none() {
                            let have = r.last_seq(s) as usize;
                            net.extend(chains[i][have..].iter().cloned());
                        }
                    }
                    if net.is_empty() {
                        break;
                    }
                }
                steps += 1;
                assert!(steps < 100_000, "delivery does not end");
                let e = net.swap_remove(rng.below(net.len() as u64) as usize);
                if rng.below(10) == 0 {
                    net.push(e.clone()); // delivered twice
                }
                let i = streams
                    .iter()
                    .position(|s| s == &e.envelope().stream)
                    .unwrap();
                match r.offer(e.clone()) {
                    Outcome::Apply(e) => applied[i].push(e),
                    Outcome::Gap { missing, .. } => {
                        for seq in missing {
                            net.push(chains[i][seq as usize - 1].clone());
                        }
                        net.push(e);
                    }
                    Outcome::Duplicate | Outcome::Stopped(_) => {}
                    Outcome::Dropped => panic!("nothing is unknown here"),
                }
            }

            for (i, got) in applied.iter().enumerate() {
                let mut prev = Hash::ZERO;
                for (n, e) in got.iter().enumerate() {
                    assert_eq!(e.envelope().seq, n as u64 + 1);
                    assert_eq!(e.envelope().prev, prev);
                    prev = e.hash();
                }
                if forged_stream != Some(i) {
                    assert_eq!(got, &chains[i], "stream {i} not complete");
                    assert_eq!(r.stopped(&streams[i]), None);
                }
            }
        }
    }
}
