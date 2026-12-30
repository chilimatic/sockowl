//! Head beacons, state statements and writes that wait for a newer
//! manifest head, as `sockowld` keeps them (step S25).
//!
//! - [`Beacons`]: the last counted head beacon of each controller, by the
//!   monotonic clock. Only a beacon for the host's current head counts.
//!   Check 7 of a write passes when one of them is an active controller
//!   of the host's head and came in the beacon window
//!   (`Timing::beacon_window`).
//! - [`Statements`]: the counter of the state statements, stored in
//!   [`STATE_FILE`] before each statement goes out, so it never goes down,
//!   also over a restart; and when the next statement is due.
//! - [`Parked`]: signed writes whose head the host does not have yet. The
//!   host asks the hub for the newer head (an early state statement: the
//!   hub sends the versions after the head it names) and checks each such
//!   write again when a new head is in force. At most [`MAX_PARKED`]
//!   writes, [`MAX_PARKED_PER_SIGNER`] of one signer, each for at most
//!   [`FETCH_WAIT`]; then it is refused with "unknown head". Only writes
//!   whose signature checked wait: one whose signer is not known at the
//!   host's head is dropped, and the hub sends it again once the host
//!   states the newer head (owner decision 2026-12-30).
//! - [`Forgeries`]: writes and beacons whose signer is known at the
//!   host's head but whose signature fails. The hub checks signatures
//!   before it passes them on, so each one means a hub or relay that
//!   changed them, or a bug: a journal warning and a red problem (owner
//!   decision 2026-12-30).

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sockowl_fleet::chain::Chain;
use sockowl_fleet::keyfile::{self, Replace};
use sockowl_fleet::statement::{self, BeaconV1, Timing};
use sockowl_fleet::write;
use sockowl_proto::Hash;
use sockowl_proto::event::ActorId;
use sockowl_proto::ledger::RevisionV1;

/// The file in the fleet state directory with the counter of the last
/// state statement.
pub(crate) const STATE_FILE: &str = "state.counter";

/// A statement after a change, or one that asks for a newer head, goes
/// out at most this often; the regular one every `Timing::state_every`.
pub(crate) const STATE_MIN_GAP: Duration = Duration::from_secs(5);

/// Writes that wait for a newer head, in all.
pub(crate) const MAX_PARKED: usize = 16;

/// Writes of one signer that wait for a newer head.
pub(crate) const MAX_PARKED_PER_SIGNER: usize = 4;

/// Longest wait of a write for its head: then it is refused with
/// "unknown head". Far below the life of a write (5 minutes).
pub(crate) const FETCH_WAIT: Duration = Duration::from_secs(30);

/// How long the red problem of a bad signature stays after the last one.
pub(crate) const FORGED_SHOWN: Duration = Duration::from_secs(24 * 3600);

/// At most one journal warning of bad signatures per this time; the
/// next one counts the lines not logged.
pub(crate) const FORGED_LOG_EVERY: Duration = Duration::from_secs(10);

/// Why a beacon is not taken.
#[derive(Debug, PartialEq)]
pub(crate) enum Refused {
    /// Bad for a reason that names no forgery.
    Bad(String),
    /// Its signer is known at the host's head, its signature fails: the
    /// claimed signer.
    Forged(ActorId),
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Refused::Bad(why)
    }
}

impl From<&str> for Refused {
    fn from(why: &str) -> Self {
        Refused::Bad(why.to_string())
    }
}

/// What a checked beacon says about its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Counted {
    /// The host's head: it counts for check 7.
    Current,
    /// A head the host does not have: it does not count, and the host
    /// fetches that head. The next beacon counts once the head is here.
    Newer,
}

/// The beacons of each controller: when its last counted one came (None:
/// none counted yet), and the counter of its last checked one.
#[derive(Debug, Default)]
pub(crate) struct Beacons {
    seen: HashMap<ActorId, (Option<Instant>, u64)>,
}

impl Beacons {
    /// Checks a beacon on the host's chain. It counts only for the host's
    /// head; one for a head the host does not have ([`Counted::Newer`])
    /// keeps its counter but does not count. Err with the reason when it
    /// is refused: a bad signature or signer (only an active controller
    /// counts), a time outside the bounds of this clock, a counter not
    /// above the last checked one of its signer, or a head older than the
    /// host's (that controller has to sync first). Ok(None): the signer
    /// is not known (or no controller, or has another key) at the host's
    /// head and the beacon names a head the host does not have; the signer
    /// may be new there, so the host fetches that head. Nothing of such a
    /// beacon is kept: its signature could not be checked.
    pub(crate) fn take(&mut self, chain: &Chain, bytes: &[u8], now: Instant, now_ms: u64, timing: &Timing) -> Result<Option<(ActorId, Counted)>, Refused> {
        use statement::StatementError as E;
        let unchecked = statement::unchecked_beacon_ref(bytes);
        let b: BeaconV1 = match statement::verify_beacon(chain.state(), None, bytes) {
            Ok(b) => b,
            Err(E::UnknownSigner | E::NotController | E::Signature(_))
                if unchecked.as_ref().is_some_and(|(_, h)| !write::knows_head(chain, h)) =>
            {
                return Ok(None);
            }
            // The signer is known at the host's head and the beacon names
            // that head: a forgery. One for an older head may be signed
            // with a key changed since: no forgery (code review CR-14).
            Err(e @ E::Signature(sockowl_fleet::sign::SignError::BadSignature)) => {
                return Err(match unchecked {
                    Some((by, h)) if h == chain.head() => Refused::Forged(by),
                    _ => e.to_string().into(),
                });
            }
            // Decode errors name parts of the input: never logged.
            Err(E::Cbor(_)) => return Err("malformed beacon".into()),
            Err(e) => return Err(e.to_string().into()),
        };
        timing.beacon_time(b.time, now_ms)?;
        if self.seen.get(&b.by).is_some_and(|(_, c)| b.counter <= *c) {
            return Err("beacon counter not above the last one of this controller (replay)".into());
        }
        let counted = if b.head == chain.head() {
            Counted::Current
        } else if (0..chain.seq()).any(|s| chain.hash_at(s) == Some(b.head)) {
            return Err("the beacon names an older manifest head than this host's".into());
        } else {
            Counted::Newer
        };
        let e = self.seen.entry(b.by.clone()).or_insert((None, 0));
        e.1 = b.counter;
        if counted == Counted::Current {
            e.0 = Some(now);
        }
        Ok(Some((b.by, counted)))
    }

    /// Check 7: a beacon of a controller that is active on `chain` came
    /// in the last `window` by the monotonic clock.
    pub(crate) fn recent(&self, chain: &Chain, now: Instant, window: Duration) -> bool {
        self.seen
            .iter()
            .any(|(by, (t, _))| t.is_some_and(|t| now.saturating_duration_since(t) < window) && chain.state().member(by).is_some_and(write::active_controller))
    }

    /// Tests only: a beacon of `by` counted at `at`.
    #[cfg(test)]
    pub(crate) fn seen_at(&mut self, by: ActorId, at: Instant) {
        let n = self.seen.get(&by).map_or(0, |(_, c)| c + 1);
        self.seen.insert(by, (Some(at), n));
    }
}

/// The state statements of this host.
#[derive(Debug)]
pub(crate) struct Statements {
    file: PathBuf,
    /// The counter of the last statement; Err: the file is damaged, and no
    /// statement goes out (a lower counter would be refused anyway).
    counter: Result<u64, String>,
    sent: Option<Instant>,
    /// The revision and head of the last statement.
    last: Option<(RevisionV1, Hash)>,
    /// A newer head is wanted: the next statement goes out early.
    fetch: bool,
}

impl Statements {
    /// Reads the counter from `dir`: none is 0.
    pub(crate) fn load(dir: &Path) -> Statements {
        let file = dir.join(STATE_FILE);
        let counter = match std::fs::read_to_string(&file) {
            Ok(t) => t.trim().parse().map_err(|_| format!("{}: not a number", file.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(format!("{}: {e}", file.display())),
        };
        Statements { file, counter, sent: None, last: None, fetch: false }
    }

    /// Why no statement goes out; None when they do.
    pub(crate) fn problem(&self) -> Option<String> {
        self.counter.as_ref().err().map(|e| format!("no state statements: the counter cannot be read: {e}"))
    }

    /// Asks for an early statement: the hub sends the versions after the
    /// head it names.
    pub(crate) fn want_head(&mut self) {
        self.fetch = true;
    }

    /// The counter of the next statement if one is due now for `rev` and
    /// `head`, stored before it is returned. Due: none sent yet, every
    /// `every`, and after a change or for a fetch at most every
    /// [`STATE_MIN_GAP`]. The counter is the larger of the stored one
    /// plus 1 and the wall clock `now_ms`: a lost counter file does not
    /// start again at 1 (the hub would drop every statement below the
    /// counter it stored).
    pub(crate) fn next(&mut self, rev: RevisionV1, head: Hash, now: Instant, now_ms: u64, every: Duration) -> Option<u64> {
        let since = self.sent.map(|t| now.saturating_duration_since(t));
        let changed = self.last != Some((rev, head));
        let due = match since {
            None => true,
            Some(d) => d >= every || ((changed || self.fetch) && d >= STATE_MIN_GAP),
        };
        if !due {
            return None;
        }
        let n = self.counter.as_ref().ok()?.checked_add(1)?.max(now_ms);
        if let Err(e) = keyfile::write_file(&self.file, format!("{n}\n").as_bytes(), 0o600, Replace::Yes) {
            // Tried again at the next round; a counter that is not stored
            // is never used.
            eprintln!("sockowld: state statement counter {}: {e}", self.file.display());
            self.sent = Some(now);
            return None;
        }
        self.counter = Ok(n);
        self.sent = Some(now);
        self.last = Some((rev, head));
        self.fetch = false;
        Some(n)
    }
}

/// The writes and beacons with a bad signature of a signer known at the
/// host's head, kept in memory.
#[derive(Debug, Default)]
pub(crate) struct Forgeries {
    /// Since the first one after a quiet `FORGED_SHOWN`.
    n: u64,
    since_ms: u64,
    last: Option<Instant>,
    last_by: String,
    logged: Option<Instant>,
    not_logged: u64,
}

impl Forgeries {
    /// Records one: a `kind` ("write" or "beacon") that claims `by`, with
    /// the hash of its signed map if a write. The journal warning when one
    /// is due (at most one per `FORGED_LOG_EVERY`).
    pub(crate) fn record(&mut self, kind: &str, by: &ActorId, write: Option<Hash>, now: Instant, now_ms: u64) -> Option<String> {
        if self.last.is_none_or(|t| now.saturating_duration_since(t) >= FORGED_SHOWN) {
            self.n = 0;
            self.since_ms = now_ms;
        }
        self.n += 1;
        self.last = Some(now);
        self.last_by = by.as_str().to_string();
        if self.logged.is_some_and(|t| now.saturating_duration_since(t) < FORGED_LOG_EVERY) {
            self.not_logged += 1;
            return None;
        }
        self.logged = Some(now);
        let hash = write.map(|h| format!(" {h}")).unwrap_or_default();
        let more = match std::mem::take(&mut self.not_logged) {
            0 => String::new(),
            n => format!(" ({n} more not logged)"),
        };
        Some(format!(
            "fleet {kind}{hash} with a bad signature, claimed signer {}: the hub or relay may be compromised{more}",
            sockowl_proto::rawstr::sanitize(by.as_str())
        ))
    }

    /// The red problem while the last one is less than `FORGED_SHOWN` ago.
    pub(crate) fn problem(&self, now: Instant) -> Option<String> {
        let last = self.last?;
        if now.saturating_duration_since(last) >= FORGED_SHOWN {
            return None;
        }
        Some(format!(
            "{} fleet writes/beacons with a bad signature since {}, last claimed signer {}: the hub or relay may be compromised",
            self.n,
            crate::rulefile::utc(self.since_ms / 1000),
            sockowl_proto::rawstr::sanitize(&self.last_by)
        ))
    }
}

/// A signed write that waits for its head.
#[derive(Debug)]
pub(crate) struct Waiting {
    pub(crate) bytes: Vec<u8>,
    pub(crate) by: ActorId,
    /// The hash of the signed map.
    pub(crate) write: Hash,
    pub(crate) until: Instant,
}

/// The writes that wait for a newer head, oldest first.
#[derive(Debug, Default)]
pub(crate) struct Parked {
    q: VecDeque<Waiting>,
}

impl Parked {
    /// Keeps a write of `by` (hash `write`) until a new head is in force,
    /// at most until `until`. Err with the reason when there is no room;
    /// a write that waits already is not kept twice (Ok).
    pub(crate) fn park(&mut self, w: Waiting) -> Result<(), &'static str> {
        if self.q.iter().any(|x| x.by == w.by && x.write == w.write) {
            return Ok(());
        }
        if self.q.len() >= MAX_PARKED {
            return Err("too many writes wait for a newer manifest head");
        }
        if self.q.iter().filter(|x| x.by == w.by).count() >= MAX_PARKED_PER_SIGNER {
            return Err("too many writes of this controller wait for a newer manifest head");
        }
        self.q.push_back(w);
        Ok(())
    }

    /// All waiting writes, to check them again.
    pub(crate) fn take_all(&mut self) -> Vec<Waiting> {
        self.q.drain(..).collect()
    }

    /// The writes whose wait ended at `now`.
    pub(crate) fn expired(&mut self, now: Instant) -> Vec<Waiting> {
        let (gone, kept): (Vec<_>, Vec<_>) = self.q.drain(..).partition(|w| now >= w.until);
        self.q = kept.into();
        gone
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.q.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(by: &str, n: u8, until: Instant) -> Waiting {
        Waiting { bytes: vec![n], by: ActorId::new(by).unwrap(), write: Hash([n; 32]), until }
    }

    /// The queue of waiting writes is bounded in all and per signer, keeps
    /// a write once, and gives back the expired ones.
    #[test]
    fn parked_writes_are_bounded() {
        let t0 = Instant::now();
        let mut p = Parked::default();
        for n in 0..MAX_PARKED_PER_SIGNER as u8 {
            p.park(w("a", n, t0 + FETCH_WAIT)).unwrap();
        }
        p.park(w("a", 0, t0 + FETCH_WAIT)).unwrap();
        assert_eq!(p.len(), MAX_PARKED_PER_SIGNER, "the same write once");
        assert!(p.park(w("a", 99, t0)).is_err(), "per signer");
        for (i, n) in (100..).take(MAX_PARKED - MAX_PARKED_PER_SIGNER).enumerate() {
            p.park(w(&format!("b{}", i / MAX_PARKED_PER_SIGNER), n, t0)).unwrap();
        }
        assert!(p.park(w("z", 1, t0)).is_err(), "in all");
        let gone = p.expired(t0);
        assert_eq!(gone.len(), MAX_PARKED - MAX_PARKED_PER_SIGNER);
        assert_eq!(p.len(), MAX_PARKED_PER_SIGNER);
        assert_eq!(p.take_all().len(), MAX_PARKED_PER_SIGNER);
        assert_eq!(p.len(), 0);
    }

    /// Owner decision 2026-12-30: a bad signature gives a journal warning
    /// at most every FORGED_LOG_EVERY (the next counts the others) and a
    /// red problem that names the count, the first time and the last
    /// claimed signer, and goes FORGED_SHOWN after the last one.
    #[test]
    fn forgeries_warn_and_stay_shown_for_a_day() {
        let t0 = Instant::now();
        let mut f = Forgeries::default();
        assert_eq!(f.problem(t0), None);
        let a = ActorId::new("alice").unwrap();
        let line = f.record("write", &a, Some(Hash([1; 32])), t0, 0).unwrap();
        assert!(line.contains("write 0101") && line.contains("alice") && line.contains("compromised"), "{line}");
        assert_eq!(f.record("beacon", &ActorId::new("bob").unwrap(), None, t0 + Duration::from_secs(1), 1000), None);
        let line = f.record("beacon", &a, None, t0 + FORGED_LOG_EVERY, 10_000).unwrap();
        assert!(line.ends_with("(1 more not logged)"), "{line}");
        let p = f.problem(t0 + FORGED_LOG_EVERY).unwrap();
        assert!(p.starts_with("3 fleet writes/beacons with a bad signature since 1970-01-01T00:00:00Z, last claimed signer alice"), "{p}");
        assert!(f.problem(t0 + FORGED_LOG_EVERY + FORGED_SHOWN - Duration::from_secs(1)).is_some());
        assert_eq!(f.problem(t0 + FORGED_LOG_EVERY + FORGED_SHOWN), None);
        // After a quiet day the count starts again.
        let later = t0 + FORGED_LOG_EVERY + FORGED_SHOWN;
        f.record("write", &a, None, later, 90_000_000);
        assert!(f.problem(later).unwrap().starts_with("1 fleet writes/beacons with a bad signature since 1970-01-02T01:00:00Z"));
    }

    /// The counter is stored before a statement goes out and grows over a
    /// restart; statements are due at the start, every `state_every`, and
    /// early after a change or for a fetch, but not more often than
    /// STATE_MIN_GAP. A damaged counter file stops them.
    #[test]
    fn statement_counter_never_goes_down() {
        let d = super::super::tests::Dir::new("state-counter");
        let t0 = Instant::now();
        let every = Timing::default().state_every;
        let rev = RevisionV1 { counter: 1, hash: Hash([1; 32]) };
        let mut s = Statements::load(&d.0);
        assert_eq!(s.next(rev, Hash::ZERO, t0, 0, every), Some(1));
        assert_eq!(s.next(rev, Hash::ZERO, t0 + STATE_MIN_GAP, 0, every), None, "nothing changed");
        let rev2 = RevisionV1 { counter: 2, hash: Hash([2; 32]) };
        assert_eq!(s.next(rev2, Hash::ZERO, t0 + Duration::from_secs(1), 0, every), None, "not before the gap");
        assert_eq!(s.next(rev2, Hash::ZERO, t0 + STATE_MIN_GAP, 0, every), Some(2), "after a change");
        s.want_head();
        assert_eq!(s.next(rev2, Hash::ZERO, t0 + 2 * STATE_MIN_GAP, 0, every), Some(3), "a fetch");
        assert_eq!(s.next(rev2, Hash::ZERO, t0 + 2 * STATE_MIN_GAP + every, 0, every), Some(4), "every minute");
        let short = Duration::from_secs(10);
        assert_eq!(s.next(rev2, Hash::ZERO, t0 + 2 * STATE_MIN_GAP + every + short, 0, short), Some(5), "a shorter setting");
        assert_eq!(std::fs::read_to_string(d.0.join(STATE_FILE)).unwrap(), "5\n");
        let mut again = Statements::load(&d.0);
        assert_eq!(again.next(rev2, Hash::ZERO, t0, 0, every), Some(6), "a restart goes on");
        std::fs::write(d.0.join(STATE_FILE), "x").unwrap();
        let mut bad = Statements::load(&d.0);
        assert!(bad.problem().is_some());
        assert_eq!(bad.next(rev2, Hash::ZERO, t0, 0, every), None);
    }

    /// S25-SEC-8: the counter is at least the wall clock in ms, so a lost
    /// counter file does not start again at 1; a clock behind the stored
    /// counter still grows it by one.
    #[test]
    fn a_lost_statement_counter_goes_on_from_the_clock() {
        let d = super::super::tests::Dir::new("state-counter-lost");
        let t0 = Instant::now();
        let every = Timing::default().state_every;
        let rev = RevisionV1 { counter: 1, hash: Hash([1; 32]) };
        let now_ms = 1_798_329_700_000;
        let mut s = Statements::load(&d.0);
        assert_eq!(s.next(rev, Hash::ZERO, t0, now_ms, every), Some(now_ms));
        assert_eq!(s.next(rev, Hash::ZERO, t0 + every, now_ms - 5, every), Some(now_ms + 1), "a clock step back");
        std::fs::remove_file(d.0.join(STATE_FILE)).unwrap();
        let mut lost = Statements::load(&d.0);
        assert_eq!(lost.next(rev, Hash::ZERO, t0, now_ms + 60_000, every), Some(now_ms + 60_000), "above all sent before");
        assert_eq!(std::fs::read_to_string(d.0.join(STATE_FILE)).unwrap(), format!("{}\n", now_ms + 60_000));
    }
}
