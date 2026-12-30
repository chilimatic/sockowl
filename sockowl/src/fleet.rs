//! `sockowld`'s part of the fleet (cargo feature `fleet`): the verified
//! manifest head, the fleet guard entries built from it, the addresses
//! the relay may reach, and the fleet requests of the local socket.
//!
//! `sockowld` opens no network socket for this. The relay (`sockowl-relay`)
//! talks to the hub and passes manifest data as bytes (a genesis file or a
//! segment of chain versions); `sockowl_fleet::host` checks them
//! (signatures, rules, pinned fleet, the head they extend) before anything
//! is stored or used, and a new head updates the guard entries. See "Process layout" in docs/MULTIHOST.md.
//!
//! Signed writes of the controllers (step S23) come from the relay as
//! `FleetWrite`. `sockowld` checks them in the order of the design
//! ("Signed writes"): checks 1 to 7 in `sockowl_fleet::write::check` (so
//! the nonce is used before any later refusal, also while Stuck); then
//! that the ledger takes writes, the class by the kind of request
//! (`Request::write_class`) and the rule count of a request-key write,
//! the content binding of a host block removal, the rules for writes
//! that change no rules (no `base_rev`, not on a read-only host), and the
//! rate limit (check 10, by rules). The request then runs with a
//! `WriteGate` (`Monitor::fleet_request`): `base_rev` (check 11), the
//! class by the rule diff (check 8), the free rule slots and the content
//! binding of rules and answers (check 9, the monitor's own) are checked
//! on the prepared change, before the ledger entry. The outcome comes
//! from the request as Ok or Err, never from its text. Every write,
//! applied or refused, is logged with the controller's name; text from a
//! write is escaped, and a write that does not decode is only
//! "malformed".
//!
//! Step S25 (`beacons`): head beacons of the controllers come from the
//! relay as `FleetBeacon`; check 7 passes while an active controller's
//! beacon came in the last 10 minutes, by the monotonic clock. A write or
//! a beacon with a head this host does not have makes it ask the hub for
//! that head: an early state statement, after which the hub sends the
//! versions it lacks. Such a write waits (bounded) and is checked again
//! with the new head. Every minute, and soon after a change, the host
//! sends its signed state statement (revision and head) to the relay.

use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sockowl_common::{DIR_OUT, IPPROTO_TCP};
use sockowl_fleet::host::{Delivered, FLEET_PORT, HostFleet, HostPaths};
use sockowl_fleet::ack::AnswerConflictV1;
use sockowl_fleet::statement::{HOST_SETTINGS_FILE, StateV1, Timing};
use sockowl_fleet::write::{self, HostCheck, MAX_NARROWING_RULES, Nonces, RateLimit, WRITES_PER_MINUTE, WriteError, WriteRequestV1};
use sockowl_proto::Hash;
use sockowl_proto::fsm::Membership;
use sockowl_proto::local as wire;

use crate::{
    monitor::{Monitor, write::WriteGate},
    probe::Kernel,
    proto::{Request, ToClient, WriteClass},
    rules::GuardEndpoint,
};

/// The systemd unit of the relay; its `IPAddressAllow` is set here.
pub(crate) const RELAY_UNIT: &str = "sockowl-relay.service";

/// `busctl` by its full path: root never runs a program found by `PATH`.
pub(crate) const BUSCTL: &str = "/usr/bin/busctl";

/// Manifest deliveries checked per second, and at once. More get "busy":
/// root parses these bytes, so a busy relay cannot keep the main loop
/// from its tick. (From the S14 review: a fixed number of updates per
/// tick.)
pub(crate) const DELIVERIES_PER_SEC: f64 = 4.0;
const DELIVERY_BURST: f64 = 4.0;

/// First wait before setting `IPAddressAllow` again after a failure; it
/// doubles up to `MAX_ALLOW_RETRY`.
const ALLOW_RETRY: Duration = Duration::from_secs(5);
const MAX_ALLOW_RETRY: Duration = Duration::from_secs(600);

/// At most one log line about deliveries per this time.
const LOG_EVERY: Duration = Duration::from_secs(1);

/// How often the kept versions are tried again: one whose time was ahead
/// of this clock applies once its time has come, without a new delivery.
pub(crate) const RETRY_KEPT: Duration = Duration::from_secs(60);

/// Sets the addresses of the relay unit; `Err` with the reason.
pub(crate) type Runner = Box<dyn FnMut(&[IpAddr]) -> Result<(), String> + Send>;

/// A worker thread that runs a `Runner`, so the main loop never waits for
/// D-Bus. Only the newest list is set when several wait; each result comes
/// back with its list.
pub(crate) struct RelayAllow {
    tx: mpsc::Sender<Vec<IpAddr>>,
    rx: mpsc::Receiver<(Vec<IpAddr>, Result<(), String>)>,
}

impl RelayAllow {
    pub(crate) fn spawn(mut run: Runner) -> RelayAllow {
        let (tx, jobs) = mpsc::channel::<Vec<IpAddr>>();
        let (done, rx) = mpsc::channel();
        let worker = std::thread::Builder::new().name("relay-allow".into()).spawn(move || {
            while let Ok(mut addrs) = jobs.recv() {
                while let Ok(newer) = jobs.try_recv() {
                    addrs = newer;
                }
                let r = run(&addrs);
                if done.send((addrs, r)).is_err() {
                    break;
                }
            }
        });
        if let Err(e) = worker {
            // The send below then fails, and every result is missing: the
            // addresses stay unset and the log says why.
            eprintln!("sockowld: no thread for IPAddressAllow of {RELAY_UNIT}: {e}");
        }
        RelayAllow { tx, rx }
    }
}

/// A token bucket over `Instant`.
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + dt * DELIVERIES_PER_SEC).min(DELIVERY_BURST);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

/// The fleet of this host as `sockowld` runs it.
pub(crate) struct DaemonFleet {
    host: HostFleet,
    deliveries: Bucket,
    /// The addresses the relay unit has, confirmed by the runner.
    allowed: Option<Vec<IpAddr>>,
    /// The addresses sent to the runner, without a result yet.
    pending: Option<Vec<IpAddr>>,
    /// After a failure: no new try before this time.
    retry_at: Option<Instant>,
    backoff: Duration,
    relay_allow: RelayAllow,
    /// The time of the last delivery log line and the lines left out since.
    logged: Option<Instant>,
    skipped: u64,
    /// A "busy" reply went out since the last checked delivery: more
    /// deliveries over the limit are dropped without a reply.
    busy_sent: bool,
    /// The last try of the kept versions.
    kept_tried: Instant,
    /// The host ledger; None in tests that do not need it.
    ledger: Option<crate::ledger::LedgerHost>,
    /// The floor of `issued_at`: the start of this `sockowld` (ms since
    /// the Unix epoch), or the newest `issued_at` accepted before, from
    /// the state directory (`write::read_floor`); Err: the file is
    /// damaged. No write issued before it is accepted (check 4).
    floor: Result<u64, String>,
    /// The newest `issued_at` stored as the floor of the next run.
    saved_issued: u64,
    nonces: Nonces,
    rate: RateLimit,
    /// Check 7: the head beacons counted (S25).
    beacons: beacons::Beacons,
    /// Beacons checked per second, like deliveries.
    beacon_rate: Bucket,
    statements: beacons::Statements,
    /// Writes that wait for a newer manifest head.
    parked: beacons::Parked,
    /// Writes and beacons with a bad signature (owner decision
    /// 2026-12-30): a warning and a red problem.
    forgeries: beacons::Forgeries,
    /// A new head is in force: the parked writes are checked again.
    new_head: bool,
    /// Lines for the relay stream that are no reply: signed answers to
    /// parked writes and state statements.
    out: Vec<ToClient>,
    /// The start of this `sockowld`: no beacon problem before the beacon
    /// window has passed.
    started: Instant,
    /// The time values, from `HOST_SETTINGS_FILE` (defaults without it,
    /// or when it is bad).
    timing: Timing,
    /// Why `HOST_SETTINGS_FILE` was not used: a red problem.
    settings_problem: Option<String>,
}

impl DaemonFleet {
    /// Reads the pin and the head. None without a pin file (no fleet: the
    /// host runs as before) and on a broken fleet config, which is a
    /// message: the firewall starts all the same.
    pub(crate) fn load(paths: HostPaths, relay_allow: RelayAllow, now: Instant) -> (Option<DaemonFleet>, Vec<String>) {
        match HostFleet::load(paths) {
            Ok(None) => (None, Vec::new()),
            Ok(Some((host, notes))) => {
                let file = host.paths().config.join(HOST_SETTINGS_FILE);
                let timing = match crate::rulefile::read(&file, false) {
                    Ok(None) => Ok(Timing::default()),
                    Ok(Some(text)) => Timing::parse_host(&text),
                    Err(e) => Err(e),
                };
                // A bad file never sets its values: the defaults, and a red
                // problem (S25-R2-4). The fleet stays on, so the ledger
                // still records every change.
                let (timing, settings_problem) = match timing {
                    Ok(t) => (t, None),
                    Err(e) => (Timing::default(), Some(format!("{} invalid: {e}; using defaults", file.display()))),
                };
                let mut notes = notes;
                notes.extend(settings_problem.clone());
                let started_ms = wall_ms();
                let statements = beacons::Statements::load(&host.paths().state);
                let floor = write::read_floor(&host.paths().state, started_ms);
                (
                    Some(DaemonFleet {
                        host,
                        deliveries: Bucket { tokens: DELIVERY_BURST, last: now },
                        allowed: None,
                        pending: None,
                        retry_at: None,
                        backoff: ALLOW_RETRY,
                        relay_allow,
                        logged: None,
                        skipped: 0,
                        busy_sent: false,
                        kept_tried: now,
                        ledger: None,
                        floor,
                        saved_issued: 0,
                        nonces: Nonces::default(),
                        rate: RateLimit::new(WRITES_PER_MINUTE),
                        beacons: beacons::Beacons::default(),
                        beacon_rate: Bucket { tokens: DELIVERY_BURST, last: now },
                        statements,
                        parked: beacons::Parked::default(),
                        forgeries: beacons::Forgeries::default(),
                        new_head: false,
                        out: Vec::new(),
                        started: now,
                        timing,
                        settings_problem,
                    }),
                    notes,
                )
            }
            Err(e) => (None, vec![format!("fleet off: {e}")]),
        }
    }

    /// Starts the host ledger (the key is decrypted in a thread).
    pub(crate) fn start_ledger(&mut self, ledger: crate::ledger::LedgerHost) {
        self.ledger = Some(ledger);
    }

    /// Each round of the main loop for the host ledger; whether the
    /// snapshot changed.
    pub(crate) fn ledger_round<K: Kernel>(&mut self, mon: &mut Monitor<K>, now: Instant) -> bool {
        // All present problems, so none hides another (S25-R2-6).
        let problems: Vec<String> =
            [
                self.floor_problem(wall_ms()),
                self.settings_problem.clone(),
                self.beacon_problem(now),
                self.statements.problem(),
                self.forgeries.problem(now),
            ].into_iter().flatten().collect();
        let problem = (!problems.is_empty()).then(|| problems.join("; "));
        match &mut self.ledger {
            Some(l) => {
                l.set_write_problem(problem);
                l.round(mon, &self.host, now)
            }
            None => false,
        }
    }

    /// Check 7 for the UIs: red when no active controller sent a head
    /// beacon in the beacon window (not in the first window after the
    /// start, when none can have come yet).
    fn beacon_problem(&self, now: Instant) -> Option<String> {
        let chain = self.host.chain()?;
        let window = self.timing.beacon_window;
        if now.saturating_duration_since(self.started) < window || self.beacons.recent(chain, now, window) {
            return None;
        }
        Some(format!("fleet writes refused: no head beacon of a controller in the last {} s", window.as_secs()))
    }

    /// Each round of the main loop, after `ledger_round`: the writes that
    /// waited for a newer head (checked again after a new head, refused
    /// when their wait ends), and the state statement when one is due.
    /// Whether the snapshot changed.
    pub(crate) fn statement_round<K: Kernel>(&mut self, mon: &mut Monitor<K>, now: Instant) -> bool {
        let mut changed = false;
        let due = if std::mem::take(&mut self.new_head) { self.parked.take_all() } else { self.parked.expired(now) };
        for w in due {
            changed |= self.recheck(w, mon, now);
        }
        let Some(l) = &self.ledger else {
            return changed;
        };
        let (Some(host), Some(chain), Some(rev)) = (l.name().cloned(), self.host.chain(), l.revision()) else {
            return changed;
        };
        let head = chain.head();
        let Some(counter) = self.statements.next(rev, head, now, wall_ms(), self.timing.state_every) else {
            return changed;
        };
        let s = StateV1 { ctx: sockowl_fleet::Context::State, fleet: self.host.pin(), host, rev, head, time: wall_ms(), counter };
        if let Some(b) = l.sign_state(s) {
            self.out.push(ToClient::State(b));
        }
        changed
    }

    /// A parked write: checked again. One that still waits goes back
    /// until its time ends; then it is refused with "unknown head".
    fn recheck<K: Kernel>(&mut self, w: beacons::Waiting, mon: &mut Monitor<K>, now: Instant) -> bool {
        let mut controller = false;
        let (mut msg, mut outcome) = self.fleet_write(&w.bytes, mon, wall_ms(), now, &mut controller);
        let bytes = w.bytes.clone();
        if outcome == Outcome::Waits {
            if now < w.until && self.parked.park(w).is_ok() {
                return false;
            }
            let why = WriteError::UnknownHead.to_string();
            msg = format!("fleet write refused: {why}");
            outcome = Outcome::Refused(why);
        }
        // Only writes whose signature checked wait, and each got a first
        // reply that it waits: it is never dropped without a signed
        // answer (code review CR-5).
        if outcome == Outcome::Unsigned {
            outcome = Outcome::Refused(msg.strip_prefix("fleet write refused: ").unwrap_or(&msg).to_string());
        }
        eprintln!("sockowld: {}", sockowl_proto::rawstr::sanitize(&msg));
        let changed = matches!(outcome, Outcome::Applied | Outcome::CommittedNotApplied);
        // Not the bytes of the write: they were checked, and the answer
        // names the write. A write with no signed answer gets none here
        // (the relay logged its first text reply).
        if let Some(b) = self.sign_answer(&bytes, outcome, controller) {
            self.out.push(ToClient::WriteAck(b));
        }
        changed
    }

    /// The lines for the relay stream since the last call.
    pub(crate) fn take_out(&mut self) -> Vec<ToClient> {
        std::mem::take(&mut self.out)
    }

    /// Why the write floor refuses every write now: the file is damaged,
    /// or it is ahead of this clock (it was ahead when a write was
    /// accepted, and was put right since). A red problem in the UIs.
    fn floor_problem(&self, now_ms: u64) -> Option<String> {
        let file = self.host.paths().state.join(write::FLOOR_FILE);
        match &self.floor {
            Err(e) => Some(format!("fleet writes refused: the write floor {} cannot be read: {e}", file.display())),
            Ok(f) if *f > now_ms.saturating_add(self.timing.max_ahead_ms()) => Some(format!(
                "fleet writes refused for {} s: the write floor {} is ahead of this clock (a write was accepted while the clock was ahead)",
                (f - now_ms) / 1000,
                file.display()
            )),
            Ok(_) => None,
        }
    }

    /// SIGHUP: the host ledger checks the rules file.
    pub(crate) fn reload<K: Kernel>(&mut self, mon: &mut Monitor<K>) -> Option<String> {
        self.ledger.as_mut()?.reload(mon)
    }

    /// The guard entries of the verified head: each hub address, port 7466,
    /// TCP, `DIR_OUT` only; on the hub machine also the local port 7466.
    fn guard(&self) -> (Vec<GuardEndpoint>, Vec<u16>) {
        let out = self.host.hub_addrs().into_iter().map(|ip| (SocketAddr::new(ip, FLEET_PORT), IPPROTO_TCP, DIR_OUT)).collect();
        (out, self.host.local_ports())
    }

    /// Puts the verified head in force: the guard entries, and the
    /// addresses of the relay unit when they differ from the confirmed
    /// ones (always the first time, so a restart of `sockowld` sets them
    /// again). Messages for the log and the UIs.
    pub(crate) fn apply<K: Kernel>(&mut self, mon: &mut Monitor<K>, now: Instant) -> Vec<String> {
        let mut msgs = Vec::new();
        let (out, ports) = self.guard();
        match mon.set_fleet_guard(&out, &ports) {
            Ok(m) => msgs.extend(m),
            Err(e) => msgs.push(format!("fleet guard entries not set: {e:#}")),
        }
        self.sync_allow(now);
        msgs
    }

    /// Sends the hub addresses to the runner unless the relay unit has
    /// them, they are on the way, or a failure waits for its retry time.
    /// Phase 1 never sends an empty list: a head always has a hub address.
    fn sync_allow(&mut self, now: Instant) {
        let addrs = self.host.hub_addrs();
        if addrs.is_empty() || self.allowed.as_ref() == Some(&addrs) || self.pending.as_ref() == Some(&addrs) {
            return;
        }
        if self.retry_at.is_some_and(|t| now < t) {
            return;
        }
        if self.relay_allow.tx.send(addrs.clone()).is_ok() {
            self.pending = Some(addrs);
        }
    }

    /// Each round of the main loop: takes the results of the runner. A
    /// failure keeps the old confirmed list and tries again later, with a
    /// growing wait.
    pub(crate) fn tick(&mut self, now: Instant) {
        while let Ok((addrs, r)) = self.relay_allow.rx.try_recv() {
            if self.pending.as_ref() == Some(&addrs) {
                self.pending = None;
            }
            match r {
                Ok(()) => {
                    eprintln!("sockowld: {RELAY_UNIT} may reach {addrs:?}");
                    self.allowed = Some(addrs);
                    self.retry_at = None;
                    self.backoff = ALLOW_RETRY;
                }
                Err(e) => {
                    eprintln!("sockowld: setting IPAddressAllow of {RELAY_UNIT} failed, next try in {}s: {e}", self.backoff.as_secs());
                    self.retry_at = Some(now + self.backoff);
                    self.backoff = (self.backoff * 2).min(MAX_ALLOW_RETRY);
                }
            }
        }
        self.sync_allow(now);
    }

    /// Every `RETRY_KEPT`: tries the kept versions again and puts a new
    /// head in force. Whether the head changed.
    pub(crate) fn retry_kept<K: Kernel>(&mut self, mon: &mut Monitor<K>, now: Instant) -> bool {
        if now.saturating_duration_since(self.kept_tried) < RETRY_KEPT {
            return false;
        }
        self.kept_tried = now;
        let Some(Delivered::NewHead { refused }) = self.host.retry() else {
            return false;
        };
        self.new_head = true;
        let rev = self.host.verified_head().map_or(0, |h| h.rev);
        let mut msg = format!("kept manifest versions applied: fleet {} v{rev}", self.host.pin());
        if let Some(why) = refused {
            msg = format!("{msg}; refused: {why}");
        }
        for m in self.apply(mon, now).into_iter().chain(self.host.outdated()) {
            msg = format!("{msg}; {m}");
        }
        eprintln!("sockowld: {msg}");
        true
    }

    /// A delivery log line, at most one per `LOG_EVERY`.
    fn log(&mut self, now: Instant, msg: &str) {
        if self.logged.is_some_and(|t| now.saturating_duration_since(t) < LOG_EVERY) {
            self.skipped += 1;
            return;
        }
        match std::mem::take(&mut self.skipped) {
            0 => eprintln!("sockowld: {msg}"),
            n => eprintln!("sockowld: {msg} ({n} more delivery lines not logged)"),
        }
        self.logged = Some(now);
    }

    /// Answers a fleet request: the reply, if any, and whether the snapshot
    /// changed (new guard entries). None for any other request. Over the
    /// delivery limit only the first delivery gets "busy"; the next ones
    /// get no reply until a delivery is checked again, and are counted in
    /// the next log line.
    pub(crate) fn request<K: Kernel>(&mut self, req: &Request, mon: &mut Monitor<K>, now: Instant) -> Option<(Option<ToClient>, bool)> {
        match req {
            Request::ReadVerifiedHead => Some((Some(ToClient::Head(self.host.verified_head())), false)),
            Request::OpenLedger => {
                let msg = match &mut self.ledger {
                    Some(l) => l.open_request(mon),
                    None => "no host ledger in this sockowld".into(),
                };
                Some((Some(ToClient::Reply { req: Request::OpenLedger, msg }), true))
            }
            Request::DeliverManifest(bytes) => {
                if !self.deliveries.take(now) {
                    self.skipped += 1;
                    if std::mem::replace(&mut self.busy_sent, true) {
                        return Some((None, false));
                    }
                    return Some((Some(delivery_reply("busy: too many manifests, send it again later".into())), false));
                }
                self.busy_sent = false;
                let digest = Hash::of(bytes);
                let (msg, changed) = match self.host.deliver(bytes) {
                    Ok(Delivered::Unchanged) => ("unchanged".to_string(), false),
                    Ok(Delivered::Gap { need }) => (format!("kept: waits for manifest v{need}"), false),
                    Ok(Delivered::NewHead { refused }) => {
                        self.new_head = true;
                        let rev = self.host.verified_head().map_or(0, |h| h.rev);
                        let mut msg = format!("stored: fleet {} v{rev}", self.host.pin());
                        if let Some(why) = refused {
                            msg = format!("{msg}; refused after it: {why}");
                        }
                        for m in self.apply(mon, now).into_iter().chain(self.host.outdated()) {
                            msg = format!("{msg}; {m}");
                        }
                        (msg, true)
                    }
                    Err(e) => (format!("refused: {e}"), false),
                };
                let msg = format!("manifest {digest} {msg}");
                self.log(now, &msg);
                Some((Some(delivery_reply(msg)), changed))
            }
            Request::FleetBeacon(bytes) => {
                if !self.beacon_rate.take(now) {
                    return Some((None, false));
                }
                let msg = match self.host.chain() {
                    None => "beacon not checked: no verified manifest".to_string(),
                    Some(chain) => match self.beacons.take(chain, bytes, now, wall_ms(), &self.timing) {
                        Ok(Some((by, beacons::Counted::Current))) => format!("beacon of {} counted", by.as_str()),
                        Ok(None) => {
                            self.statements.want_head();
                            "beacon not counted: signer not known at this host's head and it names a newer manifest head: asked the hub for it".to_string()
                        }
                        Ok(Some((by, beacons::Counted::Newer))) => {
                            self.statements.want_head();
                            format!("beacon of {} not counted: it names a newer manifest head: asked the hub for it", by.as_str())
                        }
                        Err(beacons::Refused::Forged(by)) => {
                            if let Some(w) = self.forgeries.record("beacon", &by, None, now, wall_ms()) {
                                eprintln!("<4>sockowld: warning: {w}");
                            }
                            format!("beacon refused: bad signature, claimed signer {}", by.as_str())
                        }
                        Err(beacons::Refused::Bad(e)) => format!("beacon refused: {e}"),
                    },
                };
                self.log(now, &msg);
                Some((Some(ToClient::Reply { req: Request::FleetBeacon(Vec::new()), msg }), false))
            }
            Request::FleetWrite(bytes) => {
                let mut controller = false;
                let (mut msg, mut outcome) = self.fleet_write(bytes, mon, wall_ms(), now, &mut controller);
                if outcome == Outcome::Waits {
                    match self.park(bytes, now) {
                        Ok(()) => {
                            eprintln!("sockowld: {}", sockowl_proto::rawstr::sanitize(&msg));
                            return Some((Some(crate::daemon::fleet_write_reply(msg)), false));
                        }
                        Err(why) => {
                            msg = format!("fleet write refused: {}: {why}", WriteError::UnknownHead);
                            outcome = Outcome::Refused(format!("{}: {why}", WriteError::UnknownHead));
                        }
                    }
                }
                eprintln!("sockowld: {}", sockowl_proto::rawstr::sanitize(&msg));
                let changed = matches!(outcome, Outcome::Applied | Outcome::CommittedNotApplied);
                let reply = match self.sign_answer(bytes, outcome, controller) {
                    Some(signed) => ToClient::WriteAck(signed),
                    None => crate::daemon::fleet_write_reply(msg),
                };
                Some((Some(reply), changed))
            }
            _ => None,
        }
    }

    /// Keeps a write whose head this host does not have (its signature
    /// checked), and asks the hub for that head. It waits at most
    /// `FETCH_WAIT`, and not past its expiry.
    /// The head is asked for also when there is no room for the write
    /// (code review CR-7, CR-12).
    fn park(&mut self, bytes: &[u8], now: Instant) -> Result<(), &'static str> {
        self.statements.want_head();
        let (by, write) = sockowl_fleet::ack::write_ref(bytes).ok_or("malformed write")?;
        let left = expiry_of(bytes).map_or(0, |e| e.saturating_sub(wall_ms()));
        let until = now + beacons::FETCH_WAIT.min(Duration::from_millis(left));
        self.parked.park(beacons::Waiting { bytes: bytes.to_vec(), by, write, until })
    }

    /// A signed write of a controller: checks it (see the module
    /// documentation) and runs it. The message for the log, and what
    /// became of it. `controller` is set when the controller key
    /// signature of the write checked; it stays false for a write that
    /// fails before that.
    fn fleet_write<K: Kernel>(&mut self, bytes: &[u8], mon: &mut Monitor<K>, now_ms: u64, now: Instant, controller: &mut bool) -> (String, Outcome) {
        let unsigned = |why: String| (format!("fleet write refused: {why}"), Outcome::Unsigned);
        let Some(ledger) = &self.ledger else {
            return unsigned("no host ledger in this sockowld".into());
        };
        // Without an open ledger there is no host name to check a write
        // against, so its nonce cannot be used: a resend within its 5
        // minutes is the same as a late delivery, which the hub can do
        // anyway. No answer can be signed either.
        let (Some(host), Some(chain)) = (ledger.name().cloned(), self.host.chain()) else {
            return unsigned("the ledger is not open, or the verified manifest does not name this host".into());
        };
        // A refusal before the signature checked gets no signed answer:
        // the write's signer is not known, and the answer goes to it.
        if let Some(p) = self.floor_problem(now_ms) {
            return (p, Outcome::Unsigned);
        }
        let floor = self.floor.clone().unwrap_or(u64::MAX);
        let (seen, window) = (&self.beacons, self.timing.beacon_window);
        let beacon = move |_: u64| seen.recent(chain, now, window);
        let c = HostCheck { chain, host: &host, floor_ms: floor, now_ms, max_ahead_ms: self.timing.max_ahead_ms(), beacon: &beacon };
        let refused = |why: String| (format!("fleet write refused: {why}"), Outcome::Refused(why));
        let v = match write::check(&c, &mut self.nonces, bytes) {
            Ok(v) => v,
            // Decode errors name parts of the input: never logged.
            Err(WriteError::Cbor(_)) => return unsigned("malformed write".into()),
            // The signer is known at the host's head, the write names that
            // head, but its signature fails: the hub checked it, so a hub
            // or relay changed it (or a bug). A warning and a red problem
            // (owner decision 2026-12-30). A write that names an older head
            // may be signed with a key changed since (it can wait at the
            // hub for minutes): no forgery (code review CR-14).
            Err(e @ WriteError::Signature(sockowl_fleet::sign::SignError::BadSignature)) => {
                if write::unchecked_head(bytes) == Some(chain.head())
                    && let Some((by, hash)) = sockowl_fleet::ack::write_ref(bytes)
                    && let Some(w) = self.forgeries.record("write", &by, Some(hash), now, now_ms)
                {
                    eprintln!("<4>sockowld: warning: {w}");
                }
                return unsigned(e.to_string());
            }
            Err(e @ (WriteError::TooLarge | WriteError::UnknownSigner | WriteError::Signature(_))) => return unsigned(e.to_string()),
            // Signed by a member, with a head this host does not have:
            // it waits for that head (S25).
            Err(WriteError::UnknownHead) => return (format!("fleet write waits: {}: asked the hub for it", WriteError::UnknownHead), Outcome::Waits),
            // The signer may be new in a head this host does not have
            // (code review CR-1): fetch it. The write is not kept, its
            // signature could not be checked: the hub sends it again once
            // this host states the newer head (owner decision 2026-12-30).
            // The early statement is rate-limited, whatever head the
            // write names. No forgery: it cannot be checked.
            Err(e @ WriteError::SignerAtUnknownHead) => {
                self.statements.want_head();
                return (format!("fleet write dropped: {e}"), Outcome::Unsigned);
            }
            Err(e) => return refused(e.to_string()),
        };
        *controller = v.controller;
        let by = v.by.as_str().to_string();
        let refused = |why: String| (format!("fleet write by {by} refused: {why}"), Outcome::Refused(why));
        // An open ledger without a problem, not Stuck. After check 5: the
        // nonce is used.
        if let Err(e) = ledger.writable() {
            return refused(e);
        }
        let read_only = !self.host.outdated().is_empty()
            || chain.state().member(&host).is_none_or(|e| {
                e.member().valid_until.is_some_and(|t| t < now_ms) || !matches!(e.word().membership(), Membership::Active | Membership::Expiring)
            });
        let w = &v.write;
        // Check 8 by the kind of request. `ReplaceRules` and
        // `AcceptBaseline` are no local requests: they always need the
        // controller key.
        let req = match wire_request(&w.request) {
            Some(wire_req) => {
                if let Err(e) = crate::proto::check_exact_exes(&wire_req) {
                    return refused(e.into());
                }
                Some(Request::from(wire_req))
            }
            None => None,
        };
        let class = req.as_ref().map_or(WriteClass::Controller, Request::write_class);
        match class {
            WriteClass::NotAWrite => return refused("not a write".into()),
            WriteClass::Controller if !v.controller => return refused("this request needs the controller key".into()),
            WriteClass::Controller | WriteClass::Narrowing => {}
        }
        let rules = match &w.request {
            WriteRequestV1::AddRules { rules, .. } => rules.len(),
            _ => 1,
        };
        if !v.controller && rules > MAX_NARROWING_RULES {
            return refused(format!("{rules} rules in one write: more than {MAX_NARROWING_RULES} need the controller key"));
        }
        // Check 9 of a host block removal: the block the UI showed.
        if let WriteRequestV1::RemoveHost { id, name } = &w.request {
            let r = &mon.rules;
            let shown = r.hosts.iter().find(|h| h.id == *id).map(|h| h.pattern.as_bytes()).or_else(|| r.blocklists.iter().find(|l| l.id == *id).map(|l| l.path.as_bytes()));
            if shown != Some(name.as_bytes()) {
                return refused(format!("host block {id} is not the one the UI showed: nothing done"));
            }
        }
        // Writes that change no rules carry no `base_rev`, and a read-only
        // host takes only the narrowing ones.
        if changes_no_rules(&w.request) {
            if w.base_rev.is_some() {
                return refused("base_rev is only for writes that change rules".into());
            }
            if read_only && class != WriteClass::Narrowing {
                return refused("this host is read-only (outdated, expired, suspended or removed): only narrowing writes and removals".into());
            }
        }
        // Check 10: a write with only the request key counts its rules; a
        // write with the controller key counts as one, so a large signed
        // batch can pass.
        let cost = if v.controller { 1 } else { rules };
        if !self.rate.take(&v.request_key, cost, now_ms) {
            return refused(format!("rate limit: more than {WRITES_PER_MINUTE} rule changes in a minute with this request key"));
        }
        // Check 11. An answer is bound by its ask id: the first valid
        // answer wins, and a later one to the same destination gets the
        // first answer and the rule it made (owner decision: a `base_rev`
        // that differs does not refuse an answer to an open question).
        // Every other write needs the revision counter.
        let conflict = |why: String, answer| (format!("fleet write by {by}: conflict: {why}"), Outcome::Conflict { base_rev: w.base_rev, answer });
        let counter = mon.ledger.as_ref().map(|l| l.revision().counter);
        let is_answer = matches!(w.request, WriteRequestV1::Answer { .. });
        if let WriteRequestV1::Answer { question, dest, .. } = &w.request {
            let d = crate::proto::DestId::from(dest.clone());
            let open = mon.asks.pending.iter().any(|p| p.id == *question && p.dests.iter().any(|x| crate::proto::DestId::from(x) == d));
            if !open && let Some(first) = mon.asks.closed_by(*question, dest) {
                let a = AnswerConflictV1 { question: first.id, dest: first.dest.clone(), by: first.by.clone(), answer: first.answer.clone(), rule: first.rule.clone() };
                return conflict("the question was answered before".into(), Some(a));
            }
        } else if let (Some(b), Some(c)) = (w.base_rev, counter)
            && b != c
        {
            return conflict(format!("based on revision {b}, the host is at {c}"), None);
        }
        // No write accepted in this run may pass check 4 of the next one.
        if w.issued_at > self.saved_issued {
            if let Err(e) = write::save_floor(&self.host.paths().state, w.issued_at) {
                return refused(format!("the write floor cannot be saved: {e}"));
            }
            self.saved_issued = w.issued_at;
        }
        let mut gate = WriteGate::new(by.clone(), v.controller, read_only, w.base_rev);
        gate.answer = is_answer;
        let (done, conflicted) = match (&w.request, req) {
            (WriteRequestV1::ReplaceRules { rules }, _) => mon.fleet_replace_rules(rules, gate),
            (WriteRequestV1::AcceptBaseline { rev }, _) => {
                if read_only {
                    return refused("this host is read-only (outdated, expired, suspended or removed): only narrowing writes and removals".into());
                }
                let r = mon.fleet_accept_baseline(rev, &mut gate);
                (r, gate.conflict)
            }
            (_, Some(req)) => mon.fleet_request(req, gate),
            (_, None) => (Err("not a write".into()), false),
        };
        match done {
            Ok(msg) if mon.kernel_stale && !changes_no_rules(&w.request) => (format!("fleet write by {by}: committed, not applied: {msg}"), Outcome::CommittedNotApplied),
            Ok(msg) => (format!("fleet write by {by}: {msg}"), Outcome::Applied),
            Err(why) if conflicted => conflict(why, None),
            Err(why) => refused(why),
        }
    }

    /// The signed answer to the write `bytes`: an ack or a conflict with
    /// the host key. None when there is none (no open ledger, bytes that
    /// are no write): the relay then gets the message only. `controller`:
    /// the controller key signature of the write checked.
    fn sign_answer(&self, bytes: &[u8], outcome: Outcome, controller: bool) -> Option<Vec<u8>> {
        use sockowl_fleet::ack::{self, AckResultV1, AckV1, ConflictV1};
        let ledger = self.ledger.as_ref()?;
        let host = ledger.name()?.clone();
        let head = self.host.chain()?.head();
        let (by, write) = ack::write_ref(bytes)?;
        let fleet = self.host.pin();
        let rev = sockowl_proto::ledger::RevisionV1 { counter: 0, hash: Hash::ZERO };
        let result = match outcome {
            Outcome::Unsigned | Outcome::Waits => return None,
            Outcome::Applied => AckResultV1::Applied,
            Outcome::CommittedNotApplied => AckResultV1::CommittedNotApplied,
            Outcome::Refused(why) => AckResultV1::Refused(ack::reason(&sockowl_proto::rawstr::sanitize(&why))),
            Outcome::Conflict { base_rev, answer } => {
                let c = ConflictV1 {
                    ctx: sockowl_fleet::Context::Conflict,
                    fleet,
                    host: host.clone(),
                    by: by.clone(),
                    write,
                    controller,
                    base_rev,
                    rev,
                    rules: Default::default(),
                    entries: Vec::new(),
                    more: false,
                    answer,
                    head,
                };
                // A conflict that does not fit is a refusal that says so.
                match ledger.sign_conflict(c) {
                    Some(b) => return Some(b),
                    None => AckResultV1::Refused(ack::reason("conflict: the host's rules changed since the write was signed (the conflict answer is too large)")),
                }
            }
        };
        ledger.sign_ack(AckV1 { ctx: sockowl_fleet::Context::Ack, fleet, host, by, write, controller, result, rev, head })
    }
}

/// What became of a fleet write: the base of its signed answer.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Outcome {
    /// No signed answer: no open ledger (no host name), a write floor
    /// problem, or a write whose signature did not check (bytes that are
    /// no write, an unknown signer, a bad signature).
    Unsigned,
    /// Done: a rule change is in the ledger and in force.
    Applied,
    /// The ledger entry is durable, the kernel write failed (Stuck).
    CommittedNotApplied,
    /// Refused, nothing changed: the reason.
    Refused(String),
    /// `base_rev` is not the revision counter, `AcceptBaseline` names
    /// another revision, or a question was answered before (`answer`).
    Conflict { base_rev: Option<u64>, answer: Option<sockowl_fleet::ack::AnswerConflictV1> },
    /// Signed, with a head this host does not have yet: it waits for it
    /// (S25). No answer yet.
    Waits,
}

/// The expiry of a signed write (ms since the Unix epoch); only read
/// after `write::check` verified its signature.
fn expiry_of(bytes: &[u8]) -> Option<u64> {
    let s: write::SignedWriteV1 = sockowl_proto::cbor::from_slice(bytes).ok()?;
    let w: write::WriteV1 = sockowl_proto::cbor::from_slice(&s.write.0).ok()?;
    Some(w.expiry)
}

/// Whether a write request never changes the rules: no `base_rev`, and
/// only narrowing ones on a read-only host. The match has no wildcard arm.
fn changes_no_rules(r: &WriteRequestV1) -> bool {
    use sockowl_proto::local::Answer as A;
    match r {
        WriteRequestV1::StartCapture { .. }
        | WriteRequestV1::StopCapture { .. }
        | WriteRequestV1::ScanDevices
        | WriteRequestV1::WakeDevice(_)
        | WriteRequestV1::CheckPorts(_)
        | WriteRequestV1::Answer { answer: A::Once { .. }, .. } => true,
        WriteRequestV1::ToggleBlock(_)
        | WriteRequestV1::RemoveRule { .. }
        | WriteRequestV1::SetRuleTimer { .. }
        | WriteRequestV1::BlockHost { .. }
        | WriteRequestV1::RemoveHost { .. }
        | WriteRequestV1::ReloadBlocklists
        | WriteRequestV1::Answer { answer: A::Rule { .. }, .. }
        | WriteRequestV1::SetLimit { .. }
        | WriteRequestV1::AddRules { .. }
        | WriteRequestV1::ReplaceRules { .. }
        | WriteRequestV1::AcceptBaseline { .. } => false,
    }
}

/// The local request of a write; None for the fleet-only writes
/// `ReplaceRules` and `AcceptBaseline`. Limits go from bytes to MB per
/// second. The rules it adds are `Local` here; the write gate makes them
/// the controller's.
fn wire_request(r: &WriteRequestV1) -> Option<wire::RequestV8> {
    use wire::RequestV8 as W;
    let mb = |b: &Option<u64>| b.map(|b| b as f64 / 1e6);
    Some(match r.clone() {
        WriteRequestV1::ToggleBlock(t) => W::ToggleBlock(t),
        WriteRequestV1::RemoveRule { id, hash } => W::RemoveRule { id, hash },
        WriteRequestV1::SetRuleTimer { id, hash, secs } => W::SetRuleTimer { id, hash, secs },
        WriteRequestV1::BlockHost { pattern, comment } => W::BlockHost { pattern, comment },
        WriteRequestV1::RemoveHost { id, .. } => W::RemoveHost(id),
        WriteRequestV1::ReloadBlocklists => W::ReloadBlocklists,
        WriteRequestV1::Answer { question, exe, dest, scope, answer } => W::Answer { question, exe, dest, scope, answer },
        WriteRequestV1::StartCapture { target, replace } => W::StartCapture { target, replace },
        WriteRequestV1::StopCapture { id } => W::StopCapture { id },
        WriteRequestV1::ScanDevices => W::ScanDevices,
        WriteRequestV1::WakeDevice(m) => W::WakeDevice(m),
        WriteRequestV1::CheckPorts(m) => W::CheckPorts(m),
        WriteRequestV1::SetLimit { exe, up_bps, down_bps } => W::SetLimit { exe, up_mb: mb(&up_bps), down_mb: mb(&down_bps) },
        WriteRequestV1::AddRules { action, rules, time, place } => W::AddRules { action, rules, time, place, source: wire::RuleSource::Local },
        WriteRequestV1::ReplaceRules { .. } | WriteRequestV1::AcceptBaseline { .. } => return None,
    })
}

const _: () = assert!(MAX_NARROWING_RULES == crate::monitor::write::MAX_NARROWING_RULES);

/// This clock, ms since the Unix epoch (with the test offset of
/// `sockowl_fleet::clock`).
fn wall_ms() -> u64 {
    sockowl_fleet::clock::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The reply to a delivery. It names the delivery with an empty
/// `DeliverManifest`, not with its bytes, so up to 1 MiB does not go back
/// to the relay; the message has the BLAKE3 digest of the bytes.
pub(crate) fn delivery_reply(msg: String) -> ToClient {
    ToClient::Reply { req: Request::DeliverManifest(Vec::new()), msg }
}

/// The `busctl` arguments that set `IPAddressAllow` of `unit` to exactly
/// `addrs` as a runtime property, over the systemd D-Bus API
/// (`SetUnitProperties` with runtime true, the same as `systemctl
/// set-property --runtime`). The empty list first resets the list, the
/// second sets the new one; both in one call. No file is written, so no
/// `daemon-reload` and no relay restart is needed, and the property ends
/// at reboot.
pub(crate) fn allow_args(unit: &str, addrs: &[IpAddr]) -> Vec<String> {
    let mut a: Vec<String> = ["call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "SetUnitProperties", "sba(sv)", unit, "true", "2", "IPAddressAllow", "a(iayu)", "0", "IPAddressAllow", "a(iayu)"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    a.push(addrs.len().to_string());
    for ip in addrs {
        let (family, bytes, prefix) = match ip {
            IpAddr::V4(v4) => (libc::AF_INET, v4.octets().to_vec(), 32),
            IpAddr::V6(v6) => (libc::AF_INET6, v6.octets().to_vec(), 128),
        };
        a.push(family.to_string());
        a.push(bytes.len().to_string());
        a.extend(bytes.iter().map(|b| b.to_string()));
        a.push(prefix.to_string());
    }
    a
}

/// The runner of `sockowld`: `busctl` sets `IPAddressAllow` of the
/// relay unit. A failure (no relay unit, no D-Bus) is an `Err`.
pub(crate) fn busctl_runner() -> Runner {
    Box::new(|addrs: &[IpAddr]| {
        let o = std::process::Command::new(BUSCTL)
            .args(allow_args(RELAY_UNIT, addrs))
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("{BUSCTL}: {e}"))?;
        if o.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
        }
    })
}

mod beacons;
#[cfg(test)]
mod write_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sockowl_fleet::manifest::{Genesis, HubAddr, Key32, MemberKind, MemberV1, Role};
    use sockowl_fleet::{KeyKind, Secret, SecretKey};
    use sockowl_proto::event::ActorId;
    use std::{
        os::unix::fs::PermissionsExt,
        path::Path,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    fn ed(kind: KeyKind, seed: u8) -> Key32 {
        Key32(SecretKey::new(kind, &Secret::from_bytes([seed; 32])).unwrap().public().to_bytes())
    }

    fn x(seed: u8) -> Key32 {
        Key32(sockowl_fleet::keys::x25519_public(&Secret::from_bytes([seed; 32])))
    }

    fn member(name: &str, kind: MemberKind, role: Role, noise: Key32) -> MemberV1 {
        MemberV1 {
            name: ActorId::new(name).unwrap(),
            kind,
            role,
            capture: false,
            noise,
            host_key: None,
            request_key: None,
            controller_key: None,
            data_key: None,
            binding: None,
            valid_until: None,
            aggregator: None,
            forwards: Vec::new(),
            addrs: Vec::new(),
        }
    }

    /// A synthetic genesis from fixed seeds: a controller, a hub with
    /// `hubs` addresses, one host, and a user that is no controller.
    pub(crate) fn genesis(hubs: &[&str]) -> Genesis {
        let mut ctl = member("ctl", MemberKind::User, Role::Control, x(1));
        ctl.request_key = Some(ed(KeyKind::Request, 2));
        ctl.controller_key = Some(ed(KeyKind::Controller, 3));
        ctl.data_key = Some(x(4));
        let mut hub = member("hub", MemberKind::Hub, Role::None, x(5));
        hub.addrs = hubs.iter().map(|a| HubAddr(a.parse().unwrap())).collect();
        let mut host = member("web1", MemberKind::Host, Role::None, x(6));
        host.host_key = Some(ed(KeyKind::Host, 7));
        // A user that is no controller: request key seed 9, no
        // controller key.
        let mut viewer = member("viewer", MemberKind::User, Role::View, x(10));
        viewer.request_key = Some(ed(KeyKind::Request, 9));
        let key = SecretKey::new(KeyKind::Controller, &Secret::from_bytes([3; 32])).unwrap();
        Genesis::sign(1_798_329_600_000, ed(KeyKind::Recovery, 8), vec![ctl, hub, host, viewer], &key).unwrap()
    }

    /// Fleet paths under `dir` with the pin of `g`.
    pub(crate) fn paths(dir: &Path, g: &Genesis) -> HostPaths {
        let p = HostPaths { config: dir.join("etc"), state: dir.join("state") };
        std::fs::create_dir_all(&p.config).unwrap();
        std::fs::set_permissions(&p.config, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(p.config.join(sockowl_fleet::host::PIN_FILE), format!("{}\n", g.fingerprint())).unwrap();
        p
    }

    #[test]
    fn allow_args_set_exactly_the_hub_addresses() {
        let addrs: Vec<IpAddr> = vec!["192.0.2.10".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let a = allow_args(RELAY_UNIT, &addrs);
        let head = "call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SetUnitProperties sba(sv) sockowl-relay.service true 2 IPAddressAllow a(iayu) 0 IPAddressAllow a(iayu) 2";
        let v4 = "2 4 192 0 2 10 32";
        let v6 = "10 16 32 1 13 184 0 0 0 0 0 0 0 0 0 0 0 1 128";
        assert_eq!(a.join(" "), format!("{head} {v4} {v6}"));
        assert!(allow_args(RELAY_UNIT, &[]).join(" ").ends_with("a(iayu) 0 IPAddressAllow a(iayu) 0"), "an empty list resets only");
    }

    /// A fresh directory, removed on drop.
    pub(crate) struct Dir(pub(crate) std::path::PathBuf);

    impl Dir {
        pub(crate) fn new(name: &str) -> Dir {
            let _fs = crate::test_fs_lock();
            let p = std::env::temp_dir().join(format!("sockowld-fleet-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            Dir(p)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn out(addrs: &[&str]) -> Vec<FleetGuard> {
        addrs.iter().map(|a| FleetGuard::Out(SocketAddr::new(a.parse().unwrap(), FLEET_PORT))).collect()
    }

    use sockowl_proto::local::FleetGuard;

    #[test]
    fn no_pin_starts_as_today() {
        let d = Dir::new("nopin");
        let g = genesis(&["192.0.2.10"]);
        let p = paths(&d.0, &g);
        std::fs::remove_file(p.config.join(sockowl_fleet::host::PIN_FILE)).unwrap();
        std::fs::write(p.config.join(sockowl_fleet::host::SEED_FILE), g.to_file().unwrap()).unwrap();
        let (allow, calls) = runner(Arc::default());
        let (fleet, notes) = DaemonFleet::load(p.clone(), allow, now());
        assert!(fleet.is_none() && notes.is_empty(), "{notes:?}");
        assert!(calls.lock().unwrap().is_empty(), "no IPAddressAllow");
        assert!(!p.state.exists(), "no state directory");
        let (m, _) = crate::monitor::tests::monitor();
        assert!(m.snapshot().rules.fleet_guard.is_empty());
    }

    #[test]
    fn a_broken_pin_turns_the_fleet_off_with_a_message() {
        let d = Dir::new("badpin");
        let g = genesis(&["192.0.2.10"]);
        let p = paths(&d.0, &g);
        std::fs::write(p.config.join(sockowl_fleet::host::PIN_FILE), "nonsense").unwrap();
        let (allow, _) = runner(Arc::default());
        let (fleet, notes) = DaemonFleet::load(p, allow, now());
        assert!(fleet.is_none());
        assert!(notes[0].starts_with("fleet off:"), "{notes:?}");
    }

    /// The timing settings of `sockowld` come from `fleet.toml` in the
    /// fleet directory; no file is the defaults. A bad value, an unknown
    /// key or a file others may write keeps the fleet on with the defaults
    /// and a problem (S25-R2-4).
    #[test]
    fn timing_settings_come_from_the_fleet_directory() {
        crate::rulefile::TRUST_OWN_FILES.with(|t| t.set(true));
        let d = Dir::new("timing");
        let g = genesis(&["192.0.2.10"]);
        let p = paths(&d.0, &g);
        let file = p.config.join(HOST_SETTINGS_FILE);
        let load = || DaemonFleet::load(p.clone(), runner(Arc::default()).0, now());
        assert_eq!(load().0.unwrap().timing, Timing::default());
        std::fs::write(&file, "[timing]\nbeacon_window_s = 1200\nmax_ahead_s = 10\n").unwrap();
        let t = load().0.unwrap().timing;
        assert_eq!((t.beacon_window.as_secs(), t.max_ahead.as_secs(), t.state_every.as_secs()), (1200, 10, 60));
        // A bad file: the fleet stays on with the defaults, and a problem.
        std::fs::write(&file, "[timing]\nbeacon_window_s = 60\nmax_ahead_s = 10\n").unwrap();
        let (fleet, notes) = load();
        let f = fleet.unwrap();
        assert_eq!(f.timing, Timing::default(), "never the bad values");
        let p = f.settings_problem.clone().unwrap();
        assert!(p.contains("invalid: beacon window must be 120 to 3600 s") && p.ends_with("; using defaults"), "{p}");
        assert!(notes.contains(&p), "{notes:?}");
        std::fs::write(&file, "[timing]\nwhat = 1\n").unwrap();
        assert!(load().0.unwrap().settings_problem.is_some(), "unknown key");
        std::fs::write(&file, "").unwrap();
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
        let p = load().0.unwrap().settings_problem.unwrap();
        assert!(p.contains("writable by group or others"), "{p}");
        crate::rulefile::TRUST_OWN_FILES.with(|t| t.set(false));
    }

    fn now() -> Instant {
        Instant::now()
    }

    /// The `Runner` of a test: records each list and answers from `fail`
    /// (true: the next run fails).
    pub(crate) fn runner(fail: Arc<AtomicBool>) -> (RelayAllow, Arc<Mutex<Vec<Vec<IpAddr>>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let run: Runner = Box::new(move |a: &[IpAddr]| {
            c.lock().unwrap().push(a.to_vec());
            if fail.load(Ordering::SeqCst) { Err("no D-Bus".into()) } else { Ok(()) }
        });
        (RelayAllow::spawn(run), calls)
    }

    /// Waits for the worker of `fleet` to give `n` results back.
    fn settle(fleet: &mut DaemonFleet, calls: &Mutex<Vec<Vec<IpAddr>>>, n: usize, at: Instant) {
        for _ in 0..500 {
            if calls.lock().unwrap().len() >= n && fleet.pending.is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
            fleet.tick(at);
        }
        panic!("the runner did not run {n} times");
    }

    /// The seed is verified, stored and put in force: one outbound entry
    /// per hub address, and the relay may reach exactly those. A restart
    /// sets the property again.
    #[test]
    fn the_verified_head_makes_the_guard_entries_and_the_relay_addresses() {
        let d = Dir::new("seed");
        let hubs = ["192.0.2.10", "2001:db8::10", "198.51.100.1"];
        let g = genesis(&hubs);
        let p = paths(&d.0, &g);
        std::fs::write(p.config.join(sockowl_fleet::host::SEED_FILE), g.to_file().unwrap()).unwrap();
        for _restart in 0..2 {
            let (allow, calls) = runner(Arc::default());
            let (fleet, notes) = DaemonFleet::load(p.clone(), allow, now());
            let mut fleet = fleet.unwrap();
            assert!(notes.is_empty(), "{notes:?}");
            let (mut m, _) = crate::monitor::tests::monitor();
            assert!(fleet.apply(&mut m, now()).is_empty());
            assert_eq!(m.snapshot().rules.fleet_guard, out(&hubs));
            settle(&mut fleet, &calls, 1, now());
            let want: Vec<IpAddr> = hubs.iter().map(|a| a.parse().unwrap()).collect();
            assert_eq!(*calls.lock().unwrap(), std::slice::from_ref(&want), "set at each start");
            assert_eq!(fleet.allowed.as_ref(), Some(&want));
            fleet.apply(&mut m, now());
            fleet.tick(now());
            assert_eq!(calls.lock().unwrap().len(), 1, "unchanged addresses are not set again");
            let Some((Some(ToClient::Head(Some(h))), false)) = fleet.request(&Request::ReadVerifiedHead, &mut m, now()) else { panic!() };
            assert_eq!((h.fleet, h.hub_addrs, h.port), (g.fingerprint(), want, FLEET_PORT));
        }
    }

    /// A failed `busctl` keeps the old confirmed list and runs again after
    /// the wait, not at once and not never.
    #[test]
    fn a_failed_relay_allow_is_tried_again() {
        let d = Dir::new("retry");
        let g = genesis(&["192.0.2.10"]);
        let p = paths(&d.0, &g);
        std::fs::write(p.config.join(sockowl_fleet::host::SEED_FILE), g.to_file().unwrap()).unwrap();
        let fail = Arc::new(AtomicBool::new(true));
        let (allow, calls) = runner(fail.clone());
        let t0 = now();
        let mut fleet = DaemonFleet::load(p, allow, t0).0.unwrap();
        let (mut m, _) = crate::monitor::tests::monitor();
        fleet.apply(&mut m, t0);
        settle(&mut fleet, &calls, 1, t0);
        assert_eq!(fleet.allowed, None, "not confirmed");
        fleet.tick(t0 + ALLOW_RETRY / 2);
        std::thread::sleep(Duration::from_millis(20));
        fleet.tick(t0 + ALLOW_RETRY / 2);
        assert_eq!(calls.lock().unwrap().len(), 1, "no try before the wait");
        fail.store(false, Ordering::SeqCst);
        settle(&mut fleet, &calls, 2, t0 + ALLOW_RETRY);
        assert_eq!(fleet.allowed, Some(vec!["192.0.2.10".parse().unwrap()]));
    }

    /// Design acceptance: a manifest with a bad signature is not stored and
    /// makes no guard entry; the real one does, once. The reply has the
    /// digest, never the bytes.
    #[test]
    fn a_bad_manifest_is_not_stored_and_makes_no_guard_entry() {
        let d = Dir::new("deliver");
        let g = genesis(&["192.0.2.10"]);
        let p = paths(&d.0, &g);
        let (allow, calls) = runner(Arc::default());
        let (fleet, notes) = DaemonFleet::load(p.clone(), allow, now());
        let mut fleet = fleet.unwrap();
        assert_eq!(notes.len(), 1, "waiting for the relay: {notes:?}");
        let (mut m, _) = crate::monitor::tests::monitor();
        assert!(fleet.apply(&mut m, now()).is_empty());
        assert!(m.snapshot().rules.fleet_guard.is_empty() && fleet.pending.is_none());
        let file = g.to_file().unwrap();
        let mut bad = file.clone();
        *bad.last_mut().unwrap() ^= 0x40;
        let req = Request::DeliverManifest(bad.clone());
        let Some((Some(ToClient::Reply { req: r, msg }), false)) = fleet.request(&req, &mut m, now()) else { panic!() };
        assert_eq!(r, Request::DeliverManifest(Vec::new()), "the bytes do not go back");
        assert!(msg.starts_with(&format!("manifest {} refused", Hash::of(&bad))), "{msg}");
        assert!(m.snapshot().rules.fleet_guard.is_empty(), "no guard entry");
        assert!(fleet.pending.is_none() && calls.lock().unwrap().is_empty(), "no relay address");
        assert!(!p.state.join(sockowl_fleet::host::HEAD_FILE).exists(), "not stored");
        let Some((Some(ToClient::Head(None)), _)) = fleet.request(&Request::ReadVerifiedHead, &mut m, now()) else { panic!() };

        let good = Request::DeliverManifest(file);
        let Some((Some(ToClient::Reply { msg, .. }), true)) = fleet.request(&good, &mut m, now()) else { panic!() };
        assert!(msg.contains(" stored: fleet"), "{msg}");
        assert_eq!(m.snapshot().rules.fleet_guard, out(&["192.0.2.10"]));
        settle(&mut fleet, &calls, 1, now());
        assert!(p.state.join(sockowl_fleet::host::HEAD_FILE).exists());
        let Some((Some(ToClient::Reply { msg, .. }), false)) = fleet.request(&good, &mut m, now()) else { panic!() };
        assert!(msg.ends_with(" unchanged"), "{msg}");
        assert!(fleet.request(&Request::SaveRules, &mut m, now()).is_none(), "not a fleet request");
    }

    /// A chain version that moves the hub: `sockowld` stores it and the
    /// guard entries and the relay addresses follow the new head. A rolled
    /// back version changes nothing.
    #[test]
    fn a_new_version_moves_the_guard_entries() {
        use sockowl_fleet::chain::{sign_change, Chain, ChangeV1, Diff, DiffItemV1, MemberChangedV1, SegmentV1};
        use sockowl_fleet::sign::Context;
        let d = Dir::new("chain");
        let g = genesis(&["192.0.2.10"]);
        let p = paths(&d.0, &g);
        let (allow, calls) = runner(Arc::default());
        let mut fleet = DaemonFleet::load(p, allow, now()).0.unwrap();
        let (mut m, _) = crate::monitor::tests::monitor();
        let deliver = |f: &mut DaemonFleet, m: &mut _, b: Vec<u8>| match f.request(&Request::DeliverManifest(b), m, now()) {
            Some((Some(ToClient::Reply { msg, .. }), changed)) => (msg, changed),
            _ => panic!(),
        };
        deliver(&mut fleet, &mut m, g.to_file().unwrap());
        let chain = Chain::new(g.clone()).unwrap();
        let hub = chain.state().member(&ActorId::new("hub").unwrap()).unwrap();
        let mut moved = hub.member().clone();
        moved.addrs = vec![HubAddr("198.51.100.7".parse().unwrap())];
        let change = ChangeV1 {
            ctx: Context::Manifest,
            fleet: g.fingerprint(),
            id: Hash([1; 32]),
            expiry: u64::MAX,
            pre: [(moved.name.clone(), Some(hub.hash().unwrap()))].into(),
            diff: vec![DiffItemV1::new(&Diff::MemberChanged(MemberChangedV1 { name: moved.name.clone(), entry: Some(moved), op: None })).unwrap()],
        };
        let key = SecretKey::new(KeyKind::Controller, &Secret::from_bytes([3; 32])).unwrap();
        let (raw, sigs) = sign_change(&change, &[&key]).unwrap();
        let v1 = chain.build(raw, sigs, 1_798_329_600_000).unwrap();
        let seg = SegmentV1::encode([v1.raw()]).unwrap();
        let (msg, changed) = deliver(&mut fleet, &mut m, seg.clone());
        assert!(changed && msg.contains(" stored: fleet") && msg.contains(" v1"), "{msg}");
        assert_eq!(m.snapshot().rules.fleet_guard, out(&["198.51.100.7"]));
        settle(&mut fleet, &calls, 1, now());
        assert_eq!(calls.lock().unwrap().last().unwrap(), &vec!["198.51.100.7".parse::<IpAddr>().unwrap()]);
        let Some((Some(ToClient::Head(Some(h))), _)) = fleet.request(&Request::ReadVerifiedHead, &mut m, now()) else { panic!() };
        assert_eq!((h.rev, h.head), (1, v1.hash()));
        // The genesis again: no rollback.
        let (msg, changed) = deliver(&mut fleet, &mut m, g.to_file().unwrap());
        assert!(!changed && msg.ends_with(" unchanged"), "{msg}");
        assert_eq!(m.snapshot().rules.fleet_guard, out(&["198.51.100.7"]));
    }

    /// A version whose time is far ahead of this clock is kept, not
    /// applied; the kept versions are tried again only every `RETRY_KEPT`.
    #[test]
    fn a_version_ahead_of_this_clock_is_kept_for_later() {
        use sockowl_fleet::chain::{sign_change, Chain, ChangeV1, Diff, DiffItemV1, MemberChangedV1, SegmentV1};
        use sockowl_fleet::sign::Context;
        let d = Dir::new("ahead");
        let g = genesis(&["192.0.2.10"]);
        let (allow, _) = runner(Arc::default());
        let t0 = now();
        let mut fleet = DaemonFleet::load(paths(&d.0, &g), allow, t0).0.unwrap();
        let (mut m, _) = crate::monitor::tests::monitor();
        let Some((Some(ToClient::Reply { .. }), true)) = fleet.request(&Request::DeliverManifest(g.to_file().unwrap()), &mut m, t0) else { panic!() };
        let chain = Chain::new(g.clone()).unwrap();
        let hub = chain.state().member(&ActorId::new("hub").unwrap()).unwrap();
        let mut moved = hub.member().clone();
        moved.addrs = vec![HubAddr("198.51.100.7".parse().unwrap())];
        let change = ChangeV1 {
            ctx: Context::Manifest,
            fleet: g.fingerprint(),
            id: Hash([1; 32]),
            expiry: u64::MAX,
            pre: [(moved.name.clone(), Some(hub.hash().unwrap()))].into(),
            diff: vec![DiffItemV1::new(&Diff::MemberChanged(MemberChangedV1 { name: moved.name.clone(), entry: Some(moved), op: None })).unwrap()],
        };
        let key = SecretKey::new(KeyKind::Controller, &Secret::from_bytes([3; 32])).unwrap();
        let (raw, sigs) = sign_change(&change, &[&key]).unwrap();
        let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let v1 = chain.build(raw, sigs, wall + 2 * sockowl_fleet::host::MAX_FUTURE_MS).unwrap();
        let seg = Request::DeliverManifest(SegmentV1::encode([v1.raw()]).unwrap());
        let Some((Some(ToClient::Reply { msg, .. }), false)) = fleet.request(&seg, &mut m, t0) else { panic!() };
        assert!(msg.contains("ahead of this clock") && msg.contains("tried again later"), "{msg}");
        assert_eq!(m.snapshot().rules.fleet_guard, out(&["192.0.2.10"]));
        assert!(!fleet.retry_kept(&mut m, t0 + RETRY_KEPT / 2), "not tried yet");
        assert!(!fleet.retry_kept(&mut m, t0 + RETRY_KEPT), "tried: still ahead");
        let Some((Some(ToClient::Head(Some(h))), _)) = fleet.request(&Request::ReadVerifiedHead, &mut m, t0) else { panic!() };
        assert_eq!(h.rev, 0);
    }

    /// Deliveries are limited by time, not by rounds of the main loop: a
    /// burst of DELIVERY_BURST, then DELIVERIES_PER_SEC. Over the limit one
    /// "busy", then no reply until a delivery is checked again.
    #[test]
    fn deliveries_are_limited_per_second() {
        let d = Dir::new("rate");
        let g = genesis(&["192.0.2.10"]);
        let (allow, _) = runner(Arc::default());
        let t0 = now();
        let mut fleet = DaemonFleet::load(paths(&d.0, &g), allow, t0).0.unwrap();
        let (mut m, _) = crate::monitor::tests::monitor();
        let junk = Request::DeliverManifest(vec![0; 8]);
        let mut send = |f: &mut DaemonFleet, at: Instant| match f.request(&junk, &mut m, at) {
            Some((Some(ToClient::Reply { msg, .. }), _)) => Some(msg),
            Some((None, false)) => None,
            _ => panic!(),
        };
        for _ in 0..DELIVERY_BURST as usize {
            assert!(send(&mut fleet, t0).unwrap().contains(" refused: "));
        }
        assert!(send(&mut fleet, t0).unwrap().starts_with("busy"));
        for _ in 0..100 {
            assert_eq!(send(&mut fleet, t0), None, "no busy flood");
            fleet.tick(t0);
        }
        let t1 = t0 + Duration::from_secs_f64(1.0 / DELIVERIES_PER_SEC);
        assert!(send(&mut fleet, t1).unwrap().contains(" refused: "), "one more after 1/rate s");
        assert!(send(&mut fleet, t1).unwrap().starts_with("busy"));
        // One log line in this second: 3 more checked, 1 + 1 busy, 100
        // dropped and 1 checked wait for the next line.
        assert_eq!(fleet.skipped, 106, "dropped and busy deliveries are counted for the log");
    }
}
