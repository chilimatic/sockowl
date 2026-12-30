//! `sockowld`'s host ledger (cargo feature `fleet`): the ledger key, the
//! open ledger, the rules file next to it, and the status for the UIs.
//!
//! - On a fleet host the ledger key is decrypted in a thread at the start
//!   ([`crate::ledgerkey`]); the main loop takes it when it is there. The
//!   ledger opens when the key is there and the verified manifest names
//!   this host by its host key: the ledger is `ledger/<host>`, signed with
//!   `/etc/sockowl/fleet/host.key`.
//! - At the open ([`reconcile`]) the ledger and the rules in force are made
//!   one: session rules and timed rules that ended while `sockowld` was
//!   down leave the ledger as `auto` entries; an empty ledger gets the
//!   rules in force as its first entry (`file`); a rules file that equals
//!   the rule set of the revision in its first line (without its session
//!   rules and ended timed rules) is `sockowld`'s own (older) write, and
//!   the ledger wins; any other difference is an edit
//!   outside sockowl and becomes a `file` entry with the diff.
//! - From then on every rule change goes through `Monitor::change_rules`,
//!   which records it here before the kernel write ([`Recorder`]). While
//!   the key is decrypted, rule changes are refused (`ledger_pending`).
//! - The rules file is watched (every `WATCH_EVERY` and on SIGHUP): a file
//!   whose rules differ from the ledger's is read again and recorded as
//!   `file`; one that does not load is kept, shown as the ledger problem
//!   and checked again each round until it loads (reported once per
//!   reason).
//! - Any problem (no key, a damaged ledger, systemd too old) is shown red
//!   in the UIs; `sockowld` runs on as a local firewall and
//!   [`LedgerHost::writable`] refuses fleet writes.
//! - Each recorded revision is also written in plain to [`REVISION_FILE`]
//!   in the fleet state directory, before the kernel write (review SEC-7
//!   of S22). After a crash between the kernel write and the save of the
//!   rules file, the file names an older revision than this mark. At the
//!   start, before the key opens, that is a red problem, and rule changes
//!   wait (`ledger_pending`) until the ledger opens and its rules win. A
//!   file at the mark's counter with another hash is the same. A mark
//!   that cannot be written is red until a later write succeeds; a mark
//!   ahead of the ledger at its open (a ledger rolled back or lost) is red
//!   too, and is not overwritten (review S25-SEC-9).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use sockowl_fleet::host::HostFleet;
use sockowl_fleet::keyfile;
use sockowl_fleet::keys::HOST_KEY;
use sockowl_fleet::ledger::{HostLedger, LEDGER_DIR};
use sockowl_fleet::{KeyKind, SecretKey};
use sockowl_proto::Hash;
use sockowl_proto::ledger::RevisionV1;
use sockowl_proto::local::{KeySource, LedgerStatusV1, Origin};

use crate::ledgerkey::{self, Creds, KeyError, KeyPaths, LedgerKey};
use crate::monitor::{Monitor, RuleLedger};
use crate::probe::Kernel;
use crate::rulefile;
use crate::rules::{self, Rules};

/// How often the rules file is checked for an edit outside sockowl.
pub(crate) const WATCH_EVERY: Duration = Duration::from_secs(5);

/// The file in the fleet state directory with the newest recorded
/// revision, in plain (`<counter> <hash>`): readable without the ledger
/// key (review SEC-7 of S22).
pub(crate) const REVISION_FILE: &str = "rules.revision";

/// Why the revision mark is not right: it could not be written, or it was
/// ahead of the ledger at the open. Shared by the ledger host and the
/// recorder; a red problem until a later write of the mark succeeds.
type MarkProblem = Arc<Mutex<Option<String>>>;

/// Writes `rev` to the mark file `path` (0600). The entry is already
/// durable, so a failure does not fail the change: it is logged and set
/// in `problem` (red) until a later write succeeds.
fn mark_revision(path: &Path, rev: &RevisionV1, problem: &MarkProblem) {
    let text = format!("{} {}\n", rev.counter, rev.hash);
    let result = keyfile::write_file(path, text.as_bytes(), 0o600, keyfile::Replace::Yes).map_err(|e| {
        eprintln!("sockowld: host ledger: revision mark {}: {e}", path.display());
        format!("the revision mark {} cannot be written ({e}): after a crash a rules file behind the ledger is not found", path.display())
    });
    if let Ok(mut p) = problem.lock() {
        *p = result.err();
    }
}

/// The revision in the mark file `path`: None when there is none; Err
/// when it cannot be read.
fn read_mark(path: &Path) -> Result<Option<(u64, Hash)>, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => {
            let (n, h) = t.trim().split_once(' ').ok_or_else(|| format!("{}: damaged", path.display()))?;
            Ok(Some((n.parse().map_err(|_| format!("{}: damaged", path.display()))?, h.parse().map_err(|_| format!("{}: damaged", path.display()))?)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The open ledger as `Monitor::change_rules` sees it, the path of the
/// revision mark and its problem.
struct Recorder(Arc<Mutex<HostLedger>>, PathBuf, MarkProblem);

impl RuleLedger for Recorder {
    fn record(&mut self, by: &rules::Origin, rules: &Rules) -> Result<bool, String> {
        let mut l = self.0.lock().map_err(|_| "ledger lock poisoned".to_string())?;
        let rev = l.record(&by.into(), &rules.ledger_set()).map_err(|e| e.to_string())?;
        if let Some(rev) = &rev {
            mark_revision(&self.1, rev, &self.2);
        }
        Ok(rev.is_some())
    }

    fn revision(&self) -> RevisionV1 {
        self.0.lock().map_or(RevisionV1 { counter: 0, hash: Hash::ZERO }, |l| l.revision())
    }

    fn knows(&self, rev: &RevisionV1) -> bool {
        self.0.lock().is_ok_and(|l| matches!(l.set_at(rev), Ok(Some(_))))
    }

    fn accept(&mut self, by: &rules::Origin, rev: &RevisionV1) -> Result<RevisionV1, String> {
        use sockowl_proto::ledger::{BaselineAcceptedV1, Change};
        let mut l = self.0.lock().map_err(|_| "ledger lock poisoned".to_string())?;
        let rev = l.append(&by.into(), Change::BaselineAccepted(BaselineAcceptedV1 { accepted: *rev })).map_err(|e| e.to_string())?;
        mark_revision(&self.1, &rev, &self.2);
        Ok(rev)
    }
}

/// What identifies a version of the rules file without reading it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
}

fn stamp(path: &Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).ok()?;
    Some(Stamp { dev: m.dev(), ino: m.ino(), size: m.size(), mtime_ns: i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()) })
}

/// The host ledger of `sockowld`.
pub(crate) struct LedgerHost {
    keys: KeyPaths,
    dir: PathBuf,
    creds: Arc<dyn Creds>,
    /// Waits between decrypt tries (a real wait in `sockowld`).
    wait: fn(Duration),
    key_rx: Option<mpsc::Receiver<Result<LedgerKey, KeyError>>>,
    key: Option<LedgerKey>,
    ledger: Option<Arc<Mutex<HostLedger>>>,
    source: Option<KeySource>,
    problem: Option<String>,
    /// The open failed for a reason a retry does not fix: no new try
    /// until `OpenLedger` or a restart.
    failed: bool,
    /// The rules file and its stamp when last checked.
    watched: Option<(PathBuf, Option<Stamp>)>,
    checked: Option<Instant>,
    /// An edit of the rules file outside sockowl that did not load: shown
    /// as the ledger problem, and the file is checked again each round
    /// until it loads or equals the ledger's rules.
    file_problem: Option<String>,
    /// The write transaction is Stuck (`Monitor::kernel_stale`): a red
    /// problem, and fleet writes are refused.
    stuck: bool,
    /// This host's member name, once the ledger is open.
    name: Option<sockowl_proto::event::ActorId>,
    /// Why fleet writes are refused although the ledger is fine (the
    /// write floor): shown last, after the ledger's own problems.
    write_problem: Option<String>,
    /// SEC-7: the rules file names an older revision than the mark, so a
    /// recorded change may not be in force. Shown red and rule changes
    /// wait until the ledger opens. None once checked and fine, or open.
    behind: Option<String>,
    /// The mark was compared with the rules file at the start.
    behind_checked: bool,
    /// The revision mark could not be written, or was ahead of the ledger
    /// at its open (S25-SEC-9): red.
    mark_problem: MarkProblem,
}

fn real_wait(d: Duration) {
    std::thread::sleep(d);
}

impl LedgerHost {
    /// The ledger of a fleet host with the config in `config` and the
    /// state in `state`; starts decrypting the key if there is one.
    pub(crate) fn start(config: &Path, state: &Path) -> LedgerHost {
        Self::with(KeyPaths::system(config), state.join(LEDGER_DIR), Arc::new(ledgerkey::SystemdCreds::default()), real_wait)
    }

    pub(crate) fn with(keys: KeyPaths, dir: PathBuf, creds: Arc<dyn Creds>, wait: fn(Duration)) -> LedgerHost {
        let mut h = LedgerHost {
            source: keys.read_source(),
            keys,
            dir,
            creds,
            wait,
            key_rx: None,
            key: None,
            ledger: None,
            problem: None,
            failed: false,
            watched: None,
            checked: None,
            file_problem: None,
            stuck: false,
            name: None,
            write_problem: None,
            behind: None,
            behind_checked: false,
            mark_problem: MarkProblem::default(),
        };
        if let Err(e) = ledgerkey::check_systemd(&*h.creds) {
            h.fail(e.to_string());
        } else if std::fs::symlink_metadata(h.keys.cred()).is_ok() {
            h.decrypt();
        } else {
            h.problem = Some("no ledger key yet: run `sudo sockowl fleet enable`".into());
        }
        h
    }

    /// Starts decrypting the key in a thread.
    fn decrypt(&mut self) {
        let (tx, rx) = mpsc::channel();
        let (creds, keys, wait) = (self.creds.clone(), self.keys.clone(), self.wait);
        std::thread::spawn(move || {
            let _ = tx.send(ledgerkey::open(&*creds, &keys, wait));
        });
        self.key_rx = Some(rx);
        self.problem = Some("ledger key being decrypted".into());
    }

    fn fail(&mut self, why: String) {
        eprintln!("sockowld: host ledger: {why}");
        self.problem = Some(why);
        self.failed = true;
    }

    /// Sets why fleet writes are refused (None: they are not); shown in
    /// the snapshot at the next round.
    pub(crate) fn set_write_problem(&mut self, why: Option<String>) {
        self.write_problem = why;
    }

    /// This host's member name in the manifest; None until the ledger
    /// is open.
    pub(crate) fn name(&self) -> Option<&sockowl_proto::event::ActorId> {
        self.name.as_ref()
    }

    /// Signs the ack of a fleet write with the host key (S24), with the
    /// revision of the ledger now. None without an open ledger, or when
    /// it cannot be signed (logged).
    pub(crate) fn sign_ack(&self, mut a: sockowl_fleet::ack::AckV1) -> Option<Vec<u8>> {
        let l = self.ledger.as_ref()?.lock().ok()?;
        a.rev = l.revision();
        sockowl_fleet::ack::sign_ack(&l, a).inspect_err(|e| eprintln!("sockowld: write ack not signed: {e}")).ok()
    }

    /// Signs a conflict (S24) with the revision and, for a write with the
    /// controller key, the rule set and (for a write with a `base_rev`,
    /// not an answer) the ledger events since it. A write with only the
    /// request key gets a short conflict: the revision (its hash is the
    /// rule set's) and `more`, so it cannot make the host read its whole
    /// ledger. None when it cannot be signed (too large; logged).
    pub(crate) fn sign_conflict(&self, mut c: sockowl_fleet::ack::ConflictV1) -> Option<Vec<u8>> {
        use sockowl_fleet::ack::MAX_CONFLICT_ENTRIES;
        let l = self.ledger.as_ref()?.lock().ok()?;
        c.rev = l.revision();
        if !c.controller {
            c.more = true;
            return sockowl_fleet::ack::sign_conflict(&l, c).inspect_err(|e| eprintln!("sockowld: write conflict not signed: {e}")).ok();
        }
        c.rules = l.fold().set.clone();
        if let (Some(base), None) = (c.base_rev, &c.answer) {
            match l.events_since(base, MAX_CONFLICT_ENTRIES) {
                Ok((events, more)) => {
                    c.entries = events.into_iter().map(sockowl_proto::cbor::Bytes).collect();
                    c.more = more;
                }
                // The conflict goes without them; the rule set is in it.
                Err(e) => {
                    eprintln!("sockowld: ledger events for a conflict not read: {e}");
                    c.more = true;
                }
            }
        }
        sockowl_fleet::ack::sign_conflict(&l, c).inspect_err(|e| eprintln!("sockowld: write conflict not signed: {e}")).ok()
    }

    /// Fleet writes (S23) only with an open ledger and no problem.
    pub(crate) fn writable(&self) -> Result<(), String> {
        if self.stuck {
            return Err(format!("fleet writes refused: {}", crate::monitor::write::STUCK));
        }
        match (&self.ledger, &self.problem) {
            (Some(_), None) => Ok(()),
            (_, Some(p)) => Err(format!("fleet writes refused: {p}")),
            (None, None) => Err("fleet writes refused: the ledger is not open".into()),
        }
    }

    /// The newest revision of the open ledger; None while it is not open.
    pub(crate) fn revision(&self) -> Option<RevisionV1> {
        Some(self.ledger.as_ref()?.lock().ok()?.revision())
    }

    /// Signs a state statement (S25) with the host key, with the revision
    /// of the ledger now. None without an open ledger, or when it cannot
    /// be signed (logged).
    pub(crate) fn sign_state(&self, mut s: sockowl_fleet::statement::StateV1) -> Option<Vec<u8>> {
        let l = self.ledger.as_ref()?.lock().ok()?;
        s.rev = l.revision();
        sockowl_fleet::statement::sign_state(&l, s).inspect_err(|e| eprintln!("sockowld: state statement not signed: {e}")).ok()
    }

    /// The path of the revision mark.
    fn mark_path(&self) -> PathBuf {
        self.dir.parent().unwrap_or(&self.dir).join(REVISION_FILE)
    }

    /// SEC-7 at the start: whether the rules file in force names an older
    /// revision than the mark.
    fn check_behind(&mut self, rules_path: &Path) {
        self.behind_checked = true;
        let mark = match read_mark(&self.mark_path()) {
            Ok(Some(m)) => m,
            Ok(None) => return,
            Err(e) => {
                self.behind = Some(format!("rule changes wait for the host ledger: the revision mark cannot be read ({e})"));
                return;
            }
        };
        let file = std::fs::read_to_string(rules_path).ok().and_then(|t| rulefile::read_revision(&t));
        let (n, hash) = file.map_or((0, None), |(n, h)| (n, Some(h)));
        if n < mark.0 {
            self.behind = Some(format!(
                "the rules file {} names revision {n}, the ledger recorded {}: the last change may not be in force until the ledger opens; rule changes wait for it",
                rules_path.display(),
                mark.0
            ));
        } else if n == mark.0 && hash != Some(mark.1) {
            self.behind = Some(format!(
                "the rules file {} names revision {n} with another hash than the ledger recorded: the rules in force may not be the recorded ones until the ledger opens; rule changes wait for it",
                rules_path.display()
            ));
        }
    }

    /// The status for the snapshot.
    fn status(&self) -> LedgerStatusV1 {
        let stuck = self.stuck.then_some(crate::monitor::write::STUCK);
        let behind = self.behind.as_deref().filter(|_| self.ledger.is_none());
        let mark = self.mark_problem.lock().ok().and_then(|p| p.clone());
        // All present problems in this order, so none hides another
        // (S25-R2-6).
        let all: Vec<&str> =
            [stuck, behind, self.problem.as_deref(), mark.as_deref(), self.file_problem.as_deref(), self.write_problem.as_deref()].into_iter().flatten().collect();
        let problem = (!all.is_empty()).then(|| all.join("; "));
        LedgerStatusV1 { revision: None, key: self.source, problem: problem.map(|p| p.as_str().into()) }
    }

    /// Each round of the main loop: takes the key, opens the ledger,
    /// watches the rules file. Whether the snapshot changed.
    pub(crate) fn round<K: Kernel>(&mut self, mon: &mut Monitor<K>, host: &HostFleet, now: Instant) -> bool {
        let before = mon.ledger_status.clone();
        if let Some(rx) = &self.key_rx {
            match rx.try_recv() {
                Ok(Ok(key)) => {
                    self.key = Some(key);
                    self.key_rx = None;
                    self.problem = None;
                }
                Ok(Err(e)) => {
                    self.key_rx = None;
                    self.fail(e.to_string());
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.key_rx = None;
                    self.fail("the key thread ended without a key".into());
                }
            }
        }
        if self.ledger.is_none() && self.key.is_some() && !self.failed {
            self.open(mon, host);
        }
        // While the key is decrypted, rule changes wait (`record_change`):
        // none may go unrecorded. A ledger that fails for good is a red
        // problem, and the host runs on as a local firewall.
        if !self.behind_checked {
            let path = mon.rules_path.clone();
            self.check_behind(&path);
            if let Some(b) = &self.behind {
                eprintln!("sockowld: host ledger: {b}");
            }
        }
        // SEC-7: a rules file behind the mark holds rule changes until
        // the ledger opens, also when the key fails.
        mon.ledger_pending = self.key_rx.is_some() || (self.ledger.is_none() && self.behind.is_some());
        self.stuck = mon.kernel_stale;
        if self.ledger.is_some() && self.checked.is_none_or(|t| now.saturating_duration_since(t) >= WATCH_EVERY) {
            self.checked = Some(now);
            if let Some(msg) = self.check_file(mon) {
                eprintln!("sockowld: {msg}");
            }
        }
        mon.ledger_status = Some(self.status());
        mon.ledger_status != before
    }

    /// SIGHUP: checks the rules file now.
    pub(crate) fn reload<K: Kernel>(&mut self, mon: &mut Monitor<K>) -> Option<String> {
        self.ledger.as_ref()?;
        self.checked = None;
        self.check_file(mon)
    }

    /// Opens the ledger with the key, if the manifest names this host.
    fn open<K: Kernel>(&mut self, mon: &mut Monitor<K>, host: &HostFleet) {
        let Some(key) = &self.key else { return };
        let key_path = host.paths().config.join(HOST_KEY);
        let signer = match keyfile::read_plain(&key_path, KeyKind::Host).map_err(|e| e.to_string()).and_then(|s| SecretKey::new(KeyKind::Host, &s).map_err(|e| e.to_string())) {
            Ok(k) => k,
            Err(e) => return self.fail(format!("host key {}: {e}", key_path.display())),
        };
        let Some(name) = host.host_named(&signer.public().to_bytes()) else {
            // Not a failure: a later manifest may name this host.
            self.problem = Some("the verified manifest does not name this host's key yet".into());
            return;
        };
        // The fleet state directory exists after the first delivery; the
        // store makes only its own directory.
        if let Some(parent) = self.dir.parent() {
            use std::os::unix::fs::DirBuilderExt;
            let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent);
        }
        let mut ledger = match HostLedger::open(&self.dir, key.secret(), host.pin(), name.clone(), signer) {
            Ok(l) => l,
            Err(e) => return self.fail(e.to_string()),
        };
        match reconcile(mon, &mut ledger) {
            Ok(msgs) => {
                for m in msgs {
                    eprintln!("sockowld: host ledger: {m}");
                }
            }
            Err(e) => return self.fail(e),
        }
        let rev = ledger.revision();
        let shared = Arc::new(Mutex::new(ledger));
        // A mark ahead of the ledger, or at its counter with another hash:
        // the ledger was rolled back or lost. Red, and the mark stays as
        // the evidence until the next recorded change (S25-SEC-9).
        match read_mark(&self.mark_path()) {
            Ok(Some((n, h))) if n > rev.counter || (n == rev.counter && h != rev.hash) => {
                let why = format!(
                    "the revision mark {} names revision {n} {h}, the ledger has {} {}: the ledger may have been rolled back or lost",
                    self.mark_path().display(),
                    rev.counter,
                    rev.hash
                );
                eprintln!("sockowld: host ledger: {why}");
                if let Ok(mut p) = self.mark_problem.lock() {
                    *p = Some(why);
                }
            }
            _ => mark_revision(&self.mark_path(), &rev, &self.mark_problem),
        }
        mon.ledger = Some(Box::new(Recorder(shared.clone(), self.mark_path(), self.mark_problem.clone())));
        self.behind = None;
        self.ledger = Some(shared);
        self.name = Some(name);
        self.problem = None;
        // The file names the revision from now on.
        let path = mon.rules_path.clone();
        let own = std::fs::read_to_string(&path).ok().and_then(|t| rulefile::read_revision(&t)) == Some((rev.counter, rev.hash));
        if !own && let Err(e) = rulefile::save(&path, &mon.rules_text()) {
            eprintln!("sockowld: host ledger: rules file {}: {e}", path.display());
        }
        self.watched = Some((path.clone(), stamp(&path)));
        eprintln!("sockowld: host ledger open: revision {} {}", rev.counter, rev.hash);
    }

    /// An edit of the rules file outside sockowl: read it again (as a
    /// replace, like a profile load) and record it as `file`.
    fn check_file<K: Kernel>(&mut self, mon: &mut Monitor<K>) -> Option<String> {
        let path = mon.rules_path.clone();
        let now = stamp(&path);
        match &self.watched {
            // A file that did not load is checked again (a refusal of the
            // ledger, a full disk, can go away).
            Some((p, s)) if *p == path && *s == now && self.file_problem.is_none() => return None,
            // Another profile: its file is new to the watch.
            Some((p, _)) if *p != path => {
                self.watched = Some((path, now));
                self.file_problem = None;
                return None;
            }
            _ => {}
        }
        self.watched = Some((path.clone(), now));
        if now.is_none() {
            self.file_problem = None;
            return None;
        }
        let rev = mon.ledger.as_ref()?.revision();
        let text = rulefile::read(&path, false).ok()??;
        // sockowld's own save: the current revision line and the rules of
        // the ledger. The line alone is not enough: an edit may keep it.
        if rulefile::read_revision(&text) == Some((rev.counter, rev.hash)) {
            let fold = self.ledger.as_ref()?.lock().ok()?.fold().set.clone();
            if file_rule_set(&text, rules::unix_now()).as_ref() == Ok(&settled(fold, rules::unix_now())) {
                self.file_problem = None;
                return None;
            }
        }
        match mon.reload_rules_file(&rules::Origin::File) {
            Ok(msg) => {
                self.file_problem = None;
                // The file now names the revision it was recorded as.
                if let Err(e) = rulefile::save(&path, &mon.rules_text()) {
                    return Some(format!("{msg}; rules file {}: {e}", path.display()));
                }
                self.watched = Some((path.clone(), stamp(&path)));
                Some(format!("rules file {} changed outside sockowl: {msg}", path.display()))
            }
            // The admin's file stays as it is: the rules in force and the
            // ledger did not change. The UI shows it until the file loads;
            // the log gets each new reason once.
            Err(e) => {
                let why = format!("rules file {} changed outside sockowl and was not loaded, the file is kept: {e}", path.display());
                let new = self.file_problem.as_deref() != Some(why.as_str());
                self.file_problem = Some(why.clone());
                new.then_some(why)
            }
        }
    }

    /// `OpenLedger` (root): makes the key if there is none and the ledger
    /// directory is empty, then decrypts it and opens the ledger.
    pub(crate) fn open_request<K: Kernel>(&mut self, mon: &mut Monitor<K>) -> String {
        if self.ledger.is_some() {
            return "the host ledger is open".into();
        }
        if self.key_rx.is_some() {
            return "the ledger key is being decrypted".into();
        }
        match ledgerkey::make(&*self.creds, &self.keys, &self.dir) {
            Ok(made) => {
                self.source = self.keys.read_source();
                self.failed = false;
                self.key = None;
                self.decrypt();
                // From now on, not from the next round: a rule change
                // queued behind this request waits too.
                mon.ledger_pending = true;
                if made { "ledger key made, opening the ledger".into() } else { "opening the ledger".into() }
            }
            Err(e) => {
                self.fail(e.to_string());
                e.to_string()
            }
        }
    }
}

/// Makes the ledger and the rules in force one at the open (see the
/// module documentation). Messages for the log.
pub(crate) fn reconcile<K: Kernel>(mon: &mut Monitor<K>, ledger: &mut HostLedger) -> Result<Vec<String>, String> {
    let mut msgs = Vec::new();
    let e = |e: sockowl_fleet::ledger::LedgerError| e.to_string();
    // Session rules end with the process; timed rules that ended.
    let now = rules::unix_now();
    let mut set = ledger.fold().set.clone();
    set.rules.retain(|r| !r.temporary);
    if ledger.record(&Origin::Auto { cause: "session ended".into() }, &set).map_err(e)?.is_some() {
        msgs.push("session rules of the last run removed".into());
    }
    set.rules.retain(|r| r.until.is_none_or(|u| u > now));
    if ledger.record(&Origin::Auto { cause: "timer".into() }, &set).map_err(e)?.is_some() {
        msgs.push("timed rules that ended removed".into());
    }
    let mine = mon.rules.ledger_set();
    if ledger.is_empty() {
        ledger.record(&Origin::File, &mine).map_err(e)?;
        msgs.push("first entry: the rules in force".into());
        return Ok(msgs);
    }
    if mine == ledger.fold().set {
        return Ok(msgs);
    }
    let text = rulefile::read(&mon.rules_path, false).ok().flatten().unwrap_or_default();
    // The file is an older save of sockowld if it equals the rules of the
    // revision in its first line as a load puts them in force: without the
    // session rules (never saved) and the timed rules that ended since.
    let own = match rulefile::read_revision(&text) {
        Some((counter, hash)) => match (ledger.set_at(&RevisionV1 { counter, hash }).map_err(e)?, file_rule_set(&text, now)) {
            (Some(at), Ok(file)) => settled(at, now) == file,
            _ => false,
        },
        None => false,
    };
    if own {
        // An older write of sockowld (a crash before the file was
        // written): the ledger wins.
        let fold = ledger.fold().set.clone();
        let read = crate::monitor::list_reader(mon.rules.blocklist_names());
        match mon.change_rules_checked(&rules::Origin::Auto { cause: "ledger".into() }, |r| r.set_ledger_set(&fold, read).map(|()| String::new())) {
            Ok(m) if m.is_empty() => {}
            // Warnings of the sync after the kernel write: the rules are in force.
            Ok(m) => msgs.push(format!("after the ledger's rules: {}", m.trim_start_matches("; "))),
            Err(m) => return Err(format!("rules of the ledger not put in force: {m}")),
        }
        msgs.push("rules file was older than the ledger: the ledger's rules are in force".into());
    } else {
        ledger.record(&Origin::File, &mine).map_err(e)?;
        msgs.push("rules file changed outside sockowl: recorded as a file entry".into());
    }
    Ok(msgs)
}

/// `set` without session rules and without the timed rules that ended
/// at `now`: what a load of a saved file of `set` puts in force.
fn settled(mut set: sockowl_proto::ledger::RuleSetV2, now: u64) -> sockowl_proto::ledger::RuleSetV2 {
    set.rules.retain(|r| !r.temporary && r.until.is_none_or(|u| u > now));
    set
}

/// The rule set a load of the rules file `text` puts in force (the part
/// the ledger records), without changing anything. Err: it does not load.
pub(crate) fn file_rule_set(text: &str, now: u64) -> Result<sockowl_proto::ledger::RuleSetV2, String> {
    let parsed = rulefile::parse(text)?;
    let mut r = Rules::default();
    r.default = parsed.default.unwrap_or(rules::Action::Allow);
    for x in parsed.rules.into_iter().filter(|x| x.until.is_none_or(|u| u > now)) {
        let id = r.insert(usize::MAX, x.action, x.m, &x.comment)?;
        r.set_until(id, x.until);
        r.set_origin(id, x.origin);
    }
    for l in parsed.limits {
        r.set_limit(&l.exe, l.up_mb, l.down_mb, &l.comment)?;
    }
    // The ledger keeps the host blocks and the lists, not their names.
    for h in parsed.hosts {
        r.add_host(&h.pattern, &h.comment)?;
    }
    for l in parsed.blocklists {
        let id = r.add_blocklist(&l.path, &l.comment, Ok(Default::default()))?;
        if let Some(b) = r.blocklists.iter_mut().find(|b| b.id == id) {
            b.url = l.url;
        }
    }
    Ok(r.ledger_set())
}

#[cfg(test)]
pub(crate) mod tests;
