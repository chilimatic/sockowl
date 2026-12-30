use super::*;
use crate::fleet::tests::{Dir, genesis, paths};
use crate::ledgerkey::tests::Fake;
use crate::monitor::tests::Fake as Kern;
use crate::monitor::write;
use crate::proto::{Place, Request, RuleSource, RuleTime};
use crate::rules::BlockTarget;
use sockowl_fleet::Secret;
use sockowl_fleet::host::{HostPaths, SEED_FILE};
use sockowl_proto::ledger::{Change, Class};
use std::os::unix::fs::PermissionsExt;

/// A fleet host in `d`: pin, genesis (it names web1 with host key seed 7),
/// host key, a rules file, and the fake systemd-creds.
pub(crate) struct Host {
    pub(crate) paths: HostPaths,
    pub(crate) keys: KeyPaths,
    pub(crate) creds: Arc<Fake>,
    pub(crate) rules: PathBuf,
}

pub(crate) fn host(d: &Dir) -> Host {
    crate::rulefile::TRUST_OWN_FILES.with(|t| t.set(true));
    crate::rulefile::set_fleet_host(true);
    let g = genesis(&["192.0.2.10"]);
    let p = paths(&d.0, &g);
    std::fs::write(p.config.join(SEED_FILE), g.to_file().unwrap()).unwrap();
    keyfile::write_plain(&p.config.join(HOST_KEY), KeyKind::Host, &Secret::from_bytes([7; 32])).unwrap();
    let keys = crate::ledgerkey::tests::paths(&d.0, true);
    let keys = KeyPaths { config: p.config.clone(), ..keys };
    let rules = d.0.join("rules.toml");
    std::fs::write(&rules, "default = \"allow\"\n\n[[rule]]\naction = \"deny\"\nport = \"25\"\nproto = \"tcp\"\n").unwrap();
    Host { paths: p, keys, creds: Arc::new(Fake { version: 255, ..Fake::default() }), rules }
}

pub(crate) fn no_wait(_: Duration) {}

impl Host {
    /// A new `sockowld`: a monitor with the rules file, and its ledger.
    fn start(&self) -> (Monitor<Kern>, LedgerHost, HostFleet) {
        let (mut m, _) = crate::monitor::tests::monitor();
        m.rules_path = self.rules.clone();
        m.base_rules_path = self.rules.clone();
        m.reload_rules_file(&rules::Origin::File).unwrap();
        let fleet = HostFleet::load(self.paths.clone()).unwrap().unwrap().0;
        let l = LedgerHost::with(self.keys.clone(), self.paths.state.join(LEDGER_DIR), self.creds.clone(), no_wait);
        (m, l, fleet)
    }

    /// `start`, then rounds until the key thread is done.
    fn running(&self) -> (Monitor<Kern>, LedgerHost, HostFleet) {
        let (mut m, mut l, f) = self.start();
        settle(&mut m, &mut l, &f);
        (m, l, f)
    }
}

fn settle(m: &mut Monitor<Kern>, l: &mut LedgerHost, f: &HostFleet) {
    for _ in 0..1000 {
        l.round(m, f, Instant::now());
        if l.key_rx.is_none() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("the key thread did not finish");
}

pub(crate) fn entries(l: &LedgerHost) -> Vec<sockowl_proto::ledger::Entry> {
    l.ledger.as_ref().unwrap().lock().unwrap().entries().unwrap()
}

fn rev(m: &Monitor<Kern>) -> RevisionV1 {
    m.snapshot().rules.ledger.unwrap().revision.unwrap()
}

/// Makes the key as `OpenLedger` does.
pub(crate) fn enabled(h: &Host) {
    assert_eq!(ledgerkey::make(&*h.creds, &h.keys, &h.paths.state.join(LEDGER_DIR)), Ok(true));
}

/// Acceptance: every rule change is an entry before the kernel write;
/// the end of a timed rule raises no counter; a learned rule is `local`;
/// a restart replays the ledger to the same revision.
#[test]
fn a_fleet_host_records_every_rule_change_and_replays_it() {
    let d = Dir::new("ledger-record");
    let h = host(&d);
    enabled(&h);
    let (mut m, l, f) = h.running();
    assert!(l.writable().is_ok(), "{:?}", l.problem);
    let st = m.snapshot().rules.ledger.unwrap();
    assert_eq!((st.key, st.problem), (Some(KeySource::HostTpm2), None));
    assert_eq!(rev(&m).counter, 1, "the first entry: the rules in force");
    assert_eq!(rev(&m).hash, m.rules.ledger_set().hash().unwrap());
    let text = std::fs::read_to_string(&h.rules).unwrap();
    assert_eq!(crate::rulefile::read_revision(&text), Some((1, rev(&m).hash)), "{text}");
    assert_eq!(std::fs::metadata(&h.rules).unwrap().permissions().mode() & 0o777, 0o600);

    m.toggle_block(BlockTarget::Port(17, 53), "j");
    assert_eq!(rev(&m).counter, 2);
    let learned = Request::AddRules {
        action: rules::Action::Allow,
        rules: vec![(rules::Match { exe: Some("/usr/bin/curl".into()), ..Default::default() }, String::new())],
        time: RuleTime::Hour,
        place: Place::Bottom,
        source: RuleSource::Learn,
    };
    m.request_as(learned, "j");
    assert_eq!(rev(&m).counter, 3);
    let until = m.rules.rules.iter().find_map(|r| r.until).unwrap();
    assert!(m.expire_rules(until).is_some());
    assert_eq!(rev(&m).counter, 3, "the end of a timed rule raises no counter");
    assert_eq!(rev(&m).hash, m.rules.ledger_set().hash().unwrap());
    let classes: Vec<Class> = entries(&l).iter().map(|e| e.class).collect();
    assert_eq!(classes, [Class::File, Class::Local, Class::Local, Class::Auto]);
    assert!(matches!(entries(&l)[2].origin, Origin::Learn { .. }));
    assert!(matches!(entries(&l)[3].change, Change::RuleRemoved(_)));
    m.request_as(Request::SaveRules, "j");
    let want = (rev(&m), m.rules.ledger_set());
    drop((m, l, f));

    let (m, l, _f) = h.running();
    assert_eq!((rev(&m), m.rules.ledger_set()), want, "replay gives the same rule set and revision");
    assert_eq!(entries(&l).len(), 4, "no new entry for the same rules");
}

/// A `rules.toml` edit outside sockowl is found by the watch (and on
/// SIGHUP) and recorded as `file`; sockowld's own save is not.
#[test]
fn an_edit_of_the_rules_file_is_a_file_entry() {
    let d = Dir::new("ledger-file");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut l, _f) = h.running();
    m.request_as(Request::SaveRules, "root");
    assert_eq!(l.reload(&mut m), None, "the own save is no edit");
    std::fs::write(&h.rules, "default = \"deny\"\n").unwrap();
    let msg = l.reload(&mut m).unwrap();
    assert!(msg.contains("changed outside sockowl"), "{msg}");
    assert_eq!(m.rules.default, rules::Action::Deny);
    let last = entries(&l).pop().unwrap();
    assert_eq!((last.class, last.origin), (Class::File, Origin::File));
    assert!(matches!(last.change, Change::RulesReplaced(_)), "the rule and the default changed");
    assert_eq!(rev(&m).counter, 2);
    let text = std::fs::read_to_string(&h.rules).unwrap();
    assert_eq!(crate::rulefile::read_revision(&text), Some((2, rev(&m).hash)));
    assert_eq!(l.reload(&mut m), None);

    // Review F-5: an edit that keeps the revision line is an edit too.
    std::fs::write(&h.rules, format!("{}default = \"allow\"\n", crate::rulefile::revision_line(2, &rev(&m).hash))).unwrap();
    let msg = l.reload(&mut m).unwrap();
    assert!(msg.contains("changed outside sockowl"), "{msg}");
    assert_eq!(m.rules.default, rules::Action::Allow);
    assert_eq!(rev(&m).counter, 3);
    assert_eq!(entries(&l).pop().unwrap().class, Class::File);
    assert_eq!(l.reload(&mut m), None);
}

/// Review F-6: a file that does not load stays as the admin wrote it; the
/// rules and the ledger stay; it is reported once per change of the file.
#[test]
fn a_broken_edit_of_the_rules_file_is_kept_and_reported_once() {
    let d = Dir::new("ledger-broken");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut l, _f) = h.running();
    let before = (rev(&m), m.rules.ledger_set(), entries(&l).len());
    let broken = "default = \"allow\"\n[[rule]]\naction = \"nope\"\n";
    std::fs::write(&h.rules, broken).unwrap();
    let msg = l.reload(&mut m).unwrap();
    assert!(msg.contains("not loaded, the file is kept"), "{msg}");
    assert_eq!(std::fs::read_to_string(&h.rules).unwrap(), broken);
    assert_eq!((rev(&m), m.rules.ledger_set(), entries(&l).len()), before);
    // The watch round does not report the same file again.
    l.checked = None;
    l.round(&mut m, &_f, Instant::now());
    assert_eq!(l.check_file(&mut m), None);
    assert_eq!(std::fs::read_to_string(&h.rules).unwrap(), broken);
    // Review R2-3: the UI shows it as the ledger problem.
    let p = m.snapshot().rules.ledger.unwrap().problem.unwrap().shown();
    assert!(p.contains("not loaded, the file is kept"), "{p}");
}

/// Review R2-3: an edit that failed for a reason that goes away (here no
/// room in the kernel's exe id map) is tried again each round, without a change of the file,
/// and the problem goes when it loads.
#[test]
fn a_failed_load_of_the_rules_file_is_tried_again() {
    let d = Dir::new("ledger-retry");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut l, f) = h.running();
    // An exe rule added to the file while the kernel's exe id map has no
    // room for it (S22: refused at step 3, before any entry): a failed
    // load whose reason goes away without a new edit.
    let text = std::fs::read_to_string(&h.rules).unwrap();
    std::fs::write(&h.rules, format!("{text}\n[[rule]]\naction = \"deny\"\nprocess = \"/usr/bin/curl\"\n")).unwrap();
    let live = std::mem::take(&mut m.probe.exe_ids);
    m.probe.exe_ids = (0..crate::probe::EXE_ID_SLOTS as u32).map(|i| (format!("/usr/bin/x{i}"), i + 1)).collect();
    let msg = l.reload(&mut m).unwrap();
    assert!(msg.contains("not loaded") && msg.contains("rule update failed"), "{msg}");
    assert_eq!(l.reload(&mut m), None, "the same reason is logged once");
    l.round(&mut m, &f, Instant::now());
    assert!(m.snapshot().rules.ledger.unwrap().problem.is_some());
    m.probe.exe_ids = live;
    let msg = l.reload(&mut m).unwrap();
    assert!(msg.contains("changed outside sockowl:"), "{msg}");
    l.round(&mut m, &f, Instant::now());
    assert_eq!(m.snapshot().rules.ledger.unwrap().problem, None);
    let text = std::fs::read_to_string(&h.rules).unwrap();
    assert_eq!(crate::rulefile::read_revision(&text), Some((rev(&m).counter, rev(&m).hash)));
}

/// Review F-4: while the ledger key is decrypted a rule change is
/// refused, so none goes unrecorded; an ending timed rule (`auto`) is not.
/// A ledger that fails for good is a red problem and local changes work.
#[test]
fn rule_changes_wait_for_the_ledger_to_open() {
    let d = Dir::new("ledger-pending");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut l, f) = h.start();
    // A key thread that has not answered yet.
    let (tx, rx) = mpsc::channel();
    l.key_rx = Some(rx);
    l.round(&mut m, &f, Instant::now());
    assert!(m.ledger_pending);
    let msg = m.toggle_block(BlockTarget::Port(17, 53), "j");
    assert!(msg.contains("rule history not open yet"), "{msg}");
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_none());
    let r = m.rules.clone();
    assert!(m.record_change(&rules::Origin::Auto { cause: "timer".into() }, &r).is_ok());
    drop(tx);
    l.round(&mut m, &f, Instant::now());
    assert!(!m.ledger_pending && l.failed);
    assert!(m.toggle_block(BlockTarget::Port(17, 53), "j").starts_with("blocked"));
}

/// Review I-R2-1: `OpenLedger` makes rule changes wait at once, not
/// from the next round; the ledger then opens with the change refused.
#[test]
fn open_ledger_makes_rule_changes_wait_at_once() {
    let d = Dir::new("ledger-openwait");
    let h = host(&d);
    let (mut m, mut l, f) = h.running();
    assert!(!m.ledger_pending && l.ledger.is_none());
    let msg = l.open_request(&mut m);
    assert!(msg.contains("ledger key made"), "{msg}");
    assert!(m.ledger_pending);
    let msg = m.toggle_block(BlockTarget::Port(17, 53), "j");
    assert!(msg.contains("rule history not open yet"), "{msg}");
    settle(&mut m, &mut l, &f);
    assert!(!m.ledger_pending && l.ledger.is_some());
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_none());
}

/// A file that equals the rules of the revision in its first line is an
/// older write of sockowld: the ledger wins. Session rules end with the
/// process as `auto` entries.
#[test]
fn the_ledger_wins_over_an_older_own_file() {
    let d = Dir::new("ledger-wins");
    let h = host(&d);
    enabled(&h);
    {
        let (mut m, _l, _f) = h.running();
        m.request_as(Request::SaveRules, "root");
        // After the save: in the ledger, not in the file (a crash before
        // the file write), and a session rule.
        m.toggle_block(BlockTarget::Port(17, 53), "j");
        let session = Request::AddRules {
            action: rules::Action::Allow,
            rules: vec![(rules::Match { ports: Some((80, 80)), proto: Some(6), ..Default::default() }, String::new())],
            time: RuleTime::Session,
            place: Place::Top,
            source: RuleSource::Local,
        };
        m.request_as(session, "j");
        assert_eq!(rev(&m).counter, 3);
    }
    let (m, l, _f) = h.running();
    let es = entries(&l);
    assert_eq!(es.len(), 4);
    assert_eq!(es[3].origin, Origin::Auto { cause: "session ended".into() });
    assert_eq!(rev(&m).counter, 3, "the end of a session rule raises no counter");
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_some(), "the ledger's rule is in force");
    assert!(m.rules.rules.iter().all(|r| !r.temporary));
    assert_eq!(m.rules.ledger_set(), l.ledger.as_ref().unwrap().lock().unwrap().fold().set);
}

/// Review item 3: a file saved while a session rule was in force is an
/// own save too (session rules are never saved); review item 4: warnings
/// after the kernel write do not make the open fail.
#[test]
fn an_own_save_with_session_rules_is_older_and_warnings_do_not_fail() {
    let d = Dir::new("ledger-session-save");
    let h = host(&d);
    enabled(&h);
    {
        let (mut m, _l, _f) = h.running();
        let session = Request::AddRules {
            action: rules::Action::Allow,
            rules: vec![(rules::Match { ports: Some((80, 80)), proto: Some(6), ..Default::default() }, String::new())],
            time: RuleTime::Session,
            place: Place::Top,
            source: RuleSource::Local,
        };
        m.request_as(session, "j");
        m.request_as(Request::SaveRules, "root");
        m.toggle_block(BlockTarget::Port(17, 53), "j");
        assert_eq!(rev(&m).counter, 3);
    }
    let (mut m, _l, f) = h.start();
    m.probe.fail_limits = true;
    let mut l = LedgerHost::with(h.keys.clone(), h.paths.state.join(LEDGER_DIR), h.creds.clone(), no_wait);
    settle(&mut m, &mut l, &f);
    assert!(l.problem.is_none() && !l.failed, "{:?}", l.problem);
    let es = entries(&l);
    assert_eq!(es.iter().filter(|e| e.class == Class::File).count(), 1, "only the first entry: the ledger won");
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_some(), "the ledger's rule is in force");
    assert_eq!(m.rules.ledger_set(), l.ledger.as_ref().unwrap().lock().unwrap().fold().set);
}

/// Acceptance: with a missing or broken credential `sockowld` starts, the
/// rules and the UI work, and fleet writes are refused; never a panic.
#[test]
fn without_a_usable_key_the_firewall_runs_and_fleet_writes_are_refused() {
    let d = Dir::new("ledger-nokey");
    let h = host(&d);
    let (mut m, l, _f) = h.running();
    let p = m.snapshot().rules.ledger.unwrap().problem.unwrap();
    assert!(p.shown().contains("sockowl fleet enable"), "{p:?}");
    assert!(l.writable().is_err());
    let msg = m.toggle_block(BlockTarget::Port(17, 53), "j");
    assert!(msg.starts_with("blocked"), "{msg}");
    assert!(m.snapshot().rules.ledger.unwrap().revision.is_none());

    // A broken credential: decrypt fails five times, then a red problem.
    std::fs::write(h.keys.cred(), b"host:garbage").unwrap();
    let (mut m, l, _f) = h.running();
    let p = m.snapshot().rules.ledger.unwrap().problem.unwrap();
    assert!(p.shown().contains("after 5 tries"), "{p:?}");
    assert!(l.writable().is_err());
    assert!(m.toggle_block(BlockTarget::Port(17, 53), "j").starts_with("blocked"));
}

/// Acceptance: a ledger that its key cannot read (another key, a changed
/// value) is a red problem; the firewall runs on.
#[test]
fn a_ledger_of_another_key_is_a_red_problem() {
    let d = Dir::new("ledger-otherkey");
    let h = host(&d);
    enabled(&h);
    {
        let (mut m, _l, _f) = h.running();
        m.toggle_block(BlockTarget::Port(17, 53), "j");
    }
    // A new credential for the same directory (by hand: `make` refuses).
    std::fs::remove_file(h.keys.cred()).unwrap();
    let sealed = h.creds.encrypt(KeySource::Host, &Secret::from_bytes([42; 32])).unwrap();
    std::fs::write(h.keys.cred(), sealed).unwrap();
    let (mut m, l, _f) = h.running();
    let p = m.snapshot().rules.ledger.unwrap().problem.unwrap().shown();
    assert!(p.contains("ledger damaged at entry 1"), "{p}");
    assert!(l.writable().is_err() && l.failed);
    assert!(m.toggle_block(BlockTarget::Port(6, 22), "j").starts_with("blocked"));
    // OpenLedger never makes a new key for a directory with data.
    std::fs::remove_file(h.keys.cred()).unwrap();
    let mut l = l;
    let msg = l.open_request(&mut m);
    assert!(msg.contains("no new key is made"), "{msg}");
    assert!(!h.keys.cred().exists());
}

/// A kernel write that fails after the entry keeps the new rules (the
/// ledger is the truth) and is tried again.
#[test]
fn a_failed_kernel_write_after_the_entry_is_retried() {
    let d = Dir::new("ledger-kernel");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut l, f) = h.running();
    let live = m.probe.table.clone();
    m.probe.fail_block = true;
    let msg = m.toggle_block(BlockTarget::Port(17, 53), "j");
    assert!(msg.contains("differs from the ledger"), "{msg}");
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_some());
    assert_eq!(rev(&m).counter, 2);
    assert!(m.kernel_stale);
    assert_eq!(m.probe.table, live, "the live half stays as it was");
    // S22 Stuck: a red problem, new changes and fleet writes refused.
    l.round(&mut m, &f, Instant::now());
    assert!(m.snapshot().rules.ledger.unwrap().problem.unwrap().shown().contains("differs from the rule history"));
    assert!(l.writable().is_err());
    let msg = m.toggle_block(BlockTarget::Port(6, 22), "j");
    assert!(msg.contains("rule change refused") && msg.contains("kernel map write failed"), "{msg}");
    assert_eq!(rev(&m).counter, 2, "no entry while Stuck");
    let t0 = m.stuck_tried.unwrap();
    m.probe.fail_block = false;
    assert_eq!(m.retry_kernel(t0 + Duration::from_secs(9)), None, "a retry every 10 s");
    // Review item 5: the retry does what a change does after the kernel
    // write, and says what failed there.
    m.probe.fail_limits = true;
    let msg = m.retry_kernel(t0 + write::STUCK_RETRY).unwrap();
    assert!(msg.contains("bandwidth limits not set"), "{msg}");
    assert!(!m.kernel_stale);
    assert_eq!(m.probe.table, m.rules.entries(), "invariant 5");
    l.round(&mut m, &f, Instant::now());
    assert!(l.writable().is_ok());
    // Step 6 after the retry: the file names the revision.
    let text = std::fs::read_to_string(&h.rules).unwrap();
    assert_eq!(crate::rulefile::read_revision(&text), Some((2, rev(&m).hash)));
}

/// The open waits for a manifest that names this host's key.
#[test]
fn a_host_the_manifest_does_not_name_waits() {
    let d = Dir::new("ledger-unnamed");
    let h = host(&d);
    enabled(&h);
    keyfile::write_plain(&h.paths.config.join(HOST_KEY), KeyKind::Host, &Secret::from_bytes([9; 32])).unwrap();
    let (m, l, _f) = h.running();
    let p = m.snapshot().rules.ledger.unwrap().problem.unwrap().shown();
    assert!(p.contains("does not name this host"), "{p}");
    assert!(!l.failed && l.ledger.is_none());
    assert!(crate::ledgerkey::tests::paths(&d.0, false).config.exists());
}

/// The fold of the open ledger.
fn fold(l: &LedgerHost) -> sockowl_proto::ledger::RuleSetV2 {
    l.ledger.as_ref().unwrap().lock().unwrap().fold().set.clone()
}

/// Invariant 5: the live kernel table is the table of the ledger fold,
/// and the rules in force are the fold.
fn invariant_5(m: &Monitor<Kern>, l: &LedgerHost) {
    assert_eq!(m.rules.ledger_set(), fold(l), "the rules in force are the fold");
    assert_eq!(m.probe.table, m.rules.entries(), "the live kernel table");
    assert_eq!(m.probe.default, m.rules.default.kernel(), "the live default");
    assert!(!m.kernel_stale);
}

/// S22 acceptance: `sockowld` stops (as killed) at each step of the write
/// transaction. After the restart invariant 5 holds; a change stopped
/// before its entry is nowhere (not applied), a change with its entry is
/// in force (never lost); the file names the revision again.
#[test]
fn a_crash_at_each_step_of_the_write_transaction_keeps_invariant_5() {
    use write::CrashAt;
    let target = BlockTarget::Port(17, 53);
    for (at, recorded) in [
        (CrashAt::Prepared, false),
        (CrashAt::Committed, true),
        (CrashAt::Inactive, true),
        (CrashAt::Applied, true),
        (CrashAt::Saved, true),
    ] {
        let d = Dir::new(&format!("ledger-crash-{at:?}"));
        let h = host(&d);
        enabled(&h);
        let (mut m, l, f) = h.running();
        let live = m.probe.table.clone();
        m.crash_at = Some(at);
        assert_eq!(m.toggle_block(target.clone(), "j"), write::CRASHED, "{at:?}");
        match at {
            // Nothing in the kernel yet; the live half never changed.
            CrashAt::Prepared | CrashAt::Committed => assert!(m.probe.inactive.is_none() && m.probe.table == live, "{at:?}"),
            CrashAt::Inactive => assert!(m.probe.inactive.is_some() && m.probe.table == live, "{at:?}"),
            CrashAt::Applied | CrashAt::Saved => assert_ne!(m.probe.table, live, "{at:?}"),
        }
        let file = crate::rulefile::read_revision(&std::fs::read_to_string(&h.rules).unwrap()).unwrap().0;
        assert_eq!(file, if at == CrashAt::Saved { 2 } else { 1 }, "{at:?}: the file is saved at step 6 only");
        drop((m, l, f));

        // The restart: new maps (the pins of the old run are replaced),
        // the rules file loaded, then the ledger replayed.
        let (m, l, _f) = h.running();
        invariant_5(&m, &l);
        assert_eq!(rev(&m).counter, if recorded { 2 } else { 1 }, "{at:?}");
        assert_eq!(m.rules.find_block(&target).is_some(), recorded, "{at:?}");
        assert_eq!(entries(&l).len(), if recorded { 2 } else { 1 }, "{at:?}: no entry made at the restart");
        let text = std::fs::read_to_string(&h.rules).unwrap();
        assert_eq!(crate::rulefile::read_revision(&text), Some((rev(&m).counter, rev(&m).hash)), "{at:?}");
    }
}

/// A crash while Stuck: the restart writes the kernel table from the fold.
#[test]
fn a_crash_while_stuck_applies_the_fold_at_the_restart() {
    let d = Dir::new("ledger-crash-stuck");
    let h = host(&d);
    enabled(&h);
    let (mut m, l, f) = h.running();
    // The flip fails after the inactive half is written.
    m.probe.fail_flip = true;
    let msg = m.toggle_block(BlockTarget::Port(17, 53), "j");
    assert!(msg.contains("differs from the ledger"), "{msg}");
    assert!(m.kernel_stale && m.probe.flips == 1, "only the start flipped");
    drop((m, l, f));
    let (m, l, _f) = h.running();
    invariant_5(&m, &l);
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_some());
}

/// S22 acceptance: two writes prepared at the same time give one applied
/// and one conflict; the live kernel table equals the fold after both.
#[test]
fn two_writes_prepared_at_once_give_one_applied_and_one_conflict() {
    use sockowl_proto::fsm::WriteState;
    let d = Dir::new("ledger-conflict");
    let h = host(&d);
    enabled(&h);
    let (mut m, l, _f) = h.running();
    let by = rules::Origin::Local { user: "j".into() };
    let block = |t: BlockTarget| {
        move |r: &mut Rules| {
            r.block(t.clone())?;
            Ok(format!("blocked {t}"))
        }
    };
    let a = m.prepare(&by, None, block(BlockTarget::Port(17, 53))).unwrap();
    let b = m.prepare(&by, None, block(BlockTarget::Port(6, 22))).unwrap();
    assert_eq!((a.tx.state(), b.tx.state()), (WriteState::Prepared, WriteState::Prepared));
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_none(), "prepared is in memory only");
    assert_eq!(rev(&m).counter, 1);
    assert!(m.commit(a).unwrap().starts_with("blocked"));
    let e = m.commit(b).unwrap_err();
    assert!(e.contains("conflict"), "{e}");
    assert_eq!(rev(&m).counter, 2);
    assert!(m.rules.find_block(&BlockTarget::Port(6, 22)).is_none());
    invariant_5(&m, &l);
    assert_eq!(m.probe.flips, 2, "the start and one write");
}

/// A table that does not fit is refused at step 3: no entry, no kernel
/// write, so the host never gets Stuck on it.
#[test]
fn a_table_that_does_not_fit_is_refused_before_the_entry() {
    let d = Dir::new("ledger-prepare");
    let h = host(&d);
    enabled(&h);
    let (mut m, l, _f) = h.running();
    let long = format!("/{}", "a".repeat(sockowl_common::MAX_EXE_PATH));
    let msg = m.toggle_block(BlockTarget::Exe(long), "j");
    assert!(msg.contains("absolute path under"), "{msg}");
    // The table check of step 3 on its own (the rules refuse first).
    let ids = std::collections::BTreeMap::from([(format!("/{}", "a".repeat(sockowl_common::MAX_EXE_PATH)), 1)]);
    assert!(crate::probe::Table::build(Vec::new(), &ids, 0).is_err());
    let many = vec![sockowl_common::RuleEntry::default(); sockowl_common::MAX_RULES as usize + 1];
    assert!(crate::probe::Table::build(many, &Default::default(), 0).is_err());
    assert_eq!(rev(&m).counter, 1);
    invariant_5(&m, &l);
}

/// Step 6 saves every recorded change at once, under the file lock; a
/// file of a newer revision of the same ledger stays, any other is
/// written over.
#[test]
fn step_6_saves_each_change_and_never_over_a_newer_save() {
    let d = Dir::new("ledger-save");
    let h = host(&d);
    enabled(&h);
    let (mut m, l, _f) = h.running();
    let first = rev(&m);
    m.toggle_block(BlockTarget::Port(17, 53), "j");
    let text = std::fs::read_to_string(&h.rules).unwrap();
    assert_eq!(crate::rulefile::read_revision(&text), Some((2, rev(&m).hash)), "saved without `s`");
    assert!(text.contains("53"), "{text}");
    let known = |c: u64, hsh: sockowl_proto::Hash| l.ledger.as_ref().unwrap().lock().unwrap().set_at(&RevisionV1 { counter: c, hash: hsh }).unwrap().is_some();
    // An older save (revision 1) never goes over the newer file.
    let old = crate::rulefile::save_newer(&h.rules, "old\n", first.counter, known).unwrap();
    assert!(!old);
    assert_eq!(std::fs::read_to_string(&h.rules).unwrap(), text);
    // A revision line the ledger does not know is no save of it.
    let fake = format!("{}default = \"deny\"\n", crate::rulefile::revision_line(99, &first.hash));
    std::fs::write(&h.rules, &fake).unwrap();
    assert!(crate::rulefile::save_newer(&h.rules, &text, 2, known).unwrap());
    assert_eq!(std::fs::read_to_string(&h.rules).unwrap(), text);
}

/// A profile load saves step 6 to the profile's file, never over the
/// file of the profile before.
#[test]
fn a_profile_load_saves_to_the_profile_file() {
    let d = Dir::new("ledger-profile");
    let h = host(&d);
    enabled(&h);
    let (mut m, _l, _f) = h.running();
    let base = std::fs::read_to_string(&h.rules).unwrap();
    let p = crate::monitor::profile_path(&h.rules, "work");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, "default = \"deny\"\n").unwrap();
    let msg = m.load_profile("work", "j");
    assert!(msg.starts_with("profile work"), "{msg}");
    assert_eq!(std::fs::read_to_string(&h.rules).unwrap(), base, "the old profile's file stays");
    let text = std::fs::read_to_string(&p).unwrap();
    assert_eq!(crate::rulefile::read_revision(&text), Some((2, rev(&m).hash)), "{text}");
}

/// S22 review SEC-3: while Stuck a timed rule still ends (an `auto`
/// transaction); its commit writes the whole table and ends Stuck.
#[test]
fn a_timed_rule_ends_while_stuck_and_ends_stuck() {
    let d = Dir::new("ledger-stuck-timer");
    let h = host(&d);
    enabled(&h);
    let (mut m, l, _f) = h.running();
    let timed = Request::AddRules {
        action: rules::Action::Allow,
        rules: vec![(rules::Match { exe: Some("/usr/bin/curl".into()), ..Default::default() }, String::new())],
        time: RuleTime::Hour,
        place: Place::Bottom,
        source: RuleSource::Local,
    };
    m.request_as(timed, "j");
    let until = m.rules.rules.iter().find_map(|r| r.until).unwrap();
    m.probe.fail_block = true;
    m.toggle_block(BlockTarget::Port(17, 53), "j");
    assert!(m.kernel_stale);
    // The kernel write of the timer end fails too: still Stuck, but the
    // rule is gone from the rules and the ledger.
    assert!(m.expire_rules(until).unwrap().contains("rule ended"));
    assert!(m.kernel_stale && m.rules.rules.iter().all(|r| r.until.is_none()));
    m.probe.fail_block = false;
    let id = m.rules.rules[0].id;
    assert!(m.set_rule_timer(id, Some(60), "j").contains("rule change refused"), "a local change is refused while Stuck");
    // A timed rule that ends after the kernel works again ends Stuck.
    m.kernel_stale = false;
    m.set_rule_timer(id, Some(60), "j");
    let until = m.rules.rules.iter().find_map(|r| r.until).unwrap();
    m.probe.fail_block = true;
    m.toggle_block(BlockTarget::Port(6, 22), "j");
    assert!(m.kernel_stale);
    m.probe.fail_block = false;
    assert!(m.expire_rules(until).unwrap().contains("rule ended"));
    assert!(!m.kernel_stale);
    invariant_5(&m, &l);
}

/// S22 review SEC-1 and SEC-9: the save lock is a private file, never the
/// directory; a held lock is an error at once, not a wait; a FIFO at the
/// rules path does not block; a symlink as the lock file is refused.
#[test]
fn the_save_lock_never_waits_and_a_fifo_never_blocks() {
    use std::os::fd::AsRawFd;
    let d = Dir::new("ledger-lock");
    crate::rulefile::TRUST_OWN_FILES.with(|t| t.set(true));
    let path = d.0.join("rules.toml");
    let yes = |_: u64, _: sockowl_proto::Hash| true;
    assert!(crate::rulefile::save_newer(&path, "a\n", 1, yes).unwrap());
    let lock_path = d.0.join(crate::rulefile::LOCK_FILE);
    assert_eq!(std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777, 0o600);
    let held = std::fs::File::open(&lock_path).unwrap();
    // SAFETY: a valid open descriptor.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);
    let t = Instant::now();
    assert!(crate::rulefile::save_newer(&path, "b\n", 2, yes).is_err());
    assert!(t.elapsed() < Duration::from_secs(1));
    drop(held);
    // A FIFO in place of the rules file: read without waiting, then
    // replaced by the save.
    std::fs::remove_file(&path).unwrap();
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid C string.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert!(crate::rulefile::save_newer(&path, "c\n", 3, yes).unwrap());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "c\n");
    std::fs::remove_file(&lock_path).unwrap();
    std::os::unix::fs::symlink(d.0.join("elsewhere"), &lock_path).unwrap();
    assert!(crate::rulefile::save_newer(&path, "d\n", 4, yes).is_err());
    assert!(!d.0.join("elsewhere").exists());
}

/// Review SEC-7 of S22: a crash after the ledger entry and before the
/// save leaves a rules file with an older revision than the plain mark.
/// At the restart, before the key opens (or when it fails), that is a red
/// problem and rule changes wait; once the ledger opens its rules win.
#[test]
fn a_rules_file_behind_the_mark_holds_rule_changes_until_the_ledger_opens() {
    let d = Dir::new("ledger-behind");
    let h = host(&d);
    enabled(&h);
    let mark = h.paths.state.join(REVISION_FILE);
    {
        let (mut m, l, f) = h.running();
        assert_eq!(std::fs::read_to_string(&mark).unwrap(), format!("1 {}\n", rev(&m).hash), "written at the open");
        m.crash_at = Some(write::CrashAt::Committed);
        assert_eq!(m.toggle_block(BlockTarget::Port(17, 53), "j"), write::CRASHED);
        drop((m, l, f));
    }
    assert!(std::fs::read_to_string(&mark).unwrap().starts_with("2 "));
    let (mut m, mut l, f) = h.start();
    let (tx, rx) = mpsc::channel();
    l.key_rx = Some(rx);
    l.round(&mut m, &f, Instant::now());
    assert!(m.ledger_pending);
    let p = m.snapshot().rules.ledger.unwrap().problem.unwrap();
    assert!(p.as_bytes().windows(18).any(|w| w == b"names revision 1, "), "{p:?}");
    // The key fails: the changes still wait.
    drop(tx);
    l.round(&mut m, &f, Instant::now());
    assert!(m.ledger_pending && l.failed);
    let msg = m.toggle_block(BlockTarget::Port(17, 54), "j");
    assert!(msg.contains("rule history not open yet"), "{msg}");
    drop((m, l, f));
    // A start whose key opens: the ledger's rules are in force, and the
    // problem is gone.
    let (m, l, _f) = h.running();
    assert!(!m.ledger_pending && l.ledger.is_some());
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_some());
    assert_eq!(m.snapshot().rules.ledger.unwrap().problem, None);
}

/// A mark that is not behind the rules file, and no mark at all, hold
/// nothing.
#[test]
fn a_rules_file_at_the_mark_holds_nothing() {
    let d = Dir::new("ledger-not-behind");
    let h = host(&d);
    enabled(&h);
    drop(h.running());
    let (mut m, mut l, f) = h.start();
    let (_tx, rx) = mpsc::channel();
    l.key_rx = Some(rx);
    l.round(&mut m, &f, Instant::now());
    assert!(m.ledger_pending, "the key thread has not answered");
    assert_eq!(l.behind, None);
    std::fs::remove_file(h.paths.state.join(REVISION_FILE)).unwrap();
    let (mut m, mut l, f) = h.start();
    l.round(&mut m, &f, Instant::now());
    assert_eq!(l.behind, None);
}

/// S25-SEC-9 (c): a rules file at the mark's counter with another hash
/// holds rule changes like one behind it.
#[test]
fn a_rules_file_with_another_hash_at_the_mark_holds_rule_changes() {
    let d = Dir::new("ledger-other-hash");
    let h = host(&d);
    enabled(&h);
    drop(h.running());
    let mark = h.paths.state.join(REVISION_FILE);
    let n: u64 = std::fs::read_to_string(&mark).unwrap().split(' ').next().unwrap().parse().unwrap();
    std::fs::write(&mark, format!("{n} {}\n", Hash([7; 32]))).unwrap();
    let (mut m, mut l, f) = h.start();
    let (_tx, rx) = mpsc::channel();
    l.key_rx = Some(rx);
    l.round(&mut m, &f, Instant::now());
    assert!(m.ledger_pending);
    let p = m.snapshot().rules.ledger.unwrap().problem.unwrap();
    assert!(p.as_bytes().windows(12).any(|w| w == b"another hash"), "{p:?}");
}

/// S25-SEC-9 (a): a mark that cannot be written is red until a later
/// write succeeds; the change itself is not refused.
#[test]
fn a_failed_mark_write_is_red_until_one_succeeds() {
    let d = Dir::new("ledger-mark-fails");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut l, f) = h.running();
    assert_eq!(m.snapshot().rules.ledger.unwrap().problem, None);
    let mark = h.paths.state.join(REVISION_FILE);
    std::fs::remove_file(&mark).unwrap();
    std::fs::create_dir(&mark).unwrap();
    m.toggle_block(BlockTarget::Port(17, 53), "j");
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_some(), "the change is in force");
    l.round(&mut m, &f, Instant::now());
    let p = m.snapshot().rules.ledger.unwrap().problem.unwrap();
    assert!(p.as_bytes().windows(14).any(|w| w == b"cannot be writ"), "{p:?}");
    std::fs::remove_dir(&mark).unwrap();
    m.toggle_block(BlockTarget::Port(17, 54), "j");
    l.round(&mut m, &f, Instant::now());
    assert_eq!(m.snapshot().rules.ledger.unwrap().problem, None);
    assert!(std::fs::read_to_string(&mark).unwrap().starts_with(&format!("{} ", rev(&m).counter)));
}

/// S25-SEC-9 (b): a mark ahead of the ledger at its open (a ledger rolled
/// back or lost) is red and is not overwritten; the next recorded change
/// writes it again and the problem goes.
#[test]
fn a_mark_ahead_of_the_ledger_is_red_at_the_open() {
    let d = Dir::new("ledger-mark-ahead");
    let h = host(&d);
    enabled(&h);
    drop(h.running());
    let mark = h.paths.state.join(REVISION_FILE);
    let ahead = format!("99 {}\n", Hash([7; 32]));
    std::fs::write(&mark, &ahead).unwrap();
    let (mut m, mut l, f) = h.running();
    assert!(l.ledger.is_some(), "the ledger opens");
    let p = m.snapshot().rules.ledger.unwrap().problem.unwrap();
    assert!(p.as_bytes().windows(11).any(|w| w == b"rolled back"), "{p:?}");
    assert_eq!(std::fs::read_to_string(&mark).unwrap(), ahead, "kept as the evidence");
    m.toggle_block(BlockTarget::Port(17, 53), "j");
    l.round(&mut m, &f, Instant::now());
    assert_eq!(m.snapshot().rules.ledger.unwrap().problem, None);
}
