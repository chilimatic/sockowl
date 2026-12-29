use super::*;
use crate::fleet::tests::{Dir, genesis, paths};
use crate::ledgerkey::tests::Fake;
use crate::monitor::tests::Fake as Kern;
use crate::proto::{Place, Request, RuleSource, RuleTime};
use crate::rules::BlockTarget;
use sockowl_fleet::Secret;
use sockowl_fleet::host::{HostPaths, SEED_FILE};
use sockowl_proto::ledger::{Change, Class};
use std::os::unix::fs::PermissionsExt;

/// A fleet host in `d`: pin, genesis (it names web1 with host key seed 7),
/// host key, a rules file, and the fake systemd-creds.
struct Host {
    paths: HostPaths,
    keys: KeyPaths,
    creds: Arc<Fake>,
    rules: PathBuf,
}

fn host(d: &Dir) -> Host {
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

fn no_wait(_: Duration) {}

impl Host {
    /// A new `sockowld`: a monitor with the rules file, and its ledger.
    fn start(&self) -> (Monitor<Kern>, LedgerHost, HostFleet) {
        let (mut m, _) = crate::monitor::tests::monitor();
        m.rules_path = self.rules.clone();
        m.base_rules_path = self.rules.clone();
        m.reload_rules_file(&rules::Origin::File);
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

fn entries(l: &LedgerHost) -> Vec<sockowl_proto::ledger::Entry> {
    l.ledger.as_ref().unwrap().lock().unwrap().entries().unwrap()
}

fn rev(m: &Monitor<Kern>) -> RevisionV1 {
    m.snapshot().rules.ledger.unwrap().revision.unwrap()
}

/// Makes the key as `OpenLedger` does.
fn enabled(h: &Host) {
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
    let msg = l.open_request();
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
    let (mut m, _l, _f) = h.running();
    m.probe.fail_block = true;
    let msg = m.toggle_block(BlockTarget::Port(17, 53), "j");
    assert!(msg.contains("differs from the ledger"), "{msg}");
    assert!(m.rules.find_block(&BlockTarget::Port(17, 53)).is_some());
    assert_eq!(rev(&m).counter, 2);
    assert!(m.kernel_stale);
    assert_eq!(m.retry_kernel(), None, "still failing");
    m.probe.fail_block = false;
    assert!(m.retry_kernel().is_some());
    assert!(!m.kernel_stale);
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
