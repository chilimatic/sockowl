//! Signed writes in `sockowld` (step S23): a fleet host with an open
//! ledger takes writes of the controller `ctl` of `tests::genesis`
//! (request key seed 2, controller key seed 3). All data is synthetic.

use super::*;
use crate::ledger::tests::{Host, enabled, entries, host, no_wait};
use crate::monitor::tests::Fake as Kern;
use crate::rules::{Origin, Rules};
use sockowl_fleet::write::{Nonce, WriteV1};
use sockowl_fleet::{KeyKind, Secret, SecretKey};
use sockowl_fleet::sign::Context;
use sockowl_proto::event::ActorId;
use sockowl_proto::ledger::Class;
use sockowl_proto::local::{Action, BlockTarget, Match, Place, RuleTime};

/// A `sockowld` of host `web1`: the monitor with the rules file and the
/// fleet with an open ledger. Beacons are seen unless `beacons` is false.
fn start(h: &Host, beacons: bool) -> (Monitor<Kern>, DaemonFleet) {
    let (mut m, _) = crate::monitor::tests::monitor();
    m.rules_path = h.rules.clone();
    m.base_rules_path = h.rules.clone();
    m.reload_rules_file(&Origin::File).unwrap();
    let mut f = DaemonFleet::load(h.paths.clone(), super::tests::runner(Default::default()).0, Instant::now()).0.unwrap();
    let dir = h.paths.state.join(sockowl_fleet::ledger::LEDGER_DIR);
    f.start_ledger(crate::ledger::LedgerHost::with(h.keys.clone(), dir, h.creds.clone(), no_wait));
    for _ in 0..1000 {
        f.ledger_round(&mut m, Instant::now());
        if f.ledger.as_ref().unwrap().writable().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    f.ledger.as_ref().unwrap().writable().unwrap();
    if beacons {
        f.beacon = |_| true;
    }
    (m, f)
}

fn key(kind: KeyKind, seed: u8) -> SecretKey {
    SecretKey::new(kind, &Secret::from_bytes([seed; 32])).unwrap()
}

/// A write of `ctl` for web1 with nonce `n`, signed with the request key
/// and, if `controller`, the controller key.
fn signed(f: &DaemonFleet, n: u8, base_rev: Option<u64>, request: WriteRequestV1, controller: bool) -> Vec<u8> {
    let c = f.host.chain().unwrap();
    let now = wall_ms();
    let w = WriteV1 {
        ctx: Context::Write,
        fleet: c.state().fleet(),
        host: ActorId::new("web1").unwrap(),
        base_rev,
        head: c.head(),
        issued_at: now,
        nonce: Nonce([n; 16]),
        expiry: now + 60_000,
        request,
    };
    let ck = key(KeyKind::Controller, 3);
    write::sign(ActorId::new("ctl").unwrap(), w, &key(KeyKind::Request, 2), controller.then_some(&ck)).unwrap()
}

fn deny_curl() -> WriteRequestV1 {
    let m = Match { net: None, proto: None, ports: None, exe: Some("/usr/bin/curl".into()), dir: None };
    WriteRequestV1::AddRules { action: Action::Deny, rules: vec![(m, "".into())], time: RuleTime::Always, place: Place::Top }
}

fn allow_curl() -> WriteRequestV1 {
    let WriteRequestV1::AddRules { rules, time, place, .. } = deny_curl() else { unreachable!() };
    WriteRequestV1::AddRules { action: Action::Allow, rules, time, place }
}

fn counter(m: &Monitor<Kern>) -> u64 {
    m.snapshot().rules.ledger.unwrap().revision.unwrap().counter
}

fn send(f: &mut DaemonFleet, m: &mut Monitor<Kern>, bytes: Vec<u8>) -> String {
    match f.request(&Request::FleetWrite(bytes), m, Instant::now()) {
        Some((Some(ToClient::Reply { req: Request::FleetWrite(b), msg }), _)) if b.is_empty() => msg,
        Some((Some(_), _)) => panic!("not a fleet write reply"),
        _ => panic!("no reply"),
    }
}

/// Signs a write of `ctl` (see `signed`) and sends it.
fn write(f: &mut DaemonFleet, m: &mut Monitor<Kern>, n: u8, base_rev: Option<u64>, request: WriteRequestV1, controller: bool) -> String {
    let bytes = signed(f, n, base_rev, request, controller);
    send(f, m, bytes)
}

fn rules_of(m: &Monitor<Kern>) -> Rules {
    m.rules.clone()
}

/// Acceptance: a narrowing write with the request key alone is a ledger
/// entry of the controller (class `control`) before the kernel; its rule
/// is the controller's. A write that is not narrowing needs the
/// controller key, by its kind and by its rule diff.
#[test]
fn a_narrowing_write_applies_and_the_rest_needs_the_controller_key() {
    let d = super::tests::Dir::new("write-classes");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut f) = start(&h, true);
    let at = counter(&m);

    let msg = write(&mut f, &mut m, 1, Some(at), deny_curl(), false);
    assert!(msg.starts_with("fleet write by ctl: "), "{msg}");
    assert_eq!(counter(&m), at + 1);
    let last = entries(f.ledger.as_ref().unwrap()).pop().unwrap();
    assert_eq!((last.class, last.origin), (Class::Control, sockowl_proto::local::Origin::Controller { name: "ctl".into() }));
    let rule = m.rules.rules.iter().find(|r| r.m.exe.as_deref() == Some("/usr/bin/curl")).unwrap();
    assert_eq!(rule.origin, Origin::Controller { name: "ctl".into() });

    // By kind: an allow rule.
    let before = rules_of(&m);
    let msg = write(&mut f, &mut m, 2, Some(at + 1), allow_curl(), false);
    assert!(msg.contains("needs the controller key"), "{msg}");
    // By diff: the toggle of the port 25 block removes it.
    let toggle = WriteRequestV1::ToggleBlock(BlockTarget::Port(6, 25));
    let msg = write(&mut f, &mut m, 3, Some(at + 1), toggle.clone(), false);
    assert!(msg.contains("not narrowing (Removal)"), "{msg}");
    assert_eq!(counter(&m), at + 1, "nothing changed");
    assert_eq!(m.rules.rules.len(), before.rules.len());

    let msg = write(&mut f, &mut m, 4, Some(at + 1), toggle, true);
    assert!(msg.starts_with("fleet write by ctl: "), "{msg}");
    assert_eq!(counter(&m), at + 2);
    let msg = write(&mut f, &mut m, 5, Some(at + 2), allow_curl(), true);
    assert!(!msg.contains("refused"), "{msg}");
    assert_eq!(counter(&m), at + 3);
}

/// Check 11 and the writes that change no rules.
#[test]
fn base_rev_must_be_the_current_revision() {
    let d = super::tests::Dir::new("write-base");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut f) = start(&h, true);
    let at = counter(&m);
    let msg = write(&mut f, &mut m, 1, Some(at + 5), deny_curl(), false);
    assert!(msg.contains("conflict: based on revision"), "{msg}");
    let msg = write(&mut f, &mut m, 2, None, deny_curl(), false);
    assert!(msg.contains("needs base_rev"), "{msg}");
    let msg = write(&mut f, &mut m, 3, Some(at), WriteRequestV1::ScanDevices, true);
    assert!(msg.contains("only for writes that change rules"), "{msg}");
    let msg = write(&mut f, &mut m, 4, None, WriteRequestV1::ScanDevices, false);
    assert!(msg.contains("needs the controller key"), "{msg}");
    assert_eq!(counter(&m), at);
}

/// A write is used once, also after a restart of `sockowld`; until S25
/// sends beacons every write is refused (check 7); a Stuck host refuses
/// every write.
#[test]
fn replays_beacons_and_stuck_are_refused() {
    let d = super::tests::Dir::new("write-replay");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut f) = start(&h, true);
    let at = counter(&m);
    let bytes = signed(&f, 1, Some(at), deny_curl(), false);
    assert!(!send(&mut f, &mut m, bytes.clone()).contains("refused"));
    let msg = send(&mut f, &mut m, bytes.clone());
    assert!(msg.contains("replay"), "{msg}");

    // A new sockowld without beacons (the default until S25): the nonces
    // are gone, the floor file is not, and check 4 comes before check 7.
    drop((m, f));
    let (mut m, mut f) = start(&h, false);
    let msg = send(&mut f, &mut m, bytes);
    assert!(msg.contains("write time"), "{msg}");
    let at = counter(&m);
    let msg = write(&mut f, &mut m, 2, Some(at), deny_curl(), false);
    assert!(msg.contains("no head beacon"), "{msg}");

    // Stuck.
    f.beacon = |_| true;
    m.kernel_stale = true;
    f.ledger_round(&mut m, Instant::now());
    let at = counter(&m);
    let msg = write(&mut f, &mut m, 3, Some(at), deny_curl(), false);
    assert!(msg.contains("fleet writes refused"), "{msg}");
}

/// Check 9 of a host block removal: the id must still be the block the
/// controller's UI showed.
#[test]
fn a_host_block_removal_names_the_block() {
    let d = super::tests::Dir::new("write-host");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut f) = start(&h, true);
    let block = WriteRequestV1::BlockHost { pattern: "ads.example.com".into(), comment: "".into() };
    let at = counter(&m);
    let msg = write(&mut f, &mut m, 1, Some(at), block, false);
    assert!(!msg.contains("refused"), "{msg}");
    let id = m.rules.hosts[0].id;
    let wrong = WriteRequestV1::RemoveHost { id, name: "other.example.com".into() };
    // Host blocks are not in the ledger's rule set: no new revision.
    assert_eq!(counter(&m), at);
    let msg = write(&mut f, &mut m, 2, Some(at), wrong, true);
    assert!(msg.contains("not the one the UI showed"), "{msg}");
    assert_eq!(m.rules.hosts.len(), 1);
    let right = WriteRequestV1::RemoveHost { id, name: "ads.example.com".into() };
    let msg = write(&mut f, &mut m, 3, Some(at), right, true);
    assert!(!msg.contains("refused"), "{msg}");
    assert!(m.rules.hosts.is_empty());
}

/// Every write request has its rule effect: the ones that change no
/// rules carry no `base_rev`. The match in `changes_no_rules` has no
/// wildcard arm.
#[test]
fn writes_without_rule_changes_are_known() {
    let mac = [2, 0, 0, 0, 0, 1];
    assert!(changes_no_rules(&WriteRequestV1::ScanDevices));
    assert!(changes_no_rules(&WriteRequestV1::WakeDevice(mac)));
    assert!(changes_no_rules(&WriteRequestV1::CheckPorts(mac)));
    assert!(changes_no_rules(&WriteRequestV1::StopCapture { id: 1 }));
    assert!(!changes_no_rules(&deny_curl()));
    assert!(!changes_no_rules(&WriteRequestV1::ReloadBlocklists));
    assert!(!changes_no_rules(&WriteRequestV1::SetLimit { exe: "/usr/bin/curl".into(), up_bps: Some(1_000_000), down_bps: None }));
    // Limits go from bytes per second to MB per second.
    let w = wire_request(&WriteRequestV1::SetLimit { exe: "/usr/bin/curl".into(), up_bps: Some(1_500_000), down_bps: None });
    assert_eq!(w, sockowl_proto::local::RequestV7::SetLimit { exe: "/usr/bin/curl".into(), up_mb: Some(1.5), down_mb: None });
}

/// Review L1: the outcome comes from the request, not from its text. A
/// refusal of the request's own checks is a refusal.
#[test]
fn a_refused_request_is_never_applied() {
    let d = super::tests::Dir::new("write-outcome");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut f) = start(&h, true);
    let at = counter(&m);
    let id = m.rules.rules[0].id;
    let wrong = WriteRequestV1::RemoveRule { id, hash: sockowl_proto::Hash([9; 32]) };
    let bytes = signed(&f, 1, Some(at), wrong, true);
    let (msg, applied) = f.fleet_write(&bytes, &mut m, wall_ms());
    assert!(!applied && msg.contains("refused"), "{msg}");
    let timer = WriteRequestV1::SetRuleTimer { id: 999, hash: sockowl_proto::Hash([9; 32]), secs: Some(60) };
    let bytes = signed(&f, 2, Some(at), timer, true);
    let (msg, applied) = f.fleet_write(&bytes, &mut m, wall_ms());
    assert!(!applied, "{msg}");
    let bytes = signed(&f, 3, None, WriteRequestV1::ScanDevices, true);
    let (msg, applied) = f.fleet_write(&bytes, &mut m, wall_ms());
    assert!(!applied && msg.contains("device discovery is off"), "{msg}");
    let bytes = signed(&f, 4, Some(at), deny_curl(), false);
    let (msg, applied) = f.fleet_write(&bytes, &mut m, wall_ms());
    assert!(applied, "{msg}");
    assert!(m.write_gate.is_none(), "the gate is gone after the write");
    // Review L2: text from a write that does not decode is never shown.
    let odd = sockowl_proto::cbor::to_vec(&std::collections::BTreeMap::from([("x\nsockowld: fake", 1u8)])).unwrap();
    let msg = send(&mut f, &mut m, odd);
    assert_eq!(msg, "fleet write refused: malformed write");
}

/// Review M1: a write with only the request key adds at most
/// MAX_NARROWING_RULES rules, and the rate limit counts its rules. Review
/// N4: a controller-signed write counts as one, so 40 rules pass.
#[test]
fn a_request_key_write_adds_few_rules() {
    let d = super::tests::Dir::new("write-many");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut f) = start(&h, true);
    let at = counter(&m);
    let many = |from: usize, n: usize| {
        let rules = (from..from + n)
            .map(|i| (Match { net: None, proto: None, ports: None, exe: Some(format!("/usr/bin/p{i}").as_str().into()), dir: None }, "".into()))
            .collect();
        WriteRequestV1::AddRules { action: Action::Deny, rules, time: RuleTime::Always, place: Place::Top }
    };
    let msg = write(&mut f, &mut m, 1, Some(at), many(0, MAX_NARROWING_RULES + 1), false);
    assert!(msg.contains("need the controller key"), "{msg}");
    let msg = write(&mut f, &mut m, 2, Some(at), many(0, MAX_NARROWING_RULES), false);
    assert!(!msg.contains("refused"), "{msg}");
    // 16 of 30 taken; 40 rules with the controller key count as one.
    let rules = m.rules.rules.len();
    let msg = write(&mut f, &mut m, 3, Some(at + 1), many(100, 40), true);
    assert!(!msg.contains("refused"), "{msg}");
    assert_eq!(m.rules.rules.len(), rules + 40);
    // 17 of 30 taken: 15 more rules with only the request key do not fit.
    let msg = write(&mut f, &mut m, 4, Some(at + 2), many(200, 15), false);
    assert!(msg.contains("rate limit"), "{msg}");
}

/// Review L4: a host whose own entry is suspended is read-only: it takes
/// narrowing writes, but not a write that adds access.
#[test]
fn a_suspended_host_is_read_only() {
    use sockowl_fleet::chain::{sign_change, ChangeV1, Diff, DiffItemV1, MemberChangedV1, MemberOp, SegmentV1};
    let d = super::tests::Dir::new("write-suspended");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut f) = start(&h, true);
    let web1 = ActorId::new("web1").unwrap();
    let c = f.host.chain().unwrap().clone();
    let pre = c.state().member(&web1).unwrap().hash().unwrap();
    let change = ChangeV1 {
        ctx: Context::Manifest,
        fleet: c.state().fleet(),
        id: sockowl_proto::Hash([1; 32]),
        expiry: u64::MAX,
        pre: [(web1.clone(), Some(pre))].into(),
        diff: vec![DiffItemV1::new(&Diff::MemberChanged(MemberChangedV1 { name: web1.clone(), entry: None, op: Some(MemberOp::Suspend) })).unwrap()],
    };
    let (raw, sigs) = sign_change(&change, &[&key(KeyKind::Controller, 3)]).unwrap();
    let v1 = c.build(raw, sigs, wall_ms()).unwrap();
    let seg = SegmentV1::encode([v1.raw()]).unwrap();
    let Some((Some(ToClient::Reply { msg, .. }), _)) = f.request(&Request::DeliverManifest(seg), &mut m, Instant::now()) else { panic!() };
    assert!(msg.contains(" v1"), "{msg}");
    let at = counter(&m);
    let msg = write(&mut f, &mut m, 1, Some(at), allow_curl(), true);
    assert!(msg.contains("read-only"), "{msg}");
    let msg = write(&mut f, &mut m, 2, Some(at), deny_curl(), false);
    assert!(!msg.contains("refused"), "{msg}");
    let msg = write(&mut f, &mut m, 3, None, WriteRequestV1::ScanDevices, true);
    assert!(msg.contains("read-only"), "{msg}");
}

/// Review L3: a write floor ahead of this clock refuses every write and
/// says so in the snapshot; a damaged one too.
#[test]
fn a_floor_ahead_of_the_clock_is_a_problem() {
    let d = super::tests::Dir::new("write-floor");
    let h = host(&d);
    enabled(&h);
    let ahead = wall_ms() + 3_600_000;
    std::fs::create_dir_all(&h.paths.state).unwrap();
    write::save_floor(&h.paths.state, ahead).unwrap();
    let (mut m, mut f) = start(&h, true);
    let problem = m.snapshot().rules.ledger.unwrap().problem.unwrap().shown();
    assert!(problem.contains("write floor") && problem.contains("ahead of this clock"), "{problem}");
    let at = counter(&m);
    let msg = write(&mut f, &mut m, 1, Some(at), deny_curl(), false);
    assert!(msg.contains("ahead of this clock"), "{msg}");
    drop((m, f));
    std::fs::write(h.paths.state.join(write::FLOOR_FILE), "x").unwrap();
    let (m, _f) = start(&h, true);
    let problem = m.snapshot().rules.ledger.unwrap().problem.unwrap().shown();
    assert!(problem.contains("cannot be read"), "{problem}");
}

/// Review G3: a fleet host block is in the rules file at once, though it
/// makes no ledger entry.
#[test]
fn a_fleet_host_block_is_saved() {
    let d = super::tests::Dir::new("write-save");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut f) = start(&h, true);
    let at = counter(&m);
    let block = WriteRequestV1::BlockHost { pattern: "ads.example.com".into(), comment: "".into() };
    let msg = write(&mut f, &mut m, 1, Some(at), block, false);
    assert!(!msg.contains("refused"), "{msg}");
    let text = std::fs::read_to_string(&h.rules).unwrap();
    assert!(text.contains("ads.example.com"), "{text}");
}

/// Review: an end time far ahead is refused, from the fleet and locally.
#[test]
fn a_rule_timer_has_a_maximum() {
    let d = super::tests::Dir::new("write-timer");
    let h = host(&d);
    enabled(&h);
    let (mut m, mut f) = start(&h, true);
    let at = counter(&m);
    let r = &m.rules.rules[0];
    let (id, hash) = (r.id, r.hash().unwrap());
    let timer = |secs| WriteRequestV1::SetRuleTimer { id, hash, secs: Some(secs) };
    let msg = write(&mut f, &mut m, 1, Some(at), timer(u64::MAX), true);
    assert!(msg.contains("refused") && msg.contains("days ahead"), "{msg}");
    let msg = m.set_rule_timer(id, Some(365 * 86_400 + 1), "j");
    assert!(msg.contains("days ahead"), "{msg}");
    assert_eq!(counter(&m), at);
    let msg = write(&mut f, &mut m, 2, Some(at), timer(3600), true);
    assert!(!msg.contains("refused"), "{msg}");
}
