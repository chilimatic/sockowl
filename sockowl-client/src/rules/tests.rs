//! The Rules tab against sample snapshots. The expected labels are what
//! `draw_rules` of the terminal UI shows for the same rules.

use super::*;
use sockowl_proto::local::{AlertConfig, Collector, Names, Rules};
use std::collections::BTreeMap;

pub(crate) fn snapshot(rules: Vec<Rule>, fleet_guard: Vec<FleetGuard>) -> Snapshot {
    Snapshot {
        exe_paths: BTreeMap::new(),
        collector: Collector {
            flows: Vec::new(),
            ifaces: BTreeMap::new(),
            total_history: Vec::new(),
            counted: Vec::new(),
            expire_ticks: 10,
        },
        names: Names(BTreeMap::new()),
        rules: Rules {
            rules,
            exe_ids: BTreeMap::new(),
            next_exe_id: 1,
            next_id: 1,
            default: Action::Allow,
            hosts: Vec::new(),
            blocklists: Vec::new(),
            profile: "default".into(),
            alerts: AlertConfig {
                rate_mb: None,
                rate_seconds: 10,
                new_country: false,
                new_device: false,
                device_changes: false,
            },
            limits: Vec::new(),
            profiles_dir: "".into(),
        },
        questions: Vec::new(),
        capture: None,
        devices: Vec::new(),
        fleet_guard,
        ledger: None,
    }
}

fn any() -> Match {
    Match {
        net: None,
        proto: None,
        ports: None,
        exe: None,
        dir: None,
    }
}

pub(crate) fn rule(id: u32, action: Action, m: Match, origin: Origin) -> Rule {
    Rule {
        id,
        action,
        m,
        comment: "".into(),
        hits: 0,
        hits_base: 0,
        temporary: false,
        until: None,
        origin,
    }
}

fn host(ip: &str) -> Match {
    let ip: std::net::IpAddr = ip.parse().unwrap();
    Match {
        net: Some((ip, if ip.is_ipv4() { 32 } else { 128 })),
        ..any()
    }
}

fn local(user: &str) -> Origin {
    Origin::Local { user: user.into() }
}

#[test]
fn rows_as_the_terminal_ui() {
    let mut deny = rule(
        4,
        Action::Deny,
        host("1.1.1.1"),
        Origin::Ask { user: "j".into() },
    );
    deny.hits = 42;
    let mut timed = rule(
        7,
        Action::Allow,
        Match {
            exe: Some("/usr/bin/curl".into()),
            proto: Some(6),
            ports: Some((443, 443)),
            dir: Some(Dir::Out),
            ..any()
        },
        local(""),
    );
    timed.until = Some(1000 + 3540);
    timed.temporary = true;
    let net = rule(
        9,
        Action::Ask,
        Match {
            net: Some(("10.0.0.0".parse().unwrap(), 8)),
            ports: Some((1000, 2000)),
            ..any()
        },
        Origin::Controller { name: "hub".into() },
    );
    let all = rule(10, Action::Allow, any(), Origin::File);
    let s = snapshot(vec![deny, timed, net, all], Vec::new());
    let r = rows(&s, 1000);
    let cells: Vec<_> = r.iter().map(Row::cells).collect();
    let pick = |c: &Cells| {
        (
            c.number.clone(),
            c.action.clone(),
            c.what.clone(),
            c.origin.clone(),
            c.hits.clone(),
            c.deny,
        )
    };
    assert_eq!(
        cells.iter().map(pick).collect::<Vec<_>>(),
        [
            ("1", "deny", "host 1.1.1.1", "ask:j", "42", true),
            (
                "2",
                "allow tmp 59m",
                "out exe /usr/bin/curl tcp port 443",
                "local",
                "0",
                false
            ),
            (
                "3",
                "ask",
                "port 1000-2000 net 10.0.0.0/8",
                "controller:hub",
                "0",
                false
            ),
            ("4", "allow", "all traffic", "file", "0", false),
        ]
        .map(|(a, b, c, d, e, f)| (a.into(), b.into(), c.into(), d.into(), e.into(), f))
    );
    assert_eq!(r[1].id(), 7);
}

#[test]
fn cells_and_detail_use_display_and_requests_the_received_rule() {
    // A comment and an exe with a bidi override and a line separator: the
    // cells show the display() form, never the raw text.
    let mut r = rule(
        1,
        Action::Deny,
        Match {
            exe: Some("/tmp/\u{202e}evil".into()),
            ..any()
        },
        Origin::Auto {
            cause: "timer\u{2028}x".into(),
        },
    );
    let long = format!("{}\u{2028}end", "c".repeat(400));
    r.comment = long.as_str().into();
    let s = snapshot(vec![r.clone()], Vec::new());
    let row = &rows(&s, 0)[0];
    let c = row.cells();
    assert_eq!(c.what, rawstr::display(&row.what));
    assert_eq!(c.what, "exe /tmp/?evil");
    assert_eq!(c.origin, "auto:timer?x");
    assert_eq!(c.comment, RawStr::from(long.as_str()).display());
    assert!(!c.comment.contains('\u{2028}'));
    assert!(row.detail().contains(&c.comment), "{}", row.detail());
    assert!(!row.detail().contains('\u{202e}'));
    // The hash is of the rule as received, not of any shown text.
    let Request::RemoveRule { id, hash } = remove(row).unwrap() else {
        panic!()
    };
    assert_eq!((id, hash), (1, rule_hash(&r).unwrap()));
}

#[test]
fn fleet_guard_entries_are_listed_and_never_selected() {
    let s = snapshot(
        Vec::new(),
        vec![
            FleetGuard::Out("192.0.2.7:7466".parse().unwrap()),
            FleetGuard::In(7466),
        ],
    );
    let mut t = Table::default();
    let changed = t.update(&s, 1, 0, |_| {});
    assert!(changed);
    assert_eq!(
        t.fleet(),
        [
            "guard (fleet)  out tcp 192.0.2.7:7466",
            "guard (fleet)  in tcp port 7466"
        ]
    );
    // Not rules: no row, so nothing to select and no request.
    assert!(t.rows().is_empty());
    t.select(0);
    assert_eq!(t.selected(), None);
    assert!(t.selected_row().is_none());
    // The same entries again: no change to show.
    assert!(!t.update(&s, 2, 0, |_| {}));
}

/// The host ledger shows read-only above the guard entries: revision,
/// key source, problem; nothing on a host without a fleet.
#[test]
fn the_ledger_revision_is_shown_read_only() {
    use sockowl_proto::ledger::RevisionV1;
    use sockowl_proto::local::{KeySource, LedgerStatusV1};
    let mut s = snapshot(Vec::new(), vec![FleetGuard::In(7466)]);
    assert!(super::ledger_rows(&s).is_empty());
    s.ledger = Some(LedgerStatusV1 {
        revision: Some(RevisionV1 {
            counter: 12,
            hash: sockowl_proto::Hash([0xab; 32]),
        }),
        key: Some(KeySource::HostTpm2),
        problem: None,
    });
    let mut t = Table::default();
    assert!(t.update(&s, 1, 0, |_| {}));
    assert_eq!(
        t.fleet(),
        [
            "ledger  revision 12  abababababab  key host+tpm2",
            "guard (fleet)  in tcp port 7466"
        ]
    );
    s.ledger = Some(LedgerStatusV1 {
        revision: None,
        key: Some(KeySource::Host),
        problem: Some("no ledger key\u{1b}[31m".into()),
    });
    assert!(t.update(&s, 2, 0, |_| {}), "a new status is a change");
    assert_eq!(
        t.fleet()[..2],
        [
            "ledger  not open  key host (no TPM)",
            "ledger  problem: no ledger key?[31m"
        ]
    );
    assert!(t.rows().is_empty() && t.selected().is_none());
}

#[test]
fn selection_follows_its_rule_and_is_cleared_when_it_goes() {
    let a = rule(1, Action::Deny, host("1.1.1.1"), local("j"));
    let b = rule(2, Action::Deny, host("2.2.2.2"), local("j"));
    let c = rule(3, Action::Allow, host("3.3.3.3"), local("j"));
    let mut t = Table::default();
    let mut model: Vec<Row> = Vec::new();
    let apply = |model: &mut Vec<Row>, op: Op<Row>| match op {
        Op::Remove(i) => {
            model.remove(i);
        }
        Op::Set(i, r) => model[i] = r.clone(),
        Op::Push(r) => model.push(r.clone()),
        Op::Reset(rows) => *model = rows.to_vec(),
    };
    t.update(&snapshot(vec![a.clone(), b.clone()], vec![]), 1, 0, |op| {
        apply(&mut model, op)
    });
    t.select(1);
    assert_eq!(t.selected_row().unwrap().id(), 2);
    // A rule goes on top: the selection follows rule 2 to index 2.
    t.update(
        &snapshot(vec![c.clone(), a.clone(), b.clone()], vec![]),
        2,
        0,
        |op| apply(&mut model, op),
    );
    assert_eq!(t.selected(), Some(2));
    assert_eq!(model, t.rows());
    // Rule 2 goes and rule 3 takes an index: no selection, so no button
    // acts on a rule the user did not pick.
    t.update(&snapshot(vec![c, a], vec![]), 3, 0, |op| {
        apply(&mut model, op)
    });
    assert_eq!(t.selected(), None);
    assert!(t.selected_row().is_none());
    assert_eq!(model, t.rows());
    assert!(!t.stale(3) && t.stale(4));
}

#[test]
fn requests_carry_the_hash_of_the_shown_snapshot() {
    let old = rule(5, Action::Deny, host("1.1.1.1"), local("j"));
    let mut new = old.clone();
    new.comment = "changed in the terminal UI".into();
    let mut t = Table::default();
    t.update(&snapshot(vec![old.clone()], vec![]), 1, 0, |_| {});
    t.select(0);
    // A newer snapshot waits (the window is hidden): the request is for
    // the rule the user sees, and the daemon refuses it if it changed.
    let shown = t.selected_row().unwrap();
    assert_eq!(
        remove(shown).unwrap(),
        Request::RemoveRule {
            id: 5,
            hash: rule_hash(&old).unwrap()
        }
    );
    assert_ne!(rule_hash(&old).unwrap(), rule_hash(&new).unwrap());
    t.update(&snapshot(vec![new.clone()], vec![]), 2, 0, |_| {});
    let shown = t.selected_row().unwrap();
    assert_eq!(
        timer(shown, 1000).unwrap(),
        Request::SetRuleTimer {
            id: 5,
            hash: rule_hash(&new).unwrap(),
            secs: Some(3600)
        }
    );
    // Hits are not in the hash: a busy rule can still be removed.
    let mut busy = new.clone();
    busy.hits = 99;
    t.update(&snapshot(vec![busy], vec![]), 3, 0, |_| {});
    assert_eq!(
        remove(t.selected_row().unwrap()).unwrap(),
        Request::RemoveRule {
            id: 5,
            hash: rule_hash(&new).unwrap()
        }
    );
}

#[test]
fn timer_steps_hour_day_never() {
    assert_eq!(next_timer(None, 1000), Some(3600));
    assert_eq!(next_timer(Some(1000 + 3600), 1000), Some(86_400));
    assert_eq!(next_timer(Some(1000 + 86_400), 1000), None);
    assert_eq!(time_left(1059, 1000), "59s");
    assert_eq!(time_left(1000 + 86_400, 1000), "24h");
    assert_eq!(time_left(1000 + 3 * 86_400, 1000), "3d");
}
