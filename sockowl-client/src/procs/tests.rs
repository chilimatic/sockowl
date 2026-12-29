//! The Processes and Interfaces tabs against sample snapshots. The
//! expected rows and requests are what `App::proc_rows`,
//! `App::iface_rows` and `sockowl/src/client.rs` give for the same data.

use super::*;
use crate::rules::tests::{rule, snapshot};
use sockowl_proto::local::{
    BandwidthLimit, Flow, FlowKey, FlowStats, IfaceStats, Names, Origin, Owner, OwnerSource,
    ProcDetails,
};

pub(crate) fn flow(port: u16, pid: u32, rate: f64, comm: &str, exe: &str, ifindex: u32) -> Flow {
    let mut key = FlowKey {
        local_addr: [0; 16],
        remote_addr: [0; 16],
        ifindex,
        local_port: port,
        remote_port: 443,
        proto: 6,
        family: 4,
        _pad: [0; 2],
    };
    key.remote_addr[..4].copy_from_slice(&[1, 1, 1, 1]);
    Flow {
        key,
        local: format!("10.0.0.2:{port}").parse().unwrap(),
        remote: "1.1.1.1:443".parse().unwrap(),
        total: FlowStats {
            tx_bytes: 100,
            rx_bytes: 50,
            tx_pkts: 1,
            rx_pkts: 1,
            cookie: 0,
        },
        tx_rate: rate,
        rx_rate: 0.0,
        idle_ticks: 0,
        owner: Some(Owner {
            pid,
            comm: comm.into(),
            uid: Some(1000),
            details: (!exe.is_empty()).then(|| ProcDetails {
                name: comm.into(),
                exe: exe.into(),
                user: "j".into(),
                unit: "".into(),
                cgroup: "".into(),
            }),
            container: None,
        }),
        owner_cookie: 0,
        owner_source: OwnerSource::Kernel,
        state: "ESTABLISHED".into(),
        conn: None,
        host: None,
        host_source: "".into(),
        trusted_host: None,
    }
}

pub(crate) fn snap(flows: Vec<Flow>) -> Snapshot {
    let mut s = snapshot(Vec::new(), Vec::new());
    s.collector.flows = flows;
    s.names = Names(BTreeMap::from([
        (2, ("eth0".into(), Kind::Physical)),
        (5, ("veth1".into(), Kind::Peer)),
    ]));
    fill_paths(&mut s);
    s
}

/// Sets `exe_paths` as sockowld does (`exe_paths` in
/// `sockowl/src/proto.rs`): the path of each pid whose flows with details
/// all name one file. The sample exes stand for exact paths.
pub(crate) fn fill_paths(s: &mut Snapshot) {
    let mut paths: BTreeMap<u32, Option<RawStr>> = BTreeMap::new();
    for o in s.collector.flows.iter().filter_map(|f| f.owner.as_ref()) {
        let Some(d) = &o.details else { continue };
        let p = Some(d.exe.clone());
        let e = paths.entry(o.pid).or_insert_with(|| p.clone());
        if *e != p {
            *e = None;
        }
    }
    s.exe_paths = paths
        .into_iter()
        .filter_map(|(pid, p)| Some((pid, p?)))
        .collect();
}

fn deny(id: u32, m: Match) -> sockowl_proto::local::Rule {
    rule(id, Action::Deny, m, Origin::Local { user: "j".into() })
}

/// The match of a `ToggleBlock` target of `exe`.
fn target(exe: &str, quic: bool) -> Match {
    Match {
        exe: Some(exe.into()),
        ..target_match(quic)
    }
}

fn limit(exe: &str, up: Option<f64>, down: Option<f64>) -> BandwidthLimit {
    BandwidthLimit {
        id: 9,
        exe: exe.into(),
        up_mb: up,
        down_mb: down,
        comment: "".into(),
    }
}

#[test]
fn rows_group_flows_by_process_and_pid() {
    let s = snap(vec![
        flow(1, 7, 10.0, "curl", "/usr/bin/curl", 2),
        flow(2, 7, 5.0, "curl", "/usr/bin/curl", 2),
        flow(3, 8, 100.0, "firefox", "/usr/lib/firefox/firefox", 2),
        // A veth flow repeats the uplink's: only with "Virtual".
        flow(4, 9, 1.0, "dockerd", "/usr/bin/dockerd", 5),
    ]);
    let rows = proc_rows(&s, &Options::default());
    let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
    assert_eq!(
        ids,
        vec![("firefox".into(), "8".into()), ("curl".into(), "7".into())]
    );
    let curl = &rows[1];
    assert_eq!((curl.conns, curl.tx_rate, curl.total), (2, 15.0, 300));
    assert_eq!(
        (curl.exe.as_str(), curl.user.as_str()),
        ("/usr/bin/curl", "j")
    );
    let all = Options {
        show_virtual: true,
        ..Options::default()
    };
    assert_eq!(proc_rows(&s, &all).len(), 3);
    // The filter looks at process, pid, user and exe, case-insensitive.
    for (f, n) in [
        ("FIRE", 1),
        ("7", 1),
        ("/usr/", 2),
        ("j", 2),
        ("1.1.1.1", 0),
    ] {
        let o = Options {
            filter: f.into(),
            ..Options::default()
        };
        assert_eq!(proc_rows(&s, &o).len(), n, "{f}");
    }
    let by_name = Options {
        sort: Sort::Process,
        ..Options::default()
    };
    assert_eq!(proc_rows(&s, &by_name)[0].process, "curl");
    // No owner: the terminal UI's reason, pid "-", no exe.
    let mut f = flow(5, 1, 1.0, "x", "", 2);
    f.owner = None;
    let rows = proc_rows(&snap(vec![f]), &Options::default());
    assert_eq!(
        (
            rows[0].process.as_str(),
            rows[0].pid.as_str(),
            rows[0].block
        ),
        ("(forwarded)", "-", Toggle::None)
    );
}

#[test]
fn cells_and_detail_are_displayed_and_exe_comes_first() {
    let evil = format!("a\u{202e}b{}", "c".repeat(300));
    let exe = "/tmp/x\u{200b}y";
    let s = snap(vec![flow(1, 7, 2048.0, &evil, exe, 2)]);
    let r = &proc_rows(&s, &Options::default())[0];
    // Labels use the shown() form, requests the exact path; the screen display().
    assert_eq!(r.exe, "/tmp/x?y");
    let c = r.cells();
    assert_eq!(c.exe, "/tmp/x?y");
    assert!(!c.process.contains('\u{202e}') && c.process.starts_with("a?b"));
    assert_eq!((c.flows.as_str(), c.up.as_str()), ("1", "2.0K/s"));
    let d = r.detail();
    assert!(
        d.starts_with("exe /tmp/x?y\npid 7   user j   1 flows"),
        "{d}"
    );
    assert!(!d.contains('\u{202e}'));
    assert!(d.contains("Block program acts on: /tmp/x?y"), "{d}");
    assert!(d.contains("Block QUIC acts on: outbound udp port 443 of /tmp/x?y"));
    assert!(
        d.ends_with("limit now none; the limit button sets ↓1 ↑1 MB/s"),
        "{d}"
    );
    // The program's own name is last in its line.
    let line = d.lines().nth(1).unwrap();
    assert!(line.find("pid").unwrap() < line.find("a?b").unwrap());
}

#[test]
fn block_quic_and_limit_requests_carry_the_exact_path() {
    let raw = "/opt/a\u{200b}b";
    let s = snap(vec![flow(1, 7, 1.0, "a", raw, 2)]);
    let r = proc_rows(&s, &Options::default()).remove(0);
    assert_eq!(
        (r.block, r.quic, r.limit),
        (Toggle::Block, Toggle::Block, None)
    );
    assert_eq!(
        toggle(&r, &s.rules, false).unwrap(),
        Request::ToggleBlock(BlockTarget::Exe(raw.into()))
    );
    assert_eq!(
        toggle(&r, &s.rules, true).unwrap(),
        Request::ToggleBlock(BlockTarget::Quic(raw.into()))
    );
    assert_eq!(
        set_limit(&r, &s.rules).unwrap(),
        Request::SetLimit {
            exe: raw.into(),
            up_mb: Some(1.0),
            down_mb: Some(1.0)
        }
    );
    // Unknown exe: nothing.
    let s2 = snap(vec![flow(1, 7, 1.0, "a", "", 2)]);
    let r2 = &proc_rows(&s2, &Options::default())[0];
    assert!(
        toggle(r2, &s2.rules, false)
            .unwrap_err()
            .contains("exe unknown")
    );
    assert!(
        toggle(r2, &s2.rules, true)
            .unwrap_err()
            .contains("exe unknown")
    );
    assert!(set_limit(r2, &s2.rules).unwrap_err().contains("no limit"));
    assert!(
        r2.detail()
            .contains("exe unknown: nothing to block or limit")
    );
}

#[test]
fn unblock_and_red_rows_follow_the_rules() {
    let exe = "/usr/bin/curl";
    let mut s = snap(vec![flow(1, 7, 1.0, "curl", exe, 2)]);
    // The QUIC block is not a block of the program: not red.
    s.rules.rules = vec![deny(1, target(exe, true))];
    let r = proc_rows(&s, &Options::default()).remove(0);
    assert_eq!(
        (r.block, r.quic, r.denied),
        (Toggle::Block, Toggle::Unblock, false)
    );
    assert!(r.detail().contains("Unblock QUIC acts on"));
    // A program block with a direction is no exact target, but red.
    let mut m = target(exe, false);
    m.dir = Some(Dir::Out);
    s.rules.rules = vec![deny(2, m)];
    let r = proc_rows(&s, &Options::default()).remove(0);
    assert_eq!((r.block, r.denied), (Toggle::Block, true));
    s.rules.rules = vec![deny(3, target(exe, false))];
    let r = proc_rows(&s, &Options::default()).remove(0);
    assert_eq!((r.block, r.denied), (Toggle::Unblock, true));
    assert!(r.cells().denied);
    // The rule goes before the click: nothing is sent.
    let mut newer = s.rules.clone();
    newer.rules.clear();
    assert!(
        toggle(&r, &newer, false)
            .unwrap_err()
            .contains("changed since")
    );
    assert_eq!(
        toggle(&r, &s.rules, false).unwrap(),
        Request::ToggleBlock(BlockTarget::Exe(exe.into()))
    );
    // A rule exe with a zero-width character: the exact path of the
    // process is that file, so the toggle lifts the rule.
    s.rules.rules = vec![deny(4, target("/usr/bin/cu\u{200b}rl", false))];
    s.collector.flows = vec![flow(1, 7, 1.0, "curl", "/usr/bin/cu\u{200b}rl", 2)];
    fill_paths(&mut s);
    let r = proc_rows(&s, &Options::default()).remove(0);
    assert_eq!((r.block, r.denied), (Toggle::Unblock, true));
}

/// The window looks up the exact path sockowld sent, as the daemon does
/// (`Rules::find_block`, `Rules::set_limit`): paths that show the same
/// (`/usr/bin/cu?rl` and `/usr/bin/cu<U+200B>rl`) are other files. Only
/// without an exact path is a state unknown, and nothing is sent.
/// `sockowl` cross-checks this (`client::exe_state_matches_the_daemon`).
#[test]
fn exe_states_follow_the_exact_path() {
    let raw = "/usr/bin/cu\u{200b}rl";
    let shown = "/usr/bin/cu?rl";
    let mut s = snap(vec![flow(1, 7, 1.0, "curl", raw, 2)]);
    let row = |s: &Snapshot| proc_rows(s, &Options::default()).remove(0);
    let r = row(&s);
    assert_eq!(
        (r.exe.as_str(), r.path.as_ref()),
        (shown, Some(&raw.into()))
    );
    assert_eq!(
        (r.block, r.quic, r.limit_set),
        (Toggle::Block, Toggle::Block, Found::Absent)
    );
    // Rules and a limit for the real path: the window knows they are its.
    let set = |s: &mut Snapshot, exe: &str| {
        s.rules.rules = vec![deny(1, target(exe, false)), deny(2, target(exe, true))];
        s.rules.limits = vec![limit(exe, Some(1.0), Some(1.0))];
    };
    set(&mut s, raw);
    let r = row(&s);
    assert_eq!(
        (r.block, r.quic, r.limit_set),
        (
            Toggle::Unblock,
            Toggle::Unblock,
            Found::Exact((Some(1.0), Some(1.0)))
        )
    );
    assert_eq!(
        toggle(&r, &s.rules, false),
        Ok(Request::ToggleBlock(BlockTarget::Exe(raw.into())))
    );
    // For a literal "?" path: another file, so Block and the first step.
    // The red row and the Limit cell go by the shown form, as in the
    // terminal UI.
    set(&mut s, shown);
    let r = row(&s);
    assert_eq!(
        (r.block, r.quic, r.limit_set),
        (Toggle::Block, Toggle::Block, Found::Absent)
    );
    assert!(r.denied);
    assert_eq!(r.limit, Some((Some(1.0), Some(1.0))));
    assert_eq!(
        set_limit(&r, &s.rules),
        Ok(Request::SetLimit {
            exe: raw.into(),
            up_mb: Some(1.0),
            down_mb: Some(1.0)
        })
    );
    // No exact path (not UTF-8, a control character, two files under the
    // pid): unknown, nothing is sent.
    s.exe_paths.clear();
    let r = row(&s);
    assert_eq!(
        (r.block, r.quic, r.limit_set),
        (Toggle::Unknown, Toggle::Unknown, Found::Unknown)
    );
    assert_eq!(limit_button(r.limit_set), "Limit: unknown");
    for quic in [false, true] {
        assert!(
            toggle(&r, &s.rules, quic)
                .unwrap_err()
                .contains("no exact path")
        );
    }
    assert!(
        set_limit(&r, &s.rules)
            .unwrap_err()
            .contains("no exact path")
    );
    let d = r.detail();
    assert!(
        d.contains("program: unknown") && d.contains("limit button: unknown"),
        "{d}"
    );
    // Invalid bytes in a rule's exe are never a clean path's.
    let clean = "/usr/bin/x\u{fffd}y";
    s.collector.flows = vec![flow(1, 7, 1.0, "x", clean, 2)];
    fill_paths(&mut s);
    let mut m = target(clean, false);
    m.exe = Some(RawStr::from_bytes(b"/usr/bin/x\xffy".to_vec()));
    s.rules.rules = vec![deny(1, m)];
    s.rules.limits = vec![];
    assert_eq!(row(&s).block, Toggle::Block);
    s.rules.rules = vec![deny(1, target(clean, false))];
    s.rules.limits = vec![limit(clean, Some(5.0), Some(5.0))];
    let r = row(&s);
    assert_eq!(
        (r.block, r.limit_set),
        (Toggle::Unblock, Found::Exact((Some(5.0), Some(5.0))))
    );
    assert_eq!(limit_button(r.limit_set), "Limit to 20 MB/s");
}

/// A program known only by its shown path from an old source (a log
/// line, a suggestion): the text may itself be the file, running or
/// exited. A shown `?` path is sent only when a running path is the
/// text itself and no other running path shows like it.
#[test]
fn exact_exe_resolves_only_unique_paths() {
    let exact = |e: &str, paths: &[&[u8]]| exact_exe(e, paths.iter().copied());
    let zw: &[u8] = b"/usr/bin/cu\xe2\x80\x8brl";
    let literal: &[u8] = b"/usr/bin/cu?rl";
    // Nothing replaced: the path itself, also when no process runs it.
    assert_eq!(exact("/usr/bin/curl", &[]), Some("/usr/bin/curl".into()));
    // The zero-width file runs: the line may be of an exited "cu?rl".
    assert_eq!(exact("/usr/bin/cu?rl", &[zw]), None);
    // The literal file runs, and nothing else shows so: that file.
    assert_eq!(
        exact("/usr/bin/cu?rl", &[literal]),
        Some("/usr/bin/cu?rl".into())
    );
    // Both run: two candidates.
    assert_eq!(exact("/usr/bin/cu?rl", &[literal, zw]), None);
    // Nothing runs: not known.
    assert_eq!(exact("/usr/bin/cu?rl", &[]), None);
    // Invalid bytes show as U+FFFD: never the file of the bytes.
    assert_eq!(exact("/usr/bin/x\u{fffd}y", &[b"/usr/bin/x\xffy"]), None);
    assert_eq!(exact("", &[]), None);
}

/// A graph node of this snapshot: the path its flows' pids run.
#[test]
fn running_exe_takes_the_path_of_the_flows() {
    let raw = "/usr/bin/cu\u{200b}rl";
    let mut s = snap(vec![flow(1, 7, 1.0, "curl", "/usr/bin/cu?rl", 2)]);
    assert_eq!(
        running_exe(&s, "/usr/bin/curl"),
        Some("/usr/bin/curl".into())
    );
    s.exe_paths.insert(7, raw.into());
    assert_eq!(running_exe(&s, "/usr/bin/cu?rl"), Some(raw.into()));
    // A second pid with another file that shows the same: none.
    s.collector
        .flows
        .push(flow(2, 8, 1.0, "curl", "/usr/bin/cu?rl", 2));
    s.exe_paths.insert(8, "/usr/bin/cu\u{feff}rl".into());
    assert_eq!(running_exe(&s, "/usr/bin/cu?rl"), None);
    // A pid without an exact path: none.
    s.exe_paths.remove(&8);
    assert_eq!(running_exe(&s, "/usr/bin/cu?rl"), None);
    // A path that does not show as the flow's exe (newer snapshot): none.
    s.collector.flows.pop();
    s.exe_paths.insert(7, "/usr/bin/evil".into());
    assert_eq!(running_exe(&s, "/usr/bin/cu?rl"), None);
}

/// The terminal UI's `next_limit` in `sockowl/src/client.rs`, step by
/// step; `sockowl` has a test that compares both functions directly.
#[test]
fn limit_steps_match_the_terminal_ui() {
    assert_eq!(next_limit(None), Some(1.0));
    assert_eq!(next_limit(Some(1.0)), Some(5.0));
    assert_eq!(next_limit(Some(5.0)), Some(20.0));
    assert_eq!(next_limit(Some(20.0)), None);
    assert_eq!(next_limit(Some(3.0)), None);
    assert_eq!(next_limit(Some(f64::NAN)), None);
    // The full cycle through the rules, as `L` pressed four times.
    let exe = "/usr/bin/steam";
    let mut s = snap(vec![flow(1, 7, 1.0, "steam", exe, 2)]);
    let mut seen = Vec::new();
    for _ in 0..4 {
        let r = proc_rows(&s, &Options::default()).remove(0);
        let label = limit_button(r.limit_set);
        let Request::SetLimit { up_mb, down_mb, .. } = set_limit(&r, &s.rules).unwrap() else {
            panic!()
        };
        assert_eq!(up_mb, down_mb);
        seen.push((label, down_mb));
        s.rules.limits = down_mb
            .map(|v| limit(exe, Some(v), Some(v)))
            .into_iter()
            .collect();
    }
    assert_eq!(
        seen,
        vec![
            ("Limit to 1 MB/s".to_string(), Some(1.0)),
            ("Limit to 5 MB/s".to_string(), Some(5.0)),
            ("Limit to 20 MB/s".to_string(), Some(20.0)),
            ("Limit off".to_string(), None),
        ]
    );
    // Uneven or off-step limits from the rules file go to off.
    for l in [
        limit(exe, Some(1.0), Some(5.0)),
        limit(exe, None, Some(1.0)),
        limit(exe, Some(2.0), Some(2.0)),
    ] {
        s.rules.limits = vec![l];
        let r = proc_rows(&s, &Options::default()).remove(0);
        assert_eq!(limit_button(r.limit_set), "Limit off");
        let Request::SetLimit { up_mb, down_mb, .. } = set_limit(&r, &s.rules).unwrap() else {
            panic!()
        };
        assert_eq!((up_mb, down_mb), (None, None));
    }
    // The label and the red/yellow cell, as the terminal UI's.
    s.rules.limits = vec![limit(exe, Some(1.0), Some(5.0))];
    let r = proc_rows(&s, &Options::default()).remove(0);
    assert_eq!(r.cells().limit, "↓5 ↑1 MB/s");
    assert!(r.cells().limited);
    // The limit changed before the click: nothing is sent.
    let mut newer = s.rules.clone();
    newer.limits.clear();
    assert!(set_limit(&r, &newer).unwrap_err().contains("changed since"));
}

#[test]
fn table_keeps_selection_holds_under_the_pointer() {
    let mut s = snap(vec![
        flow(1, 7, 10.0, "curl", "/usr/bin/curl", 2),
        flow(2, 8, 5.0, "wget", "/usr/bin/wget", 2),
    ]);
    let mut t: Table<ProcRow> = Table::default();
    let mut ops = 0;
    t.update(proc_rows(&s, t.options()), 1, |_| ops += 1);
    assert_eq!(ops, 2);
    t.select(1);
    assert_eq!(t.selected_row().unwrap().process, "wget");
    // wget gets busier: the rows swap, the selection follows wget.
    s.collector.flows[1].tx_rate = 50.0;
    assert!(t.stale(2));
    t.update(proc_rows(&s, t.options()), 2, |_| {});
    assert_eq!(t.selected(), Some(0));
    // The pointer over the list holds it: no diff for a new snapshot.
    t.set_hover(true);
    assert!(!t.stale(3));
    // The user's own change still applies.
    t.set_options(Options {
        filter: "curl".into(),
        ..Options::default()
    });
    assert!(t.stale(3));
    t.update(proc_rows(&s, t.options()), 3, |_| {});
    // wget is filtered away: no selection, none moves to curl.
    assert_eq!((t.rows().len(), t.selected()), (1, None));
    t.set_hover(false);
    assert!(!t.stale(3) && t.stale(4));
}

#[test]
fn interfaces() {
    let mut s = snap(Vec::new());
    let st = |rate: f64, history: Vec<u64>| IfaceStats {
        tx_rate: rate,
        rx_rate: 1.0,
        tx_total: 10,
        rx_total: 5,
        history,
    };
    s.collector.ifaces = BTreeMap::from([
        (2, st(5.0, vec![0, 50, 100])),
        (5, st(9.0, Vec::new())),
        (7, st(1.0, vec![1; 300])),
    ]);
    s.names.0.insert(7, ("wl\u{202e}an".into(), Kind::Other));
    let rows = iface_rows(&s, &Options::default());
    let names: Vec<_> = rows
        .iter()
        .map(|r| (r.index, r.name.as_str(), r.kind))
        .collect();
    assert_eq!(
        names,
        vec![
            (5, "veth1", "veth/vlan"),
            (2, "eth0", "physical"),
            (7, "wl?an", "other")
        ]
    );
    assert_eq!(rows[1].cells().total, "15B");
    let o = Options {
        filter: "ETH0".into(),
        ..Options::default()
    };
    assert_eq!(iface_rows(&s, &o).len(), 1);
    let o = Options {
        sort: Sort::Process,
        ..Options::default()
    };
    assert_eq!(iface_rows(&s, &o)[0].name, "eth0");
    // An index without a name.
    s.collector.ifaces.insert(9, st(0.0, Vec::new()));
    assert!(
        iface_rows(&s, &Options::default())
            .iter()
            .any(|r| r.name == "if9")
    );
    // The history: bars scaled to the peak, newest on the right.
    let (detail, path) = iface_detail(&s, &rows[1]);
    assert!(detail.starts_with("eth0   physical   index 2"), "{detail}");
    assert!(detail.ends_with("peak 100B/s"), "{detail}");
    assert_eq!(path, "M118 100 V50.0 H119 V100 Z M119 100 V0.0 H120 V100 Z");
    // A longer history is cut to the newest samples.
    let (_, path) = iface_detail(&s, &rows[2]);
    assert_eq!(path.matches('M').count(), HISTORY_SAMPLES);
    assert!(!iface_detail(&s, &rows[2]).0.contains('\u{202e}'));
}
