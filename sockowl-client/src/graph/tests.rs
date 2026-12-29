//! The graph and the chart against sample snapshots. The expected layout
//! is what `sockowl/src/graph.rs` gives for the same groups.

use super::*;
use std::collections::BTreeMap;

use sockowl_proto::local::{
    Action, AlertConfig, Collector, ConnState, FlowKey, FlowStats, HostBlock, Match, Names, Origin,
    Owner, OwnerSource, ProcDetails, Rule, Rules,
};

fn flow(n: u32, remote: [u8; 4], rate: f64, comm: &str, exe: &str) -> Flow {
    let mut key = FlowKey {
        local_addr: [0; 16],
        remote_addr: [0; 16],
        ifindex: 2,
        local_port: (n % 60000) as u16 + 1,
        remote_port: 443,
        proto: 6,
        family: 4,
        _pad: [0; 2],
    };
    key.local_addr[..4].copy_from_slice(&[10, 0, 0, 2]);
    key.remote_addr[..4].copy_from_slice(&remote);
    key.ifindex += n / 60000;
    let r = remote;
    Flow {
        local: format!("10.0.0.2:{}", key.local_port).parse().unwrap(),
        remote: format!("{}.{}.{}.{}:443", r[0], r[1], r[2], r[3])
            .parse()
            .unwrap(),
        key,
        total: FlowStats {
            tx_bytes: 1,
            rx_bytes: 1,
            tx_pkts: 1,
            rx_pkts: 1,
            cookie: 0,
        },
        tx_rate: rate,
        rx_rate: rate / 2.0,
        idle_ticks: 0,
        owner: Some(Owner {
            pid: n,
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

fn snapshot(flows: Vec<Flow>) -> Snapshot {
    Snapshot {
        exe_paths: BTreeMap::new(),
        collector: Collector {
            flows,
            ifaces: BTreeMap::new(),
            total_history: Vec::new(),
            counted: Vec::new(),
            expire_ticks: 10,
        },
        names: Names(BTreeMap::from([
            (2, ("enp5s0".into(), IfKind::Physical)),
            (18, ("veth1".into(), IfKind::Peer)),
        ])),
        rules: Rules {
            rules: Vec::new(),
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
        fleet_guard: Vec::new(),
        ledger: None,
    }
}

/// curl to 1.1.1.1 (named example.com), firefox to 9.9.9.9 and 8.8.8.8.
fn sample() -> Snapshot {
    let mut curl = flow(1, [1, 1, 1, 1], 100.0, "curl", "/usr/bin/curl");
    curl.host = Some("www.example.com".into());
    snapshot(vec![
        curl,
        flow(
            2,
            [9, 9, 9, 9],
            5000.0,
            "firefox",
            "/usr/lib/firefox/firefox",
        ),
        flow(3, [8, 8, 8, 8], 10.0, "firefox", "/usr/lib/firefox/firefox"),
    ])
}

fn agg(rate: f64) -> Agg {
    Agg {
        tx: rate,
        rx: 0.0,
        conns: 1,
        verdict: Verdict::Allow,
    }
}

fn groups_of(procs: usize, remotes: usize) -> Groups {
    let mut g = Groups::new();
    for p in 0..procs {
        let r = g.entry(format!("p{p:02}")).or_default();
        for i in 0..remotes {
            r.insert(
                (Kind::Remote, format!("10.0.0.{i}")),
                agg((i + 1) as f64 * 100.0),
            );
        }
    }
    g
}

/// Applies the ops to a list of ids and counts them, as the window's
/// model would.
fn update(t: &mut Table, s: &Snapshot, n: u64) -> (bool, usize) {
    let mut ops = 0;
    let changed = t.update(s, n, |_| ops += 1);
    (changed, ops)
}

#[test]
fn layout_matches_the_terminal_ui() {
    let g = layout(&groups_of(3, 2), None);
    assert_eq!(g.nodes[0].kind, Kind::Host);
    assert_eq!(g.nodes.len(), 1 + 3 + 6);
    assert_eq!(g.edges.len(), 6);
    // The first process at the top of its ring.
    assert_eq!(g.nodes[1].label, "p00");
    assert!(g.nodes[1].x.abs() < 1e-9 && (g.nodes[1].y - PROC_RING).abs() < 1e-9);
    let g = layout(&groups_of(MAX_PROCS, MAX_REMOTES + 3), None);
    for (i, a) in g.nodes.iter().enumerate() {
        for b in &g.nodes[i + 1..] {
            let d = ((a.x - b.x).powi(2) + (a.y - b.y).powi(2)).sqrt();
            assert!(d > 0.05, "{} and {} overlap", a.label, b.label);
        }
    }
}

#[test]
fn quiet_remotes_and_processes_are_grouped() {
    let g = layout(&groups_of(MAX_PROCS + 2, MAX_REMOTES + 3), None);
    assert_eq!(g.hidden, 2);
    let more: Vec<&Node> = g.nodes.iter().filter(|n| n.kind == Kind::More).collect();
    assert_eq!(more.len(), MAX_PROCS);
    assert_eq!(more[0].label, "+3 more");
    assert_eq!(more[0].traffic.conns, 3);
    // The open process shows all its remote ends, and no "+n more".
    let g = layout(&groups_of(2, MAX_REMOTES + 3), Some("p00"));
    let kids: Vec<&Node> = g.nodes.iter().filter(|n| n.parent == Some(1)).collect();
    assert_eq!(kids.len(), MAX_REMOTES + 3);
    assert!(kids.iter().all(|n| n.kind == Kind::Remote));
    assert_eq!(
        g.nodes.iter().filter(|n| n.kind == Kind::More).count(),
        1,
        "the other process stays folded"
    );
    // Exactly one remote over the limit: shown, not "+1 more".
    let g = layout(&groups_of(1, MAX_REMOTES + 1), None);
    assert!(g.nodes.iter().all(|n| n.kind != Kind::More));
}

#[test]
fn a_large_snapshot_gives_a_bounded_deterministic_layout() {
    // 40,000 flows: 400 programs, each to 100 addresses.
    let flows: Vec<Flow> = (0..40_000u32)
        .map(|n| {
            let p = n / 100;
            flow(
                n,
                [10, (p % 250) as u8, (n % 100) as u8, 1],
                f64::from(n % 977),
                &format!("prog{p:03}"),
                &format!("/usr/bin/prog{p:03}"),
            )
        })
        .collect();
    let s = snapshot(flows);
    let o = Options::default();
    let a = build(&s, &o, None);
    assert!(a.nodes.len() <= MAX_NODES, "{}", a.nodes.len());
    assert_eq!(a.hidden, 400 - MAX_PROCS);
    assert_eq!(a, build(&s, &o, None), "the same snapshot, the same graph");
    // With the busiest shown process open: still bounded.
    let open = a.nodes[1].label.clone();
    let b = build(&s, &o, Some(&open));
    assert!(b.nodes.len() <= MAX_NODES, "{}", b.nodes.len());
    assert_eq!(
        b.nodes.iter().filter(|n| n.parent == Some(1)).count(),
        MAX_OPEN_REMOTES + 1
    );
    // Every node is on the canvas.
    let mut t = Table::default();
    t.update(&s, 1, |_| {});
    assert!(
        t.rows()
            .iter()
            .all(|r| (0.0..=1.0).contains(&r.x) && (0.0..=1.0).contains(&r.y))
    );
    assert!(t.paths().allow.len() < 64 * MAX_NODES);
}

#[test]
fn node_positions_stay_put_between_snapshots() {
    let mut t = Table::default();
    let (changed, ops) = update(&mut t, &sample(), 1);
    assert!(changed);
    assert_eq!(ops, 1 + 2 + 3, "the first graph: one row per node");
    let before = t.rows().to_vec();
    // Rates change, the set stays: no row is rewritten, no node moves.
    let mut s = sample();
    for f in &mut s.collector.flows {
        f.tx_rate *= 7.0;
    }
    let (_, ops) = update(&mut t, &s, 2);
    assert_eq!(ops, 0);
    assert_eq!(t.rows(), &before[..]);
    // A new remote end of firefox moves only firefox's sector.
    s.collector.flows.push(flow(
        4,
        [7, 7, 7, 7],
        1.0,
        "firefox",
        "/usr/lib/firefox/firefox",
    ));
    update(&mut t, &s, 3);
    let pos = |t: &Table, label: &str| {
        t.rows()
            .iter()
            .find(|r| r.text == label)
            .map(|r| (r.x, r.y))
            .unwrap()
    };
    for label in ["this host", "curl", "firefox", "www.example.com"] {
        let old = before.iter().find(|r| r.text == label).map(|r| (r.x, r.y));
        assert_eq!(Some(pos(&t, label)), old, "{label} moved");
    }
    // Not stale until the next snapshot.
    assert!(!t.stale(3) && t.stale(4));
}

#[test]
fn the_worst_verdict_colours_the_edge() {
    let mut s = sample();
    let deny = ConnState {
        generation: 1,
        dir: 1,
        action: ACTION_DENY,
        exe_known: 1,
        answered: 0,
        tgid: 1,
    };
    s.collector.flows[1].conn = Some(ConnState {
        action: ACTION_ALLOW,
        ..deny.clone()
    });
    let mut second = s.collector.flows[1].clone();
    second.key.local_port = 999;
    second.conn = Some(deny);
    s.collector.flows.push(second);
    let mut t = Table::default();
    t.update(&s, 1, |_| {});
    let p = t.paths();
    assert_eq!(p.deny.matches('M').count(), 1, "firefox to 9.9.9.9");
    assert_eq!(
        p.none.matches('M').count(),
        2,
        "curl and firefox to 8.8.8.8"
    );
    assert_eq!(p.spokes.matches('M').count(), 2);
    assert!(p.allow.is_empty() && p.ask.is_empty() && p.idle.is_empty());
    // An idle edge without a verdict is grey.
    s.collector.flows[0].tx_rate = 0.0;
    s.collector.flows[0].rx_rate = 0.0;
    assert!(t.update(&s, 2, |_| {}));
    assert_eq!(t.paths().idle.matches('M').count(), 1);
}

#[test]
fn labels_are_sanitized_and_cut() {
    let evil = format!("\u{202e}evil\u{2028}{}", "x".repeat(100));
    let mut s = snapshot(vec![flow(
        1,
        [1, 1, 1, 1],
        10.0,
        &evil,
        "/usr/bin/e\u{7}vil",
    )]);
    s.collector.flows[0].host = Some(
        format!("a\u{200b}{}.example", "b".repeat(60))
            .as_str()
            .into(),
    );
    let mut t = Table::default();
    t.update(&s, 1, |_| {});
    for r in t.rows() {
        assert!(r.text.chars().count() <= LABEL_CHARS, "{}", r.text);
        assert!(
            !r.text
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{202e}' | '\u{2028}' | '\u{200b}')),
            "{:?}",
            r.text
        );
    }
    let p = t
        .rows()
        .iter()
        .position(|r| r.kind == Kind::Process)
        .unwrap();
    assert_eq!(t.rows()[p].text, label_text(&shown(&evil)));
    assert!(t.rows()[p].text.ends_with('…'));
    // The detail has the whole label, through display(), after the
    // numbers; and the block target.
    t.select(p);
    let d = t.detail();
    assert!(d.starts_with("process   ↑ 10B/s"), "{d}");
    assert!(d.contains(&rawstr::display(&shown(&evil))), "{d}");
    assert!(!d.contains('\u{2028}') && !d.contains('\u{202e}'));
    // A path with a control character has no exact path: no rule can
    // name it, so nothing is sent.
    assert!(
        d.ends_with("the Processes tab blocks one process's program"),
        "{d}"
    );
    assert!(
        d.contains("Block: unknown for program /usr/bin/e?vil"),
        "{d}"
    );
    assert!(t.block(&s).unwrap_err().contains("not known"));
}

fn shown(s: &str) -> String {
    sockowl_proto::RawStr::from(s).shown()
}

#[test]
fn block_from_a_node() {
    let mut t = Table::default();
    t.update(&sample(), 1, |_| {});
    let at = |t: &Table, label: &str| t.rows().iter().position(|r| r.text == label).unwrap();
    // Nothing selected: nothing to send.
    assert_eq!(t.block(&sample()), Err("no node selected".into()));
    t.select(0);
    assert!(t.block(&sample()).is_err(), "this host");
    t.select(at(&t, "firefox"));
    assert_eq!(
        t.block(&sample()),
        Ok(Request::ToggleBlock(BlockTarget::Exe(
            "/usr/lib/firefox/firefox".into()
        )))
    );
    t.select(at(&t, "www.example.com"));
    assert_eq!(
        t.block(&sample()),
        Ok(Request::BlockHost {
            pattern: "www.example.com".into(),
            comment: "".into()
        })
    );
    t.select(at(&t, "9.9.9.9"));
    assert_eq!(
        t.block(&sample()),
        Ok(Request::ToggleBlock(BlockTarget::Net(
            "9.9.9.9".parse().unwrap(),
            32
        )))
    );
    // A new snapshot with another order: the selection stays on its node.
    let mut s = sample();
    s.collector
        .flows
        .push(flow(9, [2, 2, 2, 2], 1.0, "aaa", "/usr/bin/aaa"));
    t.update(&s, 2, |_| {});
    assert_eq!(t.rows()[t.selected().unwrap()].text, "9.9.9.9");
    // The node goes: no selection, and nothing to block; it never moves
    // to another node.
    s.collector.flows.retain(|f| f.key.remote_addr[0] != 9);
    t.update(&s, 3, |_| {});
    assert_eq!(t.selected(), None);
    assert_eq!(t.detail(), "");
    assert_eq!(t.block(&sample()), Err("no node selected".into()));
    // Names off: the remote end is its address.
    t.set_options(Options {
        show_hosts: false,
        ..t.options()
    });
    t.update(&s, 4, |_| {});
    t.select(at(&t, "1.1.1.1"));
    assert!(matches!(
        t.block(&sample()),
        Ok(Request::ToggleBlock(BlockTarget::Net(..)))
    ));
}

#[test]
fn one_label_with_two_exes_blocks_nothing() {
    let s = snapshot(vec![
        flow(1, [1, 1, 1, 1], 1.0, "python", "/usr/bin/python3"),
        flow(2, [1, 1, 1, 2], 1.0, "python", "/tmp/python"),
    ]);
    let mut t = Table::default();
    t.update(&s, 1, |_| {});
    t.select(1);
    assert_eq!(t.rows()[1].text, "python");
    assert!(t.block(&sample()).is_err());
    assert!(
        t.detail()
            .ends_with("Block: nothing to block for this node")
    );
}

#[test]
fn levels_and_virtual_flows() {
    let mut s = sample();
    let mut veth = flow(5, [5, 5, 5, 5], 1.0, "nginx", "/usr/sbin/nginx");
    veth.key.ifindex = 18;
    s.collector.flows.push(veth);
    let mut t = Table::default();
    t.update(&s, 1, |_| {});
    assert!(!t.rows().iter().any(|r| r.text == "nginx"), "veth hidden");
    t.select(1);
    // Domain level: `*.example.com`, a host pattern; no selection kept.
    t.set_options(Options {
        level: Level::Domain,
        show_virtual: true,
        ..t.options()
    });
    assert!(t.stale(1));
    t.update(&s, 1, |_| {});
    assert_eq!(t.selected(), None);
    assert!(t.rows().iter().any(|r| r.text == "nginx"));
    let d = t
        .rows()
        .iter()
        .position(|r| r.text == "*.example.com")
        .unwrap();
    t.select(d);
    assert_eq!(
        t.block(&sample()),
        Ok(Request::BlockHost {
            pattern: "*.example.com".into(),
            comment: "".into()
        })
    );
    // Container level: the host's processes as one node, nothing to block.
    t.set_options(Options {
        level: Level::Container,
        ..t.options()
    });
    t.update(&s, 1, |_| {});
    assert_eq!(t.rows()[1].text, "host processes");
    t.select(1);
    assert!(t.block(&sample()).is_err());
    assert!(t.detail().starts_with("container "));
    assert_eq!(domain("news.bbc.co.uk."), "bbc.co.uk");
    assert_eq!(domain("localhost"), "localhost");
}

#[test]
fn open_and_fold_a_process() {
    let flows: Vec<Flow> = (0..10u32)
        .map(|n| {
            flow(
                n,
                [10, 0, 0, n as u8],
                1.0 + f64::from(n),
                "curl",
                "/usr/bin/curl",
            )
        })
        .collect();
    let s = snapshot(flows);
    let mut t = Table::default();
    t.update(&s, 1, |_| {});
    assert!(t.toggle_open().is_err(), "nothing selected");
    let more = t.rows().iter().position(|r| r.kind == Kind::More).unwrap();
    assert_eq!(t.rows()[more].text, "+6 more");
    t.select(more);
    assert!(!t.selected_open());
    t.toggle_open().unwrap();
    assert!(t.stale(1));
    t.update(&s, 1, |_| {});
    assert_eq!(t.rows().len(), 1 + 1 + 10);
    // "+n more" is gone: no selection, never another node.
    assert_eq!(t.selected(), None);
    t.select(1);
    assert!(t.selected_open());
    t.toggle_open().unwrap();
    t.update(&s, 1, |_| {});
    assert_eq!(t.rows().len(), 1 + 1 + MAX_REMOTES + 1);
    assert_eq!(
        t.rows()[t.selected().unwrap()].text,
        "curl",
        "the process stays selected"
    );
    // "+n more" of an open process with more than it can show.
    let flows: Vec<Flow> = (0..(MAX_OPEN_REMOTES as u32 + 5))
        .map(|n| {
            flow(
                n,
                [10, 0, (n / 200) as u8, (n % 200) as u8],
                1.0,
                "curl",
                "/usr/bin/curl",
            )
        })
        .collect();
    let s = snapshot(flows);
    t.update(&s, 2, |_| {});
    t.toggle_open().unwrap();
    t.update(&s, 2, |_| {});
    let more = t.rows().iter().position(|r| r.kind == Kind::More).unwrap();
    assert_eq!(t.rows()[more].text, "+5 more");
    t.select(more);
    assert!(t.toggle_open().unwrap_err().contains("at most"));
    t.update(&s, 2, |_| {});
    assert!(t.selected_open(), "stays open");
}

#[test]
fn the_chart_mirrors_download_and_upload() {
    let c = chart(&[]);
    assert_eq!((c.down.as_str(), c.up.as_str()), ("", ""));
    assert_eq!(c.down_label, "↓ 0B/s  peak 1B/s");
    // Two samples on the right edge: the newest last.
    let c = chart(&[(10.0, 0.0), (5.0, 2048.0)]);
    assert_eq!(c.down, "M 119 100 L 120 100 L 120 0.0 L 119 0.0 Z ");
    assert_eq!(
        c.up,
        "M 118 100 L 119 100 L 119 200.0 L 118 200.0 Z M 119 100 L 120 100 L 120 150.0 L 119 150.0 Z "
    );
    assert_eq!(c.down_label, "↓ 2.0K/s  peak 2.0K/s");
    assert_eq!(c.up_label, "↑ 5B/s  peak 10B/s");
    // A longer list is cut to the newest samples; numbers that are not
    // rates count as 0.
    let mut long = vec![(1e9, 1e9); 500];
    long.extend(vec![(f64::NAN, f64::INFINITY); CHART_SAMPLES]);
    long.push((-5.0, 4.0));
    let c = chart(&long);
    assert_eq!(c.down.matches('M').count(), 1);
    assert_eq!(c.up.matches('M').count(), 0);
    assert_eq!(c.down_label, "↓ 4B/s  peak 4B/s");
}

fn deny(m: Match) -> Rule {
    Rule {
        id: 1,
        action: Action::Deny,
        m,
        comment: "".into(),
        hits: 0,
        hits_base: 0,
        temporary: true,
        until: None,
        origin: Origin::Local { user: "j".into() },
    }
}

const NO_MATCH: Match = Match {
    net: None,
    proto: None,
    ports: None,
    exe: None,
    dir: None,
};

#[test]
fn block_says_unblock_when_a_block_exists_and_checks_at_click_time() {
    let mut s = sample();
    s.rules.rules = vec![
        deny(Match {
            exe: Some("/usr/lib/firefox/firefox".into()),
            ..NO_MATCH
        }),
        // Not exactly the address: a /24 is not the /32 of the node.
        deny(Match {
            net: Some(("9.9.9.0".parse().unwrap(), 24)),
            ..NO_MATCH
        }),
    ];
    s.rules.hosts = vec![HostBlock {
        id: 3,
        pattern: "www.example.com".into(),
        comment: "".into(),
        addrs: Vec::new(),
        hits: 0,
    }];
    let mut t = Table::default();
    t.update(&s, 1, |_| {});
    let at = |t: &Table, label: &str| t.rows().iter().position(|r| r.text == label).unwrap();
    // A deny rule for exactly the exe: the button lifts it, and says so.
    t.select(at(&t, "firefox"));
    assert_eq!(t.block_state(), BlockState::Unblock);
    assert_eq!(t.block_state().button(), "Unblock");
    assert!(
        t.detail().ends_with(
            "Unblock acts on: program /usr/lib/firefox/firefox (a deny rule for it exists)"
        ),
        "{}",
        t.detail()
    );
    assert_eq!(
        t.block(&s),
        Ok(Request::ToggleBlock(BlockTarget::Exe(
            "/usr/lib/firefox/firefox".into()
        )))
    );
    // The rule went before the click: Unblock would add a block; refused.
    assert!(t.block(&sample()).unwrap_err().contains("changed since"));
    // The address: only a /24, so Block blocks.
    t.select(at(&t, "9.9.9.9"));
    assert_eq!(t.block_state(), BlockState::Block);
    assert!(t.detail().ends_with("Block acts on: address 9.9.9.9/32"));
    assert!(t.block(&s).is_ok());
    // A /32 rule came before the click: Block would lift it; refused.
    let mut later = s.clone();
    later.rules.rules.push(deny(Match {
        net: Some(("9.9.9.9".parse().unwrap(), 32)),
        ..NO_MATCH
    }));
    assert!(t.block(&later).unwrap_err().contains("changed since"));
    // A host block exists: BlockHost only adds; nothing to do.
    t.select(at(&t, "www.example.com"));
    assert_eq!(t.block_state(), BlockState::HostBlocked);
    assert_eq!(t.block_state().button(), "Block");
    assert!(
        t.detail()
            .ends_with("Block: hostname www.example.com is already blocked")
    );
    assert!(t.block(&s).is_err());
    // After the next snapshot without the host block it says Block again.
    t.update(&sample(), 2, |_| {});
    assert_eq!(t.block_state(), BlockState::Block);
    assert!(t.block(&sample()).is_ok());
}

#[test]
fn a_name_shaped_like_an_address_is_not_that_address() {
    // One flow to 9.9.9.9 without a name, one to 1.1.1.1 whose name (from
    // DNS or SNI, which a program can choose) is "9.9.9.9". In either
    // order, each node keeps its own target.
    for flip in [false, true] {
        let plain = flow(1, [9, 9, 9, 9], 10.0, "curl", "/usr/bin/curl");
        let mut named = flow(2, [1, 1, 1, 1], 10.0, "curl", "/usr/bin/curl");
        named.host = Some("9.9.9.9".into());
        let flows = if flip {
            vec![named, plain]
        } else {
            vec![plain, named]
        };
        let mut t = Table::default();
        t.update(&snapshot(flows), 1, |_| {});
        let texts: Vec<&str> = t.rows().iter().map(|r| r.text.as_str()).collect();
        assert_eq!(texts, ["this host", "curl", "9.9.9.9", "name 9.9.9.9"]);
        assert_eq!(t.rows()[2].kind, Kind::Remote);
        assert_eq!(t.rows()[3].kind, Kind::Name);
        let rules = sample();
        t.select(2);
        assert_eq!(
            t.block(&rules),
            Ok(Request::ToggleBlock(BlockTarget::Net(
                "9.9.9.9".parse().unwrap(),
                32
            )))
        );
        t.select(3);
        assert_eq!(
            t.block(&rules),
            Ok(Request::BlockHost {
                pattern: "9.9.9.9".into(),
                comment: "".into()
            })
        );
        assert!(t.detail().starts_with("remote name "), "{}", t.detail());
    }
}

/// An exe node knows only the shown path: its block names the exact path
/// of the snapshot (`procs::exact_exe`), and the state is that of the
/// exact path, as the daemon matches it. Two files that show the same:
/// unknown, nothing sent.
#[test]
fn exe_block_state_uses_the_daemons_exact_match() {
    let rule = |exe: &str| Rule {
        id: 1,
        action: Action::Deny,
        m: Match {
            net: None,
            proto: None,
            ports: None,
            exe: Some(exe.into()),
            dir: None,
        },
        comment: "".into(),
        hits: 0,
        hits_base: 0,
        temporary: false,
        until: None,
        origin: Origin::Local { user: "j".into() },
    };
    let raw = "/usr/bin/cu\u{200b}rl";
    let mut s = snapshot(vec![flow(1, [9, 9, 9, 9], 1.0, "curl", raw)]);
    s.exe_paths.insert(1, raw.into());
    let target = Target::Exe("/usr/bin/cu?rl".into());
    assert_eq!(BlockState::of(&target, &s), BlockState::Block);
    s.rules.rules = vec![rule(raw)];
    assert_eq!(BlockState::of(&target, &s), BlockState::Unblock);
    s.rules.rules = vec![rule("/usr/bin/cu?rl")];
    assert_eq!(
        BlockState::of(&target, &s),
        BlockState::Block,
        "another file"
    );
    let mut t = Table::default();
    t.update(&s, 1, |_| {});
    let i = t
        .rows()
        .iter()
        .position(|r| r.kind == Kind::Process)
        .unwrap();
    t.select(i);
    assert_eq!(t.block_state(), BlockState::Block);
    assert_eq!(
        t.block(&s),
        Ok(Request::ToggleBlock(BlockTarget::Exe(raw.into())))
    );
    // A second file that shows the same: the node cannot name one.
    let mut two = s.clone();
    two.collector
        .flows
        .push(flow(2, [8, 8, 8, 8], 1.0, "curl", "/usr/bin/cu\u{feff}rl"));
    two.exe_paths.insert(2, "/usr/bin/cu\u{feff}rl".into());
    assert_eq!(BlockState::of(&target, &two), BlockState::Unknown);
    assert!(t.block(&two).is_err());
    t.update(&two, 2, |_| {});
    assert_eq!(t.block_state(), BlockState::Unknown);
    assert!(
        t.detail()
            .contains("Block: unknown for program /usr/bin/cu?rl"),
        "{}",
        t.detail()
    );
    assert!(t.block(&two).unwrap_err().contains("not known"));
    s.rules.rules = vec![rule("/usr/bin/curl")];
    assert_eq!(
        BlockState::of(&Target::Exe("/usr/bin/curl".into()), &s),
        BlockState::Unblock
    );
}
