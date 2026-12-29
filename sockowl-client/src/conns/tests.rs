//! The Connections table against a sample snapshot. The expected rows
//! are what `App::conn_rows` of the terminal UI gives for the same flows.

use super::*;
use sockowl_proto::local::{
    Action, AlertConfig, Collector, ConnState, FlowStats, Names, Owner, ProcDetails, Rules,
};
use std::collections::BTreeMap;

fn key(local_port: u16, remote: [u8; 4], remote_port: u16, ifindex: u32) -> FlowKey {
    let mut k = FlowKey {
        local_addr: [0; 16],
        remote_addr: [0; 16],
        ifindex,
        local_port,
        remote_port,
        proto: 6,
        family: 4,
        _pad: [0; 2],
    };
    k.local_addr[..4].copy_from_slice(&[10, 0, 0, 2]);
    k.remote_addr[..4].copy_from_slice(&remote);
    k
}

fn flow(k: FlowKey, tx: u64, rx: u64, rate: f64, owner: Option<Owner>) -> Flow {
    let r = k.remote_addr;
    Flow {
        local: format!("10.0.0.2:{}", k.local_port).parse().unwrap(),
        remote: format!("{}.{}.{}.{}:{}", r[0], r[1], r[2], r[3], k.remote_port)
            .parse()
            .unwrap(),
        key: k,
        total: FlowStats {
            tx_bytes: tx,
            rx_bytes: rx,
            tx_pkts: 1,
            rx_pkts: 1,
            cookie: 0,
        },
        tx_rate: rate,
        rx_rate: 0.0,
        idle_ticks: 0,
        owner,
        owner_cookie: 0,
        owner_source: OwnerSource::Kernel,
        state: "ESTABLISHED".into(),
        conn: None,
        host: None,
        host_source: "".into(),
        trusted_host: None,
    }
}

fn owner(pid: u32, comm: &str, exe: &str) -> Owner {
    Owner {
        pid,
        comm: comm.into(),
        uid: Some(1000),
        details: Some(ProcDetails {
            name: comm.into(),
            exe: exe.into(),
            user: "j".into(),
            unit: "app.scope".into(),
            cgroup: "".into(),
        }),
        container: None,
    }
}

/// curl to 1.1.1.1 (slow, a hostname), firefox to 9.9.9.9 (fast), a
/// flow without owner, and one on a veth peer.
fn sample() -> Snapshot {
    let mut curl = flow(
        key(1, [1, 1, 1, 1], 443, 2),
        100,
        50,
        100.0,
        Some(owner(7, "curl", "/usr/bin/curl")),
    );
    curl.host = Some("example.com".into());
    curl.host_source = "tls".into();
    let firefox = flow(
        key(2, [9, 9, 9, 9], 443, 2),
        5000,
        9000,
        5000.0,
        Some(owner(8, "firefox", "/usr/lib/firefox/firefox")),
    );
    let none = flow(key(3, [8, 8, 8, 8], 53, 2), 0, 70, 0.0, None);
    let veth = flow(
        key(4, [1, 1, 1, 1], 80, 18),
        10,
        0,
        10.0,
        Some(owner(9, "nginx", "/usr/sbin/nginx")),
    );
    Snapshot {
        exe_paths: BTreeMap::new(),
        collector: Collector {
            flows: vec![curl, firefox, none, veth],
            ifaces: BTreeMap::new(),
            total_history: Vec::new(),
            counted: Vec::new(),
            expire_ticks: 10,
        },
        names: Names(BTreeMap::from([
            (2, ("enp5s0".into(), Kind::Physical)),
            (18, ("veth1".into(), Kind::Peer)),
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

fn names(rows: &[Row]) -> Vec<&str> {
    rows.iter().map(|r| r.process.as_str()).collect()
}

#[test]
fn sort_and_filter_match_the_terminal_ui() {
    let s = sample();
    let mut o = Options::default();
    // Rate, highest first; the veth flow is hidden until `v`.
    assert_eq!(
        names(&rows(&s, &o)),
        ["firefox", "curl", "(inbound, no socket)"]
    );
    o.sort = Sort::Total;
    assert_eq!(
        names(&rows(&s, &o)),
        ["firefox", "curl", "(inbound, no socket)"]
    );
    o.sort = Sort::Process;
    assert_eq!(
        names(&rows(&s, &o)),
        ["(inbound, no socket)", "curl", "firefox"]
    );
    o.show_virtual = true;
    assert_eq!(rows(&s, &o).len(), 4);
    o.show_virtual = false;
    // Case-insensitive, in any column: process, exe, hostname, iface.
    o.filter = "CURL".into();
    assert_eq!(names(&rows(&s, &o)), ["curl"]);
    o.filter = "/usr/lib/firefox".into();
    assert_eq!(names(&rows(&s, &o)), ["firefox"]);
    o.filter = "example".into();
    assert_eq!(names(&rows(&s, &o)), ["curl"]);
    o.filter = "ENP5".into();
    assert_eq!(rows(&s, &o).len(), 3);
}

#[test]
fn cells_as_the_terminal_ui() {
    let s = sample();
    let mut o = Options::default();
    let r = rows(&s, &o);
    let curl = &r[1];
    assert_eq!(
        curl.cells(),
        Cells {
            process: "curl".into(),
            pid: "7".into(),
            proto: "tcp".into(),
            local: "10.0.0.2:1".into(),
            remote: "example.com:443".into(),
            iface: "enp5s0".into(),
            state: "ESTABLISHED".into(),
            up: "100B/s".into(),
            down: "0B/s".into(),
            total: "150B".into(),
            blocked: false,
        }
    );
    assert_eq!(r[0].cells().total, "13.7K");
    assert_eq!(r[2].pid, "-");
    o.show_hosts = false;
    assert_eq!(rows(&s, &o)[1].remote, "1.1.1.1:443");
}

#[test]
fn diffing_keeps_the_selection_across_snapshots() {
    let mut s = sample();
    let mut t = Table::default();
    let mut model: Vec<Row> = Vec::new();
    let apply = |model: &mut Vec<Row>, op: Op| match op {
        Op::Remove(i) => {
            model.remove(i);
        }
        Op::Set(i, r) => model[i] = r.clone(),
        Op::Push(r) => model.push(r.clone()),
        Op::Reset(rows) => *model = rows.to_vec(),
    };
    t.update(&s, 1, |op| apply(&mut model, op));
    assert_eq!(model, t.rows());
    t.select(1);
    assert_eq!(t.selected_row().unwrap().process, "curl");

    // The same snapshot again: no change reaches the model.
    let mut ops = 0;
    t.update(&s, 2, |_| ops += 1);
    assert_eq!(ops, 0);

    // curl gets fast and moves to the top; a new flow arrives.
    s.collector.flows[0].tx_rate = 9000.0;
    s.collector.flows.push(flow(
        key(5, [4, 4, 4, 4], 443, 2),
        1,
        1,
        1.0,
        Some(owner(10, "ssh", "/usr/bin/ssh")),
    ));
    t.update(&s, 3, |op| apply(&mut model, op));
    assert_eq!(model, t.rows());
    assert_eq!(t.selected(), Some(0));
    assert_eq!(t.selected_row().unwrap().process, "curl");

    // A flow above it goes away: single removals, the selection stays.
    s.collector.flows.remove(2);
    let mut removed = Vec::new();
    t.update(&s, 4, |op| {
        if let Op::Remove(i) = op {
            removed.push(i);
        }
        apply(&mut model, op)
    });
    assert_eq!(removed.len(), 1);
    assert_eq!(model, t.rows());
    assert_eq!(t.selected_row().unwrap().process, "curl");

    // The selected flow goes away and another flow now sits at its
    // index: the selection does not move to it, so a block button has no
    // flow to act on.
    s.collector.flows.remove(0);
    t.update(&s, 5, |op| apply(&mut model, op));
    assert_eq!(model, t.rows());
    assert_eq!(t.rows()[0].process, "firefox");
    assert_eq!((t.selected(), t.selected_row()), (None, None));
    // The flow coming back does not bring the selection back.
    s.collector.flows.push(sample().collector.flows.remove(0));
    t.update(&s, 6, |op| apply(&mut model, op));
    assert_eq!(t.selected(), None);
}

#[test]
fn many_rows_gone_or_new_options_reset_the_model_once() {
    let mut s = sample();
    let template = s.collector.flows[1].clone();
    s.collector.flows = (0..60_000u32)
        .map(|i| {
            let mut f = template.clone();
            f.key.local_port = (i % 60_000) as u16 + 1;
            f.key.remote_addr[..4].copy_from_slice(&(i / 60_000 + 1).to_be_bytes());
            f.tx_rate = f64::from(i);
            f
        })
        .collect();
    let mut t = Table::default();
    let mut model: Vec<Row> = Vec::new();
    let start = std::time::Instant::now();
    t.update(&s, 1, |op| match op {
        Op::Push(r) => model.push(r.clone()),
        Op::Reset(rows) => model = rows.to_vec(),
        op => panic!("{op:?}"),
    });
    assert_eq!(model.len(), 60_000);
    // A filter that hides every row: one reset, not 60,000 removals.
    t.set_options(Options {
        filter: "no such row".into(),
        ..Options::default()
    });
    let mut ops = 0;
    t.update(&s, 1, |op| {
        ops += 1;
        assert_eq!(op, Op::Reset(&[]));
    });
    assert_eq!(ops, 1);
    t.set_options(Options::default());
    t.update(&s, 2, |_| {});
    assert_eq!(t.rows().len(), 60_000);
    // Most flows expire: one reset too.
    s.collector.flows.truncate(100);
    let mut ops = 0;
    t.update(&s, 3, |op| {
        ops += 1;
        assert!(matches!(op, Op::Reset(r) if r.len() == 100));
    });
    assert_eq!(ops, 1);
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn stale_until_the_newest_snapshot_is_diffed() {
    let s = sample();
    let mut t = Table::default();
    assert!(t.stale(1));
    t.update(&s, 1, |_| {});
    assert!(!t.stale(1));
    // A hidden window skips the diff: the snapshot count runs ahead and
    // the table stays stale until the window shows again.
    assert!(t.stale(2));
    t.set_options(Options {
        sort: Sort::Process,
        ..Options::default()
    });
    assert!(t.stale(1));
}

#[test]
fn detail_shows_the_display_form_in_full() {
    let mut s = sample();
    let long = format!("/opt/{}/bin\u{202e}x", "a".repeat(150));
    let f = &mut s.collector.flows[0];
    f.owner.as_mut().unwrap().details.as_mut().unwrap().exe = long.as_str().into();
    f.host = Some("bücher.example".into());
    f.conn = Some(ConnState {
        generation: 1,
        dir: 1,
        action: ACTION_DENY,
        exe_known: 1,
        answered: 0,
        tgid: 0,
    });
    let r = rows(&s, &Options::default());
    let curl = r.iter().find(|r| r.pid == "7").unwrap();
    let detail = curl.detail();
    // The exe line is the display() form, as the screen must show it.
    let shown = RawStr::from(long.as_str()).display();
    assert!(detail.contains(&format!("exe {shown}")), "{detail}");
    assert!(!detail.contains('\u{202e}'));
    assert!(detail.contains("name bücher.example (from tls), punycode xn--bcher-kva.example"));
    assert!(detail.contains("opened out, denied"));
    assert!(curl.cells().blocked);
    // display() of the kept shown() form is the display() of the raw text.
    assert_eq!(rawstr::display(&curl.exe), shown);
}

#[test]
fn punycode_only_for_non_ascii_names() {
    assert_eq!(punycode("example.com"), None);
    assert_eq!(punycode("xn--bcher-kva.example"), None);
    assert_eq!(
        punycode("bücher.example").as_deref(),
        Some("xn--bcher-kva.example")
    );
}

#[test]
fn block_requests_come_from_the_flow_key_not_the_shown_text() {
    let s = sample();
    let r = rows(&s, &Options::default());
    // The remote column shows a hostname; the request has the address.
    let curl = &r[1];
    assert_eq!(curl.remote, "example.com:443");
    assert_eq!(
        block_addr(&curl.key),
        Request::ToggleBlock(BlockTarget::Net("1.1.1.1".parse().unwrap(), 32))
    );
    assert_eq!(
        block_port(&curl.key),
        Ok(Request::ToggleBlock(BlockTarget::Port(6, 443)))
    );
    let mut k = curl.key.clone();
    k.remote_port = 0;
    assert_eq!(block_port(&k), Err("this connection has no port".into()));
    // IPv6, and IPv4 mapped into IPv6 as the terminal UI normalizes it.
    k.family = 6;
    k.remote_addr = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
    assert_eq!(
        block_addr(&k),
        Request::ToggleBlock(BlockTarget::Net("2001:db8::1".parse().unwrap(), 128))
    );
    k.remote_addr = "::ffff:1.2.3.4".parse::<Ipv6Addr>().unwrap().octets();
    assert_eq!(
        block_addr(&k),
        Request::ToggleBlock(BlockTarget::Net("1.2.3.4".parse().unwrap(), 32))
    );
}

#[test]
fn inbound_from_the_kernel_direction_else_from_the_ports() {
    let state = |dir| ConnState {
        generation: 1,
        dir,
        action: 1,
        exe_known: 1,
        answered: 0,
        tgid: 0,
    };
    let inbound = |f: Flow| {
        let mut s = sample();
        s.collector.flows = vec![f];
        rows(&s, &Options::default())[0].inbound
    };
    // Low local port, remote port in the ephemeral range.
    let k = key(123, [1, 1, 1, 1], 40000, 2);
    // No kernel state: the ports say a client connected in.
    assert!(inbound(flow(k.clone(), 1, 1, 0.0, None)));
    // The kernel says out (an NTP client on port 123): outbound.
    let mut out = flow(k.clone(), 1, 1, 0.0, None);
    out.conn = Some(state(1));
    assert!(!inbound(out));
    // The kernel says in, whatever the ports.
    let mut f = flow(key(40000, [1, 1, 1, 1], 443, 2), 1, 1, 0.0, None);
    f.conn = Some(state(DIR_IN));
    assert!(inbound(f));
    // No kernel state, ordinary client ports: outbound.
    assert!(!inbound(flow(
        key(40000, [1, 1, 1, 1], 443, 2),
        1,
        1,
        0.0,
        None
    )));
}
