//! The rule menu. The expected lines and rules are those of the tests of
//! `sockowl/src/rulemenu.rs` and of `RuleMenu::on_key` in the terminal UI.

use super::*;
use crate::rules::tests::snapshot;
use sockowl_proto::local::{Flow, FlowKey, FlowStats, Owner, OwnerSource, ProcDetails};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn m(net: Option<&str>, exe: Option<&str>, port: Option<(u8, u16)>) -> Match {
    rule_match(net.map(ip), exe.map(RawStr::from).as_ref(), port)
}

#[test]
fn connection_with_host_gets_program_port_and_all_program_lines() {
    let r = Remote {
        label: "github.com".into(),
        addrs: vec![ip("140.82.121.3"), ip("140.82.121.4")],
        port: Some((6, 443)),
    };
    let menu = menu(
        "curl",
        "/usr/bin/curl",
        Some(&"/usr/bin/curl".into()),
        Some(&r),
    )
    .unwrap();
    let labels: Vec<&str> = menu.scopes.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(
        labels,
        [
            "/usr/bin/curl to github.com (140.82.121.3, 140.82.121.4)",
            "/usr/bin/curl to github.com (140.82.121.3, 140.82.121.4), tcp port 443",
            "all programs to github.com (140.82.121.3, 140.82.121.4); Deny always: host block",
            "/usr/bin/curl to anywhere",
        ]
    );
    assert_eq!(
        menu.scopes[0].rules[1],
        (
            m(Some("140.82.121.4"), Some("/usr/bin/curl"), None),
            "github.com".into()
        )
    );
    assert_eq!(
        menu.scopes[1].rules[0].0,
        m(Some("140.82.121.3"), Some("/usr/bin/curl"), Some((6, 443)))
    );
    assert!(menu.scopes[2].rules.iter().all(|(m, _)| m.exe.is_none()));
    assert_eq!(
        menu.scopes[3].rules,
        [(m(None, Some("/usr/bin/curl"), None), String::new())]
    );
}

#[test]
fn port_line_only_for_tcp_and_udp() {
    let r = Remote {
        label: "10.0.0.1".into(),
        addrs: vec![ip("10.0.0.1")],
        port: Some((1, 8)),
    };
    let menu = menu(
        "x",
        "/usr/bin/ping",
        Some(&"/usr/bin/ping".into()),
        Some(&r),
    )
    .unwrap();
    assert!(menu.scopes.iter().all(|s| !s.label.contains("port")));
}

#[test]
fn address_without_exe_gets_one_line_and_no_comment() {
    let r = Remote::addr(ip("2001:db8::1"));
    let menu = menu("2001:db8::1", "", None, Some(&r)).unwrap();
    assert_eq!(menu.scopes.len(), 1);
    assert_eq!(menu.scopes[0].label, "all programs to 2001:db8::1");
    assert_eq!(
        menu.scopes[0].rules,
        [(m(Some("2001:db8::1"), None, None), String::new())]
    );
    assert_eq!(
        menu.scopes[0].rules[0].0.net,
        Some((ip("2001:db8::1"), 128))
    );
}

#[test]
fn many_addresses_are_capped_and_nothing_known_is_an_error() {
    let addrs: Vec<IpAddr> = (0..20).map(|i| ip(&format!("10.0.0.{i}"))).collect();
    let r = Remote {
        label: "*.example.com".into(),
        addrs,
        port: None,
    };
    let menu = menu("x", "", None, Some(&r)).unwrap();
    assert_eq!(
        menu.scopes[0].label,
        "all programs to *.example.com (10.0.0.0, 10.0.0.1, 10.0.0.2 +13 more, 4 left out); Deny always: host block"
    );
    assert_eq!(menu.scopes[0].rules.len(), MAX_ADDRS);
    let empty = Remote {
        label: "gone.example".into(),
        addrs: vec![],
        port: None,
    };
    assert_eq!(
        super::menu("x", "", None, Some(&empty)).unwrap_err(),
        "no address from the system resolver for gone.example"
    );
    assert_eq!(
        super::menu("x", "", None, None).unwrap_err(),
        "exe unknown: no rule possible"
    );
    assert_eq!(
        super::menu("x", "/usr/bin/a", Some(&"/usr/bin/a".into()), Some(&empty))
            .unwrap()
            .scopes
            .len(),
        1
    );
}

fn flow(remote: [u8; 4], local_port: u16, host: Option<&str>, trusted: Option<&str>) -> Flow {
    let mut key = FlowKey {
        local_addr: [0; 16],
        remote_addr: [0; 16],
        ifindex: 2,
        local_port,
        remote_port: 443,
        proto: 6,
        family: 4,
        _pad: [0; 2],
    };
    key.remote_addr[..4].copy_from_slice(&remote);
    let [a, b, c, d] = remote;
    Flow {
        key,
        local: format!("10.0.0.2:{local_port}").parse().unwrap(),
        remote: format!("{a}.{b}.{c}.{d}:443").parse().unwrap(),
        total: FlowStats {
            tx_bytes: 1,
            rx_bytes: 1,
            tx_pkts: 1,
            rx_pkts: 1,
            cookie: 0,
        },
        tx_rate: 0.0,
        rx_rate: 0.0,
        idle_ticks: 0,
        owner: Some(Owner {
            pid: 7,
            comm: "curl".into(),
            uid: Some(1000),
            details: Some(ProcDetails {
                name: "curl".into(),
                exe: "/usr/bin/\u{202e}curl".into(),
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
        host: host.map(Into::into),
        host_source: "dns".into(),
        trusted_host: trusted.map(Into::into),
    }
}

#[test]
fn host_takes_resolver_addresses_and_the_selected_one_first() {
    let mut s = snapshot(Vec::new(), Vec::new());
    s.collector.flows = vec![
        flow(
            [140, 82, 121, 3],
            40000,
            Some("github.com"),
            Some("github.com"),
        ),
        // A ClientHello or a program's own DNS server named this one.
        flow([6, 6, 6, 6], 40001, Some("github.com"), None),
        flow(
            [140, 82, 121, 4],
            40002,
            Some("api.github.com"),
            Some("API.github.com."),
        ),
    ];
    assert_eq!(
        Remote::host(&s, "github.com", None).addrs,
        [ip("140.82.121.3")]
    );
    assert_eq!(
        Remote::host(&s, "*.github.com", None).addrs,
        [ip("140.82.121.3"), ip("140.82.121.4")]
    );
    let r = Remote::host(&s, "github.com", Some(ip("6.6.6.6")));
    assert_eq!(r.addrs, [ip("6.6.6.6"), ip("140.82.121.3")]);
}

#[test]
fn menu_of_a_connection_row_and_its_requests() {
    let mut s = snapshot(Vec::new(), Vec::new());
    s.collector.flows = vec![
        flow([6, 6, 6, 6], 40001, Some("github.com"), None),
        flow(
            [140, 82, 121, 3],
            40000,
            Some("github.com"),
            Some("github.com"),
        ),
    ];
    let raw = "/usr/bin/\u{202e}curl";
    s.exe_paths.insert(7, raw.into());
    let rows = crate::conns::rows(&s, &crate::conns::Options::default());
    let row = rows.iter().find(|r| r.key.remote_addr[0] == 6).unwrap();
    let mut menu = for_connection(row, &s).unwrap();
    assert_eq!(menu.title, "curl to github.com");
    // The labels show the exe in its shown() form; the rules name the
    // exact path sockowld sent.
    let exe = raw;
    assert_eq!(
        menu.scopes
            .iter()
            .map(|s| s.label.as_str())
            .collect::<Vec<_>>(),
        [
            "/usr/bin/?curl to github.com (6.6.6.6, 140.82.121.3)",
            "/usr/bin/?curl to github.com (6.6.6.6, 140.82.121.3), tcp port 443",
            "all programs to github.com (6.6.6.6, 140.82.121.3); Deny always: host block",
            "/usr/bin/?curl to anywhere",
        ]
    );
    // Allow: the rules of the line, on top, from the user, as the terminal
    // UI's `a` sends them.
    let comment: RawStr = "github.com".into();
    assert_eq!(
        menu.request(1, true).unwrap(),
        Request::AddRules {
            action: Action::Allow,
            rules: vec![
                (
                    m(Some("6.6.6.6"), Some(exe), Some((6, 443))),
                    comment.clone()
                ),
                (
                    m(Some("140.82.121.3"), Some(exe), Some((6, 443))),
                    comment.clone()
                ),
            ],
            time: RuleTime::Always,
            place: Place::Top,
            source: RuleSource::Local,
        }
    );
    // Deny always to "all programs to" a name: a host block.
    assert_eq!(
        menu.request(2, false).unwrap(),
        Request::BlockHost {
            pattern: "github.com".into(),
            comment: "".into()
        }
    );
    // Deny for an hour: address rules with the time.
    menu.time = next_time(&menu.time);
    assert_eq!(time_label(&menu.time), "1 hour");
    let Request::AddRules {
        action,
        rules,
        time,
        ..
    } = menu.request(2, false).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (action, rules.len(), time),
        (Action::Deny, 2, RuleTime::Hour)
    );
    assert!(menu.request(9, true).is_err());
    // An inbound connection (remote port is a client's): no port line.
    let mut inbound = row.clone();
    inbound.inbound = true;
    let menu = for_connection(&inbound, &s).unwrap();
    assert!(menu.scopes.iter().all(|s| !s.label.contains("port")));
    // The pid runs another file in the newest snapshot (reused): the
    // path does not show as the drawn row's exe, so no program lines.
    s.exe_paths.insert(7, "/usr/bin/evil".into());
    let menu = for_connection(row, &s).unwrap();
    assert!(
        menu.scopes
            .iter()
            .all(|s| s.rules.iter().all(|(m, _)| m.exe.is_none())),
        "{:?}",
        menu.scopes
    );
    // No exact path: no program lines, only all programs.
    s.exe_paths.clear();
    let menu = for_connection(row, &s).unwrap();
    let labels: Vec<&str> = menu.scopes.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(
        labels,
        ["all programs to github.com (6.6.6.6, 140.82.121.3); Deny always: host block"]
    );
}

#[test]
fn block_host_carries_the_shown_name_in_full() {
    let long = format!("{}.example\u{200b}.com", "a".repeat(1100));
    let mut s = snapshot(Vec::new(), Vec::new());
    s.collector.flows = vec![flow([1, 1, 1, 1], 40000, Some(&long), None)];
    let rows = crate::conns::rows(&s, &crate::conns::Options::default());
    let shown = RawStr::from(long.as_str()).shown();
    assert_ne!(
        shown,
        RawStr::from(long.as_str()).display(),
        "display() cuts it"
    );
    assert_eq!(
        block_host(&rows[0]).unwrap(),
        Request::BlockHost {
            pattern: shown.as_str().into(),
            comment: "".into()
        }
    );
    s.collector.flows[0].host = None;
    let rows = crate::conns::rows(&s, &crate::conns::Options::default());
    assert!(block_host(&rows[0]).is_err());
}
