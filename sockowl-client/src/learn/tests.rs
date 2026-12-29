//! Learning mode against sample logs. The expected suggestions are what
//! the terminal UI's `learn::suggest` gives for the same log (its test
//! `groups_by_program_and_port_and_skips_what_is_allowed`);
//! `window_suggestions_equal_the_terminal_ui` in `sockowl` compares the
//! two directly.

use super::*;
use crate::rules::match_label;
use sockowl_proto::local::{Origin, Rule};

fn c(exe: &str, dir: &str, proto: &str, remote: &str, port: u16, host: &str) -> Conn {
    conn("new", dir, proto, remote.parse().unwrap(), port, host, exe).unwrap()
}

pub(crate) fn rules(list: Vec<(Action, Match)>) -> Rules {
    let mut exe_ids = BTreeMap::new();
    for (_, m) in &list {
        if let Some(e) = &m.exe {
            let n = exe_ids.len() as u32 + 1;
            exe_ids.entry(e.clone()).or_insert(n);
        }
    }
    let mut r = crate::rules::tests::snapshot(Vec::new(), Vec::new()).rules;
    r.rules = list
        .into_iter()
        .enumerate()
        .map(|(i, (action, m))| Rule {
            id: i as u32 + 1,
            action,
            m,
            comment: "".into(),
            hits: 0,
            hits_base: 0,
            temporary: false,
            until: None,
            origin: Origin::File,
        })
        .collect();
    r.exe_ids = exe_ids;
    r
}

fn exe(p: &str) -> Match {
    Match {
        net: None,
        proto: None,
        ports: None,
        exe: Some(p.into()),
        dir: None,
    }
}

fn sample() -> Vec<Conn> {
    vec![
        c(
            "/usr/bin/curl",
            "out",
            "tcp",
            "93.184.215.14",
            443,
            "example.com",
        ),
        c("/usr/bin/curl", "out", "tcp", "1.1.1.1", 443, ""),
        c("/usr/bin/curl", "out", "tcp", "1.1.1.1", 80, ""),
        c("/usr/bin/curl", "out", "udp", "100.95.0.251", 53, ""),
        // Many ports: one rule without a port.
        c("/usr/bin/torrent", "out", "udp", "5.5.5.1", 6881, ""),
        c("/usr/bin/torrent", "out", "udp", "5.5.5.2", 6882, ""),
        c("/usr/bin/torrent", "out", "udp", "5.5.5.3", 6883, ""),
        c("/usr/bin/torrent", "out", "udp", "5.5.5.4", 6884, ""),
        c("/usr/sbin/sshd", "in", "tcp", "10.0.0.9", 51234, ""),
        c("/usr/bin/app", "in", "udp", "100.95.0.251", 53, ""),
        c(
            "/usr/bin/app",
            "in",
            "tcp",
            "1.2.3.4",
            443,
            "api.example.com",
        ),
        // A STUN reply: the program connected out to that address first.
        c("/usr/bin/call", "out", "udp", "74.125.1.1", 19302, ""),
        c("/usr/bin/call", "in", "udp", "74.125.1.1", 19302, ""),
        c("", "out", "tcp", "8.8.8.8", 443, ""),
        c("/usr/bin/ok", "out", "tcp", "8.8.8.8", 443, ""),
    ]
}

fn labels(s: &[Suggestion]) -> Vec<(String, String)> {
    s.iter().map(|s| (match_label(&s.m), s.comment())).collect()
}

#[test]
fn suggestions_as_the_terminal_ui() {
    let r = rules(vec![(Action::Allow, exe("/usr/bin/ok"))]);
    let m = Matcher::new(&r);
    let res = resolvers("# x\nnameserver 100.95.0.251\nnameserver fe80::1%eth0\n");
    // A "denied" line is no new connection.
    assert!(
        conn(
            "denied",
            "out",
            "tcp",
            "8.8.8.8".parse().unwrap(),
            443,
            "",
            "/usr/bin/x"
        )
        .is_none()
    );
    let got = suggest(&sample(), |c| m.allows(c), &res);
    assert_eq!(
        labels(&got),
        vec![
            (
                "out exe /usr/bin/call udp port 19302".into(),
                "learned: 1 destination, e.g. 74.125.1.1".into()
            ),
            (
                "out exe /usr/bin/curl tcp port 80".into(),
                "learned: 1 destination, e.g. 1.1.1.1".into()
            ),
            (
                "out exe /usr/bin/curl tcp port 443".into(),
                "learned: 2 destinations, e.g. 1.1.1.1, example.com".into()
            ),
            (
                "out exe /usr/bin/torrent udp".into(),
                "learned: 4 destinations, e.g. 5.5.5.1, 5.5.5.2, 5.5.5.3".into()
            ),
            (
                "in exe /usr/sbin/sshd tcp".into(),
                "learned: 1 destination, e.g. 10.0.0.9".into()
            ),
        ]
    );
    assert!(got.iter().all(|s| s.picked));
    // The scope first, with "any" where the rule has no limit.
    let shown: Vec<String> = got.iter().map(|s| s.label()).collect();
    assert_eq!(
        shown,
        [
            "allow out udp port 19302 to any address: exe /usr/bin/call",
            "allow out tcp port 80 to any address: exe /usr/bin/curl",
            "allow out tcp port 443 to any address: exe /usr/bin/curl",
            "allow out udp any port to any address: exe /usr/bin/torrent",
            "allow in tcp any port from any address: exe /usr/sbin/sshd",
        ]
    );
    assert_eq!(got[2].dests(), "2 dest: 1.1.1.1, example.com");
}

#[test]
fn matcher_as_the_kernel() {
    let curl = "/usr/bin/curl";
    let net = |ip: &str, len| Match {
        net: Some((ip.parse().unwrap(), len)),
        ..exe(curl)
    };
    let r = rules(vec![
        // A deny first wins over the allow below.
        (
            Action::Deny,
            Match {
                ports: Some((25, 25)),
                ..exe(curl)
            },
        ),
        (Action::Allow, net("10.0.0.0", 8)),
        (
            Action::Allow,
            Match {
                proto: Some(IPPROTO_UDP),
                ports: Some((5000, 6000)),
                dir: Some(Dir::Out),
                ..exe("/usr/bin/z\u{200b}w")
            },
        ),
    ]);
    let m = Matcher::new(&r);
    let at = |exe: &str, remote: &str, port, proto, dir: Dir| {
        m.allows(&Conn {
            dir: Some(dir),
            proto,
            remote: remote.parse().unwrap(),
            port,
            host: String::new(),
            exe: exe.into(),
        })
    };
    assert!(at(curl, "10.1.2.3", 443, IPPROTO_TCP, Dir::Out));
    assert!(
        !at(curl, "10.1.2.3", 25, IPPROTO_TCP, Dir::Out),
        "the deny comes first"
    );
    assert!(!at(curl, "11.1.2.3", 443, IPPROTO_TCP, Dir::Out));
    assert!(
        at(curl, "::ffff:10.0.0.1", 443, IPPROTO_TCP, Dir::In),
        "mapped IPv4"
    );
    assert!(!at("/usr/bin/wget", "10.1.2.3", 443, IPPROTO_TCP, Dir::Out));
    // The shown form of a path with a zero-width space names the rule.
    assert!(at("/usr/bin/z?w", "1.1.1.1", 5353, IPPROTO_UDP, Dir::Out));
    assert!(!at("/usr/bin/z?w", "1.1.1.1", 5353, IPPROTO_UDP, Dir::In));
    assert!(!at("/usr/bin/z?w", "1.1.1.1", 4000, IPPROTO_UDP, Dir::Out));
    // No direction: never allowed here.
    assert!(!m.allows(&Conn {
        dir: None,
        ..c(curl, "out", "tcp", "10.0.0.1", 443, "")
    }));
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sockowl-client-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn line(port: u16) -> String {
    format!(
        r#"{{"time":"2026-11-25T10:00:00Z","event":"new","dir":"out","proto":"tcp","remote":"1.1.1.1","port":{port},"host":"","pid":1,"comm":"x","exe":"/usr/bin/curl"}}"#
    )
}

#[test]
fn reads_the_log_and_its_rotated_part() {
    let dir = temp_dir("learn-log");
    std::fs::write(dir.join("connections.log.1"), format!("{}\n", line(1))).unwrap();
    std::fs::write(
        dir.join("connections.log"),
        format!(
            "{}\nbroken\n{}\n{}\n",
            line(2),
            line(3).replace("\"new\"", "\"denied\""),
            line(4)
        ),
    )
    .unwrap();
    let got: Vec<u16> = read_log(&dir.join("connections.log"))
        .unwrap()
        .iter()
        .map(|c| c.port)
        .collect();
    assert_eq!(got, vec![1, 2, 4]);
    assert!(read_log(&dir.join("missing.log")).is_err());
    // A symbolic link is not followed.
    std::os::unix::fs::symlink(dir.join("connections.log"), dir.join("link.log")).unwrap();
    assert!(read_log(&dir.join("link.log")).is_err());
    // A file over the limit is not read.
    std::fs::write(dir.join("big"), "x".repeat(100)).unwrap();
    assert!(read_text(&dir.join("big"), 99, false).is_err());
    assert!(read_text(&dir.join("big"), 100, false).is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn falls_back_to_the_events() {
    use sockowl_proto::local::LogEventV1;
    let ev = |kind: LogKind, exe: &str| LogEventV1 {
        time: 0,
        kind,
        dir: Some(Dir::Out),
        proto: IPPROTO_TCP,
        remote: "1.1.1.1".parse().unwrap(),
        port: 443,
        host: "a\u{202e}b".into(),
        pid: 1,
        comm: "x".into(),
        exe: exe.into(),
        ppid: 0,
        parent: "".into(),
        up: 0,
        down: 0,
    };
    let events = [
        ev(LogKind::Opened, "/usr/bin/a\u{200b}"),
        ev(LogKind::Closed, "/usr/bin/b"),
        ev(LogKind::Denied, "/usr/bin/c"),
    ];
    let conns = from_events(&events);
    assert_eq!(conns.len(), 1, "only new connections");
    assert_eq!(conns[0].exe, "/usr/bin/a?", "the shown() form");
    assert_eq!(conns[0].host, "a?b");
    let missing = Path::new("/nonexistent/sockowl/connections.log");
    let (log, source) = load(missing, || conns.clone()).unwrap();
    assert_eq!(log, conns);
    assert!(source.starts_with("the 1 new connections sockowld sent"));
    assert!(
        load(missing, Vec::new)
            .unwrap_err()
            .starts_with("connection log: ")
    );
}

#[test]
fn picker_waits_rechecks_and_adds_at_the_end() {
    let t0 = Instant::now();
    let r = rules(Vec::new());
    let log = sample();
    let res = HashSet::new();
    let mut p = Picker::open(log.clone(), "the log".into(), &r, res.clone(), t0).unwrap();
    let n = p.rows().len();
    assert_eq!(p.picked(), n);
    assert_eq!(p.button(), format!("Add {n} allow rules at the end"));
    assert!(!p.ready(t0) && p.wait(t0) == Some(ARM_DELAY));
    assert!(
        p.request(Some(&r), &BTreeMap::new(), t0).is_err(),
        "before the delay"
    );
    let t1 = t0 + ARM_DELAY;
    assert!(p.ready(t1));
    // A change makes Add wait again.
    p.toggle(0, t1);
    assert!(!p.ready(t1) && p.picked() == n - 1);
    let t2 = t1 + ARM_DELAY;
    let Request::AddRules {
        action,
        rules: list,
        time,
        place,
        source,
    } = p.request(Some(&r), &BTreeMap::new(), t2).unwrap()
    else {
        panic!("not AddRules")
    };
    assert_eq!(
        (action, time, place, source),
        (
            Action::Allow,
            RuleTime::Always,
            Place::Bottom,
            RuleSource::Learn
        )
    );
    assert_eq!(list.len(), n - 1);
    assert_eq!(list[0].0, p.rows()[1].m);
    assert_eq!(list[0].1, p.rows()[1].comment().as_str().into());
    // Nothing picked: nothing sent.
    p.toggle_all(t2);
    assert_eq!(p.picked(), n, "a: all");
    p.toggle_all(t2);
    assert_eq!(p.picked(), 0, "a again: none");
    assert_eq!(
        p.request(Some(&r), &BTreeMap::new(), t2 + ARM_DELAY)
            .unwrap_err(),
        "no suggestion picked"
    );
    p.toggle(1, t2);
    assert_eq!(p.button(), "Add 1 allow rule at the end");
    let t3 = t2 + ARM_DELAY;
    assert!(
        p.request(None, &BTreeMap::new(), t3).is_err(),
        "no snapshot"
    );
    // A rule added since covers part of the picked row: nothing sent.
    let curl = rules(vec![(
        Action::Allow,
        Match {
            net: Some(("1.1.1.1".parse().unwrap(), 32)),
            ..exe("/usr/bin/curl")
        },
    )]);
    let e = p.request(Some(&curl), &BTreeMap::new(), t3).unwrap_err();
    assert!(e.starts_with("the rules changed"), "{e}");
    // An unrelated rule does not matter.
    let other = rules(vec![(Action::Allow, exe("/usr/bin/other"))]);
    assert!(p.request(Some(&other), &BTreeMap::new(), t3).is_ok());
    p.rearm(t3);
    assert!(
        p.request(Some(&r), &BTreeMap::new(), t3).is_err(),
        "the window showed again"
    );
    // Nothing to suggest: no dialog.
    let all = rules(vec![(
        Action::Allow,
        Match {
            exe: None,
            ..exe("/x")
        },
    )]);
    let e = Picker::open(log, "the log".into(), &all, res, t0).unwrap_err();
    assert_eq!(
        e,
        "no suggestions: rules allow all 15 new connections of the log"
    );
}

#[test]
fn untrusted_text_is_displayed() {
    let mut s = sample();
    s[0].exe = "/usr/bin/e\u{202e}vil".into();
    s[0].host = "x\u{202e}y.com".into();
    let p = Picker::open(
        s,
        "the log".into(),
        &rules(Vec::new()),
        HashSet::new(),
        Instant::now(),
    )
    .unwrap();
    let row = p
        .rows()
        .iter()
        .find(|r| r.examples.iter().any(|e| e.contains('\u{202e}')))
        .unwrap();
    assert!(!row.label().contains('\u{202e}') && row.label().contains("/usr/bin/e?vil"));
    assert!(!row.dests().contains('\u{202e}'));
}

#[test]
fn resolvers_follow_a_link_and_stay_bounded() {
    let dir = temp_dir("learn-resolv");
    let want: HashSet<IpAddr> = ["100.95.0.251".parse().unwrap()].into();
    std::fs::write(dir.join("real.conf"), "# x\nnameserver 100.95.0.251\n").unwrap();
    assert_eq!(read_resolvers_at(&dir.join("real.conf")), want);
    // resolv.conf is often a link (systemd-resolved, NetworkManager).
    std::os::unix::fs::symlink(dir.join("real.conf"), dir.join("resolv.conf")).unwrap();
    assert_eq!(read_resolvers_at(&dir.join("resolv.conf")), want);
    // Larger than 64 KiB, a directory, or missing: none.
    let big = format!(
        "{}nameserver 1.1.1.1\n",
        "#".repeat(MAX_RESOLV_BYTES as usize)
    );
    std::fs::write(dir.join("big.conf"), big).unwrap();
    assert!(read_resolvers_at(&dir.join("big.conf")).is_empty());
    assert!(read_resolvers_at(&dir).is_empty());
    assert!(read_resolvers_at(&dir.join("missing")).is_empty());
    // With the resolver known, DNS to it is no suggestion; without it, it
    // would be a rule for DNS to any address.
    let log = [c("/usr/bin/b", "out", "udp", "100.95.0.251", 53, "")];
    let none = rules(Vec::new());
    let m = Matcher::new(&none);
    assert!(
        suggest(
            &log,
            |c| m.allows(c),
            &read_resolvers_at(&dir.join("resolv.conf"))
        )
        .is_empty()
    );
    assert_eq!(suggest(&log, |c| m.allows(c), &HashSet::new()).len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn comments_fit_the_daemon_limit() {
    let host = |c: char, n: usize| format!("{}.example", c.to_string().repeat(n));
    // Three 253-byte names: none fits after the count.
    let long = [host('a', 245), host('b', 245), host('c', 245)];
    assert_eq!(comment(3, &long), "learned: 3 destinations");
    // The first fits, the second would not.
    let mid = [host('a', 200), host('b', 200)];
    let c = comment(2, &mid);
    assert!(c.len() <= MAX_COMMENT);
    assert_eq!(c, format!("learned: 2 destinations, e.g. {}", mid[0]));
    assert_eq!(
        comment(1, &["1.1.1.1".into()]),
        "learned: 1 destination, e.g. 1.1.1.1"
    );
    // Exactly at the limit is kept.
    let fill = "x".repeat(MAX_COMMENT - "learned: 1 destination, e.g. ".len());
    assert_eq!(comment(1, std::slice::from_ref(&fill)).len(), MAX_COMMENT);
}

/// The log has the `shown()` exe; the line may be of an exited program.
/// Add names the text itself only when that file runs and no other file
/// shows like it (`procs::exact_exe`), else it sends nothing.
#[test]
fn add_names_the_exact_path() {
    let t0 = Instant::now();
    let later = t0 + ARM_DELAY;
    let r = rules(Vec::new());
    let log = vec![c("/usr/bin/cu?rl", "out", "tcp", "1.1.1.1", 443, "")];
    let p = Picker::open(log, "the log".into(), &r, HashSet::new(), t0).unwrap();
    let literal = "/usr/bin/cu?rl";
    let zw = "/usr/bin/cu\u{200b}rl";
    let paths = BTreeMap::from([(7, RawStr::from(literal))]);
    let Ok(Request::AddRules { rules: list, .. }) = p.request(Some(&r), &paths, later) else {
        panic!()
    };
    assert_eq!(list[0].0.exe, Some(literal.into()));
    // Nothing runs, the zero-width file runs, or both: nothing sent.
    for paths in [
        BTreeMap::new(),
        BTreeMap::from([(7, RawStr::from(zw))]),
        BTreeMap::from([(7, RawStr::from(literal)), (8, RawStr::from(zw))]),
    ] {
        let e = p.request(Some(&r), &paths, later).unwrap_err();
        assert!(e.contains("is not known now"), "{e}");
    }
}
