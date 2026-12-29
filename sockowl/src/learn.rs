//! Learning mode: allow rules suggested from the connection log. Run with
//! the default "allow" for some days, then add the suggestions and switch
//! the default to "deny" or "ask": the programs keep what they used.

use std::{collections::HashSet, net::IpAddr, path::Path};

use crate::{
    connlog::Entry,
    rules::{Action, Dir, Match, Rules},
};

/// One suggested allow rule.
#[derive(Clone, Debug, PartialEq)]
pub struct Suggestion {
    pub m: Match,
    /// Destinations (address and port) seen for it.
    pub count: usize,
    /// Hostnames, else addresses, of some destinations.
    pub examples: Vec<String>,
    /// Picked to add (all start picked).
    pub picked: bool,
}

impl Suggestion {
    /// "learned: 2 destinations, e.g. ...", with only the examples that
    /// fit in the daemon's comment limit (`sockowl_client::learn::comment`).
    pub fn comment(&self) -> String {
        sockowl_client::learn::comment(self.count, &self.examples)
    }
}

/// Reads the connection log and its rotated part (`.1`), oldest first.
pub fn read_log(path: &Path) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    let old = path.with_extension("log.1");
    for p in [old.as_path(), path] {
        match std::fs::read_to_string(p) {
            Ok(text) => out.extend(text.lines().filter_map(|l| serde_json::from_str::<Entry>(l).ok())),
            Err(e) if p == path => return Err(format!("{}: {e}", p.display())),
            Err(_) => {}
        }
    }
    Ok(out)
}

/// Nameservers from resolv.conf text: DNS to them is always allowed (the
/// lockout guard), so no rule is needed. Shared with the desktop window.
pub use sockowl_client::learn::resolvers;

/// Allow rules that cover the `new` connections of the log, one per
/// program, direction and protocol (and port, for at most MAX_PORTS
/// ports). Connections that `rules` already allows are left out, also
/// with the default action. Connections without an exe cannot have a rule.
/// The grouping is `sockowl_client::learn::suggest`, which the desktop
/// window uses with its own rule match on wire types.
pub fn suggest(log: &[Entry], rules: &Rules, resolvers: &HashSet<IpAddr>) -> Vec<Suggestion> {
    use sockowl_proto::local::Dir as WireDir;
    let mut strict = rules.clone();
    strict.default = Action::Deny;
    let conns: Vec<_> = log
        .iter()
        .filter_map(|e| sockowl_client::learn::conn(&e.event, &e.dir, &e.proto, e.remote, e.port, &e.host, &e.exe))
        .collect();
    let allowed = |c: &sockowl_client::learn::Conn| {
        let dir = match c.dir {
            Some(WireDir::Out) => Dir::Out,
            Some(WireDir::In) => Dir::In,
            None => return false,
        };
        // Already allowed by a rule (not by the default): nothing to learn.
        let remote = std::net::SocketAddr::new(c.remote, c.port);
        strict.first_match(c.proto, remote, &c.exe, dir).is_some_and(|r| r.action == Action::Allow)
    };
    sockowl_client::learn::suggest(&conns, allowed, resolvers)
        .into_iter()
        .map(|s| Suggestion { m: s.m.into(), count: s.count, examples: s.examples, picked: s.picked })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(exe: &str, dir: &str, proto: &str, remote: &str, port: u16, host: &str) -> Entry {
        Entry {
            time: "2026-11-25T10:00:00Z".into(),
            event: "new".into(),
            dir: dir.into(),
            proto: proto.into(),
            remote: remote.parse().unwrap(),
            port,
            host: host.into(),
            pid: 1,
            comm: "x".into(),
            exe: exe.into(),
            ppid: 0,
            parent: String::new(),
            bytes: [0, 0],
        }
    }

    #[test]
    fn groups_by_program_and_port_and_skips_what_is_allowed() {
        let log = vec![
            e("/usr/bin/curl", "out", "tcp", "93.184.215.14", 443, "example.com"),
            e("/usr/bin/curl", "out", "tcp", "1.1.1.1", 443, ""),
            e("/usr/bin/curl", "out", "tcp", "1.1.1.1", 80, ""),
            e("/usr/bin/curl", "out", "udp", "100.95.0.251", 53, ""),
            // Many ports: one rule without a port.
            e("/usr/bin/torrent", "out", "udp", "5.5.5.1", 6881, ""),
            e("/usr/bin/torrent", "out", "udp", "5.5.5.2", 6882, ""),
            e("/usr/bin/torrent", "out", "udp", "5.5.5.3", 6883, ""),
            e("/usr/bin/torrent", "out", "udp", "5.5.5.4", 6884, ""),
            e("/usr/sbin/sshd", "in", "tcp", "10.0.0.9", 51234, ""),
            e("/usr/bin/app", "in", "udp", "100.95.0.251", 53, ""),
            e("/usr/bin/app", "in", "tcp", "1.2.3.4", 443, "api.example.com"),
            // A STUN reply: the program connected out to that address first.
            e("/usr/bin/call", "out", "udp", "74.125.1.1", 19302, ""),
            e("/usr/bin/call", "in", "udp", "74.125.1.1", 19302, ""),
            e("", "out", "tcp", "8.8.8.8", 443, ""),
            e("/usr/bin/ok", "out", "tcp", "8.8.8.8", 443, ""),
            Entry { event: "denied".into(), ..e("/usr/bin/x", "out", "tcp", "8.8.8.8", 443, "") },
        ];
        let mut rules = Rules::default();
        rules.insert(0, Action::Allow, Match { exe: Some("/usr/bin/ok".into()), ..Match::default() }, "").unwrap();
        let resolvers = resolvers("# x\nnameserver 100.95.0.251\nnameserver fe80::1%eth0\n");
        let got: Vec<(String, String)> =
            suggest(&log, &rules, &resolvers).iter().map(|s| (format!("{}", s.m), s.comment())).collect();
        assert_eq!(
            got,
            vec![
                ("out exe /usr/bin/call udp port 19302".into(), "learned: 1 destination, e.g. 74.125.1.1".into()),
                ("out exe /usr/bin/curl tcp port 80".into(), "learned: 1 destination, e.g. 1.1.1.1".into()),
                ("out exe /usr/bin/curl tcp port 443".into(), "learned: 2 destinations, e.g. 1.1.1.1, example.com".into()),
                ("out exe /usr/bin/torrent udp".into(), "learned: 4 destinations, e.g. 5.5.5.1, 5.5.5.2, 5.5.5.3".into()),
                ("in exe /usr/sbin/sshd tcp".into(), "learned: 1 destination, e.g. 10.0.0.9".into()),
            ]
        );
    }

    /// The grouping as it was before U12 moved it to `sockowl_client::learn`
    /// (a frozen copy, the oracle of the next test).
    fn old_suggest(log: &[Entry], rules: &Rules, resolvers: &HashSet<IpAddr>) -> Vec<Suggestion> {
        use std::collections::{BTreeMap, BTreeSet};
        type Dests = BTreeMap<u16, BTreeSet<(IpAddr, String)>>;
        let mut groups: BTreeMap<(String, Dir, u8), Dests> = BTreeMap::new();
        let mut strict = rules.clone();
        strict.default = Action::Deny;
        let outbound: HashSet<(&str, IpAddr)> =
            log.iter().filter(|e| e.event == "new" && e.dir == "out").map(|e| (e.exe.as_str(), e.remote)).collect();
        for e in log.iter().filter(|e| e.event == "new" && !e.exe.is_empty()) {
            let dir = match e.dir.as_str() {
                "out" => Dir::Out,
                "in" => Dir::In,
                _ => continue,
            };
            let proto = match e.proto.as_str() {
                "tcp" => sockowl_common::IPPROTO_TCP,
                "udp" => sockowl_common::IPPROTO_UDP,
                _ => continue,
            };
            if e.remote.is_loopback() || (dir == Dir::Out && e.port == 53 && resolvers.contains(&e.remote)) {
                continue;
            }
            if dir == Dir::In && (e.port < 1024 || outbound.contains(&(e.exe.as_str(), e.remote))) {
                continue;
            }
            let remote = std::net::SocketAddr::new(e.remote, e.port);
            if strict.first_match(proto, remote, &e.exe, dir).is_some_and(|r| r.action == Action::Allow) {
                continue;
            }
            let port = if dir == Dir::Out { e.port } else { 0 };
            groups.entry((e.exe.clone(), dir, proto)).or_default().entry(port).or_default().insert((e.remote, e.host.clone()));
        }
        let mut out = Vec::new();
        for ((exe, dir, proto), ports) in groups {
            let base = Match { exe: Some(exe), dir: Some(dir), proto: Some(proto), ..Match::default() };
            let make = |m: Match, dests: Vec<&(IpAddr, String)>| {
                let mut examples: Vec<String> = Vec::new();
                for (ip, host) in &dests {
                    let label = if host.is_empty() { ip.to_string() } else { host.clone() };
                    if !examples.contains(&label) && examples.len() < 3 {
                        examples.push(label);
                    }
                }
                Suggestion { m, count: dests.len(), examples, picked: true }
            };
            if dir == Dir::Out && ports.len() <= 3 {
                for (port, dests) in &ports {
                    let m = Match { ports: Some((*port, *port)), ..base.clone() };
                    out.push(make(m, dests.iter().collect()));
                }
            } else {
                out.push(make(base, ports.values().flatten().collect()));
            }
        }
        out
    }

    /// Edge cases with fixed expected suggestions: an IPv4-mapped address
    /// under an IPv4 net rule, a path shown with `?` under its rule, a line
    /// without direction, another protocol, DNS to a resolver and to
    /// another server, inbound lines that are no clients, three and four
    /// ports.
    #[test]
    fn edge_cases_give_fixed_suggestions() {
        let log = vec![
            e("/usr/bin/a", "out", "tcp", "::ffff:10.0.0.7", 443, ""),
            e("/usr/bin/a", "out", "tcp", "11.0.0.1", 443, ""),
            e("/usr/bin/z?w", "out", "udp", "1.1.1.1", 5353, ""),
            e("/usr/bin/b", "", "tcp", "1.1.1.1", 443, ""),
            e("/usr/bin/b", "out", "ip", "1.1.1.1", 0, ""),
            e("/usr/bin/b", "out", "udp", "100.95.0.251", 53, ""),
            e("/usr/bin/b", "out", "udp", "9.9.9.9", 53, "dns.quad9.net"),
            e("/usr/bin/b", "in", "tcp", "1.2.3.4", 443, ""),
            e("/usr/bin/b", "in", "tcp", "1.2.3.4", 40000, ""),
            // From a client port below 1024, and a reply from a server the
            // program connected out to: no inbound rule.
            e("/usr/bin/b", "in", "tcp", "5.5.5.5", 1023, ""),
            e("/usr/bin/b", "in", "udp", "9.9.9.9", 40000, ""),
            // Three ports: a rule per port; four: one rule for any port.
            e("/usr/bin/three", "out", "tcp", "1.1.1.1", 1, ""),
            e("/usr/bin/three", "out", "tcp", "1.1.1.2", 2, ""),
            e("/usr/bin/three", "out", "tcp", "1.1.1.3", 3, ""),
            e("/usr/bin/four", "out", "udp", "1.1.1.1", 1, ""),
            e("/usr/bin/four", "out", "udp", "1.1.1.2", 2, ""),
            e("/usr/bin/four", "out", "udp", "1.1.1.3", 3, ""),
            e("/usr/bin/four", "out", "udp", "1.1.1.4", 4, ""),
        ];
        let mut rules = Rules::default();
        let a = Match { exe: Some("/usr/bin/a".into()), net: Some(("10.0.0.0".parse().unwrap(), 8)), ..Match::default() };
        rules.insert(0, Action::Allow, a, "").unwrap();
        rules.insert(1, Action::Allow, Match { exe: Some("/usr/bin/z\u{200b}w".into()), ..Match::default() }, "").unwrap();
        let got: Vec<(String, String)> =
            suggest(&log, &rules, &resolvers("nameserver 100.95.0.251\n")).iter().map(|s| (s.m.to_string(), s.comment())).collect();
        assert_eq!(
            got,
            vec![
                ("out exe /usr/bin/a tcp port 443".into(), "learned: 1 destination, e.g. 11.0.0.1".into()),
                ("out exe /usr/bin/b udp port 53".into(), "learned: 1 destination, e.g. dns.quad9.net".into()),
                ("in exe /usr/bin/b tcp".into(), "learned: 1 destination, e.g. 1.2.3.4".into()),
                ("out exe /usr/bin/four udp".into(), "learned: 4 destinations, e.g. 1.1.1.1, 1.1.1.2, 1.1.1.3".into()),
                ("out exe /usr/bin/three tcp port 1".into(), "learned: 1 destination, e.g. 1.1.1.1".into()),
                ("out exe /usr/bin/three tcp port 2".into(), "learned: 1 destination, e.g. 1.1.1.2".into()),
                ("out exe /usr/bin/three tcp port 3".into(), "learned: 1 destination, e.g. 1.1.1.3".into()),
            ]
        );
    }

    /// The comment stays within the daemon's limit with long hostnames.
    #[test]
    fn comments_fit_the_daemon_limit() {
        assert_eq!(sockowl_client::learn::MAX_COMMENT, crate::rules::MAX_COMMENT);
        let long = |c: char| format!("{}.example", c.to_string().repeat(200));
        let s = Suggestion { m: Match::default(), count: 3, examples: vec![long('a'), long('b'), long('c')], picked: true };
        let c = s.comment();
        assert!(c.len() <= crate::rules::MAX_COMMENT, "{}", c.len());
        assert!(crate::rules::check_comment(&c).is_ok());
        assert_eq!(c, format!("learned: 3 destinations, e.g. {}", long('a')));
        let short = Suggestion { examples: vec!["a.com".into(), "b.com".into()], ..s };
        assert_eq!(short.comment(), "learned: 3 destinations, e.g. a.com, b.com");
    }

    /// The desktop window's suggestions (`sockowl_client::learn`, its rule
    /// match on the wire rules of the snapshot) equal these for the same log
    /// and rules, and these equal the grouping before U12; the window's
    /// file reader keeps the same lines.
    #[test]
    fn window_suggestions_equal_the_terminal_ui() {
        use sockowl_client::learn as window;
        let exes = ["/usr/bin/curl", "/usr/bin/z\u{200b}w", "/usr/bin/z?w", "/usr/sbin/sshd", ""];
        let remotes = ["1.1.1.1", "10.0.0.9", "::ffff:10.0.0.7", "2001:db8::5", "127.0.0.1", "100.95.0.251"];
        let ports = [53u16, 80, 443, 1023, 5353, 6881, 6882, 51234];
        let mut log = Vec::new();
        let mut n = 0usize;
        for exe in exes {
            for remote in remotes {
                for port in ports {
                    for (dir, proto) in [("out", "tcp"), ("out", "udp"), ("in", "tcp"), ("in", "udp"), ("", "tcp"), ("out", "ip")] {
                        n += 1;
                        // A thinned, varied log: hosts for some lines.
                        if n % 3 == 0 {
                            continue;
                        }
                        let host = if n % 5 == 0 { "example.com" } else { "" };
                        log.push(e(exe, dir, proto, remote, port, host));
                    }
                }
            }
        }
        log.push(Entry { event: "denied".into(), ..e("/usr/bin/x", "out", "tcp", "8.8.8.8", 443, "") });
        let m = |exe: Option<&str>, net: Option<(&str, u8)>, proto: Option<u8>, ports: Option<(u16, u16)>, dir: Option<Dir>| Match {
            exe: exe.map(Into::into),
            net: net.map(|(a, l)| (a.parse().unwrap(), l)),
            proto,
            ports,
            dir,
        };
        let tcp = Some(sockowl_common::IPPROTO_TCP);
        let sets: Vec<Vec<(Action, Match)>> = vec![
            vec![],
            vec![(Action::Allow, m(Some("/usr/bin/curl"), None, None, None, None))],
            vec![
                (Action::Deny, m(Some("/usr/bin/curl"), None, tcp, Some((443, 443)), None)),
                (Action::Allow, m(Some("/usr/bin/curl"), Some(("10.0.0.0", 8)), None, None, None)),
                (Action::Allow, m(None, None, None, Some((5000, 7000)), Some(Dir::Out))),
            ],
            vec![
                (Action::Allow, m(Some("/usr/bin/z\u{200b}w"), None, None, None, Some(Dir::In))),
                (Action::Allow, m(None, Some(("2001:db8::", 32)), None, None, None)),
                (Action::Allow, m(Some("/usr/sbin/sshd"), None, tcp, None, Some(Dir::In))),
            ],
        ];
        let resolvers = resolvers("nameserver 100.95.0.251\n");
        let mut compared = 0;
        for set in sets {
            let mut rules = Rules::default();
            for (i, (action, m)) in set.into_iter().enumerate() {
                rules.insert(i, action, m, "").unwrap();
            }
            let wire = sockowl_proto::local::Rules::from(&rules);
            let matcher = window::Matcher::new(&wire);
            let conns: Vec<_> =
                log.iter().filter_map(|e| window::conn(&e.event, &e.dir, &e.proto, e.remote, e.port, &e.host, &e.exe)).collect();
            // The rule match itself, line by line.
            for c in &conns {
                let Some(dir) = c.dir.as_ref().map(|d| match d {
                    sockowl_proto::local::Dir::Out => Dir::Out,
                    sockowl_proto::local::Dir::In => Dir::In,
                }) else {
                    continue;
                };
                let tui = rules
                    .first_match(c.proto, std::net::SocketAddr::new(c.remote, c.port), &c.exe, dir)
                    .is_some_and(|r| r.action == Action::Allow);
                assert_eq!(matcher.allows(c), tui, "{c:?}");
            }
            let key = |m: String, count: usize, examples: &[String]| (m, count, examples.to_vec());
            // The terminal UI against its grouping before U12 (a frozen
            // copy, independent of the shared code).
            let tui: Vec<_> = suggest(&log, &rules, &resolvers).iter().map(|s| key(s.m.to_string(), s.count, &s.examples)).collect();
            let old: Vec<_> =
                old_suggest(&log, &rules, &resolvers).iter().map(|s| key(s.m.to_string(), s.count, &s.examples)).collect();
            assert!(!tui.is_empty());
            assert_eq!(tui, old);
            // The window with its own rule match on the wire rules.
            let win: Vec<_> = window::suggest(&conns, |c| matcher.allows(c), &resolvers)
                .iter()
                .map(|s| key(sockowl_client::rules::match_label(&s.m), s.count, &s.examples))
                .collect();
            assert_eq!(win, tui);
            compared += tui.len();
        }
        assert!(compared > 20, "{compared}");
        // The file: the same lines parse, the same new connections come out.
        let _lock = crate::test_fs_lock();
        let dir = std::env::temp_dir().join(format!("sockowl-learn-window-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut text: String = log.iter().map(|e| serde_json::to_string(e).unwrap() + "\n").collect();
        text.push_str("broken\n{\"event\":\"new\"}\n{}\n");
        text.push_str(&serde_json::to_string(&e("/usr/bin/a", "out", "tcp", "1.1.1.1", 1, "")).unwrap().replace("\"port\":1", "\"port\":70000"));
        text.push('\n');
        std::fs::write(dir.join("connections.log"), text).unwrap();
        let path = dir.join("connections.log");
        let tui: Vec<_> = read_log(&path)
            .unwrap()
            .iter()
            .filter_map(|e| window::conn(&e.event, &e.dir, &e.proto, e.remote, e.port, &e.host, &e.exe))
            .collect();
        assert_eq!(window::read_log(&path).unwrap(), tui);
        assert_eq!(tui.len(), log.len() - 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_the_log_and_its_rotated_part() {
        let _lock = crate::test_fs_lock();
        let dir = std::env::temp_dir().join(format!("sockowl-learn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let line = |port: u16| serde_json::to_string(&e("/usr/bin/curl", "out", "tcp", "1.1.1.1", port, "")).unwrap();
        std::fs::write(dir.join("connections.log.1"), format!("{}\n", line(1))).unwrap();
        std::fs::write(dir.join("connections.log"), format!("{}\nbroken\n{}\n", line(2), line(3))).unwrap();
        let got: Vec<u16> = read_log(&dir.join("connections.log")).unwrap().iter().map(|e| e.port).collect();
        assert_eq!(got, vec![1, 2, 3]);
        assert!(read_log(&dir.join("missing.log")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
