//! The lines of the rule menu (`a`): which rules a connection, a process,
//! a host or a graph node can get. Rules match addresses, not names: the
//! rules for a hostname cover the addresses a trusted resolver gave for it
//! now, and the address of the selected connection.

use std::net::IpAddr;

use sockowl_common::{IPPROTO_TCP, IPPROTO_UDP};

use crate::{
    app::{RuleMenu, RuleScope},
    collector::Collector,
    rules::Match,
};

/// Rules for one hostname at most. More addresses are left out.
pub const MAX_ADDRS: usize = 16;

/// The remote side of a menu: a hostname or an address, with the
/// addresses the rules match.
#[derive(Clone, Debug, PartialEq)]
pub struct Remote {
    /// Hostname, `*.domain` or the address.
    pub label: String,
    pub addrs: Vec<IpAddr>,
    /// Protocol and port of one connection.
    pub port: Option<(u8, u16)>,
}

impl Remote {
    pub fn addr(ip: IpAddr) -> Self {
        Remote { label: ip.to_string(), addrs: vec![ip], port: None }
    }

    /// A hostname or `*.domain` with the addresses a trusted resolver gave
    /// for it. `known` (the selected connection) comes first, so the limit
    /// of MAX_ADDRS never leaves it out.
    pub fn host(c: &Collector, pattern: &str, known: Option<IpAddr>) -> Self {
        let mut addrs = host_addrs(c, pattern);
        if let Some(ip) = known {
            addrs.retain(|a| *a != ip);
            addrs.insert(0, ip);
        }
        Remote { label: pattern.to_string(), addrs, port: None }
    }

    fn is_name(&self) -> bool {
        self.label.parse::<IpAddr>().is_err()
    }

    /// The label with the addresses the rules match, for a hostname: the
    /// user sees what a line allows or denies.
    fn what(&self, shown: usize) -> String {
        if !self.is_name() {
            return self.label.clone();
        }
        const LISTED: usize = 3;
        let list: Vec<String> = self.addrs.iter().take(shown.min(LISTED)).map(|a| a.to_string()).collect();
        let mut s = format!("{} ({}", self.label, list.join(", "));
        if shown > LISTED {
            s.push_str(&format!(" +{} more", shown - LISTED));
        }
        if self.addrs.len() > shown {
            s.push_str(&format!(", {} left out", self.addrs.len() - shown));
        }
        s.push(')');
        s
    }
}

/// The remote addresses of the flows whose trusted name (from a resolver
/// of this host) matches `pattern` (`name` or `*.domain`), sorted. A name
/// from a ClientHello or from a program's own DNS server does not count:
/// any program could put a popular name on its own server.
pub fn host_addrs(c: &Collector, pattern: &str) -> Vec<IpAddr> {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let matches = |h: &str| {
        let h = h.trim_end_matches('.').to_ascii_lowercase();
        match pattern.strip_prefix("*.") {
            Some(d) => h == d || h.ends_with(&format!(".{d}")),
            None => h == pattern,
        }
    };
    let mut out: Vec<IpAddr> = c
        .flows
        .values()
        .filter(|f| f.trusted_host.as_deref().is_some_and(matches))
        .map(|f| crate::procmap::normalize(f.remote).ip())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn proto_name(p: u8) -> String {
    match p {
        IPPROTO_TCP => "tcp".into(),
        IPPROTO_UDP => "udp".into(),
        p => format!("proto {p}"),
    }
}

fn host_net(ip: IpAddr) -> Option<(IpAddr, u8)> {
    Some((ip, if ip.is_ipv4() { 32 } else { 128 }))
}

/// The menu for a program (`exe`, empty when unknown) and a remote side.
/// Err: nothing a rule can match.
/// `exe` is the shown path for the labels, `path` the exact path the
/// rules name (`Snapshot::exe_paths`): without it, or when it does not
/// show as `exe`, no line names the program.
pub fn menu(title: &str, exe: &str, path: Option<&str>, remote: Option<&Remote>) -> Result<RuleMenu, String> {
    // The path only when it shows as the label: the label is from the
    // drawn row, the path may be from a newer snapshot.
    let exe = path.filter(|p| !exe.is_empty() && crate::text::sanitize(p) == exe).map(|p| (exe.to_string(), p.to_string()));
    let mut scopes = Vec::new();
    if let Some(r) = remote {
        let addrs: Vec<IpAddr> = r.addrs.iter().copied().take(MAX_ADDRS).collect();
        let what = r.what(addrs.len());
        // Names come from the network: no control characters in comments.
        let comment = if r.is_name() { crate::text::sanitize(&r.label) } else { String::new() };
        let rules = |exe: Option<&String>, port: Option<(u8, u16)>| {
            addrs
                .iter()
                .map(|ip| {
                    let m = Match {
                        net: host_net(*ip),
                        exe: exe.cloned(),
                        proto: port.map(|p| p.0),
                        ports: port.map(|p| (p.1, p.1)),
                        ..Default::default()
                    };
                    (m, comment.clone())
                })
                .collect::<Vec<_>>()
        };
        if let Some((e, p)) = &exe {
            scopes.push(RuleScope { label: format!("{e} to {what}"), rules: rules(Some(p), None), host: None });
            if let Some((proto, port)) = r.port.filter(|p| p.1 != 0 && matches!(p.0, IPPROTO_TCP | IPPROTO_UDP)) {
                scopes.push(RuleScope {
                    label: format!("{e} to {what}, {} port {port}", proto_name(proto)),
                    rules: rules(Some(p), r.port),
                    host: None,
                });
            }
        }
        // Deny (always) to a name is a host block: it follows DNS and takes
        // no rule slots. Allow and timed deny need address rules.
        let host = r.is_name().then(|| comment.clone());
        let label = match &host {
            Some(_) => format!("all programs to {what}; d always: host block"),
            None => format!("all programs to {what}"),
        };
        scopes.push(RuleScope { label, rules: rules(None, None), host });
    }
    if let Some((e, p)) = &exe {
        scopes.push(RuleScope {
            label: format!("{e} to anywhere"),
            rules: vec![(Match { exe: Some(p.clone()), ..Default::default() }, String::new())],
            host: None,
        });
    }
    if scopes.iter().all(|s| s.rules.is_empty()) {
        return Err(match remote {
            Some(r) => format!("no address from the system resolver for {}", r.label),
            None => "exe unknown: no rule possible".into(),
        });
    }
    scopes.retain(|s| !s.rules.is_empty());
    Ok(RuleMenu { title: title.to_string(), scopes, ..RuleMenu::default() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn connection_with_host_gets_program_port_and_all_program_lines() {
        let r = Remote { label: "github.com".into(), addrs: vec![ip("140.82.121.3"), ip("140.82.121.4")], port: Some((IPPROTO_TCP, 443)) };
        let m = menu("curl", "/usr/bin/curl", Some("/usr/bin/curl"), Some(&r)).unwrap();
        let labels: Vec<&str> = m.scopes.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "/usr/bin/curl to github.com (140.82.121.3, 140.82.121.4)",
                "/usr/bin/curl to github.com (140.82.121.3, 140.82.121.4), tcp port 443",
                "all programs to github.com (140.82.121.3, 140.82.121.4); d always: host block",
                "/usr/bin/curl to anywhere",
            ]
        );
        let (m0, c0) = &m.scopes[0].rules[1];
        assert_eq!((m0.net, m0.exe.as_deref(), m0.ports, c0.as_str()), (Some((ip("140.82.121.4"), 32)), Some("/usr/bin/curl"), None, "github.com"));
        let (m1, _) = &m.scopes[1].rules[0];
        assert_eq!((m1.proto, m1.ports), (Some(IPPROTO_TCP), Some((443, 443))));
        assert!(m.scopes[2].rules.iter().all(|(m, _)| m.exe.is_none()));
        assert_eq!(m.scopes[3].rules.len(), 1);
    }

    #[test]
    fn port_line_only_for_tcp_and_udp() {
        let r = Remote { label: "10.0.0.1".into(), addrs: vec![ip("10.0.0.1")], port: Some((1, 8)) };
        let m = menu("x", "/usr/bin/ping", Some("/usr/bin/ping"), Some(&r)).unwrap();
        assert!(m.scopes.iter().all(|s| !s.label.contains("port")), "{:?}", m.scopes);
    }

    #[test]
    fn address_without_exe_gets_one_line_and_no_comment() {
        let r = Remote::addr(ip("2001:db8::1"));
        let m = menu("2001:db8::1", "", None, Some(&r)).unwrap();
        assert_eq!(m.scopes.len(), 1);
        assert_eq!(m.scopes[0].label, "all programs to 2001:db8::1");
        assert_eq!(m.scopes[0].rules, vec![(Match { net: Some((ip("2001:db8::1"), 128)), ..Default::default() }, String::new())]);
    }

    #[test]
    fn many_addresses_are_capped_and_nothing_known_is_an_error() {
        let addrs: Vec<IpAddr> = (0..20).map(|i| ip(&format!("10.0.0.{i}"))).collect();
        let r = Remote { label: "*.example.com".into(), addrs, port: None };
        let m = menu("x", "", None, Some(&r)).unwrap();
        assert_eq!(m.scopes[0].label, "all programs to *.example.com (10.0.0.0, 10.0.0.1, 10.0.0.2 +13 more, 4 left out); d always: host block");
        assert_eq!(m.scopes[0].rules.len(), MAX_ADDRS);
        let empty = Remote { label: "gone.example".into(), addrs: vec![], port: None };
        assert_eq!(menu("x", "", None, Some(&empty)).unwrap_err(), "no address from the system resolver for gone.example");
        assert_eq!(menu("x", "", None, None).unwrap_err(), "exe unknown: no rule possible");
        // An exe with a host that has no address: only "to anywhere".
        let m = menu("x", "/usr/bin/a", Some("/usr/bin/a"), Some(&empty)).unwrap();
        assert_eq!(m.scopes.len(), 1);
        // A path that does not show as the label (a newer snapshot): no
        // program line. One that does: the rules name the path.
        assert_eq!(menu("x", "/usr/bin/a", Some("/usr/bin/b"), None).unwrap_err(), "exe unknown: no rule possible");
        let m = menu("x", "/usr/bin/a?b", Some("/usr/bin/a\u{200b}b"), None).unwrap();
        assert_eq!(m.scopes[0].rules[0].0.exe.as_deref(), Some("/usr/bin/a\u{200b}b"));
    }

    fn flow(c: &mut Collector, remote: [u8; 4], host: &str, trusted: Option<&str>) {
        use sockowl_common::{FlowKey, FlowStats};
        let mut k = FlowKey { family: 4, proto: 6, local_port: 40000, remote_port: 443, ifindex: 2, ..Default::default() };
        k.remote_addr[..4].copy_from_slice(&remote);
        // An ingest keeps only the flows it gets: build each one apart.
        let mut one = Collector::new(1);
        one.ingest([(k, FlowStats { rx_bytes: 1, ..Default::default() })], 1.0);
        let mut f = one.flows.remove(&k).unwrap();
        f.host = Some(host.into());
        f.trusted_host = trusted.map(str::to_string);
        c.flows.insert(k, f);
    }

    #[test]
    fn host_takes_resolver_addresses_and_the_selected_one_first() {
        let mut c = Collector::new(1);
        flow(&mut c, [140, 82, 121, 3], "github.com", Some("github.com"));
        // A ClientHello or a program's own DNS server named this one.
        flow(&mut c, [6, 6, 6, 6], "github.com", None);
        flow(&mut c, [140, 82, 121, 4], "api.github.com", Some("api.github.com"));
        assert_eq!(Remote::host(&c, "github.com", None).addrs, vec![ip("140.82.121.3")]);
        assert_eq!(Remote::host(&c, "*.github.com", None).addrs, vec![ip("140.82.121.3"), ip("140.82.121.4")]);
        // The selected connection is in its own rule, first, even when it
        // sorts after the others or has no trusted name.
        let r = Remote::host(&c, "*.github.com", Some(ip("140.82.121.4")));
        assert_eq!(r.addrs, vec![ip("140.82.121.4"), ip("140.82.121.3")]);
        let r = Remote::host(&c, "github.com", Some(ip("6.6.6.6")));
        assert_eq!(r.addrs, vec![ip("6.6.6.6"), ip("140.82.121.3")]);
        for i in 0..20 {
            flow(&mut c, [10, 0, 0, i], "x", Some("cdn.example"));
        }
        let r = Remote::host(&c, "cdn.example", Some(ip("10.0.0.19")));
        let m = menu("x", "", None, Some(&r)).unwrap();
        assert!(m.scopes[0].rules.iter().any(|(m, _)| m.net == Some((ip("10.0.0.19"), 32))), "selected address kept under the cap");
    }
}
