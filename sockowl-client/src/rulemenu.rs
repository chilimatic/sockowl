//! The rule menu of a connection (`a` in the terminal UI) and the host
//! block of its name (`H`), on wire types.
//!
//! The reference is `sockowl/src/rulemenu.rs`, `RuleMenu::on_key` in
//! `sockowl/src/app.rs` and `rule_menu`, `BlockHostOfRow` and `AddRules`
//! in `sockowl/src/client.rs`. Rules match addresses, not names: the rules
//! for a hostname cover the addresses a trusted resolver gave for it now,
//! and the address of the selected connection. Nothing here knows Slint.

use std::net::{IpAddr, SocketAddr};

use sockowl_proto::{
    RawStr,
    local::{
        Action, Match, Place, RuleSource, RuleTime,
        current::{Request, Snapshot},
    },
};

use crate::conns::{self, Row};

/// Rules for one hostname at most. More addresses are left out.
pub const MAX_ADDRS: usize = 16;

/// The remote side of a menu: a hostname or an address, with the
/// addresses the rules match.
#[derive(Clone, Debug, PartialEq)]
pub struct Remote {
    /// Hostname, `*.domain` or the address; the `shown()` form.
    pub label: String,
    pub addrs: Vec<IpAddr>,
    /// Protocol and port of one connection.
    pub port: Option<(u8, u16)>,
}

impl Remote {
    pub fn addr(ip: IpAddr) -> Self {
        Remote {
            label: ip.to_string(),
            addrs: vec![ip],
            port: None,
        }
    }

    /// A hostname or `*.domain` with the addresses a trusted resolver gave
    /// for it. `known` (the selected connection) comes first, so the limit
    /// of [`MAX_ADDRS`] never leaves it out.
    pub fn host(s: &Snapshot, pattern: &str, known: Option<IpAddr>) -> Self {
        let mut addrs = host_addrs(s, pattern);
        if let Some(ip) = known {
            addrs.retain(|a| *a != ip);
            addrs.insert(0, ip);
        }
        Remote {
            label: pattern.to_string(),
            addrs,
            port: None,
        }
    }

    fn is_name(&self) -> bool {
        self.label.parse::<IpAddr>().is_err()
    }

    /// The label with the addresses the rules match, for a hostname.
    fn what(&self, shown: usize) -> String {
        if !self.is_name() {
            return self.label.clone();
        }
        const LISTED: usize = 3;
        let list: Vec<String> = self
            .addrs
            .iter()
            .take(shown.min(LISTED))
            .map(|a| a.to_string())
            .collect();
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

/// An IPv4-mapped IPv6 address as IPv4, as `procmap::normalize`.
fn normalize(a: SocketAddr) -> IpAddr {
    match a.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        ip => ip,
    }
}

/// The remote addresses of the flows whose trusted name (from a resolver
/// of this host) matches `pattern` (`name` or `*.domain`), sorted. A name
/// from a ClientHello or from a program's own DNS server does not count.
pub fn host_addrs(s: &Snapshot, pattern: &str) -> Vec<IpAddr> {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let matches = |h: &str| {
        let h = h.trim_end_matches('.').to_ascii_lowercase();
        match pattern.strip_prefix("*.") {
            Some(d) => h == d || h.ends_with(&format!(".{d}")),
            None => h == pattern,
        }
    };
    let mut out: Vec<IpAddr> = s
        .collector
        .flows
        .iter()
        .filter(|f| f.trusted_host.as_ref().is_some_and(|h| matches(&h.shown())))
        .map(|f| normalize(f.remote))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn proto_name(p: u8) -> String {
    match p {
        6 => "tcp".into(),
        17 => "udp".into(),
        p => format!("proto {p}"),
    }
}

/// One line of the menu: the rules that Allow or Deny adds.
#[derive(Clone, Debug, PartialEq)]
pub struct Scope {
    /// The `shown()` form; the screen gets `display()` of it.
    pub label: String,
    /// Each match with its comment; text in the `shown()` form.
    pub rules: Vec<(Match, String)>,
    /// The hostname, for "all programs to" a name: Deny with time always
    /// blocks the name (follows DNS) instead of adding address rules.
    pub host: Option<String>,
}

/// The rule menu: rules for one connection.
#[derive(Clone, Debug, PartialEq)]
pub struct Menu {
    pub title: String,
    pub scopes: Vec<Scope>,
    pub time: RuleTime,
}

fn rule_match(net: Option<IpAddr>, exe: Option<&RawStr>, port: Option<(u8, u16)>) -> Match {
    Match {
        net: net.map(|ip| (ip, if ip.is_ipv4() { 32 } else { 128 })),
        proto: port.map(|p| p.0),
        ports: port.map(|p| (p.1, p.1)),
        exe: exe.cloned(),
        dir: None,
    }
}

/// The menu for a program and a remote side. `exe` is the `shown()` form
/// of its path for the labels (empty when unknown), `path` the exact path
/// the rules name ([`crate::procs::exe_path`]). Without `path`, or when
/// `path` does not show as `exe`, the menu has no program lines, only
/// "all programs". Err: nothing a rule can
/// match.
pub fn menu(
    title: &str,
    exe: &str,
    path: Option<&RawStr>,
    remote: Option<&Remote>,
) -> Result<Menu, String> {
    // The path only when it shows as the label: the label is from the
    // drawn row, the path may be from a newer snapshot (a reused pid).
    let exe = path
        .filter(|p| !exe.is_empty() && p.shown() == exe)
        .map(|p| (exe.to_string(), p));
    let mut scopes = Vec::new();
    if let Some(r) = remote {
        let addrs: Vec<IpAddr> = r.addrs.iter().copied().take(MAX_ADDRS).collect();
        let what = r.what(addrs.len());
        // The label is the shown() form already: no control characters.
        let comment = if r.is_name() {
            r.label.clone()
        } else {
            String::new()
        };
        let rules = |exe: Option<&RawStr>, port: Option<(u8, u16)>| {
            addrs
                .iter()
                .map(|ip| (rule_match(Some(*ip), exe, port), comment.clone()))
                .collect::<Vec<_>>()
        };
        if let Some((e, p)) = &exe {
            scopes.push(Scope {
                label: format!("{e} to {what}"),
                rules: rules(Some(p), None),
                host: None,
            });
            if let Some((proto, port)) = r.port.filter(|p| p.1 != 0 && matches!(p.0, 6 | 17)) {
                scopes.push(Scope {
                    label: format!("{e} to {what}, {} port {port}", proto_name(proto)),
                    rules: rules(Some(p), r.port),
                    host: None,
                });
            }
        }
        let host = r.is_name().then(|| comment.clone());
        let label = match &host {
            Some(_) => format!("all programs to {what}; Deny always: host block"),
            None => format!("all programs to {what}"),
        };
        scopes.push(Scope {
            label,
            rules: rules(None, None),
            host,
        });
    }
    if let Some((e, p)) = &exe {
        scopes.push(Scope {
            label: format!("{e} to anywhere"),
            rules: vec![(rule_match(None, Some(p), None), String::new())],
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
    Ok(Menu {
        title: title.to_string(),
        scopes,
        time: RuleTime::Always,
    })
}

/// The menu for a row of the Connections table, as `rule_menu` of the
/// terminal UI for its Connections tab.
pub fn for_connection(row: &Row, s: &Snapshot) -> Result<Menu, String> {
    let ip = conns::remote_ip(&row.key);
    let mut remote = match &row.host {
        Some(h) => Remote::host(s, h, Some(ip)),
        None => Remote::addr(ip),
    };
    // Inbound: the remote port is the client's, a new one each time.
    if !row.inbound {
        remote.port = Some((row.key.proto, row.key.remote_port));
    }
    let path = row
        .pid
        .parse()
        .ok()
        .and_then(|pid| crate::procs::exe_path(s, pid));
    menu(
        &format!("{} to {}", row.process, remote.label),
        &row.exe,
        path,
        Some(&remote),
    )
}

/// The next time of the menu: always, 1 hour, 1 day, until sockowld
/// stops.
pub fn next_time(t: &RuleTime) -> RuleTime {
    match t {
        RuleTime::Always => RuleTime::Hour,
        RuleTime::Hour => RuleTime::Day,
        RuleTime::Day => RuleTime::Session,
        RuleTime::Session => RuleTime::Always,
    }
}

pub fn time_label(t: &RuleTime) -> &'static str {
    match t {
        RuleTime::Always => "always",
        RuleTime::Hour => "1 hour",
        RuleTime::Day => "1 day",
        RuleTime::Session => "until sockowld stops",
    }
}

impl Menu {
    /// The request of Allow (`allow`) or Deny on line `sel`, as `a` and
    /// `d` of the terminal UI's menu: `AddRules` on top, from the user,
    /// or a host block for Deny always on "all programs to" a name.
    pub fn request(&self, sel: usize, allow: bool) -> Result<Request, String> {
        let scope = self.scopes.get(sel).ok_or("no line of the menu selected")?;
        if !allow
            && self.time == RuleTime::Always
            && let Some(h) = &scope.host
        {
            return Ok(Request::BlockHost {
                pattern: h.as_str().into(),
                comment: RawStr::default(),
            });
        }
        Ok(Request::AddRules {
            action: if allow { Action::Allow } else { Action::Deny },
            rules: scope
                .rules
                .iter()
                .map(|(m, c)| (m.clone(), RawStr::from(c.as_str())))
                .collect(),
            time: self.time.clone(),
            place: Place::Top,
            source: RuleSource::Local,
        })
    }
}

/// Block the hostname of a row (`H`). The pattern is the `shown()` form of
/// the name.
pub fn block_host(row: &Row) -> Result<Request, String> {
    match &row.host {
        Some(h) => Ok(Request::BlockHost {
            pattern: h.as_str().into(),
            comment: RawStr::default(),
        }),
        None => Err("no hostname known for this connection: block its address".into()),
    }
}

#[cfg(test)]
mod tests;
