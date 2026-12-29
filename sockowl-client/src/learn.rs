//! Learning mode: allow rules suggested from the connection log, and the
//! dialog that picks them and sends `AddRules` with source `Learn` at the
//! end of the table (`Bottom`).
//!
//! [`suggest`] is the grouping of both UIs: the terminal UI's
//! `learn::suggest` (`sockowl/src/learn.rs`) calls it with its own rule
//! match (`Rules::first_match`), the window with [`Matcher`] on the wire
//! `Rules`, which uses the kernel's `rule_matches` as `first_match` does.
//! `learn::tests::window_suggestions_equal_the_terminal_ui` in `sockowl`
//! checks that both give the same suggestions for the same log and rules.
//! Nothing here knows Slint.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io::Read as _,
    net::IpAddr,
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
    time::{Duration, Instant},
};

use sockowl_common::{
    ACTION_ALLOW, ACTION_DENY, DIR_IN, DIR_OUT, IPPROTO_TCP, IPPROTO_UDP, RULE_DIR, RULE_EXE,
    RULE_NET, RULE_PORT, RULE_PROTO, RuleEntry, rule_matches,
};
use sockowl_proto::{
    RawStr,
    local::{
        Action, Dir, LogKind, Match, Place, RuleSource, RuleTime, Rules,
        current::{LogEvent, Request},
    },
    rawstr,
};

use crate::asks::ARM_DELAY;

/// More ports than this for one program and protocol: one rule without a
/// port.
pub const MAX_PORTS: usize = 3;
/// Destinations named in a suggestion's comment.
const EXAMPLES: usize = 3;
/// The connection log `sockowld` writes (`connlog::DEFAULT_PATH`).
pub const DEFAULT_LOG: &str = "/var/log/sockowl/connections.log";
/// sockowld moves the log to `.1` at 10 MiB (`connlog::MAX_BYTES`); a
/// larger file is not read.
pub const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;
/// The resolver configuration: DNS to its nameservers needs no rule.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";
const MAX_RESOLV_BYTES: u64 = 64 * 1024;

/// One new connection of the log, as learning needs it.
#[derive(Clone, Debug, PartialEq)]
pub struct Conn {
    /// None: the log did not know who opened it.
    pub dir: Option<Dir>,
    /// 6 TCP, 17 UDP, 0 another protocol.
    pub proto: u8,
    pub remote: IpAddr,
    pub port: u16,
    /// Hostname of the remote address, empty if unknown.
    pub host: String,
    /// Empty if unknown.
    pub exe: String,
}

/// A line of the log as the terminal UI reads it: `event`, `dir` and
/// `proto` as text ("new", "out", "tcp"). None for lines other than "new".
pub fn conn(
    event: &str,
    dir: &str,
    proto: &str,
    remote: IpAddr,
    port: u16,
    host: &str,
    exe: &str,
) -> Option<Conn> {
    (event == "new").then(|| Conn {
        dir: match dir {
            "out" => Some(Dir::Out),
            "in" => Some(Dir::In),
            _ => None,
        },
        proto: match proto {
            "tcp" => IPPROTO_TCP,
            "udp" => IPPROTO_UDP,
            _ => 0,
        },
        remote,
        port,
        host: host.into(),
        exe: exe.into(),
    })
}

/// A line of the log file, with the fields and types of `connlog::Entry`
/// of the terminal UI, so that exactly the same lines parse.
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct FileLine {
    time: String,
    event: String,
    dir: String,
    proto: String,
    remote: IpAddr,
    port: u16,
    host: String,
    pid: u32,
    comm: String,
    exe: String,
    #[serde(default)]
    ppid: u32,
    #[serde(default)]
    parent: String,
    #[serde(default)]
    bytes: [u64; 2],
}

/// Reads at most `max` bytes of a regular file. `follow`: a symbolic
/// link at `p` is followed, else it is refused.
fn read_text(p: &Path, max: u64, follow: bool) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind};
    let flags = if follow {
        libc::O_NONBLOCK
    } else {
        libc::O_NOFOLLOW | libc::O_NONBLOCK
    };
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(p)?;
    if !f.metadata()?.is_file() {
        return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut buf = Vec::new();
    f.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("larger than {max} bytes"),
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| Error::new(ErrorKind::InvalidData, "stream did not contain valid UTF-8"))
}

/// Reads the connection log and its rotated part (`.1`), oldest first, as
/// `learn::read_log` of the terminal UI; only the new connections. Each
/// file is read up to [`MAX_LOG_BYTES`], and never through a symbolic
/// link.
pub fn read_log(path: &Path) -> Result<Vec<Conn>, String> {
    let mut out = Vec::new();
    let old = path.with_extension("log.1");
    for p in [old.as_path(), path] {
        match read_text(p, MAX_LOG_BYTES, false) {
            Ok(text) => out.extend(
                text.lines()
                    .filter_map(|l| serde_json::from_str::<FileLine>(l).ok())
                    .filter_map(|e| {
                        conn(
                            &e.event, &e.dir, &e.proto, e.remote, e.port, &e.host, &e.exe,
                        )
                    }),
            ),
            Err(e) if p == path => return Err(format!("{}: {e}", p.display())),
            Err(_) => {}
        }
    }
    Ok(out)
}

/// The new connections among the events sockowld sent, with the
/// `shown()` form of their text, as the terminal UI's fallback when it
/// cannot read the file (`connlog::Entry::from`).
pub fn from_events<'a>(events: impl IntoIterator<Item = &'a LogEvent>) -> Vec<Conn> {
    events
        .into_iter()
        .filter(|e| e.kind == LogKind::Opened)
        .map(|e| Conn {
            dir: e.dir.clone(),
            proto: match e.proto {
                IPPROTO_TCP | IPPROTO_UDP => e.proto,
                _ => 0,
            },
            remote: e.remote,
            port: e.port,
            host: e.host.shown(),
            exe: e.exe.shown(),
        })
        .collect()
}

/// Nameservers from resolv.conf text: DNS to them is always allowed (the
/// lockout guard), so no rule is needed.
pub fn resolvers(resolv_conf: &str) -> HashSet<IpAddr> {
    resolv_conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|a| a.trim().parse().ok())
        .collect()
}

/// The nameservers of this host's [`RESOLV_CONF`]; none if it cannot be
/// read.
pub fn read_resolvers() -> HashSet<IpAddr> {
    read_resolvers_at(Path::new(RESOLV_CONF))
}

/// The nameservers of the resolver configuration at `p`, up to 64 KiB of
/// a regular file. A symbolic link is followed, as the terminal UI and
/// the daemon's lockout guard read the file: resolv.conf is often one
/// (systemd-resolved, NetworkManager, resolvconf), and without its
/// nameservers DNS to them would be suggested as a rule for any address.
pub fn read_resolvers_at(p: &Path) -> HashSet<IpAddr> {
    resolvers(&read_text(p, MAX_RESOLV_BYTES, true).unwrap_or_default())
}

/// The daemon's limit for a rule comment (`rules::MAX_COMMENT`): a longer
/// one makes it refuse the whole `AddRules`.
pub const MAX_COMMENT: usize = 256;

/// The comment of a learned rule: "learned: 2 destinations, e.g.
/// example.com, 1.1.1.1", with only the examples that fit in
/// [`MAX_COMMENT`] bytes. Both UIs use it.
pub fn comment(count: usize, examples: &[String]) -> String {
    let s = if count == 1 { "" } else { "s" };
    let mut out = format!("learned: {count} destination{s}");
    let mut sep = ", e.g. ";
    for ex in examples {
        if out.len() + sep.len() + ex.len() > MAX_COMMENT {
            break;
        }
        out.push_str(sep);
        out.push_str(ex);
        sep = ", ";
    }
    out
}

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
    /// The rule's comment, as the terminal UI's.
    pub fn comment(&self) -> String {
        comment(self.count, &self.examples)
    }

    /// What the rule allows, the scope first so that a cut row still
    /// shows it: "allow out tcp port 443 to any address: exe
    /// /usr/bin/curl", "allow in tcp any port from any address: exe
    /// /usr/sbin/sshd". For the screen.
    pub fn label(&self) -> String {
        let m = &self.m;
        let (dir, addr) = match m.dir {
            Some(Dir::In) => ("in", "from any address"),
            _ => ("out", "to any address"),
        };
        let proto = match m.proto {
            Some(IPPROTO_TCP) => "tcp",
            Some(IPPROTO_UDP) => "udp",
            _ => "any protocol",
        };
        let port = match m.ports {
            Some((lo, hi)) if lo == hi => format!("port {lo}"),
            Some((lo, hi)) => format!("ports {lo}-{hi}"),
            None => "any port".into(),
        };
        let exe = m
            .exe
            .as_ref()
            .map_or("any program".into(), |e| format!("exe {}", e.shown()));
        rawstr::display(&format!("allow {dir} {proto} {port} {addr}: {exe}"))
    }

    /// "2 dest: example.com, 1.1.1.1", for the screen.
    pub fn dests(&self) -> String {
        rawstr::display(&format!(
            "{} dest: {}",
            self.count,
            self.examples.join(", ")
        ))
    }
}

/// Allow rules that cover the new connections of the log, one per
/// program, direction and protocol (and port, for at most MAX_PORTS
/// ports). Connections that `allowed` says a rule allows are left out.
/// Connections without an exe cannot have a rule.
pub fn suggest(
    log: &[Conn],
    allowed: impl Fn(&Conn) -> bool,
    resolvers: &HashSet<IpAddr>,
) -> Vec<Suggestion> {
    // (exe, inbound, proto) -> port -> destinations (address, host). Out
    // sorts before in, as `Dir` of the terminal UI.
    type Dests<'a> = BTreeMap<u16, BTreeSet<(IpAddr, &'a str)>>;
    let mut groups: BTreeMap<(&str, bool, u8), Dests> = BTreeMap::new();
    // Addresses each program connected out to: an "in" line from one of
    // them is a reply (STUN, WireGuard, a server on a high port).
    let outbound: HashSet<(&str, IpAddr)> = log
        .iter()
        .filter(|c| c.dir == Some(Dir::Out))
        .map(|c| (c.exe.as_str(), c.remote))
        .collect();
    for c in log.iter().filter(|c| !c.exe.is_empty()) {
        let inbound = match c.dir {
            Some(Dir::Out) => false,
            Some(Dir::In) => true,
            None => continue,
        };
        if c.proto != IPPROTO_TCP && c.proto != IPPROTO_UDP {
            continue;
        }
        if c.remote.is_loopback() || (!inbound && c.port == 53 && resolvers.contains(&c.remote)) {
            continue;
        }
        // A real inbound connection comes from a client port. An "in" line
        // from a service port (a DNS answer, HTTPS from port 443) is the
        // reply of an outbound connection whose first packet the monitor
        // saw inbound, for example one opened before it started.
        if inbound && (c.port < 1024 || outbound.contains(&(c.exe.as_str(), c.remote))) {
            continue;
        }
        // Already allowed by a rule (not by the default): nothing to learn.
        if allowed(c) {
            continue;
        }
        // Inbound rules cannot name the local port: the remote port is the
        // client's, so it is not kept.
        let port = if inbound { 0 } else { c.port };
        groups
            .entry((c.exe.as_str(), inbound, c.proto))
            .or_default()
            .entry(port)
            .or_default()
            .insert((c.remote, c.host.as_str()));
    }
    let mut out = Vec::new();
    for ((exe, inbound, proto), ports) in groups {
        let base = Match {
            net: None,
            proto: Some(proto),
            ports: None,
            exe: Some(exe.into()),
            dir: Some(if inbound { Dir::In } else { Dir::Out }),
        };
        let make = |m: Match, dests: Vec<&(IpAddr, &str)>| {
            let mut examples: Vec<String> = Vec::new();
            for (ip, host) in &dests {
                let label = if host.is_empty() {
                    ip.to_string()
                } else {
                    host.to_string()
                };
                if !examples.contains(&label) && examples.len() < EXAMPLES {
                    examples.push(label);
                }
            }
            Suggestion {
                m,
                count: dests.len(),
                examples,
                picked: true,
            }
        };
        if !inbound && ports.len() <= MAX_PORTS {
            for (port, dests) in &ports {
                let m = Match {
                    ports: Some((*port, *port)),
                    ..base.clone()
                };
                out.push(make(m, dests.iter().collect()));
            }
        } else {
            out.push(make(base, ports.values().flatten().collect()));
        }
    }
    out
}

/// The rule table of a wire snapshot with the kernel's match logic, as
/// `Rules::first_match` of the terminal UI.
pub struct Matcher {
    /// The kernel entry of each rule, in match order, and whether it
    /// allows.
    rules: Vec<(RuleEntry, bool)>,
    /// Exe path (as the terminal UI keeps it) -> exe id.
    exe_ids: BTreeMap<String, u32>,
}

/// The text the terminal UI makes of wire bytes (`proto::kept`).
fn kept(r: &RawStr) -> String {
    String::from_utf8_lossy(r.as_bytes()).into_owned()
}

/// Address family (4 or 6) and the address bytes, IPv4 in the first 4,
/// with IPv4-mapped IPv6 addresses as IPv4 (`procmap::normalize`).
fn addr_bytes(ip: IpAddr) -> (u8, [u8; 16]) {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    let mut b = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => {
            b[..4].copy_from_slice(&v4.octets());
            (4, b)
        }
        IpAddr::V6(v6) => (6, v6.octets()),
    }
}

fn kernel_dir(d: &Dir) -> u8 {
    match d {
        Dir::Out => DIR_OUT,
        Dir::In => DIR_IN,
    }
}

impl Matcher {
    pub fn new(r: &Rules) -> Self {
        let exe_ids: BTreeMap<String, u32> =
            r.exe_ids.iter().map(|(e, id)| (kept(e), *id)).collect();
        let rules = r
            .rules
            .iter()
            .map(|rule| {
                let m = &rule.m;
                let mut e = RuleEntry {
                    action: match rule.action {
                        Action::Allow => ACTION_ALLOW,
                        _ => ACTION_DENY,
                    },
                    ..RuleEntry::default()
                };
                if let Some(d) = &m.dir {
                    e.fields |= RULE_DIR;
                    e.dir = kernel_dir(d);
                }
                if let Some((ip, len)) = m.net {
                    e.fields |= RULE_NET;
                    let mut b = [0u8; 16];
                    // The rule's own address is not unmapped, as the
                    // terminal UI's `entry`.
                    e.family = match ip {
                        IpAddr::V4(v4) => {
                            b[..4].copy_from_slice(&v4.octets());
                            4
                        }
                        IpAddr::V6(v6) => {
                            b = v6.octets();
                            6
                        }
                    };
                    e.addr = b;
                    e.prefix = len;
                }
                if let Some(p) = m.proto {
                    e.fields |= RULE_PROTO;
                    e.proto = p;
                }
                if let Some((lo, hi)) = m.ports {
                    e.fields |= RULE_PORT;
                    (e.port_lo, e.port_hi) = (lo, hi);
                }
                if let Some(p) = &m.exe {
                    e.fields |= RULE_EXE;
                    e.exe = exe_ids.get(&kept(p)).copied().unwrap_or(0);
                }
                (e, rule.action == Action::Allow)
            })
            .collect();
        Matcher { rules, exe_ids }
    }

    /// Does the first rule that matches the connection allow it? The
    /// default action does not count. A connection without a direction
    /// matches nothing here (the terminal UI never asks for one).
    pub fn allows(&self, c: &Conn) -> bool {
        let Some(dir) = &c.dir else { return false };
        let (family, addr) = addr_bytes(c.remote);
        // A path the UI shows with `?` (zero-width or bidi characters)
        // names the first rule path that shows the same (`same_exe`).
        let exe = match self.exe_ids.get(&c.exe) {
            Some(id) => *id,
            None if c.exe.contains('?') => self
                .exe_ids
                .iter()
                .find(|(p, _)| **p == c.exe || rawstr::sanitize(p) == c.exe)
                .map_or(0, |(_, id)| *id),
            None => 0,
        };
        self.rules
            .iter()
            .find(|(e, _)| rule_matches(e, family, &addr, c.proto, c.port, exe, kernel_dir(dir)))
            .is_some_and(|(_, allow)| *allow)
    }
}

/// The log for the suggestions: the file when this user can read it, else
/// the new connections among the events sockowld sent (over an SSH
/// forward of the socket the file is on another host), as the terminal
/// UI. With the source, for the dialog.
pub fn load(
    path: &Path,
    events: impl FnOnce() -> Vec<Conn>,
) -> Result<(Vec<Conn>, String), String> {
    match read_log(path) {
        Ok(log) => Ok((log, "the connection log file".into())),
        Err(e) => {
            let log = events();
            if log.is_empty() {
                Err(format!("connection log: {e}"))
            } else {
                let what = format!(
                    "the {} new connections sockowld sent (the file: {e})",
                    log.len()
                );
                Ok((log, what))
            }
        }
    }
}

/// The suggestion dialog: the rows, which are picked, and when Add works.
#[derive(Debug)]
pub struct Picker {
    log: Vec<Conn>,
    resolvers: HashSet<IpAddr>,
    source: String,
    rows: Vec<Suggestion>,
    /// Add does nothing before this time.
    armed: Instant,
}

impl Picker {
    /// The suggestions for `log` against the rules of the newest snapshot.
    /// An error when there is nothing to suggest.
    pub fn open(
        log: Vec<Conn>,
        source: String,
        rules: &Rules,
        resolvers: HashSet<IpAddr>,
        now: Instant,
    ) -> Result<Self, String> {
        let m = Matcher::new(rules);
        let rows = suggest(&log, |c| m.allows(c), &resolvers);
        if rows.is_empty() {
            return Err(format!(
                "no suggestions: rules allow all {} new connections of {source}",
                log.len()
            ));
        }
        Ok(Picker {
            log,
            resolvers,
            source,
            rows,
            armed: now + ARM_DELAY,
        })
    }

    pub fn rows(&self) -> &[Suggestion] {
        &self.rows
    }

    pub fn picked(&self) -> usize {
        self.rows.iter().filter(|s| s.picked).count()
    }

    /// Picks or unpicks the row at `i` (Space in the terminal UI). Add
    /// waits again.
    pub fn toggle(&mut self, i: usize, now: Instant) {
        if let Some(s) = self.rows.get_mut(i) {
            s.picked = !s.picked;
            self.armed = now + ARM_DELAY;
        }
    }

    /// Picks all rows, or none when all are picked (`a`). Add waits again.
    pub fn toggle_all(&mut self, now: Instant) {
        let all = self.rows.iter().all(|s| s.picked);
        self.rows.iter_mut().for_each(|s| s.picked = !all);
        self.armed = now + ARM_DELAY;
    }

    /// Add waits again: the window showed again.
    pub fn rearm(&mut self, now: Instant) {
        self.armed = now + ARM_DELAY;
    }

    /// "2 of 5 picked, from the connection log file".
    pub fn summary(&self) -> String {
        rawstr::display(&format!(
            "{} of {} picked, from {}",
            self.picked(),
            self.rows.len(),
            self.source
        ))
    }

    /// The Add button: how many rules it adds, and where.
    pub fn button(&self) -> String {
        match self.picked() {
            0 => "Add allow rules".into(),
            1 => "Add 1 allow rule at the end".into(),
            n => format!("Add {n} allow rules at the end"),
        }
    }

    /// How long Add still waits; None when it works or nothing is picked.
    pub fn wait(&self, now: Instant) -> Option<Duration> {
        (self.picked() > 0 && self.armed > now).then(|| self.armed - now)
    }

    /// Whether Add works now: something is picked and the delay is over.
    pub fn ready(&self, now: Instant) -> bool {
        self.picked() > 0 && now >= self.armed
    }

    /// `AddRules` of the picked rows, allow, at the end, source `Learn`,
    /// as the terminal UI's `AddSuggested`. Sent only when the delay is
    /// over and the newest rules still give each picked row unchanged:
    /// a rule added since may cover some of its connections.
    ///
    /// The log has only the `shown()` form of each exe; a rule names the
    /// exact path. `paths` are the newest snapshot's exact paths
    /// (`exe_paths`), and [`crate::procs::exact_exe`] picks the path: a
    /// path that `shown()` left as it was is its own exact path, else the
    /// one running program that shows like it. When none or two do,
    /// nothing is sent.
    pub fn request(
        &self,
        newest: Option<&Rules>,
        paths: &BTreeMap<u32, RawStr>,
        now: Instant,
    ) -> Result<Request, String> {
        if self.picked() == 0 {
            return Err("no suggestion picked".into());
        }
        if !self.ready(now) {
            return Err("Add works 1 s after the last change: nothing sent".into());
        }
        let Some(newest) = newest else {
            return Err("no rules from sockowld yet: nothing sent".into());
        };
        let m = Matcher::new(newest);
        let again = suggest(&self.log, |c| m.allows(c), &self.resolvers);
        for s in self.rows.iter().filter(|s| s.picked) {
            let same = again
                .iter()
                .any(|a| a.m == s.m && a.count == s.count && a.examples == s.examples);
            if !same {
                return Err(format!(
                    "the rules changed since the suggestions were made ({}): nothing sent, suggest again",
                    s.label()
                ));
            }
        }
        let mut rules = Vec::new();
        for s in self.rows.iter().filter(|s| s.picked) {
            let mut m = s.m.clone();
            if let Some(e) = &s.m.exe {
                let shown = e.shown();
                let exact = crate::procs::exact_exe(&shown, paths.values().map(RawStr::as_bytes));
                let Some(exact) = exact else {
                    return Err(format!(
                        "the exact path of {} is not known now (characters shown as ?, and no running program, or two, show like it): nothing sent, unpick it",
                        rawstr::display(&shown)
                    ));
                };
                m.exe = Some(exact);
            }
            rules.push((m, s.comment().into()));
        }
        Ok(Request::AddRules {
            action: Action::Allow,
            rules,
            time: RuleTime::Always,
            place: Place::Bottom,
            source: RuleSource::Learn,
        })
    }
}

#[cfg(test)]
mod tests;
