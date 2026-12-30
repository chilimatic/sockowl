//! Rules held by the monitor: an ordered list, first match wins. A clean
//! stop removes them from the kernel. sockowld pins its links, so after a
//! crash the last rules stay until the next start; local mode pins nothing.

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, SocketAddr},
};

use sockowl_common::{
    ACTION_ALLOW, ACTION_ASK, ACTION_DENY, DIR_IN, DIR_OUT, IPPROTO_TCP, IPPROTO_UDP, MAX_EXE_PATH, MAX_RULES, RULE_DIR,
    RULE_EXE, RULE_NET, RULE_PORT, RULE_PROTO, RuleEntry, rule_matches,
};

use sockowl_proto::local as wire;

use crate::{procmap::normalize, proto::kept};

/// What the UI blocks with one key: a one-field deny rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockTarget {
    /// Remote network: address and prefix length.
    Net(IpAddr, u8),
    /// Remote port for one protocol.
    Port(u8, u16),
    /// Every process running this binary (absolute exe path).
    Exe(String),
    /// QUIC (outbound UDP 443) of this binary: it falls back to TCP,
    /// where sockowl sees the TLS server name.
    Quic(String),
}

impl BlockTarget {
    /// Single remote address.
    pub fn host(ip: IpAddr) -> Self {
        let ip = normalize(SocketAddr::new(ip, 0)).ip();
        BlockTarget::Net(ip, if ip.is_ipv4() { 32 } else { 128 })
    }
}

impl From<BlockTarget> for Match {
    fn from(t: BlockTarget) -> Match {
        match t {
            BlockTarget::Net(ip, len) => Match { net: Some((ip, len)), ..Match::default() },
            BlockTarget::Port(p, port) => Match { proto: Some(p), ports: Some((port, port)), ..Match::default() },
            BlockTarget::Exe(path) => Match { exe: Some(path), ..Match::default() },
            BlockTarget::Quic(path) => Match {
                exe: Some(path),
                dir: Some(Dir::Out),
                proto: Some(IPPROTO_UDP),
                ports: Some((443, 443)),
                ..Match::default()
            },
        }
    }
}

impl fmt::Display for BlockTarget {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        Match::from(self.clone()).fmt(f)
    }
}

pub fn proto_name(p: u8) -> &'static str {
    match p {
        IPPROTO_TCP => "tcp",
        IPPROTO_UDP => "udp",
        _ => "ip",
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Action {
    #[default]
    Allow,
    Deny,
    /// Default action only: ask the user about outbound connections.
    Ask,
}

impl Action {
    pub fn kernel(self) -> u8 {
        match self {
            Action::Allow => ACTION_ALLOW,
            Action::Deny => ACTION_DENY,
            Action::Ask => ACTION_ASK,
        }
    }
}

/// The side that opened a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dir {
    /// This host.
    Out,
    /// The remote host.
    In,
}

impl Dir {
    pub fn kernel(self) -> u8 {
        match self {
            Dir::Out => DIR_OUT,
            Dir::In => DIR_IN,
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Action::Allow => "allow",
            Action::Deny => "deny",
            Action::Ask => "ask",
        })
    }
}

/// The conditions of a rule. Unset fields match anything; an empty match
/// matches all traffic.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Match {
    /// Remote network: address and prefix length.
    pub net: Option<(IpAddr, u8)>,
    pub proto: Option<u8>,
    /// Remote port range, inclusive.
    pub ports: Option<(u16, u16)>,
    /// Absolute exe path of the local process.
    pub exe: Option<String>,
    /// Who opened the connection.
    pub dir: Option<Dir>,
}

impl Match {
    pub fn check(&self) -> Result<(), String> {
        if let Some(p) = &self.exe
            && (!p.starts_with('/') || p.len() >= MAX_EXE_PATH)
        {
            return Err(format!("exe {p:?}: needs an absolute path under {MAX_EXE_PATH} bytes"));
        }
        if let Some(p) = &self.exe
            && p.chars().any(char::is_control)
        {
            return Err(format!("exe {p:?}: control characters"));
        }
        if let Some((ip, len)) = self.net {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if len > max {
                return Err(format!("prefix /{len} too long for {ip}"));
            }
            // The rules file refuses host bits: a rule saved with them
            // would make the next start fail.
            let masked = crate::rulefile::mask(ip, len);
            if masked != ip {
                return Err(format!("{ip}/{len}: host bits set, did you mean {masked}/{len}?"));
            }
        }
        if let Some((lo, hi)) = self.ports
            && (lo == 0 || lo > hi)
        {
            return Err(format!("bad port range {lo}-{hi}"));
        }
        if let Some(p) = self.proto
            && p != IPPROTO_TCP
            && p != IPPROTO_UDP
        {
            return Err(format!("protocol {p} not supported (tcp or udp)"));
        }
        Ok(())
    }
}

/// How long a rule from a UI stays: rule menu, questions, learning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RuleTime {
    /// No end time. `s` in the Rules tab saves them to the rules file.
    #[default]
    Always,
    Hour,
    Day,
    /// Until sockowld stops; never saved.
    Session,
}

impl RuleTime {
    pub fn next(self) -> Self {
        match self {
            RuleTime::Always => RuleTime::Hour,
            RuleTime::Hour => RuleTime::Day,
            RuleTime::Day => RuleTime::Session,
            RuleTime::Session => RuleTime::Always,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RuleTime::Always => "always",
            RuleTime::Hour => "1 hour",
            RuleTime::Day => "1 day",
            RuleTime::Session => "until sockowld stops",
        }
    }

    /// Seconds until the rules end, for the timed ones.
    pub fn secs(self) -> Option<u64> {
        match self {
            RuleTime::Hour => Some(3600),
            RuleTime::Day => Some(86_400),
            RuleTime::Always | RuleTime::Session => None,
        }
    }
}

/// Where `Rules::upsert` puts a new rule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Place {
    /// On top: wins over the older rules (rule menu, questions).
    #[default]
    Top,
    /// At the end: decides only what no older rule decides (learning).
    Bottom,
}

/// Where the rules of an `AddRules` request come from. The daemon adds
/// the user and makes the `Origin` of the new rules from it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RuleSource {
    /// A user's choice in a UI, for example the rule menu.
    #[default]
    Local,
    /// Suggestions of learning mode.
    Learn,
}

impl RuleSource {
    /// The origin of a rule from this source, added by `user`.
    pub fn origin(self, user: &str) -> Origin {
        let user = user.to_string();
        match self {
            RuleSource::Local => Origin::Local { user },
            RuleSource::Learn => Origin::Learn { user },
        }
    }
}

/// What `Rules::upsert` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upserted {
    /// A new rule with this id.
    Added(u32),
    /// A new rule with this id, in place of rules like it.
    Replaced(u32),
    /// Nothing: a rule like it without an end (id) stays where it is.
    Kept(u32),
}

impl Upserted {
    pub fn added(self) -> bool {
        !matches!(self, Upserted::Kept(_))
    }
}

/// Does the exe path of a rule name the program `exe`? `exe` is the path
/// as the UI shows it: zero-width and bidi characters are `?` there
/// (`text::sanitize`), while the rule keeps the real path.
pub fn same_exe(rule: &str, exe: &str) -> bool {
    rule == exe || (exe.contains('?') && crate::text::sanitize(rule) == exe)
}

impl fmt::Display for Match {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let mut parts = Vec::new();
        match self.dir {
            Some(Dir::Out) => parts.push("out".to_string()),
            Some(Dir::In) => parts.push("in".to_string()),
            None => {}
        }
        if let Some(p) = &self.exe {
            // A path can hold zero-width or bidi characters: shown as ?.
            parts.push(format!("exe {}", crate::text::sanitize(p)));
        }
        match (self.proto, self.ports) {
            (Some(p), Some((lo, hi))) if lo == hi => parts.push(format!("{} port {lo}", proto_name(p))),
            (Some(p), Some((lo, hi))) => parts.push(format!("{} port {lo}-{hi}", proto_name(p))),
            (Some(p), None) => parts.push(proto_name(p).to_string()),
            (None, Some((lo, hi))) if lo == hi => parts.push(format!("port {lo}")),
            (None, Some((lo, hi))) => parts.push(format!("port {lo}-{hi}")),
            (None, None) => {}
        }
        match self.net {
            Some((ip, len)) if len == if ip.is_ipv4() { 32 } else { 128 } => parts.push(format!("host {ip}")),
            Some((ip, len)) => parts.push(format!("net {ip}/{len}")),
            None => {}
        }
        if parts.is_empty() {
            return f.write_str("all traffic");
        }
        f.write_str(&parts.join(" "))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Stable id for the UI. Not the kernel slot: that is the position.
    pub id: u32,
    pub action: Action,
    pub m: Match,
    pub comment: String,
    /// Packets and socket calls matched, over the whole run.
    pub hits: u64,
    /// Hits before the kernel table was last rewritten.
    pub hits_base: u64,
    /// Ends when the monitor stops; never saved to the rules file.
    pub temporary: bool,
    /// The rule ends at this time (seconds since 1970, UTC).
    pub until: Option<u64>,
    /// Who made the rule.
    pub origin: Origin,
}

/// Who made a rule. The rules file has it as text (`origin = "ask:j"`, see
/// `Display`); a rule without it is `local` with an empty user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// A user of a UI on this host: rule menu, block keys. `user` is the
    /// user name of the UI's socket peer (its uid if it has no name);
    /// empty: not known.
    Local { user: String },
    /// The user who answered a question.
    Ask { user: String },
    /// The user who added suggestions of learning mode.
    Learn { user: String },
    /// An edit of the rules file outside sockowl, as the host ledger of a
    /// fleet host records it.
    File,
    /// A controller, by its name. Set by the fleet steps.
    Controller { name: String },
    /// sockowl itself: the end of a timed rule (`timer`), the end of the
    /// session rules of the last run (`session ended`). Never raises the
    /// revision counter of the host ledger.
    Auto { cause: String },
}

impl Default for Origin {
    fn default() -> Self {
        Origin::Local { user: String::new() }
    }
}

impl Origin {
    /// Reads the text of `Display`: `local`, `local:j`, `ask:j`, `learn:j`,
    /// `file`, `controller:<name>`, `auto:<cause>`.
    pub fn parse(s: &str) -> Result<Origin, String> {
        let (kind, value) = s.split_once(':').unwrap_or((s, ""));
        let value = value.to_string();
        check_comment(&value).map_err(|e| format!("origin {s:?}: {}", e.trim_start_matches("comment: ")))?;
        Ok(match kind {
            "local" => Origin::Local { user: value },
            "ask" => Origin::Ask { user: value },
            "learn" => Origin::Learn { user: value },
            "file" if value.is_empty() => Origin::File,
            "controller" => Origin::Controller { name: value },
            "auto" => Origin::Auto { cause: value },
            _ => return Err(format!("origin {s:?}: use local, ask, learn, file, controller or auto, with \":name\"")),
        })
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let (kind, value) = match self {
            Origin::Local { user } => ("local", user),
            Origin::Ask { user } => ("ask", user),
            Origin::Learn { user } => ("learn", user),
            Origin::File => return f.write_str("file"),
            Origin::Controller { name } => ("controller", name),
            Origin::Auto { cause } => ("auto", cause),
        };
        if value.is_empty() { f.write_str(kind) } else { write!(f, "{kind}:{value}") }
    }
}

impl From<&Origin> for wire::Origin {
    fn from(o: &Origin) -> Self {
        match o {
            Origin::Local { user } => wire::Origin::Local { user: user.as_str().into() },
            Origin::Ask { user } => wire::Origin::Ask { user: user.as_str().into() },
            Origin::Learn { user } => wire::Origin::Learn { user: user.as_str().into() },
            Origin::File => wire::Origin::File,
            Origin::Controller { name } => wire::Origin::Controller { name: name.as_str().into() },
            Origin::Auto { cause } => wire::Origin::Auto { cause: cause.as_str().into() },
        }
    }
}

impl From<wire::Origin> for Origin {
    fn from(o: wire::Origin) -> Self {
        match o {
            wire::Origin::Local { user } => Origin::Local { user: kept(user) },
            wire::Origin::Ask { user } => Origin::Ask { user: kept(user) },
            wire::Origin::Learn { user } => Origin::Learn { user: kept(user) },
            wire::Origin::File => Origin::File,
            wire::Origin::Controller { name } => Origin::Controller { name: kept(name) },
            wire::Origin::Auto { cause } => Origin::Auto { cause: kept(cause) },
        }
    }
}

/// Seconds since 1970, UTC.
/// Longest comment in bytes. Comments go into each snapshot for every UI.
pub const MAX_COMMENT: usize = 256;

/// Comments show in other admins' tabs: no control or format characters
/// (bidi overrides, zero-width), and not longer than MAX_COMMENT.
pub fn check_comment(comment: &str) -> Result<(), String> {
    if comment.len() > MAX_COMMENT {
        return Err(format!("comment: longer than {MAX_COMMENT} bytes"));
    }
    if comment.chars().any(|c| c.is_control() || crate::text::is_format(c)) {
        return Err("comment: control or format characters".into());
    }
    Ok(())
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// Conversions to and from the wire struct of the rule table. Rule text is
// stored and sent back, so it keeps its bytes.

impl From<&Rule> for wire::Rule {
    fn from(r: &Rule) -> Self {
        wire::Rule {
            id: r.id,
            action: r.action.into(),
            m: r.m.clone().into(),
            comment: r.comment.as_str().into(),
            hits: r.hits,
            hits_base: r.hits_base,
            temporary: r.temporary,
            until: r.until,
            origin: (&r.origin).into(),
        }
    }
}

impl Rule {
    /// The hash `RemoveRule` and `SetRuleTimer` carry: `wire::rule_hash` of
    /// the wire form, so a UI computes it from the rule of its snapshot as
    /// the monitor does from its own.
    pub fn hash(&self) -> Result<sockowl_proto::Hash, sockowl_proto::cbor::CborError> {
        wire::rule_hash(&self.into())
    }
}

impl From<&Rules> for wire::Rules {
    fn from(r: &Rules) -> Self {
        wire::Rules {
            rules: r.rules.iter().map(Into::into).collect(),
            exe_ids: r.exe_ids.iter().map(|(e, id)| (e.as_str().into(), *id)).collect(),
            next_exe_id: r.next_exe_id,
            next_id: r.next_id,
            default: r.default.into(),
            hosts: r
                .hosts
                .iter()
                .map(|h| wire::HostBlock { id: h.id, pattern: h.pattern.as_str().into(), comment: h.comment.as_str().into(), addrs: h.addrs.clone(), hits: h.hits })
                .collect(),
            blocklists: r
                .blocklists
                .iter()
                .map(|b| wire::Blocklist {
                    id: b.id,
                    path: b.path.as_str().into(),
                    comment: b.comment.as_str().into(),
                    url: b.url.as_str().into(),
                    count: b.count as u64,
                    skipped: b.skipped as u64,
                    error: b.error.as_str().into(),
                    addrs: b.addrs as u64,
                    hits: b.hits,
                })
                .collect(),
            profile: r.profile.as_str().into(),
            alerts: wire::AlertConfig {
                rate_mb: r.alerts.rate_mb,
                rate_seconds: r.alerts.rate_seconds,
                new_country: r.alerts.new_country,
                new_device: r.alerts.new_device,
                device_changes: r.alerts.device_changes,
            },
            limits: r
                .limits
                .iter()
                .map(|l| wire::BandwidthLimit { id: l.id, exe: l.exe.as_str().into(), up_mb: l.up_mb, down_mb: l.down_mb, comment: l.comment.as_str().into() })
                .collect(),
            profiles_dir: r.profiles_dir.as_str().into(),
        }
    }
}

/// Bytes per second of a limit in the ledger: the ledger keeps no floats
/// (deterministic CBOR), so MB/s go in as whole bytes per second.
fn ledger_bps(mb: f64) -> u64 {
    (mb * 1e6).round() as u64
}

/// A rule as the host ledger keeps it.
pub fn ledger_rule(r: &Rule) -> sockowl_proto::ledger::LedgerRuleV1 {
    sockowl_proto::ledger::LedgerRuleV1 {
        action: r.action.into(),
        m: r.m.clone().into(),
        comment: r.comment.as_str().into(),
        temporary: r.temporary,
        until: r.until,
        origin: (&r.origin).into(),
    }
}

impl Rules {
    /// The part of the rules the host ledger records and the revision
    /// hashes: the rules in table order, the default, the limits (sorted
    /// by exe), and since S24 the host blocks (sorted by pattern) and the
    /// host block lists (sorted by path, without their names). The alerts
    /// and the profile are not in it.
    pub fn ledger_set(&self) -> sockowl_proto::ledger::RuleSetV2 {
        use sockowl_proto::ledger::{LedgerHostV1, LedgerLimitV1, LedgerListV1, RuleSetV2};
        let mut limits: Vec<LedgerLimitV1> = self
            .limits
            .iter()
            .map(|l| LedgerLimitV1 { exe: l.exe.as_str().into(), up_bps: l.up_mb.map(ledger_bps), down_bps: l.down_mb.map(ledger_bps), comment: l.comment.as_str().into() })
            .collect();
        RuleSetV2::sort_limits(&mut limits);
        let mut hosts: Vec<LedgerHostV1> = self.hosts.iter().map(|h| LedgerHostV1 { pattern: h.pattern.as_str().into(), comment: h.comment.as_str().into() }).collect();
        let mut lists: Vec<LedgerListV1> =
            self.blocklists.iter().map(|l| LedgerListV1 { path: l.path.as_str().into(), comment: l.comment.as_str().into(), url: l.url.as_str().into() }).collect();
        RuleSetV2::sort_hosts(&mut hosts, &mut lists);
        RuleSetV2 { rules: self.rules.iter().map(ledger_rule).collect(), default: self.default.into(), limits, hosts, lists }
    }

    /// Puts the rules, default, limits, host blocks and lists of `set` in
    /// place of the current ones (the fold of the host ledger wins, or a
    /// `ReplaceRules` of a controller). Every rule, limit and host block
    /// is checked as from a UI; a timed rule keeps its end time and every
    /// rule its origin. A host block or list that stays keeps its id (and
    /// a list its names); a new list gets its names from `read_list`
    /// (path to names, as a reload). On an error the rules are half
    /// changed, so the caller runs this in `change_rules`, which then
    /// keeps the old.
    pub fn set_ledger_set(
        &mut self,
        set: &sockowl_proto::ledger::RuleSetV2,
        mut read_list: impl FnMut(&str) -> Result<(std::collections::HashSet<String>, usize), String>,
    ) -> Result<(), String> {
        let ids: Vec<u32> = self.rules.iter().map(|r| r.id).collect();
        for id in ids {
            self.remove(id);
        }
        let exes: Vec<String> = self.limits.iter().map(|l| l.exe.clone()).collect();
        for e in exes {
            self.set_limit(&e, None, None, "")?;
        }
        self.default = set.default.clone().into();
        for r in &set.rules {
            let id = self.insert(usize::MAX, r.action.clone().into(), r.m.clone().into(), &kept(r.comment.clone()))?;
            self.set_origin(id, r.origin.clone().into());
            if r.temporary {
                self.set_temporary(id);
            }
            self.set_until(id, r.until);
        }
        for l in &set.limits {
            let mb = |b: Option<u64>| b.map(|b| b as f64 / 1e6);
            self.set_limit(&kept(l.exe.clone()), mb(l.up_bps), mb(l.down_bps), &kept(l.comment.clone()))?;
        }
        // Host blocks by pattern, lists by path: the ones that stay keep
        // their id, so a UI's selection and a list's names stay.
        let want: Vec<(String, String)> = set.hosts.iter().map(|h| (kept(h.pattern.clone()), kept(h.comment.clone()))).collect();
        self.hosts.retain(|h| want.iter().any(|(p, c)| *p == h.pattern && *c == h.comment));
        for (p, c) in &want {
            if !self.hosts.iter().any(|h| h.pattern == *p) {
                self.add_host(p, c)?;
            }
        }
        let want: Vec<(String, String, String)> = set.lists.iter().map(|l| (kept(l.path.clone()), kept(l.comment.clone()), kept(l.url.clone()))).collect();
        self.blocklists.retain(|b| want.iter().any(|(p, c, u)| *p == b.path && *c == b.comment && *u == b.url));
        for (p, c, u) in &want {
            if !self.blocklists.iter().any(|b| b.path == *p) {
                let id = self.add_blocklist(p, c, read_list(p))?;
                if let Some(b) = self.blocklists.iter_mut().find(|b| b.id == id) {
                    b.url = u.clone();
                }
            }
        }
        Ok(())
    }
}

impl From<wire::Rules> for Rules {
    fn from(w: wire::Rules) -> Self {
        let size = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        Rules {
            rules: w
                .rules
                .into_iter()
                .map(|r| Rule {
                    id: r.id,
                    action: r.action.into(),
                    m: r.m.into(),
                    comment: kept(r.comment),
                    hits: r.hits,
                    hits_base: r.hits_base,
                    temporary: r.temporary,
                    until: r.until,
                    origin: r.origin.into(),
                })
                .collect(),
            exe_ids: w.exe_ids.into_iter().map(|(e, id)| (kept(e), id)).collect(),
            next_exe_id: w.next_exe_id,
            next_id: w.next_id,
            default: w.default.into(),
            hosts: w
                .hosts
                .into_iter()
                .map(|h| HostBlock { id: h.id, pattern: kept(h.pattern), comment: kept(h.comment), addrs: h.addrs, hits: h.hits })
                .collect(),
            blocklists: w
                .blocklists
                .into_iter()
                .map(|b| Blocklist {
                    id: b.id,
                    path: kept(b.path),
                    comment: kept(b.comment),
                    url: kept(b.url),
                    count: size(b.count),
                    skipped: size(b.skipped),
                    error: kept(b.error),
                    addrs: size(b.addrs),
                    hits: b.hits,
                    names: Default::default(),
                })
                .collect(),
            profile: kept(w.profile),
            alerts: AlertConfig {
                rate_mb: w.alerts.rate_mb,
                rate_seconds: w.alerts.rate_seconds,
                new_country: w.alerts.new_country,
                new_device: w.alerts.new_device,
                device_changes: w.alerts.device_changes,
            },
            limits: w
                .limits
                .into_iter()
                .map(|l| BandwidthLimit { id: l.id, exe: kept(l.exe), up_mb: l.up_mb, down_mb: l.down_mb, comment: kept(l.comment) })
                .collect(),
            profiles_dir: kept(w.profiles_dir),
            // In the snapshot, next to the rules.
            fleet_guard: Vec::new(),
            ledger: None,
        }
    }
}

#[cfg(test)]
#[test]
fn time_left_is_short() {
    assert_eq!(time_left(100, 100), "0s");
    assert_eq!(time_left(3699, 100), "60m");
    assert_eq!(time_left(3700, 100), "1h");
    assert_eq!(time_left(3701, 100), "2h");
    assert_eq!(time_left(86_400, 0), "24h");
    assert_eq!(time_left(200_000, 0), "3d");
    assert_eq!(time_left(5, 100), "0s", "past");
}

/// Time left until `until`, short: "59m", "23h", "2d".
pub fn time_left(until: u64, now: u64) -> String {
    let s = until.saturating_sub(now);
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s.div_ceil(60)),
        3600..172_800 => format!("{}h", s.div_ceil(3600)),
        _ => format!("{}d", s.div_ceil(86_400)),
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} {}", self.action, self.m)
    }
}

#[derive(Clone, Default)]
pub struct Rules {
    /// In match order.
    pub rules: Vec<Rule>,
    /// Exe path -> exe id in the kernel, for every exe named by a rule.
    /// Ids are never reused, so a stale process mark can never name
    /// another exe.
    exe_ids: BTreeMap<String, u32>,
    next_exe_id: u32,
    next_id: u32,
    /// Action for TCP and UDP traffic no rule matches.
    pub default: Action,
    /// Blocked hostnames, in the order they were added.
    pub hosts: Vec<HostBlock>,
    /// Host block lists (files with many names).
    pub blocklists: Vec<Blocklist>,
    /// Active rule profile; empty: the rules file sockowld started with.
    pub profile: String,
    /// When sockowld sends alerts (`[alerts]` in the rules file).
    pub alerts: AlertConfig,
    /// Bandwidth limits per exe, in the order they were added.
    pub limits: Vec<BandwidthLimit>,
    /// Where the profiles are (next to the rules file sockowld started
    /// with), for the profile picker of the UI.
    pub profiles_dir: String,
    /// The fleet entries of the lockout guard, for the Rules tab. Not
    /// rules: they use no slot of MAX_RULES. Only the snapshot sets them.
    pub fleet_guard: Vec<wire::FleetGuard>,
    /// The host ledger: revision, key source, problem. None on a host
    /// without a fleet. Only the snapshot sets it.
    pub ledger: Option<wire::LedgerStatusV1>,
}

/// A bandwidth limit for every process of one exe. The kernel drops the
/// packets above the rate (policing); TCP and QUIC then slow down.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BandwidthLimit {
    pub id: u32,
    pub exe: String,
    /// MB/s (10^6 bytes) sent, and received. None: no limit that way.
    pub up_mb: Option<f64>,
    pub down_mb: Option<f64>,
    pub comment: String,
}

impl BandwidthLimit {
    /// "↓5 ↑1 MB/s", "↓5 MB/s".
    pub fn label(&self) -> String {
        let n = |v: f64| format!("{v}");
        let mut parts = Vec::new();
        if let Some(d) = self.down_mb {
            parts.push(format!("↓{}", n(d)));
        }
        if let Some(u) = self.up_mb {
            parts.push(format!("↑{}", n(u)));
        }
        format!("{} MB/s", parts.join(" "))
    }
}

/// Bytes per second from MB/s, or why the value is no limit.
pub fn limit_rate(mb: f64) -> Result<u64, String> {
    let max = sockowl_common::MAX_LIMIT_RATE as f64 / 1e6;
    if !(mb.is_finite() && mb >= 0.01 && mb <= max) {
        return Err(format!("limit {mb} MB/s: use 0.01 to {max}"));
    }
    Ok((mb * 1e6) as u64)
}

/// `[alerts]` in the rules file. All off by default.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct AlertConfig {
    /// Alert when a program sends and receives more than this many MB/s
    /// (10^6 bytes) ...
    pub rate_mb: Option<f64>,
    /// ... for this many seconds in a row (0: the default, 10).
    pub rate_seconds: u32,
    /// Alert when a program connects to a country it never used before.
    pub new_country: bool,
    /// Alert when a device that sockowld never saw joins a LAN.
    pub new_device: bool,
    /// Alert when a known device changes its address, goes offline (15
    /// minutes not seen) or comes back.
    pub device_changes: bool,
}

impl AlertConfig {
    pub const DEFAULT_RATE_SECONDS: u32 = 10;

    pub fn rate_seconds(&self) -> u32 {
        if self.rate_seconds == 0 { Self::DEFAULT_RATE_SECONDS } else { self.rate_seconds }
    }

    pub fn any(&self) -> bool {
        self.rate_mb.is_some() || self.new_country
    }
}

/// A host block list: a file of hostnames, each blocking itself and the
/// names below it.
#[derive(Clone, Debug, Default)]
pub struct Blocklist {
    pub id: u32,
    /// Absolute path of the file.
    pub path: String,
    pub comment: String,
    /// Download URL for sockowl-blocklist-update, empty if none.
    pub url: String,
    /// Names read from the file.
    pub count: usize,
    /// Lines that held no hostname.
    pub skipped: usize,
    /// Why the file could not be read, empty if it was read.
    pub error: String,
    /// Addresses learned for its names, as last synced.
    pub addrs: usize,
    /// Connections denied for it since the start.
    pub hits: u64,
    /// The names. Not sent to the UI: lists hold up to millions of names.
    pub names: std::sync::Arc<std::collections::HashSet<String>>,
}

impl Blocklist {
    /// Takes the names read from the file, or the read error.
    pub fn set_names(&mut self, names: Result<(std::collections::HashSet<String>, usize), String>) {
        match names {
            Ok((n, skipped)) => {
                self.count = n.len();
                self.skipped = skipped;
                self.error.clear();
                self.names = std::sync::Arc::new(n);
            }
            Err(e) => {
                self.count = 0;
                self.skipped = 0;
                self.error = e;
                self.names = Default::default();
            }
        }
    }

    pub fn matches(&self, name: &str) -> bool {
        crate::blocklist::contains(&self.names, name)
    }
}

/// Host block lists at most.
pub const MAX_BLOCKLISTS: usize = 32;

/// Patterns a host block list holds at most.
pub const MAX_HOST_BLOCKS: usize = 256;

/// A blocked hostname: `ads.example.com` blocks that name, `*.example.com`
/// blocks example.com and every name below it. The addresses come from DNS
/// answers and TLS server names.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HostBlock {
    pub id: u32,
    pub pattern: String,
    pub comment: String,
    /// Addresses learned for it, as last synced. For display.
    pub addrs: Vec<IpAddr>,
    /// Connections denied for it since the start.
    pub hits: u64,
}

impl HostBlock {
    pub fn matches(&self, name: &str) -> bool {
        host_matches(&self.pattern, name)
    }
}

/// Does `name` fall under `pattern`? Case and a final dot do not count.
pub fn host_matches(pattern: &str, name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(base) => name == base || name.ends_with(&format!(".{base}")),
        None => name == pattern,
    }
}

/// Checks a host pattern and gives its normal form (lower case, no final
/// dot): letters, digits, `-` and `_` in dot-separated labels, optionally
/// `*.` in front.
pub fn host_pattern(p: &str) -> Result<String, String> {
    let p = p.trim().trim_end_matches('.').to_ascii_lowercase();
    let base = p.strip_prefix("*.").unwrap_or(&p);
    let ok_label = |l: &str| {
        !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if base.is_empty() || base.len() > 253 || !base.split('.').all(ok_label) {
        return Err(format!("host {p:?}: not a hostname or *.domain"));
    }
    Ok(p)
}

impl Rules {
    /// Adds a blocked hostname. Returns its id.
    pub fn add_host(&mut self, pattern: &str, comment: &str) -> Result<u32, String> {
        let pattern = host_pattern(pattern)?;
        check_comment(comment)?;
        if self.hosts.iter().any(|h| h.pattern == pattern) {
            return Err(format!("host {pattern} is already blocked"));
        }
        if self.hosts.len() >= MAX_HOST_BLOCKS {
            return Err(format!("host block limit {MAX_HOST_BLOCKS} reached"));
        }
        let id = self.next_id;
        self.next_id += 1;
        self.hosts.push(HostBlock { id, pattern, comment: comment.to_string(), ..HostBlock::default() });
        Ok(id)
    }

    /// Removes a blocked hostname. Its pattern, if it existed.
    pub fn remove_host(&mut self, id: u32) -> Option<String> {
        let i = self.hosts.iter().position(|h| h.id == id)?;
        Some(self.hosts.remove(i).pattern)
    }

    /// Is a hostname blocked by any pattern or list?
    pub fn host_blocked(&self, name: &str) -> bool {
        self.hosts.iter().any(|h| h.matches(name)) || self.blocklists.iter().any(|l| l.matches(name))
    }

    /// Does a host pattern (not a block list) block the name? Only these
    /// block addresses; block lists block server names in the kernel.
    pub fn host_pattern_blocked(&self, name: &str) -> bool {
        self.hosts.iter().any(|h| h.matches(name))
    }

    /// Are there host blocks of any kind?
    pub fn has_host_blocks(&self) -> bool {
        !self.hosts.is_empty() || self.blocklists.iter().any(|l| l.count > 0)
    }

    /// Adds a host block list with the names read from it (`Err`: why the
    /// file could not be read; the list stays, with no names). Returns its id.
    pub fn add_blocklist(
        &mut self,
        path: &str,
        comment: &str,
        names: Result<(std::collections::HashSet<String>, usize), String>,
    ) -> Result<u32, String> {
        if !path.starts_with('/') || path.chars().any(char::is_control) {
            return Err(format!("blocklist {path:?}: use an absolute path"));
        }
        check_comment(comment)?;
        if self.blocklists.iter().any(|l| l.path == path) {
            return Err(format!("blocklist {path} is already loaded"));
        }
        if self.blocklists.len() >= MAX_BLOCKLISTS {
            return Err(format!("blocklist limit {MAX_BLOCKLISTS} reached"));
        }
        let id = self.next_id;
        self.next_id += 1;
        let mut l = Blocklist { id, path: path.to_string(), comment: comment.to_string(), ..Blocklist::default() };
        l.set_names(names);
        self.blocklists.push(l);
        Ok(id)
    }

    /// Names in all lists together.
    /// The SNI_BLOCKS table: hash of each blocked name -> SNI_SELF and
    /// SNI_BELOW. `x.com` blocks the name itself, `*.x.com` and list names
    /// also the names below. A list name without a dot (a top-level name)
    /// blocks only itself, as in `blocklist::contains`.
    pub fn sni_entries(&self) -> std::collections::HashMap<u64, u8> {
        use sockowl_common::{SNI_BELOW, SNI_SELF, sni_hash};
        let mut out: std::collections::HashMap<u64, u8> = std::collections::HashMap::new();
        for h in &self.hosts {
            let (name, f) = match h.pattern.strip_prefix("*.") {
                Some(base) => (base, SNI_SELF | SNI_BELOW),
                None => (h.pattern.as_str(), SNI_SELF),
            };
            *out.entry(sni_hash(name)).or_default() |= f;
        }
        for l in &self.blocklists {
            for n in l.names.iter() {
                let f = if n.contains('.') { SNI_SELF | SNI_BELOW } else { SNI_SELF };
                *out.entry(sni_hash(n)).or_default() |= f;
            }
        }
        out
    }

    /// Changes when `sni_entries` would change: the host patterns, and each
    /// list's id and name set (a reload makes a new set).
    pub fn sni_signature(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for x in &self.hosts {
            x.pattern.hash(&mut h);
        }
        for l in &self.blocklists {
            (l.id, std::sync::Arc::as_ptr(&l.names) as usize, l.names.len()).hash(&mut h);
        }
        h.finish()
    }

    pub fn blocklist_names(&self) -> usize {
        self.blocklists.iter().map(|l| l.count).sum()
    }

    pub fn remove_blocklist(&mut self, id: u32) -> Option<String> {
        let i = self.blocklists.iter().position(|l| l.id == id)?;
        Some(self.blocklists.remove(i).path)
    }

    /// Inserts a rule at position `at` (clamped), of origin `local` without
    /// a user (`set_origin` names it). Returns its id.
    pub fn insert(&mut self, at: usize, action: Action, m: Match, comment: &str) -> Result<u32, String> {
        if action == Action::Ask {
            return Err("ask is only a default action, not a rule action".into());
        }
        m.check()?;
        // Other admins see the comment in their Rules tab.
        check_comment(comment)?;
        if self.rules.iter().any(|r| r.action == action && r.m == m) {
            return Err(format!("{action} {m} already exists"));
        }
        if self.rules.len() >= MAX_RULES as usize {
            return Err(format!("rule limit {MAX_RULES} reached"));
        }
        if let Some(p) = &m.exe {
            self.name_exe(p)?;
        }
        let id = self.next_id;
        self.next_id += 1;
        let rule =
            Rule { id, action, m, comment: comment.to_string(), hits: 0, hits_base: 0, temporary: false, until: None, origin: Origin::default() };
        self.rules.insert(at.min(self.rules.len()), rule);
        Ok(id)
    }

    /// Adds a rule from a UI: the rule menu, a question's answer or
    /// learning. Every UI path that makes rules comes here, so a rule like
    /// one in the table never ends up twice. With the same match:
    /// - `Place::Top` and `RuleTime::Always`: every such rule goes, of
    ///   either action. Allow on a blocked address replaces the block
    ///   instead of hiding it below.
    /// - Otherwise a rule of the same action with an end (timed, session)
    ///   goes: the new time wins. One without an end stays and nothing is
    ///   added: a timed rule must not end it.
    /// - `Place::Bottom` never removes a rule of the other action: the
    ///   older rule decided first and still does.
    ///
    /// A rule that is kept keeps its origin; a new one gets `origin`.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert(
        &mut self,
        action: Action,
        m: Match,
        comment: &str,
        time: RuleTime,
        place: Place,
        now: u64,
        origin: Origin,
    ) -> Result<Upserted, String> {
        let mut replaced = false;
        if place == Place::Top && time == RuleTime::Always {
            let same: Vec<u32> = self.rules.iter().filter(|r| r.m == m).map(|r| r.id).collect();
            replaced = !same.is_empty();
            for id in same {
                self.remove(id);
            }
        } else if let Some(r) = self.rules.iter().find(|r| r.m == m && r.action == action) {
            if !(r.temporary || r.until.is_some()) {
                return Ok(Upserted::Kept(r.id));
            }
            let id = r.id;
            self.remove(id);
            replaced = true;
        }
        let at = if place == Place::Top { 0 } else { usize::MAX };
        let id = self.insert(at, action, m, comment)?;
        self.set_origin(id, origin);
        if time == RuleTime::Session {
            self.set_temporary(id);
        }
        if let Some(secs) = time.secs() {
            self.set_until(id, Some(now + secs));
        }
        Ok(if replaced { Upserted::Replaced(id) } else { Upserted::Added(id) })
    }

    /// A UI block: a deny rule on top, so it wins over every other rule.
    pub fn block(&mut self, target: BlockTarget) -> Result<u32, String> {
        self.insert(0, Action::Deny, target.into(), "")
    }

    /// The deny rule with exactly this one-field match.
    pub fn find_block(&self, target: &BlockTarget) -> Option<&Rule> {
        let m = Match::from(target.clone());
        self.rules.iter().find(|r| r.action == Action::Deny && r.m == m)
    }

    pub fn set_origin(&mut self, id: u32, origin: Origin) {
        if let Some(r) = self.rules.iter_mut().find(|r| r.id == id) {
            r.origin = origin;
        }
    }

    pub fn set_temporary(&mut self, id: u32) {
        if let Some(r) = self.rules.iter_mut().find(|r| r.id == id) {
            r.temporary = true;
        }
    }

    /// Sets or clears the end time of rule `id`. False: no such rule.
    pub fn set_until(&mut self, id: u32, until: Option<u64>) -> bool {
        match self.rules.iter_mut().find(|r| r.id == id) {
            Some(r) => {
                r.until = until;
                true
            }
            None => false,
        }
    }

    /// Ids of the rules whose end time is `now` or earlier.
    pub fn expired(&self, now: u64) -> Vec<u32> {
        self.rules.iter().filter(|r| r.until.is_some_and(|u| u <= now)).map(|r| r.id).collect()
    }

    pub fn remove(&mut self, id: u32) -> Option<Rule> {
        let i = self.rules.iter().position(|r| r.id == id)?;
        let rule = self.rules.remove(i);
        if let Some(p) = &rule.m.exe {
            self.release_exe(p);
        }
        Some(rule)
    }

    /// Registers an exe id for `p` if it has none.
    fn name_exe(&mut self, p: &str) -> Result<(), String> {
        if !self.exe_ids.contains_key(p) {
            if self.exe_ids.len() >= MAX_RULES as usize {
                return Err(format!("{MAX_RULES} exes named by rules and limits: no more"));
            }
            self.next_exe_id += 1;
            self.exe_ids.insert(p.to_string(), self.next_exe_id);
        }
        Ok(())
    }

    /// Drops the exe id of `p` once no rule and no limit names it.
    fn release_exe(&mut self, p: &str) {
        if !self.rules.iter().any(|r| r.m.exe.as_deref() == Some(p)) && !self.limits.iter().any(|l| l.exe == p) {
            self.exe_ids.remove(p);
        }
    }

    /// Sets, changes or (both None) removes the bandwidth limit of `exe`.
    pub fn set_limit(&mut self, exe: &str, up_mb: Option<f64>, down_mb: Option<f64>, comment: &str) -> Result<String, String> {
        if up_mb.is_none() && down_mb.is_none() {
            let Some(i) = self.limits.iter().position(|l| l.exe == exe) else {
                return Err(format!("no limit for {}", crate::text::sanitize(exe)));
            };
            self.limits.remove(i);
            self.release_exe(exe);
            return Ok(format!("limit removed for {}", crate::text::sanitize(exe)));
        }
        Match { exe: Some(exe.to_string()), ..Match::default() }.check()?;
        for v in [up_mb, down_mb].into_iter().flatten() {
            limit_rate(v)?;
        }
        check_comment(comment)?;
        let l = match self.limits.iter().position(|l| l.exe == exe) {
            Some(i) => &mut self.limits[i],
            None => {
                if self.limits.len() >= MAX_RULES as usize {
                    return Err(format!("limit count {MAX_RULES} reached"));
                }
                self.name_exe(exe)?;
                let id = self.next_id;
                self.next_id += 1;
                self.limits.push(BandwidthLimit { id, exe: exe.to_string(), comment: comment.to_string(), ..Default::default() });
                self.limits.last_mut().unwrap()
            }
        };
        (l.up_mb, l.down_mb) = (up_mb, down_mb);
        if !comment.is_empty() {
            l.comment = comment.to_string();
        }
        Ok(format!("limit {} for {}", l.label(), crate::text::sanitize(exe)))
    }

    pub fn limit_of(&self, exe: &str) -> Option<&BandwidthLimit> {
        self.limits.iter().find(|l| same_exe(&l.exe, exe))
    }

    /// The LIMITS table: exe id, bytes/s up, bytes/s down (0: no limit).
    pub fn kernel_limits(&self) -> Vec<(u32, u64, u64)> {
        let rate = |v: Option<f64>| v.and_then(|v| limit_rate(v).ok()).unwrap_or(0);
        self.limits
            .iter()
            .filter_map(|l| Some((*self.exe_ids.get(&l.exe)?, rate(l.up_mb), rate(l.down_mb))))
            .collect()
    }

    /// Exe path -> exe id of every exe named by a rule or a limit.
    pub fn exe_ids(&self) -> &BTreeMap<String, u32> {
        &self.exe_ids
    }

    /// The kernel table, in match order.
    pub fn entries(&self) -> Vec<RuleEntry> {
        self.rules.iter().map(|r| self.entry(r)).collect()
    }

    fn entry(&self, r: &Rule) -> RuleEntry {
        let mut e = RuleEntry { action: r.action.kernel(), ..RuleEntry::default() };
        if let Some(d) = r.m.dir {
            e.fields |= RULE_DIR;
            e.dir = d.kernel();
        }
        if let Some((ip, len)) = r.m.net {
            e.fields |= RULE_NET;
            (e.family, e.addr) = addr_bytes(ip);
            e.prefix = len;
        }
        if let Some(p) = r.m.proto {
            e.fields |= RULE_PROTO;
            e.proto = p;
        }
        if let Some((lo, hi)) = r.m.ports {
            e.fields |= RULE_PORT;
            (e.port_lo, e.port_hi) = (lo, hi);
        }
        if let Some(p) = &r.m.exe {
            e.fields |= RULE_EXE;
            e.exe = self.exe_ids.get(p).copied().unwrap_or(0);
        }
        e
    }

    /// The first rule that matches traffic to `remote` by a process running
    /// `exe` ("" if unknown) on a connection opened in direction `dir`,
    /// with the kernel's match logic.
    pub fn first_match(&self, proto: u8, remote: SocketAddr, exe: &str, dir: Dir) -> Option<&Rule> {
        let exe = match self.exe_ids.get(exe) {
            Some(id) => *id,
            None if exe.contains('?') => self.exe_ids.iter().find(|(p, _)| same_exe(p, exe)).map_or(0, |(_, id)| *id),
            None => 0,
        };
        self.first_match_id(proto, remote, exe, dir)
    }

    /// [`Rules::first_match`] for the exact exe path `exe`, as the kernel
    /// matches it: a rule for another file that shows the same never
    /// matches. None: no program rule matches.
    pub fn first_match_exact(&self, proto: u8, remote: SocketAddr, exe: Option<&str>, dir: Dir) -> Option<&Rule> {
        let exe = exe.and_then(|e| self.exe_ids.get(e)).copied().unwrap_or(0);
        self.first_match_id(proto, remote, exe, dir)
    }

    fn first_match_id(&self, proto: u8, remote: SocketAddr, exe: u32, dir: Dir) -> Option<&Rule> {
        let remote = normalize(remote);
        let (family, addr) = addr_bytes(remote.ip());
        self.rules
            .iter()
            .find(|r| rule_matches(&self.entry(r), family, &addr, proto, remote.port(), exe, dir.kernel()))
    }

    /// Is this traffic denied, by a rule or the default? Ignores the
    /// kernel's exemptions (loopback, guard, DHCP).
    pub fn denies(&self, proto: u8, remote: SocketAddr, exe: &str, dir: Dir) -> bool {
        match self.first_match(proto, remote, exe, dir) {
            Some(r) => r.action == Action::Deny,
            None => (proto == IPPROTO_TCP || proto == IPPROTO_UDP) && self.default != Action::Allow,
        }
    }

    /// Does a deny rule block this exe entirely (no host, port or
    /// protocol in the rule)?
    pub fn denies_exe(&self, exe: &str) -> bool {
        !exe.is_empty()
            && self.rules.iter().any(|r| {
                r.action == Action::Deny
                    && r.m.exe.as_deref().is_some_and(|p| same_exe(p, exe))
                    && r.m.net.is_none()
                    && r.m.ports.is_none()
                    && r.m.proto.is_none()
            })
    }
}

/// Address family (4 or 6) and the address bytes, IPv4 in the first 4.
pub fn addr_bytes(ip: IpAddr) -> (u8, [u8; 16]) {
    let mut b = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => {
            b[..4].copy_from_slice(&v4.octets());
            (4, b)
        }
        IpAddr::V6(v6) => (6, v6.octets()),
    }
}

/// The exe ids, also under the real path of each exe (`real` resolves
/// symlinks), for comparing with /proc/<pid>/exe.
pub fn with_real_paths(
    exes: &BTreeMap<String, u32>,
    real: impl Fn(&str) -> Option<std::path::PathBuf>,
) -> BTreeMap<String, u32> {
    let mut out = exes.clone();
    for (path, id) in exes {
        if let Some(r) = real(path).and_then(|r| r.to_str().map(str::to_string)) {
            out.entry(r).or_insert(*id);
        }
    }
    out
}

/// Groups running processes by the exes rules name: exe id -> pids.
pub fn pids_by_exe(running: impl Iterator<Item = (u32, String)>, exes: &BTreeMap<String, u32>) -> Vec<(u32, Vec<u32>)> {
    let mut out: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (pid, exe) in running {
        if let Some(id) = exes.get(&exe) {
            out.entry(*id).or_default().push(pid);
        }
    }
    out.into_iter().collect()
}

/// A guarded remote endpoint: address, protocol, direction (DIR_*, 0 both).
pub type GuardEndpoint = (SocketAddr, u8, u8);

/// Endpoints that are never blocked: the SSH client of the session sockowl
/// runs in (TCP, both directions), and the DNS servers in resolv.conf
/// (port 53, UDP and TCP, outbound only). Loopback is guarded in the
/// kernel by address.
pub fn guard_endpoints(ssh_connection: Option<&str>, resolv_conf: &str) -> Vec<GuardEndpoint> {
    let mut out = Vec::new();
    // "client_ip client_port server_ip server_port": the client is the
    // remote end of the session on this host.
    if let Some(s) = ssh_connection {
        let mut f = s.split_whitespace();
        if let (Some(ip), Some(port)) = (f.next(), f.next())
            && let (Ok(ip), Ok(port)) = (ip.parse::<IpAddr>(), port.parse::<u16>())
        {
            out.push((normalize(SocketAddr::new(ip, port)), IPPROTO_TCP, 0));
        }
    }
    for line in resolv_conf.lines() {
        let mut f = line.split_whitespace();
        if f.next() == Some("nameserver")
            && let Some(ip) = f.next()
            // Drop a zone id such as fe80::1%eth0.
            && let Ok(ip) = ip.split('%').next().unwrap_or("").parse::<IpAddr>()
        {
            let ep = normalize(SocketAddr::new(ip, 53));
            out.push((ep, IPPROTO_UDP, DIR_OUT));
            out.push((ep, IPPROTO_TCP, DIR_OUT));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn quic_block_denies_only_outbound_udp_443_of_the_exe() {
        let mut r = Rules::default();
        r.block(BlockTarget::Quic("/usr/lib/firefox/firefox".into())).unwrap();
        assert_eq!(r.rules[0].to_string(), "deny out exe /usr/lib/firefox/firefox udp port 443");
        let ff = "/usr/lib/firefox/firefox";
        assert!(r.denies(IPPROTO_UDP, sa("1.1.1.1:443"), ff, Dir::Out));
        assert!(!r.denies(IPPROTO_TCP, sa("1.1.1.1:443"), ff, Dir::Out), "TCP stays");
        assert!(!r.denies(IPPROTO_UDP, sa("1.1.1.1:53"), ff, Dir::Out));
        assert!(!r.denies(IPPROTO_UDP, sa("1.1.1.1:443"), "/usr/bin/curl", Dir::Out));
        assert!(r.find_block(&BlockTarget::Quic(ff.into())).is_some());
    }

    #[test]
    fn blocks_match() {
        let mut r = Rules::default();
        r.block(BlockTarget::host("1.1.1.1".parse().unwrap())).unwrap();
        assert!(r.denies(IPPROTO_TCP, sa("1.1.1.1:443"), "", Dir::Out));
        assert!(r.denies(IPPROTO_UDP, sa("[::ffff:1.1.1.1]:53"), "", Dir::Out), "mapped v4");
        assert!(!r.denies(IPPROTO_TCP, sa("1.1.1.2:443"), "", Dir::Out));
        r.block(BlockTarget::Net("10.0.0.0".parse().unwrap(), 8)).unwrap();
        assert!(r.denies(IPPROTO_TCP, sa("10.200.3.4:1"), "", Dir::Out));
        assert!(!r.denies(IPPROTO_TCP, sa("11.0.0.1:1"), "", Dir::Out));
        r.block(BlockTarget::Net("2001:db8::".parse().unwrap(), 32)).unwrap();
        assert!(r.denies(IPPROTO_TCP, sa("[2001:db8:1::5]:80"), "", Dir::Out));
        r.block(BlockTarget::Port(IPPROTO_TCP, 25)).unwrap();
        assert!(r.denies(IPPROTO_TCP, sa("9.9.9.9:25"), "", Dir::Out));
        assert!(!r.denies(IPPROTO_UDP, sa("9.9.9.9:25"), "", Dir::Out));
    }

    #[test]
    fn client_input_is_checked_like_the_file() {
        let mut r = Rules::default();
        let net = |ip: &str, len| Match { net: Some((ip.parse().unwrap(), len)), ..Match::default() };
        assert!(r.insert(0, Action::Deny, net("10.1.0.0", 8), "").unwrap_err().contains("host bits"));
        r.insert(0, Action::Deny, net("10.0.0.0", 8), "").unwrap();
        let exe = Match { exe: Some("/usr/bin/x\u{1b}[2J".into()), ..Match::default() };
        assert!(r.insert(0, Action::Deny, exe, "").unwrap_err().contains("control"));
        assert!(r.insert(0, Action::Deny, net("10.0.0.0", 16), "a\nb").unwrap_err().contains("control"));
    }

    #[test]
    fn first_match_wins() {
        let mut r = Rules::default();
        let curl = || Match { exe: Some("/usr/bin/curl".into()), ..Match::default() };
        r.insert(9, Action::Deny, curl(), "").unwrap();
        // Inserted above the deny: curl may reach port 443 only.
        r.insert(0, Action::Allow, Match { ports: Some((443, 443)), proto: Some(IPPROTO_TCP), ..curl() }, "web")
            .unwrap();
        assert!(!r.denies(IPPROTO_TCP, sa("1.1.1.1:443"), "/usr/bin/curl", Dir::Out));
        assert_eq!(r.first_match(IPPROTO_TCP, sa("1.1.1.1:443"), "/usr/bin/curl", Dir::Out).unwrap().comment, "web");
        assert!(r.denies(IPPROTO_TCP, sa("1.1.1.1:80"), "/usr/bin/curl", Dir::Out));
        assert!(!r.denies(IPPROTO_TCP, sa("1.1.1.1:80"), "/usr/bin/wget", Dir::Out));
        assert!(!r.denies(IPPROTO_TCP, sa("1.1.1.1:80"), "", Dir::Out), "unknown exe never matches");
    }

    #[test]
    fn direction_and_default() {
        let mut r = Rules { default: Action::Deny, ..Rules::default() };
        r.insert(9, Action::Allow, Match { dir: Some(Dir::Out), ..Match::default() }, "").unwrap();
        assert!(!r.denies(IPPROTO_TCP, sa("1.1.1.1:443"), "", Dir::Out));
        assert!(r.denies(IPPROTO_TCP, sa("1.1.1.1:443"), "", Dir::In), "default deny for inbound");
        assert!(!r.denies(1, sa("1.1.1.1:0"), "", Dir::In), "default applies to tcp and udp only");
        let e = r.entries();
        assert_eq!((e[0].fields, e[0].dir, e[0].action), (RULE_DIR, DIR_OUT, ACTION_ALLOW));
    }

    #[test]
    fn display() {
        assert_eq!(BlockTarget::host("1.1.1.1".parse().unwrap()).to_string(), "host 1.1.1.1");
        assert_eq!(BlockTarget::Net("10.0.0.0".parse().unwrap(), 8).to_string(), "net 10.0.0.0/8");
        assert_eq!(BlockTarget::Port(IPPROTO_UDP, 53).to_string(), "udp port 53");
        assert_eq!(BlockTarget::Exe("/usr/bin/curl".into()).to_string(), "exe /usr/bin/curl");
        let m = Match {
            exe: Some("/usr/bin/curl".into()),
            proto: Some(IPPROTO_TCP),
            ports: Some((8000, 8100)),
            net: Some(("10.0.0.0".parse().unwrap(), 8)),
            dir: Some(Dir::In),
        };
        assert_eq!(m.to_string(), "in exe /usr/bin/curl tcp port 8000-8100 net 10.0.0.0/8");
        assert_eq!(Match::default().to_string(), "all traffic");
    }

    #[test]
    fn duplicates_limits_and_bad_fields_refused() {
        let mut r = Rules::default();
        r.block(BlockTarget::Port(IPPROTO_TCP, 1)).unwrap();
        assert!(r.block(BlockTarget::Port(IPPROTO_TCP, 1)).is_err());
        assert!(r.insert(0, Action::Allow, BlockTarget::Port(IPPROTO_TCP, 1).into(), "").is_ok(), "other action");
        assert!(r.block(BlockTarget::Exe("curl".into())).is_err(), "relative path");
        assert!(r.block(BlockTarget::Exe(format!("/{}", "a".repeat(300)))).is_err(), "too long");
        assert!(r.block(BlockTarget::Net("1.0.0.0".parse().unwrap(), 33)).is_err());
        let zero = Match { ports: Some((0, 5)), ..Match::default() };
        assert!(r.insert(0, Action::Deny, zero, "").is_err());
        let mut full = Rules::default();
        for p in 1..=MAX_RULES {
            full.block(BlockTarget::Port(IPPROTO_UDP, p as u16)).unwrap();
        }
        assert!(full.block(BlockTarget::Port(IPPROTO_TCP, 1)).unwrap_err().contains("limit"));
    }

    /// The kernel's walk over a server name (sni_byte and sni_blocked),
    /// on the host.
    fn kernel_blocks(map: &std::collections::HashMap<u64, u8>, name: &str) -> bool {
        use sockowl_common::{FNV_OFFSET, SNI_BELOW, SNI_SELF, sni_step};
        let mut h = FNV_OFFSET;
        for c in name.bytes().rev() {
            if c == b'.' && map.get(&h).is_some_and(|f| f & SNI_BELOW != 0) {
                return true;
            }
            h = sni_step(h, c);
        }
        map.get(&h).is_some_and(|f| f & SNI_SELF != 0)
    }

    #[test]
    fn kernel_server_name_blocks_match_like_userspace() {
        let mut r = Rules::default();
        r.add_host("ads.example.com", "").unwrap();
        r.add_host("*.tracker.net", "").unwrap();
        let names: std::collections::HashSet<String> = ["doubleclick.net".to_string(), "com".to_string()].into();
        r.add_blocklist("/etc/sockowl/lists/a.txt", "", Ok((names, 0))).unwrap();
        let map = r.sni_entries();
        assert_eq!(map.len(), 4);
        for name in [
            "ads.example.com",
            "x.ads.example.com",
            "example.com",
            "tracker.net",
            "a.b.tracker.net",
            "nottracker.net",
            "doubleclick.net",
            "AD.DoubleClick.NET",
            "google.com",
            "com",
        ] {
            let user = r.host_blocked(name);
            assert_eq!(kernel_blocks(&map, name), user, "{name}: userspace says {user}");
        }
        assert!(kernel_blocks(&map, "AD.DoubleClick.NET"));
        assert!(!kernel_blocks(&map, "x.ads.example.com"), "an exact host block does not cover names below");
    }

    #[test]
    fn limits_share_exe_ids_with_rules() {
        let mut r = Rules::default();
        let a = r.block(BlockTarget::Exe("/usr/bin/curl".into())).unwrap();
        assert_eq!(r.set_limit("/usr/bin/curl", None, Some(5.0), "").unwrap(), "limit ↓5 MB/s for /usr/bin/curl");
        r.set_limit("/usr/bin/steam", Some(0.5), Some(20.0), "games").unwrap();
        assert_eq!(r.kernel_limits(), vec![(1, 0, 5_000_000), (2, 500_000, 20_000_000)]);
        r.remove(a).unwrap();
        assert_eq!(r.exe_ids().get("/usr/bin/curl"), Some(&1), "the limit still names curl");
        r.set_limit("/usr/bin/curl", Some(1.0), Some(1.0), "").unwrap();
        assert_eq!(r.limits.len(), 2, "changed, not added");
        assert_eq!(r.limit_of("/usr/bin/curl").unwrap().label(), "↓1 ↑1 MB/s");
        assert_eq!(r.set_limit("/usr/bin/curl", None, None, "").unwrap(), "limit removed for /usr/bin/curl");
        assert!(!r.exe_ids().contains_key("/usr/bin/curl"));
        assert!(r.set_limit("/usr/bin/curl", None, None, "").is_err());
        assert!(r.set_limit("curl", Some(1.0), None, "").is_err(), "relative path");
        assert!(r.set_limit("/usr/bin/x", Some(0.0), None, "").is_err());
        assert!(r.set_limit("/usr/bin/x", Some(f64::NAN), None, "").is_err());
        assert!(r.set_limit("/usr/bin/x", None, Some(20_000.0), "").is_err());
        assert_eq!(r.limit_of("/usr/bin/steam").unwrap().comment, "games");
    }

    /// Limit replies name the exe in its shown form: no bidi, invisible or
    /// control character goes back to the terminal.
    #[test]
    fn limit_replies_show_the_sanitized_exe() {
        let mut r = Rules::default();
        let exe = "/usr/bin/cu\u{202e}rl";
        assert_eq!(r.set_limit(exe, Some(1.0), Some(1.0), "").unwrap(), "limit ↓1 ↑1 MB/s for /usr/bin/cu?rl");
        assert_eq!(r.set_limit(exe, None, None, "").unwrap(), "limit removed for /usr/bin/cu?rl");
        assert_eq!(r.set_limit("/x\u{1b}[2J", None, None, "").unwrap_err(), "no limit for /x?[2J");
    }

    #[test]
    fn upsert_never_makes_a_rule_twice() {
        let m = || Match { exe: Some("/usr/bin/curl".into()), ..Match::default() };
        let other = Match { ports: Some((22, 22)), ..Match::default() };
        let mut r = Rules::default();
        r.insert(0, Action::Allow, other.clone(), "").unwrap();
        // Session rule, then a timed one like it: the time wins, on top.
        let a = r.upsert(Action::Deny, m(), "", RuleTime::Session, Place::Top, 100, Origin::default()).unwrap();
        assert!(matches!(a, Upserted::Added(_)));
        let b = r.upsert(Action::Deny, m(), "", RuleTime::Hour, Place::Top, 100, Origin::default()).unwrap();
        assert!(matches!(b, Upserted::Replaced(_)));
        assert_eq!((r.rules.len(), r.rules[0].until, r.rules[0].temporary), (2, Some(3700), false));
        // Always replaces it, and an allow always replaces a deny too.
        r.upsert(Action::Deny, m(), "", RuleTime::Always, Place::Top, 100, Origin::default()).unwrap();
        assert_eq!((r.rules.len(), r.rules[0].until), (2, None));
        r.upsert(Action::Allow, m(), "", RuleTime::Always, Place::Top, 100, Origin::default()).unwrap();
        assert_eq!((r.rules.len(), r.rules[0].action), (2, Action::Allow));
        // A timed rule does not end one without an end.
        let k = r.upsert(Action::Allow, m(), "", RuleTime::Day, Place::Top, 100, Origin::default()).unwrap();
        assert!(!k.added());
        assert_eq!((r.rules.len(), r.rules[0].until), (2, None));
        // Learning: at the end, a rule like an older one is kept.
        assert!(!r.upsert(Action::Allow, other.clone(), "", RuleTime::Always, Place::Bottom, 100, Origin::default()).unwrap().added());
        let p80 = Match { ports: Some((80, 80)), ..Match::default() };
        r.upsert(Action::Allow, p80.clone(), "", RuleTime::Always, Place::Bottom, 100, Origin::default()).unwrap();
        assert_eq!(r.rules.last().unwrap().m, p80);
        // At the end, the other action's rule stays: it decided first.
        r.upsert(Action::Deny, p80.clone(), "", RuleTime::Always, Place::Bottom, 100, Origin::default()).unwrap();
        assert_eq!(r.rules.iter().filter(|x| x.m == p80).count(), 2);
    }

    #[test]
    fn origins_read_their_text_and_a_kept_rule_keeps_its_origin() {
        let all = [
            (Origin::default(), "local"),
            (Origin::Local { user: "j".into() }, "local:j"),
            (Origin::Ask { user: "1000".into() }, "ask:1000"),
            (Origin::Learn { user: "j".into() }, "learn:j"),
            (Origin::File, "file"),
            (Origin::Controller { name: "admin:laptop".into() }, "controller:admin:laptop"),
            (Origin::Auto { cause: "timer".into() }, "auto:timer"),
        ];
        for (o, text) in all {
            assert_eq!(o.to_string(), text);
            assert_eq!(Origin::parse(text), Ok(o.clone()), "{text}");
            assert_eq!(Origin::from(wire::Origin::from(&o)), o, "wire");
        }
        assert!(Origin::parse("file:x").is_err());
        assert!(Origin::parse("remote:j").unwrap_err().contains("use local, ask"));
        assert!(Origin::parse("local:a\u{202e}b").unwrap_err().contains("control or format"));
        let m = Match { ports: Some((22, 22)), ..Match::default() };
        let mut r = Rules::default();
        let ask = Origin::Ask { user: "j".into() };
        r.upsert(Action::Allow, m.clone(), "", RuleTime::Always, Place::Top, 100, ask.clone()).unwrap();
        let k = r.upsert(Action::Allow, m, "", RuleTime::Day, Place::Top, 100, Origin::Local { user: "root".into() }).unwrap();
        assert!(!k.added());
        assert_eq!(r.rules[0].origin, ask);
    }

    #[test]
    fn real_exe_paths_match_their_shown_form() {
        let real = "/tmp/cu\u{200b}rl";
        assert!(same_exe(real, "/tmp/cu?rl"), "the UI shows ? for the hidden character");
        assert!(same_exe("/usr/bin/curl", "/usr/bin/curl"));
        assert!(!same_exe("/usr/bin/curl", "/usr/bin/cur?"));
        let m = Match { exe: Some(real.into()), ..Match::default() };
        assert_eq!(m.to_string(), "exe /tmp/cu?rl", "shown without the hidden character");
        let mut r = Rules::default();
        r.insert(0, Action::Deny, m, "").unwrap();
        assert!(r.denies_exe("/tmp/cu?rl"));
        assert!(r.denies(IPPROTO_TCP, "192.0.2.1:443".parse().unwrap(), "/tmp/cu?rl", Dir::Out));
    }

    #[test]
    fn exe_ids_shared_and_released() {
        let mut r = Rules::default();
        let a = r.block(BlockTarget::Exe("/usr/bin/curl".into())).unwrap();
        let m = Match { exe: Some("/usr/bin/curl".into()), ports: Some((443, 443)), ..Match::default() };
        let b = r.insert(0, Action::Allow, m, "").unwrap();
        let w = r.block(BlockTarget::Exe("/usr/bin/wget".into())).unwrap();
        assert_eq!(r.exe_ids().get("/usr/bin/curl"), Some(&1));
        assert_eq!(r.exe_ids().get("/usr/bin/wget"), Some(&2));
        r.remove(a).unwrap();
        assert_eq!(r.exe_ids().get("/usr/bin/curl"), Some(&1), "still named by the allow rule");
        r.remove(b).unwrap();
        assert!(!r.exe_ids().contains_key("/usr/bin/curl"));
        r.block(BlockTarget::Exe("/usr/bin/nc".into())).unwrap();
        assert_eq!(r.exe_ids().get("/usr/bin/nc"), Some(&3), "ids never reused");
        assert!(r.denies_exe("/usr/bin/wget") && !r.denies_exe("/usr/bin/curl"));
        r.remove(w).unwrap();
    }

    #[test]
    fn compiles_to_entries() {
        let mut r = Rules::default();
        r.block(BlockTarget::Exe("/usr/bin/curl".into())).unwrap();
        r.block(BlockTarget::Net("10.0.0.0".parse().unwrap(), 8)).unwrap();
        r.block(BlockTarget::Port(IPPROTO_UDP, 53)).unwrap();
        let e = r.entries();
        assert_eq!(e[0], RuleEntry { fields: RULE_PROTO | RULE_PORT, proto: IPPROTO_UDP, port_lo: 53, port_hi: 53, action: ACTION_DENY, ..Default::default() });
        assert_eq!((e[1].fields, e[1].family, e[1].prefix, e[1].addr[0]), (RULE_NET, 4, 8, 10));
        assert_eq!((e[2].fields, e[2].exe), (RULE_EXE, 1));
    }

    #[test]
    fn comments_are_short_and_plain() {
        assert!(check_comment("github.com").is_ok());
        assert!(check_comment(&"x".repeat(MAX_COMMENT + 1)).unwrap_err().contains("longer"));
        assert!(check_comment("a\u{202E}b").is_err(), "bidi override");
        assert!(check_comment("a\u{200B}b").is_err(), "zero width");
        assert!(check_comment("a\nb").is_err());
    }

    #[test]
    fn guard_from_ssh_and_resolv_conf() {
        let g = guard_endpoints(
            Some("192.168.1.20 51234 192.168.1.5 22"),
            "# comment\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\noptions edns0\nsearch lan\n",
        );
        let out = |a| [(sa(a), IPPROTO_UDP, DIR_OUT), (sa(a), IPPROTO_TCP, DIR_OUT)];
        let mut want = vec![(sa("192.168.1.20:51234"), IPPROTO_TCP, 0)];
        want.extend(out("127.0.0.53:53"));
        want.extend(out("[fe80::1]:53"));
        assert_eq!(g, want, "resolvers outbound only");
        assert!(guard_endpoints(Some("garbage"), "").is_empty());
    }

    #[test]
    fn host_patterns_match_names_and_subdomains() {
        assert!(host_matches("ads.example.com", "ADS.example.com."));
        assert!(!host_matches("ads.example.com", "x.ads.example.com"));
        assert!(host_matches("*.example.com", "example.com"));
        assert!(host_matches("*.example.com", "a.b.example.com"));
        assert!(!host_matches("*.example.com", "badexample.com"));
        assert_eq!(host_pattern(" *.Example.COM. ").unwrap(), "*.example.com");
        assert!(host_pattern("a b.com").is_err());
        assert!(host_pattern("*.").is_err());
        assert!(host_pattern("x.*.com").is_err());
        let mut r = Rules::default();
        let id = r.add_host("*.example.com", "ads").unwrap();
        assert!(r.add_host("*.EXAMPLE.com", "").is_err(), "duplicate");
        assert!(r.host_blocked("cdn.example.com"));
        assert_eq!(r.remove_host(id).as_deref(), Some("*.example.com"));
        assert!(!r.host_blocked("cdn.example.com"));
    }

    #[test]
    fn only_a_whole_exe_block_marks_the_process() {
        let mut r = Rules::default();
        let curl = || Match { exe: Some("/usr/bin/curl".into()), ..Match::default() };
        r.insert(0, Action::Deny, Match { ports: Some((25, 25)), proto: Some(IPPROTO_TCP), ..curl() }, "").unwrap();
        assert!(!r.denies_exe("/usr/bin/curl"), "port-only rule");
        r.insert(0, Action::Deny, Match { dir: Some(Dir::Out), ..curl() }, "").unwrap();
        assert!(r.denies_exe("/usr/bin/curl"));
    }

    #[test]
    fn rule_path_through_a_symlink_matches_the_real_exe() {
        let mut exes = BTreeMap::new();
        exes.insert("/usr/sbin/twingated".to_string(), 7);
        let real = |p: &str| p.strip_prefix("/usr/sbin/").map(|n| std::path::PathBuf::from(format!("/usr/bin/{n}")));
        let all = with_real_paths(&exes, real);
        let got = pids_by_exe([(42, "/usr/bin/twingated".to_string())].into_iter(), &all);
        assert_eq!(got, vec![(7, vec![42])]);
    }

    #[test]
    fn running_processes_grouped_by_exe() {
        let mut exes = BTreeMap::new();
        exes.insert("/usr/bin/curl".to_string(), 3);
        exes.insert("/usr/bin/wget".to_string(), 4);
        let running = [(10, "/usr/bin/curl"), (11, "/usr/bin/bash"), (12, "/usr/bin/curl")];
        let got = pids_by_exe(running.iter().map(|(p, e)| (*p, e.to_string())), &exes);
        assert_eq!(got, vec![(3, vec![10, 12])]);
    }
}
