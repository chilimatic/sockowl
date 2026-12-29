//! The Rules tab on wire types: one row per rule with its origin, the
//! host ledger status and the fleet guard entries above them, the diff that keeps rows by rule `id`,
//! and the requests `RemoveRule`, `SetRuleTimer` and `SaveRules`.
//!
//! The reference is the terminal UI: `draw_rules` in
//! `sockowl/src/ui/rules.rs`, the `Display` of `Match` and `Origin` in
//! `sockowl/src/rules.rs`, and `RemoveRule`, `CycleRuleTimer` and
//! `SaveRules` in `sockowl/src/client.rs`. Nothing here knows Slint.

use std::time::{SystemTime, UNIX_EPOCH};

use sockowl_proto::{
    RawStr,
    local::{
        Action, Dir, FleetGuard, KeySource, Match, Origin, Rule,
        current::{Request, Snapshot},
        rule_hash,
    },
    rawstr,
};

use crate::diff::{self, Op};

/// One rule. Text fields hold the `shown()` form; the screen gets
/// [`rawstr::display`] of them ([`Row::cells`], [`Row::detail`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// The rule as the shown snapshot has it: the hash of a request is
    /// computed from it, so the daemon refuses the request if the rule
    /// changed since.
    pub rule: Rule,
    /// Position in the table, from 1: the kernel matches in this order.
    pub number: usize,
    /// "allow", "deny tmp", "allow 59m".
    pub action: String,
    /// What the rule matches, as `Match` of the terminal UI shows it.
    pub what: String,
    pub comment: String,
    /// "local:j", "ask:j", "file", "controller:hub".
    pub origin: String,
}

/// The cells of a rule row, for the screen.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Cells {
    pub number: String,
    pub action: String,
    pub what: String,
    pub comment: String,
    pub origin: String,
    pub hits: String,
    pub deny: bool,
}

impl Row {
    pub fn id(&self) -> u32 {
        self.rule.id
    }

    /// Every cell through `display()`.
    pub fn cells(&self) -> Cells {
        let d = |s: &str| rawstr::display(s);
        Cells {
            number: self.number.to_string(),
            action: d(&self.action),
            what: d(&self.what),
            comment: d(&self.comment),
            origin: d(&self.origin),
            hits: self.rule.hits.to_string(),
            deny: self.rule.action == Action::Deny,
        }
    }

    /// The detail pane: what the cells elide, in full (`display()` form).
    pub fn detail(&self) -> String {
        let d = |s: &str| rawstr::display(s);
        let mut lines = vec![format!(
            "#{}  {} {}",
            self.number,
            d(&self.action),
            d(&self.what)
        )];
        if !self.comment.is_empty() {
            lines.push(format!("comment {}", d(&self.comment)));
        }
        lines.push(format!(
            "origin {}   hits {}",
            d(&self.origin),
            self.rule.hits
        ));
        lines.join("\n")
    }
}

/// Unix seconds now, as `rules::unix_now` of the terminal UI.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The rows of the snapshot's rules, in table order. `now` (Unix seconds)
/// gives the time left of timed rules.
pub fn rows(s: &Snapshot, now: u64) -> Vec<Row> {
    s.rules
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| Row {
            rule: r.clone(),
            number: i + 1,
            action: action_label(r, now),
            what: match_label(&r.m),
            comment: r.comment.shown(),
            origin: origin_label(&r.origin),
        })
        .collect()
}

/// The host ledger status (read-only, step S21) and the fleet guard
/// entries, as the terminal UI's `guard (fleet)` rows. They are not
/// rules: no request names them, and they cannot be selected.
pub fn fleet_rows(s: &Snapshot) -> Vec<String> {
    ledger_rows(s)
        .into_iter()
        .chain(s.fleet_guard.iter().map(|g| match g {
            FleetGuard::Out(ep) => format!("guard (fleet)  out tcp {ep}"),
            FleetGuard::In(port) => format!("guard (fleet)  in tcp port {port}"),
        }))
        .collect()
}

/// The ledger of a fleet host: its revision (the counter of changes that
/// are not automatic, and the start of the rule-set hash), where its key
/// is sealed, and a problem if there is one. Nothing on a host without a
/// fleet. Text fields hold the `shown()` form.
pub fn ledger_rows(s: &Snapshot) -> Vec<String> {
    let Some(l) = &s.ledger else {
        return Vec::new();
    };
    let key = match l.key {
        Some(KeySource::HostTpm2) => "key host+tpm2",
        Some(KeySource::Host) => "key host (no TPM)",
        None => "key unknown",
    };
    let rev = match &l.revision {
        Some(r) => {
            let hash = r.hash.to_string();
            format!("revision {}  {}", r.counter, &hash[..hash.len().min(12)])
        }
        None => "not open".into(),
    };
    let mut rows = vec![format!("ledger  {rev}  {key}")];
    if let Some(p) = &l.problem {
        rows.push(format!("ledger  problem: {}", p.shown()));
    }
    rows
}

/// The Action cell: "allow", "deny tmp", "allow 59m".
pub fn action_label(r: &Rule, now: u64) -> String {
    let mut s = match r.action {
        Action::Allow => "allow",
        Action::Deny => "deny",
        Action::Ask => "ask",
    }
    .to_string();
    if r.temporary {
        s.push_str(" tmp");
    }
    if let Some(u) = r.until {
        s.push(' ');
        s.push_str(&time_left(u, now));
    }
    s
}

/// `rules::time_left` of the terminal UI.
pub fn time_left(until: u64, now: u64) -> String {
    let s = until.saturating_sub(now);
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s.div_ceil(60)),
        3600..172_800 => format!("{}h", s.div_ceil(3600)),
        _ => format!("{}d", s.div_ceil(86_400)),
    }
}

fn proto_name(p: u8) -> &'static str {
    match p {
        6 => "tcp",
        17 => "udp",
        _ => "ip",
    }
}

/// The `Display` of `Match` in the terminal UI, with the exe in its
/// `shown()` form.
pub fn match_label(m: &Match) -> String {
    let mut parts = Vec::new();
    match m.dir {
        Some(Dir::Out) => parts.push("out".to_string()),
        Some(Dir::In) => parts.push("in".to_string()),
        None => {}
    }
    if let Some(p) = &m.exe {
        parts.push(format!("exe {}", p.shown()));
    }
    match (m.proto, m.ports) {
        (Some(p), Some((lo, hi))) if lo == hi => parts.push(format!("{} port {lo}", proto_name(p))),
        (Some(p), Some((lo, hi))) => parts.push(format!("{} port {lo}-{hi}", proto_name(p))),
        (Some(p), None) => parts.push(proto_name(p).to_string()),
        (None, Some((lo, hi))) if lo == hi => parts.push(format!("port {lo}")),
        (None, Some((lo, hi))) => parts.push(format!("port {lo}-{hi}")),
        (None, None) => {}
    }
    match m.net {
        Some((ip, len)) if len == if ip.is_ipv4() { 32 } else { 128 } => {
            parts.push(format!("host {ip}"))
        }
        Some((ip, len)) => parts.push(format!("net {ip}/{len}")),
        None => {}
    }
    if parts.is_empty() {
        return "all traffic".into();
    }
    parts.join(" ")
}

/// The `Display` of `Origin` in the terminal UI: "local:j", "file".
pub fn origin_label(o: &Origin) -> String {
    let (kind, value): (&str, &RawStr) = match o {
        Origin::Local { user } => ("local", user),
        Origin::Ask { user } => ("ask", user),
        Origin::Learn { user } => ("learn", user),
        Origin::File => return "file".into(),
        Origin::Controller { name } => ("controller", name),
        Origin::Auto { cause } => ("auto", cause),
    };
    if value.is_empty() {
        kind.into()
    } else {
        format!("{kind}:{}", value.shown())
    }
}

fn hash(r: &Rule) -> Result<sockowl_proto::Hash, String> {
    rule_hash(r).map_err(|e| format!("rule {} has no hash: {e}", r.id))
}

/// Remove a rule (`d`). It carries the id and the hash of the rule as the
/// shown snapshot has it.
pub fn remove(r: &Row) -> Result<Request, String> {
    Ok(Request::RemoveRule {
        id: r.rule.id,
        hash: hash(&r.rule)?,
    })
}

/// The next end time of `t`: none, then 1 hour, then 1 day, then none
/// again (`next_timer` of the terminal UI).
pub fn next_timer(until: Option<u64>, now: u64) -> Option<u64> {
    const HOUR: u64 = 3600;
    const DAY: u64 = 86_400;
    match until.map(|u| u.saturating_sub(now)) {
        None => Some(HOUR),
        Some(left) if left <= HOUR => Some(DAY),
        Some(_) => None,
    }
}

/// Step the end time of a rule (`t`), with the id and hash of the shown
/// rule.
pub fn timer(r: &Row, now: u64) -> Result<Request, String> {
    Ok(Request::SetRuleTimer {
        id: r.rule.id,
        hash: hash(&r.rule)?,
        secs: next_timer(r.rule.until, now),
    })
}

/// The rows the window shows and the selected rule, kept by rule `id`.
/// See [`crate::conns::Table`]: the same diff, and the selection never
/// moves to another rule.
#[derive(Debug, Default)]
pub struct Table {
    rows: Vec<Row>,
    fleet: Vec<String>,
    /// The selected rule. When it is no longer shown, there is no
    /// selection.
    selected: Option<u32>,
    applied: u64,
}

impl Table {
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn fleet(&self) -> &[String] {
        &self.fleet
    }

    /// Whether snapshot number `snapshots` waits for a diff.
    pub fn stale(&self, snapshots: u64) -> bool {
        snapshots != self.applied
    }

    /// Selects the rule at `i` of the shown rows.
    pub fn select(&mut self, i: usize) {
        if let Some(r) = self.rows.get(i) {
            self.selected = Some(r.id());
        }
    }

    pub fn selected(&self) -> Option<usize> {
        let id = self.selected?;
        self.rows.iter().position(|r| r.id() == id)
    }

    /// The selected rule, only while it is shown.
    pub fn selected_row(&self) -> Option<&Row> {
        self.selected().map(|i| &self.rows[i])
    }

    /// Diffs the rules of `s` (number `snapshots`) against the shown ones
    /// and calls `apply` for each change. Returns whether the fleet guard
    /// entries changed.
    pub fn update(
        &mut self,
        s: &Snapshot,
        snapshots: u64,
        now: u64,
        apply: impl FnMut(Op<Row>),
    ) -> bool {
        self.applied = snapshots;
        diff::update(&mut self.rows, rows(s, now), false, Row::id, apply);
        if self.selected().is_none() {
            self.selected = None;
        }
        let fleet = fleet_rows(s);
        let changed = fleet != self.fleet;
        self.fleet = fleet;
        changed
    }
}

#[cfg(test)]
pub(crate) mod tests;
