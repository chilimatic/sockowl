//! Ask mode on wire types: the open questions of the snapshot, the
//! question the user picked with its destination, scope and time, the
//! delay before Allow works, and the `Answer` request.
//!
//! The reference is the terminal UI: `draw_ask` in
//! `sockowl/src/ui/overlays.rs`, `Action::Answer` in
//! `sockowl/src/client.rs` and `Prompt::rule_match` in
//! `sockowl/src/ask.rs`. The rules are "Ask mode rules" in
//! `docs/DESKTOP-UI.md`: a question can be timed by the program that asks
//! it, so nothing here moves the user's pick to another question, and
//! Allow waits [`ARM_DELAY`] after what it would answer changed. Nothing
//! here knows Slint.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use sockowl_proto::{
    RawStr,
    local::{
        Answer, AskId, Dest, DestId, Dir, Match, Prompt, Reply, RuleTime, Scope, current::Request,
    },
    rawstr,
};

use crate::{
    diff::{self, Op},
    rules,
};

/// Allow does nothing for this long after the shown question, its
/// destination, scope or time changed, or the window showed again.
pub const ARM_DELAY: Duration = Duration::from_secs(1);

/// The window's text for an answer that lost the race: the question was
/// answered in the terminal UI or a notification, or timed out.
pub const ALREADY_ANSWERED: &str = "already answered (elsewhere or timed out): nothing done";

/// One open question. `since`, `selected` and `scope` of the wire prompt
/// are cleared: the age changes with every snapshot, and the daemon's
/// destination and scope follow other clients' answers. The window keeps
/// its own pick ([`Asks`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub q: Prompt,
}

/// What [`Row::layout`] compares: exe, pid, `comm`, user, and each
/// destination with its name.
type Layout<'a> = (
    &'a RawStr,
    u32,
    &'a RawStr,
    &'a RawStr,
    Vec<(DestId, Option<&'a RawStr>)>,
);

/// The cells of a question row, for the screen. A cell is cut at its end
/// when it is too wide, so the parts a program cannot choose come first.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Cells {
    /// The exe: the main label. The file name, then the directory
    /// ("curl   in /usr/bin"); the detail pane has the full path.
    pub exe: String,
    /// pid, user, then `comm`: secondary.
    pub who: String,
    pub dests: String,
}

impl Row {
    fn new(p: &Prompt) -> Self {
        let mut q = p.clone();
        q.since = 0;
        q.selected = 0;
        q.scope = Scope::Program;
        Row { q }
    }

    pub fn id(&self) -> AskId {
        self.q.id
    }

    fn has_exe(&self) -> bool {
        !self.q.exe.is_empty()
    }

    /// What a change of the question would change on the screen or in an
    /// answer: the program and the set of destinations with their names.
    /// Not the connections: a program that retries adds one with each
    /// try, and Allow would never work.
    fn layout(&self) -> Layout<'_> {
        let q = &self.q;
        let dests = q
            .dests
            .iter()
            .map(|d| (dest_id(d), d.host.as_ref()))
            .collect();
        (&q.exe, q.pid, &q.comm, &q.user, dests)
    }

    /// The exe path in full (`display()` form), or why there is none.
    fn exe_full(&self) -> String {
        if self.has_exe() {
            self.q.exe.display()
        } else if self.q.pid == 0 {
            "unknown process (no local socket: forwarded, container or VM traffic)".into()
        } else {
            "exe unknown".into()
        }
    }

    /// Every cell through `display()`.
    pub fn cells(&self) -> Cells {
        let q = &self.q;
        let exe = if self.has_exe() {
            // Split the shown() form: display() may cut the path.
            let path = q.exe.shown();
            match path.rsplit_once('/') {
                Some((dir, name)) => format!(
                    "{}   in {}",
                    rawstr::display(name),
                    rawstr::display(if dir.is_empty() { "/" } else { dir })
                ),
                None => rawstr::display(&path),
            }
        } else {
            self.exe_full()
        };
        let user = if q.user.is_empty() {
            "-".into()
        } else {
            q.user.display()
        };
        let conns: usize = q.dests.iter().map(|d| d.conns.len()).sum();
        Cells {
            exe,
            who: format!("pid {}, user {user}: {}", q.pid, q.comm.display()),
            dests: format!("{conns} connections to {} destinations", q.dests.len()),
        }
    }
}

fn proto_name(p: u8) -> &'static str {
    match p {
        6 => "tcp",
        17 => "udp",
        _ => "ip",
    }
}

fn dest_id(d: &Dest) -> DestId {
    DestId {
        remote: d.remote,
        port: d.port,
        proto: d.proto,
    }
}

/// One destination line, `display()` form: "1.1.1.1  tcp 443  ×2
/// example.com". The name comes last: a long one is cut, never the
/// address.
pub fn dest_label(d: &Dest) -> String {
    let mut s = format!(
        "{}  {} {}  ×{}",
        d.remote,
        proto_name(d.proto),
        d.port,
        d.conns.len()
    );
    if let Some(h) = &d.host {
        s.push_str("  ");
        s.push_str(&h.display());
    }
    s
}

/// The next time of a rule answer: until sockowld stops, 1 hour, always.
pub fn next_time(t: &RuleTime) -> RuleTime {
    match t {
        RuleTime::Session => RuleTime::Hour,
        RuleTime::Hour => RuleTime::Always,
        RuleTime::Always | RuleTime::Day => RuleTime::Session,
    }
}

pub fn time_label(t: &RuleTime) -> &'static str {
    match t {
        RuleTime::Session => "until sockowld stops",
        RuleTime::Hour => "for 1 hour",
        RuleTime::Day => "for 1 day",
        RuleTime::Always => "always",
    }
}

fn next_scope(s: &Scope) -> Scope {
    match s {
        Scope::Program => Scope::Port,
        Scope::Port => Scope::Destination,
        Scope::Destination => Scope::Program,
    }
}

/// The text from the daemon's reply to a request. An `Answer` that lost
/// the race gets [`ALREADY_ANSWERED`]; the rest is the reply as sent
/// (`display()` form). sockowld answers a capture that started or
/// stopped with an empty text; the window says what happened, as the
/// terminal UI does.
pub fn reply_text(r: &Reply) -> String {
    let msg = r.msg.shown();
    match r.req {
        Request::StartCapture { .. } if msg.is_empty() => {
            return "capture started: see the Capture tab".into();
        }
        Request::StopCapture { .. } if msg.is_empty() => return "capture stopped".into(),
        _ => {}
    }
    if matches!(r.req, Request::Answer { .. })
        && (msg.starts_with("question already answered or timed out")
            || msg.starts_with("destination already answered"))
    {
        return ALREADY_ANSWERED.into();
    }
    r.msg.display()
}

/// The questions the window shows and the user's pick, kept by `AskId`.
///
/// The pick is the question, a destination of it, the scope and the time.
/// It never moves to another question or destination: when the picked one
/// goes away there is none, and no answer is built until the user picks
/// again. New questions go at the end of the list.
#[derive(Debug)]
pub struct Asks {
    rows: Vec<Row>,
    selected: Option<AskId>,
    dest: Option<DestId>,
    scope: Scope,
    time: RuleTime,
    /// Allow works from this time on.
    armed: Option<Instant>,
    applied: u64,
}

impl Default for Asks {
    fn default() -> Self {
        Asks {
            rows: Vec::new(),
            selected: None,
            dest: None,
            scope: Scope::Program,
            time: RuleTime::Session,
            armed: None,
            applied: 0,
        }
    }
}

impl Asks {
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// Whether snapshot number `snapshots` waits for a diff.
    pub fn stale(&self, snapshots: u64) -> bool {
        snapshots != self.applied
    }

    pub fn selected(&self) -> Option<usize> {
        let id = self.selected?;
        self.rows.iter().position(|r| r.id() == id)
    }

    /// The selected question, only while it is open.
    pub fn selected_row(&self) -> Option<&Row> {
        self.selected().map(|i| &self.rows[i])
    }

    /// The picked destination of the selected question and its index.
    pub fn picked(&self) -> Option<(usize, &Dest)> {
        let id = self.dest.as_ref()?;
        self.selected_row()?
            .q
            .dests
            .iter()
            .enumerate()
            .find(|(_, d)| dest_id(d) == *id)
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn time(&self) -> &RuleTime {
        &self.time
    }

    fn arm(&mut self, now: Instant) {
        self.armed = Some(now + ARM_DELAY);
    }

    /// Starts the Allow delay again, as for a changed question: the window
    /// showed again after it was hidden.
    pub fn rearm(&mut self, now: Instant) {
        if self.selected.is_some() {
            self.arm(now);
        }
    }

    /// Selects the question at `i` of the shown rows, with its first
    /// destination, the program scope (destination without an exe) and the time
    /// "until sockowld stops". A click on the selected question changes
    /// nothing.
    pub fn select(&mut self, i: usize, now: Instant) {
        let Some(r) = self.rows.get(i) else { return };
        if self.selected == Some(r.id()) {
            return;
        }
        self.selected = Some(r.id());
        self.dest = r.q.dests.first().map(dest_id);
        // Without an exe a rule covers every process: the narrowest scope.
        self.scope = if r.has_exe() {
            Scope::Program
        } else {
            Scope::Destination
        };
        self.time = RuleTime::Session;
        self.arm(now);
    }

    /// Picks destination `i` of the selected question.
    pub fn pick_dest(&mut self, i: usize, now: Instant) {
        let Some(d) = self.selected_row().and_then(|r| r.q.dests.get(i)) else {
            return;
        };
        let id = dest_id(d);
        if self.dest.as_ref() != Some(&id) {
            self.dest = Some(id);
            self.arm(now);
        }
    }

    pub fn next_scope(&mut self, now: Instant) {
        if self.selected_row().is_some() {
            self.scope = next_scope(&self.scope);
            self.arm(now);
        }
    }

    pub fn next_time(&mut self, now: Instant) {
        if self.selected_row().is_some() {
            self.time = next_time(&self.time);
            self.arm(now);
        }
    }

    /// Diffs the questions of a snapshot (number `snapshots`) against the
    /// shown ones and calls `apply` for each change. Questions still open
    /// keep their place; new ones go at the end. When the selected
    /// question changed, Allow waits again; when it or its picked
    /// destination went away, there is no pick.
    pub fn update(
        &mut self,
        questions: &[Prompt],
        snapshots: u64,
        now: Instant,
        apply: impl FnMut(Op<Row>),
    ) {
        self.applied = snapshots;
        let place: HashMap<AskId, usize> = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id(), i))
            .collect();
        let mut new: Vec<Row> = questions.iter().map(Row::new).collect();
        // Stable: new questions keep the daemon's order among themselves.
        new.sort_by_key(|r| place.get(&r.id()).copied().unwrap_or(usize::MAX));
        let before = self.selected_row().cloned();
        diff::update(&mut self.rows, new, false, Row::id, apply);
        match (before, self.selected_row()) {
            (_, None) => {
                self.selected = None;
                self.dest = None;
                self.armed = None;
            }
            (Some(b), Some(a)) if b.layout() == a.layout() => {}
            (_, Some(_)) => {
                if self.picked().is_none() {
                    self.dest = None;
                }
                self.arm(now);
            }
        }
    }

    /// How long Allow still waits; None when it works or nothing is
    /// picked.
    pub fn allow_wait(&self, now: Instant) -> Option<Duration> {
        self.picked()?;
        let t = self.armed?;
        (t > now).then(|| t - now)
    }

    /// Whether a question and a destination are picked: Deny once works.
    pub fn can_answer(&self) -> bool {
        self.picked().is_some()
    }

    /// Whether a rule answer works: without an exe there is no program
    /// rule (it would match all traffic).
    pub fn can_rule(&self) -> bool {
        self.selected_row()
            .is_some_and(|r| r.has_exe() || self.scope != Scope::Program)
            && self.can_answer()
    }

    /// Whether Allow works now: something is picked and the delay is over.
    pub fn allow_ready(&self, now: Instant) -> bool {
        self.can_answer() && self.armed.is_some_and(|t| now >= t)
    }

    fn who(&self) -> &'static str {
        if self.selected_row().is_some_and(|r| !r.has_exe()) {
            "any process"
        } else {
            "this program"
        }
    }

    /// What a rule answer covers, for the button text.
    pub fn scope_label(&self) -> String {
        let who = self.who();
        match (&self.scope, self.picked()) {
            (Scope::Program, _) => format!("{who} to any destination"),
            (Scope::Port, Some((_, d))) => {
                format!("{who} to {} port {}, any host", proto_name(d.proto), d.port)
            }
            (Scope::Port, None) => format!("{who} to the selected port, any host"),
            (Scope::Destination, _) => format!("{who} to the selected destination"),
        }
    }

    /// The text of the rule buttons: the scope and the time are in it.
    pub fn rule_label(&self, allow: bool) -> String {
        format!(
            "{} {} {}",
            if allow { "Allow" } else { "Deny" },
            self.scope_label(),
            time_label(&self.time)
        )
    }

    /// The rule a rule answer adds, as the Rules tab shows it; None
    /// without an exe in the program scope. `Prompt::rule_match` of the
    /// terminal UI on wire types.
    pub fn rule_match(&self) -> Option<Match> {
        let r = self.selected_row()?;
        let (_, d) = self.picked()?;
        let exe = r.has_exe().then(|| RawStr::from(r.q.exe.shown()));
        let dir = Some(Dir::Out);
        Some(match self.scope {
            Scope::Program if exe.is_none() => return None,
            Scope::Program => Match {
                net: None,
                proto: None,
                ports: None,
                exe,
                dir,
            },
            Scope::Port => Match {
                net: None,
                proto: Some(d.proto),
                ports: Some((d.port, d.port)),
                exe,
                dir,
            },
            Scope::Destination => Match {
                net: Some((d.remote, if d.remote.is_ipv4() { 32 } else { 128 })),
                proto: Some(d.proto),
                ports: Some((d.port, d.port)),
                exe,
                dir,
            },
        })
    }

    /// The detail pane: the selected question in full (`display()` form)
    /// and the rule a rule answer adds.
    pub fn detail(&self) -> String {
        let Some(r) = self.selected_row() else {
            return String::new();
        };
        let c = r.cells();
        let rule = match self.rule_match() {
            Some(m) => format!("rule: {}", rawstr::display(&rules::match_label(&m))),
            None if self.picked().is_none() => "pick a destination".into(),
            None => "process unknown: no program rule, pick port or destination".into(),
        };
        let mut lines = vec![r.exe_full(), c.who, c.dests];
        if let Some((_, d)) = self.picked() {
            lines.push(format!("selected: {}", dest_label(d)));
        }
        lines.push(rule);
        lines.join("\n")
    }

    /// The `Answer` for the shown pick. `once` answers only the waiting
    /// connections of the picked destination; otherwise a rule of the
    /// picked scope and time. It carries the id of the selected question
    /// as received, the `shown()` form of its exe and the picked
    /// destination. Allow is refused until the delay is over.
    pub fn request(&self, allow: bool, once: bool, now: Instant) -> Result<Request, String> {
        let r = self.selected_row().ok_or("no question selected")?;
        let (_, d) = self.picked().ok_or("no destination selected")?;
        if allow && !self.allow_ready(now) {
            return Err(format!(
                "Allow works {} s after the question shows or changes",
                ARM_DELAY.as_secs()
            ));
        }
        let answer = if once {
            Answer::Once { allow }
        } else if self.can_rule() {
            Answer::Rule {
                allow,
                time: self.time.clone(),
            }
        } else {
            return Err("process unknown: no program rule, pick port or destination".into());
        };
        Ok(Request::Answer {
            question: r.q.id,
            exe: RawStr::from(r.q.exe.shown()),
            dest: dest_id(d),
            scope: self.scope.clone(),
            answer,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
