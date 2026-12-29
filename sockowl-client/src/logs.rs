//! The Log tab on wire types: the connection log and the DNS log, newest
//! first, with filter, the diff that keeps each line by its number in the
//! ring, and the requests that block one part of a line.
//!
//! The reference is the terminal UI: `App::log_rows` and `App::dns_rows`
//! in `sockowl/src/app.rs`, `draw_log` and `draw_dns` in
//! `sockowl/src/ui/logs.rs`, and `BlockLogEntry`, `BlockDnsName` and
//! `log_block` in `sockowl/src/client.rs`. Nothing here knows Slint.

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
};

use sockowl_proto::{
    RawStr,
    local::{
        BlockTarget, Dir, DnsEntry, LogKind,
        current::{LogEvent, Request, Snapshot},
    },
    rawstr,
};

use crate::{
    conns::{human, punycode},
    state::Ring,
};

/// A line of a log table, built from one ring entry.
pub trait Line: PartialEq {
    type Entry;
    /// The filter of the table: the lower-case text of the filter field
    /// for the logs, a compiled display filter for the capture.
    type Filter: Default + PartialEq + std::fmt::Debug;
    /// `n` is the entry's number in the ring ([`Ring::numbered`]).
    fn new(n: u64, e: &Self::Entry) -> Self;
    /// The identity of the line: its number in the ring.
    fn n(&self) -> u64;
    /// The line passes the filter. For the logs: any column contains the
    /// text, as the terminal UI's filter.
    fn matches(&self, filter: &Self::Filter) -> bool;
}

/// The date and time of Unix seconds in UTC, "2026-12-27 10:00:00", as
/// the terminal UI's Time column.
pub fn utc(secs: u64) -> String {
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The date of a day since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`, as `rulefile::civil_from_days` of the terminal UI).
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if m <= 2 {
            yoe + era * 400 + 1
        } else {
            yoe + era * 400
        },
        m,
        d,
    )
}

fn proto_name(p: u8) -> &'static str {
    match p {
        6 => "tcp",
        17 => "udp",
        _ => "ip",
    }
}

fn contains(fields: &[&str], needle: &str) -> bool {
    needle.is_empty() || fields.iter().any(|f| f.to_lowercase().contains(needle))
}

/// One line of the connection log. Text fields hold the `shown()` form:
/// filter and requests use it. The screen gets [`rawstr::display`] of
/// them ([`LogRow::cells`], [`LogRow::detail`]).
#[derive(Debug, Clone, PartialEq)]
pub struct LogRow {
    pub n: u64,
    pub time: String,
    /// "new", "closed" or "denied", as the terminal UI.
    pub event: &'static str,
    /// "out", "in" or empty.
    pub dir: &'static str,
    pub proto: u8,
    pub remote: IpAddr,
    pub port: u16,
    pub host: String,
    pub pid: u32,
    pub comm: String,
    pub exe: String,
    pub ppid: u32,
    pub parent: String,
    pub up: u64,
    pub down: u64,
}

/// The cells of a connection log line, in column order, for the screen.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LogCells {
    pub time: String,
    pub event: String,
    pub dir: String,
    pub proto: String,
    pub remote: String,
    pub host: String,
    pub pid: String,
    pub bytes: String,
    pub program: String,
    pub denied: bool,
    pub closed: bool,
}

impl Line for LogRow {
    type Entry = LogEvent;
    type Filter = String;

    fn new(n: u64, e: &LogEvent) -> Self {
        LogRow {
            n,
            time: utc(e.time),
            event: match e.kind {
                LogKind::Opened => "new",
                LogKind::Closed => "closed",
                LogKind::Denied => "denied",
            },
            dir: match e.dir {
                Some(Dir::Out) => "out",
                Some(Dir::In) => "in",
                None => "",
            },
            proto: e.proto,
            remote: e.remote,
            port: e.port,
            host: e.host.shown(),
            pid: e.pid,
            comm: e.comm.shown(),
            exe: e.exe.shown(),
            ppid: e.ppid,
            parent: e.parent.shown(),
            up: e.up,
            down: e.down,
        }
    }

    fn n(&self) -> u64 {
        self.n
    }

    fn matches(&self, needle: &String) -> bool {
        let (remote, port, pid) = (
            self.remote.to_string(),
            self.port.to_string(),
            self.pid.to_string(),
        );
        contains(
            &[
                self.event,
                self.dir,
                proto_name(self.proto),
                &remote,
                &port,
                &self.host,
                &pid,
                &self.comm,
                &self.exe,
                &self.time,
                &self.parent,
            ],
            needle,
        )
    }
}

impl LogRow {
    /// The Program cell. What the program cannot choose comes first, so a
    /// cut keeps it: the exe, then `comm` (any text the program sets),
    /// then the parent. The terminal UI writes "comm (exe) < parent".
    fn program(&self) -> String {
        let mut p = if self.exe.is_empty() {
            self.comm.clone()
        } else {
            format!("{} ({})", self.exe, self.comm)
        };
        if !self.parent.is_empty() {
            p = format!("{p} < {}", self.parent);
        }
        p
    }

    fn bytes(&self) -> String {
        if (self.up, self.down) == (0, 0) {
            String::new()
        } else {
            format!("{}↑ {}↓", human(self.up as f64), human(self.down as f64))
        }
    }

    /// Every cell through `display()`.
    pub fn cells(&self) -> LogCells {
        let d = |s: &str| rawstr::display(s);
        LogCells {
            time: self.time.clone(),
            event: self.event.into(),
            dir: self.dir.into(),
            proto: proto_name(self.proto).into(),
            remote: SocketAddr::new(self.remote, self.port).to_string(),
            host: d(&self.host),
            pid: if self.pid == 0 {
                "?".into()
            } else {
                self.pid.to_string()
            },
            bytes: self.bytes(),
            program: d(&self.program()),
            denied: self.event == "denied",
            closed: self.event == "closed",
        }
    }

    /// The detail pane: the line in full (`display()` form).
    pub fn detail(&self) -> String {
        let d = |s: &str| rawstr::display(s);
        let or_dash = |s: &str| if s.is_empty() { "-".into() } else { d(s) };
        let mut lines = vec![format!(
            "{} UTC  {} {} {} {}",
            self.time,
            self.event,
            self.dir,
            proto_name(self.proto),
            SocketAddr::new(self.remote, self.port)
        )];
        if !self.host.is_empty() {
            let mut l = format!("name {}", d(&self.host));
            if let Some(p) = punycode(&self.host) {
                l.push_str(&format!(", punycode {}", d(&p)));
            }
            lines.push(l);
        }
        let pid = |p: u32| if p == 0 { "?".into() } else { p.to_string() };
        lines.push(format!(
            "pid {}   exe {}   comm {}",
            pid(self.pid),
            or_dash(&self.exe),
            or_dash(&self.comm)
        ));
        if self.ppid != 0 || !self.parent.is_empty() {
            lines.push(format!(
                "parent pid {}   exe {}",
                pid(self.ppid),
                or_dash(&self.parent)
            ));
        }
        let bytes = self.bytes();
        if !bytes.is_empty() {
            lines.push(bytes);
        }
        lines.push(self.targets());
        lines.join("\n")
    }

    /// What each block button toggles for this line, from the values its
    /// request carries ([`block`]).
    pub fn targets(&self) -> String {
        let d = |s: &str| rawstr::display(s);
        let ip = self.remote.to_canonical();
        let addr = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
        let port = match (self.proto, self.port) {
            (p @ (6 | 17), port) if port != 0 => format!("{} port {port}", proto_name(p)),
            _ => "none".into(),
        };
        let or_none = |s: &str| if s.is_empty() { "none".into() } else { d(s) };
        format!(
            "buttons act on: address {addr}; port {port}; hostname {}; program {}",
            or_none(&self.host),
            or_none(&self.exe)
        )
    }
}

/// The part of a connection log line to block (the terminal UI's `b`,
/// `B`, `H`, `P` in the Log tab).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    Addr,
    Port,
    Host,
    Exe,
}

/// The request that blocks one part of a log line, as `log_block` of the
/// terminal UI. Address, port and program toggle: a second click lifts
/// the block. Built from the line's address and port, the `shown()` form
/// of its host, and the exact path of its exe, never from the cut text.
/// The line has only the `shown()` form of the exe: its exact path comes
/// from the newest snapshot's `exe_paths` ([`crate::procs::exact_exe`]),
/// and without one nothing is sent.
pub fn block(r: &LogRow, part: Block, s: Option<&Snapshot>) -> Result<Request, String> {
    match part {
        Block::Addr => {
            let ip = r.remote.to_canonical();
            Ok(Request::ToggleBlock(BlockTarget::Net(
                ip,
                if ip.is_ipv4() { 32 } else { 128 },
            )))
        }
        Block::Port => match (r.proto, r.port) {
            (6 | 17, 0) => Err("this line has no port".into()),
            (p @ (6 | 17), port) => Ok(Request::ToggleBlock(BlockTarget::Port(p, port))),
            _ => Err(format!(
                "no port block for protocol {:?}",
                proto_name(r.proto)
            )),
        },
        Block::Host if r.host.is_empty() => {
            Err("no hostname known for this line: block its address".into())
        }
        Block::Host => Ok(Request::BlockHost {
            pattern: r.host.as_str().into(),
            comment: "from the connection log".into(),
        }),
        Block::Exe if r.exe.is_empty() => {
            Err("exe unknown for this line: block its address".into())
        }
        Block::Exe => {
            let paths = s.into_iter().flat_map(|s| s.exe_paths.values());
            match crate::procs::exact_exe(&r.exe, paths.map(RawStr::as_bytes)) {
                Some(p) => Ok(Request::ToggleBlock(BlockTarget::Exe(p))),
                None => Err(
                    "the exact path of this exe is not known now (characters shown as ?, and no running program, or two, show like it): nothing sent"
                        .into(),
                ),
            }
        }
    }
}

/// One DNS answer. Text fields hold the `shown()` form.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsRow {
    pub n: u64,
    pub time: String,
    pub program: String,
    pub pid: Option<u32>,
    pub server: IpAddr,
    pub name: String,
    pub qtype: String,
    pub rcode: String,
    pub answers: Vec<String>,
    pub blocked: bool,
}

/// The cells of a DNS line, in column order, for the screen.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DnsCells {
    pub time: String,
    pub program: String,
    pub name: String,
    pub qtype: String,
    pub result: String,
    pub server: String,
    pub blocked: bool,
    /// The answer is not "ok".
    pub failed: bool,
}

impl Line for DnsRow {
    type Entry = DnsEntry;
    type Filter = String;

    fn new(n: u64, e: &DnsEntry) -> Self {
        DnsRow {
            n,
            time: utc(e.time),
            program: e.program.shown(),
            pid: e.pid,
            server: e.server,
            name: e.name.shown(),
            qtype: e.qtype.shown(),
            rcode: e.rcode.shown(),
            answers: e.answers.iter().map(|a| a.shown()).collect(),
            blocked: e.blocked,
        }
    }

    fn n(&self) -> u64 {
        self.n
    }

    fn matches(&self, needle: &String) -> bool {
        let (server, pid) = (
            self.server.to_string(),
            self.pid.map(|p| p.to_string()).unwrap_or_default(),
        );
        let blocked = if self.blocked { "blocked" } else { "" };
        contains(
            &[
                &self.program,
                &pid,
                &server,
                &self.name,
                &self.qtype,
                &self.rcode,
                &self.answers.join(" "),
                blocked,
            ],
            needle,
        )
    }
}

impl DnsRow {
    /// The rcode, "no address", or the answers (`DnsEntry::result` of the
    /// terminal UI).
    pub fn result(&self) -> String {
        if self.rcode != "ok" {
            self.rcode.clone()
        } else if self.answers.is_empty() {
            "no address".into()
        } else {
            self.answers.join(" ")
        }
    }

    /// Every cell through `display()`. The Program cell puts the pid
    /// first, then the file name (the terminal UI: "name (pid)").
    pub fn cells(&self) -> DnsCells {
        let d = |s: &str| rawstr::display(s);
        let file = std::path::Path::new(&self.program)
            .file_name()
            .map_or(self.program.clone(), |n| n.to_string_lossy().into_owned());
        let program = match self.pid {
            Some(p) => format!("pid {p}: {file}"),
            None => file,
        };
        let result = if self.blocked {
            format!("blocked: {}", self.result())
        } else {
            self.result()
        };
        DnsCells {
            time: self.time.clone(),
            program: d(&program),
            name: d(&self.name),
            qtype: d(&self.qtype),
            result: d(&result),
            server: self.server.to_string(),
            blocked: self.blocked,
            failed: self.rcode != "ok",
        }
    }

    /// The detail pane: the line in full (`display()` form).
    pub fn detail(&self) -> String {
        let d = |s: &str| rawstr::display(s);
        let mut name = format!("name {}", d(&self.name));
        if let Some(p) = punycode(&self.name) {
            name.push_str(&format!(", punycode {}", d(&p)));
        }
        let pid = self.pid.map_or("?".into(), |p| p.to_string());
        let mut lines = vec![
            format!(
                "{} UTC  {} from server {}",
                self.time,
                d(&self.qtype),
                self.server
            ),
            name,
            format!("pid {pid}   program {}", d(&self.program)),
            format!("result {}", d(&self.result())),
        ];
        if self.blocked {
            lines.push("blocked by a host block or block list".into());
        }
        lines.push(format!("Block name acts on: {}", d(&self.name)));
        lines.join("\n")
    }
}

/// Block the name of a DNS line (the terminal UI's `b` in the DNS log):
/// a host block with the `shown()` form of the name.
pub fn block_name(r: &DnsRow) -> Request {
    Request::BlockHost {
        pattern: r.name.as_str().into(),
        comment: "from the DNS log".into(),
    }
}

/// One change to the window's model of a log table.
#[derive(Debug, PartialEq)]
pub enum LogOp<'a, R> {
    /// Keep the first `n` rows: the older ones left the ring.
    Truncate(usize),
    /// Put these rows, newest first, on top.
    Prepend(&'a [R]),
    /// Replace every row (a new filter).
    Reset(&'a [R]),
}

/// The lines the window shows, newest first, and the selected one, kept
/// by their number in the ring. The selection never moves to another
/// line.
///
/// An update costs what changed, not the ring's size: a row is built once
/// per ring entry ([`Line::new`]), new rows go on top in one
/// [`LogOp::Prepend`], and rows whose entries left the ring go from the
/// end ([`LogOp::Truncate`]). While the table is frozen (the pointer is
/// over the list, or a line is selected) nothing goes on top, so no row
/// moves to another index; the new entries wait and are counted
/// ([`Table::pending`]). Removal from the end moves no row either.
#[derive(Debug)]
pub struct Table<R: Line> {
    rows: VecDeque<R>,
    selected: Option<u64>,
    /// Ring entries below this number have been looked at.
    next: u64,
    /// `pushed` and length of the ring at the newest update.
    applied: Option<(u64, usize)>,
    filter: R::Filter,
    dirty: bool,
    hover: bool,
    /// Apply the waiting entries at the next update, frozen or not.
    show: bool,
    pending: u64,
    built: u64,
}

impl<R: Line> Default for Table<R> {
    fn default() -> Self {
        Table {
            rows: VecDeque::new(),
            selected: None,
            next: 0,
            applied: None,
            filter: R::Filter::default(),
            dirty: false,
            hover: false,
            show: false,
            pending: 0,
            built: 0,
        }
    }
}

impl<R: Line<Filter = String>> Table<R> {
    /// A new filter text takes effect at the next update.
    pub fn set_filter(&mut self, f: &str) {
        self.set_filter_to(f.to_lowercase());
    }
}

impl<R: Line> Table<R> {
    pub fn rows(&self) -> &VecDeque<R> {
        &self.rows
    }

    /// A new filter takes effect at the next update.
    pub fn set_filter_to(&mut self, f: R::Filter) {
        if f != self.filter {
            self.filter = f;
            self.dirty = true;
        }
    }

    /// The pointer is over the list (or left it).
    pub fn set_hover(&mut self, hover: bool) {
        if hover != self.hover {
            self.hover = hover;
            self.applied = None;
        }
    }

    /// No row moves: the pointer is over the list or a line is selected.
    pub fn frozen(&self) -> bool {
        self.hover || self.selected.is_some()
    }

    /// The user asks for the waiting lines (a click outside the list):
    /// the next update puts them on top, also with a line selected. Not
    /// while the pointer is over the list.
    pub fn show_pending(&mut self) {
        if !self.hover && self.pending > 0 {
            self.show = true;
            self.applied = None;
        }
    }

    /// New entries that wait while the table is frozen (before the
    /// filter).
    pub fn pending(&self) -> u64 {
        self.pending
    }

    /// Rows built so far ([`Line::new`] calls).
    pub fn built(&self) -> u64 {
        self.built
    }

    /// Whether the ring, the filter or the freeze changed since the newest
    /// update.
    pub fn stale(&self, ring: &Ring<R::Entry>) -> bool {
        self.dirty || self.applied != Some((ring.pushed, ring.items.len()))
    }

    pub fn select(&mut self, i: usize) {
        if let Some(r) = self.rows.get(i) {
            self.selected = Some(r.n());
            self.applied = None;
        }
    }

    pub fn unselect(&mut self) {
        self.selected = None;
        self.applied = None;
    }

    pub fn selected(&self) -> Option<usize> {
        let n = self.selected?;
        self.rows.iter().position(|r| r.n() == n)
    }

    /// The selected line, only while it is shown.
    pub fn selected_row(&self) -> Option<&R> {
        self.selected().map(|i| &self.rows[i])
    }

    fn build(&mut self, ring: &Ring<R::Entry>, from: u64) -> Vec<R> {
        let mut new: Vec<R> = ring.since(from).map(|(n, e)| R::new(n, e)).collect();
        self.built += new.len() as u64;
        new.retain(|r| r.matches(&self.filter));
        new.reverse();
        new
    }

    /// Brings the shown lines up to the ring and calls `apply` for each
    /// change.
    pub fn update(&mut self, ring: &Ring<R::Entry>, mut apply: impl FnMut(LogOp<R>)) {
        let first = ring.pushed - ring.items.len() as u64;
        self.applied = Some((ring.pushed, ring.items.len()));
        if std::mem::take(&mut self.dirty) {
            self.rows = self.build(ring, first).into();
            self.next = ring.pushed;
            self.pending = 0;
            self.show = false;
            apply(LogOp::Reset(self.rows.make_contiguous()));
        } else {
            let before = self.rows.len();
            while self.rows.back().is_some_and(|r| r.n() < first) {
                self.rows.pop_back();
            }
            if self.rows.len() < before {
                apply(LogOp::Truncate(self.rows.len()));
            }
            // A selected line that left the ring leaves no selection, and
            // no longer holds the list.
            if self.selected().is_none() {
                self.selected = None;
            }
            let from = self.next.max(first);
            if !self.frozen() || std::mem::take(&mut self.show) {
                let new = self.build(ring, from);
                self.next = ring.pushed;
                self.pending = 0;
                if !new.is_empty() {
                    apply(LogOp::Prepend(&new));
                    for r in new.into_iter().rev() {
                        self.rows.push_front(r);
                    }
                }
            } else {
                self.pending = ring.pushed - from;
            }
        }
        if self.selected().is_none() {
            self.selected = None;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
