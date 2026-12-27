//! The Log tab on wire types: the connection log and the DNS log, newest
//! first, with filter, the diff that keeps each line by its number in the
//! ring, and the requests that block one part of a line.
//!
//! The reference is the terminal UI: `App::log_rows` and `App::dns_rows`
//! in `sockowl/src/app.rs`, `draw_log` and `draw_dns` in
//! `sockowl/src/ui/logs.rs`, and `BlockLogEntry`, `BlockDnsName` and
//! `log_block` in `sockowl/src/client.rs`. Nothing here knows Slint.

use std::net::{IpAddr, SocketAddr};

use sockowl_proto::{
    local::{
        BlockTarget, Dir, DnsEntry, LogKind,
        current::{LogEvent, Request},
    },
    rawstr,
};

use crate::{
    conns::{human, punycode},
    diff::{self, Op},
    state::Ring,
};

/// A line of a log table, built from one ring entry.
pub trait Line: PartialEq {
    type Entry;
    /// `n` is the entry's number in the ring ([`Ring::numbered`]).
    fn new(n: u64, e: &Self::Entry) -> Self;
    /// The identity of the line: its number in the ring.
    fn n(&self) -> u64;
    /// Any column contains `needle` (lower case), as the terminal UI's
    /// filter.
    fn matches(&self, needle: &str) -> bool;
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

    fn matches(&self, needle: &str) -> bool {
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
        lines.join("\n")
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
/// the block. Built from the line's address and port and the `shown()`
/// form of its host and exe, never from the cut text.
pub fn block(r: &LogRow, part: Block) -> Result<Request, String> {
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
        Block::Exe => Ok(Request::ToggleBlock(BlockTarget::Exe(
            r.exe.as_str().into(),
        ))),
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

    fn matches(&self, needle: &str) -> bool {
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

/// The lines the window shows and the selected one, kept by their number
/// in the ring. See [`crate::conns::Table`]: the same diff, and the
/// selection never moves to another line.
#[derive(Debug)]
pub struct Table<R> {
    rows: Vec<R>,
    selected: Option<u64>,
    /// `pushed` and length of the ring at the newest diff.
    applied: Option<(u64, usize)>,
    /// Lower case.
    filter: String,
    dirty: bool,
}

impl<R> Default for Table<R> {
    fn default() -> Self {
        Table {
            rows: Vec::new(),
            selected: None,
            applied: None,
            filter: String::new(),
            dirty: false,
        }
    }
}

impl<R: Line> Table<R> {
    pub fn rows(&self) -> &[R] {
        &self.rows
    }

    /// A new filter takes effect at the next diff.
    pub fn set_filter(&mut self, f: &str) {
        let f = f.to_lowercase();
        if f != self.filter {
            self.filter = f;
            self.dirty = true;
        }
    }

    /// Whether the ring or the filter changed since the newest diff.
    pub fn stale(&self, ring: &Ring<R::Entry>) -> bool {
        self.dirty || self.applied != Some((ring.pushed, ring.items.len()))
    }

    pub fn select(&mut self, i: usize) {
        if let Some(r) = self.rows.get(i) {
            self.selected = Some(r.n());
        }
    }

    pub fn unselect(&mut self) {
        self.selected = None;
    }

    pub fn selected(&self) -> Option<usize> {
        let n = self.selected?;
        self.rows.iter().position(|r| r.n() == n)
    }

    /// The selected line, only while it is shown.
    pub fn selected_row(&self) -> Option<&R> {
        self.selected().map(|i| &self.rows[i])
    }

    /// Diffs the ring's lines, newest first, against the shown ones and
    /// calls `apply` for each change.
    pub fn update(&mut self, ring: &Ring<R::Entry>, apply: impl FnMut(Op<R>)) {
        let new: Vec<R> = ring
            .numbered()
            .rev()
            .map(|(n, e)| R::new(n, e))
            .filter(|r| r.matches(&self.filter))
            .collect();
        let reset = self.dirty;
        self.applied = Some((ring.pushed, ring.items.len()));
        self.dirty = false;
        diff::update(&mut self.rows, new, reset, R::n, apply);
        if self.selected().is_none() {
            self.selected = None;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
