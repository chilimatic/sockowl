//! The Connections table on wire types: rows, filter, sort, the diff
//! that keeps rows by `FlowKey`, and the `ToggleBlock` requests of a row.
//!
//! The reference is the terminal UI: `App::conn_rows` in
//! `sockowl/src/app.rs`, `draw_conns` in `sockowl/src/ui/tables.rs` and
//! `ToggleBlockRemote`/`ToggleBlockPort` in `sockowl/src/client.rs`. It
//! works on internal types; this module re-implements it on wire types
//! (see "Shared client logic" in `docs/DESKTOP-UI.md`). Nothing here knows
//! Slint.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use sockowl_proto::{
    RawStr,
    local::{BlockTarget, Flow, FlowKey, Kind, OwnerSource, current::Request, current::Snapshot},
    rawstr,
};

/// `DIR_IN` and `ACTION_DENY` of `sockowl-common` (`ConnState`), which
/// the desktop does not depend on.
const DIR_IN: u8 = 2;
const ACTION_DENY: u8 = 2;

/// The sort orders of the terminal UI's `s` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sort {
    /// Up plus down rate, highest first; then total.
    #[default]
    Rate,
    /// Total bytes, highest first.
    Total,
    /// Process name, then remote.
    Process,
}

/// What the user chose above the table.
#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    /// Case-insensitive part of any column, as the terminal UI's `/`.
    pub filter: String,
    pub sort: Sort,
    /// Remote as hostname when known (the terminal UI's `h`).
    pub show_hosts: bool,
    /// Flows on bridges and veth peers (the terminal UI's `v`).
    pub show_virtual: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            filter: String::new(),
            sort: Sort::Rate,
            show_hosts: true,
            show_virtual: false,
        }
    }
}

/// The identity of a row: every field of its `FlowKey`.
pub type Id = ([u8; 16], [u8; 16], u32, u16, u16, u8, u8);

pub fn id(k: &FlowKey) -> Id {
    (
        k.local_addr,
        k.remote_addr,
        k.ifindex,
        k.local_port,
        k.remote_port,
        k.proto,
        k.family,
    )
}

/// One row. Text fields hold the `shown()` form: filter and sort use it,
/// as the terminal UI does. The screen gets [`rawstr::display`] of them
/// ([`Row::cells`], [`Row::detail`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub key: FlowKey,
    pub process: String,
    pub pid: String,
    pub proto: &'static str,
    pub local: String,
    pub remote: String,
    pub iface: String,
    pub state: String,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub total: u64,
    /// The kernel denied the connection.
    pub blocked: bool,
    pub exe: String,
    pub user: String,
    pub unit: String,
    pub host: Option<String>,
    pub host_source: String,
    /// Remote address and port, also when `remote` shows the hostname.
    pub remote_addr: String,
    /// Where the owner came from; empty: no owner.
    pub source: &'static str,
    /// "opened out, allowed" from the kernel's connection state.
    pub verdict: String,
}

/// The cells of a row, in column order, for the screen.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Cells {
    pub process: String,
    pub pid: String,
    pub proto: String,
    pub local: String,
    pub remote: String,
    pub iface: String,
    pub state: String,
    pub up: String,
    pub down: String,
    pub total: String,
    pub blocked: bool,
}

impl Row {
    pub fn id(&self) -> Id {
        id(&self.key)
    }

    /// Every cell through `display()`. The window elides them by width;
    /// [`Row::detail`] has the long values in full.
    pub fn cells(&self) -> Cells {
        let d = |s: &str| rawstr::display(s);
        Cells {
            process: d(&self.process),
            pid: d(&self.pid),
            proto: self.proto.into(),
            local: d(&self.local),
            remote: d(&self.remote),
            iface: d(&self.iface),
            state: d(&self.state),
            up: rate(self.tx_rate),
            down: rate(self.rx_rate),
            total: human(self.total as f64),
            blocked: self.blocked,
        }
    }

    /// The detail pane: the full `display()` form of the values that
    /// cells cut, as the terminal UI's line under the table.
    pub fn detail(&self) -> String {
        let d = |s: &str| rawstr::display(s);
        let or_dash = |s: &str| if s.is_empty() { "-".into() } else { d(s) };
        let mut lines = vec![format!(
            "{}  {}  {}",
            d(&self.process),
            self.proto,
            d(&self.remote_addr)
        )];
        if let Some(h) = &self.host {
            let mut l = format!("name {} (from {})", d(h), d(&self.host_source));
            if let Some(p) = punycode(h) {
                l.push_str(&format!(", punycode {}", d(&p)));
            }
            lines.push(l);
        }
        if self.source.is_empty() {
            lines.push("owner unknown".into());
        } else {
            lines.push(format!("exe {}", or_dash(&self.exe)));
            lines.push(format!(
                "user {}   unit {}   owner from {}",
                or_dash(&self.user),
                or_dash(&self.unit),
                self.source
            ));
        }
        if !self.verdict.is_empty() {
            lines.push(self.verdict.clone());
        }
        lines.join("\n")
    }

    fn matches(&self, needle: &str) -> bool {
        if needle.is_empty() {
            return true;
        }
        let needle = needle.to_lowercase();
        let host = self.host.as_deref().unwrap_or("");
        [
            &self.process,
            &self.pid,
            &self.exe,
            &self.user,
            &self.unit,
            &self.local,
            &self.remote,
            host,
            &self.iface,
            self.proto,
        ]
        .iter()
        .any(|f| f.to_lowercase().contains(&needle))
    }
}

/// The ASCII form of a hostname with non-ASCII characters; None for a
/// name that is ASCII already (`xn--...` included) or not a valid name.
pub fn punycode(host: &str) -> Option<String> {
    if host.is_ascii() {
        return None;
    }
    idna::domain_to_ascii(host).ok()
}

/// The rows of the snapshot that match, sorted, as `App::conn_rows`.
pub fn rows(s: &Snapshot, o: &Options) -> Vec<Row> {
    let names = &s.names.0;
    let mut rows: Vec<Row> = s
        .collector
        .flows
        .iter()
        .filter(|f| {
            o.show_virtual
                || !matches!(
                    names.get(&f.key.ifindex),
                    Some((_, Kind::Bridge | Kind::Peer))
                )
        })
        .map(|f| row(f, s, o.show_hosts))
        .filter(|r| r.matches(&o.filter))
        .collect();
    match o.sort {
        Sort::Rate => rows.sort_by(|a, b| {
            (b.tx_rate + b.rx_rate)
                .total_cmp(&(a.tx_rate + a.rx_rate))
                .then(b.total.cmp(&a.total))
        }),
        Sort::Total => rows.sort_by_key(|r| std::cmp::Reverse(r.total)),
        Sort::Process => {
            rows.sort_by(|a, b| a.process.cmp(&b.process).then(a.remote.cmp(&b.remote)))
        }
    }
    rows
}

fn row(f: &Flow, s: &Snapshot, show_hosts: bool) -> Row {
    let (process, pid) = match &f.owner {
        Some(o) => match &o.container {
            Some(c) => (
                format!("container:{}/{}", c.shown(), o.comm.shown()),
                o.pid.to_string(),
            ),
            None => (o.comm.shown(), o.pid.to_string()),
        },
        None => (no_owner(f).into(), "-".into()),
    };
    let details = f.owner.as_ref().and_then(|o| o.details.as_ref());
    let text = |pick: fn(&sockowl_proto::local::ProcDetails) -> &RawStr| {
        details.map(|d| pick(d).shown()).unwrap_or_default()
    };
    let host = f.host.as_ref().map(RawStr::shown);
    Row {
        key: f.key.clone(),
        process,
        pid,
        proto: match f.key.proto {
            6 => "tcp",
            17 => "udp",
            1 => "icmp",
            58 => "icmp6",
            _ => "other",
        },
        local: f.local.to_string(),
        remote: match &host {
            Some(h) if show_hosts => format!("{h}:{}", f.remote.port()),
            _ => f.remote.to_string(),
        },
        iface: s
            .names
            .0
            .get(&f.key.ifindex)
            .map(|(n, _)| n.shown())
            .unwrap_or_else(|| format!("if{}", f.key.ifindex)),
        state: f.state.shown(),
        tx_rate: f.tx_rate,
        rx_rate: f.rx_rate,
        total: f.total.tx_bytes + f.total.rx_bytes,
        blocked: f.conn.as_ref().is_some_and(|c| c.action == ACTION_DENY),
        exe: text(|d| &d.exe),
        user: text(|d| &d.user),
        unit: text(|d| &d.unit),
        host,
        host_source: f.host_source.shown(),
        remote_addr: f.remote.to_string(),
        source: if f.owner.is_some() {
            source_label(&f.owner_source)
        } else {
            ""
        },
        verdict: match &f.conn {
            Some(c) => format!(
                "opened {}, {}",
                if c.dir == DIR_IN { "in" } else { "out" },
                if c.action == ACTION_DENY {
                    "denied"
                } else {
                    "allowed"
                }
            ),
            None => String::new(),
        },
    }
}

/// `OwnerSource::label` of the terminal UI.
fn source_label(s: &OwnerSource) -> &'static str {
    match s {
        OwnerSource::Unknown => "",
        OwnerSource::ProcPort => "/proc (port)",
        OwnerSource::Container => "container /proc",
        OwnerSource::Listener => "kernel (bind)",
        OwnerSource::ProcExact => "/proc",
        OwnerSource::Kernel => "kernel",
    }
}

/// Why a flow has no process, as `no_owner` of the terminal UI.
fn no_owner(f: &Flow) -> &'static str {
    const CLOSED: [&str; 6] = [
        "TIME-WAIT",
        "CLOSE",
        "CLOSE-WAIT",
        "LAST-ACK",
        "CLOSING",
        "FIN-WAIT-2",
    ];
    match f.key.proto {
        1 | 58 => "(icmp)",
        6 | 17 => {
            if CLOSED.contains(&f.state.shown().as_str()) || f.total.cookie != 0 {
                "(closed)"
            } else if f.total.tx_bytes == 0 {
                "(inbound, no socket)"
            } else {
                "(forwarded)"
            }
        }
        _ => "(ip)",
    }
}

/// Human-readable byte count, as `human` of the terminal UI.
pub fn human(bytes: f64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut v = bytes;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{v:.0}{}", UNITS[u])
    } else {
        format!("{v:.1}{}", UNITS[u])
    }
}

fn rate(v: f64) -> String {
    format!("{}/s", human(v))
}

/// The remote address of a flow key; an IPv4-mapped IPv6 address becomes
/// IPv4, as `procmap::normalize`.
fn remote_ip(k: &FlowKey) -> IpAddr {
    if k.family == 4 {
        let a = k.remote_addr;
        IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))
    } else {
        let v6 = Ipv6Addr::from(k.remote_addr);
        v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
    }
}

/// Block the remote address of a row, or lift its block (`b`). Built from
/// the `FlowKey`, never from the shown text: the remote column may show a
/// hostname.
pub fn block_addr(k: &FlowKey) -> Request {
    let ip = remote_ip(k);
    Request::ToggleBlock(BlockTarget::Net(ip, if ip.is_ipv4() { 32 } else { 128 }))
}

/// Block the remote port of a row for its protocol, or lift the block
/// (`B`).
pub fn block_port(k: &FlowKey) -> Result<Request, String> {
    match k.remote_port {
        0 => Err("this connection has no port".into()),
        port => Ok(Request::ToggleBlock(BlockTarget::Port(k.proto, port))),
    }
}

/// One change to the window's row model.
#[derive(Debug, Clone, PartialEq)]
pub enum Op<'a> {
    Remove(usize),
    Set(usize, &'a Row),
    Push(&'a Row),
    /// Replace every row at once: new options, or many rows gone. The
    /// scroll position may reset.
    Reset(&'a [Row]),
}

/// More rows gone than this in one snapshot: one [`Op::Reset`] instead of
/// a removal per row (each costs O(rows) in the model).
pub const MAX_REMOVALS: usize = 64;

/// The rows the window shows and the selected one, kept by `FlowKey`.
///
/// A new snapshot does not replace the window's model, which would lose
/// the selection and the scroll position: [`Table::update`] removes the
/// rows that are gone, rewrites the slots whose row changed and appends
/// the rest, one row per [`Op`]. New options, or more than
/// [`MAX_REMOVALS`] rows gone, replace the rows in one [`Op::Reset`].
#[derive(Debug, Default)]
pub struct Table {
    rows: Vec<Row>,
    /// The selected flow. It never moves to another flow: when this flow
    /// is no longer shown, there is no selection.
    selected: Option<Id>,
    /// The snapshot count of the newest diff; see [`Table::stale`].
    applied: u64,
    options: Options,
    dirty: bool,
}

impl Table {
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    pub fn options(&self) -> &Options {
        &self.options
    }

    /// New options take effect at the next diff.
    pub fn set_options(&mut self, o: Options) {
        if o != self.options {
            self.options = o;
            self.dirty = true;
        }
    }

    /// Whether snapshot number `snapshots` or new options wait for a
    /// diff.
    pub fn stale(&self, snapshots: u64) -> bool {
        self.dirty || snapshots != self.applied
    }

    /// Selects the row at `i` of the shown rows.
    pub fn select(&mut self, i: usize) {
        if let Some(r) = self.rows.get(i) {
            self.selected = Some(r.id());
        }
    }

    /// The index of the selected row, if any.
    pub fn selected(&self) -> Option<usize> {
        let id = self.selected?;
        self.rows.iter().position(|r| r.id() == id)
    }

    /// The selected row, only while its flow is shown.
    pub fn selected_row(&self) -> Option<&Row> {
        self.selected().map(|i| &self.rows[i])
    }

    /// Diffs the rows of `snapshot` (number `snapshots`) against the shown
    /// ones and calls `apply` for each change.
    pub fn update(&mut self, s: &Snapshot, snapshots: u64, apply: impl FnMut(Op)) {
        let new = rows(s, &self.options);
        let reset = self.dirty;
        self.applied = snapshots;
        self.dirty = false;
        self.set_rows(new, reset, apply);
    }

    fn set_rows(&mut self, new: Vec<Row>, reset: bool, mut apply: impl FnMut(Op)) {
        let keep: HashSet<Id> = new.iter().map(Row::id).collect();
        let gone: Vec<usize> = (0..self.rows.len())
            .filter(|&i| !keep.contains(&self.rows[i].id()))
            .collect();
        if reset || gone.len() > MAX_REMOVALS {
            self.rows = new;
            apply(Op::Reset(&self.rows));
        } else {
            for &i in gone.iter().rev() {
                apply(Op::Remove(i));
            }
            self.rows.retain(|r| keep.contains(&r.id()));
            for (i, r) in new.into_iter().enumerate() {
                match self.rows.get(i) {
                    Some(old) if *old == r => {}
                    Some(_) => {
                        self.rows[i] = r;
                        apply(Op::Set(i, &self.rows[i]));
                    }
                    None => {
                        self.rows.push(r);
                        apply(Op::Push(&self.rows[i]));
                    }
                }
            }
        }
        // Never hand the selection to another flow: a block button would
        // then act on a flow the user did not pick.
        if self.selected().is_none() {
            self.selected = None;
        }
    }
}

#[cfg(test)]
mod tests;
