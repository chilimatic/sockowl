//! The Processes and the Interfaces tab on wire types: rows, filter,
//! sort, the diff by identity, the held list, and the requests of the
//! Processes tab (`ToggleBlock` of the exe and of its QUIC, `SetLimit`).
//!
//! The reference is the terminal UI: `App::proc_rows` and
//! `App::iface_rows` in `sockowl/src/app.rs`, `draw_procs` and
//! `draw_ifaces` in `sockowl/src/ui/tables.rs`, and `ToggleBlockProcess`,
//! `ToggleQuicProcess` and `CycleLimit` in `sockowl/src/client.rs`.
//! Nothing here knows Slint.

use std::{collections::BTreeMap, hash::Hash};

use sockowl_proto::{
    RawStr,
    local::{Action, BlockTarget, Dir, Kind, Match, Rules, current::Request, current::Snapshot},
    rawstr,
};

use crate::{
    conns::{self, Options, Sort, human, rate},
    diff,
};

/// The protocol number of UDP; QUIC is outbound UDP to port 443.
const UDP: u8 = 17;
const QUIC_PORT: u16 = 443;

/// What the daemon's exact lookup finds for a request that names an exe.
///
/// A request names the exact path P of the process, as the snapshot
/// carries it ([`exe_path`]), and `sockowld` looks for an entry whose exe
/// is exactly P (`Rules::find_block`, `Rules::set_limit`). The window does
/// the same lookup on the same bytes, so it knows the answer:
/// [`Found::Exact`] or [`Found::Absent`]. Only without P
/// ([`Found::Unknown`]: the daemon sent no exact path, because the path
/// is not UTF-8, has a control character, or the pid's flows name
/// different files) does the window send nothing.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Found<T> {
    Absent,
    Exact(T),
    Unknown,
}

/// [`Found`] for the exact path `path` among entries with their exe.
pub fn exact<'a, T>(
    entries: impl IntoIterator<Item = (&'a RawStr, T)>,
    path: Option<&RawStr>,
) -> Found<T> {
    let Some(path) = path else {
        return Found::Unknown;
    };
    for (e, t) in entries {
        if e == path {
            return Found::Exact(t);
        }
    }
    Found::Absent
}

/// The exact exe path of process `pid`, as sockowld sent it
/// (`SnapshotV5::exe_paths`): the bytes a request names. None: none sent.
pub fn exe_path(s: &Snapshot, pid: u32) -> Option<&RawStr> {
    s.exe_paths.get(&pid)
}

/// The exact exe path of a program known only by the `shown()` form
/// `exe` of its path, from a source that may be old (a log line, a learn
/// suggestion): `exe` itself when `shown()` changed nothing in it (no `?`
/// and no U+FFFD, the only characters it puts in place of others).
/// Else the text may be the shown form of another file
/// (`/usr/bin/cu<U+200B>rl`) or a file really named so (`/usr/bin/cu?rl`),
/// running or exited: the text itself is a candidate, and so is each
/// running path (`paths`) that shows as `exe`. It is sent only when a
/// running path is the text itself and no other running path shows like
/// it; else None, nothing is sent.
pub fn exact_exe<'a>(exe: &str, paths: impl IntoIterator<Item = &'a [u8]>) -> Option<RawStr> {
    if exe.is_empty() {
        return None;
    }
    if !exe.contains(['?', '\u{FFFD}']) {
        return Some(exe.into());
    }
    let mut running = false;
    for p in paths {
        if rawstr::sanitize(&String::from_utf8_lossy(p)) == exe {
            if p != exe.as_bytes() {
                return None;
            }
            running = true;
        }
    }
    running.then(|| exe.into())
}

/// The exact path of the running program whose flows in `s` show the
/// exe `exe` (a graph node of this snapshot): `exe` itself when `shown()`
/// changed nothing in it, else the one path of `exe_paths` that every
/// pid with such a flow has. None when a pid has none, or two files show
/// as `exe`.
pub fn running_exe(s: &Snapshot, exe: &str) -> Option<RawStr> {
    if exe.is_empty() {
        return None;
    }
    if !exe.contains(['?', '\u{FFFD}']) {
        return Some(exe.into());
    }
    let mut found: Option<&RawStr> = None;
    for o in s.collector.flows.iter().filter_map(|f| f.owner.as_ref()) {
        if o.details.as_ref().is_none_or(|d| d.exe.shown() != exe) {
            continue;
        }
        let p = exe_path(s, o.pid).filter(|p| p.shown() == exe)?;
        match found {
            Some(f) if f != p => return None,
            _ => found = Some(p),
        }
    }
    found.cloned()
}

/// What a toggle button does to the exe of a row, by the rules of the
/// snapshot. `ToggleBlock` lifts a deny rule whose match is exactly the
/// target (`find_block` in `sockowl/src/rules.rs`), else adds one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Toggle {
    /// The exe is unknown: nothing to do.
    #[default]
    None,
    Block,
    Unblock,
    /// The exe is known, but sockowld sent no exact path for it (see
    /// [`Found`]): nothing to send.
    Unknown,
}

/// The toggle state of the `ToggleBlock` target of the exact path `path`
/// (the exe alone, or its QUIC), with the daemon's exact match.
pub fn exe_toggle(rules: &Rules, path: Option<&RawStr>, quic: bool) -> Toggle {
    let m = target_match(quic);
    let same = |r: &&sockowl_proto::local::Rule| {
        r.action == Action::Deny
            && r.m.net == m.net
            && r.m.proto == m.proto
            && r.m.ports == m.ports
            && r.m.dir == m.dir
    };
    let rules = rules
        .rules
        .iter()
        .filter(same)
        .filter_map(|r| Some((r.m.exe.as_ref()?, ())));
    match exact(rules, path) {
        Found::Absent => Toggle::Block,
        Found::Exact(()) => Toggle::Unblock,
        Found::Unknown => Toggle::Unknown,
    }
}

/// Why a button with an unknown state sends nothing.
pub const UNKNOWN: &str = "sockowld sent no exact path for this program (not UTF-8, a control \
character, or its flows name different files), so nothing is sent";

/// The match of a `ToggleBlock` target without its exe, as
/// `Match::from(BlockTarget)` of the terminal UI: the exe alone, or its
/// outbound UDP 443.
fn target_match(quic: bool) -> Match {
    Match {
        net: None,
        proto: quic.then_some(UDP),
        ports: quic.then_some((QUIC_PORT, QUIC_PORT)),
        exe: None,
        dir: quic.then_some(Dir::Out),
    }
}

/// `Rules::denies_exe` of the terminal UI: a deny rule names the exe and
/// no address, port or protocol. The row is red.
fn denies_exe(rules: &Rules, exe: &str) -> bool {
    !exe.is_empty()
        && rules.rules.iter().any(|r| {
            r.action == Action::Deny
                && r.m.exe.as_ref().is_some_and(|p| p.shown() == exe)
                && r.m.net.is_none()
                && r.m.ports.is_none()
                && r.m.proto.is_none()
        })
}

/// The bandwidth limit of an exe: MB/s up and down.
pub type Limit = (Option<f64>, Option<f64>);

/// `Rules::limit_of` of the terminal UI, exe by its `shown()` form: what
/// the Limit cell shows.
pub fn limit_of(rules: &Rules, exe: &str) -> Option<Limit> {
    rules
        .limits
        .iter()
        .find(|l| l.exe.shown() == exe)
        .map(|l| (l.up_mb, l.down_mb))
}

/// `BandwidthLimit::label` of the terminal UI: "↓5 ↑1 MB/s".
pub fn limit_label((up, down): Limit) -> String {
    let mut parts = Vec::new();
    if let Some(d) = down {
        parts.push(format!("↓{d}"));
    }
    if let Some(u) = up {
        parts.push(format!("↑{u}"));
    }
    format!("{} MB/s", parts.join(" "))
}

/// The limit steps of the terminal UI's `L` in MB/s, both directions:
/// off, 1, 5, 20, off. A limit that is not a step (also an uneven one,
/// given as NaN) goes to off. The same as `next_limit` in
/// `sockowl/src/client.rs`; a test there compares the two.
pub fn next_limit(now: Option<f64>) -> Option<f64> {
    match now {
        None => Some(1.0),
        Some(1.0) => Some(5.0),
        Some(5.0) => Some(20.0),
        Some(_) => None,
    }
}

/// The step a limit stands on, as `CycleLimit` reads it: an uneven limit
/// from the rules file is no step (NaN), so the next step is off.
pub fn limit_step(limit: Option<Limit>) -> Option<f64> {
    limit.and_then(|(up, down)| if up == down { down } else { Some(f64::NAN) })
}

/// The limit `Rules::set_limit` changes for a `SetLimit` of the exact
/// path `path`, with the daemon's exact match (see [`Found`]).
pub fn limit_found(rules: &Rules, path: Option<&RawStr>) -> Found<Limit> {
    exact(
        rules.limits.iter().map(|l| (&l.exe, (l.up_mb, l.down_mb))),
        path,
    )
}

/// The next step from a limit the daemon would change; None: unknown.
fn next_of(found: Found<Limit>) -> Option<Option<f64>> {
    match found {
        Found::Absent => Some(next_limit(None)),
        Found::Exact(l) => Some(next_limit(limit_step(Some(l)))),
        Found::Unknown => None,
    }
}

/// The text of the limit button: fixed, never daemon text.
pub fn limit_button(found: Found<Limit>) -> String {
    match next_of(found) {
        Some(Some(n)) => format!("Limit to {n} MB/s"),
        Some(None) => "Limit off".into(),
        None => "Limit: unknown".into(),
    }
}

/// A row that keeps a selection and can be diffed.
pub trait Keyed {
    type Id: Eq + Hash + Clone;
    fn id(&self) -> Self::Id;
}

/// One process: the flows of one (process, pid). Text fields hold the
/// `shown()` form: filter, sort and requests use it. The screen gets
/// [`rawstr::display`] of them ([`ProcRow::cells`], [`ProcRow::detail`]).
#[derive(Debug, Clone, PartialEq)]
pub struct ProcRow {
    /// `comm`, or "container:NAME/comm", or why there is no owner.
    pub process: String,
    pub pid: String,
    pub user: String,
    /// Empty: unknown, so nothing can be blocked or limited.
    pub exe: String,
    /// The exact path of `exe` ([`exe_path`]): requests name it. None:
    /// sockowld sent none, so nothing is sent.
    pub path: Option<RawStr>,
    pub conns: usize,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub total: u64,
    /// A deny rule names the exe alone: the row is red.
    pub denied: bool,
    pub block: Toggle,
    pub quic: Toggle,
    /// The limit whose exe shows as this exe: the Limit cell.
    pub limit: Option<Limit>,
    /// The limit a `SetLimit` would change; the limit button steps it.
    pub limit_set: Found<Limit>,
}

impl Keyed for ProcRow {
    type Id = (String, String);
    fn id(&self) -> Self::Id {
        (self.process.clone(), self.pid.clone())
    }
}

/// The cells of a process row, in column order, for the screen.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProcCells {
    pub pid: String,
    pub user: String,
    pub exe: String,
    pub process: String,
    pub limit: String,
    pub flows: String,
    pub up: String,
    pub down: String,
    pub total: String,
    pub denied: bool,
    pub limited: bool,
}

impl ProcRow {
    /// Every cell through `display()`. The exe comes before `comm`, which
    /// any process can set for itself.
    pub fn cells(&self) -> ProcCells {
        let d = |s: &str| rawstr::display(s);
        ProcCells {
            pid: d(&self.pid),
            user: d(&self.user),
            exe: d(&self.exe),
            process: d(&self.process),
            limit: self.limit.map(limit_label).unwrap_or_default(),
            flows: self.conns.to_string(),
            up: rate(self.tx_rate),
            down: rate(self.rx_rate),
            total: human(self.total as f64),
            denied: self.denied,
            limited: self.limit.is_some(),
        }
    }

    /// The detail pane: the values in full (`display()`) and what each
    /// button acts on.
    pub fn detail(&self) -> String {
        let d = |s: &str| rawstr::display(s);
        let or_dash = |s: &str| if s.is_empty() { "-".into() } else { d(s) };
        let mut lines = vec![
            format!("exe {}", or_dash(&self.exe)),
            format!(
                "pid {}   user {}   {} flows   ↑ {}  ↓ {}   total {}:  {}",
                d(&self.pid),
                or_dash(&self.user),
                self.conns,
                rate(self.tx_rate),
                rate(self.rx_rate),
                human(self.total as f64),
                d(&self.process)
            ),
        ];
        if self.exe.is_empty() {
            lines.push(
                "exe unknown: nothing to block or limit (block its remote address in Connections)"
                    .into(),
            );
            return lines.join("\n");
        }
        let exe = d(&self.exe);
        let act = |t: Toggle, what: &str, target: String| match t {
            Toggle::Unknown => {
                format!("{what}: unknown, {UNKNOWN}; the Rules tab removes a rule")
            }
            Toggle::Unblock => format!("Unblock {what} acts on: {target}"),
            _ => format!("Block {what} acts on: {target}"),
        };
        lines.push(act(self.block, "program", exe.clone()));
        lines.push(act(
            self.quic,
            "QUIC",
            format!("outbound udp port 443 of {exe}"),
        ));
        let now = self.limit.map_or("none".into(), limit_label);
        lines.push(match next_of(self.limit_set) {
            Some(Some(n)) => format!("limit now {now}; the limit button sets ↓{n} ↑{n} MB/s"),
            Some(None) => format!("limit now {now}; the limit button sets none"),
            None => format!(
                "limit now {now}; limit button: unknown, {UNKNOWN}; change it in rules.toml"
            ),
        });
        lines.join("\n")
    }
}

/// The processes of the snapshot that match, sorted, as
/// `App::proc_rows`; ties in a stable order (process, pid).
pub fn proc_rows(s: &Snapshot, o: &Options) -> Vec<ProcRow> {
    let names = &s.names.0;
    let mut by: BTreeMap<(String, String), ProcRow> = BTreeMap::new();
    // Container flows on veth and bridge repeat the uplink's.
    for f in s.collector.flows.iter().filter(|f| {
        o.show_virtual
            || !matches!(
                names.get(&f.key.ifindex),
                Some((_, Kind::Bridge | Kind::Peer))
            )
    }) {
        let c = conns::row(f, s, false);
        let r = by
            .entry((c.process.clone(), c.pid.clone()))
            .or_insert_with(|| ProcRow {
                path: c.pid.parse().ok().and_then(|pid| exe_path(s, pid)).cloned(),
                process: c.process,
                pid: c.pid,
                user: c.user,
                exe: c.exe,
                conns: 0,
                tx_rate: 0.0,
                rx_rate: 0.0,
                total: 0,
                denied: false,
                block: Toggle::None,
                quic: Toggle::None,
                limit: None,
                limit_set: Found::Absent,
            });
        r.conns += 1;
        r.tx_rate += f.tx_rate;
        r.rx_rate += f.rx_rate;
        r.total += f.total.tx_bytes + f.total.rx_bytes;
    }
    let needle = o.filter.to_lowercase();
    let mut rows: Vec<ProcRow> = by
        .into_values()
        .filter(|r| {
            needle.is_empty()
                || [&r.process, &r.pid, &r.user, &r.exe]
                    .iter()
                    .any(|f| f.to_lowercase().contains(&needle))
        })
        .map(|mut r| {
            let rules = &s.rules;
            r.denied = denies_exe(rules, &r.exe);
            if !r.exe.is_empty() {
                r.block = exe_toggle(rules, r.path.as_ref(), false);
                r.quic = exe_toggle(rules, r.path.as_ref(), true);
                r.limit = limit_of(rules, &r.exe);
                r.limit_set = limit_found(rules, r.path.as_ref());
            }
            r
        })
        .collect();
    match o.sort {
        Sort::Rate => rows.sort_by(|a, b| {
            (b.tx_rate + b.rx_rate)
                .total_cmp(&(a.tx_rate + a.rx_rate))
                .then(b.total.cmp(&a.total))
        }),
        Sort::Total => rows.sort_by_key(|r| std::cmp::Reverse(r.total)),
        Sort::Process => rows.sort_by(|a, b| a.process.cmp(&b.process)),
    }
    rows
}

/// The `ToggleBlock` of the exe (`quic` false) or of its QUIC. `rules`
/// are those of the newest snapshot: if the block state changed since
/// the window showed the row, nothing is sent, so Block never lifts a
/// block and Unblock never adds one.
pub fn toggle(r: &ProcRow, rules: &Rules, quic: bool) -> Result<Request, String> {
    if r.exe.is_empty() {
        return Err("exe unknown for this process: block its remote address instead".into());
    }
    let shown = if quic { r.quic } else { r.block };
    if exe_toggle(rules, r.path.as_ref(), quic) != shown {
        return Err("the block state changed since the window showed it: nothing sent".into());
    }
    let (Some(exe), Toggle::Block | Toggle::Unblock) = (r.path.clone(), shown) else {
        return Err(UNKNOWN.into());
    };
    Ok(Request::ToggleBlock(if quic {
        BlockTarget::Quic(exe)
    } else {
        BlockTarget::Exe(exe)
    }))
}

/// The `SetLimit` of the next step, both directions, as `CycleLimit`.
/// Refused when the limit changed since the window showed the row: the
/// button named another step.
pub fn set_limit(r: &ProcRow, rules: &Rules) -> Result<Request, String> {
    if r.exe.is_empty() {
        return Err("exe unknown for this process: no limit possible".into());
    }
    if limit_found(rules, r.path.as_ref()) != r.limit_set {
        return Err("the limit changed since the window showed it: nothing sent".into());
    }
    let (Some(exe), Some(next)) = (r.path.clone(), next_of(r.limit_set)) else {
        return Err(UNKNOWN.into());
    };
    Ok(Request::SetLimit {
        exe,
        up_mb: next,
        down_mb: next,
    })
}

/// One interface, as `IfaceRow` of the terminal UI.
#[derive(Debug, Clone, PartialEq)]
pub struct IfaceRow {
    pub index: u32,
    /// The `shown()` form.
    pub name: String,
    pub kind: &'static str,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub total: u64,
}

impl Keyed for IfaceRow {
    type Id = u32;
    fn id(&self) -> u32 {
        self.index
    }
}

/// The cells of an interface row, for the screen.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct IfaceCells {
    pub name: String,
    pub kind: String,
    pub up: String,
    pub down: String,
    pub total: String,
}

/// `Kind::label` of the terminal UI.
fn kind_label(k: &Kind) -> &'static str {
    match k {
        Kind::Physical => "physical",
        Kind::Bridge => "bridge",
        Kind::Peer => "veth/vlan",
        Kind::Other => "other",
    }
}

impl IfaceRow {
    pub fn cells(&self) -> IfaceCells {
        IfaceCells {
            name: rawstr::display(&self.name),
            kind: self.kind.into(),
            up: rate(self.tx_rate),
            down: rate(self.rx_rate),
            total: human(self.total as f64),
        }
    }
}

/// The interfaces of the snapshot that match, sorted, as
/// `App::iface_rows` (the filter looks at the name only).
pub fn iface_rows(s: &Snapshot, o: &Options) -> Vec<IfaceRow> {
    let needle = o.filter.to_lowercase();
    let mut rows: Vec<IfaceRow> = s
        .collector
        .ifaces
        .iter()
        .map(|(idx, st)| {
            let (name, kind) = match s.names.0.get(idx) {
                Some((n, k)) => (n.shown(), kind_label(k)),
                None => (format!("if{idx}"), "other"),
            };
            IfaceRow {
                index: *idx,
                name,
                kind,
                tx_rate: st.tx_rate,
                rx_rate: st.rx_rate,
                total: st.tx_total + st.rx_total,
            }
        })
        .filter(|r| needle.is_empty() || r.name.to_lowercase().contains(&needle))
        .collect();
    match o.sort {
        Sort::Rate => rows.sort_by(|a, b| {
            (b.tx_rate + b.rx_rate)
                .total_cmp(&(a.tx_rate + a.rx_rate))
                .then(b.total.cmp(&a.total))
        }),
        Sort::Total => rows.sort_by_key(|r| std::cmp::Reverse(r.total)),
        Sort::Process => rows.sort_by(|a, b| a.name.cmp(&b.name)),
    }
    rows
}

/// Samples of an interface's history the window draws at most, the
/// newest ones.
pub const HISTORY_SAMPLES: usize = 120;

/// The selected interface: its detail and its history as bars in a view
/// box `HISTORY_SAMPLES` wide and 100 high (SVG path syntax, numbers
/// only), newest on the right; as the terminal UI's sparkline.
pub fn iface_detail(s: &Snapshot, r: &IfaceRow) -> (String, String) {
    let hist: &[u64] = s
        .collector
        .ifaces
        .get(&r.index)
        .map_or(&[], |st| &st.history);
    let hist = &hist[hist.len().saturating_sub(HISTORY_SAMPLES)..];
    let peak = hist.iter().copied().max().unwrap_or(0);
    let mut path = String::new();
    let start = HISTORY_SAMPLES - hist.len();
    for (i, v) in hist.iter().enumerate() {
        if *v == 0 {
            continue;
        }
        let h = (*v as f64 / peak as f64 * 100.0).max(1.0);
        let x = start + i;
        path.push_str(&format!("M{x} 100 V{:.1} H{} V100 Z ", 100.0 - h, x + 1));
    }
    let detail = format!(
        "{}   {}   index {}\n↑ {}  ↓ {}   total {}\nhistory (newest on the right), peak {}",
        rawstr::display(&r.name),
        r.kind,
        r.index,
        rate(r.tx_rate),
        rate(r.rx_rate),
        human(r.total as f64),
        rate(peak as f64)
    );
    (detail, path.trim_end().to_string())
}

/// The rows the window shows and the selected one, kept by identity; see
/// [`crate::conns::Table`]. The selection never moves to another row.
/// While the pointer is over the list ([`Table::set_hover`]) a new
/// snapshot changes nothing, so no row moves under the pointer; new
/// options (the user's own change) still apply.
#[derive(Debug)]
pub struct Table<R: Keyed> {
    rows: Vec<R>,
    selected: Option<R::Id>,
    applied: u64,
    options: Options,
    dirty: bool,
    hover: bool,
}

impl<R: Keyed> Default for Table<R> {
    fn default() -> Self {
        Table {
            rows: Vec::new(),
            selected: None,
            applied: 0,
            options: Options::default(),
            dirty: false,
            hover: false,
        }
    }
}

impl<R: Keyed + PartialEq> Table<R> {
    pub fn rows(&self) -> &[R] {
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

    pub fn set_hover(&mut self, hover: bool) {
        self.hover = hover;
    }

    /// Whether a diff waits: new options, or snapshot number `snapshots`
    /// while the list is not held.
    pub fn stale(&self, snapshots: u64) -> bool {
        self.dirty || (!self.hover && snapshots != self.applied)
    }

    pub fn select(&mut self, i: usize) {
        if let Some(r) = self.rows.get(i) {
            self.selected = Some(r.id());
        }
    }

    pub fn selected(&self) -> Option<usize> {
        let id = self.selected.as_ref()?;
        self.rows.iter().position(|r| &r.id() == id)
    }

    /// The selected row, only while it is shown.
    pub fn selected_row(&self) -> Option<&R> {
        self.selected().map(|i| &self.rows[i])
    }

    /// Diffs `new` (rows of snapshot number `snapshots` under
    /// [`Table::options`]) against the shown rows.
    pub fn update(&mut self, new: Vec<R>, snapshots: u64, apply: impl FnMut(diff::Op<R>)) {
        let reset = self.dirty;
        self.applied = snapshots;
        self.dirty = false;
        diff::update(&mut self.rows, new, reset, R::id, apply);
        if self.selected().is_none() {
            self.selected = None;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
