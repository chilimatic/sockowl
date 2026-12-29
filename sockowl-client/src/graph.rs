//! The Graph tab and the throughput chart on wire types.
//!
//! The reference is the terminal UI: `sockowl/src/graph.rs` (model and
//! layout), `draw_conn_graph` and `draw_graph` in
//! `sockowl/src/ui/charts.rs`, `BlockGraphNode` in `sockowl/src/client.rs`.
//! They work on `Collector`; this module re-implements them on the wire
//! `Snapshot` (see "Shared client logic" in `docs/DESKTOP-UI.md`). Nothing
//! here knows Slint: the window gets node rows with positions as fractions
//! of the canvas and the edges as SVG path commands in a fixed view box.

use std::{
    collections::{BTreeMap, HashMap},
    f64::consts::TAU,
    net::IpAddr,
};

use sockowl_proto::{
    RawStr,
    local::{
        Action, BlockTarget, Flow, Kind as IfKind, Match, current::Request, current::Snapshot,
    },
    rawstr,
};

use crate::conns;

/// Processes shown at most. The others count in [`Table::hidden`].
pub const MAX_PROCS: usize = 12;
/// Remote ends shown per process. The others share one "+n more" node,
/// unless the process is open.
pub const MAX_REMOTES: usize = 4;
/// Remote ends shown for the open process.
pub const MAX_OPEN_REMOTES: usize = 64;
/// Nodes at most: this host, the processes, the remote ends and "+n more"
/// of every process, one of them open.
pub const MAX_NODES: usize =
    1 + MAX_PROCS + (MAX_PROCS - 1) * (MAX_REMOTES + 1) + MAX_OPEN_REMOTES + 1;
/// Radius of the process ring and of the remote ring (layout units).
const PROC_RING: f64 = 0.45;
const REMOTE_RING: f64 = 0.95;
/// The layout spans x in -1.3..1.3 and y in -1.15..1.15, as the terminal
/// UI's canvas; labels need the margin.
const SPAN_X: f64 = 1.3;
const SPAN_Y: f64 = 1.15;
/// The view box of the edge paths: 0..VIEW in both directions.
pub const VIEW: f64 = 1000.0;
/// A node label is cut to this many characters (the window also elides
/// it by width). The detail pane has the whole label.
pub const LABEL_CHARS: usize = 24;

/// `ACTION_*` of `sockowl-common` (`ConnState`), which the desktop does
/// not depend on.
const ACTION_ALLOW: u8 = 1;
const ACTION_DENY: u8 = 2;
const ACTION_ASK: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Host,
    Process,
    /// A remote end by its address.
    Remote,
    /// A remote end by its hostname or `*.domain`. A name that looks like
    /// an address is not that address: the two never share a node.
    Name,
    /// Several remote ends of one process.
    More,
}

/// What the kernel decided for the connections of an edge. The worst one
/// wins: one denied connection makes the edge red.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// No rule is in force, or the kernel keeps no state for it.
    #[default]
    None,
    Allow,
    Ask,
    Deny,
}

impl Verdict {
    fn of(action: u8) -> Self {
        match action {
            ACTION_ALLOW => Verdict::Allow,
            ACTION_ASK => Verdict::Ask,
            ACTION_DENY => Verdict::Deny,
            _ => Verdict::None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Verdict::None => "no rule state",
            Verdict::Allow => "allowed",
            Verdict::Ask => "asking",
            Verdict::Deny => "denied",
        }
    }
}

/// Traffic of one process to one remote end.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Agg {
    /// Bytes per second.
    pub tx: f64,
    pub rx: f64,
    pub conns: usize,
    pub verdict: Verdict,
}

impl Agg {
    fn add(&mut self, o: &Agg) {
        self.tx += o.tx;
        self.rx += o.rx;
        self.conns += o.conns;
        self.verdict = self.verdict.max(o.verdict);
    }

    fn rate(&self) -> f64 {
        self.tx + self.rx
    }
}

/// What a node stands for, for blocking it. Text holds the `shown()` form.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Target {
    /// Nothing to block: this host, "+n more", a container, several exes.
    #[default]
    None,
    /// Every process of this exe.
    Exe(String),
    /// A hostname pattern.
    Host(String),
    /// One remote address.
    Addr(IpAddr),
}

impl Target {
    /// "program /usr/bin/curl", for the detail pane.
    fn label(&self) -> Option<String> {
        let d = |s: &str| rawstr::display(s);
        match self {
            Target::None => None,
            Target::Exe(e) => Some(format!("program {}", d(e))),
            Target::Host(h) => Some(format!("hostname {}", d(h))),
            Target::Addr(ip) => Some(format!(
                "address {ip}/{}",
                if ip.is_ipv4() { 32 } else { 128 }
            )),
        }
    }
}

/// What the inner and the outer ring show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Level {
    /// Processes and remote hosts.
    #[default]
    Process,
    /// Containers (and the host's own processes as one node) and remote
    /// hosts.
    Container,
    /// Processes and remote domains (`*.example.com`).
    Domain,
}

impl Level {
    pub fn next(self) -> Self {
        match self {
            Level::Process => Level::Container,
            Level::Container => Level::Domain,
            Level::Domain => Level::Process,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Level::Process => "process",
            Level::Container => "container",
            Level::Domain => "domain",
        }
    }
}

/// The registrable part of a hostname, roughly: the last two labels, or
/// three under a short second level such as `co.uk`.
pub fn domain(name: &str) -> String {
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    let n = labels.len();
    let short = |l: &str| matches!(l, "co" | "com" | "org" | "net" | "gov" | "ac" | "edu");
    let keep = if n >= 3 && labels[n - 1].len() == 2 && short(labels[n - 2]) {
        3
    } else {
        2
    };
    labels[n.saturating_sub(keep)..].join(".")
}

/// What the user chose for the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub level: Level,
    /// Remote ends by hostname when known (the Connections tab's "Names").
    pub show_hosts: bool,
    /// Flows on bridges and veth peers (the Connections tab's check box).
    pub show_virtual: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            level: Level::Process,
            show_hosts: true,
            show_virtual: false,
        }
    }
}

/// Process label -> remote label -> traffic. Labels hold the `shown()`
/// form.
pub type Groups = BTreeMap<String, BTreeMap<RemoteKey, Agg>>;

/// A remote end: [`Kind::Remote`] (address) or [`Kind::Name`], and its
/// label. The kind keeps a name shaped like an address apart from it.
pub type RemoteKey = (Kind, String);

/// Block targets of the labels of both rings.
#[derive(Default)]
pub struct Targets {
    pub inner: HashMap<String, Target>,
    pub outer: HashMap<RemoteKey, Target>,
}

/// The process label of a flow, as `owner_cols` of the terminal UI.
fn process_label(f: &Flow, level: Level) -> String {
    match (level, &f.owner) {
        (Level::Container, Some(o)) => match &o.container {
            Some(c) => format!("container:{}", c.shown()),
            None => "host processes".into(),
        },
        (Level::Container, None) => "host processes".into(),
        (_, Some(o)) => match &o.container {
            Some(c) => format!("container:{}/{}", c.shown(), o.comm.shown()),
            None => o.comm.shown(),
        },
        (_, None) => conns::no_owner(f).into(),
    }
}

/// Groups the flows by process and remote end (hostname if known and
/// `show_hosts`, else the address). Flows of bridges and veths repeat
/// the uplink's: they count only with `show_virtual`.
pub fn groups(s: &Snapshot, o: &Options) -> (Groups, Targets) {
    let mut out = Groups::new();
    let mut t = Targets::default();
    let names = &s.names.0;
    for f in s.collector.flows.iter().filter(|f| {
        o.show_virtual
            || !matches!(
                names.get(&f.key.ifindex),
                Some((_, IfKind::Bridge | IfKind::Peer))
            )
    }) {
        let process = process_label(f, o.level);
        let exe = f
            .owner
            .as_ref()
            .and_then(|o| o.details.as_ref())
            .map(|d| d.exe.shown())
            .filter(|e| !e.is_empty());
        let inner = match (o.level, exe) {
            (Level::Container, _) | (_, None) => Target::None,
            (_, Some(e)) => Target::Exe(e),
        };
        // One label with two exes blocks nothing: it is not clear which.
        t.inner
            .entry(process.clone())
            .and_modify(|old| {
                if *old != inner {
                    *old = Target::None
                }
            })
            .or_insert(inner);
        let ip = conns::remote_ip(&f.key);
        let host = f
            .host
            .as_ref()
            .map(|h| h.shown())
            .filter(|h| o.show_hosts && !h.is_empty());
        let (remote, outer) = match host {
            Some(h) if o.level == Level::Domain => {
                let d = format!("*.{}", domain(&h));
                ((Kind::Name, d.clone()), Target::Host(d))
            }
            Some(h) => ((Kind::Name, h.clone()), Target::Host(h)),
            None => ((Kind::Remote, ip.to_string()), Target::Addr(ip)),
        };
        t.outer.insert(remote.clone(), outer);
        let a = Agg {
            tx: finite(f.tx_rate),
            rx: finite(f.rx_rate),
            conns: 1,
            verdict: f
                .conn
                .as_ref()
                .map_or(Verdict::None, |c| Verdict::of(c.action)),
        };
        out.entry(process)
            .or_default()
            .entry(remote)
            .or_default()
            .add(&a);
    }
    (out, t)
}

/// A rate from the wire as a number the layout can use: not negative,
/// not NaN, not infinite.
fn finite(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub kind: Kind,
    /// The `shown()` form; the screen gets [`Node::text`].
    pub label: String,
    /// Layout units, y up, as the terminal UI's canvas.
    pub x: f64,
    pub y: f64,
    pub traffic: Agg,
    pub target: Target,
    /// What Block does to `target` with the rules of the snapshot.
    pub block: BlockState,
    /// The process node of a remote end or of "+n more".
    pub parent: Option<usize>,
}

/// What the block button does to a node's target, by the rules of the
/// snapshot. `ToggleBlock` lifts a block that exists (`find_block` in
/// `sockowl/src/rules.rs`: a deny rule whose match is exactly the
/// target); `BlockHost` only adds, and the daemon refuses a pattern it
/// has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlockState {
    /// No target: nothing to do.
    #[default]
    None,
    /// The target is not blocked: the button blocks it.
    Block,
    /// A deny rule for exactly the target exists: the button lifts it.
    Unblock,
    /// A host block for the pattern exists. The desktop has no request
    /// that lifts it (the Hosts tab comes in U9): nothing to do.
    HostBlocked,
    /// The exact path of the exe is not known: sockowld sent none, or two
    /// paths show like the node's exe ([`crate::procs::exact_exe`]):
    /// nothing to do.
    Unknown,
}

/// The exact path of an exe node: the node knows only the `shown()` form.
fn node_path(exe: &str, s: &Snapshot) -> Option<RawStr> {
    crate::procs::exact_exe(exe, s.exe_paths.values().map(RawStr::as_bytes))
}

impl BlockState {
    /// The state of `target` under the rules of `s`.
    pub fn of(target: &Target, s: &Snapshot) -> Self {
        let rules = &s.rules;
        let deny = |m: Match| {
            rules.rules.iter().any(|r| {
                r.action == Action::Deny
                    && r.m.net == m.net
                    && r.m.proto == m.proto
                    && r.m.ports == m.ports
                    && r.m.dir == m.dir
                    && r.m.exe.as_ref().map(RawStr::shown) == m.exe.as_ref().map(RawStr::shown)
            })
        };
        let none = Match {
            net: None,
            proto: None,
            ports: None,
            exe: None,
            dir: None,
        };
        let toggle = |blocked: bool| {
            if blocked {
                BlockState::Unblock
            } else {
                BlockState::Block
            }
        };
        match target {
            Target::None => BlockState::None,
            // The daemon matches the exact path: `procs::exe_toggle`.
            Target::Exe(e) => {
                match crate::procs::exe_toggle(rules, node_path(e, s).as_ref(), false) {
                    crate::procs::Toggle::Unblock => BlockState::Unblock,
                    crate::procs::Toggle::Unknown => BlockState::Unknown,
                    _ => BlockState::Block,
                }
            }
            Target::Addr(ip) => toggle(deny(Match {
                net: Some((*ip, if ip.is_ipv4() { 32 } else { 128 })),
                ..none
            })),
            Target::Host(h) => {
                // `host_pattern` of the daemon: no dot at the end, lower case.
                let p = h.trim().trim_end_matches('.').to_ascii_lowercase();
                if rules.hosts.iter().any(|b| b.pattern.shown() == p) {
                    BlockState::HostBlocked
                } else {
                    BlockState::Block
                }
            }
        }
    }

    /// The button's text: fixed, never daemon text.
    pub fn button(self) -> &'static str {
        match self {
            BlockState::Unblock => "Unblock",
            _ => "Block",
        }
    }
}

/// From a process node to a remote node. `tx` flows outward.
#[derive(Clone, Debug, PartialEq)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub traffic: Agg,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    /// Processes left out (over MAX_PROCS).
    pub hidden: usize,
}

/// Places the nodes. The busiest MAX_PROCS processes are shown, in name
/// order around the ring, so a process keeps its place while the set
/// stays the same. Each process gets a sector of the outer ring for its
/// remote ends; the open process shows up to MAX_OPEN_REMOTES of them.
pub fn layout(groups: &Groups, open: Option<&str>) -> Graph {
    let mut procs: Vec<(&String, &BTreeMap<RemoteKey, Agg>)> = groups.iter().collect();
    let total = |r: &BTreeMap<RemoteKey, Agg>| r.values().map(Agg::rate).sum::<f64>();
    procs.sort_by(|a, b| total(b.1).total_cmp(&total(a.1)).then(a.0.cmp(b.0)));
    let hidden = procs.len().saturating_sub(MAX_PROCS);
    procs.truncate(MAX_PROCS);
    procs.sort_by(|a, b| a.0.cmp(b.0));

    let mut g = Graph {
        hidden,
        ..Graph::default()
    };
    let mut host = Agg::default();
    for (_, remotes) in &procs {
        for a in remotes.values() {
            host.add(a);
        }
    }
    g.nodes.push(Node {
        kind: Kind::Host,
        label: "this host".into(),
        x: 0.0,
        y: 0.0,
        traffic: host,
        target: Target::None,
        block: BlockState::None,
        parent: None,
    });
    let n = procs.len().max(1) as f64;
    for (i, (name, remotes)) in procs.iter().enumerate() {
        // Start at the top, clockwise.
        let angle = TAU / 4.0 - TAU * i as f64 / n;
        let mut traffic = Agg::default();
        for a in remotes.values() {
            traffic.add(a);
        }
        let p = g.nodes.len();
        g.nodes.push(Node {
            kind: Kind::Process,
            label: (*name).clone(),
            x: PROC_RING * angle.cos(),
            y: PROC_RING * angle.sin(),
            traffic,
            target: Target::None,
            block: BlockState::None,
            parent: None,
        });
        // The busiest remote ends, then the rest in one node.
        let max = if open == Some(name.as_str()) {
            MAX_OPEN_REMOTES
        } else {
            MAX_REMOTES
        };
        let mut list: Vec<(&RemoteKey, &Agg)> = remotes.iter().collect();
        list.sort_by(|a, b| {
            b.1.rate()
                .total_cmp(&a.1.rate())
                .then(a.0.1.cmp(&b.0.1))
                .then(a.0.0.cmp(&b.0.0))
        });
        let mut shown: Vec<(Kind, String, Agg)> = Vec::new();
        let mut rest = Agg::default();
        for (k, ((kind, label), a)) in list.iter().enumerate() {
            if k < max || list.len() == max + 1 {
                shown.push((*kind, label.clone(), **a));
            } else {
                rest.add(a);
            }
        }
        shown.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        if rest.conns > 0 {
            shown.push((Kind::More, format!("+{} more", list.len() - max), rest));
        }
        let sector = TAU / n * 0.8;
        let k = shown.len() as f64;
        for (j, (kind, label, traffic)) in shown.into_iter().enumerate() {
            let a = if k <= 1.0 {
                angle
            } else {
                angle + sector * ((j as f64 + 0.5) / k - 0.5)
            };
            let r = g.nodes.len();
            g.nodes.push(Node {
                kind,
                label,
                x: REMOTE_RING * a.cos(),
                y: REMOTE_RING * a.sin(),
                traffic,
                target: Target::None,
                block: BlockState::None,
                parent: Some(p),
            });
            g.edges.push(Edge {
                from: p,
                to: r,
                traffic,
            });
        }
    }
    g
}

/// The graph of the snapshot, with block targets.
pub fn build(s: &Snapshot, o: &Options, open: Option<&str>) -> Graph {
    let (groups, targets) = groups(s, o);
    let mut g = layout(&groups, open);
    for n in &mut g.nodes {
        n.target = match n.kind {
            Kind::Process => targets.inner.get(&n.label).cloned().unwrap_or_default(),
            Kind::Remote | Kind::Name => targets
                .outer
                .get(&(n.kind, n.label.clone()))
                .cloned()
                .unwrap_or_default(),
            Kind::Host | Kind::More => Target::None,
        };
        n.block = BlockState::of(&n.target, s);
    }
    g
}

/// Where a layout point is on the canvas, as fractions of its width and
/// height (y down).
fn canvas(x: f64, y: f64) -> (f64, f64) {
    ((x + SPAN_X) / (2.0 * SPAN_X), (SPAN_Y - y) / (2.0 * SPAN_Y))
}

/// The identity of a node: its process label, its kind and its label.
/// "+n more" has no label in it, so a new count keeps the node.
pub type NodeId = (Option<String>, Kind, String);

/// One node as the window draws it.
#[derive(Clone, Debug, PartialEq)]
pub struct NodeRow {
    pub id: NodeId,
    pub kind: Kind,
    /// `display()` of the label, cut to [`LABEL_CHARS`].
    pub text: String,
    /// Fractions of the canvas, y down.
    pub x: f32,
    pub y: f32,
    /// The label ends at the node (left half of the ring) instead of
    /// starting at it.
    pub left: bool,
}

/// `display()` of a label, cut to [`LABEL_CHARS`] characters with `…`.
pub fn label_text(label: &str) -> String {
    let d = rawstr::display(label);
    if d.chars().count() <= LABEL_CHARS {
        return d;
    }
    let mut cut: String = d.chars().take(LABEL_CHARS - 1).collect();
    cut.push('…');
    cut
}

fn node_id(g: &Graph, i: usize) -> NodeId {
    let n = &g.nodes[i];
    let parent = n.parent.map(|p| g.nodes[p].label.clone());
    let label = if n.kind == Kind::More {
        String::new()
    } else {
        n.label.clone()
    };
    (parent, n.kind, label)
}

fn rows(g: &Graph) -> Vec<NodeRow> {
    (0..g.nodes.len())
        .map(|i| {
            let n = &g.nodes[i];
            let (x, y) = canvas(n.x, n.y);
            NodeRow {
                id: node_id(g, i),
                kind: n.kind,
                // A name shaped like an address says it is a name.
                text: if n.kind == Kind::Name && n.label.parse::<IpAddr>().is_ok() {
                    label_text(&format!("name {}", n.label))
                } else {
                    label_text(&n.label)
                },
                x: x as f32,
                y: y as f32,
                left: n.x < -0.05,
            }
        })
        .collect()
}

/// The edges as SVG path commands in the view box 0..[`VIEW`], one path
/// per colour: the window has no per-edge element.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Paths {
    /// This host to each process, thin and grey.
    pub spokes: String,
    /// Edges under 1 B/s.
    pub idle: String,
    /// No kernel verdict.
    pub none: String,
    pub allow: String,
    pub ask: String,
    pub deny: String,
}

fn line(out: &mut String, a: &Node, b: &Node) {
    use std::fmt::Write;
    let (x1, y1) = canvas(a.x, a.y);
    let (x2, y2) = canvas(b.x, b.y);
    let _ = write!(
        out,
        "M {:.1} {:.1} L {:.1} {:.1} ",
        x1 * VIEW,
        y1 * VIEW,
        x2 * VIEW,
        y2 * VIEW
    );
}

fn paths(g: &Graph) -> Paths {
    let mut p = Paths::default();
    for (i, n) in g.nodes.iter().enumerate() {
        if n.kind == Kind::Process {
            line(&mut p.spokes, &g.nodes[0], &g.nodes[i]);
        }
    }
    for e in &g.edges {
        let t = &e.traffic;
        let out = match t.verdict {
            Verdict::Deny => &mut p.deny,
            Verdict::Ask => &mut p.ask,
            _ if t.rate() < 1.0 => &mut p.idle,
            Verdict::Allow => &mut p.allow,
            Verdict::None => &mut p.none,
        };
        line(out, &g.nodes[e.from], &g.nodes[e.to]);
    }
    p
}

/// One change to the window's node model.
pub type Op<'a> = crate::diff::Op<'a, NodeRow>;

/// The graph the window shows, its node rows and the selected node, kept
/// by [`NodeId`].
///
/// Built only when the window asks ([`Table::update`]): at most once per
/// snapshot, and the window asks only while the Graph tab is open. The
/// node rows carry no rates, so a snapshot that only changes rates
/// rewrites no row; the edges (colours) and the detail follow the rates.
#[derive(Debug, Default)]
pub struct Table {
    graph: Graph,
    rows: Vec<NodeRow>,
    paths: Paths,
    /// The selected node. It never moves to another node: when this node
    /// is gone, there is no selection.
    selected: Option<NodeId>,
    /// The process that shows all its remote ends; one at a time.
    open: Option<String>,
    options: Options,
    /// The snapshot count of the newest build; see [`Table::stale`].
    applied: u64,
    dirty: bool,
}

impl Table {
    pub fn rows(&self) -> &[NodeRow] {
        &self.rows
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    pub fn options(&self) -> Options {
        self.options
    }

    /// Processes left out of the graph.
    pub fn hidden(&self) -> usize {
        self.graph.hidden
    }

    /// New options take effect at the next update. Another level has
    /// other labels: nothing stays open or selected.
    pub fn set_options(&mut self, o: Options) {
        if o != self.options {
            if o.level != self.options.level {
                self.open = None;
                self.selected = None;
            }
            self.options = o;
            self.dirty = true;
        }
    }

    /// Whether snapshot number `snapshots` or new options wait for an
    /// update.
    pub fn stale(&self, snapshots: u64) -> bool {
        self.dirty || snapshots != self.applied
    }

    /// Selects the node at `i`. Nothing else happens: no request.
    pub fn select(&mut self, i: usize) {
        if let Some(r) = self.rows.get(i) {
            self.selected = Some(r.id.clone());
        }
    }

    /// The index of the selected node, if it is shown.
    pub fn selected(&self) -> Option<usize> {
        let id = self.selected.as_ref()?;
        self.rows.iter().position(|r| &r.id == id)
    }

    pub fn selected_node(&self) -> Option<&Node> {
        self.selected().map(|i| &self.graph.nodes[i])
    }

    /// Builds the graph of `s` (number `snapshots`) and calls `apply` for
    /// each change of the node rows. Returns whether the edges changed.
    pub fn update(&mut self, s: &Snapshot, snapshots: u64, apply: impl FnMut(Op)) -> bool {
        let g = build(s, &self.options, self.open.as_deref());
        let new = rows(&g);
        let paths = paths(&g);
        self.graph = g;
        self.applied = snapshots;
        self.dirty = false;
        crate::diff::update(&mut self.rows, new, false, |r| r.id.clone(), apply);
        // The open process left the graph: fold it, so a later one of the
        // same name does not come back open.
        if let Some(o) = &self.open
            && !self
                .graph
                .nodes
                .iter()
                .any(|n| n.kind == Kind::Process && &n.label == o)
        {
            self.open = None;
        }
        if self.selected().is_none() {
            self.selected = None;
        }
        let changed = paths != self.paths;
        self.paths = paths;
        changed
    }

    /// Opens the process of the selected node (the process itself, or the
    /// process of a remote end or of "+n more") or folds it again. Takes
    /// effect at the next update. The selection stays where it is.
    pub fn toggle_open(&mut self) -> Result<(), String> {
        let g = &self.graph;
        let Some(i) = self.selected() else {
            return Err("select a process, a remote end or \"+n more\"".into());
        };
        let p = match g.nodes[i].kind {
            Kind::Process => i,
            _ => match g.nodes[i].parent {
                Some(p) => p,
                None => return Err("select a process, a remote end or \"+n more\"".into()),
            },
        };
        let name = g.nodes[p].label.clone();
        let was_open = self.open.as_deref() == Some(name.as_str());
        let on_more = g.nodes[i].kind == Kind::More;
        self.dirty = true;
        if on_more && was_open {
            return Err(format!(
                "the graph shows {MAX_OPEN_REMOTES} remote ends of a process at most"
            ));
        }
        self.open = if was_open { None } else { Some(name) };
        Ok(())
    }

    /// Whether the selected node's process is open.
    pub fn selected_open(&self) -> bool {
        let Some(i) = self.selected() else {
            return false;
        };
        let n = &self.graph.nodes[i];
        let p = if n.kind == Kind::Process {
            i
        } else {
            match n.parent {
                Some(p) => p,
                None => return false,
            }
        };
        self.open.as_deref() == Some(self.graph.nodes[p].label.as_str())
    }

    /// The detail pane of the selected node: what the program cannot
    /// choose first (kind, rates, count, verdict), its label last, all
    /// through `display()`; then what the block button acts on.
    pub fn detail(&self) -> String {
        let Some(n) = self.selected_node() else {
            return String::new();
        };
        let a = &n.traffic;
        let kind = match n.kind {
            Kind::Host => "this host",
            Kind::Process if self.options.level == Level::Container => "container",
            Kind::Process => "process",
            Kind::Remote => "remote address",
            Kind::Name => "remote name",
            Kind::More => "remote ends not shown",
        };
        let mut lines = vec![format!(
            "{kind}   ↑ {}  ↓ {}   {} connections, {}:  {}",
            conns::rate(a.tx),
            conns::rate(a.rx),
            a.conns,
            a.verdict.label(),
            rawstr::display(&n.label)
        )];
        lines.push(match (n.target.label(), n.block) {
            (Some(t), BlockState::Unblock) => {
                format!("Unblock acts on: {t} (a deny rule for it exists)")
            }
            (Some(t), BlockState::HostBlocked) => {
                format!("Block: {t} is already blocked")
            }
            (Some(t), BlockState::Unknown) => format!(
                "Block: unknown for {t}; sockowld sent no exact path for it, or two program files show like it (characters shown as ?); the Processes tab blocks one process's program"
            ),
            (Some(t), _) => format!("Block acts on: {t}"),
            (None, _) => "Block: nothing to block for this node".into(),
        });
        lines.join("\n")
    }

    /// The request of the block button for the selected node: built from
    /// its target, never from shown text.
    /// What the block button of the selected node does, as shown.
    pub fn block_state(&self) -> BlockState {
        self.selected_node().map_or(BlockState::None, |n| n.block)
    }

    /// The request of the block button for the selected node, built from
    /// its target, never from shown text; an exe as its exact path. `s`
    /// is the newest snapshot: if the target's block state changed since
    /// the window showed the node, nothing is sent, so Block never lifts a
    /// block and Unblock never adds one.
    pub fn block(&self, s: &Snapshot) -> Result<Request, String> {
        let Some(n) = self.selected_node() else {
            return Err("no node selected".into());
        };
        if n.block == BlockState::HostBlocked {
            return Err("this hostname is already blocked: nothing sent".into());
        }
        if n.block == BlockState::Unknown {
            return Err("the exact path of this exe is not known: nothing sent".into());
        }
        if n.target != Target::None && BlockState::of(&n.target, s) != n.block {
            return Err("the block state changed since the window showed it: nothing sent".into());
        }
        match &n.target {
            Target::Exe(e) => match node_path(e, s) {
                Some(p) => Ok(Request::ToggleBlock(BlockTarget::Exe(p))),
                None => Err("the exact path of this exe is not known: nothing sent".into()),
            },
            Target::Host(h) => Ok(Request::BlockHost {
                pattern: h.as_str().into(),
                comment: "".into(),
            }),
            Target::Addr(ip) => Ok(Request::ToggleBlock(BlockTarget::Net(
                *ip,
                if ip.is_ipv4() { 32 } else { 128 },
            ))),
            Target::None => {
                Err("nothing to block for this node: select a process or a remote end".into())
            }
        }
    }
}

/// Samples the chart shows at most: the daemon keeps 120 (`HISTORY` in
/// `sockowl/src/collector.rs`); a longer list from the wire is cut to the
/// newest ones.
pub const CHART_SAMPLES: usize = 120;
/// The chart's view box: [`CHART_SAMPLES`] wide, `2 * CHART_HALF` high,
/// download above the middle, upload below.
pub const CHART_HALF: f64 = 100.0;

/// The throughput chart: a mirrored bar chart of the total traffic,
/// download above the zero line, upload below, each half with its own
/// scale, the newest sample on the right; as the terminal UI's chart.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Chart {
    /// SVG path commands of the bars, in the view box.
    pub down: String,
    pub up: String,
    /// "↓ 1.0K/s  peak 2.0K/s".
    pub down_label: String,
    pub up_label: String,
}

/// The chart of `total_history` ((tx, rx) per second, oldest first).
pub fn chart(history: &[(f64, f64)]) -> Chart {
    use std::fmt::Write;
    let hist = &history[history.len().saturating_sub(CHART_SAMPLES)..];
    let hist: Vec<(f64, f64)> = hist.iter().map(|&(t, r)| (finite(t), finite(r))).collect();
    let peak_down = hist.iter().map(|h| h.1).fold(0.0, f64::max).max(1.0);
    let peak_up = hist.iter().map(|h| h.0).fold(0.0, f64::max).max(1.0);
    let start = CHART_SAMPLES - hist.len();
    let mut c = Chart::default();
    for (i, &(tx, rx)) in hist.iter().enumerate() {
        let x0 = (start + i) as f64;
        let x1 = x0 + 1.0;
        for (out, v, sign) in [
            (&mut c.down, rx / peak_down, -1.0),
            (&mut c.up, tx / peak_up, 1.0),
        ] {
            let h = v * CHART_HALF;
            if h < 0.05 {
                continue;
            }
            let y = CHART_HALF + sign * h;
            let _ = write!(
                out,
                "M {x0:.0} {CHART_HALF:.0} L {x1:.0} {CHART_HALF:.0} L {x1:.0} {y:.1} L {x0:.0} {y:.1} Z "
            );
        }
    }
    let (now_up, now_down) = hist.last().copied().unwrap_or_default();
    c.down_label = format!(
        "↓ {}  peak {}",
        conns::rate(now_down),
        conns::rate(peak_down)
    );
    c.up_label = format!("↑ {}  peak {}", conns::rate(now_up), conns::rate(peak_up));
    c
}

#[cfg(test)]
mod tests;
