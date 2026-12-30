//! What the monitor and a UI exchange: requests from the UI, snapshots and
//! captured packets from the monitor. Plain data with serde, so the same
//! types run in one process (local mode) and over a socket (daemon).

use std::collections::BTreeMap;

use sockowl_common::FlowKey;
use sockowl_proto::{Hash, local as wire};

use crate::{
    app::Answer,
    ask::{AskId, Dest, Prompt, Scope},
    capture::Target,
    collector::Collector,
    ifaces::Names,
    rules::{Action, BlockTarget, Dir, Match, Rules},
};

/// Version of this protocol and the daemon's socket; both live in
/// `sockowl_proto::local`, so that every client uses the same values.
pub use sockowl_proto::local::{DEFAULT_SOCKET, VERSION};

pub use crate::rules::{Place, RuleSource, RuleTime};

/// Where sockowld 0.2.1 and older listened.
pub const OLD_SOCKET: &str = "/run/sockowl.sock";

/// The socket a UI connects to: `path`, or the socket of an older sockowld
/// if `path` is the default, it is missing and the old one exists. The UI
/// then reports that the versions differ, not that sockowld does not run.
pub fn client_socket(path: &std::path::Path) -> std::path::PathBuf {
    let old = std::path::Path::new(OLD_SOCKET);
    if path == std::path::Path::new(DEFAULT_SOCKET)
        && std::fs::symlink_metadata(path).is_err()
        && std::fs::symlink_metadata(old).is_ok()
    {
        return old.to_path_buf();
    }
    path.to_path_buf()
}

/// Longest line a client may send. Requests are small; a longer line ends
/// the connection. The same value as `limits::MAX_LOCAL_LINE`, as the `u64`
/// that `Read::take` wants.
pub const MAX_REQUEST_LINE: u64 = sockowl_proto::limits::MAX_LOCAL_LINE as u64;

/// One line from a UI to the daemon. The first must be `Hello`. On the
/// socket it is a `wire::ToDaemonV8`.
#[derive(Clone, Debug, PartialEq)]
pub enum ToDaemon {
    /// `light`: the client reads only questions and messages (the
    /// notifier): its snapshots have no flows, and it gets no packets, no
    /// DNS log, no connection log and no usage.
    Hello { version: u32, light: bool },
    Request(Request),
}

/// One line from the monitor to a UI. On the socket it is a
/// `wire::ToClientV10`.
#[derive(Clone)]
pub enum ToClient {
    /// First line after the client's hello.
    Hello {
        version: u32,
        /// Refresh interval, for the graph's time axis.
        interval_ms: u64,
        /// Problems found at start (interfaces, rules file).
        warnings: Vec<String>,
    },
    /// The connection ends: wrong version or not allowed.
    Error(String),
    Snapshot(Box<Snapshot>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply { req: Request, msg: String },
    /// A problem while running, for every client.
    Status(String),
    /// A program bound a port that other hosts can reach.
    Listener(crate::monitor::listen::NewListener),
    /// A rate, new-country or new-device alert (`[alerts]` in the rules file).
    Alert(String),
    /// New DNS log entries, oldest first. A new client first gets the
    /// entries the monitor keeps.
    Dns(Vec<crate::dnslog::DnsEntry>),
    /// New connection log events, oldest first: opened, closed (with the
    /// bytes) and denied connections. A new client first gets the newest
    /// events the monitor keeps. Only `sockowld` with its log sends them.
    Log(Vec<crate::connlog::Entry>),
    /// Traffic per program and destination: a new client gets the last 30
    /// days, then today as it grows. Only `sockowld` with its usage count
    /// sends it.
    Usage(crate::usage::UsageUpdate),
    /// The answer to `ReadVerifiedHead`, for the asking client only. None:
    /// no fleet, or no verified manifest yet. The wire struct as it is:
    /// plain data that `sockowld` built from a manifest it verified.
    Head(Option<wire::VerifiedHeadV1>),
    /// The signed answer to a `FleetWrite` (S24), for the relay: the
    /// bytes of a `sockowl/write/reply`.
    WriteAck(Vec<u8>),
    /// The host's signed state statement (S25), for the relay: the bytes
    /// of a `sockowl/statement/signed`.
    State(Vec<u8>),
}

impl Snapshot {
    /// The part a light client reads: the questions.
    pub fn light(&self) -> Snapshot {
        Snapshot {
            collector: Collector::new(1),
            names: Names::default(),
            rules: Rules::default(),
            questions: self.questions.clone(),
            capture: None,
            devices: Vec::new(),
            exe_paths: BTreeMap::new(),
        }
    }
}

/// One JSON line with its newline.
pub fn line<T: serde::Serialize>(msg: &T) -> String {
    // These types cannot fail to serialize: map keys are strings or
    // integers, and no custom serializer returns an error.
    let mut s = serde_json::to_string(msg).unwrap_or_default();
    s.push('\n');
    s
}

/// A change the UI asks for. Rows are named by what they are (address,
/// exe, rule id, question id), never by their position on the screen: the
/// monitor's data may have changed since the UI drew it.
///
/// On the wire it is a `wire::RequestV8`. An exe path in a request is the
/// exact path (`ProcDetails::path`, `Snapshot::exe_paths`), never its
/// shown form: the monitor uses it as it is.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    /// Remove rule `id` if it is still the rule with hash `hash` (see
    /// `Rule::hash`): the UI's snapshot may be old.
    RemoveRule { id: u32, hash: Hash },
    /// Rule `id`, if its hash is `hash`, ends `secs` from now; None: it
    /// never ends.
    SetRuleTimer { id: u32, hash: Hash, secs: Option<u64> },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost { pattern: String, comment: String },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(String),
    SaveRules,
    /// Answer a question for one of its destinations. `exe` is the
    /// program path the UI showed: the monitor answers only if question
    /// `question` is still open and asks for this program and `dest`.
    Answer { question: AskId, exe: String, dest: DestId, scope: Scope, answer: Answer },
    /// Start a capture. `replace`: the id of the running capture this one
    /// ends, as the UI showed it; None: none may run. Else refused.
    StartCapture { target: Target, replace: Option<u64> },
    /// Stop the capture with this id, only if it runs.
    StopCapture { id: u64 },
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device; the result comes as a status.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit { exe: String, up_mb: Option<f64>, down_mb: Option<f64> },
    /// Adds rules with their comments, on top of the table (they win over
    /// the older rules: rule menu) or at its end (learning). All or none.
    /// A rule like one in the table replaces it or is skipped, see
    /// `Rules::upsert`. `source` and the user of the client give the
    /// origin of the new rules; the client never sends a user.
    AddRules {
        action: crate::rules::Action,
        rules: Vec<(crate::rules::Match, String)>,
        time: RuleTime,
        place: Place,
        source: RuleSource,
    },
    /// Manifest data from the relay: the bytes of a genesis file.
    /// `sockowld` checks it itself; only the relay and root may send it.
    DeliverManifest(Vec<u8>),
    /// The verified manifest head; the answer is `ToClient::Head`.
    ReadVerifiedHead,
    /// Root only: `sockowld` exits as after a crash (exit code 75, pins
    /// and rules stay) and systemd starts it again, so a new drop-in of
    /// `sockowl fleet enable` takes effect without a gap in the firewall.
    RestartKeepRules,
    /// Root only: make the host ledger key if there is none (and the
    /// ledger directory is empty), then open the ledger.
    OpenLedger,
    /// A signed write of a controller (`sockowl/write/signed` v1), from
    /// the relay or root only. `sockowld` checks it itself.
    FleetWrite(Vec<u8>),
    /// A signed head beacon of a controller (`sockowl/statement/signed`
    /// v1), from the relay or root only. `sockowld` checks it itself.
    FleetBeacon(Vec<u8>),
}

/// What a request is as a fleet write (design "Who may change rules" and
/// "Signed writes"): which keys a controller needs to send it to a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteClass {
    /// Never a fleet write: the reads and the requests of root and of
    /// the fleet processes.
    NotAWrite,
    /// Narrowing by its kind: the request key alone is enough if the rule
    /// diff it makes is narrowing too (added deny rules for a named
    /// program or address, added host blocks, added or lowered limits).
    Narrowing,
    /// Needs the controller key too, whatever it changes.
    Controller,
}

impl Request {
    /// The class of this request by its kind (check 8, first half). The
    /// match has no wildcard arm: a new request does not compile until it
    /// has a class. Only the allowlist of the design (and `StopCapture`,
    /// owner decision 2026-12-30) is `Narrowing`; everything else that a
    /// controller may send is `Controller`.
    pub fn write_class(&self) -> WriteClass {
        use crate::app::Answer as A;
        match self {
            // Stop needs the capture right too (`sockowl_fleet::write`).
            Request::ToggleBlock(_) | Request::BlockHost { .. } | Request::SetLimit { .. } | Request::StopCapture { .. } => WriteClass::Narrowing,
            Request::AddRules { action: crate::rules::Action::Deny, .. } => WriteClass::Narrowing,
            Request::AddRules { action: crate::rules::Action::Allow | crate::rules::Action::Ask, .. } => WriteClass::Controller,
            Request::Answer { answer: A::Once { allow: false } | A::Rule { allow: false, .. }, .. } => WriteClass::Narrowing,
            Request::Answer { answer: A::Once { allow: true } | A::Rule { allow: true, .. }, .. } => WriteClass::Controller,
            Request::RemoveRule { .. }
            | Request::SetRuleTimer { .. }
            | Request::RemoveHost(_)
            | Request::ReloadBlocklists
            | Request::LoadProfile(_)
            | Request::SaveRules
            | Request::StartCapture { .. }
            | Request::ScanDevices
            | Request::WakeDevice(_)
            | Request::CheckPorts(_) => WriteClass::Controller,
            Request::DeliverManifest(_) | Request::ReadVerifiedHead | Request::RestartKeepRules | Request::OpenLedger | Request::FleetWrite(_) | Request::FleetBeacon(_) => {
                WriteClass::NotAWrite
            }
        }
    }
}

/// One destination of a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DestId {
    pub remote: std::net::IpAddr,
    pub port: u16,
    pub proto: u8,
}

/// Everything a UI shows, taken after each change. On the wire it is a
/// `wire::SnapshotV6`.
#[derive(Clone)]
pub struct Snapshot {
    pub collector: Collector,
    pub names: Names,
    pub rules: Rules,
    /// Open questions, oldest first.
    pub questions: Vec<Prompt>,
    pub capture: Option<CaptureInfo>,
    /// Devices on the LANs, by interface and address.
    pub devices: Vec<crate::devices::Device>,
    /// The exact exe path of the owner of flows, by pid (see
    /// `wire::SnapshotV6::exe_paths` and `exe_paths`). A UI reads a flow's
    /// path here; the flows it gets have none.
    pub exe_paths: BTreeMap<u32, String>,
}

/// The exact exe path of each pid that owns a flow: only paths a rule can
/// name (`ProcDetails::path`), and no pid whose flows name different paths
/// (a pid reused while flows of the old process are still listed). Flows
/// without process details do not count: the check of a process capture
/// in the monitor skips them too.
pub fn exe_paths(collector: &Collector) -> BTreeMap<u32, String> {
    let mut paths: BTreeMap<u32, Option<&String>> = BTreeMap::new();
    for o in collector.flows.values().filter_map(|f| f.owner.as_ref()) {
        let Some(d) = &o.details else { continue };
        let path = d.path.as_ref();
        match paths.get(&o.pid) {
            None => {
                paths.insert(o.pid, path);
            }
            Some(p) if *p != path => {
                paths.insert(o.pid, None);
            }
            Some(_) => {}
        }
    }
    paths.into_iter().filter_map(|(pid, p)| Some((pid, p?.clone()))).collect()
}

/// The running or last capture. The packets come separately.
#[derive(Clone, Debug, PartialEq)]
pub struct CaptureInfo {
    /// Counts up with each start, so a UI sees a restart of the same target.
    pub id: u64,
    pub target: Target,
    pub running: bool,
    /// Packets lost because the kernel ring buffer was full.
    pub dropped: u64,
}

/// One captured packet as it leaves the monitor. The UI decodes it.
pub use sockowl_client::packet::RawPacket;

impl From<&Dest> for DestId {
    fn from(d: &Dest) -> Self {
        DestId { remote: d.remote, port: d.port, proto: d.proto }
    }
}

// Conversions between the wire structs of `sockowl_proto::local` and the
// types sockowl works with. Both sides have the same fields, so no
// direction can fail.

impl From<wire::ToDaemonV8> for ToDaemon {
    fn from(w: wire::ToDaemonV8) -> Self {
        match w {
            wire::ToDaemonV8::Hello(h) => ToDaemon::Hello { version: h.version, light: h.light },
            wire::ToDaemonV8::Request(r) => ToDaemon::Request(r.into()),
        }
    }
}

impl From<ToDaemon> for wire::ToDaemonV8 {
    fn from(m: ToDaemon) -> Self {
        match m {
            ToDaemon::Hello { version, light } => wire::ToDaemonV8::Hello(wire::HelloV1 { version, light }),
            ToDaemon::Request(r) => wire::ToDaemonV8::Request(r.into()),
        }
    }
}

/// Refuses a request whose exe path is not valid UTF-8. An exe in a
/// request is the exact path (`exe_paths`), and only UTF-8 paths are
/// there: the lossy conversion would name another file (U+FFFD in place
/// of the bytes). `Answer.exe` is only compared, never stored.
pub fn check_exact_exes(r: &wire::RequestV8) -> Result<(), &'static str> {
    use wire::RequestV8 as W;
    let utf8 = |e: &sockowl_proto::RawStr| std::str::from_utf8(e.as_bytes()).is_ok();
    let ok = match r {
        W::ToggleBlock(wire::BlockTarget::Exe(e) | wire::BlockTarget::Quic(e)) | W::SetLimit { exe: e, .. } => utf8(e),
        W::StartCapture { target: wire::Target::Process { exe, .. }, .. } => utf8(exe),
        W::AddRules { rules, .. } => rules.iter().all(|(m, _)| m.exe.as_ref().is_none_or(utf8)),
        _ => true,
    };
    if ok { Ok(()) } else { Err("exe path is not UTF-8: no rule can name it") }
}

impl From<wire::RequestV8> for Request {
    fn from(w: wire::RequestV8) -> Self {
        use wire::RequestV8 as W;
        match w {
            W::ToggleBlock(t) => Request::ToggleBlock(t.into()),
            W::RemoveRule { id, hash } => Request::RemoveRule { id, hash },
            W::SetRuleTimer { id, hash, secs } => Request::SetRuleTimer { id, hash, secs },
            W::BlockHost { pattern, comment } => Request::BlockHost { pattern: kept(pattern), comment: kept(comment) },
            W::RemoveHost(id) => Request::RemoveHost(id),
            W::ReloadBlocklists => Request::ReloadBlocklists,
            W::LoadProfile(name) => Request::LoadProfile(kept(name)),
            W::SaveRules => Request::SaveRules,
            W::Answer { question, exe, dest, scope, answer } => {
                Request::Answer { question, exe: kept(exe), dest: dest.into(), scope: scope.into(), answer: answer.into() }
            }
            W::StartCapture { target, replace } => Request::StartCapture { target: target.into(), replace },
            W::StopCapture { id } => Request::StopCapture { id },
            W::ScanDevices => Request::ScanDevices,
            W::WakeDevice(mac) => Request::WakeDevice(mac),
            W::CheckPorts(mac) => Request::CheckPorts(mac),
            W::SetLimit { exe, up_mb, down_mb } => Request::SetLimit { exe: kept(exe), up_mb, down_mb },
            W::AddRules { action, rules, time, place, source } => Request::AddRules {
                action: action.into(),
                rules: rules.into_iter().map(|(m, c)| (m.into(), kept(c))).collect(),
                time: time.into(),
                place: place.into(),
                source: source.into(),
            },
            W::DeliverManifest(b) => Request::DeliverManifest(b.0),
            W::ReadVerifiedHead => Request::ReadVerifiedHead,
            W::RestartKeepRules => Request::RestartKeepRules,
            W::OpenLedger => Request::OpenLedger,
            W::FleetWrite(b) => Request::FleetWrite(b.0),
            W::FleetBeacon(b) => Request::FleetBeacon(b.0),
        }
    }
}

impl From<Request> for wire::RequestV8 {
    fn from(r: Request) -> Self {
        use wire::RequestV8 as W;
        match r {
            Request::ToggleBlock(t) => W::ToggleBlock(t.into()),
            Request::RemoveRule { id, hash } => W::RemoveRule { id, hash },
            Request::SetRuleTimer { id, hash, secs } => W::SetRuleTimer { id, hash, secs },
            Request::BlockHost { pattern, comment } => W::BlockHost { pattern: pattern.into(), comment: comment.into() },
            Request::RemoveHost(id) => W::RemoveHost(id),
            Request::ReloadBlocklists => W::ReloadBlocklists,
            Request::LoadProfile(name) => W::LoadProfile(name.into()),
            Request::SaveRules => W::SaveRules,
            Request::Answer { question, exe, dest, scope, answer } => {
                W::Answer { question, exe: exe.into(), dest: dest.into(), scope: scope.into(), answer: answer.into() }
            }
            Request::StartCapture { target, replace } => W::StartCapture { target: target.into(), replace },
            Request::StopCapture { id } => W::StopCapture { id },
            Request::ScanDevices => W::ScanDevices,
            Request::WakeDevice(mac) => W::WakeDevice(mac),
            Request::CheckPorts(mac) => W::CheckPorts(mac),
            Request::SetLimit { exe, up_mb, down_mb } => W::SetLimit { exe: exe.into(), up_mb, down_mb },
            Request::AddRules { action, rules, time, place, source } => W::AddRules {
                action: action.into(),
                rules: rules.into_iter().map(|(m, c)| (m.into(), c.into())).collect(),
                time: time.into(),
                place: place.into(),
                source: source.into(),
            },
            Request::DeliverManifest(b) => W::DeliverManifest(wire::Bytes(b)),
            Request::ReadVerifiedHead => W::ReadVerifiedHead,
            Request::RestartKeepRules => W::RestartKeepRules,
            Request::OpenLedger => W::OpenLedger,
            Request::FleetWrite(b) => W::FleetWrite(wire::Bytes(b)),
            Request::FleetBeacon(b) => W::FleetBeacon(wire::Bytes(b)),
        }
    }
}

impl From<wire::BlockTarget> for BlockTarget {
    fn from(w: wire::BlockTarget) -> Self {
        match w {
            wire::BlockTarget::Net(ip, len) => BlockTarget::Net(ip, len),
            wire::BlockTarget::Port(proto, port) => BlockTarget::Port(proto, port),
            wire::BlockTarget::Exe(path) => BlockTarget::Exe(kept(path)),
            wire::BlockTarget::Quic(path) => BlockTarget::Quic(kept(path)),
        }
    }
}

impl From<BlockTarget> for wire::BlockTarget {
    fn from(t: BlockTarget) -> Self {
        match t {
            BlockTarget::Net(ip, len) => wire::BlockTarget::Net(ip, len),
            BlockTarget::Port(proto, port) => wire::BlockTarget::Port(proto, port),
            BlockTarget::Exe(path) => wire::BlockTarget::Exe(path.into()),
            BlockTarget::Quic(path) => wire::BlockTarget::Quic(path.into()),
        }
    }
}

impl From<wire::DestId> for DestId {
    fn from(w: wire::DestId) -> Self {
        DestId { remote: w.remote, port: w.port, proto: w.proto }
    }
}

impl From<DestId> for wire::DestId {
    fn from(d: DestId) -> Self {
        wire::DestId { remote: d.remote, port: d.port, proto: d.proto }
    }
}

impl From<wire::Answer> for Answer {
    fn from(w: wire::Answer) -> Self {
        match w {
            wire::Answer::Once { allow } => Answer::Once { allow },
            wire::Answer::Rule { allow, time } => Answer::Rule { allow, time: time.into() },
        }
    }
}

impl From<Answer> for wire::Answer {
    fn from(a: Answer) -> Self {
        match a {
            Answer::Once { allow } => wire::Answer::Once { allow },
            Answer::Rule { allow, time } => wire::Answer::Rule { allow, time: time.into() },
        }
    }
}

impl From<wire::Match> for Match {
    fn from(w: wire::Match) -> Self {
        Match { net: w.net, proto: w.proto, ports: w.ports, exe: w.exe.map(kept), dir: w.dir.map(Into::into) }
    }
}

impl From<Match> for wire::Match {
    fn from(m: Match) -> Self {
        wire::Match { net: m.net, proto: m.proto, ports: m.ports, exe: m.exe.map(Into::into), dir: m.dir.map(Into::into) }
    }
}

impl From<wire::Target> for Target {
    fn from(w: wire::Target) -> Self {
        match w {
            wire::Target::Interface { index, name } => Target::Interface { index, name: kept(name) },
            wire::Target::Process { pid, comm, exe } => Target::Process { pid, comm: kept(comm), exe: kept(exe) },
            wire::Target::Connection { key, label } => Target::Connection { key: from_flow_key(key), label: kept(label) },
        }
    }
}

impl From<Target> for wire::Target {
    fn from(t: Target) -> Self {
        match t {
            Target::Interface { index, name } => wire::Target::Interface { index, name: name.into() },
            Target::Process { pid, comm, exe } => wire::Target::Process { pid, comm: comm.into(), exe: exe.into() },
            Target::Connection { key, label } => wire::Target::Connection { key: flow_key(&key), label: label.into() },
        }
    }
}

pub(crate) fn flow_key(k: &FlowKey) -> wire::FlowKey {
    wire::FlowKey {
        local_addr: k.local_addr,
        remote_addr: k.remote_addr,
        ifindex: k.ifindex,
        local_port: k.local_port,
        remote_port: k.remote_port,
        proto: k.proto,
        family: k.family,
        _pad: k._pad,
    }
}

pub(crate) fn from_flow_key(k: wire::FlowKey) -> FlowKey {
    FlowKey {
        local_addr: k.local_addr,
        remote_addr: k.remote_addr,
        ifindex: k.ifindex,
        local_port: k.local_port,
        remote_port: k.remote_port,
        proto: k.proto,
        family: k.family,
        _pad: k._pad,
    }
}

/// The text of a wire string that sockowl stores, compares or sends back:
/// rule paths and comments, profile names, messages. It keeps the bytes;
/// text that is only shown goes through `RawStr::shown` instead. Bytes
/// that are not UTF-8 cannot come from a sockowl of this version (its
/// strings are `String`s); they become U+FFFD.
pub(crate) fn kept(r: sockowl_proto::RawStr) -> String {
    String::from_utf8(r.into_bytes()).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

impl From<&ToClient> for wire::ToClientV10 {
    fn from(m: &ToClient) -> Self {
        use wire::ToClientV10 as W;
        match m {
            ToClient::Hello { version, interval_ms, warnings } => W::Hello(wire::DaemonHello {
                version: *version,
                interval_ms: *interval_ms,
                warnings: warnings.iter().map(|w| w.as_str().into()).collect(),
            }),
            ToClient::Error(e) => W::Error(e.as_str().into()),
            ToClient::Snapshot(s) => W::Snapshot(Box::new(s.as_ref().into())),
            ToClient::Packets(p) => W::Packets(
                p.iter()
                    .map(|p| wire::RawPacket { time: p.time, ifindex: p.ifindex, egress: p.egress, orig_len: p.orig_len, data: wire::Bytes(p.data.clone()) })
                    .collect(),
            ),
            ToClient::Reply { req, msg } => W::Reply(wire::Reply { req: req.clone().into(), msg: msg.as_str().into() }),
            ToClient::Status(s) => W::Status(s.as_str().into()),
            ToClient::Listener(l) => W::Listener(l.into()),
            ToClient::Alert(a) => W::Alert(a.as_str().into()),
            ToClient::Dns(d) => W::Dns(d.iter().map(Into::into).collect()),
            ToClient::Log(l) => W::Log(l.iter().map(Into::into).collect()),
            ToClient::Usage(u) => W::Usage(u.into()),
            ToClient::Head(h) => W::Head(h.clone()),
            ToClient::WriteAck(b) => W::WriteAck(wire::Bytes(b.clone())),
            ToClient::State(b) => W::State(wire::Bytes(b.clone())),
        }
    }
}

impl From<wire::ToClientV10> for ToClient {
    fn from(w: wire::ToClientV10) -> Self {
        use wire::ToClientV10 as W;
        match w {
            W::Hello(h) => ToClient::Hello { version: h.version, interval_ms: h.interval_ms, warnings: h.warnings.into_iter().map(kept).collect() },
            W::Error(e) => ToClient::Error(kept(e)),
            W::Snapshot(s) => ToClient::Snapshot(Box::new((*s).into())),
            W::Packets(p) => ToClient::Packets(
                p.into_iter().map(|p| RawPacket { time: p.time, ifindex: p.ifindex, egress: p.egress, orig_len: p.orig_len, data: p.data.0 }).collect(),
            ),
            W::Reply(r) => ToClient::Reply { req: r.req.into(), msg: kept(r.msg) },
            W::Status(s) => ToClient::Status(kept(s)),
            W::Listener(l) => ToClient::Listener(l.into()),
            W::Alert(a) => ToClient::Alert(kept(a)),
            W::Dns(d) => ToClient::Dns(d.into_iter().map(Into::into).collect()),
            W::Log(l) => ToClient::Log(l.into_iter().map(Into::into).collect()),
            W::Usage(u) => ToClient::Usage(u.into()),
            W::Head(h) => ToClient::Head(h),
            W::WriteAck(b) => ToClient::WriteAck(b.0),
            W::State(b) => ToClient::State(b.0),
        }
    }
}

/// Written from a reference, like the snapshot inside it.
impl serde::Serialize for ToClient {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        wire::ToClientV10::from(self).serialize(s)
    }
}

impl<'de> serde::Deserialize<'de> for ToClient {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::ToClientV10::deserialize(d).map(Into::into)
    }
}

impl From<&Snapshot> for wire::SnapshotV6 {
    fn from(s: &Snapshot) -> Self {
        wire::SnapshotV6 {
            collector: (&s.collector).into(),
            names: (&s.names).into(),
            rules: (&s.rules).into(),
            questions: s.questions.iter().map(Into::into).collect(),
            capture: s.capture.as_ref().map(|c| wire::CaptureInfo { id: c.id, target: c.target.clone().into(), running: c.running, dropped: c.dropped }),
            devices: s.devices.iter().map(Into::into).collect(),
            fleet_guard: s.rules.fleet_guard.clone(),
            exe_paths: s.exe_paths.iter().map(|(pid, p)| (*pid, p.as_str().into())).collect(),
            ledger: s.rules.ledger.clone(),
        }
    }
}

impl From<wire::SnapshotV6> for Snapshot {
    fn from(w: wire::SnapshotV6) -> Self {
        let mut rules: Rules = w.rules.into();
        rules.fleet_guard = w.fleet_guard;
        rules.ledger = w.ledger;
        let exe_paths: BTreeMap<u32, String> = w.exe_paths.into_iter().map(|(pid, p)| (pid, kept(p))).collect();
        let mut collector: Collector = w.collector.into();
        // The flows carry the shown exe; the exact path comes by pid.
        for o in collector.flows.values_mut().filter_map(|f| f.owner.as_mut()) {
            if let Some(d) = o.details.as_mut() {
                d.path = exe_paths.get(&o.pid).cloned();
            }
        }
        Snapshot {
            collector,
            names: w.names.into(),
            rules,
            questions: w.questions.into_iter().map(Into::into).collect(),
            capture: w.capture.map(|c| CaptureInfo { id: c.id, target: c.target.into(), running: c.running, dropped: c.dropped }),
            devices: w.devices.into_iter().map(Into::into).collect(),
            exe_paths,
        }
    }
}

/// On the wire a snapshot is a `wire::SnapshotV6`. Written from a
/// reference: a snapshot is large and goes out after each change.
impl serde::Serialize for Snapshot {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        wire::SnapshotV6::from(self).serialize(s)
    }
}

impl<'de> serde::Deserialize<'de> for Snapshot {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::SnapshotV6::deserialize(d).map(Into::into)
    }
}

/// `From` in both directions for enums whose variants have no fields and
/// the same names on both sides.
macro_rules! same_variants {
    ($($ty:ty, $wire:ident: $($v:ident)*;)*) => {$(
        impl From<wire::$wire> for $ty {
            fn from(w: wire::$wire) -> Self {
                match w {
                    $(wire::$wire::$v => Self::$v,)*
                }
            }
        }

        impl From<$ty> for wire::$wire {
            fn from(v: $ty) -> Self {
                match v {
                    $(<$ty>::$v => Self::$v,)*
                }
            }
        }
    )*};
}

same_variants! {
    Scope, Scope: Program Port Destination;
    Action, Action: Allow Deny Ask;
    Dir, Dir: Out In;
    RuleTime, RuleTime: Always Hour Day Session;
    Place, Place: Top Bottom;
    RuleSource, RuleSource: Local Learn;
    crate::collector::OwnerSource, OwnerSource: Unknown ProcPort Container Listener ProcExact Kernel;
    crate::ifaces::Kind, Kind: Physical Bridge Peer Other;
}

/// A `&'static str` label read back from a string. Labels come from a
/// small fixed set (TCP states, name sources), so each distinct value is
/// kept once; past a limit unknown values read as "?".
pub mod label {
    use std::{
        collections::HashSet,
        sync::{Mutex, OnceLock},
    };

    const MAX_LABELS: usize = 64;

    /// A label: one of a small fixed set of strings.
    pub type Label = &'static str;

    pub fn intern(s: &str) -> &'static str {
        static LABELS: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
        let mut set = LABELS.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = set.get(s) {
            return l;
        }
        if set.len() >= MAX_LABELS {
            return "?";
        }
        let l: &'static str = Box::leak(s.to_owned().into_boxed_str());
        set.insert(l);
        l
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../sockowl-proto/testdata/sockowl/local");

    fn golden(name: &str, version: u16) -> Vec<String> {
        let path = format!("{GOLDEN}/{name}/v{version}.jsonl");
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")).lines().map(String::from).collect()
    }

    /// One request of each kind, in the order of the golden file
    /// `sockowl/local/request/v7.jsonl`. The match has no wildcard arm: a
    /// new request does not compile until it has a sample here.
    fn samples() -> Vec<Request> {
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let m = Match { net: Some((ip, 32)), proto: Some(6), ports: Some((443, 443)), exe: Some("/usr/bin/curl".into()), dir: Some(Dir::Out) };
        let mut addr = [0; 16];
        addr[..4].copy_from_slice(&[192, 0, 2, 1]);
        let key = FlowKey {
            local_addr: addr,
            remote_addr: [255; 16],
            ifindex: u32::MAX,
            local_port: 40000,
            remote_port: 443,
            proto: 6,
            family: 4,
            _pad: [0, 0],
        };
        let all = vec![
            Request::ToggleBlock(BlockTarget::Net(ip, 32)),
            Request::RemoveRule { id: 1, hash: Hash([0xab; 32]) },
            Request::SetRuleTimer { id: 1, hash: Hash([u8::MAX; 32]), secs: Some(60) },
            Request::BlockHost { pattern: "*.example.com".into(), comment: "c".into() },
            Request::RemoveHost(2),
            Request::ReloadBlocklists,
            Request::LoadProfile("work".into()),
            Request::SaveRules,
            Request::Answer {
                question: AskId { boot: 7, n: 3 },
                exe: "/usr/bin/curl".into(),
                dest: DestId { remote: ip, port: 443, proto: 6 },
                scope: Scope::Port,
                answer: Answer::Rule { allow: true, time: RuleTime::Hour },
            },
            Request::StartCapture { target: Target::Interface { index: 2, name: "eth0".into() }, replace: None },
            Request::ScanDevices,
            Request::WakeDevice([1, 2, 3, 4, 5, 6]),
            Request::CheckPorts([1, 2, 3, 4, 5, 6]),
            Request::SetLimit { exe: "/usr/bin/curl".into(), up_mb: Some(1.5), down_mb: None },
            Request::AddRules {
                action: Action::Deny,
                rules: vec![(m.clone(), "c".into())],
                time: RuleTime::Hour,
                place: Place::Top,
                source: RuleSource::Local,
            },
            Request::AddRules {
                action: Action::Allow,
                rules: vec![(m, "c".into())],
                time: RuleTime::Always,
                place: Place::Bottom,
                source: RuleSource::Learn,
            },
            Request::ToggleBlock(BlockTarget::Port(17, u16::MAX)),
            Request::ToggleBlock(BlockTarget::Exe("/usr/bin/curl".into())),
            Request::ToggleBlock(BlockTarget::Quic("/usr/bin/firefox".into())),
            Request::ToggleBlock(BlockTarget::Net("2001:db8::".parse().unwrap(), 128)),
            Request::SetRuleTimer { id: u32::MAX, hash: Hash::ZERO, secs: None },
            Request::Answer {
                question: AskId { boot: u64::MAX, n: u64::MAX },
                exe: "/usr/bin/curl".into(),
                dest: DestId { remote: "2001:db8::1".parse().unwrap(), port: u16::MAX, proto: 17 },
                scope: Scope::Program,
                answer: Answer::Once { allow: false },
            },
            Request::Answer {
                question: AskId { boot: 1, n: 4 },
                exe: "/usr/bin/curl".into(),
                dest: DestId { remote: ip, port: 53, proto: 17 },
                scope: Scope::Destination,
                answer: Answer::Rule { allow: false, time: RuleTime::Day },
            },
            Request::StartCapture { target: Target::Connection { key, label: "curl 192.0.2.1:443".into() }, replace: None },
            Request::SetLimit { exe: "/usr/bin/curl".into(), up_mb: None, down_mb: Some(0.25) },
            Request::AddRules {
                action: Action::Ask,
                rules: vec![
                    (Match { dir: Some(Dir::In), ..Match::default() }, String::new()),
                    (Match { proto: Some(17), ports: Some((1, u16::MAX)), ..Match::default() }, "ünïcode \"quoted\"".into()),
                ],
                time: RuleTime::Session,
                place: Place::Top,
                source: RuleSource::Local,
            },
            Request::DeliverManifest(vec![0xa5, 0, 1, 0xfe, 0xff]),
            Request::ReadVerifiedHead,
            Request::StartCapture {
                target: Target::Process { pid: u32::MAX, comm: "curl".into(), exe: "/usr/bin/cu\u{200b}rl".into() },
                replace: Some(u64::MAX),
            },
            Request::StartCapture { target: Target::Connection { key, label: "curl 192.0.2.1:443".into() }, replace: None },
            Request::StopCapture { id: u64::MAX },
            Request::ToggleBlock(BlockTarget::Exe("/usr/bin/cu?rl".into())),
            Request::ToggleBlock(BlockTarget::Quic("/usr/bin/fire\u{feff}fox".into())),
            Request::SetLimit { exe: "/usr/bin/cu\u{202e}rl".into(), up_mb: Some(20.0), down_mb: Some(20.0) },
            Request::RestartKeepRules,
            Request::OpenLedger,
            Request::FleetWrite(vec![0xa4, 0x00, 0xff]),
            Request::FleetBeacon(vec![0xa2, 0x00, 0xff]),
        ];
        for r in &all {
            match r {
                Request::ToggleBlock(_)
                | Request::RemoveRule { .. }
                | Request::SetRuleTimer { .. }
                | Request::BlockHost { .. }
                | Request::RemoveHost(_)
                | Request::ReloadBlocklists
                | Request::LoadProfile(_)
                | Request::SaveRules
                | Request::Answer { .. }
                | Request::StartCapture { .. }
                | Request::StopCapture { .. }
                | Request::ScanDevices
                | Request::WakeDevice(_)
                | Request::CheckPorts(_)
                | Request::SetLimit { .. }
                | Request::AddRules { .. }
                | Request::DeliverManifest(_)
                | Request::ReadVerifiedHead
                | Request::RestartKeepRules
                | Request::OpenLedger
                | Request::FleetWrite(_)
                | Request::FleetBeacon(_) => {}
            }
        }
        all
    }

    /// Every request has a write class (check 8 by kind): only the
    /// allowlist of the design is narrowing, root and fleet requests are no
    /// writes, all else needs the controller key.
    #[test]
    fn every_request_has_its_write_class() {
        use WriteClass::{Controller as C, Narrowing as N, NotAWrite as X};
        let got: Vec<(String, WriteClass)> = samples()
            .into_iter()
            .map(|r| {
                let line = serde_json::to_string(&wire::RequestV8::from(r.clone())).unwrap();
                (line.chars().take(24).collect(), r.write_class())
            })
            .collect();
        for (r, class) in samples().iter().zip(&got) {
            let want = match r {
                Request::ToggleBlock(_) | Request::BlockHost { .. } | Request::SetLimit { .. } | Request::StopCapture { .. } => N,
                Request::AddRules { action, .. } => {
                    if *action == Action::Deny { N } else { C }
                }
                Request::Answer { answer, .. } => {
                    let allow = match answer {
                        crate::app::Answer::Once { allow } | crate::app::Answer::Rule { allow, .. } => *allow,
                    };
                    if allow { C } else { N }
                }
                Request::RemoveRule { .. }
                | Request::SetRuleTimer { .. }
                | Request::RemoveHost(_)
                | Request::ReloadBlocklists
                | Request::LoadProfile(_)
                | Request::SaveRules
                | Request::StartCapture { .. }
                | Request::ScanDevices
                | Request::WakeDevice(_)
                | Request::CheckPorts(_) => C,
                Request::DeliverManifest(_) | Request::ReadVerifiedHead | Request::RestartKeepRules | Request::OpenLedger | Request::FleetWrite(_) | Request::FleetBeacon(_) => X,
            };
            assert_eq!(class.1, want, "{}", class.0);
        }
        // Both answers and both kinds of rules are in the samples.
        for want in [N, C, X] {
            assert!(got.iter().any(|g| g.1 == want), "{want:?}");
        }
        let deny = Request::AddRules { action: Action::Deny, rules: Vec::new(), time: RuleTime::Always, place: Place::Top, source: RuleSource::Local };
        assert_eq!(deny.write_class(), N);
        let allow = Request::AddRules { action: Action::Allow, rules: Vec::new(), time: RuleTime::Always, place: Place::Top, source: RuleSource::Local };
        assert_eq!(allow.write_class(), C);
        let ask = Request::AddRules { action: Action::Ask, rules: Vec::new(), time: RuleTime::Always, place: Place::Top, source: RuleSource::Local };
        assert_eq!(ask.write_class(), C);
    }

    /// A request goes out as the line it had before the wire structs, and
    /// `ToClient::Reply` carries it with the same bytes.
    #[test]
    fn requests_keep_their_bytes() {
        let file = golden("request", 8);
        let all = samples();
        assert_eq!(all.len(), file.len(), "one sample per line of the golden file");
        for (r, want) in all.into_iter().zip(&file) {
            let reply = ToClient::Reply { req: r.clone(), msg: "m".into() };
            assert_eq!(line(&reply), format!("{{\"Reply\":{{\"req\":{want},\"msg\":\"m\"}}}}\n"), "in a reply");
            assert_eq!(line(&wire::ToDaemonV8::from(ToDaemon::Request(r))), format!("{{\"Request\":{want}}}\n"));
        }
    }

    #[test]
    fn hellos_keep_their_bytes() {
        let file = golden("hello", 1);
        let hellos = [ToDaemon::Hello { version: 14, light: false }, ToDaemon::Hello { version: u32::MAX, light: true }];
        assert_eq!(hellos.len(), file.len());
        for (h, want) in hellos.into_iter().zip(&file) {
            assert_eq!(line(&wire::ToDaemonV8::from(h)), format!("{{\"Hello\":{want}}}\n"));
        }
    }

    #[test]
    fn golden_requests_convert_both_ways() {
        for l in golden("request", 8) {
            let w: wire::RequestV8 = serde_json::from_str(&l).unwrap();
            let back = wire::RequestV8::from(Request::from(w.clone()));
            assert_eq!(back, w, "{l}");
            let reply = format!("{{\"Reply\":{{\"req\":{l},\"msg\":\"m\"}}}}");
            let Ok(ToClient::Reply { req, .. }) = serde_json::from_str::<ToClient>(&reply) else { panic!("{reply}") };
            assert_eq!(req, Request::from(w), "a reply reads the same request");
        }
    }

    /// A golden snapshot reads into sockowl's types and back to the same
    /// wire struct. Only the order of sets and the question's age (an
    /// `Instant` on this side) may change.
    #[test]
    fn golden_snapshots_convert_both_ways() {
        let norm = |mut w: wire::SnapshotV6| {
            w.collector.counted.sort_unstable();
            w.questions.iter_mut().for_each(|q| q.since = 0);
            w
        };
        for l in golden("snapshot", 6) {
            let w: wire::SnapshotV6 = serde_json::from_str(&l).unwrap();
            let back = wire::SnapshotV6::from(&Snapshot::from(w.clone()));
            assert_eq!(norm(back), norm(w), "{l}");
        }
    }


    /// Each golden line from the daemon reads into a `ToClient` and back
    /// to the same wire struct (the snapshot as above). A log event keeps
    /// its time as text (`connlog::Entry`), which ends in the year 9999.
    #[test]
    fn golden_to_client_lines_convert_both_ways() {
        let norm = |w: wire::ToClientV10| match w {
            wire::ToClientV10::Snapshot(mut s) => {
                s.collector.counted.sort_unstable();
                s.questions.iter_mut().for_each(|q| q.since = 0);
                wire::ToClientV10::Snapshot(s)
            }
            wire::ToClientV10::Log(mut l) => {
                l.iter_mut().filter(|e| e.time > 253_402_300_799).for_each(|e| e.time = 0);
                wire::ToClientV10::Log(l)
            }
            other => other,
        };
        let file = golden("to-client", 10);
        assert_eq!(file.len(), 18, "one line of each kind, the head with and without a value, a reply to a root request, to a fleet write and to a beacon, a write answer, a state statement");
        for l in file {
            let w: wire::ToClientV10 = serde_json::from_str(&l).unwrap();
            let back = wire::ToClientV10::from(&ToClient::from(w.clone()));
            assert_eq!(norm(back), norm(w), "{l}");
        }
    }

}
