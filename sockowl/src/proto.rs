//! What the monitor and a UI exchange: requests from the UI, snapshots and
//! captured packets from the monitor. Plain data with serde, so the same
//! types run in one process (local mode) and over a socket (daemon).

use std::time::SystemTime;

use sockowl_common::FlowKey;
use sockowl_proto::local as wire;

use crate::{
    app::Answer,
    ask::{Dest, Prompt, Scope},
    capture::Target,
    collector::Collector,
    ifaces::Names,
    rules::{Action, BlockTarget, Dir, Match, Rules},
};

/// Version of this protocol. Client and daemon must have the same. The
/// lines a UI sends and the snapshots it gets are the wire structs of
/// `sockowl_proto::local`; their golden files fail when one changes
/// without a new version.
pub const VERSION: u32 = 15;

pub use crate::rules::{Place, RuleTime};

/// Where `sockowld` listens: in its own runtime directory, so the unit
/// needs no write access to all of /run.
pub const DEFAULT_SOCKET: &str = "/run/sockowl/sockowl.sock";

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
/// the connection.
pub const MAX_REQUEST_LINE: u64 = 64 * 1024;

/// One line from a UI to the daemon. The first must be `Hello`. On the
/// socket it is a `wire::ToDaemonV1`.
#[derive(Clone, Debug, PartialEq)]
pub enum ToDaemon {
    /// `light`: the client reads only questions and messages (the
    /// notifier): its snapshots have no flows, and it gets no packets and
    /// no DNS log.
    Hello { version: u32, light: bool },
    Request(Request),
}

/// One line from the monitor to a UI.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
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
/// On the wire it is a `wire::RequestV1`. It is serializable only for
/// `ToClient::Reply`, with the bytes of the wire struct.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(into = "wire::RequestV1", from = "wire::RequestV1")]
pub enum Request {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    RemoveRule(u32),
    /// Rule `id` ends `secs` from now; None: it never ends.
    SetRuleTimer { id: u32, secs: Option<u64> },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost { pattern: String, comment: String },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(String),
    SaveRules,
    /// Answer a question for one of its destinations.
    Answer { question: u64, dest: DestId, scope: Scope, answer: Answer },
    StartCapture(Target),
    StopCapture,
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
    /// `Rules::upsert`.
    AddRules { action: crate::rules::Action, rules: Vec<(crate::rules::Match, String)>, time: RuleTime, place: Place },
}

/// One destination of a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DestId {
    pub remote: std::net::IpAddr,
    pub port: u16,
    pub proto: u8,
}

/// Everything a UI shows, taken after each change. On the wire it is a
/// `wire::SnapshotV1`.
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
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RawPacket {
    pub time: SystemTime,
    pub ifindex: u32,
    pub egress: bool,
    /// Original length on the wire, including the Ethernet header.
    pub orig_len: u32,
    /// Ethernet-framed bytes.
    #[serde(with = "base64_bytes")]
    pub data: Vec<u8>,
}

impl From<&Dest> for DestId {
    fn from(d: &Dest) -> Self {
        DestId { remote: d.remote, port: d.port, proto: d.proto }
    }
}

// Conversions between the wire structs of `sockowl_proto::local` and the
// types sockowl works with. Both sides have the same fields, so no
// direction can fail.

impl From<wire::ToDaemonV1> for ToDaemon {
    fn from(w: wire::ToDaemonV1) -> Self {
        match w {
            wire::ToDaemonV1::Hello(h) => ToDaemon::Hello { version: h.version, light: h.light },
            wire::ToDaemonV1::Request(r) => ToDaemon::Request(r.into()),
        }
    }
}

impl From<ToDaemon> for wire::ToDaemonV1 {
    fn from(m: ToDaemon) -> Self {
        match m {
            ToDaemon::Hello { version, light } => wire::ToDaemonV1::Hello(wire::HelloV1 { version, light }),
            ToDaemon::Request(r) => wire::ToDaemonV1::Request(r.into()),
        }
    }
}

impl From<wire::RequestV1> for Request {
    fn from(w: wire::RequestV1) -> Self {
        use wire::RequestV1 as W;
        match w {
            W::ToggleBlock(t) => Request::ToggleBlock(t.into()),
            W::RemoveRule(id) => Request::RemoveRule(id),
            W::SetRuleTimer { id, secs } => Request::SetRuleTimer { id, secs },
            W::BlockHost { pattern, comment } => Request::BlockHost { pattern, comment },
            W::RemoveHost(id) => Request::RemoveHost(id),
            W::ReloadBlocklists => Request::ReloadBlocklists,
            W::LoadProfile(name) => Request::LoadProfile(name),
            W::SaveRules => Request::SaveRules,
            W::Answer { question, dest, scope, answer } => {
                Request::Answer { question, dest: dest.into(), scope: scope.into(), answer: answer.into() }
            }
            W::StartCapture(t) => Request::StartCapture(t.into()),
            W::StopCapture => Request::StopCapture,
            W::ScanDevices => Request::ScanDevices,
            W::WakeDevice(mac) => Request::WakeDevice(mac),
            W::CheckPorts(mac) => Request::CheckPorts(mac),
            W::SetLimit { exe, up_mb, down_mb } => Request::SetLimit { exe, up_mb, down_mb },
            W::AddRules { action, rules, time, place } => Request::AddRules {
                action: action.into(),
                rules: rules.into_iter().map(|(m, c)| (m.into(), c)).collect(),
                time: time.into(),
                place: place.into(),
            },
        }
    }
}

impl From<Request> for wire::RequestV1 {
    fn from(r: Request) -> Self {
        use wire::RequestV1 as W;
        match r {
            Request::ToggleBlock(t) => W::ToggleBlock(t.into()),
            Request::RemoveRule(id) => W::RemoveRule(id),
            Request::SetRuleTimer { id, secs } => W::SetRuleTimer { id, secs },
            Request::BlockHost { pattern, comment } => W::BlockHost { pattern, comment },
            Request::RemoveHost(id) => W::RemoveHost(id),
            Request::ReloadBlocklists => W::ReloadBlocklists,
            Request::LoadProfile(name) => W::LoadProfile(name),
            Request::SaveRules => W::SaveRules,
            Request::Answer { question, dest, scope, answer } => {
                W::Answer { question, dest: dest.into(), scope: scope.into(), answer: answer.into() }
            }
            Request::StartCapture(t) => W::StartCapture(t.into()),
            Request::StopCapture => W::StopCapture,
            Request::ScanDevices => W::ScanDevices,
            Request::WakeDevice(mac) => W::WakeDevice(mac),
            Request::CheckPorts(mac) => W::CheckPorts(mac),
            Request::SetLimit { exe, up_mb, down_mb } => W::SetLimit { exe, up_mb, down_mb },
            Request::AddRules { action, rules, time, place } => W::AddRules {
                action: action.into(),
                rules: rules.into_iter().map(|(m, c)| (m.into(), c)).collect(),
                time: time.into(),
                place: place.into(),
            },
        }
    }
}

impl From<wire::BlockTarget> for BlockTarget {
    fn from(w: wire::BlockTarget) -> Self {
        match w {
            wire::BlockTarget::Net(ip, len) => BlockTarget::Net(ip, len),
            wire::BlockTarget::Port(proto, port) => BlockTarget::Port(proto, port),
            wire::BlockTarget::Exe(path) => BlockTarget::Exe(path),
            wire::BlockTarget::Quic(path) => BlockTarget::Quic(path),
        }
    }
}

impl From<BlockTarget> for wire::BlockTarget {
    fn from(t: BlockTarget) -> Self {
        match t {
            BlockTarget::Net(ip, len) => wire::BlockTarget::Net(ip, len),
            BlockTarget::Port(proto, port) => wire::BlockTarget::Port(proto, port),
            BlockTarget::Exe(path) => wire::BlockTarget::Exe(path),
            BlockTarget::Quic(path) => wire::BlockTarget::Quic(path),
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
            wire::Target::Process { pid, comm } => Target::Process { pid, comm: kept(comm) },
            wire::Target::Connection { key, label } => Target::Connection { key: from_flow_key(key), label: kept(label) },
        }
    }
}

impl From<Target> for wire::Target {
    fn from(t: Target) -> Self {
        match t {
            Target::Interface { index, name } => wire::Target::Interface { index, name: name.into() },
            Target::Process { pid, comm } => wire::Target::Process { pid, comm: comm.into() },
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

impl From<&Snapshot> for wire::SnapshotV1 {
    fn from(s: &Snapshot) -> Self {
        wire::SnapshotV1 {
            collector: (&s.collector).into(),
            names: (&s.names).into(),
            rules: (&s.rules).into(),
            questions: s.questions.iter().map(Into::into).collect(),
            capture: s.capture.as_ref().map(|c| wire::CaptureInfo { id: c.id, target: c.target.clone().into(), running: c.running, dropped: c.dropped }),
            devices: s.devices.iter().map(Into::into).collect(),
        }
    }
}

impl From<wire::SnapshotV1> for Snapshot {
    fn from(w: wire::SnapshotV1) -> Self {
        Snapshot {
            collector: w.collector.into(),
            names: w.names.into(),
            rules: w.rules.into(),
            questions: w.questions.into_iter().map(Into::into).collect(),
            capture: w.capture.map(|c| CaptureInfo { id: c.id, target: c.target.into(), running: c.running, dropped: c.dropped }),
            devices: w.devices.into_iter().map(Into::into).collect(),
        }
    }
}

/// On the wire a snapshot is a `wire::SnapshotV1`. Written from a
/// reference: a snapshot is large and goes out after each change.
impl serde::Serialize for Snapshot {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        wire::SnapshotV1::from(self).serialize(s)
    }
}

impl<'de> serde::Deserialize<'de> for Snapshot {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        wire::SnapshotV1::deserialize(d).map(Into::into)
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
    crate::collector::OwnerSource, OwnerSource: Unknown ProcPort Container Listener ProcExact Kernel;
    crate::ifaces::Kind, Kind: Physical Bridge Peer Other;
}

/// Bytes as one base64 string: JSON arrays of numbers are four times as
/// long.
mod base64_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(data: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(data))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        STANDARD.decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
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

    fn golden(name: &str) -> Vec<String> {
        let path = format!("{GOLDEN}/{name}/v1.jsonl");
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")).lines().map(String::from).collect()
    }

    /// One request of each kind, in the order of the golden file
    /// `sockowl/local/request/v1.jsonl`. The match has no wildcard arm: a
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
            Request::RemoveRule(1),
            Request::SetRuleTimer { id: 1, secs: Some(60) },
            Request::BlockHost { pattern: "*.example.com".into(), comment: "c".into() },
            Request::RemoveHost(2),
            Request::ReloadBlocklists,
            Request::LoadProfile("work".into()),
            Request::SaveRules,
            Request::Answer {
                question: 3,
                dest: DestId { remote: ip, port: 443, proto: 6 },
                scope: Scope::Port,
                answer: Answer::Rule { allow: true, time: RuleTime::Hour },
            },
            Request::StartCapture(Target::Interface { index: 2, name: "eth0".into() }),
            Request::StopCapture,
            Request::ScanDevices,
            Request::WakeDevice([1, 2, 3, 4, 5, 6]),
            Request::CheckPorts([1, 2, 3, 4, 5, 6]),
            Request::SetLimit { exe: "/usr/bin/curl".into(), up_mb: Some(1.5), down_mb: None },
            Request::AddRules { action: Action::Deny, rules: vec![(m.clone(), "c".into())], time: RuleTime::Hour, place: Place::Top },
            Request::AddRules { action: Action::Allow, rules: vec![(m, "c".into())], time: RuleTime::Always, place: Place::Bottom },
            Request::ToggleBlock(BlockTarget::Port(17, u16::MAX)),
            Request::ToggleBlock(BlockTarget::Exe("/usr/bin/curl".into())),
            Request::ToggleBlock(BlockTarget::Quic("/usr/bin/firefox".into())),
            Request::ToggleBlock(BlockTarget::Net("2001:db8::".parse().unwrap(), 128)),
            Request::SetRuleTimer { id: u32::MAX, secs: None },
            Request::Answer {
                question: u64::MAX,
                dest: DestId { remote: "2001:db8::1".parse().unwrap(), port: u16::MAX, proto: 17 },
                scope: Scope::Program,
                answer: Answer::Once { allow: false },
            },
            Request::Answer {
                question: 4,
                dest: DestId { remote: ip, port: 53, proto: 17 },
                scope: Scope::Destination,
                answer: Answer::Rule { allow: false, time: RuleTime::Day },
            },
            Request::StartCapture(Target::Process { pid: u32::MAX, comm: "curl".into() }),
            Request::StartCapture(Target::Connection { key, label: "curl 192.0.2.1:443".into() }),
            Request::SetLimit { exe: "/usr/bin/curl".into(), up_mb: None, down_mb: Some(0.25) },
            Request::AddRules {
                action: Action::Ask,
                rules: vec![
                    (Match { dir: Some(Dir::In), ..Match::default() }, String::new()),
                    (Match { proto: Some(17), ports: Some((1, u16::MAX)), ..Match::default() }, "ünïcode \"quoted\"".into()),
                ],
                time: RuleTime::Session,
                place: Place::Top,
            },
        ];
        for r in &all {
            match r {
                Request::ToggleBlock(_)
                | Request::RemoveRule(_)
                | Request::SetRuleTimer { .. }
                | Request::BlockHost { .. }
                | Request::RemoveHost(_)
                | Request::ReloadBlocklists
                | Request::LoadProfile(_)
                | Request::SaveRules
                | Request::Answer { .. }
                | Request::StartCapture(_)
                | Request::StopCapture
                | Request::ScanDevices
                | Request::WakeDevice(_)
                | Request::CheckPorts(_)
                | Request::SetLimit { .. }
                | Request::AddRules { .. } => {}
            }
        }
        all
    }

    /// A request goes out as the line it had before the wire structs, and
    /// `ToClient::Reply` carries it with the same bytes.
    #[test]
    fn requests_keep_their_bytes() {
        let file = golden("request");
        let all = samples();
        assert_eq!(all.len(), file.len(), "one sample per line of the golden file");
        for (r, want) in all.into_iter().zip(&file) {
            assert_eq!(serde_json::to_string(&r).unwrap(), *want, "in a reply");
            assert_eq!(line(&wire::ToDaemonV1::from(ToDaemon::Request(r))), format!("{{\"Request\":{want}}}\n"));
        }
    }

    #[test]
    fn hellos_keep_their_bytes() {
        let file = golden("hello");
        let hellos = [ToDaemon::Hello { version: 14, light: false }, ToDaemon::Hello { version: u32::MAX, light: true }];
        assert_eq!(hellos.len(), file.len());
        for (h, want) in hellos.into_iter().zip(&file) {
            assert_eq!(line(&wire::ToDaemonV1::from(h)), format!("{{\"Hello\":{want}}}\n"));
        }
    }

    /// `proto::VERSION` is what client and daemon compare in the hello. It
    /// must change whenever a wire type of the local socket gets a new
    /// version, or an old client and a new daemon would accept each other
    /// and then fail on every changed request. Change both, then this table.
    #[test]
    fn version_follows_the_wire_types() {
        use sockowl_proto::{ToCurrent, Versioned};
        // Through the chain: a new version is a new struct (`RequestV2`),
        // so the constant of `RequestV1` never changes.
        let request = <<wire::RequestV1 as ToCurrent>::Current as Versioned>::VERSION;
        let hello = <<wire::HelloV1 as ToCurrent>::Current as Versioned>::VERSION;
        let snapshot = <<wire::SnapshotV1 as ToCurrent>::Current as Versioned>::VERSION;
        let now = (VERSION, request, hello, snapshot);
        assert_eq!(now, (15, 1, 1, 1), "a wire type version changed: raise proto::VERSION, then update this table");
    }

    #[test]
    fn golden_requests_convert_both_ways() {
        for l in golden("request") {
            let w: wire::RequestV1 = serde_json::from_str(&l).unwrap();
            let back = wire::RequestV1::from(Request::from(w.clone()));
            assert_eq!(back, w, "{l}");
            let r: Request = serde_json::from_str(&l).unwrap();
            assert_eq!(r, Request::from(w), "a reply reads the same request");
        }
    }

    /// A golden snapshot reads into sockowl's types and back to the same
    /// wire struct. Only the order of sets and the question's age (an
    /// `Instant` on this side) may change.
    #[test]
    fn golden_snapshots_convert_both_ways() {
        let norm = |mut w: wire::SnapshotV1| {
            w.collector.counted.sort_unstable();
            w.questions.iter_mut().for_each(|q| q.since = 0);
            w
        };
        for l in golden("snapshot") {
            let w: wire::SnapshotV1 = serde_json::from_str(&l).unwrap();
            let back = wire::SnapshotV1::from(&Snapshot::from(w.clone()));
            assert_eq!(norm(back), norm(w), "{l}");
        }
    }

}
