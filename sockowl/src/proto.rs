//! What the monitor and a UI exchange: requests from the UI, snapshots and
//! captured packets from the monitor. Plain data with serde, so the same
//! types run in one process (local mode) and over a socket (daemon).

use std::time::SystemTime;

use crate::{
    app::Answer,
    ask::{Dest, Prompt, Scope},
    capture::Target,
    collector::Collector,
    ifaces::Names,
    rules::{BlockTarget, Rules},
};

/// Version of this protocol. Client and daemon must have the same. The
/// test `wire_format_matches_the_version` fails when a request changes
/// without a new version.
pub const VERSION: u32 = 13;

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

/// One line from a UI to the daemon. The first must be `Hello`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ToDaemon {
    /// `light`: the client reads only questions and messages (the
    /// notifier): its snapshots have no flows, and it gets no packets and
    /// no DNS log.
    Hello {
        version: u32,
        #[serde(default)]
        light: bool,
    },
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
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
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
    /// Adds allow rules at the end of the table (learning mode), with
    /// their comments. All or none.
    AddAllowRules(Vec<(crate::rules::Match, String)>),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit { exe: String, up_mb: Option<f64>, down_mb: Option<f64> },
    /// Adds rules on top of the table, so they win over the older rules,
    /// with their comments. All or none.
    AddRules { action: crate::rules::Action, rules: Vec<(crate::rules::Match, String)>, time: RuleTime },
}

/// How long the rules of a rule menu stay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

/// One destination of a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DestId {
    pub remote: std::net::IpAddr,
    pub port: u16,
    pub proto: u8,
}

/// Everything a UI shows, taken after each change.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    pub collector: Collector,
    pub names: Names,
    pub rules: Rules,
    /// Open questions, oldest first.
    pub questions: Vec<Prompt>,
    pub capture: Option<CaptureInfo>,
    /// Devices on the LANs, by interface and address.
    #[serde(default)]
    pub devices: Vec<crate::devices::Device>,
}

/// The running or last capture. The packets come separately.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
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

/// An `Instant` as its age in milliseconds. Instants are only meaningful
/// inside one process; the age is the same on both sides.
pub mod age {
    use std::time::{Duration, Instant};

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(t: &Instant, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(t.elapsed().as_millis() as u64)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Instant, D::Error> {
        let ms = u64::deserialize(d)?;
        let now = Instant::now();
        Ok(now.checked_sub(Duration::from_millis(ms)).unwrap_or(now))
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

    use serde::{Deserialize, Deserializer};

    const MAX_LABELS: usize = 64;

    /// A label. The alias also keeps serde from borrowing the field from
    /// the input, which a plain `&'static str` field would.
    pub type Label = &'static str;

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
        let s = String::deserialize(d)?;
        Ok(intern(&s))
    }

    fn intern(s: &str) -> &'static str {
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

/// A map as a list of its values: JSON object keys must be strings, and
/// each value already holds its key.
pub mod values {
    use std::{collections::HashMap, hash::Hash};

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub trait Keyed {
        type Key: Eq + Hash;
        fn key(&self) -> Self::Key;
    }

    pub fn serialize<K, V: Serialize, S: Serializer>(m: &HashMap<K, V>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(m.values())
    }

    pub fn deserialize<'de, V, D>(d: D) -> Result<HashMap<V::Key, V>, D::Error>
    where
        V: Keyed + serde::de::DeserializeOwned,
        D: Deserializer<'de>,
    {
        Ok(Vec::<V>::deserialize(d)?.into_iter().map(|v| (v.key(), v)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Action, Dir, Match};

    /// One request of each kind. The match has no wildcard arm: a new
    /// request does not compile until it has a sample here.
    fn samples() -> Vec<Request> {
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let m = Match { net: Some((ip, 32)), proto: Some(6), ports: Some((443, 443)), exe: Some("/usr/bin/curl".into()), dir: Some(Dir::Out) };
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
                answer: Answer::Timed { allow: true, secs: 3600 },
            },
            Request::StartCapture(Target::Interface { index: 2, name: "eth0".into() }),
            Request::StopCapture,
            Request::ScanDevices,
            Request::WakeDevice([1, 2, 3, 4, 5, 6]),
            Request::CheckPorts([1, 2, 3, 4, 5, 6]),
            Request::AddAllowRules(vec![(m.clone(), "c".into())]),
            Request::SetLimit { exe: "/usr/bin/curl".into(), up_mb: Some(1.5), down_mb: None },
            Request::AddRules { action: Action::Deny, rules: vec![(m, "c".into())], time: RuleTime::Hour },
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
                | Request::AddAllowRules(_)
                | Request::SetLimit { .. }
                | Request::AddRules { .. } => {}
            }
        }
        all
    }

    /// The requests as JSON lines after a line with the version. A daemon
    /// of another version cannot read a changed request, so a change needs
    /// a new VERSION. `UPDATE_WIRE=1 cargo test` writes the file again.
    #[test]
    fn wire_format_matches_the_version() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/wire-requests.jsonl");
        let mut now = format!("version {VERSION}\n");
        for r in samples() {
            now.push_str(&line(&ToDaemon::Request(r)));
        }
        if std::env::var_os("UPDATE_WIRE").is_some() {
            std::fs::write(path, &now).unwrap();
        }
        let file = std::fs::read_to_string(path).unwrap_or_default();
        let version_of = |s: &str| s.lines().next().unwrap_or_default().to_string();
        if file != now {
            assert_ne!(
                version_of(&file),
                version_of(&now),
                "the requests changed: raise proto::VERSION, then run UPDATE_WIRE=1 cargo test"
            );
            panic!("new VERSION: run UPDATE_WIRE=1 cargo test to write {path}");
        }
        for l in now.lines().skip(1) {
            let back: ToDaemon = serde_json::from_str(l).unwrap();
            assert_eq!(line(&back).trim_end(), l, "round trip");
        }
    }
}
