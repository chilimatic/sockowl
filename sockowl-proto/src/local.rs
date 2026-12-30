//! Lines between a UI and `sockowld` on the local socket.
//!
//! Each line is one JSON object. A UI sends first a [`ToDaemonV8::Hello`],
//! then [`ToDaemonV8::Request`]s. The daemon sends snapshots ([`SnapshotV6`])
//! and the other messages to the UI ([`ToClientV10`]). These structs are only the wire
//! format; each side converts them to its own types after it reads a line.
//!
//! Every string in these structs is a [`RawStr`]: it can come from a
//! process, the network or another host, and becomes text only through
//! [`RawStr::shown`].

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::SystemTime;

use crate::version::{Refused, Upcast, Versioned};
use crate::{Hash, RawStr, cbor};

/// Version of this protocol. Client and daemon must have the same. The
/// lines a UI sends and the snapshots it gets are the wire structs of this
/// module; their golden files fail when one changes without a new version.
pub const VERSION: u32 = 25;

/// Where `sockowld` listens: in its own runtime directory, so the unit
/// needs no write access to all of /run.
pub const DEFAULT_SOCKET: &str = "/run/sockowl/sockowl.sock";

/// The current version of each wire type of the local socket. A client
/// that names only these types fails to compile, not to decode, when a
/// type gets a new version.
pub mod current {
    pub type ToDaemon = super::ToDaemonV8;
    pub type Request = super::RequestV8;
    pub type ToClient = super::ToClientV10;
    pub type Snapshot = super::SnapshotV6;
    pub type Hello = super::HelloV1;
    pub type LogEvent = super::LogEventV1;
    pub type Usage = super::UsageV1;
    pub type VerifiedHead = super::VerifiedHeadV1;
}

/// One line from a UI to the daemon. The first must be `Hello`.
/// Version 3: the request is a [`RequestV3`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToDaemonV3 {
    Hello(HelloV1),
    Request(RequestV3),
}

/// One line from a UI to the daemon. The first must be `Hello`.
/// Version 4: the request is a [`RequestV4`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToDaemonV4 {
    Hello(HelloV1),
    Request(RequestV4),
}

/// One line from a UI to the daemon. The first must be `Hello`.
/// Version 5: the request is a [`RequestV5`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToDaemonV5 {
    Hello(HelloV1),
    Request(RequestV5),
}

/// One line from a UI to the daemon. The first must be `Hello`.
/// Version 6: the request is a [`RequestV6`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToDaemonV6 {
    Hello(HelloV1),
    Request(RequestV6),
}

/// One line from a UI to the daemon. The first must be `Hello`.
/// Version 7: the request is a [`RequestV7`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToDaemonV7 {
    Hello(HelloV1),
    Request(RequestV7),
}

/// One line from a UI to the daemon. The first must be `Hello`.
/// Version 8: the request is a [`RequestV8`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToDaemonV8 {
    Hello(HelloV1),
    Request(RequestV8),
}

/// The first line of a client.
///
/// Unlike every other wire struct, the hello accepts unknown fields: a
/// newer client may send more, and the daemon must still read `version`
/// so that it can answer "protocol N not supported" instead of closing
/// the connection without a reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloV1 {
    /// Protocol version of the client; the daemon refuses another one.
    pub version: u32,
    /// The client reads only questions and messages (the notifier): its
    /// snapshots have no flows, and it gets no packets and no DNS log.
    #[serde(default)]
    pub light: bool,
}

impl Versioned for HelloV1 {
    const TYPE: &'static str = "sockowl/local/hello";
    const VERSION: u16 = 1;
}
crate::versions!(HelloV1);

/// A change the UI asks for, without the source of added rules. Rows are named by what they are (address,
/// exe, rule id, question id), never by their position on the screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RequestV1 {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    RemoveRule(u32),
    /// Rule `id` ends `secs` from now; None: it never ends.
    SetRuleTimer {
        id: u32,
        secs: Option<u64>,
    },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost {
        pattern: RawStr,
        comment: RawStr,
    },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(RawStr),
    SaveRules,
    /// Answer a question for one of its destinations.
    Answer {
        question: u64,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    StartCapture(TargetV1),
    StopCapture,
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit {
        exe: RawStr,
        up_mb: Option<f64>,
        down_mb: Option<f64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, RawStr)>,
        time: RuleTime,
        place: Place,
    },
}

impl Versioned for RequestV1 {
    const TYPE: &'static str = "sockowl/local/request";
    const VERSION: u16 = 1;
}

/// A change the UI asks for. Version 2: `AddRules` names its source. Rows are named by what they are (address,
/// exe, rule id, question id), never by their position on the screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RequestV2 {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    RemoveRule(u32),
    /// Rule `id` ends `secs` from now; None: it never ends.
    SetRuleTimer {
        id: u32,
        secs: Option<u64>,
    },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost {
        pattern: RawStr,
        comment: RawStr,
    },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(RawStr),
    SaveRules,
    /// Answer a question for one of its destinations.
    Answer {
        question: u64,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    StartCapture(TargetV1),
    StopCapture,
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit {
        exe: RawStr,
        up_mb: Option<f64>,
        down_mb: Option<f64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, RawStr)>,
        time: RuleTime,
        place: Place,
        /// Where the rules come from. The daemon adds the user.
        source: RuleSource,
    },
}

/// Where the rules of an `AddRules` come from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RuleSource {
    /// A user's choice in a UI, for example the rule menu.
    Local,
    /// Suggestions of learning mode.
    Learn,
}

impl Versioned for RequestV2 {
    const TYPE: &'static str = "sockowl/local/request";
    const VERSION: u16 = 2;
}

/// Version 1 did not say where added rules come from: `Local`.
impl Upcast for RequestV1 {
    type Next = RequestV2;
    fn upcast(self) -> Result<RequestV2, Refused> {
        use RequestV2 as N;
        Ok(match self {
            RequestV1::ToggleBlock(t) => N::ToggleBlock(t),
            RequestV1::RemoveRule(id) => N::RemoveRule(id),
            RequestV1::SetRuleTimer { id, secs } => N::SetRuleTimer { id, secs },
            RequestV1::BlockHost { pattern, comment } => N::BlockHost { pattern, comment },
            RequestV1::RemoveHost(id) => N::RemoveHost(id),
            RequestV1::ReloadBlocklists => N::ReloadBlocklists,
            RequestV1::LoadProfile(p) => N::LoadProfile(p),
            RequestV1::SaveRules => N::SaveRules,
            RequestV1::Answer {
                question,
                dest,
                scope,
                answer,
            } => N::Answer {
                question,
                dest,
                scope,
                answer,
            },
            RequestV1::StartCapture(t) => N::StartCapture(t),
            RequestV1::StopCapture => N::StopCapture,
            RequestV1::ScanDevices => N::ScanDevices,
            RequestV1::WakeDevice(m) => N::WakeDevice(m),
            RequestV1::CheckPorts(m) => N::CheckPorts(m),
            RequestV1::SetLimit {
                exe,
                up_mb,
                down_mb,
            } => N::SetLimit {
                exe,
                up_mb,
                down_mb,
            },
            RequestV1::AddRules {
                action,
                rules,
                time,
                place,
            } => N::AddRules {
                action,
                rules,
                time,
                place,
                source: RuleSource::Local,
            },
        })
    }
}

/// A change the UI asks for. Version 3: answers and rule changes are bound
/// to what the UI showed. `Answer` names the question by its [`AskId`] and
/// carries the program path; `RemoveRule` and `SetRuleTimer` carry the
/// [`rule_hash`] of the rule. The daemon refuses the request if the open
/// question or the rule with that id is another one. Rows are named by what
/// they are (address, exe, rule id, question id), never by their position on
/// the screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RequestV3 {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    /// Remove rule `id` if its hash is `hash`.
    RemoveRule {
        id: u32,
        hash: Hash,
    },
    /// Rule `id`, if its hash is `hash`, ends `secs` from now; None: it
    /// never ends.
    SetRuleTimer {
        id: u32,
        hash: Hash,
        secs: Option<u64>,
    },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost {
        pattern: RawStr,
        comment: RawStr,
    },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(RawStr),
    SaveRules,
    /// Answer a question for one of its destinations. `exe` and `dest`
    /// must be the program path and a destination of the open question
    /// `question`.
    Answer {
        question: AskId,
        exe: RawStr,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    StartCapture(TargetV1),
    StopCapture,
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit {
        exe: RawStr,
        up_mb: Option<f64>,
        down_mb: Option<f64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, RawStr)>,
        time: RuleTime,
        place: Place,
        /// Where the rules come from. The daemon adds the user.
        source: RuleSource,
    },
}

impl Versioned for RequestV3 {
    const TYPE: &'static str = "sockowl/local/request";
    const VERSION: u16 = 3;
}

/// Version 2 answers and rule changes name only an id. An id alone can
/// hit another question or rule than the one the UI showed, and no value
/// can stand in for the missing program path or rule hash: they are
/// refused, not upcast. The other requests are the same.
impl Upcast for RequestV2 {
    type Next = RequestV3;
    fn upcast(self) -> Result<RequestV3, Refused> {
        use RequestV3 as N;
        Ok(match self {
            RequestV2::ToggleBlock(t) => N::ToggleBlock(t),
            RequestV2::RemoveRule(_) => return Err(Refused(UNBOUND_REMOVE)),
            RequestV2::SetRuleTimer { .. } => return Err(Refused(UNBOUND_TIMER)),
            RequestV2::BlockHost { pattern, comment } => N::BlockHost { pattern, comment },
            RequestV2::RemoveHost(id) => N::RemoveHost(id),
            RequestV2::ReloadBlocklists => N::ReloadBlocklists,
            RequestV2::LoadProfile(p) => N::LoadProfile(p),
            RequestV2::SaveRules => N::SaveRules,
            RequestV2::Answer { .. } => return Err(Refused(UNBOUND_ANSWER)),
            RequestV2::StartCapture(t) => N::StartCapture(t),
            RequestV2::StopCapture => N::StopCapture,
            RequestV2::ScanDevices => N::ScanDevices,
            RequestV2::WakeDevice(m) => N::WakeDevice(m),
            RequestV2::CheckPorts(m) => N::CheckPorts(m),
            RequestV2::SetLimit {
                exe,
                up_mb,
                down_mb,
            } => N::SetLimit {
                exe,
                up_mb,
                down_mb,
            },
            RequestV2::AddRules {
                action,
                rules,
                time,
                place,
                source,
            } => N::AddRules {
                action,
                rules,
                time,
                place,
                source,
            },
        })
    }
}
crate::versions!(RequestV1 => RequestV2 => RequestV3 => RequestV4 => RequestV5 => RequestV6 => RequestV7 => RequestV8);

/// A change or a read the UI or a fleet process asks for. Version 4: the
/// fleet requests. `DeliverManifest` and `ReadVerifiedHead` come from the
/// relay (`sockowl-relay`), which `sockowld` knows by the peer uid of the
/// socket, never by a field of the line. The other requests are those of
/// [`RequestV3`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RequestV4 {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    /// Remove rule `id` if its hash is `hash`.
    RemoveRule {
        id: u32,
        hash: Hash,
    },
    /// Rule `id`, if its hash is `hash`, ends `secs` from now; None: it
    /// never ends.
    SetRuleTimer {
        id: u32,
        hash: Hash,
        secs: Option<u64>,
    },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost {
        pattern: RawStr,
        comment: RawStr,
    },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(RawStr),
    SaveRules,
    /// Answer a question for one of its destinations. `exe` and `dest`
    /// must be the program path and a destination of the open question
    /// `question`.
    Answer {
        question: AskId,
        exe: RawStr,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    StartCapture(TargetV1),
    StopCapture,
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit {
        exe: RawStr,
        up_mb: Option<f64>,
        down_mb: Option<f64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, RawStr)>,
        time: RuleTime,
        place: Place,
        /// Where the rules come from. The daemon adds the user.
        source: RuleSource,
    },
    /// Manifest data as received from the hub: the bytes of a genesis
    /// file (`sockowl/manifest/genesis-file` v1), at most
    /// [`crate::limits::MAX_MANIFEST`] bytes. `sockowld` checks the
    /// signature and the pinned fleet itself before it stores anything.
    DeliverManifest(Bytes),
    /// The verified manifest head; the answer is [`ToClientV5::Head`].
    ReadVerifiedHead,
}

impl Versioned for RequestV4 {
    const TYPE: &'static str = "sockowl/local/request";
    const VERSION: u16 = 4;
}

/// Every request of version 3 is the same in version 4.
impl Upcast for RequestV3 {
    type Next = RequestV4;
    fn upcast(self) -> Result<RequestV4, Refused> {
        use RequestV4 as N;
        Ok(match self {
            RequestV3::ToggleBlock(t) => N::ToggleBlock(t),
            RequestV3::RemoveRule { id, hash } => N::RemoveRule { id, hash },
            RequestV3::SetRuleTimer { id, hash, secs } => N::SetRuleTimer { id, hash, secs },
            RequestV3::BlockHost { pattern, comment } => N::BlockHost { pattern, comment },
            RequestV3::RemoveHost(id) => N::RemoveHost(id),
            RequestV3::ReloadBlocklists => N::ReloadBlocklists,
            RequestV3::LoadProfile(p) => N::LoadProfile(p),
            RequestV3::SaveRules => N::SaveRules,
            RequestV3::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            } => N::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            },
            RequestV3::StartCapture(t) => N::StartCapture(t),
            RequestV3::StopCapture => N::StopCapture,
            RequestV3::ScanDevices => N::ScanDevices,
            RequestV3::WakeDevice(m) => N::WakeDevice(m),
            RequestV3::CheckPorts(m) => N::CheckPorts(m),
            RequestV3::SetLimit {
                exe,
                up_mb,
                down_mb,
            } => N::SetLimit {
                exe,
                up_mb,
                down_mb,
            },
            RequestV3::AddRules {
                action,
                rules,
                time,
                place,
                source,
            } => N::AddRules {
                action,
                rules,
                time,
                place,
                source,
            },
        })
    }
}

/// A change or a read the UI or a fleet process asks for. Version 5: exact
/// exe paths and capture ids.
///
/// - An exe path (`ToggleBlock` `Exe` and `Quic`, `SetLimit`, the `exe` of
///   an `AddRules` match, a process `Target`) is the exact path, as
///   [`SnapshotV5::exe_paths`] carries it, never its `shown()` form.
///   `sockowld` uses it as it is; it no longer maps a `shown()` form with
///   `?` back to a path it saw.
/// - `StartCapture` and `StopCapture` name the capture they end by its id
///   ([`CaptureInfo::id`]), so a click never ends a capture the UI did
///   not show.
///
/// The other requests are those of [`RequestV4`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RequestV5 {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    /// Remove rule `id` if its hash is `hash`.
    RemoveRule {
        id: u32,
        hash: Hash,
    },
    /// Rule `id`, if its hash is `hash`, ends `secs` from now; None: it
    /// never ends.
    SetRuleTimer {
        id: u32,
        hash: Hash,
        secs: Option<u64>,
    },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost {
        pattern: RawStr,
        comment: RawStr,
    },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(RawStr),
    SaveRules,
    /// Answer a question for one of its destinations. `exe` and `dest`
    /// must be the program path and a destination of the open question
    /// `question`.
    Answer {
        question: AskId,
        exe: RawStr,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    /// Start a capture of `target`. `replace` is the id of the running
    /// capture that this one ends, as the UI showed it; None: no capture
    /// may run. `sockowld` refuses the start when another capture runs.
    StartCapture {
        target: Target,
        replace: Option<u64>,
    },
    /// Stop the running capture if its id is `id`; else refused.
    StopCapture {
        id: u64,
    },
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit {
        exe: RawStr,
        up_mb: Option<f64>,
        down_mb: Option<f64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, RawStr)>,
        time: RuleTime,
        place: Place,
        /// Where the rules come from. The daemon adds the user.
        source: RuleSource,
    },
    /// Manifest data as received from the hub: the bytes of a genesis
    /// file (`sockowl/manifest/genesis-file` v1), at most
    /// [`crate::limits::MAX_MANIFEST`] bytes. `sockowld` checks the
    /// signature and the pinned fleet itself before it stores anything.
    DeliverManifest(Bytes),
    /// The verified manifest head; the answer is [`ToClientV6::Head`].
    ReadVerifiedHead,
}

impl Versioned for RequestV5 {
    const TYPE: &'static str = "sockowl/local/request";
    const VERSION: u16 = 5;
}

/// Version 4 sent the `shown()` form of an exe path, and `sockowld` mapped
/// a `?` in it back to a path it saw. An exe with `?` (or a character
/// that is not valid UTF-8) may stand for another file, so such a request
/// is refused; an exe without them is its exact path. A process capture
/// names no exe and a stop no capture id: refused. A start replaced any
/// capture: it now needs that no capture runs.
impl Upcast for RequestV4 {
    type Next = RequestV5;
    fn upcast(self) -> Result<RequestV5, Refused> {
        use RequestV5 as N;
        Ok(match self {
            RequestV4::ToggleBlock(t) => N::ToggleBlock(match t {
                BlockTarget::Exe(e) => BlockTarget::Exe(exact_v4(e)?),
                BlockTarget::Quic(e) => BlockTarget::Quic(exact_v4(e)?),
                other => other,
            }),
            RequestV4::RemoveRule { id, hash } => N::RemoveRule { id, hash },
            RequestV4::SetRuleTimer { id, hash, secs } => N::SetRuleTimer { id, hash, secs },
            RequestV4::BlockHost { pattern, comment } => N::BlockHost { pattern, comment },
            RequestV4::RemoveHost(id) => N::RemoveHost(id),
            RequestV4::ReloadBlocklists => N::ReloadBlocklists,
            RequestV4::LoadProfile(p) => N::LoadProfile(p),
            RequestV4::SaveRules => N::SaveRules,
            RequestV4::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            } => N::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            },
            RequestV4::StartCapture(TargetV1::Process { .. }) => {
                return Err(Refused(UNBOUND_PROCESS_CAPTURE));
            }
            RequestV4::StartCapture(t) => N::StartCapture {
                target: t.into(),
                replace: None,
            },
            RequestV4::StopCapture => return Err(Refused(UNBOUND_STOP)),
            RequestV4::ScanDevices => N::ScanDevices,
            RequestV4::WakeDevice(m) => N::WakeDevice(m),
            RequestV4::CheckPorts(m) => N::CheckPorts(m),
            RequestV4::SetLimit {
                exe,
                up_mb,
                down_mb,
            } => N::SetLimit {
                exe: exact_v4(exe)?,
                up_mb,
                down_mb,
            },
            RequestV4::AddRules {
                action,
                rules,
                time,
                place,
                source,
            } => N::AddRules {
                action,
                rules: rules
                    .into_iter()
                    .map(|(mut m, c)| {
                        m.exe = m.exe.map(exact_v4).transpose()?;
                        Ok((m, c))
                    })
                    .collect::<Result<_, Refused>>()?,
                time,
                place,
                source,
            },
            RequestV4::DeliverManifest(b) => N::DeliverManifest(b),
            RequestV4::ReadVerifiedHead => N::ReadVerifiedHead,
        })
    }
}

/// The exe of a version 4 request, if it is its exact path: valid UTF-8
/// without `?` or U+FFFD, the characters that `shown()` puts in place of
/// others.
fn exact_v4(exe: RawStr) -> Result<RawStr, Refused> {
    match std::str::from_utf8(exe.as_bytes()) {
        Ok(t) if !t.contains(['?', '\u{FFFD}']) => Ok(exe),
        _ => Err(Refused(SHOWN_EXE)),
    }
}

/// A change or a read the UI or a fleet process asks for. Version 6: the
/// requests of [`RequestV5`] and two that only root may send (`sockowld`
/// knows root by the peer uid of the socket):
/// [`RequestV6::RestartKeepRules`] and [`RequestV6::OpenLedger`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RequestV6 {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    /// Remove rule `id` if its hash is `hash`.
    RemoveRule {
        id: u32,
        hash: Hash,
    },
    /// Rule `id`, if its hash is `hash`, ends `secs` from now; None: it
    /// never ends.
    SetRuleTimer {
        id: u32,
        hash: Hash,
        secs: Option<u64>,
    },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost {
        pattern: RawStr,
        comment: RawStr,
    },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(RawStr),
    SaveRules,
    /// Answer a question for one of its destinations. `exe` and `dest`
    /// must be the program path and a destination of the open question
    /// `question`.
    Answer {
        question: AskId,
        exe: RawStr,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    /// Start a capture of `target`. `replace` is the id of the running
    /// capture that this one ends, as the UI showed it; None: no capture
    /// may run. `sockowld` refuses the start when another capture runs.
    StartCapture {
        target: Target,
        replace: Option<u64>,
    },
    /// Stop the running capture if its id is `id`; else refused.
    StopCapture {
        id: u64,
    },
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit {
        exe: RawStr,
        up_mb: Option<f64>,
        down_mb: Option<f64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, RawStr)>,
        time: RuleTime,
        place: Place,
        /// Where the rules come from. The daemon adds the user.
        source: RuleSource,
    },
    /// Manifest data as received from the hub: the bytes of a genesis
    /// file (`sockowl/manifest/genesis-file` v1), at most
    /// [`crate::limits::MAX_MANIFEST`] bytes. `sockowld` checks the
    /// signature and the pinned fleet itself before it stores anything.
    DeliverManifest(Bytes),
    /// The verified manifest head; the answer is [`ToClientV7::Head`].
    ReadVerifiedHead,
    /// Root only: `sockowld` exits as after a crash, with exit code 75.
    /// Its pins and rules stay in force, and `Restart=on-failure` starts
    /// it again. The fleet CLI never uses a plain `systemctl restart`,
    /// whose clean stop removes the rules.
    RestartKeepRules,
    /// Root only, on a fleet host: open the host ledger, and make the
    /// host ledger key if `ledger.cred` does not exist and the fleet
    /// stores are empty.
    OpenLedger,
}

impl Versioned for RequestV6 {
    const TYPE: &'static str = "sockowl/local/request";
    const VERSION: u16 = 6;
}

/// Every request of version 5 is the same in version 6.
impl Upcast for RequestV5 {
    type Next = RequestV6;
    fn upcast(self) -> Result<RequestV6, Refused> {
        use RequestV6 as N;
        Ok(match self {
            RequestV5::ToggleBlock(t) => N::ToggleBlock(t),
            RequestV5::RemoveRule { id, hash } => N::RemoveRule { id, hash },
            RequestV5::SetRuleTimer { id, hash, secs } => N::SetRuleTimer { id, hash, secs },
            RequestV5::BlockHost { pattern, comment } => N::BlockHost { pattern, comment },
            RequestV5::RemoveHost(id) => N::RemoveHost(id),
            RequestV5::ReloadBlocklists => N::ReloadBlocklists,
            RequestV5::LoadProfile(p) => N::LoadProfile(p),
            RequestV5::SaveRules => N::SaveRules,
            RequestV5::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            } => N::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            },
            RequestV5::StartCapture { target, replace } => N::StartCapture { target, replace },
            RequestV5::StopCapture { id } => N::StopCapture { id },
            RequestV5::ScanDevices => N::ScanDevices,
            RequestV5::WakeDevice(m) => N::WakeDevice(m),
            RequestV5::CheckPorts(m) => N::CheckPorts(m),
            RequestV5::SetLimit {
                exe,
                up_mb,
                down_mb,
            } => N::SetLimit {
                exe,
                up_mb,
                down_mb,
            },
            RequestV5::AddRules {
                action,
                rules,
                time,
                place,
                source,
            } => N::AddRules {
                action,
                rules,
                time,
                place,
                source,
            },
            RequestV5::DeliverManifest(b) => N::DeliverManifest(b),
            RequestV5::ReadVerifiedHead => N::ReadVerifiedHead,
        })
    }
}

/// A change or a read the UI or a fleet process asks for. Version 7: the
/// requests of [`RequestV6`] and [`RequestV7::FleetWrite`], a signed
/// write of a controller that only the relay (and root) may pass on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RequestV7 {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    /// Remove rule `id` if its hash is `hash`.
    RemoveRule {
        id: u32,
        hash: Hash,
    },
    /// Rule `id`, if its hash is `hash`, ends `secs` from now; None: it
    /// never ends.
    SetRuleTimer {
        id: u32,
        hash: Hash,
        secs: Option<u64>,
    },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost {
        pattern: RawStr,
        comment: RawStr,
    },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(RawStr),
    SaveRules,
    /// Answer a question for one of its destinations. `exe` and `dest`
    /// must be the program path and a destination of the open question
    /// `question`.
    Answer {
        question: AskId,
        exe: RawStr,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    /// Start a capture of `target`. `replace` is the id of the running
    /// capture that this one ends, as the UI showed it; None: no capture
    /// may run. `sockowld` refuses the start when another capture runs.
    StartCapture {
        target: Target,
        replace: Option<u64>,
    },
    /// Stop the running capture if its id is `id`; else refused.
    StopCapture {
        id: u64,
    },
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit {
        exe: RawStr,
        up_mb: Option<f64>,
        down_mb: Option<f64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, RawStr)>,
        time: RuleTime,
        place: Place,
        /// Where the rules come from. The daemon adds the user.
        source: RuleSource,
    },
    /// Manifest data as received from the hub: the bytes of a genesis
    /// file (`sockowl/manifest/genesis-file` v1), at most
    /// [`crate::limits::MAX_MANIFEST`] bytes. `sockowld` checks the
    /// signature and the pinned fleet itself before it stores anything.
    DeliverManifest(Bytes),
    /// The verified manifest head; the answer is [`ToClientV9::Head`].
    ReadVerifiedHead,
    /// Root only: `sockowld` exits as after a crash, with exit code 75.
    /// Its pins and rules stay in force, and `Restart=on-failure` starts
    /// it again. The fleet CLI never uses a plain `systemctl restart`,
    /// whose clean stop removes the rules.
    RestartKeepRules,
    /// Root only, on a fleet host: open the host ledger, and make the
    /// host ledger key if `ledger.cred` does not exist and the fleet
    /// stores are empty.
    OpenLedger,
    /// A signed write of a controller as the hub sent it: the bytes of a
    /// `sockowl/write/signed` v1 (step S23). Only the relay and root may
    /// send it; `sockowld` checks the signatures, the signer, the times,
    /// the class and the content itself before anything changes.
    FleetWrite(Bytes),
}

impl Versioned for RequestV7 {
    const TYPE: &'static str = "sockowl/local/request";
    const VERSION: u16 = 7;
}

/// Every request of version 6 is the same in version 7.
impl Upcast for RequestV6 {
    type Next = RequestV7;
    fn upcast(self) -> Result<RequestV7, Refused> {
        use RequestV7 as N;
        Ok(match self {
            RequestV6::ToggleBlock(t) => N::ToggleBlock(t),
            RequestV6::RemoveRule { id, hash } => N::RemoveRule { id, hash },
            RequestV6::SetRuleTimer { id, hash, secs } => N::SetRuleTimer { id, hash, secs },
            RequestV6::BlockHost { pattern, comment } => N::BlockHost { pattern, comment },
            RequestV6::RemoveHost(id) => N::RemoveHost(id),
            RequestV6::ReloadBlocklists => N::ReloadBlocklists,
            RequestV6::LoadProfile(p) => N::LoadProfile(p),
            RequestV6::SaveRules => N::SaveRules,
            RequestV6::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            } => N::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            },
            RequestV6::StartCapture { target, replace } => N::StartCapture { target, replace },
            RequestV6::StopCapture { id } => N::StopCapture { id },
            RequestV6::ScanDevices => N::ScanDevices,
            RequestV6::WakeDevice(m) => N::WakeDevice(m),
            RequestV6::CheckPorts(m) => N::CheckPorts(m),
            RequestV6::SetLimit {
                exe,
                up_mb,
                down_mb,
            } => N::SetLimit {
                exe,
                up_mb,
                down_mb,
            },
            RequestV6::AddRules {
                action,
                rules,
                time,
                place,
                source,
            } => N::AddRules {
                action,
                rules,
                time,
                place,
                source,
            },
            RequestV6::DeliverManifest(b) => N::DeliverManifest(b),
            RequestV6::ReadVerifiedHead => N::ReadVerifiedHead,
            RequestV6::RestartKeepRules => N::RestartKeepRules,
            RequestV6::OpenLedger => N::OpenLedger,
        })
    }
}

/// A change or a read the UI or a fleet process asks for. Version 8: the
/// requests of [`RequestV7`] and [`RequestV8::FleetBeacon`], a signed head
/// beacon of a controller that only the relay (and root) may pass on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RequestV8 {
    /// Block, or remove the block rule if it exists.
    ToggleBlock(BlockTarget),
    /// Remove rule `id` if its hash is `hash`.
    RemoveRule {
        id: u32,
        hash: Hash,
    },
    /// Rule `id`, if its hash is `hash`, ends `secs` from now; None: it
    /// never ends.
    SetRuleTimer {
        id: u32,
        hash: Hash,
        secs: Option<u64>,
    },
    /// Block a hostname pattern (`name` or `*.domain`).
    BlockHost {
        pattern: RawStr,
        comment: RawStr,
    },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(RawStr),
    SaveRules,
    /// Answer a question for one of its destinations. `exe` and `dest`
    /// must be the program path and a destination of the open question
    /// `question`.
    Answer {
        question: AskId,
        exe: RawStr,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    /// Start a capture of `target`. `replace` is the id of the running
    /// capture that this one ends, as the UI showed it; None: no capture
    /// may run. `sockowld` refuses the start when another capture runs.
    StartCapture {
        target: Target,
        replace: Option<u64>,
    },
    /// Stop the running capture if its id is `id`; else refused.
    StopCapture {
        id: u64,
    },
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit {
        exe: RawStr,
        up_mb: Option<f64>,
        down_mb: Option<f64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, RawStr)>,
        time: RuleTime,
        place: Place,
        /// Where the rules come from. The daemon adds the user.
        source: RuleSource,
    },
    /// Manifest data as received from the hub: the bytes of a genesis
    /// file (`sockowl/manifest/genesis-file` v1), at most
    /// [`crate::limits::MAX_MANIFEST`] bytes. `sockowld` checks the
    /// signature and the pinned fleet itself before it stores anything.
    DeliverManifest(Bytes),
    /// The verified manifest head; the answer is [`ToClientV10::Head`].
    ReadVerifiedHead,
    /// Root only: `sockowld` exits as after a crash, with exit code 75.
    /// Its pins and rules stay in force, and `Restart=on-failure` starts
    /// it again. The fleet CLI never uses a plain `systemctl restart`,
    /// whose clean stop removes the rules.
    RestartKeepRules,
    /// Root only, on a fleet host: open the host ledger, and make the
    /// host ledger key if `ledger.cred` does not exist and the fleet
    /// stores are empty.
    OpenLedger,
    /// A signed write of a controller as the hub sent it: the bytes of a
    /// `sockowl/write/signed` v1 (step S23). Only the relay and root may
    /// send it; `sockowld` checks the signatures, the signer, the times,
    /// the class and the content itself before anything changes.
    FleetWrite(Bytes),
    /// A head beacon of a controller as the hub sent it: the bytes of a
    /// `sockowl/statement/signed` v1 with a `sockowl/beacon/v1` (step
    /// S25). Only the relay and root may send it; `sockowld` checks the
    /// signature, the signer and the time itself.
    FleetBeacon(Bytes),
}

impl Versioned for RequestV8 {
    const TYPE: &'static str = "sockowl/local/request";
    const VERSION: u16 = 8;
}

/// Every request of version 7 is the same in version 8.
impl Upcast for RequestV7 {
    type Next = RequestV8;
    fn upcast(self) -> Result<RequestV8, Refused> {
        use RequestV8 as N;
        Ok(match self {
            RequestV7::ToggleBlock(t) => N::ToggleBlock(t),
            RequestV7::RemoveRule { id, hash } => N::RemoveRule { id, hash },
            RequestV7::SetRuleTimer { id, hash, secs } => N::SetRuleTimer { id, hash, secs },
            RequestV7::BlockHost { pattern, comment } => N::BlockHost { pattern, comment },
            RequestV7::RemoveHost(id) => N::RemoveHost(id),
            RequestV7::ReloadBlocklists => N::ReloadBlocklists,
            RequestV7::LoadProfile(p) => N::LoadProfile(p),
            RequestV7::SaveRules => N::SaveRules,
            RequestV7::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            } => N::Answer {
                question,
                exe,
                dest,
                scope,
                answer,
            },
            RequestV7::StartCapture { target, replace } => N::StartCapture { target, replace },
            RequestV7::StopCapture { id } => N::StopCapture { id },
            RequestV7::ScanDevices => N::ScanDevices,
            RequestV7::WakeDevice(m) => N::WakeDevice(m),
            RequestV7::CheckPorts(m) => N::CheckPorts(m),
            RequestV7::SetLimit {
                exe,
                up_mb,
                down_mb,
            } => N::SetLimit {
                exe,
                up_mb,
                down_mb,
            },
            RequestV7::AddRules {
                action,
                rules,
                time,
                place,
                source,
            } => N::AddRules {
                action,
                rules,
                time,
                place,
                source,
            },
            RequestV7::DeliverManifest(b) => N::DeliverManifest(b),
            RequestV7::ReadVerifiedHead => N::ReadVerifiedHead,
            RequestV7::RestartKeepRules => N::RestartKeepRules,
            RequestV7::OpenLedger => N::OpenLedger,
            RequestV7::FleetWrite(b) => N::FleetWrite(b),
        })
    }
}

/// Why an old process capture is refused.
pub const UNBOUND_PROCESS_CAPTURE: &str = "process capture without the exe path";
/// Why an old `StopCapture` is refused.
pub const UNBOUND_STOP: &str = "StopCapture without a capture id";
/// Why an old request with an exe path that holds `?` is refused.
pub const SHOWN_EXE: &str = "exe path in its shown form: not the exact path";

/// Why an old `RemoveRule` is refused.
pub const UNBOUND_REMOVE: &str = "RemoveRule without a rule hash";
/// Why an old `SetRuleTimer` is refused.
pub const UNBOUND_TIMER: &str = "SetRuleTimer without a rule hash";
/// Why an old `Answer` is refused.
pub const UNBOUND_ANSWER: &str = "Answer without the program and a question id with a boot nonce";

/// The id of a question: the boot nonce of the daemon and a counter.
///
/// The daemon draws `boot` at random when it starts (also in local mode)
/// and never uses 0; `n` counts the questions of this run from 1. So an
/// answer to a question of an earlier run can never hit a question of
/// this one. Questions of snapshot version 2 and older had only the
/// counter: they upcast with `boot` 0, which no daemon matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskId {
    pub boot: u64,
    pub n: u64,
}

/// What the UI blocks with one key: a one-field deny rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BlockTarget {
    /// Remote network: address and prefix length.
    Net(IpAddr, u8),
    /// Remote port for one protocol.
    Port(u8, u16),
    /// Every process running this binary (absolute exe path).
    Exe(RawStr),
    /// QUIC (outbound UDP 443) of this binary.
    Quic(RawStr),
}

/// One destination of a question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestId {
    pub remote: IpAddr,
    pub port: u16,
    pub proto: u8,
}

/// What a scope answer covers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Scope {
    Program,
    Port,
    Destination,
}

/// The answer to a question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Answer {
    /// Only the selected destination's waiting connections.
    Once { allow: bool },
    /// A rule for the chosen scope that stays for `time`.
    Rule { allow: bool, time: RuleTime },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Action {
    Allow,
    Deny,
    Ask,
}

/// The side that opened a connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Dir {
    Out,
    In,
}

/// The conditions of a rule. Unset fields match anything.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    /// Remote network: address and prefix length.
    pub net: Option<(IpAddr, u8)>,
    pub proto: Option<u8>,
    /// Remote port range, inclusive.
    pub ports: Option<(u16, u16)>,
    /// Absolute exe path of the local process.
    pub exe: Option<RawStr>,
    pub dir: Option<Dir>,
}

/// How long a rule from a UI stays.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RuleTime {
    Always,
    Hour,
    Day,
    Session,
}

/// Where a new rule goes in the table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Place {
    Top,
    Bottom,
}

/// What a capture records, in [`RequestV1`] to [`RequestV4`] and in the
/// [`CaptureInfoV1`] of snapshots version 1 to 4: a process only by its
/// pid.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TargetV1 {
    Interface { index: u32, name: RawStr },
    Process { pid: u32, comm: RawStr },
    Connection { key: FlowKey, label: RawStr },
}

/// What a capture records. Version 2: a process capture also names the
/// exact exe path of the process (an entry of [`SnapshotV5::exe_paths`]).
/// `sockowld` starts it only while the pid runs that exe, and captures
/// only the flows whose owner still runs it: a pid that is reused by
/// another program is not captured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Target {
    Interface { index: u32, name: RawStr },
    Process { pid: u32, comm: RawStr, exe: RawStr },
    Connection { key: FlowKey, label: RawStr },
}

/// A process target of version 1 has no exe path: its capture shows with
/// an empty one. Requests refuse it instead (see [`RequestV4`]'s upcast).
impl From<TargetV1> for Target {
    fn from(t: TargetV1) -> Self {
        match t {
            TargetV1::Interface { index, name } => Target::Interface { index, name },
            TargetV1::Process { pid, comm } => Target::Process {
                pid,
                comm,
                exe: RawStr::default(),
            },
            TargetV1::Connection { key, label } => Target::Connection { key, label },
        }
    }
}

/// For the fleet, which carries snapshots of version 4: the exe path stays
/// on the host.
impl From<Target> for TargetV1 {
    fn from(t: Target) -> Self {
        match t {
            Target::Interface { index, name } => TargetV1::Interface { index, name },
            Target::Process { pid, comm, .. } => TargetV1::Process { pid, comm },
            Target::Connection { key, label } => TargetV1::Connection { key, label },
        }
    }
}

/// One flow as seen on one interface. IPv4 addresses use the first 4
/// bytes; the rest stays zero.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowKey {
    pub local_addr: [u8; 16],
    pub remote_addr: [u8; 16],
    pub ifindex: u32,
    pub local_port: u16,
    pub remote_port: u16,
    pub proto: u8,
    /// 4 or 6.
    pub family: u8,
    pub _pad: [u8; 2],
}

/// One line from the daemon to a UI, with a [`SnapshotV1`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV1 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV1>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(ReplyV1),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
}

impl Versioned for ToClientV1 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 1;
}

/// One line from the daemon to a UI. Version 2: the snapshot is a
/// [`SnapshotV2`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV2 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV2>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(ReplyV2),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
}

impl Versioned for ToClientV2 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 2;
}

impl Upcast for ToClientV1 {
    type Next = ToClientV2;
    fn upcast(self) -> Result<ToClientV2, Refused> {
        use ToClientV2 as N;
        Ok(match self {
            ToClientV1::Hello(h) => N::Hello(h),
            ToClientV1::Error(e) => N::Error(e),
            ToClientV1::Snapshot(s) => N::Snapshot(Box::new(s.upcast()?)),
            ToClientV1::Packets(p) => N::Packets(p),
            ToClientV1::Reply(r) => N::Reply(ReplyV2 {
                req: r.req.upcast()?,
                msg: r.msg,
            }),
            ToClientV1::Status(s) => N::Status(s),
            ToClientV1::Listener(l) => N::Listener(l),
            ToClientV1::Alert(a) => N::Alert(a),
            ToClientV1::Dns(d) => N::Dns(d),
            ToClientV1::Log(l) => N::Log(l),
            ToClientV1::Usage(u) => N::Usage(u),
        })
    }
}

/// One line from the daemon to a UI. Version 3: the snapshot is a
/// [`SnapshotV3`] and the reply carries a [`RequestV3`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV3 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV3>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(ReplyV3),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
}

impl Versioned for ToClientV3 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 3;
}

/// The snapshot and the request of a reply upcast as their own types: a
/// reply to an old answer or rule change is refused like the request.
impl Upcast for ToClientV2 {
    type Next = ToClientV3;
    fn upcast(self) -> Result<ToClientV3, Refused> {
        use ToClientV3 as N;
        Ok(match self {
            ToClientV2::Hello(h) => N::Hello(h),
            ToClientV2::Error(e) => N::Error(e),
            ToClientV2::Snapshot(s) => N::Snapshot(Box::new(s.upcast()?)),
            ToClientV2::Packets(p) => N::Packets(p),
            ToClientV2::Reply(r) => N::Reply(ReplyV3 {
                req: r.req.upcast()?,
                msg: r.msg,
            }),
            ToClientV2::Status(s) => N::Status(s),
            ToClientV2::Listener(l) => N::Listener(l),
            ToClientV2::Alert(a) => N::Alert(a),
            ToClientV2::Dns(d) => N::Dns(d),
            ToClientV2::Log(l) => N::Log(l),
            ToClientV2::Usage(u) => N::Usage(u),
        })
    }
}

/// One line from the daemon to a UI. Version 4: the snapshot is a
/// [`SnapshotV4`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV4 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV4>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(ReplyV3),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
}

impl Versioned for ToClientV4 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 4;
}

impl Upcast for ToClientV3 {
    type Next = ToClientV4;
    fn upcast(self) -> Result<ToClientV4, Refused> {
        use ToClientV4 as N;
        Ok(match self {
            ToClientV3::Hello(h) => N::Hello(h),
            ToClientV3::Error(e) => N::Error(e),
            ToClientV3::Snapshot(s) => N::Snapshot(Box::new(s.upcast()?)),
            ToClientV3::Packets(p) => N::Packets(p),
            ToClientV3::Reply(r) => N::Reply(r),
            ToClientV3::Status(s) => N::Status(s),
            ToClientV3::Listener(l) => N::Listener(l),
            ToClientV3::Alert(a) => N::Alert(a),
            ToClientV3::Dns(d) => N::Dns(d),
            ToClientV3::Log(l) => N::Log(l),
            ToClientV3::Usage(u) => N::Usage(u),
        })
    }
}
crate::versions!(ToClientV1 => ToClientV2 => ToClientV3 => ToClientV4 => ToClientV5 => ToClientV6 => ToClientV7 => ToClientV8 => ToClientV9 => ToClientV10);

/// One line from the daemon to a UI. Version 5: the reply carries a
/// [`RequestV4`], and [`ToClientV5::Head`] answers `ReadVerifiedHead`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV5 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV4>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(ReplyV4),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
    /// The answer to `ReadVerifiedHead`, for this client only. None: this
    /// host is in no fleet, or it has no verified manifest yet.
    Head(Option<VerifiedHeadV1>),
}

impl Versioned for ToClientV5 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 5;
}

impl Upcast for ToClientV4 {
    type Next = ToClientV5;
    fn upcast(self) -> Result<ToClientV5, Refused> {
        use ToClientV5 as N;
        Ok(match self {
            ToClientV4::Hello(h) => N::Hello(h),
            ToClientV4::Error(e) => N::Error(e),
            ToClientV4::Snapshot(s) => N::Snapshot(s),
            ToClientV4::Packets(p) => N::Packets(p),
            ToClientV4::Reply(r) => N::Reply(ReplyV4 {
                req: r.req.upcast()?,
                msg: r.msg,
            }),
            ToClientV4::Status(s) => N::Status(s),
            ToClientV4::Listener(l) => N::Listener(l),
            ToClientV4::Alert(a) => N::Alert(a),
            ToClientV4::Dns(d) => N::Dns(d),
            ToClientV4::Log(l) => N::Log(l),
            ToClientV4::Usage(u) => N::Usage(u),
        })
    }
}

/// One line from the daemon to a UI. Version 6: the snapshot is a
/// [`SnapshotV5`] and the reply carries a [`RequestV5`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV6 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV5>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(ReplyV5),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
    /// The answer to `ReadVerifiedHead`, for this client only. None: this
    /// host is in no fleet, or it has no verified manifest yet.
    Head(Option<VerifiedHeadV1>),
}

impl Versioned for ToClientV6 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 6;
}

/// The snapshot and the request of a reply upcast as their own types.
impl Upcast for ToClientV5 {
    type Next = ToClientV6;
    fn upcast(self) -> Result<ToClientV6, Refused> {
        use ToClientV6 as N;
        Ok(match self {
            ToClientV5::Hello(h) => N::Hello(h),
            ToClientV5::Error(e) => N::Error(e),
            ToClientV5::Snapshot(s) => N::Snapshot(Box::new(s.upcast()?)),
            ToClientV5::Packets(p) => N::Packets(p),
            ToClientV5::Reply(r) => N::Reply(ReplyV5 {
                req: r.req.upcast()?,
                msg: r.msg,
            }),
            ToClientV5::Status(s) => N::Status(s),
            ToClientV5::Listener(l) => N::Listener(l),
            ToClientV5::Alert(a) => N::Alert(a),
            ToClientV5::Dns(d) => N::Dns(d),
            ToClientV5::Log(l) => N::Log(l),
            ToClientV5::Usage(u) => N::Usage(u),
            ToClientV5::Head(h) => N::Head(h),
        })
    }
}

/// One line from the daemon to a UI. Version 7: the snapshot is a
/// [`SnapshotV6`] (with the host ledger), and the reply carries a
/// [`RequestV6`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV7 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV6>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(ReplyV6),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
    /// The answer to `ReadVerifiedHead`, for this client only. None: this
    /// host is in no fleet, or it has no verified manifest yet.
    Head(Option<VerifiedHeadV1>),
}

impl Versioned for ToClientV7 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 7;
}

/// The snapshot and the request of a reply upcast as their own types.
impl Upcast for ToClientV6 {
    type Next = ToClientV7;
    fn upcast(self) -> Result<ToClientV7, Refused> {
        use ToClientV7 as N;
        Ok(match self {
            ToClientV6::Hello(h) => N::Hello(h),
            ToClientV6::Error(e) => N::Error(e),
            ToClientV6::Snapshot(s) => N::Snapshot(Box::new(s.upcast()?)),
            ToClientV6::Packets(p) => N::Packets(p),
            ToClientV6::Reply(r) => N::Reply(ReplyV6 {
                req: r.req.upcast()?,
                msg: r.msg,
            }),
            ToClientV6::Status(s) => N::Status(s),
            ToClientV6::Listener(l) => N::Listener(l),
            ToClientV6::Alert(a) => N::Alert(a),
            ToClientV6::Dns(d) => N::Dns(d),
            ToClientV6::Log(l) => N::Log(l),
            ToClientV6::Usage(u) => N::Usage(u),
            ToClientV6::Head(h) => N::Head(h),
        })
    }
}

/// One line from the daemon to a UI. Version 8: the reply carries a
/// [`RequestV7`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV8 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV6>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(ReplyV7),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
    /// The answer to `ReadVerifiedHead`, for this client only. None: this
    /// host is in no fleet, or it has no verified manifest yet.
    Head(Option<VerifiedHeadV1>),
}

impl Versioned for ToClientV8 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 8;
}

/// The request of a reply upcast as its own type.
impl Upcast for ToClientV7 {
    type Next = ToClientV8;
    fn upcast(self) -> Result<ToClientV8, Refused> {
        use ToClientV8 as N;
        Ok(match self {
            ToClientV7::Hello(h) => N::Hello(h),
            ToClientV7::Error(e) => N::Error(e),
            ToClientV7::Snapshot(s) => N::Snapshot(s),
            ToClientV7::Packets(p) => N::Packets(p),
            ToClientV7::Reply(r) => N::Reply(ReplyV7 {
                req: r.req.upcast()?,
                msg: r.msg,
            }),
            ToClientV7::Status(s) => N::Status(s),
            ToClientV7::Listener(l) => N::Listener(l),
            ToClientV7::Alert(a) => N::Alert(a),
            ToClientV7::Dns(d) => N::Dns(d),
            ToClientV7::Log(l) => N::Log(l),
            ToClientV7::Usage(u) => N::Usage(u),
            ToClientV7::Head(h) => N::Head(h),
        })
    }
}

/// One line from the daemon to a UI. Version 9: the signed answer to a
/// fleet write (step S24).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV9 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV6>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(ReplyV7),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
    /// The answer to `ReadVerifiedHead`, for this client only. None: this
    /// host is in no fleet, or it has no verified manifest yet.
    Head(Option<VerifiedHeadV1>),
    /// The answer to a `FleetWrite`, for this client only: the signed
    /// ack or conflict of the host (`sockowl/write/reply`), which the
    /// relay passes to the hub. A write that cannot be answered with a
    /// signature (no open ledger, bytes that are no write) gets a
    /// [`Reply`] instead.
    WriteAck(Bytes),
}

impl Versioned for ToClientV9 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 9;
}

impl Upcast for ToClientV8 {
    type Next = ToClientV9;
    fn upcast(self) -> Result<ToClientV9, Refused> {
        use ToClientV9 as N;
        Ok(match self {
            ToClientV8::Hello(h) => N::Hello(h),
            ToClientV8::Error(e) => N::Error(e),
            ToClientV8::Snapshot(s) => N::Snapshot(s),
            ToClientV8::Packets(p) => N::Packets(p),
            ToClientV8::Reply(r) => N::Reply(r),
            ToClientV8::Status(s) => N::Status(s),
            ToClientV8::Listener(l) => N::Listener(l),
            ToClientV8::Alert(a) => N::Alert(a),
            ToClientV8::Dns(d) => N::Dns(d),
            ToClientV8::Log(l) => N::Log(l),
            ToClientV8::Usage(u) => N::Usage(u),
            ToClientV8::Head(h) => N::Head(h),
        })
    }
}

/// One line from the daemon to a UI. Version 10: the reply carries a
/// [`RequestV8`], and [`ToClientV10::State`] carries the host's signed
/// state statement (step S25).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToClientV10 {
    /// First line after the client's hello.
    Hello(DaemonHello),
    /// The connection ends: wrong version or not allowed.
    Error(RawStr),
    Snapshot(Box<SnapshotV6>),
    Packets(Vec<RawPacket>),
    /// Result of this client's request.
    Reply(Reply),
    /// A problem while running, for every client.
    Status(RawStr),
    /// A program bound a port that other hosts can reach.
    Listener(NewListener),
    /// A rate, new-country or new-device alert.
    Alert(RawStr),
    /// New DNS log entries, oldest first.
    Dns(Vec<DnsEntry>),
    /// New connection log events, oldest first.
    Log(Vec<LogEventV1>),
    /// Traffic per program and destination for some days.
    Usage(UsageV1),
    /// The answer to `ReadVerifiedHead`, for this client only. None: this
    /// host is in no fleet, or it has no verified manifest yet.
    Head(Option<VerifiedHeadV1>),
    /// The answer to a `FleetWrite`, for this client only: the signed
    /// ack or conflict of the host (`sockowl/write/reply`), which the
    /// relay passes to the hub. A write that cannot be answered with a
    /// signature (no open ledger, bytes that are no write) gets a
    /// [`Reply`] instead.
    WriteAck(Bytes),
    /// The host's signed state statement for the relay, which passes it
    /// to the hub: the bytes of a `sockowl/statement/signed` v1 with a
    /// `sockowl/state/v1` (step S25).
    State(Bytes),
}

impl Versioned for ToClientV10 {
    const TYPE: &'static str = "sockowl/local/to-client";
    const VERSION: u16 = 10;
}

/// The request of a reply upcast as its own type.
impl Upcast for ToClientV9 {
    type Next = ToClientV10;
    fn upcast(self) -> Result<ToClientV10, Refused> {
        use ToClientV10 as N;
        Ok(match self {
            ToClientV9::Hello(h) => N::Hello(h),
            ToClientV9::Error(e) => N::Error(e),
            ToClientV9::Snapshot(s) => N::Snapshot(s),
            ToClientV9::Packets(p) => N::Packets(p),
            ToClientV9::Reply(r) => N::Reply(Reply {
                req: r.req.upcast()?,
                msg: r.msg,
            }),
            ToClientV9::Status(s) => N::Status(s),
            ToClientV9::Listener(l) => N::Listener(l),
            ToClientV9::Alert(a) => N::Alert(a),
            ToClientV9::Dns(d) => N::Dns(d),
            ToClientV9::Log(l) => N::Log(l),
            ToClientV9::Usage(u) => N::Usage(u),
            ToClientV9::Head(h) => N::Head(h),
            ToClientV9::WriteAck(b) => N::WriteAck(b),
        })
    }
}

/// The manifest head that `sockowld` verified itself: the signature, the
/// rules of the manifest and the pinned fleet. The relay dials the hub
/// with it. In phase 1 the head is the genesis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedHeadV1 {
    /// The pinned fleet fingerprint.
    pub fleet: Hash,
    /// The hash of the head version: for the genesis, the fleet.
    pub head: Hash,
    /// The number of the head version: 0 for the genesis.
    pub rev: u64,
    /// The Noise public key (X25519) of the hub: 32 bytes.
    pub hub_noise: Bytes,
    /// The hub addresses, in the order the relay tries them (1 to 3).
    pub hub_addrs: Vec<IpAddr>,
    /// The TCP port of the hub.
    pub port: u16,
}

impl Versioned for VerifiedHeadV1 {
    const TYPE: &'static str = "sockowl/local/verified-head";
    const VERSION: u16 = 1;
}
crate::versions!(VerifiedHeadV1);

/// The daemon's first line.
///
/// Like [`HelloV1`], it accepts unknown fields, and only `version` must be
/// there: a UI must read the version of a newer daemon to report that the
/// versions differ.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonHello {
    pub version: u32,
    /// Refresh interval, for the graph's time axis.
    #[serde(default)]
    pub interval_ms: u64,
    /// Problems found at start (interfaces, rules file).
    #[serde(default)]
    pub warnings: Vec<RawStr>,
}

/// The answer to one request of this client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub req: RequestV8,
    pub msg: RawStr,
}

/// The reply of [`ToClientV8`] and [`ToClientV9`], to a [`RequestV7`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyV7 {
    pub req: RequestV7,
    pub msg: RawStr,
}

/// The reply of [`ToClientV7`], to a [`RequestV6`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyV6 {
    pub req: RequestV6,
    pub msg: RawStr,
}

/// The reply of [`ToClientV6`], to a [`RequestV5`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyV5 {
    pub req: RequestV5,
    pub msg: RawStr,
}

/// The reply of [`ToClientV5`], to a [`RequestV4`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyV4 {
    pub req: RequestV4,
    pub msg: RawStr,
}

/// The reply of [`ToClientV3`] and [`ToClientV4`], to a [`RequestV3`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyV3 {
    pub req: RequestV3,
    pub msg: RawStr,
}

/// The reply of [`ToClientV2`], to a [`RequestV2`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyV2 {
    pub req: RequestV2,
    pub msg: RawStr,
}

/// The reply of [`ToClientV1`], to a [`RequestV1`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyV1 {
    pub req: RequestV1,
    pub msg: RawStr,
}

/// One captured packet. The UI decodes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPacket {
    pub time: SystemTime,
    pub ifindex: u32,
    pub egress: bool,
    /// Length on the wire, including the Ethernet header.
    pub orig_len: u32,
    /// Ethernet-framed bytes.
    pub data: Bytes,
}

/// A bound socket that other hosts can reach.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewListener {
    pub proto: u8,
    pub addr: SocketAddr,
    pub pid: u32,
    pub comm: RawStr,
    pub exe: RawStr,
}

/// One DNS answer the daemon saw.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsEntry {
    /// Unix seconds.
    pub time: u64,
    pub program: RawStr,
    pub pid: Option<u32>,
    /// The DNS server that answered.
    pub server: IpAddr,
    pub name: RawStr,
    /// "A", "AAAA", "HTTPS", ...
    pub qtype: RawStr,
    /// "ok", "NXDOMAIN", ...
    pub rcode: RawStr,
    /// Addresses and CNAME targets.
    pub answers: Vec<RawStr>,
    /// A host block or block list matches the name.
    pub blocked: bool,
}

/// One event of the connection log, as it happens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEventV1 {
    /// Unix seconds.
    pub time: u64,
    pub kind: LogKind,
    /// None if unknown.
    pub dir: Option<Dir>,
    /// IP protocol number: 6 TCP, 17 UDP, 0 another one.
    pub proto: u8,
    pub remote: IpAddr,
    pub port: u16,
    /// Hostname of the remote address (TLS server name or DNS answer),
    /// empty if unknown.
    pub host: RawStr,
    /// 0 if unknown.
    pub pid: u32,
    pub comm: RawStr,
    /// Empty if unknown.
    pub exe: RawStr,
    /// The parent process: its pid (0 if unknown) and exe (empty if
    /// unknown).
    pub ppid: u32,
    pub parent: RawStr,
    /// Bytes sent and received: the totals of the connection in a
    /// `Closed` event, else 0.
    pub up: u64,
    pub down: u64,
}

impl Versioned for LogEventV1 {
    const TYPE: &'static str = "sockowl/local/log-event";
    const VERSION: u16 = 1;
}
crate::versions!(LogEventV1);

/// What happened to a connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LogKind {
    /// A new connection.
    Opened,
    /// The connection ended or went idle.
    Closed,
    /// A rule, a host block or the default denied an outbound connection.
    Denied,
}

/// Traffic per program and per destination, for some days. Each day in
/// it replaces the same day the UI has.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageV1 {
    /// The daemon's local date, `YYYY-MM-DD`: the time windows of the
    /// Usage tab count back from it.
    pub today: RawStr,
    /// Oldest first.
    pub days: Vec<UsageDay>,
}

impl Versioned for UsageV1 {
    const TYPE: &'static str = "sockowl/local/usage";
    const VERSION: u16 = 1;
}
crate::versions!(UsageV1);

/// The traffic of one day.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageDay {
    /// `YYYY-MM-DD`, local date of the daemon.
    pub day: RawStr,
    pub programs: Vec<UsageCount>,
    pub dests: Vec<UsageCount>,
}

/// Bytes of one program or destination on one day.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageCount {
    pub name: RawStr,
    pub up: u64,
    pub down: u64,
}

/// Binary data: one base64 string (standard alphabet, with padding) in
/// human-readable formats such as JSON, a byte string in others. A JSON
/// list of numbers would be four times as long.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !s.is_human_readable() {
            return s.serialize_bytes(&self.0);
        }
        let mut out = String::with_capacity(self.0.len().div_ceil(3) * 4);
        for chunk in self.0.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        s.serialize_str(&out)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        if !d.is_human_readable() {
            return serde_bytes_buf(d).map(Bytes);
        }
        let text = String::deserialize(d)?;
        decode_base64(text.as_bytes())
            .map(Bytes)
            .ok_or_else(|| D::Error::custom("invalid base64"))
    }
}

fn serde_bytes_buf<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bytes")
        }
        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
            Ok(v.to_vec())
        }
        fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(v)
        }
    }
    d.deserialize_byte_buf(V)
}

/// Strict base64: padded to a multiple of 4, and the unused bits of the
/// last character are zero, so each byte string has one encoding.
fn decode_base64(text: &[u8]) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let value = |c: u8| B64.iter().position(|&b| b == c).map(|v| v as u32);
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let chunks = text.len() / 4;
    for (i, chunk) in text.chunks(4).enumerate() {
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != chunks) {
            return None;
        }
        let mut n = 0u32;
        for &c in &chunk[..4 - pad] {
            n = n << 6 | value(c)?;
        }
        n <<= 6 * pad as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let keep = 3 - pad;
        if bytes[keep..].iter().any(|&b| b != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Some(out)
}

/// Everything a UI shows, taken after each change. Its rules have no
/// origin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotV1 {
    pub collector: Collector,
    pub names: Names,
    pub rules: RulesV1,
    /// Open questions, oldest first.
    pub questions: Vec<PromptV1>,
    pub capture: Option<CaptureInfoV1>,
    /// Devices on the LANs, by interface and address.
    pub devices: Vec<Device>,
}

impl Versioned for SnapshotV1 {
    const TYPE: &'static str = "sockowl/local/snapshot";
    const VERSION: u16 = 1;
}

/// Everything a UI shows, taken after each change. Version 2: each rule
/// has its [`Origin`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotV2 {
    pub collector: Collector,
    pub names: Names,
    pub rules: Rules,
    /// Open questions, oldest first.
    pub questions: Vec<PromptV1>,
    pub capture: Option<CaptureInfoV1>,
    /// Devices on the LANs, by interface and address.
    pub devices: Vec<Device>,
}

impl Versioned for SnapshotV2 {
    const TYPE: &'static str = "sockowl/local/snapshot";
    const VERSION: u16 = 2;
}

/// A rule of version 1 was made by a local user that is not known.
impl Upcast for SnapshotV1 {
    type Next = SnapshotV2;
    fn upcast(self) -> Result<SnapshotV2, Refused> {
        Ok(SnapshotV2 {
            collector: self.collector,
            names: self.names,
            rules: self.rules.into(),
            questions: self.questions,
            capture: self.capture,
            devices: self.devices,
        })
    }
}

/// Everything a UI shows, taken after each change. Version 3: each
/// question has an [`AskId`] with the boot nonce.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotV3 {
    pub collector: Collector,
    pub names: Names,
    pub rules: Rules,
    /// Open questions, oldest first.
    pub questions: Vec<Prompt>,
    pub capture: Option<CaptureInfoV1>,
    /// Devices on the LANs, by interface and address.
    pub devices: Vec<Device>,
}

impl Versioned for SnapshotV3 {
    const TYPE: &'static str = "sockowl/local/snapshot";
    const VERSION: u16 = 3;
}

/// A question of version 2 has only the counter: its id gets boot nonce 0,
/// which no daemon uses, so an answer to it is always refused.
impl Upcast for SnapshotV2 {
    type Next = SnapshotV3;
    fn upcast(self) -> Result<SnapshotV3, Refused> {
        Ok(SnapshotV3 {
            collector: self.collector,
            names: self.names,
            rules: self.rules,
            questions: self.questions.into_iter().map(Into::into).collect(),
            capture: self.capture,
            devices: self.devices,
        })
    }
}

/// Everything a UI shows, taken after each change. Version 4: the fleet
/// entries of the lockout guard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotV4 {
    pub collector: Collector,
    pub names: Names,
    pub rules: Rules,
    /// Open questions, oldest first.
    pub questions: Vec<Prompt>,
    pub capture: Option<CaptureInfoV1>,
    /// Devices on the LANs, by interface and address.
    pub devices: Vec<Device>,
    /// Fleet entries of the lockout guard. They are not rules.
    pub fleet_guard: Vec<FleetGuard>,
}

impl Versioned for SnapshotV4 {
    const TYPE: &'static str = "sockowl/local/snapshot";
    const VERSION: u16 = 4;
}

/// A snapshot of version 3 comes from a daemon without fleet entries.
impl Upcast for SnapshotV3 {
    type Next = SnapshotV4;
    fn upcast(self) -> Result<SnapshotV4, Refused> {
        Ok(SnapshotV4 {
            collector: self.collector,
            names: self.names,
            rules: self.rules,
            questions: self.questions,
            capture: self.capture,
            devices: self.devices,
            fleet_guard: Vec::new(),
        })
    }
}
crate::versions!(SnapshotV1 => SnapshotV2 => SnapshotV3 => SnapshotV4 => SnapshotV5 => SnapshotV6);

/// Everything a UI shows, taken after each change. Version 5: the exact
/// exe path of each process, and a process capture with its exe path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotV5 {
    pub collector: Collector,
    pub names: Names,
    pub rules: Rules,
    /// Open questions, oldest first.
    pub questions: Vec<Prompt>,
    pub capture: Option<CaptureInfo>,
    /// Devices on the LANs, by interface and address.
    pub devices: Vec<Device>,
    /// Fleet entries of the lockout guard. They are not rules.
    pub fleet_guard: Vec<FleetGuard>,
    /// The exact exe path of the owner of flows, by pid: the bytes that
    /// `sockowld` puts in a rule or limit and that requests name (the
    /// flow's [`ProcDetails::exe`] is its `shown()` form). Only paths that
    /// a rule can name: a path that is not valid UTF-8 or has a control
    /// character is left out, and so is a pid whose flows name different
    /// paths. A missing pid has no exact path: a UI sends no exe request
    /// for it.
    pub exe_paths: BTreeMap<u32, RawStr>,
}

impl Versioned for SnapshotV5 {
    const TYPE: &'static str = "sockowl/local/snapshot";
    const VERSION: u16 = 5;
}

/// A snapshot of version 4 has no exact exe paths, and its process
/// capture no exe.
impl Upcast for SnapshotV4 {
    type Next = SnapshotV5;
    fn upcast(self) -> Result<SnapshotV5, Refused> {
        Ok(SnapshotV5 {
            collector: self.collector,
            names: self.names,
            rules: self.rules,
            questions: self.questions,
            capture: self.capture.map(Into::into),
            devices: self.devices,
            fleet_guard: self.fleet_guard,
            exe_paths: BTreeMap::new(),
        })
    }
}

/// For the fleet, whose updates carry snapshots of version 4
/// ([`crate::delta::Snapshot`]): the exe paths stay on the host.
impl From<SnapshotV5> for SnapshotV4 {
    fn from(s: SnapshotV5) -> Self {
        SnapshotV4 {
            collector: s.collector,
            names: s.names,
            rules: s.rules,
            questions: s.questions,
            capture: s.capture.map(Into::into),
            devices: s.devices,
            fleet_guard: s.fleet_guard,
        }
    }
}

/// Everything a UI shows, taken after each change. Version 6: the host
/// ledger of a fleet host ([`LedgerStatusV1`]); None on a host in no
/// fleet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotV6 {
    pub collector: Collector,
    pub names: Names,
    pub rules: Rules,
    /// Open questions, oldest first.
    pub questions: Vec<Prompt>,
    pub capture: Option<CaptureInfo>,
    /// Devices on the LANs, by interface and address.
    pub devices: Vec<Device>,
    /// Fleet entries of the lockout guard. They are not rules.
    pub fleet_guard: Vec<FleetGuard>,
    /// The exact exe path of the owner of flows, by pid (see
    /// [`SnapshotV5::exe_paths`]).
    pub exe_paths: BTreeMap<u32, RawStr>,
    /// The host ledger; None on a host in no fleet.
    pub ledger: Option<LedgerStatusV1>,
}

impl Versioned for SnapshotV6 {
    const TYPE: &'static str = "sockowl/local/snapshot";
    const VERSION: u16 = 6;
}

/// A snapshot of version 5 comes from a daemon without a host ledger.
impl Upcast for SnapshotV5 {
    type Next = SnapshotV6;
    fn upcast(self) -> Result<SnapshotV6, Refused> {
        Ok(SnapshotV6 {
            collector: self.collector,
            names: self.names,
            rules: self.rules,
            questions: self.questions,
            capture: self.capture,
            devices: self.devices,
            fleet_guard: self.fleet_guard,
            exe_paths: self.exe_paths,
            ledger: None,
        })
    }
}

/// For the fleet, whose updates carry snapshots of version 4
/// ([`crate::delta::Snapshot`]): the host ledger goes to the hub with the
/// state statements of step S25, not in the snapshot; the exe paths stay
/// on the host ([`SnapshotV5`] to [`SnapshotV4`]).
impl From<SnapshotV6> for SnapshotV4 {
    fn from(s: SnapshotV6) -> Self {
        SnapshotV4::from(SnapshotV5 {
            collector: s.collector,
            names: s.names,
            rules: s.rules,
            questions: s.questions,
            capture: s.capture,
            devices: s.devices,
            fleet_guard: s.fleet_guard,
            exe_paths: s.exe_paths,
        })
    }
}

/// The host ledger of a fleet host, as the UI shows it (read only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerStatusV1 {
    /// The revision: the counter of the entries that are not `auto`, and
    /// the hash of the rules. None while the ledger is not open.
    pub revision: Option<crate::ledger::RevisionV1>,
    /// How the host ledger key is sealed; None if not known (no key yet).
    pub key: Option<KeySource>,
    /// The red problem of the ledger, if any (for example "ledger cannot
    /// be opened"). While it shows, fleet writes are refused.
    pub problem: Option<RawStr>,
}

/// How the host ledger key is sealed by `systemd-creds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeySource {
    /// The TPM2 and the host secret (`--with-key=host+tpm2`).
    HostTpm2,
    /// Only the host secret (`--with-key=host`): no TPM2.
    Host,
}

/// A fleet entry of the lockout guard: TCP, with an explicit direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FleetGuard {
    /// Outbound connections to this hub or aggregator address. Never both
    /// directions: a spoofed packet from it must not pass inbound rules.
    Out(SocketAddr),
    /// Inbound connections to this local port.
    In(u16),
}

/// The traffic: flows and interfaces with their rates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collector {
    pub flows: Vec<Flow>,
    /// By interface index.
    pub ifaces: BTreeMap<u32, IfaceStats>,
    /// Total (tx, rx) bytes per second, oldest first.
    pub total_history: Vec<(f64, f64)>,
    /// Interfaces the totals count. Empty: every interface but loopback.
    pub counted: Vec<u32>,
    /// Ticks without traffic before a flow is dropped.
    pub expire_ticks: u32,
}

/// One flow with its owner and its names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub key: FlowKey,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub total: FlowStats,
    /// Bytes per second.
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub idle_ticks: u32,
    pub owner: Option<Owner>,
    pub owner_cookie: u64,
    pub owner_source: OwnerSource,
    /// TCP state, for example "ESTABLISHED".
    pub state: RawStr,
    pub conn: Option<ConnState>,
    /// Name of the remote end: SNI or DNS.
    pub host: Option<RawStr>,
    /// Where `host` comes from: "tls", "dns" or empty.
    pub host_source: RawStr,
    /// The name from the system's DNS server or a ClientHello.
    pub trusted_host: Option<RawStr>,
}

/// Byte and packet counters of one flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowStats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_pkts: u64,
    pub rx_pkts: u64,
    pub cookie: u64,
}

/// What the firewall decided for a connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnState {
    pub generation: u32,
    pub dir: u8,
    pub action: u8,
    pub exe_known: u8,
    pub answered: u8,
    pub tgid: u32,
}

/// A connection as the firewall sees it. IPv4 addresses use the first 4
/// bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnKey {
    pub remote_addr: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
    pub family: u8,
    pub proto: u8,
    pub _pad: [u8; 2],
}

/// The process that owns a socket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub pid: u32,
    /// Task name: any process can change its own.
    pub comm: RawStr,
    pub uid: Option<u32>,
    pub details: Option<ProcDetails>,
    /// Container (network namespace) of the socket.
    pub container: Option<RawStr>,
}

/// Facts about a process from /proc.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcDetails {
    /// Name of the main thread.
    pub name: RawStr,
    /// Path of the running binary.
    pub exe: RawStr,
    pub user: RawStr,
    /// systemd unit or scope.
    pub unit: RawStr,
    /// Full cgroup v2 path.
    pub cgroup: RawStr,
}

/// Where a flow's owner came from, weakest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum OwnerSource {
    Unknown,
    ProcPort,
    Container,
    Listener,
    ProcExact,
    Kernel,
}

/// Rates and totals of one interface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IfaceStats {
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub tx_total: u64,
    pub rx_total: u64,
    /// Combined bytes per second, oldest first.
    pub history: Vec<u64>,
}

/// Name and kind of each interface, by index.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Names(pub BTreeMap<u32, (RawStr, Kind)>);

/// What an interface is, for counting traffic once.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Kind {
    Physical,
    Bridge,
    Peer,
    Other,
}

/// The rule table and the other settings of the rules file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub rules: Vec<Rule>,
    /// Number of each exe path in the kernel's rule table.
    pub exe_ids: BTreeMap<RawStr, u32>,
    pub next_exe_id: u32,
    pub next_id: u32,
    pub default: Action,
    pub hosts: Vec<HostBlock>,
    pub blocklists: Vec<Blocklist>,
    /// Name of the loaded profile.
    pub profile: RawStr,
    pub alerts: AlertConfig,
    pub limits: Vec<BandwidthLimit>,
    pub profiles_dir: RawStr,
}

/// One rule of the table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: u32,
    pub action: Action,
    pub m: Match,
    pub comment: RawStr,
    pub hits: u64,
    pub hits_base: u64,
    pub temporary: bool,
    /// Unix seconds when the rule ends.
    pub until: Option<u64>,
    pub origin: Origin,
}

/// Who made a rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Origin {
    /// A user of a UI on the host: rule menu, block key, `AddRules`.
    /// Empty user: not known (a rule of an older sockowl).
    Local { user: RawStr },
    /// The user who answered a question.
    Ask { user: RawStr },
    /// The user who added suggestions of learning mode.
    Learn { user: RawStr },
    /// An edit of the rules file outside sockowl.
    File,
    /// A controller, by its name.
    Controller { name: RawStr },
    /// sockowl itself, for example the end of a timed rule.
    Auto { cause: RawStr },
}

/// The rules of [`SnapshotV1`]: [`Rules`] without the origin of each rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesV1 {
    pub rules: Vec<RuleV1>,
    /// Number of each exe path in the kernel's rule table.
    pub exe_ids: BTreeMap<RawStr, u32>,
    pub next_exe_id: u32,
    pub next_id: u32,
    pub default: Action,
    pub hosts: Vec<HostBlock>,
    pub blocklists: Vec<Blocklist>,
    /// Name of the loaded profile.
    pub profile: RawStr,
    pub alerts: AlertConfig,
    pub limits: Vec<BandwidthLimit>,
    pub profiles_dir: RawStr,
}

/// One rule of [`RulesV1`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleV1 {
    pub id: u32,
    pub action: Action,
    pub m: Match,
    pub comment: RawStr,
    pub hits: u64,
    pub hits_base: u64,
    pub temporary: bool,
    /// Unix seconds when the rule ends.
    pub until: Option<u64>,
}

impl From<RulesV1> for Rules {
    fn from(r: RulesV1) -> Self {
        Rules {
            rules: r.rules.into_iter().map(Into::into).collect(),
            exe_ids: r.exe_ids,
            next_exe_id: r.next_exe_id,
            next_id: r.next_id,
            default: r.default,
            hosts: r.hosts,
            blocklists: r.blocklists,
            profile: r.profile,
            alerts: r.alerts,
            limits: r.limits,
            profiles_dir: r.profiles_dir,
        }
    }
}

/// Origin `Local` with an empty user: version 1 did not say who.
impl From<RuleV1> for Rule {
    fn from(r: RuleV1) -> Self {
        Rule {
            id: r.id,
            action: r.action,
            m: r.m,
            comment: r.comment,
            hits: r.hits,
            hits_base: r.hits_base,
            temporary: r.temporary,
            until: r.until,
            origin: Origin::Local {
                user: RawStr::default(),
            },
        }
    }
}

/// What the hash of a [`Rule`] covers, version 1. See [`rule_hash`].
///
/// All fields that say what the rule is and does: `id`, `action`, the
/// match `m`, `comment`, `temporary`, the end time `until` and `origin`.
/// The hit counters `hits` and `hits_base` are left out: they grow with
/// the traffic, so the snapshot a UI shows would almost never have the
/// hash the daemon sees a moment later, and removing a busy rule would
/// always fail. A new field of [`Rule`] that says what the rule does needs
/// a new version of this struct.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleHashV1 {
    pub id: u32,
    pub action: Action,
    pub m: Match,
    pub comment: RawStr,
    pub temporary: bool,
    pub until: Option<u64>,
    pub origin: Origin,
}

impl Versioned for RuleHashV1 {
    const TYPE: &'static str = "sockowl/local/rule-hash";
    const VERSION: u16 = 1;
}
crate::versions!(RuleHashV1);

impl From<&Rule> for RuleHashV1 {
    fn from(r: &Rule) -> Self {
        RuleHashV1 {
            id: r.id,
            action: r.action.clone(),
            m: r.m.clone(),
            comment: r.comment.clone(),
            temporary: r.temporary,
            until: r.until,
            origin: r.origin.clone(),
        }
    }
}

/// The hash of a rule, as `RemoveRule` and `SetRuleTimer` carry it: the
/// BLAKE3 [`Hash`] of the deterministic CBOR ([`cbor::to_vec`]) of the
/// array `[type name, version, RuleHashV1]`. The type name and version in
/// the hashed bytes keep hashes of different versions apart. Both the UI
/// and the daemon call this function, on the wire form of the rule.
///
/// Fails only for a rule that breaks the CBOR limits (a string longer than
/// [`crate::limits::MAX_STRING`] bytes).
pub fn rule_hash(rule: &Rule) -> Result<Hash, cbor::CborError> {
    let body = RuleHashV1::from(rule);
    let bytes = cbor::to_vec(&(RuleHashV1::TYPE, RuleHashV1::VERSION, &body))?;
    Ok(Hash::of(&bytes))
}

/// A blocked hostname pattern.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBlock {
    pub id: u32,
    pub pattern: RawStr,
    pub comment: RawStr,
    pub addrs: Vec<IpAddr>,
    pub hits: u64,
}

/// A host block list file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blocklist {
    pub id: u32,
    pub path: RawStr,
    pub comment: RawStr,
    pub url: RawStr,
    pub count: u64,
    pub skipped: u64,
    pub error: RawStr,
    pub addrs: u64,
    pub hits: u64,
}

/// The `[alerts]` of the rules file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertConfig {
    pub rate_mb: Option<f64>,
    pub rate_seconds: u32,
    pub new_country: bool,
    pub new_device: bool,
    pub device_changes: bool,
}

/// A bandwidth limit of one program, in MB/s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BandwidthLimit {
    pub id: u32,
    pub exe: RawStr,
    pub up_mb: Option<f64>,
    pub down_mb: Option<f64>,
    pub comment: RawStr,
}

/// One question: a program wants to connect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prompt {
    pub id: AskId,
    pub pid: u32,
    pub comm: RawStr,
    pub exe: RawStr,
    pub user: RawStr,
    pub dests: Vec<Dest>,
    /// Age of the question in milliseconds.
    pub since: u64,
    /// Index of the selected destination.
    pub selected: u64,
    pub scope: Scope,
}

/// A question of [`SnapshotV1`] and [`SnapshotV2`]: its id is only the
/// counter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptV1 {
    pub id: u64,
    pub pid: u32,
    pub comm: RawStr,
    pub exe: RawStr,
    pub user: RawStr,
    pub dests: Vec<Dest>,
    /// Age of the question in milliseconds.
    pub since: u64,
    /// Index of the selected destination.
    pub selected: u64,
    pub scope: Scope,
}

/// Boot nonce 0: see [`AskId`].
impl From<PromptV1> for Prompt {
    fn from(p: PromptV1) -> Self {
        Prompt {
            id: AskId { boot: 0, n: p.id },
            pid: p.pid,
            comm: p.comm,
            exe: p.exe,
            user: p.user,
            dests: p.dests,
            since: p.since,
            selected: p.selected,
            scope: p.scope,
        }
    }
}

/// One remote end of a question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dest {
    pub remote: IpAddr,
    pub port: u16,
    pub proto: u8,
    pub host: Option<RawStr>,
    pub conns: Vec<ConnKey>,
}

/// The running or last capture. The packets come separately.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureInfo {
    /// Counts up with each start. `StopCapture` and `StartCapture` name
    /// the running capture by it.
    pub id: u64,
    pub target: Target,
    pub running: bool,
    /// Packets lost because the kernel ring buffer was full.
    pub dropped: u64,
}

/// The capture of snapshots version 1 to 4: [`CaptureInfo`] with a
/// [`TargetV1`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureInfoV1 {
    /// Counts up with each start.
    pub id: u64,
    pub target: TargetV1,
    pub running: bool,
    /// Packets lost because the kernel ring buffer was full.
    pub dropped: u64,
}

impl From<CaptureInfoV1> for CaptureInfo {
    fn from(c: CaptureInfoV1) -> Self {
        CaptureInfo {
            id: c.id,
            target: c.target.into(),
            running: c.running,
            dropped: c.dropped,
        }
    }
}

impl From<CaptureInfo> for CaptureInfoV1 {
    fn from(c: CaptureInfo) -> Self {
        CaptureInfoV1 {
            id: c.id,
            target: c.target.into(),
            running: c.running,
            dropped: c.dropped,
        }
    }
}

/// A device on a LAN.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub iface: RawStr,
    pub vendor: RawStr,
    pub name: RawStr,
    /// Unix seconds.
    pub first_seen: u64,
    pub last_seen: u64,
    pub this_host: bool,
    pub gateway: bool,
    pub ipv6: Vec<Ipv6Addr>,
    pub open_ports: Vec<u16>,
    pub ports_checked: u64,
    pub other_ips: Vec<Ipv4Addr>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{
        Cbor, Json, decodes, decodes_or_refused, encodes, every_version_has_a_file, fixed_file,
    };
    use crate::version::ToCurrent;
    use std::marker::PhantomData;

    /// Compiles only when both types are the same.
    fn same<T>(_: PhantomData<T>, _: PhantomData<T>) {}

    #[test]
    fn current_aliases_are_the_ends_of_the_chains() {
        same(
            PhantomData::<current::Request>,
            PhantomData::<<RequestV1 as ToCurrent>::Current>,
        );
        same(
            PhantomData::<current::ToClient>,
            PhantomData::<<ToClientV1 as ToCurrent>::Current>,
        );
        same(
            PhantomData::<current::Snapshot>,
            PhantomData::<<SnapshotV1 as ToCurrent>::Current>,
        );
        same(
            PhantomData::<current::Hello>,
            PhantomData::<<HelloV1 as ToCurrent>::Current>,
        );
        same(
            PhantomData::<current::LogEvent>,
            PhantomData::<<LogEventV1 as ToCurrent>::Current>,
        );
        same(
            PhantomData::<current::Usage>,
            PhantomData::<<UsageV1 as ToCurrent>::Current>,
        );
        same(
            PhantomData::<current::VerifiedHead>,
            PhantomData::<<VerifiedHeadV1 as ToCurrent>::Current>,
        );
    }

    /// `ToDaemon` has no chain: it must carry the current hello and
    /// request, and `ToClient` the current snapshot, log event and usage.
    #[test]
    fn current_messages_carry_the_current_types() {
        let _: fn(current::Hello) -> current::ToDaemon = current::ToDaemon::Hello;
        let _: fn(current::Request) -> current::ToDaemon = current::ToDaemon::Request;
        let _: fn(Box<current::Snapshot>) -> current::ToClient = current::ToClient::Snapshot;
        let _: fn(Vec<current::LogEvent>) -> current::ToClient = current::ToClient::Log;
        let _: fn(current::Usage) -> current::ToClient = current::ToClient::Usage;
        let _: fn(Option<current::VerifiedHead>) -> current::ToClient = current::ToClient::Head;
    }

    /// `VERSION` is what client and daemon compare in the hello. It must
    /// change whenever a wire type of the local socket gets a new version,
    /// or an old client and a new daemon would accept each other and then
    /// fail on every changed request. Change both, then this table.
    #[test]
    fn version_follows_the_wire_types() {
        // Through the chain: a new version is a new struct (`RequestV3`),
        // so the constant of `RequestV1` never changes.
        let request = <<RequestV1 as ToCurrent>::Current as Versioned>::VERSION;
        let hello = <<HelloV1 as ToCurrent>::Current as Versioned>::VERSION;
        let snapshot = <<SnapshotV1 as ToCurrent>::Current as Versioned>::VERSION;
        let to_client = <<ToClientV1 as ToCurrent>::Current as Versioned>::VERSION;
        let log_event = <<LogEventV1 as ToCurrent>::Current as Versioned>::VERSION;
        let usage = <<UsageV1 as ToCurrent>::Current as Versioned>::VERSION;
        let head = <<VerifiedHeadV1 as ToCurrent>::Current as Versioned>::VERSION;
        let now = (
            VERSION, request, hello, snapshot, to_client, log_event, usage, head,
        );
        assert_eq!(
            now,
            (25, 8, 1, 6, 10, 1, 1, 1),
            "a wire type version changed: raise VERSION, then update this table"
        );
    }

    /// The reply cap is a memory guard far above any real line: the
    /// golden snapshots and messages are a few KiB.
    #[test]
    fn golden_lines_are_far_below_the_reply_cap() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/sockowl/local");
        for name in ["snapshot/v6.jsonl", "to-client/v8.jsonl"] {
            let file = std::fs::read_to_string(format!("{dir}/{name}")).unwrap();
            for line in file.lines() {
                assert!(line.len() * 1024 < crate::limits::MAX_REPLY_LINE, "{name}");
            }
        }
    }

    fn hellos() -> Vec<HelloV1> {
        vec![
            HelloV1 {
                version: 14,
                light: false,
            },
            HelloV1 {
                version: u32::MAX,
                light: true,
            },
        ]
    }

    /// The samples of the version 1 file, as the current version: one
    /// request of each kind. The first 17 are the samples of the old
    /// `wire-requests.jsonl`. Their rules come from `Local`. The match has
    /// no wildcard arm: a new request does not compile until it has a
    /// sample here.
    fn requests_v1() -> Vec<RequestV2> {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let m = Match {
            net: Some((ip, 32)),
            proto: Some(6),
            ports: Some((443, 443)),
            exe: Some("/usr/bin/curl".into()),
            dir: Some(Dir::Out),
        };
        let mut addr = [0; 16];
        addr[..4].copy_from_slice(&[192, 0, 2, 1]);
        let all = vec![
            RequestV2::ToggleBlock(BlockTarget::Net(ip, 32)),
            RequestV2::RemoveRule(1),
            RequestV2::SetRuleTimer {
                id: 1,
                secs: Some(60),
            },
            RequestV2::BlockHost {
                pattern: "*.example.com".into(),
                comment: "c".into(),
            },
            RequestV2::RemoveHost(2),
            RequestV2::ReloadBlocklists,
            RequestV2::LoadProfile("work".into()),
            RequestV2::SaveRules,
            RequestV2::Answer {
                question: 3,
                dest: DestId {
                    remote: ip,
                    port: 443,
                    proto: 6,
                },
                scope: Scope::Port,
                answer: Answer::Rule {
                    allow: true,
                    time: RuleTime::Hour,
                },
            },
            RequestV2::StartCapture(TargetV1::Interface {
                index: 2,
                name: "eth0".into(),
            }),
            RequestV2::StopCapture,
            RequestV2::ScanDevices,
            RequestV2::WakeDevice([1, 2, 3, 4, 5, 6]),
            RequestV2::CheckPorts([1, 2, 3, 4, 5, 6]),
            RequestV2::SetLimit {
                exe: "/usr/bin/curl".into(),
                up_mb: Some(1.5),
                down_mb: None,
            },
            RequestV2::AddRules {
                action: Action::Deny,
                rules: vec![(m.clone(), "c".into())],
                time: RuleTime::Hour,
                place: Place::Top,
                source: RuleSource::Local,
            },
            RequestV2::AddRules {
                action: Action::Allow,
                rules: vec![(m, "c".into())],
                time: RuleTime::Always,
                place: Place::Bottom,
                source: RuleSource::Local,
            },
            // The shapes the old samples did not use.
            RequestV2::ToggleBlock(BlockTarget::Port(17, u16::MAX)),
            RequestV2::ToggleBlock(BlockTarget::Exe("/usr/bin/curl".into())),
            RequestV2::ToggleBlock(BlockTarget::Quic("/usr/bin/firefox".into())),
            RequestV2::ToggleBlock(BlockTarget::Net("2001:db8::".parse().unwrap(), 128)),
            RequestV2::SetRuleTimer {
                id: u32::MAX,
                secs: None,
            },
            RequestV2::Answer {
                question: u64::MAX,
                dest: DestId {
                    remote: "2001:db8::1".parse().unwrap(),
                    port: u16::MAX,
                    proto: 17,
                },
                scope: Scope::Program,
                answer: Answer::Once { allow: false },
            },
            RequestV2::Answer {
                question: 4,
                dest: DestId {
                    remote: ip,
                    port: 53,
                    proto: 17,
                },
                scope: Scope::Destination,
                answer: Answer::Rule {
                    allow: false,
                    time: RuleTime::Day,
                },
            },
            RequestV2::StartCapture(TargetV1::Process {
                pid: u32::MAX,
                comm: "curl".into(),
            }),
            RequestV2::StartCapture(TargetV1::Connection {
                key: FlowKey {
                    local_addr: addr,
                    remote_addr: [255; 16],
                    ifindex: u32::MAX,
                    local_port: 40000,
                    remote_port: 443,
                    proto: 6,
                    family: 4,
                    _pad: [0, 0],
                },
                label: "curl 192.0.2.1:443".into(),
            }),
            RequestV2::SetLimit {
                exe: "/usr/bin/curl".into(),
                up_mb: None,
                down_mb: Some(0.25),
            },
            RequestV2::AddRules {
                action: Action::Ask,
                rules: vec![
                    (
                        Match {
                            net: None,
                            proto: None,
                            ports: None,
                            exe: None,
                            dir: Some(Dir::In),
                        },
                        RawStr::default(),
                    ),
                    (
                        Match {
                            net: None,
                            proto: Some(17),
                            ports: Some((1, u16::MAX)),
                            exe: None,
                            dir: None,
                        },
                        "ünïcode \"quoted\"".into(),
                    ),
                ],
                time: RuleTime::Session,
                place: Place::Top,
                source: RuleSource::Local,
            },
        ];
        for r in &all {
            match r {
                RequestV2::ToggleBlock(_)
                | RequestV2::RemoveRule(_)
                | RequestV2::SetRuleTimer { .. }
                | RequestV2::BlockHost { .. }
                | RequestV2::RemoveHost(_)
                | RequestV2::ReloadBlocklists
                | RequestV2::LoadProfile(_)
                | RequestV2::SaveRules
                | RequestV2::Answer { .. }
                | RequestV2::StartCapture(_)
                | RequestV2::StopCapture
                | RequestV2::ScanDevices
                | RequestV2::WakeDevice(_)
                | RequestV2::CheckPorts(_)
                | RequestV2::SetLimit { .. }
                | RequestV2::AddRules { .. } => {}
            }
        }
        all
    }

    /// The samples of version 2: those of version 1, with the second
    /// `AddRules` from learning mode. The match has no wildcard arm: a new
    /// source does not compile until it has a sample here.
    fn requests_v2() -> Vec<RequestV2> {
        let mut all = requests_v1();
        let learn = all
            .iter_mut()
            .filter_map(|r| match r {
                RequestV2::AddRules { source, .. } => Some(source),
                _ => None,
            })
            .nth(1)
            .unwrap();
        *learn = RuleSource::Learn;
        for s in [RuleSource::Local, RuleSource::Learn] {
            match s {
                RuleSource::Local | RuleSource::Learn => {}
            }
        }
        all
    }

    /// What the samples of version 1 or 2 become in the current version:
    /// answers and rule changes are refused, and so are process captures
    /// and stops (version 5); the rest stays.
    fn upcast_requests(old: Vec<RequestV2>) -> Vec<Result<RequestV8, Refused>> {
        old.into_iter()
            .map(|r| match r {
                RequestV2::RemoveRule(_) => Err(Refused(UNBOUND_REMOVE)),
                RequestV2::SetRuleTimer { .. } => Err(Refused(UNBOUND_TIMER)),
                RequestV2::Answer { .. } => Err(Refused(UNBOUND_ANSWER)),
                RequestV2::StartCapture(TargetV1::Process { .. }) => {
                    Err(Refused(UNBOUND_PROCESS_CAPTURE))
                }
                RequestV2::StopCapture => Err(Refused(UNBOUND_STOP)),
                other => Ok(other.to_current().unwrap()),
            })
            .collect()
    }

    /// What the samples of version 3 or 4 become in the current version:
    /// process captures and stops are refused, the rest stays (their exe
    /// paths have no `?`).
    fn upcast_v4(old: Vec<RequestV4>) -> Vec<Result<RequestV5, Refused>> {
        old.into_iter()
            .map(|r| match r {
                RequestV4::StartCapture(TargetV1::Process { .. }) => {
                    Err(Refused(UNBOUND_PROCESS_CAPTURE))
                }
                RequestV4::StopCapture => Err(Refused(UNBOUND_STOP)),
                other => Ok(other.upcast().unwrap()),
            })
            .collect()
    }

    /// The samples of version 3: those of version 2, with each answer
    /// bound to its question and program and each rule change to a rule
    /// hash. The match has no wildcard arm: a new request does not compile
    /// until it has a sample here.
    fn requests_v3() -> Vec<RequestV3> {
        let mut hashes = [Hash([0xab; 32]), Hash([u8::MAX; 32]), Hash::ZERO].into_iter();
        let mut boots = [7, u64::MAX, 1].into_iter();
        let all: Vec<RequestV3> = requests_v2()
            .into_iter()
            .map(|r| match r {
                RequestV2::RemoveRule(id) => RequestV3::RemoveRule {
                    id,
                    hash: hashes.next().unwrap(),
                },
                RequestV2::SetRuleTimer { id, secs } => RequestV3::SetRuleTimer {
                    id,
                    hash: hashes.next().unwrap(),
                    secs,
                },
                RequestV2::Answer {
                    question,
                    dest,
                    scope,
                    answer,
                } => RequestV3::Answer {
                    question: AskId {
                        boot: boots.next().unwrap(),
                        n: question,
                    },
                    exe: "/usr/bin/curl".into(),
                    dest,
                    scope,
                    answer,
                },
                other => other.upcast().unwrap(),
            })
            .collect();
        for r in &all {
            match r {
                RequestV3::ToggleBlock(_)
                | RequestV3::RemoveRule { .. }
                | RequestV3::SetRuleTimer { .. }
                | RequestV3::BlockHost { .. }
                | RequestV3::RemoveHost(_)
                | RequestV3::ReloadBlocklists
                | RequestV3::LoadProfile(_)
                | RequestV3::SaveRules
                | RequestV3::Answer { .. }
                | RequestV3::StartCapture(_)
                | RequestV3::StopCapture
                | RequestV3::ScanDevices
                | RequestV3::WakeDevice(_)
                | RequestV3::CheckPorts(_)
                | RequestV3::SetLimit { .. }
                | RequestV3::AddRules { .. } => {}
            }
        }
        all
    }

    /// The samples of version 4: those of version 3, then the fleet
    /// requests. Synthetic bytes, not a real manifest. The match has no
    /// wildcard arm: a new request does not compile until it has a sample
    /// here.
    fn requests_v4() -> Vec<RequestV4> {
        let mut all: Vec<RequestV4> = requests_v3()
            .into_iter()
            .map(|r| r.upcast().unwrap())
            .collect();
        all.push(RequestV4::DeliverManifest(Bytes(vec![
            0xa5, 0, 1, 0xfe, 0xff,
        ])));
        all.push(RequestV4::ReadVerifiedHead);
        for r in &all {
            match r {
                RequestV4::ToggleBlock(_)
                | RequestV4::RemoveRule { .. }
                | RequestV4::SetRuleTimer { .. }
                | RequestV4::BlockHost { .. }
                | RequestV4::RemoveHost(_)
                | RequestV4::ReloadBlocklists
                | RequestV4::LoadProfile(_)
                | RequestV4::SaveRules
                | RequestV4::Answer { .. }
                | RequestV4::StartCapture(_)
                | RequestV4::StopCapture
                | RequestV4::ScanDevices
                | RequestV4::WakeDevice(_)
                | RequestV4::CheckPorts(_)
                | RequestV4::SetLimit { .. }
                | RequestV4::AddRules { .. }
                | RequestV4::DeliverManifest(_)
                | RequestV4::ReadVerifiedHead => {}
            }
        }
        all
    }

    /// The samples of the current version: those of version 4 that upcast,
    /// a process capture with its exe path, starts that replace a capture
    /// or none, stops with an id, and exact exe paths that `shown()` would
    /// change: a zero-width space, a literal `?`, a byte order mark and a
    /// bidi override. The match has no wildcard arm: a new request does not compile
    /// until it has a sample here.
    fn requests_v5() -> Vec<RequestV5> {
        let mut all: Vec<RequestV5> = upcast_v4(requests_v4())
            .into_iter()
            .filter_map(Result::ok)
            .collect();
        let mut addr = [0; 16];
        addr[..4].copy_from_slice(&[192, 0, 2, 1]);
        all.extend([
            RequestV5::StartCapture {
                target: Target::Process {
                    pid: u32::MAX,
                    comm: "curl".into(),
                    exe: "/usr/bin/cu\u{200b}rl".into(),
                },
                replace: Some(u64::MAX),
            },
            RequestV5::StartCapture {
                target: Target::Connection {
                    key: FlowKey {
                        local_addr: addr,
                        remote_addr: [255; 16],
                        ifindex: u32::MAX,
                        local_port: 40000,
                        remote_port: 443,
                        proto: 6,
                        family: 4,
                        _pad: [0, 0],
                    },
                    label: "curl 192.0.2.1:443".into(),
                },
                replace: None,
            },
            RequestV5::StopCapture { id: u64::MAX },
            RequestV5::ToggleBlock(BlockTarget::Exe("/usr/bin/cu?rl".into())),
            RequestV5::ToggleBlock(BlockTarget::Quic("/usr/bin/fire\u{feff}fox".into())),
            RequestV5::SetLimit {
                exe: "/usr/bin/cu\u{202e}rl".into(),
                up_mb: Some(20.0),
                down_mb: Some(20.0),
            },
        ]);
        for r in &all {
            match r {
                RequestV5::ToggleBlock(_)
                | RequestV5::RemoveRule { .. }
                | RequestV5::SetRuleTimer { .. }
                | RequestV5::BlockHost { .. }
                | RequestV5::RemoveHost(_)
                | RequestV5::ReloadBlocklists
                | RequestV5::LoadProfile(_)
                | RequestV5::SaveRules
                | RequestV5::Answer { .. }
                | RequestV5::StartCapture { .. }
                | RequestV5::StopCapture { .. }
                | RequestV5::ScanDevices
                | RequestV5::WakeDevice(_)
                | RequestV5::CheckPorts(_)
                | RequestV5::SetLimit { .. }
                | RequestV5::AddRules { .. }
                | RequestV5::DeliverManifest(_)
                | RequestV5::ReadVerifiedHead => {}
            }
        }
        all
    }

    /// The samples of version 6: those of version 5, then the root
    /// requests. The match has no wildcard arm: a new request does not
    /// compile until it has a sample here.
    fn requests_v6() -> Vec<RequestV6> {
        let mut all: Vec<RequestV6> = requests_v5()
            .into_iter()
            .map(|r| r.upcast().unwrap())
            .collect();
        all.push(RequestV6::RestartKeepRules);
        all.push(RequestV6::OpenLedger);
        for r in &all {
            match r {
                RequestV6::ToggleBlock(_)
                | RequestV6::RemoveRule { .. }
                | RequestV6::SetRuleTimer { .. }
                | RequestV6::BlockHost { .. }
                | RequestV6::RemoveHost(_)
                | RequestV6::ReloadBlocklists
                | RequestV6::LoadProfile(_)
                | RequestV6::SaveRules
                | RequestV6::Answer { .. }
                | RequestV6::StartCapture { .. }
                | RequestV6::StopCapture { .. }
                | RequestV6::ScanDevices
                | RequestV6::WakeDevice(_)
                | RequestV6::CheckPorts(_)
                | RequestV6::SetLimit { .. }
                | RequestV6::AddRules { .. }
                | RequestV6::DeliverManifest(_)
                | RequestV6::ReadVerifiedHead
                | RequestV6::RestartKeepRules
                | RequestV6::OpenLedger => {}
            }
        }
        all
    }

    /// The samples of version 7: those of version 6, then a signed write
    /// of the fleet (synthetic bytes: the local protocol does not read
    /// them).
    fn requests_v7() -> Vec<RequestV7> {
        let mut all = up_v6(requests_v6());
        all.push(RequestV7::FleetWrite(Bytes(vec![0xa4, 0x00, 0xff])));
        for r in &all {
            match r {
                RequestV7::ToggleBlock(_)
                | RequestV7::RemoveRule { .. }
                | RequestV7::SetRuleTimer { .. }
                | RequestV7::BlockHost { .. }
                | RequestV7::RemoveHost(_)
                | RequestV7::ReloadBlocklists
                | RequestV7::LoadProfile(_)
                | RequestV7::SaveRules
                | RequestV7::Answer { .. }
                | RequestV7::StartCapture { .. }
                | RequestV7::StopCapture { .. }
                | RequestV7::ScanDevices
                | RequestV7::WakeDevice(_)
                | RequestV7::CheckPorts(_)
                | RequestV7::SetLimit { .. }
                | RequestV7::AddRules { .. }
                | RequestV7::DeliverManifest(_)
                | RequestV7::ReadVerifiedHead
                | RequestV7::RestartKeepRules
                | RequestV7::OpenLedger
                | RequestV7::FleetWrite(_) => {}
            }
        }
        all
    }

    /// The samples of the current request version: those of version 7,
    /// then a head beacon of the fleet (synthetic bytes: the local
    /// protocol does not read them). The match has no wildcard arm: a new
    /// request does not compile until it has a sample here.
    fn requests() -> Vec<RequestV8> {
        let mut all = up_req_v7(requests_v7());
        all.push(RequestV8::FleetBeacon(Bytes(vec![0xa2, 0x00, 0xff])));
        for r in &all {
            match r {
                RequestV8::ToggleBlock(_)
                | RequestV8::RemoveRule { .. }
                | RequestV8::SetRuleTimer { .. }
                | RequestV8::BlockHost { .. }
                | RequestV8::RemoveHost(_)
                | RequestV8::ReloadBlocklists
                | RequestV8::LoadProfile(_)
                | RequestV8::SaveRules
                | RequestV8::Answer { .. }
                | RequestV8::StartCapture { .. }
                | RequestV8::StopCapture { .. }
                | RequestV8::ScanDevices
                | RequestV8::WakeDevice(_)
                | RequestV8::CheckPorts(_)
                | RequestV8::SetLimit { .. }
                | RequestV8::AddRules { .. }
                | RequestV8::DeliverManifest(_)
                | RequestV8::ReadVerifiedHead
                | RequestV8::RestartKeepRules
                | RequestV8::OpenLedger
                | RequestV8::FleetWrite(_)
                | RequestV8::FleetBeacon(_) => {}
            }
        }
        all
    }

    fn up_v6(old: Vec<RequestV6>) -> Vec<RequestV7> {
        old.into_iter().map(|r| r.upcast().unwrap()).collect()
    }

    fn up_req_v7(old: Vec<RequestV7>) -> Vec<RequestV8> {
        old.into_iter().map(|r| r.upcast().unwrap()).collect()
    }

    fn up_requests(old: Vec<RequestV5>) -> Vec<RequestV8> {
        old.into_iter()
            .map(|r| r.upcast().unwrap().upcast().unwrap().upcast().unwrap())
            .collect()
    }

    /// Requests of an older version as the current version, or refused.
    fn up_results(old: Vec<Result<RequestV5, Refused>>) -> Vec<Result<RequestV8, Refused>> {
        old.into_iter()
            .map(|r| r.map(|r| r.upcast().unwrap().upcast().unwrap().upcast().unwrap()))
            .collect()
    }

    /// Synthetic heads: every field set with large values (IPv4 and IPv6,
    /// three addresses), and the smallest one.
    fn verified_heads() -> Vec<VerifiedHeadV1> {
        vec![
            VerifiedHeadV1 {
                fleet: Hash([0x11; 32]),
                head: Hash([0xee; 32]),
                rev: u64::MAX,
                hub_noise: Bytes(vec![0x5a; 32]),
                hub_addrs: vec![
                    "192.0.2.7".parse().unwrap(),
                    "2001:db8::7".parse().unwrap(),
                    "198.51.100.255".parse().unwrap(),
                ],
                port: u16::MAX,
            },
            VerifiedHeadV1 {
                fleet: Hash::ZERO,
                head: Hash::ZERO,
                rev: 0,
                hub_noise: Bytes(vec![0; 32]),
                hub_addrs: vec!["127.0.0.1".parse().unwrap()],
                port: 7466,
            },
        ]
    }

    /// The samples of the version 1 file, as the current version: a
    /// snapshot that sets every field, with large numbers, and one that is
    /// empty. Their rule has the origin of an upcast rule.
    fn snapshots_v1() -> Vec<SnapshotV2> {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let mut addr = [0; 16];
        addr[..4].copy_from_slice(&[192, 0, 2, 1]);
        let key = FlowKey {
            local_addr: addr,
            remote_addr: [255; 16],
            ifindex: u32::MAX,
            local_port: 40000,
            remote_port: u16::MAX,
            proto: 6,
            family: 6,
            _pad: [0, 0],
        };
        let conn = ConnKey {
            remote_addr: [255; 16],
            local_port: u16::MAX,
            remote_port: 443,
            family: 6,
            proto: 17,
            _pad: [0, 0],
        };
        let flow = Flow {
            key,
            local: "192.0.2.1:40000".parse().unwrap(),
            remote: "[2001:db8::1]:65535".parse().unwrap(),
            total: FlowStats {
                tx_bytes: u64::MAX,
                rx_bytes: u64::MAX - 1,
                tx_pkts: u64::MAX - 2,
                rx_pkts: u64::MAX - 3,
                cookie: u64::MAX - 4,
            },
            tx_rate: 1.5e300,
            rx_rate: 0.25,
            idle_ticks: u32::MAX,
            owner: Some(Owner {
                pid: u32::MAX,
                comm: "Web Content".into(),
                uid: Some(u32::MAX),
                details: Some(ProcDetails {
                    name: "firefox".into(),
                    exe: "/usr/lib/firefox/firefox".into(),
                    user: "ünïcode \"quoted\"".into(),
                    unit: "app-firefox-1.scope".into(),
                    cgroup: "/user.slice/app-firefox-1.scope".into(),
                }),
                container: Some("netns:web".into()),
            }),
            owner_cookie: u64::MAX,
            owner_source: OwnerSource::Kernel,
            state: "ESTABLISHED".into(),
            conn: Some(ConnState {
                generation: u32::MAX,
                dir: 1,
                action: 2,
                exe_known: 1,
                answered: 1,
                tgid: u32::MAX,
            }),
            host: Some("example.com".into()),
            host_source: "tls".into(),
            trusted_host: Some("www.example.com".into()),
        };
        let full = SnapshotV2 {
            collector: Collector {
                flows: vec![flow],
                ifaces: BTreeMap::from([(
                    u32::MAX,
                    IfaceStats {
                        tx_rate: 2.5,
                        rx_rate: 1e-3,
                        tx_total: u64::MAX,
                        rx_total: u64::MAX - 1,
                        history: vec![0, u64::MAX],
                    },
                )]),
                total_history: vec![(1.0, 2.0), (0.5, 1e10)],
                counted: vec![2, u32::MAX],
                expire_ticks: u32::MAX,
            },
            names: Names(BTreeMap::from([
                (1, ("lo".into(), Kind::Other)),
                (2, ("eth0".into(), Kind::Physical)),
                (3, ("br0".into(), Kind::Bridge)),
                (u32::MAX, ("veth0".into(), Kind::Peer)),
            ])),
            rules: Rules {
                rules: vec![Rule {
                    id: u32::MAX,
                    action: Action::Deny,
                    m: Match {
                        net: Some((ip, 32)),
                        proto: Some(6),
                        ports: Some((1, u16::MAX)),
                        exe: Some("/usr/bin/curl".into()),
                        dir: Some(Dir::Out),
                    },
                    comment: "no curl".into(),
                    hits: u64::MAX,
                    hits_base: u64::MAX - 1,
                    temporary: true,
                    until: Some(u64::MAX),
                    origin: Origin::Local {
                        user: RawStr::default(),
                    },
                }],
                exe_ids: BTreeMap::from([("/usr/bin/curl".into(), u32::MAX)]),
                next_exe_id: u32::MAX,
                next_id: u32::MAX - 1,
                default: Action::Ask,
                hosts: vec![HostBlock {
                    id: u32::MAX,
                    pattern: "*.example.com".into(),
                    comment: "c".into(),
                    addrs: vec![ip, v6],
                    hits: u64::MAX,
                }],
                blocklists: vec![Blocklist {
                    id: u32::MAX,
                    path: "/etc/sockowl/ads.txt".into(),
                    comment: "ads".into(),
                    url: "https://example.com/ads.txt".into(),
                    count: u64::MAX,
                    skipped: u64::MAX - 1,
                    error: "line 3: bad name".into(),
                    addrs: u64::MAX - 2,
                    hits: u64::MAX - 3,
                }],
                profile: "work".into(),
                alerts: AlertConfig {
                    rate_mb: Some(12.5),
                    rate_seconds: u32::MAX,
                    new_country: true,
                    new_device: true,
                    device_changes: true,
                },
                limits: vec![BandwidthLimit {
                    id: u32::MAX,
                    exe: "/usr/bin/rsync".into(),
                    up_mb: Some(1.5),
                    down_mb: Some(0.25),
                    comment: "backup".into(),
                }],
                profiles_dir: "/etc/sockowl/profiles".into(),
            },
            questions: vec![PromptV1 {
                id: u64::MAX,
                pid: u32::MAX,
                comm: "curl".into(),
                exe: "/usr/bin/curl".into(),
                user: "alice".into(),
                dests: vec![Dest {
                    remote: v6,
                    port: u16::MAX,
                    proto: 17,
                    host: Some("example.com".into()),
                    conns: vec![conn],
                }],
                since: u64::MAX,
                selected: u64::MAX,
                scope: Scope::Destination,
            }],
            capture: Some(CaptureInfoV1 {
                id: u64::MAX,
                target: TargetV1::Process {
                    pid: u32::MAX,
                    comm: "curl".into(),
                },
                running: true,
                dropped: u64::MAX,
            }),
            devices: vec![Device {
                mac: [1, 2, 3, 4, 5, 255],
                ip: "192.0.2.7".parse().unwrap(),
                iface: "eth0".into(),
                vendor: "Raspberry Pi".into(),
                name: "pi.lan".into(),
                first_seen: u64::MAX - 1,
                last_seen: u64::MAX,
                this_host: true,
                gateway: true,
                ipv6: vec!["fe80::1".parse().unwrap()],
                open_ports: vec![22, u16::MAX],
                ports_checked: u64::MAX,
                other_ips: vec!["192.0.2.8".parse().unwrap()],
            }],
        };
        let empty = SnapshotV2 {
            collector: Collector {
                flows: vec![],
                ifaces: BTreeMap::new(),
                total_history: vec![],
                counted: vec![],
                expire_ticks: 0,
            },
            names: Names(BTreeMap::new()),
            rules: Rules {
                rules: vec![],
                exe_ids: BTreeMap::new(),
                next_exe_id: 0,
                next_id: 0,
                default: Action::Allow,
                hosts: vec![],
                blocklists: vec![],
                profile: RawStr::default(),
                alerts: AlertConfig {
                    rate_mb: None,
                    rate_seconds: 0,
                    new_country: false,
                    new_device: false,
                    device_changes: false,
                },
                limits: vec![],
                profiles_dir: RawStr::default(),
            },
            questions: vec![],
            capture: None,
            devices: vec![],
        };
        for k in [
            OwnerSource::Unknown,
            OwnerSource::ProcPort,
            OwnerSource::Container,
            OwnerSource::Listener,
            OwnerSource::ProcExact,
            OwnerSource::Kernel,
        ] {
            match k {
                OwnerSource::Unknown
                | OwnerSource::ProcPort
                | OwnerSource::Container
                | OwnerSource::Listener
                | OwnerSource::ProcExact
                | OwnerSource::Kernel => {}
            }
        }
        for k in [Kind::Physical, Kind::Bridge, Kind::Peer, Kind::Other] {
            match k {
                Kind::Physical | Kind::Bridge | Kind::Peer | Kind::Other => {}
            }
        }
        vec![full, empty]
    }

    /// The samples of version 2: those of version 1, with one rule of each
    /// origin. The match has no wildcard arm: a new origin does not compile
    /// until it has a sample here.
    fn snapshots_v2() -> Vec<SnapshotV2> {
        let mut all = snapshots_v1();
        let origins = [
            Origin::Local {
                user: "root".into(),
            },
            Origin::Ask {
                user: "ünïcode \"quoted\"".into(),
            },
            Origin::Learn {
                user: "alice".into(),
            },
            Origin::File,
            Origin::Controller {
                name: "admin-laptop".into(),
            },
            Origin::Auto {
                cause: "timer".into(),
            },
        ];
        let rules = &mut all[0].rules.rules;
        let first = rules.remove(0);
        for (i, origin) in origins.into_iter().enumerate() {
            match origin {
                Origin::Local { .. }
                | Origin::Ask { .. }
                | Origin::Learn { .. }
                | Origin::File
                | Origin::Controller { .. }
                | Origin::Auto { .. } => {}
            }
            rules.push(Rule {
                id: u32::MAX - i as u32,
                origin,
                ..first.clone()
            });
        }
        all
    }

    /// A snapshot of version 1 or 2 as version 3, with questions of boot
    /// nonce `boot`.
    fn with_boot(s: SnapshotV2, boot: u64) -> SnapshotV3 {
        SnapshotV3 {
            collector: s.collector,
            names: s.names,
            rules: s.rules,
            questions: s
                .questions
                .into_iter()
                .map(|p| Prompt {
                    id: AskId { boot, n: p.id },
                    pid: p.pid,
                    comm: p.comm,
                    exe: p.exe,
                    user: p.user,
                    dests: p.dests,
                    since: p.since,
                    selected: p.selected,
                    scope: p.scope,
                })
                .collect(),
            capture: s.capture,
            devices: s.devices,
        }
    }

    /// The samples of version 3: those of version 2, with a boot nonce in
    /// the question id.
    fn snapshots_v3() -> Vec<SnapshotV3> {
        snapshots_v2()
            .into_iter()
            .map(|s| with_boot(s, u64::MAX))
            .collect()
    }

    /// A snapshot of version 3 or older as version 4: no fleet entries.
    fn without_fleet(s: SnapshotV3) -> SnapshotV4 {
        SnapshotV4 {
            collector: s.collector,
            names: s.names,
            rules: s.rules,
            questions: s.questions,
            capture: s.capture,
            devices: s.devices,
            fleet_guard: Vec::new(),
        }
    }

    /// The samples of version 4: those of version 3, the first with one
    /// fleet entry of each kind, IPv4 and IPv6. The match has no wildcard
    /// arm: a new kind does not compile until it has a sample.
    fn snapshots_v4() -> Vec<SnapshotV4> {
        let mut all: Vec<SnapshotV4> = snapshots_v3().into_iter().map(without_fleet).collect();
        let entries = [
            FleetGuard::Out("192.0.2.7:7466".parse().unwrap()),
            FleetGuard::Out("[2001:db8::7]:7466".parse().unwrap()),
            FleetGuard::In(7466),
        ];
        for e in &entries {
            match e {
                FleetGuard::Out(_) | FleetGuard::In(_) => {}
            }
        }
        all[0].fleet_guard = entries.to_vec();
        all
    }

    /// A snapshot of version 4 or older as the current version: no exe
    /// paths, a process capture without its exe.
    fn v5(s: SnapshotV4) -> SnapshotV5 {
        s.upcast().unwrap()
    }

    /// The samples of the current version: those of version 4, the first
    /// with exact exe paths (a zero-width space, a pid with the largest
    /// number) and the exe of its process capture.
    fn snapshots_v5() -> Vec<SnapshotV5> {
        let mut all: Vec<SnapshotV5> = snapshots_v4().into_iter().map(v5).collect();
        all[0].exe_paths = BTreeMap::from([
            (1, "/usr/bin/curl".into()),
            (u32::MAX, "/usr/bin/cu\u{200b}rl".into()),
        ]);
        if let Some(CaptureInfo {
            target: Target::Process { exe, .. },
            ..
        }) = &mut all[0].capture
        {
            *exe = "/usr/bin/cu\u{200b}rl".into();
        }
        assert!(
            matches!(&all[0].capture, Some(CaptureInfo { target: Target::Process { exe, .. }, .. }) if !exe.is_empty()),
            "the sample has a process capture"
        );
        all
    }

    /// One line of each kind, in the order of the golden file. The match
    /// has no wildcard arm: a new kind does not compile until it has a
    /// sample here.
    fn to_clients_v6() -> Vec<ToClientV6> {
        with_heads(snapshots_v5().remove(0))
    }

    /// The samples of the current snapshot: those of version 5, the first
    /// with a ledger that sets every field, one with an empty ledger.
    fn snapshots() -> Vec<SnapshotV6> {
        let mut all = up_snapshots(snapshots_v5());
        all[0].ledger = Some(LedgerStatusV1 {
            revision: Some(crate::ledger::RevisionV1 {
                counter: u64::MAX,
                hash: Hash([0xab; 32]),
            }),
            key: Some(KeySource::HostTpm2),
            problem: Some("ledger cannot be opened: the TPM was cleared".into()),
        });
        let mut empty = all[0].clone();
        empty.ledger = Some(LedgerStatusV1 {
            revision: None,
            key: Some(KeySource::Host),
            problem: None,
        });
        all.push(empty);
        all
    }

    fn up_snapshots(old: Vec<SnapshotV5>) -> Vec<SnapshotV6> {
        old.into_iter().map(|s| s.upcast().unwrap()).collect()
    }

    fn up_clients(old: Vec<ToClientV6>) -> Vec<ToClientV10> {
        old.into_iter()
            .map(|m| {
                m.upcast()
                    .unwrap()
                    .upcast()
                    .unwrap()
                    .upcast()
                    .unwrap()
                    .upcast()
                    .unwrap()
            })
            .collect()
    }

    fn up_v7(old: Vec<ToClientV7>) -> Vec<ToClientV10> {
        old.into_iter()
            .map(|m| m.upcast().unwrap().upcast().unwrap().upcast().unwrap())
            .collect()
    }

    fn up_v8(old: Vec<ToClientV8>) -> Vec<ToClientV10> {
        old.into_iter()
            .map(|m| m.upcast().unwrap().upcast().unwrap())
            .collect()
    }

    fn up_v9(old: Vec<ToClientV9>) -> Vec<ToClientV10> {
        old.into_iter().map(|m| m.upcast().unwrap()).collect()
    }

    /// The lines of the current version: those of version 9, a reply to
    /// a head beacon and a state statement. The match has no wildcard
    /// arm: a new kind does not compile until it has a sample.
    fn to_clients() -> Vec<ToClientV10> {
        let mut all = up_v9(to_clients_v9());
        all.push(ToClientV10::Reply(Reply {
            req: RequestV8::FleetBeacon(Bytes(Vec::new())),
            msg: "beacon of laptop-j counted".into(),
        }));
        all.push(ToClientV10::State(Bytes(vec![0xa2, 0x01, 0xfe])));
        for m in &all {
            match m {
                ToClientV10::Hello(_)
                | ToClientV10::Error(_)
                | ToClientV10::Snapshot(_)
                | ToClientV10::Packets(_)
                | ToClientV10::Reply(_)
                | ToClientV10::Status(_)
                | ToClientV10::Listener(_)
                | ToClientV10::Alert(_)
                | ToClientV10::Dns(_)
                | ToClientV10::Log(_)
                | ToClientV10::Usage(_)
                | ToClientV10::Head(_)
                | ToClientV10::WriteAck(_)
                | ToClientV10::State(_) => {}
            }
        }
        all
    }

    /// The lines of version 9: those of version 8, and the signed answer
    /// to a fleet write.
    fn to_clients_v9() -> Vec<ToClientV9> {
        let mut all: Vec<ToClientV9> = to_clients_v8()
            .into_iter()
            .map(|m| m.upcast().unwrap())
            .collect();
        all.push(ToClientV9::WriteAck(Bytes(vec![0xa2, 0x00, 0xff])));
        for m in &all {
            match m {
                ToClientV9::Hello(_)
                | ToClientV9::Error(_)
                | ToClientV9::Snapshot(_)
                | ToClientV9::Packets(_)
                | ToClientV9::Reply(_)
                | ToClientV9::Status(_)
                | ToClientV9::Listener(_)
                | ToClientV9::Alert(_)
                | ToClientV9::Dns(_)
                | ToClientV9::Log(_)
                | ToClientV9::Usage(_)
                | ToClientV9::Head(_)
                | ToClientV9::WriteAck(_) => {}
            }
        }
        all
    }

    /// The lines of version 8: those of version 7, and a reply to a
    /// signed write.
    fn to_clients_v8() -> Vec<ToClientV8> {
        let mut all: Vec<ToClientV8> = to_clients_v7()
            .into_iter()
            .map(|m| m.upcast().unwrap())
            .collect();
        all.push(ToClientV8::Reply(ReplyV7 {
            req: RequestV7::FleetWrite(Bytes(Vec::new())),
            msg: "fleet write refused".into(),
        }));
        for m in &all {
            match m {
                ToClientV8::Hello(_)
                | ToClientV8::Error(_)
                | ToClientV8::Snapshot(_)
                | ToClientV8::Packets(_)
                | ToClientV8::Reply(_)
                | ToClientV8::Status(_)
                | ToClientV8::Listener(_)
                | ToClientV8::Alert(_)
                | ToClientV8::Dns(_)
                | ToClientV8::Log(_)
                | ToClientV8::Usage(_)
                | ToClientV8::Head(_) => {}
            }
        }
        all
    }

    /// The lines of version 7: those of version 6 with the current
    /// snapshot, and a reply to a root request.
    fn to_clients_v7() -> Vec<ToClientV7> {
        let mut all: Vec<ToClientV7> = to_clients_v6()
            .into_iter()
            .map(|m| m.upcast().unwrap())
            .collect();
        if let ToClientV7::Snapshot(s) = &mut all[2] {
            **s = snapshots().remove(0);
        }
        all.push(ToClientV7::Reply(ReplyV6 {
            req: RequestV6::RestartKeepRules,
            msg: "restarting".into(),
        }));
        for m in &all {
            match m {
                ToClientV7::Hello(_)
                | ToClientV7::Error(_)
                | ToClientV7::Snapshot(_)
                | ToClientV7::Packets(_)
                | ToClientV7::Reply(_)
                | ToClientV7::Status(_)
                | ToClientV7::Listener(_)
                | ToClientV7::Alert(_)
                | ToClientV7::Dns(_)
                | ToClientV7::Log(_)
                | ToClientV7::Usage(_)
                | ToClientV7::Head(_) => {}
            }
        }
        all
    }

    /// The lines of [`to_clients_with`] and both heads, as in the files of
    /// version 5 and 6.
    fn with_heads(snapshot: SnapshotV5) -> Vec<ToClientV6> {
        let mut all = to_clients_with(snapshot);
        all.push(ToClientV6::Head(Some(verified_heads().remove(0))));
        all.push(ToClientV6::Head(None));
        all
    }

    /// The lines of [`to_clients`] with this snapshot.
    fn to_clients_with(snapshot: SnapshotV5) -> Vec<ToClientV6> {
        let all = vec![
            ToClientV6::Hello(DaemonHello {
                version: u32::MAX,
                interval_ms: u64::MAX,
                warnings: vec!["rules file: line 3".into()],
            }),
            ToClientV6::Error("protocol 14 not supported".into()),
            ToClientV6::Snapshot(Box::new(snapshot)),
            ToClientV6::Packets(vec![RawPacket {
                time: SystemTime::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 999_999_999),
                ifindex: u32::MAX,
                egress: true,
                orig_len: u32::MAX,
                data: Bytes(vec![0, 1, 2, 0xfe, 0xff]),
            }]),
            ToClientV6::Reply(ReplyV5 {
                req: requests_v3()
                    .pop()
                    .unwrap()
                    .upcast()
                    .unwrap()
                    .upcast()
                    .unwrap(),
                msg: "added 2 rules".into(),
            }),
            ToClientV6::Status("capture stopped".into()),
            ToClientV6::Listener(NewListener {
                proto: 6,
                addr: "[2001:db8::1]:65535".parse().unwrap(),
                pid: u32::MAX,
                comm: "python3".into(),
                exe: "/usr/bin/python3.14".into(),
            }),
            ToClientV6::Alert("curl sends 12.5 MB/s".into()),
            ToClientV6::Dns(vec![DnsEntry {
                time: u64::MAX,
                program: "firefox".into(),
                pid: Some(u32::MAX),
                server: "2001:db8::53".parse().unwrap(),
                name: "example.com".into(),
                qtype: "AAAA".into(),
                rcode: "ok".into(),
                answers: vec!["2001:db8::1".into(), "cdn.example.net".into()],
                blocked: true,
            }]),
            ToClientV6::Log(vec![log_events().remove(0)]),
            ToClientV6::Usage(usages().remove(0)),
        ];
        for m in &all {
            match m {
                ToClientV6::Hello(_)
                | ToClientV6::Error(_)
                | ToClientV6::Snapshot(_)
                | ToClientV6::Packets(_)
                | ToClientV6::Reply(_)
                | ToClientV6::Status(_)
                | ToClientV6::Listener(_)
                | ToClientV6::Alert(_)
                | ToClientV6::Dns(_)
                | ToClientV6::Log(_)
                | ToClientV6::Usage(_)
                | ToClientV6::Head(_) => {}
            }
        }
        all
    }

    /// One event of each kind, in the order of the golden file.
    fn log_events() -> Vec<LogEventV1> {
        let all = vec![
            LogEventV1 {
                time: u64::MAX,
                kind: LogKind::Opened,
                dir: Some(Dir::Out),
                proto: 6,
                remote: "2001:db8::1".parse().unwrap(),
                port: u16::MAX,
                host: "example.com".into(),
                pid: u32::MAX,
                comm: "curl".into(),
                exe: "/usr/bin/curl".into(),
                ppid: u32::MAX,
                parent: "/usr/bin/bash".into(),
                up: u64::MAX,
                down: u64::MAX,
            },
            LogEventV1 {
                time: 1_700_000_000,
                kind: LogKind::Closed,
                dir: Some(Dir::In),
                proto: 17,
                remote: "192.0.2.1".parse().unwrap(),
                port: 53,
                host: String::new().into(),
                pid: 0,
                comm: String::new().into(),
                exe: String::new().into(),
                ppid: 0,
                parent: String::new().into(),
                up: 120,
                down: 4096,
            },
            LogEventV1 {
                time: 1_700_000_001,
                kind: LogKind::Denied,
                dir: None,
                proto: 0,
                remote: "198.51.100.7".parse().unwrap(),
                port: 25,
                host: "mail.example".into(),
                pid: 7,
                comm: "container:web/nginx".into(),
                exe: "/usr/sbin/nginx".into(),
                ppid: 1,
                parent: "/usr/lib/systemd/systemd".into(),
                up: 0,
                down: 0,
            },
        ];
        for e in &all {
            match e.kind {
                LogKind::Opened | LogKind::Closed | LogKind::Denied => {}
            }
        }
        all
    }

    fn usages() -> Vec<UsageV1> {
        let count = |name: &str, up, down| UsageCount {
            name: name.into(),
            up,
            down,
        };
        vec![
            UsageV1 {
                today: "2026-12-26".into(),
                days: vec![
                    UsageDay {
                        day: "2026-12-25".into(),
                        programs: vec![count("/usr/bin/curl", u64::MAX, u64::MAX)],
                        dests: vec![count("example.com", 1, 2)],
                    },
                    UsageDay {
                        day: "2026-12-26".into(),
                        programs: vec![
                            count("(other programs)", 3, 4),
                            count("container:web/nginx", 600, 40),
                        ],
                        dests: vec![count("192.0.2.1", 5, 6)],
                    },
                ],
            },
            UsageV1 {
                today: "2026-12-27".into(),
                days: vec![],
            },
        ]
    }

    #[test]
    fn every_local_version_has_a_file() {
        every_version_has_a_file::<Json>(HelloV1::TYPE, HelloV1::VERSION).unwrap();
        every_version_has_a_file::<Json>(RequestV8::TYPE, RequestV8::VERSION).unwrap();
        every_version_has_a_file::<Json>(SnapshotV6::TYPE, SnapshotV6::VERSION).unwrap();
        every_version_has_a_file::<Json>(ToClientV10::TYPE, ToClientV10::VERSION).unwrap();
        every_version_has_a_file::<Json>(VerifiedHeadV1::TYPE, VerifiedHeadV1::VERSION).unwrap();
        every_version_has_a_file::<Json>(LogEventV1::TYPE, LogEventV1::VERSION).unwrap();
        every_version_has_a_file::<Json>(UsageV1::TYPE, UsageV1::VERSION).unwrap();
    }

    #[test]
    fn local_files_decode() {
        decodes::<Json, HelloV1, _>(&hellos()).unwrap();
        decodes_or_refused::<Json, RequestV1, _>(&upcast_requests(requests_v1())).unwrap();
        decodes_or_refused::<Json, RequestV2, _>(&upcast_requests(requests_v2())).unwrap();
        let v3: Vec<RequestV4> = requests_v3()
            .into_iter()
            .map(|r| r.upcast().unwrap())
            .collect();
        decodes_or_refused::<Json, RequestV3, _>(&up_results(upcast_v4(v3))).unwrap();
        decodes_or_refused::<Json, RequestV4, _>(&up_results(upcast_v4(requests_v4()))).unwrap();
        decodes::<Json, RequestV5, _>(&up_requests(requests_v5())).unwrap();
        decodes::<Json, RequestV6, _>(&up_req_v7(up_v6(requests_v6()))).unwrap();
        decodes::<Json, RequestV7, _>(&up_req_v7(requests_v7())).unwrap();
        decodes::<Json, RequestV8, _>(&requests()).unwrap();
        let old = |s: Vec<SnapshotV2>| {
            s.into_iter()
                .map(|s| v5(without_fleet(with_boot(s, 0))))
                .collect::<Vec<_>>()
        };
        decodes::<Json, SnapshotV1, _>(&up_snapshots(old(snapshots_v1()))).unwrap();
        decodes::<Json, SnapshotV2, _>(&up_snapshots(old(snapshots_v2()))).unwrap();
        let v3: Vec<SnapshotV5> = snapshots_v3()
            .into_iter()
            .map(|s| v5(without_fleet(s)))
            .collect();
        decodes::<Json, SnapshotV3, _>(&up_snapshots(v3.clone())).unwrap();
        let v4: Vec<SnapshotV5> = snapshots_v4().into_iter().map(v5).collect();
        decodes::<Json, SnapshotV4, _>(&up_snapshots(v4.clone())).unwrap();
        decodes::<Json, SnapshotV5, _>(&up_snapshots(snapshots_v5())).unwrap();
        decodes::<Json, SnapshotV6, _>(&snapshots()).unwrap();
        let old_clients = |s: SnapshotV5| up_clients(to_clients_with(s));
        decodes::<Json, ToClientV1, _>(&old_clients(old(snapshots_v1()).remove(0))).unwrap();
        decodes::<Json, ToClientV2, _>(&old_clients(old(snapshots_v2()).remove(0))).unwrap();
        decodes::<Json, ToClientV3, _>(&old_clients(v3[0].clone())).unwrap();
        decodes::<Json, ToClientV4, _>(&old_clients(v4[0].clone())).unwrap();
        decodes::<Json, ToClientV5, _>(&up_clients(with_heads(v4[0].clone()))).unwrap();
        decodes::<Json, ToClientV6, _>(&up_clients(to_clients_v6())).unwrap();
        decodes::<Json, ToClientV7, _>(&up_v7(to_clients_v7())).unwrap();
        decodes::<Json, ToClientV8, _>(&up_v8(to_clients_v8())).unwrap();
        decodes::<Json, ToClientV9, _>(&up_v9(to_clients_v9())).unwrap();
        decodes::<Json, ToClientV10, _>(&to_clients()).unwrap();
        decodes::<Json, VerifiedHeadV1, _>(&verified_heads()).unwrap();
        decodes::<Json, LogEventV1, _>(&log_events()).unwrap();
        decodes::<Json, UsageV1, _>(&usages()).unwrap();
    }

    #[test]
    fn local_types_encode_to_their_files() {
        encodes::<Json, _>(&hellos()).unwrap();
        encodes::<Json, _>(&requests()).unwrap();
        encodes::<Json, _>(&snapshots()).unwrap();
        encodes::<Json, _>(&to_clients()).unwrap();
        encodes::<Json, _>(&log_events()).unwrap();
        encodes::<Json, _>(&usages()).unwrap();
        encodes::<Json, _>(&verified_heads()).unwrap();
    }

    /// Design "Untrusted data", layer 1: every string a wire struct
    /// carries is a `RawStr`. The samples set every field.
    #[test]
    fn every_wire_string_is_raw() {
        let mut found = crate::probe::plain_strings(&to_clients());
        found.extend(crate::probe::plain_strings(&requests()));
        found.extend(crate::probe::plain_strings(&log_events()));
        found.extend(crate::probe::plain_strings(&usages()));
        assert!(found.is_empty(), "plain strings: {found:?}");
    }

    #[test]
    fn a_hello_without_light_is_a_full_client() {
        let line: ToDaemonV3 = serde_json::from_str(r#"{"Hello":{"version":14}}"#).unwrap();
        assert_eq!(
            line,
            ToDaemonV3::Hello(HelloV1 {
                version: 14,
                light: false
            })
        );
    }

    #[test]
    fn lines_wrap_hello_and_request() {
        let hello = ToDaemonV3::Hello(hellos().remove(0));
        assert_eq!(
            serde_json::to_string(&hello).unwrap(),
            r#"{"Hello":{"version":14,"light":false}}"#
        );
        let save = ToDaemonV3::Request(RequestV3::SaveRules);
        assert_eq!(
            serde_json::to_string(&save).unwrap(),
            r#"{"Request":"SaveRules"}"#
        );
    }

    #[test]
    fn a_hello_with_unknown_fields_still_gives_the_version() {
        let line = r#"{"Hello":{"version":15,"light":false,"host":"x"}}"#;
        let msg: ToDaemonV3 = serde_json::from_str(line).unwrap();
        assert_eq!(
            msg,
            ToDaemonV3::Hello(HelloV1 {
                version: 15,
                light: false
            })
        );
    }

    #[test]
    fn unknown_fields_are_refused() {
        for line in [
            r#"{"Request":{"SetRuleTimer":{"id":1,"hash":"0000000000000000000000000000000000000000000000000000000000000000","secs":null,"x":1}}}"#,
            r#"{"Request":{"RemoveRule":{"id":1,"hash":"0000000000000000000000000000000000000000000000000000000000000000","x":1}}}"#,
            r#"{"Request":{"Answer":{"question":{"boot":1,"n":3},"exe":"/a","dest":{"remote":"192.0.2.1","port":443,"proto":6,"x":1},"scope":"Port","answer":{"Once":{"allow":true}}}}}"#,
            r#"{"Request":{"Answer":{"question":{"boot":1,"n":3},"exe":"/a","dest":{"remote":"192.0.2.1","port":443,"proto":6},"scope":"Port","answer":{"Once":{"allow":true,"x":1}}}}}"#,
            r#"{"Request":{"Answer":{"question":{"boot":1,"n":3,"x":1},"exe":"/a","dest":{"remote":"192.0.2.1","port":443,"proto":6},"scope":"Port","answer":{"Once":{"allow":true}}}}}"#,
            r#"{"Request":{"StartCapture":{"Interface":{"index":2,"name":"eth0","x":1}}}}"#,
            r#"{"Request":{"AddRules":{"action":"Deny","rules":[[{"dir":"Out","x":1},"c"]],"time":"Hour","place":"Top"}}}"#,
        ] {
            assert!(
                serde_json::from_str::<ToDaemonV3>(line).is_err(),
                "accepted {line}"
            );
        }
    }

    #[test]
    fn a_daemon_hello_with_unknown_fields_still_gives_the_version() {
        for line in [
            r#"{"Hello":{"version":16,"interval_ms":500,"warnings":[],"host":"x"}}"#,
            r#"{"Hello":{"version":16}}"#,
        ] {
            let msg: ToClientV3 = serde_json::from_str(line).unwrap();
            assert!(
                matches!(msg, ToClientV3::Hello(h) if h.version == 16),
                "{line}"
            );
        }
    }

    #[test]
    fn other_daemon_lines_refuse_unknown_fields() {
        for line in [
            r#"{"Reply":{"req":"SaveRules","msg":"ok","x":1}}"#,
            r#"{"Listener":{"proto":6,"addr":"192.0.2.1:80","pid":1,"comm":"a","exe":"b","x":1}}"#,
            r#"{"Dns":[{"time":1,"program":"a","pid":null,"server":"192.0.2.1","name":"n","qtype":"A","rcode":"ok","answers":[],"blocked":false,"x":1}]}"#,
            r#"{"Packets":[{"time":{"secs_since_epoch":1,"nanos_since_epoch":0},"ifindex":1,"egress":true,"orig_len":1,"data":"AA==","x":1}]}"#,
            r#"{"Log":[{"time":1,"kind":"Opened","dir":null,"proto":6,"remote":"192.0.2.1","port":1,"host":"","pid":0,"comm":"","exe":"","ppid":0,"parent":"","up":0,"down":0,"x":1}]}"#,
            r#"{"Usage":{"today":"2026-12-26","days":[],"x":1}}"#,
            r#"{"Usage":{"today":"2026-12-26","days":[{"day":"2026-12-26","programs":[],"dests":[],"x":1}]}}"#,
            r#"{"Usage":{"today":"2026-12-26","days":[{"day":"2026-12-26","programs":[{"name":"a","up":1,"down":2,"x":1}],"dests":[]}]}}"#,
        ] {
            assert!(
                serde_json::from_str::<ToClientV3>(line).is_err(),
                "accepted {line}"
            );
        }
    }

    #[test]
    fn a_version_1_rule_becomes_local_without_a_user() {
        let line =
            std::fs::read_to_string(crate::golden::path::<Json>(SnapshotV1::TYPE, 1)).unwrap();
        let old: SnapshotV1 = serde_json::from_str(line.lines().next().unwrap()).unwrap();
        let rules = old.to_current().unwrap().rules.rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].origin,
            Origin::Local {
                user: RawStr::default()
            }
        );
    }

    #[test]
    fn a_version_1_add_rules_comes_from_local() {
        let v1 = r#"{"AddRules":{"action":"Allow","rules":[],"time":"Always","place":"Bottom"}}"#;
        let old: RequestV1 = serde_json::from_str(v1).unwrap();
        assert!(matches!(
            old.to_current(),
            Ok(RequestV8::AddRules {
                place: Place::Bottom,
                source: RuleSource::Local,
                ..
            })
        ));
        assert!(
            serde_json::from_str::<RequestV2>(v1).is_err(),
            "version 2 needs the source"
        );
        let v2 = r#"{"AddRules":{"action":"Allow","rules":[],"time":"Always","place":"Top","source":"Learn"}}"#;
        assert!(serde_json::from_str::<RequestV2>(v2).is_ok());
        assert!(
            serde_json::from_str::<RequestV1>(v2).is_err(),
            "version 1 has no source"
        );
        assert!(serde_json::from_str::<RequestV2>(&v2.replace("Learn", "Import")).is_err());
    }

    #[test]
    fn origins_refuse_unknown_fields_and_variants() {
        for (line, ok) in [
            (r#"{"Local":{"user":"j"}}"#, true),
            (r#""File""#, true),
            (r#"{"Controller":{"name":"hq"}}"#, true),
            (r#"{"Local":{"user":"j","x":1}}"#, false),
            (r#"{"Local":{}}"#, false),
            (r#""Local""#, false),
            (r#""Remote""#, false),
            (r#"{"Auto":{"reason":"timer"}}"#, false),
        ] {
            assert_eq!(serde_json::from_str::<Origin>(line).is_ok(), ok, "{line}");
        }
        let rule = |origin: &str| {
            format!(
                r#"{{"id":1,"action":"Deny","m":{{"net":null,"proto":null,"ports":null,"exe":null,"dir":null}},"comment":"","hits":0,"hits_base":0,"temporary":false,"until":null{origin}}}"#
            )
        };
        assert!(serde_json::from_str::<Rule>(&rule(r#","origin":"File""#)).is_ok());
        assert!(
            serde_json::from_str::<Rule>(&rule("")).is_err(),
            "origin is required in version 2"
        );
        assert!(serde_json::from_str::<RuleV1>(&rule("")).is_ok());
        assert!(
            serde_json::from_str::<RuleV1>(&rule(r#","origin":"File""#)).is_err(),
            "version 1 has no origin"
        );
    }

    #[test]
    fn log_and_usage_lines_refuse_wrong_values() {
        for line in [
            r#"{"Log":[{"time":1,"kind":"Moved","dir":null,"proto":6,"remote":"192.0.2.1","port":1,"host":"","pid":0,"comm":"","exe":"","ppid":0,"parent":"","up":0,"down":0}]}"#,
            r#"{"Log":[{"time":1,"kind":"Opened","dir":null,"proto":6,"remote":"192.0.2.1","port":1,"host":"","pid":0,"comm":"","exe":"","ppid":0,"parent":""}]}"#,
            r#"{"Log":[{"time":-1,"kind":"Opened","dir":null,"proto":6,"remote":"192.0.2.1","port":1,"host":"","pid":0,"comm":"","exe":"","ppid":0,"parent":"","up":0,"down":0}]}"#,
            r#"{"Log":[{"time":1,"kind":"Opened","dir":null,"proto":256,"remote":"192.0.2.1","port":1,"host":"","pid":0,"comm":"","exe":"","ppid":0,"parent":"","up":0,"down":0}]}"#,
            r#"{"Usage":{"days":[]}}"#,
            r#"{"Usage":{"today":"2026-12-26","days":[{"day":"2026-12-26","programs":[{"name":"a","up":-1,"down":2}],"dests":[]}]}}"#,
        ] {
            assert!(
                serde_json::from_str::<ToClientV3>(line).is_err(),
                "accepted {line}"
            );
        }
    }

    /// Design 1b: an answer or a rule change without its binding is
    /// refused when an old line is upcast. Other old requests still work.
    #[test]
    fn old_answers_and_rule_changes_are_refused() {
        let v1 = [
            (r#"{"RemoveRule":1}"#, Some(UNBOUND_REMOVE)),
            (
                r#"{"SetRuleTimer":{"id":1,"secs":60}}"#,
                Some(UNBOUND_TIMER),
            ),
            (
                r#"{"Answer":{"question":3,"dest":{"remote":"192.0.2.1","port":443,"proto":6},"scope":"Port","answer":{"Once":{"allow":true}}}}"#,
                Some(UNBOUND_ANSWER),
            ),
            (r#""SaveRules""#, None),
            (r#"{"RemoveHost":2}"#, None),
        ];
        for (line, refused) in v1 {
            let old: RequestV1 = serde_json::from_str(line).unwrap();
            assert_eq!(old.to_current().err(), refused.map(Refused), "v1 {line}");
            let old: RequestV2 = serde_json::from_str(line).unwrap();
            assert_eq!(old.to_current().err(), refused.map(Refused), "v2 {line}");
            if refused.is_some() {
                assert!(
                    serde_json::from_str::<RequestV3>(line).is_err(),
                    "version 3 does not read {line}"
                );
            }
        }
        // A reply to an old answer is refused with it.
        let reply = format!(r#"{{"Reply":{{"req":{},"msg":"m"}}}}"#, v1[2].0);
        let old: ToClientV2 = serde_json::from_str(&reply).unwrap();
        assert_eq!(old.to_current().err(), Some(Refused(UNBOUND_ANSWER)));
    }

    /// Version 4 named a process capture only by its pid, a stop no
    /// capture, and an exe by its `shown()` form, which `sockowld` mapped
    /// back. Each such request is refused, not guessed; an exe without `?`
    /// is its exact path and stays.
    #[test]
    fn old_captures_and_shown_exes_are_refused() {
        let v4 = [
            (
                r#"{"StartCapture":{"Process":{"pid":7,"comm":"curl"}}}"#,
                Err(UNBOUND_PROCESS_CAPTURE),
            ),
            (r#""StopCapture""#, Err(UNBOUND_STOP)),
            (
                r#"{"ToggleBlock":{"Exe":"/usr/bin/cu?rl"}}"#,
                Err(SHOWN_EXE),
            ),
            (r#"{"ToggleBlock":{"Quic":"/tmp/\ufffd"}}"#, Err(SHOWN_EXE)),
            (r#"{"ToggleBlock":{"Exe":[47,116,255]}}"#, Err(SHOWN_EXE)),
            (
                r#"{"SetLimit":{"exe":"/a?b","up_mb":1.0,"down_mb":1.0}}"#,
                Err(SHOWN_EXE),
            ),
            (
                r#"{"AddRules":{"action":"Allow","rules":[[{"net":null,"proto":null,"ports":null,"exe":"/usr/bin/curl","dir":null},""],[{"net":null,"proto":null,"ports":null,"exe":"/x?","dir":null},""]],"time":"Always","place":"Top","source":"Local"}}"#,
                Err(SHOWN_EXE),
            ),
            (
                r#"{"ToggleBlock":{"Exe":"/usr/bin/curl"}}"#,
                Ok(RequestV8::ToggleBlock(BlockTarget::Exe(
                    "/usr/bin/curl".into(),
                ))),
            ),
            (
                r#"{"StartCapture":{"Interface":{"index":2,"name":"eth0"}}}"#,
                Ok(RequestV8::StartCapture {
                    target: Target::Interface {
                        index: 2,
                        name: "eth0".into(),
                    },
                    replace: None,
                }),
            ),
        ];
        for (line, want) in v4 {
            let old: RequestV4 = serde_json::from_str(line).unwrap();
            assert_eq!(old.to_current(), want.clone().map_err(Refused), "v4 {line}");
            let old: RequestV2 = serde_json::from_str(line).unwrap();
            assert_eq!(
                old.to_current().is_ok(),
                want.is_ok(),
                "v2 {line} is refused the same way"
            );
        }
        // A reply to an old stop is refused with it.
        let old: ToClientV5 =
            serde_json::from_str(r#"{"Reply":{"req":"StopCapture","msg":""}}"#).unwrap();
        assert_eq!(old.to_current().err(), Some(Refused(UNBOUND_STOP)));
        // Version 5 reads neither old form.
        for line in [
            r#""StopCapture""#,
            r#"{"StartCapture":{"Process":{"pid":7,"comm":"curl"}}}"#,
        ] {
            assert!(serde_json::from_str::<RequestV5>(line).is_err(), "{line}");
        }
    }

    /// The fleet carries snapshots of version 4: the exe paths and the
    /// exe of a process capture stay on the host, the rest is the same.
    #[test]
    fn a_fleet_snapshot_has_no_exe_paths() {
        let now = snapshots_v5().remove(0);
        assert!(!now.exe_paths.is_empty());
        let fleet = SnapshotV4::from(now.clone());
        assert_eq!(fleet, snapshots_v4().remove(0));
        let back = v5(fleet);
        assert!(back.exe_paths.is_empty());
        assert!(matches!(
            back.capture,
            Some(CaptureInfo { target: Target::Process { ref exe, .. }, .. }) if exe.is_empty()
        ));
        assert_eq!(
            SnapshotV5 {
                exe_paths: now.exe_paths.clone(),
                capture: now.capture.clone(),
                ..back
            },
            now
        );
    }

    /// The fleet snapshot of a snapshot with the host ledger: the ledger
    /// and the exe paths stay on the host.
    #[test]
    fn a_fleet_snapshot_has_no_ledger() {
        let now = snapshots().remove(0);
        assert!(now.ledger.is_some() && !now.exe_paths.is_empty());
        assert_eq!(SnapshotV4::from(now), snapshots_v4().remove(0));
    }

    #[test]
    fn an_old_question_gets_boot_nonce_zero() {
        let line =
            std::fs::read_to_string(crate::golden::path::<Json>(SnapshotV2::TYPE, 2)).unwrap();
        let old: SnapshotV2 = serde_json::from_str(line.lines().next().unwrap()).unwrap();
        let q = &old.to_current().unwrap().questions[0];
        assert_eq!(
            q.id,
            AskId {
                boot: 0,
                n: u64::MAX
            }
        );
    }

    /// A hash goes as lowercase hex in JSON, and only so.
    #[test]
    fn rule_hashes_are_hex_on_the_socket() {
        let r = RequestV3::RemoveRule {
            id: 1,
            hash: Hash([0xab; 32]),
        };
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(
            json,
            format!(
                r#"{{"RemoveRule":{{"id":1,"hash":"{}"}}}}"#,
                "ab".repeat(32)
            )
        );
        assert_eq!(serde_json::from_str::<RequestV3>(&json).unwrap(), r);
        for bad in [
            "AB".repeat(32),
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
        ] {
            let line = format!(r#"{{"RemoveRule":{{"id":1,"hash":"{bad}"}}}}"#);
            assert!(serde_json::from_str::<RequestV3>(&line).is_err(), "{line}");
        }
    }

    /// The rules of the hash samples: one of each origin, and one that
    /// sets nothing.
    fn hash_rules() -> Vec<Rule> {
        let mut all = snapshots().remove(0).rules.rules;
        all.push(Rule {
            id: 0,
            action: Action::Allow,
            m: Match {
                net: None,
                proto: None,
                ports: None,
                exe: None,
                dir: None,
            },
            comment: RawStr::default(),
            hits: 0,
            hits_base: 0,
            temporary: false,
            until: None,
            origin: Origin::File,
        });
        all
    }

    /// The hashed encoding and the hashes are known answers: a change of
    /// either breaks every UI of an older build.
    #[test]
    fn rule_hashes_are_known_answers() {
        let rules = hash_rules();
        let bodies: Vec<RuleHashV1> = rules.iter().map(RuleHashV1::from).collect();
        encodes::<Cbor, _>(&bodies).unwrap();
        every_version_has_a_file::<Cbor>(RuleHashV1::TYPE, RuleHashV1::VERSION).unwrap();
        decodes::<Cbor, RuleHashV1, _>(&bodies).unwrap();
        let mut lines = String::new();
        for r in &rules {
            lines += &format!("{}\n", rule_hash(r).unwrap());
        }
        fixed_file(RuleHashV1::TYPE, "v1.blake3", lines.as_bytes()).unwrap();
    }

    /// Every field but the hit counters changes the hash.
    #[test]
    fn the_rule_hash_covers_every_field_but_the_hits() {
        let base = hash_rules().remove(0);
        let h = rule_hash(&base).unwrap();
        let other = |f: &dyn Fn(&mut Rule)| {
            let mut r = base.clone();
            f(&mut r);
            rule_hash(&r).unwrap()
        };
        let changes: [&dyn Fn(&mut Rule); 13] = [
            &|r| r.id -= 1,
            &|r| r.action = Action::Allow,
            &|r| r.m.net = Some(("192.0.2.2".parse().unwrap(), 32)),
            &|r| r.m.net = None,
            &|r| r.m.proto = Some(17),
            &|r| r.m.ports = Some((1, 2)),
            &|r| r.m.exe = Some("/usr/bin/wget".into()),
            &|r| r.m.dir = Some(Dir::In),
            &|r| r.comment = "other".into(),
            &|r| r.temporary = false,
            &|r| r.until = None,
            &|r| {
                r.origin = Origin::Ask {
                    user: RawStr::default(),
                }
            },
            &|r| {
                r.origin = Origin::Local {
                    user: "alice".into(),
                }
            },
        ];
        let mut seen = vec![h];
        for (i, f) in changes.iter().enumerate() {
            let changed = other(*f);
            assert!(!seen.contains(&changed), "change {i} gives a known hash");
            seen.push(changed);
        }
        assert_eq!(other(&|r| r.hits = 0), h, "hits change with traffic");
        assert_eq!(other(&|r| r.hits_base = 0), h);
    }

    #[test]
    fn bytes_are_strict_base64() {
        for (raw, text) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (&[0xfb, 0xff, 0xbf], "+/+/"),
        ] {
            let json = serde_json::to_string(&Bytes(raw.to_vec())).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            assert_eq!(serde_json::from_str::<Bytes>(&json).unwrap().0, raw);
        }
        for bad in [
            "\"Zg=\"",
            "\"Zh==\"",
            "\"Zg==Zg==\"",
            "\"Z===\"",
            "\"Zm9v!\"",
            "\"Zm=v\"",
        ] {
            assert!(serde_json::from_str::<Bytes>(bad).is_err(), "{bad}");
        }
    }

    /// The fleet requests on the socket, and the largest manifest fits in
    /// the line the relay may send.
    #[test]
    fn fleet_requests_on_the_socket() {
        let deliver = ToDaemonV4::Request(RequestV4::DeliverManifest(Bytes(vec![1, 2, 3])));
        assert_eq!(
            serde_json::to_string(&deliver).unwrap(),
            r#"{"Request":{"DeliverManifest":"AQID"}}"#
        );
        let read = ToDaemonV4::Request(RequestV4::ReadVerifiedHead);
        assert_eq!(
            serde_json::to_string(&read).unwrap(),
            r#"{"Request":"ReadVerifiedHead"}"#
        );
        for line in [
            r#"{"Request":{"DeliverManifest":[1,2,3]}}"#,
            r#"{"Request":{"DeliverManifest":"AQI"}}"#,
            r#"{"Request":{"ReadVerifiedHead":{"host":"x"}}}"#,
        ] {
            assert!(
                serde_json::from_str::<ToDaemonV4>(line).is_err(),
                "accepted {line}"
            );
        }
        assert!(
            serde_json::from_str::<ToDaemonV3>(r#"{"Request":"ReadVerifiedHead"}"#).is_err(),
            "version 3 has no fleet requests"
        );
        let big = ToDaemonV4::Request(RequestV4::DeliverManifest(Bytes(vec![
            0xff;
            crate::limits::MAX_MANIFEST
        ])));
        let len = serde_json::to_string(&big).unwrap().len() + 1;
        assert!(len <= crate::limits::MAX_RELAY_LINE, "{len}");
        let head = r#"{"fleet":"0000000000000000000000000000000000000000000000000000000000000000","head":"0000000000000000000000000000000000000000000000000000000000000000","rev":0,"hub_noise":"AA==","hub_addrs":[],"port":1,"x":1}"#;
        assert!(serde_json::from_str::<VerifiedHeadV1>(head).is_err());
    }
}
