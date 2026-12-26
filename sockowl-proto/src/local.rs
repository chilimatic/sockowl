//! Lines from a UI to `sockowld` on the local socket.
//!
//! Each line is one JSON object: first a [`ToDaemonV1::Hello`], then
//! [`ToDaemonV1::Request`]s. These structs are only the wire format; the
//! daemon converts them to its own types after it reads a line.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

use crate::version::Versioned;

/// One line from a UI to the daemon. The first must be `Hello`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToDaemonV1 {
    Hello(HelloV1),
    Request(RequestV1),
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

/// A change the UI asks for. Rows are named by what they are (address,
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
        pattern: String,
        comment: String,
    },
    /// Remove a host block or a host block list.
    RemoveHost(u32),
    /// Read the host block lists again.
    ReloadBlocklists,
    /// Switch to a rule profile ("default": the rules file).
    LoadProfile(String),
    SaveRules,
    /// Answer a question for one of its destinations.
    Answer {
        question: u64,
        dest: DestId,
        scope: Scope,
        answer: Answer,
    },
    StartCapture(Target),
    StopCapture,
    /// Send ARP requests to every address of the LANs now.
    ScanDevices,
    /// Send a Wake-on-LAN packet to a device, by MAC address.
    WakeDevice([u8; 6]),
    /// Check common TCP ports of a device.
    CheckPorts([u8; 6]),
    /// Sets or (both None) removes the bandwidth limit of an exe, in MB/s.
    SetLimit {
        exe: String,
        up_mb: Option<f64>,
        down_mb: Option<f64>,
    },
    /// Adds rules with their comments, on top of the table or at its end.
    AddRules {
        action: Action,
        rules: Vec<(Match, String)>,
        time: RuleTime,
        place: Place,
    },
}

impl Versioned for RequestV1 {
    const TYPE: &'static str = "sockowl/local/request";
    const VERSION: u16 = 1;
}
crate::versions!(RequestV1);

/// What the UI blocks with one key: a one-field deny rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BlockTarget {
    /// Remote network: address and prefix length.
    Net(IpAddr, u8),
    /// Remote port for one protocol.
    Port(u8, u16),
    /// Every process running this binary (absolute exe path).
    Exe(String),
    /// QUIC (outbound UDP 443) of this binary.
    Quic(String),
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
    pub exe: Option<String>,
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

/// What a capture records.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Target {
    Interface { index: u32, name: String },
    Process { pid: u32, comm: String },
    Connection { key: FlowKey, label: String },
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::{Json, decodes, encodes, every_version_has_a_file};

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

    /// One request of each kind, in the order of the golden file. The
    /// first 17 are the samples of the old `wire-requests.jsonl`. The
    /// match has no wildcard arm: a new request does not compile until it
    /// has a sample here.
    fn requests() -> Vec<RequestV1> {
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
            RequestV1::ToggleBlock(BlockTarget::Net(ip, 32)),
            RequestV1::RemoveRule(1),
            RequestV1::SetRuleTimer {
                id: 1,
                secs: Some(60),
            },
            RequestV1::BlockHost {
                pattern: "*.example.com".into(),
                comment: "c".into(),
            },
            RequestV1::RemoveHost(2),
            RequestV1::ReloadBlocklists,
            RequestV1::LoadProfile("work".into()),
            RequestV1::SaveRules,
            RequestV1::Answer {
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
            RequestV1::StartCapture(Target::Interface {
                index: 2,
                name: "eth0".into(),
            }),
            RequestV1::StopCapture,
            RequestV1::ScanDevices,
            RequestV1::WakeDevice([1, 2, 3, 4, 5, 6]),
            RequestV1::CheckPorts([1, 2, 3, 4, 5, 6]),
            RequestV1::SetLimit {
                exe: "/usr/bin/curl".into(),
                up_mb: Some(1.5),
                down_mb: None,
            },
            RequestV1::AddRules {
                action: Action::Deny,
                rules: vec![(m.clone(), "c".into())],
                time: RuleTime::Hour,
                place: Place::Top,
            },
            RequestV1::AddRules {
                action: Action::Allow,
                rules: vec![(m, "c".into())],
                time: RuleTime::Always,
                place: Place::Bottom,
            },
            // The shapes the old samples did not use.
            RequestV1::ToggleBlock(BlockTarget::Port(17, u16::MAX)),
            RequestV1::ToggleBlock(BlockTarget::Exe("/usr/bin/curl".into())),
            RequestV1::ToggleBlock(BlockTarget::Quic("/usr/bin/firefox".into())),
            RequestV1::ToggleBlock(BlockTarget::Net("2001:db8::".parse().unwrap(), 128)),
            RequestV1::SetRuleTimer {
                id: u32::MAX,
                secs: None,
            },
            RequestV1::Answer {
                question: u64::MAX,
                dest: DestId {
                    remote: "2001:db8::1".parse().unwrap(),
                    port: u16::MAX,
                    proto: 17,
                },
                scope: Scope::Program,
                answer: Answer::Once { allow: false },
            },
            RequestV1::Answer {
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
            RequestV1::StartCapture(Target::Process {
                pid: u32::MAX,
                comm: "curl".into(),
            }),
            RequestV1::StartCapture(Target::Connection {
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
            RequestV1::SetLimit {
                exe: "/usr/bin/curl".into(),
                up_mb: None,
                down_mb: Some(0.25),
            },
            RequestV1::AddRules {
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
                        String::new(),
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
            },
        ];
        for r in &all {
            match r {
                RequestV1::ToggleBlock(_)
                | RequestV1::RemoveRule(_)
                | RequestV1::SetRuleTimer { .. }
                | RequestV1::BlockHost { .. }
                | RequestV1::RemoveHost(_)
                | RequestV1::ReloadBlocklists
                | RequestV1::LoadProfile(_)
                | RequestV1::SaveRules
                | RequestV1::Answer { .. }
                | RequestV1::StartCapture(_)
                | RequestV1::StopCapture
                | RequestV1::ScanDevices
                | RequestV1::WakeDevice(_)
                | RequestV1::CheckPorts(_)
                | RequestV1::SetLimit { .. }
                | RequestV1::AddRules { .. } => {}
            }
        }
        all
    }

    #[test]
    fn every_local_version_has_a_file() {
        every_version_has_a_file::<Json>(HelloV1::TYPE, HelloV1::VERSION).unwrap();
        every_version_has_a_file::<Json>(RequestV1::TYPE, RequestV1::VERSION).unwrap();
    }

    #[test]
    fn local_files_decode() {
        decodes::<Json, HelloV1, _>(&hellos()).unwrap();
        decodes::<Json, RequestV1, _>(&requests()).unwrap();
    }

    #[test]
    fn local_types_encode_to_their_files() {
        encodes::<Json, _>(&hellos()).unwrap();
        encodes::<Json, _>(&requests()).unwrap();
    }

    #[test]
    fn a_hello_without_light_is_a_full_client() {
        let line: ToDaemonV1 = serde_json::from_str(r#"{"Hello":{"version":14}}"#).unwrap();
        assert_eq!(
            line,
            ToDaemonV1::Hello(HelloV1 {
                version: 14,
                light: false
            })
        );
    }

    #[test]
    fn lines_wrap_hello_and_request() {
        let hello = ToDaemonV1::Hello(hellos().remove(0));
        assert_eq!(
            serde_json::to_string(&hello).unwrap(),
            r#"{"Hello":{"version":14,"light":false}}"#
        );
        let save = ToDaemonV1::Request(RequestV1::SaveRules);
        assert_eq!(
            serde_json::to_string(&save).unwrap(),
            r#"{"Request":"SaveRules"}"#
        );
    }

    #[test]
    fn a_hello_with_unknown_fields_still_gives_the_version() {
        let line = r#"{"Hello":{"version":15,"light":false,"host":"x"}}"#;
        let msg: ToDaemonV1 = serde_json::from_str(line).unwrap();
        assert_eq!(
            msg,
            ToDaemonV1::Hello(HelloV1 {
                version: 15,
                light: false
            })
        );
    }

    #[test]
    fn unknown_fields_are_refused() {
        for line in [
            r#"{"Request":{"SetRuleTimer":{"id":1,"secs":null,"x":1}}}"#,
            r#"{"Request":{"Answer":{"question":3,"dest":{"remote":"192.0.2.1","port":443,"proto":6,"x":1},"scope":"Port","answer":{"Once":{"allow":true}}}}}"#,
            r#"{"Request":{"Answer":{"question":3,"dest":{"remote":"192.0.2.1","port":443,"proto":6},"scope":"Port","answer":{"Once":{"allow":true,"x":1}}}}}"#,
            r#"{"Request":{"StartCapture":{"Interface":{"index":2,"name":"eth0","x":1}}}}"#,
            r#"{"Request":{"AddRules":{"action":"Deny","rules":[[{"dir":"Out","x":1},"c"]],"time":"Hour","place":"Top"}}}"#,
        ] {
            assert!(
                serde_json::from_str::<ToDaemonV1>(line).is_err(),
                "accepted {line}"
            );
        }
    }
}
