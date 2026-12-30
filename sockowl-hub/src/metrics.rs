//! The fleet metrics (design "Fleet metrics") and the admin socket.
//!
//! The admin socket is a unix socket of mode 0600 (default
//! [`DEFAULT_ADMIN_SOCKET`]). Only root and the hub's own user may use it
//! (checked with `SO_PEERCRED`). Each connection sends one JSON line and
//! gets one JSON line back:
//!
//! - `{"Status":{}}`: `{"Status": <StatusV1>}`, the metrics per member and
//!   in total, and the active problems. `sockowl fleet status` prints it.
//! - `{"ResetTimestamp":{"member":"NAME"}}`: forgets the stored TAI64N of
//!   one member (for a member whose clock was far ahead, or whose stored
//!   value is damaged); `{"Done":{}}`.
//!
//! An error is `{"Error":{"message":"..."}}`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sessions::Hub;

/// The admin socket of the hub.
pub const DEFAULT_ADMIN_SOCKET: &str = "/run/sockowl-hub/admin.sock";

/// Longest request line.
pub const MAX_ADMIN_LINE: usize = 4096;

/// Longest time an admin client may take for its request and its answer.
const ADMIN_TIMEOUT: Duration = Duration::from_secs(5);

/// The metrics of one member.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MemberStatus {
    pub name: String,
    /// `host` or `user`.
    pub kind: String,
    /// `active`, or `suspended` (no access until a version resumes it).
    #[serde(default)]
    pub membership: String,
    /// Sessions open now.
    pub sessions: u64,
    /// Sessions since the start of the hub.
    pub sessions_total: u64,
    /// Handshakes accepted.
    pub handshakes: u64,
    /// Handshakes refused after the key was known (replay, damaged
    /// timestamp, store error).
    pub refused: u64,
    /// Own sessions closed because a newer one of the same key came. Many
    /// of them: the key is probably used on two machines.
    pub evictions: u64,
    /// Sessions closed because of a bad message.
    pub bad_messages: u64,
    /// Snapshot updates applied, and the full ones among them.
    pub updates: u64,
    pub full: u64,
    /// Receive time minus the age of the last update, in milliseconds.
    pub update_lag_ms: Option<u64>,
    pub log_events: u64,
    pub alerts: u64,
    pub listeners: u64,
    /// Messages the hub did not take: proposals, signatures and
    /// attestations (phase 1b), usage, and writes, answers, state
    /// statements and beacons that failed their checks or limits.
    pub dropped: u64,
    /// Bytes per second from this member, on the stream.
    pub bytes_per_second: u64,
    pub bytes: u64,
    /// The member's manifest head against the hub's: `current`,
    /// `behind`, `ahead`, `other` or `none`; None before a hello. From the
    /// hello, then from each state statement.
    pub head: Option<String>,
    /// Seconds since the last head beacon: of a controller, since the hub
    /// took one; of a host, since the hub passed one to it.
    pub last_beacon_s: Option<u64>,
    /// Seconds since a host's head is behind the hub's; None when it is
    /// current or not known.
    #[serde(default)]
    pub head_lag_s: Option<u64>,
}

/// The metrics of the whole hub.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TotalStatus {
    pub sessions_open: u64,
    pub sessions_total: u64,
    pub hellos: u64,
    pub handshakes: u64,
    /// Refused handshakes by reason.
    pub refused: BTreeMap<String, u64>,
    /// Message 1 refused by the rate limit per source, and by the global
    /// budget.
    pub rate_refused: u64,
    pub busy_refused: u64,
    /// Connections before the end of the handshake now, and those closed
    /// at once because a cap on them was full.
    pub pending: u64,
    pub pending_refused: u64,
    pub updates: u64,
    pub full: u64,
    pub log_events: u64,
    pub dropped: u64,
    pub bad_messages: u64,
    /// Open proposals and the age of the oldest (empty in phase 1).
    pub proposals_pending: u64,
    pub oldest_proposal_s: Option<u64>,
    /// Bytes of the store on disk.
    pub store_bytes: u64,
}

/// One active problem, as `sockowl fleet status` shows it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProblemStatus {
    pub kind: String,
    pub severity: String,
    pub subject: Option<String>,
    pub age_s: u64,
    /// Shown with control characters escaped.
    pub detail: String,
}

/// The answer to `Status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StatusV1 {
    /// The fleet fingerprint.
    pub fleet: String,
    pub uptime_s: u64,
    pub total: TotalStatus,
    pub members: Vec<MemberStatus>,
    pub problems: Vec<ProblemStatus>,
    /// Why the last sessions ended, newest last.
    pub closed: Vec<String>,
}

/// A request on the admin socket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum AdminRequest {
    Status {},
    ResetTimestamp { member: String },
}

/// An answer on the admin socket.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AdminReply {
    Status(Box<StatusV1>),
    Done {},
    Error { message: String },
}

/// Bytes per second over windows of about one second.
#[derive(Debug, Clone)]
pub struct Rate {
    start: Instant,
    bytes: u64,
    last: u64,
}

impl Rate {
    pub fn new(now: Instant) -> Rate {
        Rate {
            start: now,
            bytes: 0,
            last: 0,
        }
    }

    pub fn add(&mut self, n: u64, now: Instant) {
        self.roll(now);
        self.bytes = self.bytes.saturating_add(n);
    }

    fn roll(&mut self, now: Instant) {
        let ms = now.saturating_duration_since(self.start).as_millis();
        if ms >= 1000 {
            let ms = u64::try_from(ms).unwrap_or(u64::MAX);
            self.last = self.bytes.saturating_mul(1000) / ms;
            self.bytes = 0;
            self.start = now;
        }
    }

    /// The rate of the last full window; 0 after a window without bytes.
    pub fn per_second(&mut self, now: Instant) -> u64 {
        self.roll(now);
        self.last
    }
}

/// Serves the admin socket: one connection at a time, each with a short
/// timeout, so a slow client cannot hold more than one thread.
pub fn serve_admin(hub: Arc<Hub>, listener: UnixListener) {
    for c in listener.incoming() {
        let Ok(c) = c else { continue };
        let reply = match allowed(&c) {
            Ok(()) => answer(&hub, &c),
            Err(e) => AdminReply::Error { message: e },
        };
        let _ = write_reply(&c, &reply);
    }
}

fn allowed(c: &UnixStream) -> Result<(), String> {
    let cred = rustix::net::sockopt::socket_peercred(c).map_err(|e| format!("peer: {e}"))?;
    let uid = cred.uid.as_raw();
    let own = rustix::process::geteuid().as_raw();
    if uid == 0 || uid == own {
        Ok(())
    } else {
        Err(format!("uid {uid} may not use the admin socket"))
    }
}

fn answer(hub: &Hub, c: &UnixStream) -> AdminReply {
    let _ = c.set_read_timeout(Some(ADMIN_TIMEOUT));
    let _ = c.set_write_timeout(Some(ADMIN_TIMEOUT));
    let mut line = String::new();
    let read = BufReader::new(c.take(MAX_ADMIN_LINE as u64 + 1)).read_line(&mut line);
    if let Err(e) = read {
        return AdminReply::Error {
            message: format!("read: {e}"),
        };
    }
    if line.len() > MAX_ADMIN_LINE {
        return AdminReply::Error {
            message: "request too long".into(),
        };
    }
    match serde_json::from_str::<AdminRequest>(line.trim()) {
        Ok(AdminRequest::Status {}) => AdminReply::Status(Box::new(hub.status(Instant::now()))),
        Ok(AdminRequest::ResetTimestamp { member }) => match hub.reset_timestamp(&member) {
            Ok(()) => AdminReply::Done {},
            Err(message) => AdminReply::Error { message },
        },
        Err(e) => AdminReply::Error {
            message: format!("bad request: {e}"),
        },
    }
}

fn write_reply(mut c: &UnixStream, r: &AdminReply) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(r).map_err(std::io::Error::other)?;
    line.push(b'\n');
    c.write_all(&line)
}

/// Sends one request to the admin socket at `path` and reads the answer.
pub fn ask(path: &std::path::Path, req: &AdminRequest) -> Result<AdminReply, String> {
    let mut s = UnixStream::connect(path).map_err(|e| format!("{}: {e}", path.display()))?;
    s.set_read_timeout(Some(ADMIN_TIMEOUT))
        .and_then(|()| s.set_write_timeout(Some(ADMIN_TIMEOUT)))
        .map_err(|e| e.to_string())?;
    let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    line.push(b'\n');
    s.write_all(&line).map_err(|e| e.to_string())?;
    let mut answer = String::new();
    BufReader::new(s.take(64 * 1024 * 1024))
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&answer).map_err(|e| format!("bad answer: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_replies_are_json_lines() {
        let r: AdminRequest = serde_json::from_str(r#"{"Status":{}}"#).unwrap();
        assert_eq!(r, AdminRequest::Status {});
        let r: AdminRequest =
            serde_json::from_str(r#"{"ResetTimestamp":{"member":"web1"}}"#).unwrap();
        assert_eq!(
            r,
            AdminRequest::ResetTimestamp {
                member: "web1".into()
            }
        );
        assert!(serde_json::from_str::<AdminRequest>(r#"{"Status":{"x":1}}"#).is_err());
        let s = serde_json::to_string(&AdminReply::Done {}).unwrap();
        assert_eq!(s, r#"{"Done":{}}"#);
    }

    #[test]
    fn the_rate_is_per_window() {
        let t0 = Instant::now();
        let mut r = Rate::new(t0);
        r.add(500, t0);
        r.add(500, t0 + Duration::from_millis(500));
        assert_eq!(r.per_second(t0 + Duration::from_millis(900)), 0);
        assert_eq!(r.per_second(t0 + Duration::from_millis(1000)), 1000);
        assert_eq!(r.per_second(t0 + Duration::from_millis(2500)), 0);
    }
}
