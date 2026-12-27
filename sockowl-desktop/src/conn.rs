//! Connect to `sockowld`, say hello, read lines.
//!
//! `sockowl/src/remote.rs` (`Remote::connect_as`) is the reference; this
//! module handles the same cases (see "How it fits" in
//! `docs/DESKTOP-UI.md`). It sends nothing but the hello.

use std::{
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use sockowl_proto::{
    limits::MAX_REPLY_LINE,
    local::{
        DaemonHello, VERSION,
        current::{Hello, Snapshot, ToClient, ToDaemon},
    },
};

/// Why a connection could not be made or ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Failure {
    /// The socket is missing, or nobody listens on it. Try again later.
    NotRunning(String),
    /// A connection that worked ended, or the daemon did not answer in
    /// time. Try again later.
    Lost(String),
    /// Trying again does not help: no access, other versions, a line too
    /// long, a line that does not decode. Only the user retries.
    Fatal(String),
    /// The daemon and this program speak other protocol versions. The
    /// text depends on whether this process was connected before.
    Version(String),
}

/// A connection after the handshake.
pub struct Conn {
    lines: BufReader<UnixStream>,
    buf: Vec<u8>,
}

/// Connects to `path`, sends the hello and reads the daemon's hello and
/// first snapshot, each within `timeout`.
pub fn connect(
    path: &Path,
    timeout: Duration,
) -> Result<(Conn, DaemonHello, Box<Snapshot>), Failure> {
    let stream = UnixStream::connect(path).map_err(|e| match e.kind() {
        ErrorKind::PermissionDenied => Failure::Fatal(format!(
            "connect {}: permission denied; add your user to group sockowl, then log in again",
            path.display()
        )),
        ErrorKind::ConnectionRefused => Failure::NotRunning(format!(
            "sockowld does not run (socket {} left from an earlier run); start it with: sudo systemctl start sockowld",
            path.display()
        )),
        ErrorKind::NotFound => Failure::NotRunning(format!(
            "sockowld does not run (no socket {}); start it with: sudo systemctl start sockowld",
            path.display()
        )),
        _ => Failure::NotRunning(format!("connect {}: {e}", path.display())),
    })?;
    let mut w = stream
        .try_clone()
        .map_err(|e| Failure::Lost(format!("socket: {e}")))?;
    let hello = ToDaemon::Hello(Hello {
        version: VERSION,
        light: false,
    });
    let mut line = serde_json::to_vec(&hello).unwrap_or_default();
    line.push(b'\n');
    // A daemon that refuses this client sends its `Error` and closes
    // without reading the hello, so the write can fail: read anyway.
    let sent = w.write_all(&line);
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| Failure::Lost(format!("socket: {e}")))?;
    let mut conn = Conn {
        lines: BufReader::new(stream),
        buf: Vec::new(),
    };
    let first = conn.handshake_line("no hello");
    if let (Err(e), Err(Failure::Lost(_))) = (&sent, &first) {
        return Err(Failure::Lost(format!("send to sockowld: {e}")));
    }
    let hello = match first? {
        ToClient::Hello(h) if h.version == VERSION => h,
        ToClient::Hello(h) => {
            return Err(Failure::Version(format!(
                "sockowld speaks protocol {}, this sockowl-desktop {VERSION}",
                h.version
            )));
        }
        ToClient::Error(e) => return Err(daemon_error(&e.display())),
        _ => return Err(Failure::Fatal("sockowld: no hello".into())),
    };
    let snapshot = match conn.handshake_line("no snapshot after hello")? {
        ToClient::Snapshot(s) => s,
        ToClient::Error(e) => return Err(daemon_error(&e.display())),
        _ => return Err(Failure::Fatal("sockowld: no snapshot after hello".into())),
    };
    conn.lines
        .get_ref()
        .set_read_timeout(None)
        .map_err(|e| Failure::Lost(format!("socket: {e}")))?;
    Ok((conn, hello, snapshot))
}

/// An `Error` line before or right after the hello. The daemon sends one
/// for "not allowed", "too many clients" and "protocol N not supported";
/// only the last is a version error.
fn daemon_error(text: &str) -> Failure {
    if text.starts_with("protocol ") && text.contains(" not supported") {
        Failure::Version(format!("sockowld: {text}"))
    } else {
        Failure::Fatal(format!("sockowld: {text}"))
    }
}

impl Conn {
    fn handshake_line(&mut self, what: &str) -> Result<ToClient, Failure> {
        match self.read() {
            Err(Failure::Lost(e)) if e == TIMEOUT => {
                Err(Failure::Lost("sockowld does not answer".into()))
            }
            Err(Failure::Lost(_)) => Err(Failure::Lost(format!(
                "sockowld closed the connection: {what}"
            ))),
            other => other,
        }
    }

    /// The next message. A line over [`MAX_REPLY_LINE`] or one that does
    /// not decode is fatal; the end of the stream or a read error is
    /// `Lost`.
    pub fn read(&mut self) -> Result<ToClient, Failure> {
        self.buf.clear();
        let cap = MAX_REPLY_LINE as u64 + 1;
        let n = (&mut self.lines)
            .take(cap)
            .read_until(b'\n', &mut self.buf)
            .map_err(|e| match e.kind() {
                ErrorKind::WouldBlock | ErrorKind::TimedOut => Failure::Lost(TIMEOUT.into()),
                _ => Failure::Lost(format!("read from sockowld: {e}")),
            })?;
        if n == 0 {
            return Err(Failure::Lost("sockowld closed the connection".into()));
        }
        if self.buf.last() != Some(&b'\n') {
            if self.buf.len() > MAX_REPLY_LINE {
                return Err(Failure::Fatal(format!(
                    "sockowld sent a line of more than {MAX_REPLY_LINE} bytes (64 MiB), the limit of this program"
                )));
            }
            return Err(Failure::Lost("sockowld closed the connection".into()));
        }
        serde_json::from_slice(&self.buf)
            .map_err(|e| Failure::Fatal(format!("bad line from sockowld: {e}")))
    }

    /// Ends the connection; a blocked [`Conn::read`] on another clone
    /// returns.
    pub fn shutdown_handle(&self) -> Option<UnixStream> {
        self.lines.get_ref().try_clone().ok()
    }
}

const TIMEOUT: &str = "timeout";
