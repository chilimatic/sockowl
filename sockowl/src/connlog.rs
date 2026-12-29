//! The connection log: one JSON line per new connection of a program to a
//! destination, and per denied outbound connection. `sockowld` writes it
//! and sends its events (with the closed connections) to the UIs over the
//! socket (Log tab); `sockowl --local` reads the file. The file belongs to
//! root, group `sockowl`, mode 0640: the log shows which programs talk to
//! which hosts.

use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    net::IpAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub const DEFAULT_PATH: &str = "/var/log/sockowl/connections.log";

/// The log before the last rotation: `<path>.1`.
pub(crate) fn rotated(path: &Path) -> PathBuf {
    let mut old = path.as_os_str().to_owned();
    old.push(".1");
    old.into()
}
/// At this size the file moves to `<path>.1` (the old `.1` goes).
const MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Remembered (program, destination) pairs at most; then the set starts
/// again, and pairs are logged again once.
const MAX_SEEN: usize = 65_536;
/// A denied destination of a program is logged at most once in this time:
/// programs retry denied connections in a loop.
const DENY_REPEAT: Duration = Duration::from_secs(60);
/// Bytes read from the end of the file for the Log tab.
const TAIL_BYTES: u64 = 1024 * 1024;
/// Events the monitor keeps for a new UI, and lines each UI keeps.
pub const MAX_ENTRIES: usize = 5_000;
/// Events sent to the UIs per tick at most. A busy host makes more; the
/// rest are dropped and counted, so a flood never stalls the monitor or
/// fills the clients' queues.
pub const MAX_BATCH: usize = 1_000;
/// How often dropped events are reported at most, so a flood does not
/// fill the journal and hide other status lines.
pub const DROP_REPORT: std::time::Duration = std::time::Duration::from_secs(60);

const _: () = assert!(MAX_BATCH <= sockowl_proto::limits::MAX_LIST && MAX_ENTRIES <= sockowl_proto::limits::MAX_LIST);

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Entry {
    /// UTC, like 2026-11-23T14:08:08Z.
    pub time: String,
    /// "new" or "denied".
    pub event: String,
    /// "out", "in", or empty if unknown.
    pub dir: String,
    pub proto: String,
    pub remote: IpAddr,
    pub port: u16,
    /// Hostname of the remote address, empty if unknown.
    pub host: String,
    /// 0 if unknown.
    pub pid: u32,
    pub comm: String,
    /// Empty if unknown.
    pub exe: String,
    /// Parent process, its pid (0 if unknown) and exe. Only in the events
    /// sent to the UIs, not in the file.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ppid: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent: String,
    /// Bytes [up, down] of a closed connection; not in the file.
    #[serde(default, skip_serializing_if = "is_none")]
    pub bytes: [u64; 2],
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_none(b: &[u64; 2]) -> bool {
    *b == [0, 0]
}

impl Entry {
    /// The program, for de-duplication: the exe, else the process name.
    fn program(&self) -> &str {
        if self.exe.is_empty() { &self.comm } else { &self.exe }
    }
}

type SeenKey = (String, IpAddr, u16, String, String);

pub struct ConnLog {
    path: PathBuf,
    /// Group of a new file.
    gid: Option<u32>,
    file: Option<File>,
    size: u64,
    seen: HashSet<SeenKey>,
    denied: HashMap<SeenKey, Instant>,
    /// The last write failed: the next error is not reported again.
    failing: bool,
}

impl ConnLog {
    pub fn new(path: &Path, gid: Option<u32>) -> Self {
        ConnLog {
            path: path.to_path_buf(),
            gid,
            file: None,
            size: 0,
            seen: HashSet::new(),
            denied: HashMap::new(),
            failing: false,
        }
    }

    /// Logs a connection, once per program and destination. Returns an
    /// error message the first time writing fails.
    pub fn new_conn(&mut self, e: &Entry) -> Option<String> {
        if self.seen.len() >= MAX_SEEN {
            self.seen.clear();
        }
        let key = (e.program().to_string(), e.remote, e.port, e.proto.clone(), e.dir.clone());
        if !self.seen.insert(key) {
            return None;
        }
        self.write(e)
    }

    /// Is this denial the first of its program and destination in a
    /// minute? Remembers it. Only those are logged: programs retry denied
    /// connections in a loop.
    pub fn deny_due(&mut self, e: &Entry, now: Instant) -> bool {
        if self.denied.len() >= MAX_SEEN {
            self.denied.retain(|_, t| now.duration_since(*t) < DENY_REPEAT);
        }
        let key = (e.program().to_string(), e.remote, e.port, e.proto.clone(), e.dir.clone());
        if self.denied.get(&key).is_some_and(|t| now.duration_since(*t) < DENY_REPEAT) {
            return false;
        }
        self.denied.insert(key, now);
        true
    }

    /// Writes one line. Returns an error message the first time writing
    /// fails.
    pub fn write(&mut self, e: &Entry) -> Option<String> {
        let line = crate::proto::line(e);
        match self.append(line.as_bytes()) {
            Ok(()) => {
                self.failing = false;
                None
            }
            Err(err) => {
                self.file = None;
                let first = !self.failing;
                self.failing = true;
                first.then(|| format!("connection log {}: {err}", self.path.display()))
            }
        }
    }

    fn append(&mut self, line: &[u8]) -> std::io::Result<()> {
        if self.file.is_some() && self.size + line.len() as u64 > MAX_BYTES {
            self.file = None;
            std::fs::rename(&self.path, rotated(&self.path))?;
        }
        if self.file.is_none() {
            self.open()?;
        }
        let f = self.file.as_mut().ok_or_else(|| std::io::Error::other("not open"))?;
        f.write_all(line)?;
        self.size += line.len() as u64;
        Ok(())
    }

    fn open(&mut self) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let f = OpenOptions::new().create(true).append(true).mode(crate::rulefile::private_mode()).custom_flags(libc::O_NOFOLLOW).open(&self.path)?;
        let meta = f.metadata()?;
        // The group may read; nobody else. Also for a file made by hand.
        if let Some(gid) = self.gid {
            std::os::unix::fs::fchown(&f, None, Some(gid))?;
        }
        f.set_permissions(std::fs::Permissions::from_mode(crate::rulefile::private_mode()))?;
        self.size = meta.len();
        self.file = Some(f);
        Ok(())
    }
}

/// The newest entries of the log at `path`, newest first, at most `max`.
/// Reads the end of the file only; lines that do not parse are skipped.
pub fn tail(path: &Path, max: usize) -> Result<Vec<Entry>, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let start = len.saturating_sub(TAIL_BYTES);
    f.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    // The first line can be cut in the middle.
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    Ok(lines.iter().rev().filter_map(|l| serde_json::from_str(l).ok()).take(max).collect())
}

/// Unix seconds of a time like 2026-11-23T14:08:08Z; 0 if it is not one.
fn unix_of(time: &str) -> u64 {
    time.parse::<toml::value::Datetime>().ok().and_then(|d| crate::rulefile::unix_secs(&d).ok()).unwrap_or(0)
}

impl From<&Entry> for sockowl_proto::local::LogEventV1 {
    fn from(e: &Entry) -> Self {
        use sockowl_proto::local::{Dir, LogKind};
        Self {
            time: unix_of(&e.time),
            kind: match e.event.as_str() {
                "closed" => LogKind::Closed,
                "denied" => LogKind::Denied,
                _ => LogKind::Opened,
            },
            dir: match e.dir.as_str() {
                "out" => Some(Dir::Out),
                "in" => Some(Dir::In),
                _ => None,
            },
            proto: match e.proto.as_str() {
                "tcp" => sockowl_common::IPPROTO_TCP,
                "udp" => sockowl_common::IPPROTO_UDP,
                _ => 0,
            },
            remote: e.remote,
            port: e.port,
            host: e.host.as_str().into(),
            pid: e.pid,
            comm: e.comm.as_str().into(),
            exe: e.exe.as_str().into(),
            ppid: e.ppid,
            parent: e.parent.as_str().into(),
            up: e.bytes[0],
            down: e.bytes[1],
        }
    }
}

impl From<sockowl_proto::local::LogEventV1> for Entry {
    fn from(w: sockowl_proto::local::LogEventV1) -> Self {
        use sockowl_proto::local::{Dir, LogKind};
        Entry {
            time: crate::rulefile::utc(w.time),
            event: match w.kind {
                LogKind::Opened => "new",
                LogKind::Closed => "closed",
                LogKind::Denied => "denied",
            }
            .into(),
            dir: match w.dir {
                Some(Dir::Out) => "out",
                Some(Dir::In) => "in",
                None => "",
            }
            .into(),
            proto: crate::rules::proto_name(w.proto).into(),
            remote: w.remote,
            port: w.port,
            host: w.host.shown(),
            pid: w.pid,
            comm: w.comm.shown(),
            exe: w.exe.shown(),
            ppid: w.ppid,
            parent: w.parent.shown(),
            bytes: [w.up, w.down],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(event: &str, exe: &str, port: u16) -> Entry {
        Entry {
            time: "2026-11-23T14:08:08Z".into(),
            event: event.into(),
            dir: "out".into(),
            proto: "tcp".into(),
            remote: "1.1.1.1".parse().unwrap(),
            port,
            host: "one.one.one.one".into(),
            pid: 7,
            comm: "curl".into(),
            exe: exe.into(),
            ppid: 0,
            parent: String::new(),
            bytes: [0, 0],
        }
    }

    /// The file keeps its format: the fields for the UIs only are not
    /// written while they are empty, and an event reads back from the wire.
    #[test]
    fn file_lines_keep_their_format_and_events_convert() {
        let e = entry("new", "/usr/bin/curl", 443);
        assert_eq!(
            crate::proto::line(&e),
            "{\"time\":\"2026-11-23T14:08:08Z\",\"event\":\"new\",\"dir\":\"out\",\"proto\":\"tcp\",\"remote\":\"1.1.1.1\",\"port\":443,\
             \"host\":\"one.one.one.one\",\"pid\":7,\"comm\":\"curl\",\"exe\":\"/usr/bin/curl\"}\n"
        );
        for mut e in [entry("new", "/a", 1), entry("closed", "", 2), entry("denied", "/b", 3)] {
            e.ppid = 1;
            e.parent = "/usr/lib/systemd/systemd".into();
            e.bytes = [10, 20];
            let w = sockowl_proto::local::LogEventV1::from(&e);
            assert_eq!(w.time, 1_795_442_888);
            assert_eq!(Entry::from(w), e);
        }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sockowl-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn logs_once_per_program_and_destination() {
        let _fs = crate::test_fs_lock();
        let d = dir("once");
        let path = d.join("sub/connections.log");
        let mut log = ConnLog::new(&path, None);
        assert_eq!(log.new_conn(&entry("new", "/usr/bin/curl", 443)), None);
        assert_eq!(log.new_conn(&entry("new", "/usr/bin/curl", 443)), None);
        log.new_conn(&entry("new", "/usr/bin/curl", 80));
        let t0 = Instant::now();
        let e = entry("denied", "/usr/bin/curl", 25);
        for t in [t0, t0 + Duration::from_secs(30), t0 + Duration::from_secs(61)] {
            if log.deny_due(&e, t) {
                log.write(&e);
            }
        }
        let got: Vec<_> = tail(&path, 10).unwrap().into_iter().map(|e| (e.event, e.port)).collect();
        assert_eq!(got, vec![("denied".into(), 25), ("denied".into(), 25), ("new".into(), 80), ("new".into(), 443)]);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rotates_and_reports_errors_once() {
        let _fs = crate::test_fs_lock();
        let d = dir("rotate");
        let path = d.join("connections.log");
        let mut log = ConnLog::new(&path, None);
        log.new_conn(&entry("new", "/a", 1));
        log.size = MAX_BYTES;
        log.new_conn(&entry("new", "/a", 2));
        assert_eq!(tail(&path, 10).unwrap().len(), 1, "new file after rotation");
        assert_eq!(tail(&d.join("connections.log.1"), 10).unwrap()[0].port, 1);
        // A directory in the way: the first failure is reported, later ones not.
        let mut bad = ConnLog::new(&d, None);
        assert!(bad.new_conn(&entry("new", "/a", 3)).is_some());
        assert!(bad.new_conn(&entry("new", "/a", 4)).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tail_skips_a_cut_first_line() {
        let _fs = crate::test_fs_lock();
        let d = dir("tail");
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("connections.log");
        let line = crate::proto::line(&entry("new", "/a", 1));
        let n = (TAIL_BYTES as usize / line.len()) + 10;
        std::fs::write(&path, line.repeat(n)).unwrap();
        let got = tail(&path, usize::MAX).unwrap();
        assert!(got.len() < n && got.len() >= n - 11, "{} of {n}", got.len());
        let _ = std::fs::remove_dir_all(&d);
    }
}
