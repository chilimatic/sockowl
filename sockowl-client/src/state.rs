//! What the window shows, kept by a reader thread.
//!
//! The reader writes each message into [`State`] by the rules of "Reader
//! and state" in `docs/DESKTOP-UI.md`, then posts one wake-up when none is
//! pending. The UI thread takes everything new in one go. Nothing here
//! knows Slint.

use std::{
    collections::{BTreeMap, VecDeque},
    io::Write,
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread::JoinHandle,
    time::Duration,
};

use sockowl_proto::{
    RawStr,
    limits::MAX_LIST,
    local::{
        DnsEntry, NewListener, RawPacket, Reply, UsageDay,
        current::{LogEvent, Request, Snapshot, ToClient, ToDaemon, Usage},
    },
};

use crate::conn::{self, Conn, Failure};

/// Entries of the connection log and the DNS log the window keeps, as
/// `connlog::MAX_ENTRIES` and `dnslog::MAX_ENTRIES` in `sockowl`.
pub const LOG_ENTRIES: usize = 5_000;
/// Captured packets the window keeps, as `capture::MAX_PACKETS`.
pub const PACKETS: usize = 20_000;
/// Status, alert and listener messages the window keeps.
pub const NOTES: usize = 200;

/// Longest wait for a request line to go out.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for the daemon's hello and first snapshot.
pub const HANDSHAKE: Duration = Duration::from_secs(5);
/// First wait before a reconnect; it doubles up to [`BACKOFF_MAX`].
pub const BACKOFF_START: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The connection as the window shows it.
#[derive(Debug, Clone, PartialEq)]
pub enum Phase {
    /// The first connect is running.
    Connecting,
    Connected,
    /// A connection was lost; the next try runs after a wait. The text says
    /// why.
    Reconnecting(String),
    /// The daemon does not run; the next try runs after a wait.
    NotRunning(String),
    /// No further try before the user presses Retry.
    Fatal(String),
}

/// A message for the status line.
#[derive(Debug, Clone, PartialEq)]
pub enum Note {
    Status(RawStr),
    Alert(RawStr),
    Listener(NewListener),
}

impl Note {
    /// The text for the screen; every daemon string goes through
    /// `RawStr::display()`.
    pub fn text(&self) -> String {
        match self {
            Note::Status(s) => s.display(),
            Note::Alert(a) => format!("ALERT: {}", a.display()),
            Note::Listener(l) => {
                let proto = match l.proto {
                    6 => "TCP".to_string(),
                    17 => "UDP".to_string(),
                    p => format!("proto {p}"),
                };
                let exe = if l.exe.is_empty() {
                    String::new()
                } else {
                    format!(", {}", l.exe.display())
                };
                format!(
                    "new listener: {} (pid {}{exe}) on {proto} {}",
                    l.comm.display(),
                    l.pid,
                    l.addr
                )
            }
        }
    }
}

/// A bounded list: the oldest entries are dropped and counted.
#[derive(Debug, Clone)]
pub struct Ring<T> {
    pub items: VecDeque<T>,
    cap: usize,
    pub dropped: u64,
    /// Entries ever added, also before a [`Ring::clear`]: the numbers of
    /// [`Ring::numbered`] never repeat.
    pub pushed: u64,
}

impl<T> Ring<T> {
    pub fn new(cap: usize) -> Self {
        Ring {
            items: VecDeque::new(),
            cap,
            dropped: 0,
            pushed: 0,
        }
    }

    pub fn extend(&mut self, new: impl IntoIterator<Item = T>) {
        for x in new {
            if self.items.len() == self.cap {
                self.items.pop_front();
                self.dropped += 1;
            }
            self.items.push_back(x);
            self.pushed += 1;
        }
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.dropped = 0;
    }

    /// The entries numbered `n` and later, oldest first, with their
    /// numbers; costs the entries it yields, not the ring's length.
    pub fn since(&self, n: u64) -> impl Iterator<Item = (u64, &T)> {
        let first = self.pushed - self.items.len() as u64;
        let skip = n.saturating_sub(first).min(self.items.len() as u64);
        (first + skip..).zip(self.items.range(skip as usize..))
    }

    /// The entries, oldest first, each with its number: the count of
    /// entries added before it. The number is the identity of an entry in
    /// a table; two equal entries get two numbers.
    pub fn numbered(&self) -> impl DoubleEndedIterator<Item = (u64, &T)> {
        let first = self.pushed - self.items.len() as u64;
        self.items
            .iter()
            .enumerate()
            .map(move |(i, x)| (first + i as u64, x))
    }
}

/// Everything the reader kept.
#[derive(Debug)]
pub struct State {
    pub phase: Phase,
    /// Refresh interval from the daemon's hello.
    pub interval_ms: u64,
    /// Problems the daemon found at start, from its hello.
    pub warnings: Vec<RawStr>,
    /// The newest snapshot; it replaces the one before.
    pub snapshot: Option<Box<Snapshot>>,
    /// Counts the snapshots, so the UI can tell a new one.
    pub snapshots: u64,
    /// Rows of the newest snapshot beyond `MAX_LIST` per list, not kept.
    pub cut_rows: usize,
    /// Answers to this client's requests, never dropped; the UI takes
    /// them. A request that could not be sent gets a reply from the
    /// writer that says so.
    pub replies: Vec<Reply>,
    /// The daemon's date (`today` of the newest `Usage`).
    pub usage_today: Option<RawStr>,
    /// Usage by day; a day in a newer `Usage` replaces the same day.
    pub usage: BTreeMap<RawStr, UsageDay>,
    /// Counts the changes of `usage`, so the UI can tell a new one.
    pub usage_updates: u64,
    pub packets: Ring<RawPacket>,
    pub log: Ring<LogEvent>,
    pub dns: Ring<DnsEntry>,
    pub notes: Ring<Note>,
}

impl Default for State {
    fn default() -> Self {
        State {
            phase: Phase::Connecting,
            interval_ms: 0,
            warnings: Vec::new(),
            snapshot: None,
            snapshots: 0,
            cut_rows: 0,
            replies: Vec::new(),
            usage_today: None,
            usage: BTreeMap::new(),
            usage_updates: 0,
            packets: Ring::new(PACKETS),
            log: Ring::new(LOG_ENTRIES),
            dns: Ring::new(LOG_ENTRIES),
            notes: Ring::new(NOTES),
        }
    }
}

impl State {
    /// A new connection: the daemon sends its backlog of log, DNS and
    /// usage again, and a running capture ended. The messages of the old
    /// connection are stale; the hello's warnings are the current ones.
    fn connected(&mut self, interval_ms: u64, warnings: Vec<RawStr>, snapshot: Box<Snapshot>) {
        self.phase = Phase::Connected;
        self.interval_ms = interval_ms;
        self.warnings = warnings;
        self.notes.clear();
        self.usage_today = None;
        self.usage.clear();
        self.usage_updates += 1;
        self.packets.clear();
        self.log.clear();
        self.dns.clear();
        self.set_snapshot(snapshot);
    }

    fn set_snapshot(&mut self, mut s: Box<Snapshot>) {
        // A new capture: the packets before belong to the old one.
        // sockowld empties its packet queue when a capture starts and
        // sends this snapshot before any packet of the new capture
        // (`start_capture` in `sockowl/src/monitor/capturing.rs`).
        let id = |s: &Snapshot| s.capture.as_ref().map(|c| c.id);
        if self.snapshot.as_deref().map(id) != Some(id(&s)) {
            self.packets.clear();
        }
        self.cut_rows = cut_snapshot(&mut s);
        self.snapshot = Some(s);
        self.snapshots += 1;
    }

    /// Applies one message after the handshake. `Hello` and `Error` end
    /// the connection and are handled by the reader.
    fn apply(&mut self, msg: ToClient) {
        match msg {
            ToClient::Snapshot(s) => self.set_snapshot(s),
            ToClient::Reply(r) => self.replies.push(r),
            ToClient::Usage(u) => self.merge_usage(u),
            ToClient::Packets(mut p) => {
                cut(&mut p);
                // Bounded per packet too: a frame is at most `MAX_FRAME`
                // bytes; more comes only from a broken or forged daemon.
                for x in &mut p {
                    x.data.0.truncate(crate::packet::MAX_FRAME);
                    x.data.0.shrink_to_fit();
                }
                self.packets.extend(p)
            }
            ToClient::Log(mut l) => {
                cut(&mut l);
                self.log.extend(l)
            }
            ToClient::Dns(mut d) => {
                cut(&mut d);
                self.dns.extend(d)
            }
            ToClient::Status(s) => self.notes.extend([Note::Status(s)]),
            ToClient::Alert(a) => self.notes.extend([Note::Alert(a)]),
            ToClient::Listener(l) => self.notes.extend([Note::Listener(l)]),
            // The desktop never asks for the verified head (fleet requests
            // wait for a phase 2 desktop plan, docs/DESKTOP-UI.md); write
            // answers and state statements go to the relay only.
            ToClient::Hello(_)
            | ToClient::Error(_)
            | ToClient::Head(_)
            | ToClient::WriteAck(_)
            | ToClient::State(_) => {}
        }
    }

    fn merge_usage(&mut self, u: Usage) {
        let mut days = u.days;
        cut(&mut days);
        for mut d in days {
            cut(&mut d.programs);
            cut(&mut d.dests);
            self.usage.insert(d.day.clone(), d);
        }
        // Bounded like every list: the oldest days go first.
        while self.usage.len() > MAX_LIST {
            self.usage.pop_first();
        }
        self.usage_today = Some(u.today);
        self.usage_updates += 1;
    }
}

/// Keeps the first `MAX_LIST` items; returns how many were cut.
fn cut<T>(v: &mut Vec<T>) -> usize {
    let n = v.len().saturating_sub(MAX_LIST);
    v.truncate(MAX_LIST);
    n
}

fn cut_map<K: Ord + Clone, V>(m: &mut BTreeMap<K, V>) -> usize {
    let n = m.len().saturating_sub(MAX_LIST);
    if let Some(k) = m.keys().nth(MAX_LIST).cloned() {
        m.split_off(&k);
    }
    n
}

/// The daemon does not bound its snapshot lists: keep the first
/// `MAX_LIST` rows of each and count the rest.
fn cut_snapshot(s: &mut Snapshot) -> usize {
    let c = &mut s.collector;
    let r = &mut s.rules;
    cut(&mut c.flows)
        + cut_map(&mut c.ifaces)
        + cut(&mut c.total_history)
        + cut(&mut c.counted)
        + cut_map(&mut s.names.0)
        + cut(&mut r.rules)
        + cut_map(&mut r.exe_ids)
        + cut(&mut r.hosts)
        + cut(&mut r.blocklists)
        + cut(&mut r.limits)
        + cut(&mut s.questions)
        + cut(&mut s.devices)
        + cut(&mut s.fleet_guard)
}

/// The state and the one pending wake-up, shared by the reader and the
/// UI thread.
#[derive(Debug, Default)]
pub struct Shared {
    state: Mutex<State>,
    wake_pending: AtomicBool,
}

impl Shared {
    pub fn new() -> Arc<Self> {
        Arc::new(Shared::default())
    }

    /// For the UI thread: clears the pending wake-up, then locks the
    /// state. A change after this call posts a new wake-up.
    pub fn take(&self) -> MutexGuard<'_, State> {
        self.wake_pending.store(false, Ordering::SeqCst);
        self.lock()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Changes the state, then calls `wake` unless a wake-up is pending.
    fn update(&self, wake: &(dyn Fn() + Send), f: impl FnOnce(&mut State)) {
        f(&mut self.lock());
        if !self.wake_pending.swap(true, Ordering::SeqCst) {
            wake();
        }
    }
}

/// Where and how the reader connects.
#[derive(Debug, Clone)]
pub struct Config {
    pub socket: PathBuf,
    pub handshake: Duration,
    pub backoff_start: Duration,
    pub backoff_max: Duration,
}

impl Config {
    pub fn new(socket: PathBuf) -> Self {
        Config {
            socket,
            handshake: HANDSHAKE,
            backoff_start: BACKOFF_START,
            backoff_max: BACKOFF_MAX,
        }
    }
}

enum Ctl {
    Retry,
}

/// The reader and the writer thread. Dropping it stops both.
pub struct Client {
    ctl: Option<Sender<Ctl>>,
    requests: Option<Sender<Request>>,
    /// The socket of the current connection; None while there is none.
    stream: Arc<Mutex<Option<UnixStream>>>,
    thread: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<()>>,
}

impl Client {
    /// Starts the reader. `wake` runs on the reader thread when new data
    /// waits and no wake-up is pending; the UI plugs
    /// `slint::invoke_from_event_loop` into it.
    pub fn start(cfg: Config, shared: Arc<Shared>, wake: impl Fn() + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        let (req_tx, req_rx) = mpsc::channel();
        let stream = Arc::new(Mutex::new(None));
        // Both threads post wake-ups; `wake` need not be `Sync`.
        let wake = Arc::new(Mutex::new(wake));
        let w = wake.clone();
        let wake_r = move || (w.lock().unwrap_or_else(|e| e.into_inner()))();
        let wake_w = move || (wake.lock().unwrap_or_else(|e| e.into_inner()))();
        let (s, sh) = (stream.clone(), shared.clone());
        let writer = std::thread::spawn(move || write(&req_rx, &sh, &wake_w, &s));
        let s = stream.clone();
        let thread = std::thread::spawn(move || run(&cfg, &shared, &wake_r, &rx, &s));
        Client {
            ctl: Some(tx),
            requests: Some(req_tx),
            stream,
            thread: Some(thread),
            writer: Some(writer),
        }
    }

    /// Queues a request for the writer thread; never blocks. Its answer
    /// arrives in [`State::replies`].
    pub fn send(&self, r: Request) {
        if let Some(tx) = &self.requests {
            let _ = tx.send(r);
        }
    }

    /// Connects again after a fatal error (the Retry button).
    pub fn retry(&self) {
        if let Some(tx) = &self.ctl {
            let _ = tx.send(Ctl::Retry);
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.ctl = None;
        self.requests = None;
        if let Some(s) = self.stream.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        for t in [self.thread.take(), self.writer.take()]
            .into_iter()
            .flatten()
        {
            let _ = t.join();
        }
    }
}

/// Waits `d`, or until the user presses Retry. False: the client is gone.
fn wait(rx: &Receiver<Ctl>, d: Duration) -> bool {
    !matches!(rx.recv_timeout(d), Err(RecvTimeoutError::Disconnected))
}

fn run(
    cfg: &Config,
    shared: &Shared,
    wake: &(dyn Fn() + Send),
    rx: &Receiver<Ctl>,
    current: &Mutex<Option<UnixStream>>,
) {
    let mut backoff = cfg.backoff_start;
    let mut was_connected = false;
    loop {
        let failure = match conn::connect(&cfg.socket, cfg.handshake) {
            Ok((c, hello, snapshot)) => {
                was_connected = true;
                backoff = cfg.backoff_start;
                *current.lock().unwrap_or_else(|e| e.into_inner()) = c.shutdown_handle();
                // A Drop that ran before the handle was stored is not
                // seen by the socket; the channel tells.
                if matches!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected)) {
                    return;
                }
                shared.update(wake, |s| {
                    s.connected(hello.interval_ms, hello.warnings, snapshot)
                });
                let f = read(c, shared, wake);
                // Requests from now on fail at once instead of on a dead
                // socket.
                *current.lock().unwrap_or_else(|e| e.into_inner()) = None;
                f
            }
            Err(f) => f,
        };
        let phase = match failure {
            Failure::NotRunning(why) => Phase::NotRunning(why),
            Failure::Lost(why) => Phase::Reconnecting(why),
            Failure::Fatal(why) => Phase::Fatal(why),
            Failure::Version(why) if was_connected => Phase::Fatal(format!(
                "{why}: sockowld was upgraded; restart sockowl-desktop"
            )),
            Failure::Version(why) => Phase::Fatal(format!(
                "{why}: install matching versions of sockowl and sockowl-desktop"
            )),
        };
        let fatal = matches!(phase, Phase::Fatal(_));
        if fatal {
            // Retry clicks from before this error are stale: only a click
            // on the button of this error tries again.
            loop {
                match rx.try_recv() {
                    Ok(Ctl::Retry) => {}
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => return,
                }
            }
        }
        shared.update(wake, |s| s.phase = phase);
        if fatal {
            if rx.recv().is_err() {
                return;
            }
            // Hides the Retry button while the new try runs.
            shared.update(wake, |s| s.phase = Phase::Connecting);
            backoff = cfg.backoff_start;
        } else {
            if !wait(rx, backoff) {
                return;
            }
            backoff = (backoff * 2).min(cfg.backoff_max);
        }
    }
}

/// The writer thread: sends each request as one line on the current
/// connection. The UI thread never waits on the socket. A request that
/// cannot be sent gets a reply that says why; it is not kept for later.
fn write(
    rx: &Receiver<Request>,
    shared: &Shared,
    wake: &(dyn Fn() + Send),
    current: &Mutex<Option<UnixStream>>,
) {
    for req in rx {
        let err = serde_json::to_vec(&ToDaemon::Request(req.clone()))
            .map_err(|e| format!("not sent: {e}"))
            .and_then(|mut line| {
                line.push(b'\n');
                send_line(current, &line, WRITE_TIMEOUT)
            })
            .err();
        if let Some(msg) = err {
            shared.update(wake, |s| {
                s.replies.push(Reply {
                    req,
                    msg: msg.into(),
                })
            });
        }
    }
}

/// Writes one line on the current connection. A failed write may have
/// sent part of the line, and the daemon would read the next request
/// glued to it: the connection is shut down, so the reader reconnects.
fn send_line(
    current: &Mutex<Option<UnixStream>>,
    line: &[u8],
    timeout: Duration,
) -> Result<(), String> {
    let mut guard = current.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut s) = guard.as_ref().and_then(|s| s.try_clone().ok()) else {
        return Err("not sent: not connected to sockowld".into());
    };
    drop(guard);
    let res = s
        .set_write_timeout(Some(timeout))
        .and_then(|()| s.write_all(line));
    if let Err(e) = res {
        guard = current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = guard.take() {
            let _ = old.shutdown(std::net::Shutdown::Both);
        }
        let _ = s.shutdown(std::net::Shutdown::Both);
        return Err(format!("not sent: {e}; reconnecting"));
    }
    Ok(())
}

/// Reads until the connection ends; returns why.
fn read(mut c: Conn, shared: &Shared, wake: &(dyn Fn() + Send)) -> Failure {
    loop {
        match c.read() {
            Ok(ToClient::Error(e)) => {
                return Failure::Lost(format!("sockowld: {}", e.display()));
            }
            Ok(ToClient::Hello(_)) => return Failure::Fatal("sockowld: a second hello".into()),
            Ok(msg) => shared.update(wake, |s| s.apply(msg)),
            Err(f) => return f,
        }
    }
}

#[cfg(test)]
mod tests;
