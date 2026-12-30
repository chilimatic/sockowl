//! `sockowl-relay`: reads the local `sockowld` and talks to the hub.
//!
//! Runs as the user `sockowl-relay` (`dist/sockowl-relay.service`). It
//! asks `sockowld` for the verified manifest head (`ReadVerifiedHead`),
//! dials the hub addresses of the head in order, and keeps one Noise
//! session with the hub. It reads `sockowld`'s snapshots and log events
//! (the read-only relay stream of `sockowld`) and sends them as updates at
//! the steady rate of the transport. Manifest data from the hub goes to
//! `sockowld` as bytes (`DeliverManifest`); `sockowld` checks it. Signed
//! writes of the hub go to `sockowld` the same way (`FleetWrite`, at most
//! [`WRITES_PER_SECOND`] and [`write::MAX_WRITE_BYTES`] each); more wait
//! in a queue of [`WRITE_QUEUE_LEN`], and only a full queue drops one,
//! counted and logged. `sockowld` checks them all and logs its answer. Head
//! beacons of the hub (S25), at most [`statement::MAX_STATEMENT_BYTES`]
//! each, share that rate but have a queue of their own
//! ([`BEACON_QUEUE_LEN`]) and go first, so a flood of writes cannot crowd
//! them out (review S25-SEC-3). The host's signed state statements and
//! write answers go to the hub with the updates.
//!
//! Threads: one reads and one writes `sockowld`, one dials, and one reads
//! and one writes each hub connection. The main loop owns all state and
//! never waits for a socket: it gets every input as an [`Event`] and hands
//! every output to a writer thread through a bounded queue.
//!
//! A rekey dials a new session while the old one goes on. The new one
//! takes over once it has the hub's hello; the old one then sends what it
//! has queued and closes, so no update is lost.
//!
//! Usage: `sockowl-relay [--socket PATH] [--key PATH] [--state DIR]`.
//! The key is the host's Noise key file (`relay-noise.key`), by default
//! from `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`; that file is
//! read with the checks of a credential, `keyfile::read_credential`). The state
//! directory (default `$STATE_DIRECTORY`) holds the last sent handshake
//! timestamp per hub key.
//!
//! `sockowl-relay reset-timestamp HUB_KEY [--state DIR]` forgets the last
//! sent timestamp for one hub key (64 hex digits). Run it as the user
//! `sockowl-relay` when the hub refuses the relay because this clock was
//! far ahead before (`ClockAhead`) and is right now: the relay offers it in
//! its log then. Never as a routine step.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use sockowl_fleet::{KeyKind, keyfile, keys, statement, write};
use sockowl_proto::hello::ManifestHead;
use sockowl_proto::limits::{MAX_MANIFEST, MAX_REPLY_LINE};
use sockowl_proto::local::current::{Hello, Request, ToClient, ToDaemon, VerifiedHead};
use sockowl_proto::local::{DEFAULT_SOCKET, VERSION};
use sockowl_proto::net::HubToHostV1;
use sockowl_relay::{Link, Pending};
use sockowl_transport::handshake::HANDSHAKE_TIMEOUT;
use sockowl_transport::{
    FileTimestampStore, HandshakeError, Initiator, Session, Settings, StaticKey, StreamReader,
    Tai64N, frame,
};

/// The state directory when systemd sets none.
const DEFAULT_STATE: &str = "/var/lib/sockowl-relay";
/// The file of the last sent handshake timestamps, in the state directory.
const TIMESTAMPS: &str = "timestamps";
/// Longest wait for a TCP connect to one hub address.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// First wait before the next try to reach `sockowld`; it doubles up to
/// `MAX_LOCAL_RETRY`.
const LOCAL_RETRY: Duration = Duration::from_millis(500);
const MAX_LOCAL_RETRY: Duration = Duration::from_secs(10);
/// Longest wait for the hello of `sockowld`, and for a write to it.
const LOCAL_TIMEOUT: Duration = Duration::from_secs(5);
/// Manifest deliveries waiting for the writer of the `sockowld`
/// connection; more are dropped (the hub sends manifest data again). A
/// head read has its own slot and is never dropped.
const LOCAL_QUEUE: usize = 8;
/// First wait before the next dial after a failure; it doubles up to
/// `MAX_DIAL_RETRY` and starts again after a session got the hub's hello.
const DIAL_RETRY: Duration = Duration::from_secs(1);
const MAX_DIAL_RETRY: Duration = Duration::from_secs(60);
/// The head is read again this often (a delivery or `fleet apply` may
/// have changed it).
const HEAD_EVERY: Duration = Duration::from_secs(60);
/// Transport messages waiting for the writer of a hub connection. A hub
/// that takes no data for this many ticks is closed.
const WRITE_QUEUE: usize = 64;
/// Longest a write to the hub may block.
const NET_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Manifest deliveries per second at most; more are dropped (`sockowld`
/// checks at most 4 per second).
const MANIFESTS_PER_SECOND: u32 = 4;
/// Signed writes passed to `sockowld` per second at most; more wait.
/// `sockowld` takes at most 30 rule changes a minute of one controller.
/// The hub sends no faster (`HOST_WRITES_PER_SECOND` in sockowl-hub).
const WRITES_PER_SECOND: usize = 4;
/// Signed writes that wait for `sockowld` (its rate, or a reconnect).
const WRITE_QUEUE_LEN: usize = 16;
/// Head beacons that wait for `sockowld`: they go before the writes, at
/// the same rate. The hub sends one per controller and minute.
const BEACON_QUEUE_LEN: usize = 4;
/// Events from the threads waiting for the main loop.
const EVENTS: usize = 256;
/// Longest time the main loop waits without a wakeup.
const MAX_WAIT: Duration = Duration::from_secs(1);
/// Longest time an old session lives after a rekey: it sends what it has
/// queued, then it is closed at this deadline even if the hub still reads
/// (a hub that reads slowly cannot keep its threads alive).
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// An input of the main loop. The `u64` is the generation of the
/// connection it belongs to; events of an older one are dropped.
enum Event {
    LocalUp(u64, UnixStream),
    Local(u64, Box<ToClient>),
    LocalDown(u64, String),
    Dialed(u64, Target, Result<Box<Dialed>, String>),
    Net(u64, Result<Vec<u8>, String>),
}

/// Where the hub is, from the verified head.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    hub: [u8; 32],
    addrs: Vec<IpAddr>,
    port: u16,
}

impl Target {
    /// None if the head has no usable hub.
    fn of(h: &VerifiedHead) -> Option<Target> {
        let hub = <[u8; 32]>::try_from(h.hub_noise.0.as_slice()).ok()?;
        (!h.hub_addrs.is_empty()).then(|| Target {
            hub,
            addrs: h.hub_addrs.clone(),
            port: h.port,
        })
    }
}

/// A TCP connection after the handshake.
struct Dialed {
    stream: TcpStream,
    session: Session,
    addr: SocketAddr,
    /// Bytes read after message 2.
    rest: Vec<u8>,
    clock_warning: bool,
}

/// Which hub session an event is for.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Slot {
    /// The session that carries the updates.
    Main,
    /// A new session after a rekey, before the hub's hello.
    Next,
    /// The old session after a rekey, until its queue is empty.
    Draining,
}

/// A hub session with its threads.
struct Conn {
    generation: u64,
    link: Link,
    out: SyncSender<Vec<u8>>,
    stream: TcpStream,
    target: Target,
    addr: SocketAddr,
    ready: bool,
}

impl Conn {
    /// Closes the connection now; what is queued is lost. Dropping a
    /// `Conn` instead lets its writer send what it has, then close.
    fn close(self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// Hands `msgs` to the writer of a connection.
fn send_out(out: &SyncSender<Vec<u8>>, msgs: Vec<Vec<u8>>) -> Result<(), String> {
    for m in msgs {
        match out.try_send(m) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => return Err("the hub takes no data".into()),
            Err(TrySendError::Disconnected(_)) => return Err("write to the hub failed".into()),
        }
    }
    Ok(())
}

/// True for the counts at which a repeated event is logged: 1, 2, 4, ...
fn log_now(n: u64) -> bool {
    n.is_power_of_two()
}

/// Starts a thread; an error (no more tasks, no memory) is returned, not
/// a panic.
fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> Result<(), String> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .map(|_| ())
        .map_err(|e| format!("cannot start thread {name}: {e}"))
}

/// A sender whose writer is gone: a `Conn` with it lets its writer send
/// what it has and stop.
fn closed_sender() -> SyncSender<Vec<u8>> {
    mpsc::sync_channel(0).0
}

/// One line of a request to `sockowld`.
fn request_line(req: Request) -> Option<Vec<u8>> {
    match serde_json::to_vec(&ToDaemon::Request(req)) {
        Ok(mut l) => {
            l.push(b'\n');
            Some(l)
        }
        Err(e) => {
            eprintln!("sockowl-relay: request: {e}");
            None
        }
    }
}

#[derive(Default)]
struct LocalQueue {
    /// A head read is due; it goes before the manifest deliveries.
    head: bool,
    /// Manifest deliveries, at most [`LOCAL_QUEUE`].
    lines: VecDeque<Vec<u8>>,
    /// The relay or the writer ended the connection.
    closed: bool,
}

/// The requests to `sockowld` between the main loop and the writer
/// thread. A head read is a flag, so it is never dropped and never queued
/// twice; manifest deliveries queue up to [`LOCAL_QUEUE`].
#[derive(Clone, Default)]
struct LocalOut(Arc<(Mutex<LocalQueue>, Condvar)>);

impl LocalOut {
    fn with<T>(&self, f: impl FnOnce(&mut LocalQueue) -> T) -> T {
        let mut q = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        let r = f(&mut q);
        self.0.1.notify_one();
        r
    }

    fn read_head(&self) {
        self.with(|q| q.head = true);
    }

    /// False if the line was dropped (queue full or closed).
    fn push(&self, line: Vec<u8>) -> bool {
        self.with(|q| {
            let ok = !q.closed && q.lines.len() < LOCAL_QUEUE;
            if ok {
                q.lines.push_back(line);
            }
            ok
        })
    }

    fn close(&self) {
        self.with(|q| q.closed = true);
    }

    fn is_closed(&self) -> bool {
        self.with(|q| q.closed)
    }

    /// The next line for `sockowld`, the head read first; None once
    /// closed. Waits for one.
    fn next(&self) -> Option<Vec<u8>> {
        let mut q = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if q.closed {
                return None;
            }
            if std::mem::take(&mut q.head) {
                if let Some(l) = request_line(Request::ReadVerifiedHead) {
                    return Some(l);
                }
            } else if let Some(l) = q.lines.pop_front() {
                return Some(l);
            } else {
                q = self.0.1.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        }
    }
}

struct Args {
    socket: PathBuf,
    key: PathBuf,
    /// The key is the systemd credential (no `--key`).
    credential: bool,
    state: PathBuf,
}

fn parse_args() -> Result<Args, String> {
    const USAGE: &str = "usage: sockowl-relay [--socket PATH] [--key PATH] [--state DIR]";
    let creds = std::env::var_os("CREDENTIALS_DIRECTORY");
    let credential = creds.is_some();
    let key_dir = creds.map_or_else(|| PathBuf::from(keys::SYSTEM_DIR), PathBuf::from);
    let state = std::env::var("STATE_DIRECTORY")
        .ok()
        .and_then(|s| s.split(':').next().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE));
    let mut a = Args {
        socket: PathBuf::from(DEFAULT_SOCKET),
        key: key_dir.join(keys::RELAY_NOISE_KEY),
        credential,
        state,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let slot = match arg.as_str() {
            "--socket" => &mut a.socket,
            "--key" => {
                a.credential = false;
                &mut a.key
            }
            "--state" => &mut a.state,
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("unknown argument {arg:?}\n{USAGE}")),
        };
        *slot = it.next().map(PathBuf::from).ok_or(USAGE)?;
    }
    Ok(a)
}

/// The log note when a handshake with a timestamp far ahead of this
/// clock got no answer: the hub probably refuses it (`ClockAhead`). It
/// offers the reset of the stored timestamp.
fn clock_hint(hub: &[u8; 32]) -> String {
    format!(
        "the sent timestamp is more than an hour ahead of this clock, so the hub probably refuses it as too far ahead; \
         if this clock is right now, reset the stored timestamp: \
         sudo -u sockowl-relay sockowl-relay reset-timestamp {}",
        hex(hub)
    )
}

/// `reset-timestamp HUB_KEY [--state DIR]`.
fn reset_timestamp(mut it: impl Iterator<Item = String>) -> Result<String, String> {
    const USAGE: &str = "usage: sockowl-relay reset-timestamp HUB_KEY [--state DIR]";
    let key = it.next().ok_or(USAGE)?;
    let mut state = std::env::var("STATE_DIRECTORY")
        .ok()
        .and_then(|s| s.split(':').next().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE));
    while let Some(a) = it.next() {
        match a.as_str() {
            "--state" => state = it.next().ok_or(USAGE)?.into(),
            _ => return Err(USAGE.into()),
        }
    }
    let ok = key.len() == 64 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut hub = [0u8; 32];
    for (i, b) in hub.iter_mut().enumerate() {
        *b = key
            .get(2 * i..2 * i + 2)
            .filter(|_| ok)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .ok_or("HUB_KEY: not 64 lowercase hex digits")?;
    }
    let mut store = FileTimestampStore::new(state.join(TIMESTAMPS));
    sockowl_transport::TimestampStore::reset(&mut store, &hub)
        .map_err(|e| format!("{}: {e}", state.join(TIMESTAMPS).display()))?;
    Ok(format!(
        "The stored handshake timestamp for hub key {key} is reset; the next dial uses this clock."
    ))
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("reset-timestamp") {
        return match reset_timestamp(std::env::args().skip(2)) {
            Ok(m) => {
                println!("{m}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("sockowl-relay: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let read = if args.credential {
        keyfile::read_credential
    } else {
        keyfile::read_plain
    };
    let key = match read(&args.key, KeyKind::Noise)
        .map_err(|e| e.to_string())
        .and_then(|s| StaticKey::new(s).map_err(|e| e.to_string()))
    {
        Ok(k) => Arc::new(k),
        Err(e) => {
            eprintln!("sockowl-relay: Noise key {}: {e}", args.key.display());
            return ExitCode::FAILURE;
        }
    };
    // The unit's IPAddressDeny=any and SocketBindDeny=any (S19).
    if sockowl_fleet::sandbox::under_systemd() {
        use sockowl_fleet::sandbox::{check_address_deny, check_bind_deny, warning};
        let checks = [
            ("IPAddressDeny=", check_address_deny()),
            ("SocketBindDeny=", check_bind_deny()),
        ];
        for w in checks.into_iter().filter_map(|(s, f)| warning(s, f)) {
            eprintln!("sockowl-relay: {w}");
        }
    }
    let (tx, rx) = mpsc::sync_channel(EVENTS);
    let local_tx = tx.clone();
    let socket = args.socket.clone();
    if let Err(e) = spawn("sockowld", move || local_thread(&socket, &local_tx)) {
        eprintln!("sockowl-relay: {e}");
        return ExitCode::FAILURE;
    }
    let mut relay = Relay::new(
        key,
        FileTimestampStore::new(args.state.join(TIMESTAMPS)),
        tx,
    );
    eprintln!(
        "sockowl-relay: started, key {}, sockowld at {}",
        hex(relay.key.public()),
        args.socket.display()
    );
    relay.run(&rx);
    ExitCode::SUCCESS
}

/// The state of the main loop.
struct Relay {
    key: Arc<StaticKey>,
    store: FileTimestampStore,
    tx: SyncSender<Event>,
    /// The requests to the `sockowld` connection.
    local: Option<(u64, LocalOut)>,
    head: Option<VerifiedHead>,
    head_due: Instant,
    pending: Pending,
    conn: Option<Conn>,
    /// The new session of a rekey, until it has the hub's hello.
    next: Option<Conn>,
    /// The old session of a rekey, since when it drains, and whether its
    /// queue is empty (then only the deadline is left).
    draining: Option<(Conn, Instant, bool)>,
    /// The generation of the dial that runs.
    dialing: Option<u64>,
    generation: u64,
    next_dial: Instant,
    backoff: Duration,
    /// Signed writes (too many or too large) and beacons of the hub
    /// dropped so far.
    dropped_writes: u64,
    /// Manifest data of the hub dropped so far (too many or too large).
    dropped_manifests: u64,
    /// Requests to `sockowld` dropped because its writer was behind.
    dropped_requests: u64,
    /// Replies and errors of `sockowld` so far (a hub can cause them).
    local_lines: u64,
    /// The start of the current second and the manifest deliveries in it.
    manifest_window: (Instant, u32),
    /// Signed writes that wait for `sockowld`, oldest first.
    writes: VecDeque<Request>,
    /// Head beacons that wait for `sockowld`, oldest first; they go
    /// before the writes.
    beacons: VecDeque<Request>,
    /// When the writes of the last second went to `sockowld`.
    writes_passed: VecDeque<Instant>,
}

impl Relay {
    fn new(key: Arc<StaticKey>, store: FileTimestampStore, tx: SyncSender<Event>) -> Relay {
        let now = Instant::now();
        Relay {
            key,
            store,
            tx,
            local: None,
            head: None,
            head_due: now,
            pending: Pending::default(),
            conn: None,
            next: None,
            draining: None,
            dialing: None,
            generation: 0,
            next_dial: now,
            backoff: DIAL_RETRY,
            dropped_writes: 0,
            dropped_manifests: 0,
            dropped_requests: 0,
            local_lines: 0,
            manifest_window: (now, 0),
            writes: VecDeque::new(),
            beacons: VecDeque::new(),
            writes_passed: VecDeque::new(),
        }
    }

    fn run(&mut self, rx: &Receiver<Event>) {
        loop {
            let now = Instant::now();
            let wait = self.next_wakeup(now).saturating_duration_since(now);
            match rx.recv_timeout(wait) {
                Ok(ev) => self.on_event(ev),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.step(Instant::now());
        }
    }

    fn next_wakeup(&self, now: Instant) -> Instant {
        let mut t = now + MAX_WAIT;
        if let Some(c) = &self.conn {
            t = t.min(c.link.next_wakeup());
        } else if self.dialing.is_none() && self.next.is_none() && self.target().is_some() {
            t = t.min(self.next_dial);
        }
        if let Some(c) = &self.next {
            t = t.min(c.link.next_wakeup());
        }
        if let Some((c, since, flushed)) = &self.draining {
            if !flushed {
                t = t.min(c.link.next_wakeup());
            }
            t = t.min(*since + DRAIN_TIMEOUT + Duration::from_millis(1));
        }
        if self.local.is_some() {
            t = t.min(self.head_due);
            if !(self.writes.is_empty() && self.beacons.is_empty())
                && let Some(first) = self.writes_passed.front()
            {
                t = t.min(*first + Duration::from_secs(1));
            }
        }
        t.max(now)
    }

    fn target(&self) -> Option<Target> {
        self.head.as_ref().and_then(Target::of)
    }

    fn on_event(&mut self, ev: Event) {
        let now = Instant::now();
        match ev {
            Event::LocalUp(g, w) => {
                eprintln!("sockowl-relay: connected to sockowld");
                let out = LocalOut::default();
                let ctl = w.try_clone();
                let o = out.clone();
                if let Err(e) = spawn("sockowld-write", move || write_local(w, &o)) {
                    // The reader then ends and connects again.
                    eprintln!("sockowl-relay: {e}");
                    if let Ok(c) = ctl {
                        let _ = c.shutdown(Shutdown::Both);
                    }
                    return;
                }
                if let Some((_, old)) = self.local.replace((g, out)) {
                    old.close();
                }
                self.head_due = now;
            }
            Event::Local(g, m) if self.local.as_ref().is_some_and(|(l, _)| *l == g) => {
                self.on_local(*m, now);
            }
            Event::LocalDown(g, why) => {
                if self.local.as_ref().is_some_and(|(l, _)| *l == g)
                    && let Some((_, out)) = self.local.take()
                {
                    out.close();
                }
                eprintln!("sockowl-relay: sockowld: {why}");
            }
            Event::Dialed(g, target, r) if self.dialing == Some(g) => {
                self.dialing = None;
                self.on_dialed(g, target, r, now);
            }
            Event::Net(g, r) => match (self.slot_of(g), r) {
                (Some(s), Ok(msg)) => self.on_net(s, &msg, now),
                (Some(s), Err(why)) => self.end(s, &why, now),
                // Of a connection that is gone.
                (None, _) => {}
            },
            // Of a connection that is gone.
            Event::Local(..) | Event::Dialed(..) => {}
        }
    }

    fn on_local(&mut self, m: ToClient, now: Instant) {
        match m {
            // The fleet snapshot has no exe paths (they stay on this host)
            // and no ledger status: it goes to the hub with the state
            // statements (S25).
            ToClient::Snapshot(s) => self.pending.snapshot(
                Box::new(sockowl_proto::local::SnapshotV4::from(*s)),
                now,
                wall_secs(),
            ),
            ToClient::Log(events) => self.pending.log(events, now),
            ToClient::Alert(text) => self.pending.alert(text, now),
            ToClient::Listener(l) => self.pending.listener(l, now),
            ToClient::Usage(u) => self.pending.usage(u),
            ToClient::Head(h) => self.on_head(h, now),
            // The signed answer to a write goes to the hub, which sends it
            // to the controller's sessions (S24).
            ToClient::WriteAck(b) => self.pending.ack(b.0, now),
            // The host's state statement goes to the hub (S25), which
            // checks it and keeps the newest.
            ToClient::State(b) => self.pending.state(b.0),
            // Answers to manifest deliveries and writes that cannot be
            // signed: the hub can make many.
            ToClient::Reply(r) => self.local_line(&r.msg.display()),
            ToClient::Error(e) => self.local_line(&e.display()),
            // Not in the relay stream of sockowld.
            ToClient::Hello(_) | ToClient::Packets(_) | ToClient::Status(_) | ToClient::Dns(_) => {}
        }
    }

    /// A new head: a session to another hub (key, addresses or port) ends,
    /// and the relay dials the new one at once. No head: no fleet, no
    /// session.
    fn local_line(&mut self, text: &str) {
        self.local_lines += 1;
        if log_now(self.local_lines) {
            eprintln!(
                "sockowl-relay: sockowld: {text} (reply {} of this run)",
                self.local_lines
            );
        }
    }

    fn on_head(&mut self, h: Option<VerifiedHead>, now: Instant) {
        let target = h.as_ref().and_then(Target::of);
        if h.is_some() && target.is_none() {
            eprintln!("sockowl-relay: the verified head has no usable hub");
        }
        if self.target() != target {
            if target.is_some() {
                eprintln!(
                    "sockowl-relay: hub of the verified head: {:?}",
                    target.as_ref().map(|t| &t.addrs)
                );
            }
            if self
                .conn
                .as_ref()
                .is_some_and(|c| Some(&c.target) != target.as_ref())
            {
                self.close("the hub of the verified head changed", now);
            }
            if let Some(c) = self.next.take() {
                c.close();
            }
            if let Some((c, ..)) = self.draining.take() {
                c.close();
            }
            self.backoff = DIAL_RETRY;
            self.next_dial = now;
        }
        self.head = h;
    }

    fn on_dialed(&mut self, g: u64, target: Target, r: Result<Box<Dialed>, String>, now: Instant) {
        let d = match r {
            Ok(d) if Some(&target) == self.target().as_ref() => d,
            // The head changed while it dialed.
            Ok(d) => {
                let _ = d.stream.shutdown(Shutdown::Both);
                return;
            }
            Err(e) => {
                eprintln!(
                    "sockowl-relay: no session with the hub ({e}); next try in {}s",
                    self.backoff.as_secs()
                );
                self.retry_later(now);
                return;
            }
        };
        if d.clock_warning {
            eprintln!(
                "sockowl-relay: clock note: the handshake timestamp is more than an hour ahead of this clock (the clock was fast before, or is slow now)"
            );
        }
        let head = self.head.as_ref().map(|h| ManifestHead {
            seq: h.rev,
            hash: h.head,
        });
        let link = match Link::new(d.session, Settings::default(), head, wall_ms(), now) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("sockowl-relay: session with {}: {e}", d.addr);
                let _ = d.stream.shutdown(Shutdown::Both);
                self.retry_later(now);
                return;
            }
        };
        let (out, out_rx) = mpsc::sync_channel(WRITE_QUEUE);
        let (reader, writer) = match (d.stream.try_clone(), d.stream.try_clone()) {
            (Ok(r), Ok(w)) => (r, w),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("sockowl-relay: socket: {e}");
                let _ = d.stream.shutdown(Shutdown::Both);
                self.retry_later(now);
                return;
            }
        };
        let tx = self.tx.clone();
        let rest = d.rest;
        let started = spawn("hub-read", move || read_net(reader, &rest, g, &tx))
            .and_then(|()| spawn("hub-write", move || write_net(writer, &out_rx)));
        if let Err(e) = started {
            // The shutdown ends a thread that started.
            eprintln!("sockowl-relay: {e}");
            let _ = d.stream.shutdown(Shutdown::Both);
            self.retry_later(now);
            return;
        }
        eprintln!("sockowl-relay: connected to the hub at {}", d.addr);
        self.adopt(Conn {
            generation: g,
            link,
            out,
            stream: d.stream,
            target,
            addr: d.addr,
            ready: false,
        });
    }

    /// A new hub session. On a rekey the old session goes on until the new
    /// one has the hub's hello ([`Relay::promote`]).
    fn adopt(&mut self, c: Conn) {
        if self.conn.is_none() {
            self.conn = Some(c);
        } else if let Some(old) = self.next.replace(c) {
            old.close();
        }
    }

    /// The new session of a rekey has the hub's hello: it carries the
    /// updates from now on, and the old one drains.
    fn promote(&mut self, now: Instant) {
        let Some(new) = self.next.take() else { return };
        if let Some(old) = self.conn.replace(new)
            && let Some((d, ..)) = self.draining.replace((old, now, false))
        {
            d.close();
        }
    }

    fn slot_of(&self, g: u64) -> Option<Slot> {
        let is = |c: Option<&Conn>| c.is_some_and(|c| c.generation == g);
        if is(self.conn.as_ref()) {
            Some(Slot::Main)
        } else if is(self.next.as_ref()) {
            Some(Slot::Next)
        } else if is(self.draining.as_ref().map(|(c, ..)| c)) {
            Some(Slot::Draining)
        } else {
            None
        }
    }

    fn conn_mut(&mut self, s: Slot) -> Option<&mut Conn> {
        match s {
            Slot::Main => self.conn.as_mut(),
            Slot::Next => self.next.as_mut(),
            Slot::Draining => self.draining.as_mut().map(|(c, ..)| c),
        }
    }

    /// Ends the session in `s` now.
    fn end(&mut self, s: Slot, why: &str, now: Instant) {
        match s {
            Slot::Main => self.close(why, now),
            Slot::Next => {
                if let Some(c) = self.next.take() {
                    eprintln!(
                        "sockowl-relay: new session with the hub at {} closed: {why}",
                        c.addr
                    );
                    c.close();
                    self.retry_later(now);
                }
            }
            Slot::Draining => {
                if let Some((c, ..)) = self.draining.take() {
                    eprintln!(
                        "sockowl-relay: old session with the hub at {} closed: {why}",
                        c.addr
                    );
                    c.close();
                }
            }
        }
    }

    fn on_net(&mut self, s: Slot, msg: &[u8], now: Instant) {
        let Some(c) = self.conn_mut(s) else { return };
        let msgs = match c.link.receive(msg, now) {
            Ok(m) => m,
            Err(e) => return self.end(s, &e.to_string(), now),
        };
        let up = c.link.is_ready() && !c.ready;
        if up {
            c.ready = true;
            eprintln!("sockowl-relay: session with the hub at {} is up", c.addr);
            self.backoff = DIAL_RETRY;
            if s == Slot::Next {
                self.promote(now);
            }
        }
        for m in msgs {
            match m {
                HubToHostV1::Manifest(bytes) => {
                    if now.saturating_duration_since(self.manifest_window.0)
                        >= Duration::from_secs(1)
                    {
                        self.manifest_window = (now, 0);
                    }
                    if self.manifest_window.1 >= MANIFESTS_PER_SECOND
                        || bytes.0.len() > MAX_MANIFEST
                    {
                        self.dropped_manifests += 1;
                        if log_now(self.dropped_manifests) {
                            eprintln!(
                                "sockowl-relay: {} manifest data of the hub dropped (too many or too large)",
                                self.dropped_manifests
                            );
                        }
                        continue;
                    }
                    self.manifest_window.1 += 1;
                    // sockowld checks the bytes; the head may change.
                    self.deliver(bytes.0);
                    self.head_due = now;
                }
                HubToHostV1::Request(bytes) => {
                    if bytes.0.len() > write::MAX_WRITE_BYTES {
                        self.drop_write("too large");
                    } else if self.writes.len() >= WRITE_QUEUE_LEN {
                        self.drop_write("the queue for sockowld is full");
                    } else {
                        self.writes
                            .push_back(Request::FleetWrite(sockowl_proto::local::Bytes(bytes.0)));
                        self.pass_writes(now);
                    }
                }
                // A head beacon of a controller (S25) shares the rate of
                // the writes, in a queue of its own that goes first
                // (S25-SEC-3); sockowld checks it.
                HubToHostV1::Beacon(bytes) => {
                    if bytes.0.len() > statement::MAX_STATEMENT_BYTES {
                        self.drop_write("too large");
                    } else if self.beacons.len() >= BEACON_QUEUE_LEN {
                        self.drop_write("the beacon queue for sockowld is full");
                    } else {
                        self.beacons
                            .push_back(Request::FleetBeacon(sockowl_proto::local::Bytes(bytes.0)));
                        self.pass_writes(now);
                    }
                }
                // Handled by the link.
                HubToHostV1::NeedSnapshot => {}
            }
        }
    }

    /// Ends the hub session; the next dial waits for the backoff.
    fn close(&mut self, why: &str, now: Instant) {
        if let Some(c) = self.conn.take() {
            eprintln!(
                "sockowl-relay: session with the hub at {} closed: {why}",
                c.addr
            );
            c.close();
            self.retry_later(now);
        }
    }

    fn retry_later(&mut self, now: Instant) {
        self.next_dial = now + self.backoff;
        self.backoff = (self.backoff * 2).min(MAX_DIAL_RETRY);
    }

    fn step(&mut self, now: Instant) {
        if self.local.is_some() && now >= self.head_due {
            self.head_due = now + HEAD_EVERY;
            self.read_head();
        }
        self.pass_writes(now);
        if let Some(c) = self.next.as_mut() {
            // Only its hello and heartbeats until it takes over.
            let r = c.link.poll(now, &mut Pending::default(), wall_secs());
            if let Err(why) = r
                .map_err(|e| e.to_string())
                .and_then(|m| send_out(&c.out, m))
            {
                self.end(Slot::Next, &why, now);
            }
        }
        if let Some((c, since, flushed)) = self.draining.as_mut() {
            if now.saturating_duration_since(*since) > DRAIN_TIMEOUT {
                // Closed at the deadline in any case: its threads end even
                // if the hub reads a few bytes now and then.
                if *flushed {
                    if let Some((c, ..)) = self.draining.take() {
                        c.close();
                    }
                } else {
                    self.end(Slot::Draining, "its queue did not drain in time", now);
                }
            } else if !*flushed {
                let r = c.link.drain(now);
                match r
                    .map_err(|e| e.to_string())
                    .and_then(|m| send_out(&c.out, m))
                {
                    // The writer sends what it has, then stops; the
                    // connection stays open until the deadline.
                    Ok(()) if c.link.queued() == 0 => {
                        *flushed = true;
                        c.out = closed_sender();
                    }
                    Ok(()) => {}
                    Err(why) => self.end(Slot::Draining, &why, now),
                }
            }
        }
        if let Some(c) = self.conn.as_mut() {
            let r = c.link.poll(now, &mut self.pending, wall_secs());
            for n in c.link.take_notes() {
                eprintln!("sockowl-relay: {n}");
            }
            if let Err(why) = r
                .map_err(|e| e.to_string())
                .and_then(|m| send_out(&c.out, m))
            {
                return self.close(&why, now);
            }
            if c.link.needs_rekey(now)
                && self.dialing.is_none()
                && self.next.is_none()
                && now >= self.next_dial
            {
                self.dial();
            }
        } else if self.dialing.is_none()
            && self.next.is_none()
            && now >= self.next_dial
            && self.target().is_some()
        {
            self.dial();
        }
    }

    fn dial(&mut self) {
        let Some(target) = self.target() else { return };
        self.generation += 1;
        let g = self.generation;
        self.dialing = Some(g);
        let (key, store, tx) = (self.key.clone(), self.store.clone(), self.tx.clone());
        let started = spawn("dial", move || {
            let r = dial(&target, &key, store);
            let _ = tx.send(Event::Dialed(g, target, r));
        });
        if let Err(e) = started {
            eprintln!("sockowl-relay: {e}");
            self.dialing = None;
            self.retry_later(Instant::now());
        }
    }

    /// The writer of the `sockowld` connection, if it still runs.
    fn local_out(&mut self) -> Option<LocalOut> {
        let (_, out) = self.local.as_ref()?;
        if out.is_closed() {
            // The writer failed; the reader then ends and connects again.
            self.local = None;
            return None;
        }
        Some(out.clone())
    }

    /// Asks `sockowld` for the head; never dropped, never waits.
    fn read_head(&mut self) {
        if let Some(out) = self.local_out() {
            out.read_head();
        }
    }

    /// Passes the waiting beacons, then the waiting writes to `sockowld`,
    /// at most WRITES_PER_SECOND in any second. Without a `sockowld`
    /// connection they wait.
    fn pass_writes(&mut self, now: Instant) {
        while let Some(t) = self.writes_passed.front()
            && now.saturating_duration_since(*t) >= Duration::from_secs(1)
        {
            self.writes_passed.pop_front();
        }
        while self.writes_passed.len() < WRITES_PER_SECOND && self.local_out().is_some() {
            let Some(w) = self.beacons.pop_front().or_else(|| self.writes.pop_front()) else {
                break;
            };
            self.writes_passed.push_back(now);
            self.pass(w, "signed writes and beacons");
        }
    }

    /// A signed write or a beacon of the hub that does not go on.
    fn drop_write(&mut self, why: &str) {
        self.dropped_writes += 1;
        if log_now(self.dropped_writes) {
            eprintln!(
                "sockowl-relay: {} signed writes or beacons of the hub dropped ({why})",
                self.dropped_writes
            );
        }
    }

    /// Hands manifest data to the writer of the `sockowld` connection;
    /// never waits. A full queue drops it.
    fn deliver(&mut self, bytes: Vec<u8>) {
        self.pass(
            Request::DeliverManifest(sockowl_proto::local::Bytes(bytes)),
            "manifest deliveries",
        );
    }

    /// Hands a request with hub data to the writer of the `sockowld`
    /// connection; never waits. A full queue drops it.
    fn pass(&mut self, req: Request, what: &str) {
        let Some(out) = self.local_out() else { return };
        let Some(line) = request_line(req) else {
            return;
        };
        if !out.push(line) {
            self.dropped_requests += 1;
            if log_now(self.dropped_requests) {
                eprintln!(
                    "sockowl-relay: {} {what} to sockowld dropped: it reads too slowly",
                    self.dropped_requests
                );
            }
        }
    }
}

/// Writes the requests to `sockowld` until the relay closes the queue or a
/// write fails; then closes the connection, so the reader connects again.
fn write_local(mut w: UnixStream, out: &LocalOut) {
    while let Some(line) = out.next() {
        if let Err(e) = w.write_all(&line) {
            eprintln!("sockowl-relay: write to sockowld: {e}");
            break;
        }
    }
    out.close();
    let _ = w.shutdown(Shutdown::Both);
}

/// Connects to `sockowld` again and again; each connection gets a new
/// generation.
fn local_thread(socket: &Path, tx: &SyncSender<Event>) {
    let mut wait = LOCAL_RETRY;
    let mut last = String::new();
    for g in 1u64.. {
        let (why, worked) = local_session(socket, g, tx);
        if worked {
            wait = LOCAL_RETRY;
            if tx.send(Event::LocalDown(g, why.clone())).is_err() {
                return;
            }
        } else if why != last {
            // A daemon that is down is logged once, not every try.
            eprintln!("sockowl-relay: sockowld: {why}");
        }
        last = why;
        std::thread::sleep(wait);
        wait = (wait * 2).min(MAX_LOCAL_RETRY);
    }
}

/// One connection to `sockowld`: the hello, then each line as an event.
/// Returns why it ended and whether the hello was done.
fn local_session(socket: &Path, g: u64, tx: &SyncSender<Event>) -> (String, bool) {
    let stream = match UnixStream::connect(socket) {
        Ok(s) => s,
        Err(e) => return (format!("connect {}: {e}", socket.display()), false),
    };
    let r = (|| {
        let mut w = stream.try_clone()?;
        let mut hello = serde_json::to_vec(&ToDaemon::Hello(Hello {
            version: VERSION,
            light: false,
        }))?;
        hello.push(b'\n');
        w.write_all(&hello)?;
        stream.set_read_timeout(Some(LOCAL_TIMEOUT))?;
        w.set_write_timeout(Some(LOCAL_TIMEOUT))?;
        Ok::<_, Box<dyn std::error::Error>>(w)
    })();
    let w = match r {
        Ok(w) => w,
        Err(e) => return (format!("hello: {e}"), false),
    };
    let mut lines = BufReader::new(stream);
    match read_line(&mut lines) {
        Ok(ToClient::Hello(h)) if h.version == VERSION => {}
        Ok(ToClient::Hello(h)) => {
            return (
                format!(
                    "sockowld speaks protocol {}, this relay {VERSION}",
                    h.version
                ),
                false,
            );
        }
        Ok(ToClient::Error(e)) => return (format!("refused: {}", e.display()), false),
        Ok(_) => return ("no hello".into(), false),
        Err(e) => return (format!("no hello: {e}"), false),
    }
    if let Err(e) = lines.get_ref().set_read_timeout(None) {
        return (format!("socket: {e}"), false);
    }
    if tx.send(Event::LocalUp(g, w)).is_err() {
        return ("relay stops".into(), true);
    }
    loop {
        match read_line(&mut lines) {
            Ok(m) => {
                if tx.send(Event::Local(g, Box::new(m))).is_err() {
                    return ("relay stops".into(), true);
                }
            }
            Err(e) => return (e, true),
        }
    }
}

/// The next line of `sockowld`, at most [`MAX_REPLY_LINE`] bytes.
fn read_line(r: &mut BufReader<UnixStream>) -> Result<ToClient, String> {
    let mut buf = Vec::new();
    let n = r
        .by_ref()
        .take(MAX_REPLY_LINE as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => "sockowld does not answer".to_string(),
            _ => format!("read: {e}"),
        })?;
    if n == 0 || buf.last() != Some(&b'\n') {
        return Err(if buf.len() > MAX_REPLY_LINE {
            "line too long".into()
        } else {
            "sockowld closed the connection".into()
        });
    }
    serde_json::from_slice(&buf).map_err(|e| format!("bad line: {e}"))
}

/// Dials the hub addresses of `target` in order; the first handshake that
/// works wins.
fn dial(
    target: &Target,
    key: &StaticKey,
    mut store: FileTimestampStore,
) -> Result<Box<Dialed>, String> {
    let mut errs = Vec::new();
    for ip in &target.addrs {
        let addr = SocketAddr::new(*ip, target.port);
        match handshake(addr, &target.hub, key, &mut store) {
            Ok(d) => return Ok(Box::new(d)),
            Err(e) => errs.push(format!("{addr}: {e}")),
        }
    }
    Err(errs.join("; "))
}

/// TCP connect and the Noise handshake. Before message 2 has proved the
/// hub's key, only the bytes of message 2 are read (`StreamReader::response`
/// stops at its end).
fn handshake(
    addr: SocketAddr,
    hub: &[u8; 32],
    key: &StaticKey,
    store: &mut FileTimestampStore,
) -> Result<Dialed, String> {
    let mut s =
        TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let _ = s.set_nodelay(true);
    let start = |store: &mut FileTimestampStore| {
        Initiator::start(key, hub, store, Tai64N::now(), Instant::now())
    };
    let (init, m1) = match start(store) {
        // Another process of this key sent the same or a later timestamp:
        // start again, which reads the new value.
        Err(HandshakeError::Store(e)) if e.kind() == ErrorKind::AlreadyExists => start(store),
        r => r,
    }
    .map_err(|e| format!("handshake: {e}"))?;
    let clock_warning = init.clock_warning();
    // No message 2 for a timestamp far ahead: offer the reset.
    let no_answer = |e: String| {
        if clock_warning {
            format!("{e}; {}", clock_hint(hub))
        } else {
            e
        }
    };
    let sent = Instant::now();
    let m1 = frame::prefixed(&m1).map_err(|e| e.to_string())?;
    s.write_all(&m1).map_err(|e| format!("send: {e}"))?;
    s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut reader = StreamReader::response(sent);
    let mut buf = [0u8; 4096];
    let (m2, rest) = loop {
        let n = s
            .read(&mut buf)
            .map_err(|e| no_answer(format!("read: {e}")))?;
        if n == 0 {
            return Err(no_answer("closed before message 2".into()));
        }
        let (used, msg) = reader
            .feed(&buf[..n], Instant::now())
            .map_err(|e| e.to_string())?;
        if let Some(m) = msg {
            break (m, buf[used..n].to_vec());
        }
    };
    let session = init
        .finish(&m2, Instant::now())
        .map_err(|e| format!("handshake: {e}"))?;
    s.set_read_timeout(None).map_err(|e| e.to_string())?;
    Ok(Dialed {
        stream: s,
        session,
        addr,
        rest,
        clock_warning,
    })
}

/// Reads the transport messages of one hub connection (length and
/// bounds only; the link decrypts them).
fn read_net(mut s: TcpStream, rest: &[u8], g: u64, tx: &SyncSender<Event>) {
    let mut reader = StreamReader::transport();
    let mut feed = |mut data: &[u8]| -> Result<(), String> {
        while !data.is_empty() {
            let (n, msg) = reader
                .feed(data, Instant::now())
                .map_err(|e| e.to_string())?;
            data = &data[n..];
            if let Some(m) = msg {
                tx.send(Event::Net(g, Ok(m)))
                    .map_err(|_| String::from("relay stops"))?;
            }
        }
        Ok(())
    };
    let mut buf = vec![0u8; 64 * 1024];
    let mut r = feed(rest);
    while r.is_ok() {
        r = match s.read(&mut buf) {
            Ok(0) => Err("the hub closed the connection".into()),
            Ok(n) => feed(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(()),
            Err(e) => Err(format!("read: {e}")),
        };
    }
    if let Err(why) = r {
        let _ = tx.send(Event::Net(g, Err(why)));
    }
}

/// Writes the transport messages of one hub connection until the link
/// drops its sender or a write fails.
fn write_net(mut s: TcpStream, rx: &Receiver<Vec<u8>>) {
    if s.set_write_timeout(Some(NET_WRITE_TIMEOUT)).is_err() {
        return;
    }
    for m in rx {
        if s.write_all(&m).is_err() {
            break;
        }
    }
    let _ = s.shutdown(Shutdown::Both);
}

fn wall_ms() -> u64 {
    sockowl_fleet::clock::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn wall_secs() -> u64 {
    wall_ms() / 1000
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
