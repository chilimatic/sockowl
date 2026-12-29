//! `sockowl-relay`: reads the local `sockowld` and talks to the hub.
//!
//! Runs as the user `sockowl-relay` (`dist/sockowl-relay.service`). It
//! asks `sockowld` for the verified manifest head (`ReadVerifiedHead`),
//! dials the hub addresses of the head in order, and keeps one Noise
//! session with the hub. It reads `sockowld`'s snapshots and log events
//! (the read-only relay stream of `sockowld`) and sends them as updates at
//! the steady rate of the transport. Manifest data from the hub goes to
//! `sockowld` as bytes (`DeliverManifest`); `sockowld` checks it. Signed
//! writes and beacons of the hub are dropped: no write passes before
//! step S23.
//!
//! Threads: one reads `sockowld`, one dials, and one reads and one writes
//! each hub connection. The main loop owns all state and never waits for
//! the network: it gets every input as an [`Event`].
//!
//! Usage: `sockowl-relay [--socket PATH] [--key PATH] [--state DIR]`.
//! The key is the host's Noise key file (`relay-noise.key`), by default
//! from `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`). The state
//! directory (default `$STATE_DIRECTORY`) holds the last sent handshake
//! timestamp per hub key.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::time::{Duration, Instant, UNIX_EPOCH};

use sockowl_fleet::{KeyKind, keyfile, keys};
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
/// Manifest deliveries per transport update of the hub at most; more are
/// dropped (`sockowld` checks at most 4 per second).
const MANIFESTS_PER_UPDATE: usize = 4;
/// Events from the threads waiting for the main loop.
const EVENTS: usize = 256;
/// Longest time the main loop waits without a wakeup.
const MAX_WAIT: Duration = Duration::from_secs(1);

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
    fn close(self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

struct Args {
    socket: PathBuf,
    key: PathBuf,
    state: PathBuf,
}

fn parse_args() -> Result<Args, String> {
    const USAGE: &str = "usage: sockowl-relay [--socket PATH] [--key PATH] [--state DIR]";
    let key_dir = std::env::var_os("CREDENTIALS_DIRECTORY")
        .map_or_else(|| PathBuf::from(keys::SYSTEM_DIR), PathBuf::from);
    let state = std::env::var("STATE_DIRECTORY")
        .ok()
        .and_then(|s| s.split(':').next().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE));
    let mut a = Args {
        socket: PathBuf::from(DEFAULT_SOCKET),
        key: key_dir.join(keys::RELAY_NOISE_KEY),
        state,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let slot = match arg.as_str() {
            "--socket" => &mut a.socket,
            "--key" => &mut a.key,
            "--state" => &mut a.state,
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("unknown argument {arg:?}\n{USAGE}")),
        };
        *slot = it.next().map(PathBuf::from).ok_or(USAGE)?;
    }
    Ok(a)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let key = match keyfile::read_plain(&args.key, KeyKind::Noise)
        .map_err(|e| e.to_string())
        .and_then(|s| StaticKey::new(s).map_err(|e| e.to_string()))
    {
        Ok(k) => Arc::new(k),
        Err(e) => {
            eprintln!("sockowl-relay: Noise key {}: {e}", args.key.display());
            return ExitCode::FAILURE;
        }
    };
    let (tx, rx) = mpsc::sync_channel(EVENTS);
    let local_tx = tx.clone();
    let socket = args.socket.clone();
    std::thread::spawn(move || local_thread(&socket, &local_tx));
    let now = Instant::now();
    let mut relay = Relay {
        key,
        store: FileTimestampStore::new(args.state.join(TIMESTAMPS)),
        tx,
        local: None,
        head: None,
        head_due: now,
        pending: Pending::default(),
        conn: None,
        dialing: None,
        generation: 0,
        next_dial: now,
        backoff: DIAL_RETRY,
        dropped_writes: 0,
    };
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
    local: Option<(u64, UnixStream)>,
    head: Option<VerifiedHead>,
    head_due: Instant,
    pending: Pending,
    conn: Option<Conn>,
    /// The generation of the dial that runs.
    dialing: Option<u64>,
    generation: u64,
    next_dial: Instant,
    backoff: Duration,
    /// Signed writes and beacons of the hub dropped so far.
    dropped_writes: u64,
}

impl Relay {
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
        } else if self.dialing.is_none() && self.target().is_some() {
            t = t.min(self.next_dial);
        }
        if self.local.is_some() {
            t = t.min(self.head_due);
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
                self.local = Some((g, w));
                self.head_due = now;
            }
            Event::Local(g, m) if self.local.as_ref().is_some_and(|(l, _)| *l == g) => {
                self.on_local(*m, now);
            }
            Event::LocalDown(g, why) => {
                if self.local.as_ref().is_some_and(|(l, _)| *l == g) {
                    self.local = None;
                }
                eprintln!("sockowl-relay: sockowld: {why}");
            }
            Event::Dialed(g, target, r) if self.dialing == Some(g) => {
                self.dialing = None;
                self.on_dialed(g, target, r, now);
            }
            Event::Net(g, r) if self.conn.as_ref().is_some_and(|c| c.generation == g) => match r {
                Ok(msg) => self.on_net(&msg, now),
                Err(why) => self.close(&why, now),
            },
            // Of a connection that is gone.
            Event::Local(..) | Event::Dialed(..) | Event::Net(..) => {}
        }
    }

    fn on_local(&mut self, m: ToClient, now: Instant) {
        match m {
            ToClient::Snapshot(s) => self.pending.snapshot(s, now, wall_secs()),
            ToClient::Log(events) => self.pending.log(events, now),
            ToClient::Alert(text) => self.pending.alert(text, now),
            ToClient::Listener(l) => self.pending.listener(l, now),
            ToClient::Usage(u) => self.pending.usage(u),
            ToClient::Head(h) => self.on_head(h, now),
            ToClient::Reply(r) => eprintln!("sockowl-relay: sockowld: {}", r.msg.display()),
            ToClient::Error(e) => eprintln!("sockowl-relay: sockowld: {}", e.display()),
            // Not in the relay stream of sockowld.
            ToClient::Hello(_) | ToClient::Packets(_) | ToClient::Status(_) | ToClient::Dns(_) => {}
        }
    }

    /// A new head: a session to another hub (key, addresses or port) ends,
    /// and the relay dials the new one at once. No head: no fleet, no
    /// session.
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
        std::thread::spawn(move || read_net(reader, &rest, g, &tx));
        std::thread::spawn(move || write_net(writer, &out_rx));
        eprintln!("sockowl-relay: connected to the hub at {}", d.addr);
        // A rekey: the new session replaces the old one.
        if let Some(old) = self.conn.take() {
            old.close();
        }
        self.conn = Some(Conn {
            generation: g,
            link,
            out,
            stream: d.stream,
            target,
            addr: d.addr,
            ready: false,
        });
    }

    fn on_net(&mut self, msg: &[u8], now: Instant) {
        let Some(c) = self.conn.as_mut() else { return };
        let msgs = match c.link.receive(msg, now) {
            Ok(m) => m,
            Err(e) => return self.close(&e.to_string(), now),
        };
        if c.link.is_ready() && !c.ready {
            c.ready = true;
            self.backoff = DIAL_RETRY;
            eprintln!("sockowl-relay: session with the hub at {} is up", c.addr);
        }
        let mut manifests = 0;
        for m in msgs {
            match m {
                HubToHostV1::Manifest(bytes) => {
                    manifests += 1;
                    if manifests > MANIFESTS_PER_UPDATE || bytes.0.len() > MAX_MANIFEST {
                        eprintln!(
                            "sockowl-relay: manifest data of the hub dropped (too many or too large)"
                        );
                        continue;
                    }
                    // sockowld checks the bytes; the head may change.
                    self.local_send(Request::DeliverManifest(sockowl_proto::local::Bytes(
                        bytes.0,
                    )));
                    self.head_due = now;
                }
                HubToHostV1::Request(_) | HubToHostV1::Beacon(_) => {
                    self.dropped_writes += 1;
                    if self.dropped_writes.is_power_of_two() {
                        eprintln!(
                            "sockowl-relay: {} signed writes or beacons of the hub dropped: no write passes in this version",
                            self.dropped_writes
                        );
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
            self.local_send(Request::ReadVerifiedHead);
        }
        if let Some(c) = self.conn.as_mut() {
            let r = c.link.poll(now, &mut self.pending, wall_secs());
            for n in c.link.take_notes() {
                eprintln!("sockowl-relay: {n}");
            }
            match r {
                Ok(msgs) => {
                    for m in msgs {
                        match c.out.try_send(m) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                return self.close("the hub takes no data", now);
                            }
                            Err(TrySendError::Disconnected(_)) => {
                                return self.close("write to the hub failed", now);
                            }
                        }
                    }
                }
                Err(e) => return self.close(&e.to_string(), now),
            }
            if c.link.needs_rekey(now) && self.dialing.is_none() && now >= self.next_dial {
                self.dial();
            }
        } else if self.dialing.is_none() && now >= self.next_dial && self.target().is_some() {
            self.dial();
        }
    }

    fn dial(&mut self) {
        let Some(target) = self.target() else { return };
        self.generation += 1;
        let g = self.generation;
        self.dialing = Some(g);
        let (key, store, tx) = (self.key.clone(), self.store.clone(), self.tx.clone());
        std::thread::spawn(move || {
            let r = dial(&target, &key, store);
            let _ = tx.send(Event::Dialed(g, target, r));
        });
    }

    /// Sends a request to `sockowld`. A failed write ends the connection;
    /// the reader thread then connects again.
    fn local_send(&mut self, req: Request) {
        let Some((_, w)) = self.local.as_mut() else {
            return;
        };
        let mut line = match serde_json::to_vec(&ToDaemon::Request(req)) {
            Ok(l) => l,
            Err(e) => return eprintln!("sockowl-relay: request: {e}"),
        };
        line.push(b'\n');
        if let Err(e) = w.write_all(&line) {
            eprintln!("sockowl-relay: write to sockowld: {e}");
            let _ = w.shutdown(Shutdown::Both);
            self.local = None;
        }
    }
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
    let sent = Instant::now();
    let m1 = frame::prefixed(&m1).map_err(|e| e.to_string())?;
    s.write_all(&m1).map_err(|e| format!("send: {e}"))?;
    s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut reader = StreamReader::response(sent);
    let mut buf = [0u8; 4096];
    let (m2, rest) = loop {
        let n = s.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("closed before message 2".into());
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
