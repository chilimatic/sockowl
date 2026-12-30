//! `sockowld`: runs the monitor as root and serves UIs over a Unix socket.
//!
//! One JSON object per line (see proto). The socket is root:sockowl 0660;
//! each peer is checked again with SO_PEERCRED: the fleet relay and
//! aggregator users first (they are in the group too, but may send only
//! fleet requests), then root or a member of the group. The main thread
//! owns the Monitor; one thread per client reads
//! its requests, another writes to it from an `Outbox`. A new snapshot
//! replaces an unsent one, so a slow client costs one snapshot of memory.
//! A client whose other lines pile up, or that does not read for
//! WRITE_TIMEOUT, is dropped: it can never stall the monitor.

use std::{
    collections::{HashMap, VecDeque},
    ffi::CString,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
        io::{AsRawFd, FromRawFd, OwnedFd},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError},
    },
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail};
use clap::Parser;

use crate::{
    engine::Engine,
    monitor::{self, Monitor},
    probe::{Kernel, PIN_DIR},
    proto::{self, Request, ToClient, ToDaemon},
};

/// Privileged part of sockowl: counts traffic, enforces rules and serves
/// the sockowl UI over a Unix socket.
#[derive(Parser)]
#[command(version)]
struct DaemonArgs {
    #[command(flatten)]
    monitor: monitor::Args,
    /// Socket the UIs connect to.
    #[arg(long, value_name = "PATH", default_value = proto::DEFAULT_SOCKET)]
    socket: PathBuf,
    /// Group whose members may connect. If it does not exist, only root can.
    #[arg(long, default_value = "sockowl")]
    group: String,
    /// Connection log: new connections and denials, JSON lines.
    #[arg(long, value_name = "PATH", default_value = crate::connlog::DEFAULT_PATH)]
    log: PathBuf,
    /// Write no connection log.
    #[arg(long)]
    no_log: bool,
    /// Traffic per program and day.
    #[arg(long, value_name = "PATH", default_value = crate::usage::DEFAULT_PATH)]
    usage: PathBuf,
    /// Count no traffic per program and day.
    #[arg(long)]
    no_usage: bool,
    /// Known devices on the LANs.
    #[arg(long, value_name = "PATH", default_value = crate::devices::DEFAULT_PATH)]
    devices: PathBuf,
    /// Find no devices: no ARP requests, no Devices tab.
    #[arg(long)]
    no_devices: bool,
}

/// The user of the fleet relay (`sockowl-relay`, step S17).
const RELAY_USER: &str = "sockowl-relay";
/// The user of a site aggregator (phase 3b).
const AGGREGATOR_USER: &str = "sockowl-aggregator";

/// Local TCP port sockowld never blocks unless --guard-port says otherwise.
const DEFAULT_GUARD_PORT: u16 = 22;
/// UIs connected at most; more are refused.
const MAX_CLIENTS: usize = 16;
/// Rule changes a user that is not root may send at once, and per second
/// after that, over all its connections: on a fleet host each one is a
/// ledger entry on the disk, so one user cannot fill the disk or the main
/// loop.
const RULE_CHANGE_BURST: f64 = 30.0;
const RULE_CHANGES_PER_SEC: f64 = 2.0;
/// Connections of the relay at most, and of the aggregator at most. They
/// have slots of their own: a relay cannot take the slots of the UIs.
const MAX_SERVICE_CONNS: usize = 2;
/// Lines other than snapshots queued per client (packets every 50 ms,
/// replies, status): a client this far behind is stuck.
const CLIENT_QUEUE: usize = 256;
/// Bytes of those lines queued per client at most.
const CLIENT_BYTES: usize = 16 << 20;
/// A client that takes no data for this long is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Requests and client events waiting for the main loop. A client that
/// sends faster waits: its reader thread blocks.
const REQUEST_QUEUE: usize = 64;
/// Requests carried out before one snapshot goes out.
const REQUEST_BATCH: usize = 32;
/// Longest wait for a client's hello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest the main loop sleeps, so a stop signal is seen soon.
const MAX_WAIT: Duration = Duration::from_millis(500);

static STOP: AtomicBool = AtomicBool::new(false);
/// `RestartKeepRules`: stop as for a restart and exit with
/// `RESTART_EXIT`.
static KEEP_RULES: AtomicBool = AtomicBool::new(false);
/// The exit code of `RestartKeepRules` (EX_TEMPFAIL): a failure, so
/// `Restart=on-failure` starts `sockowld` again.
const RESTART_EXIT: i32 = 75;
static HUP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// SIGHUP (`systemctl reload sockowld`, a closed terminal) reads the host
/// block lists again. It never removes the rules.
extern "C" fn on_hup(_: libc::c_int) {
    HUP.store(true, Ordering::Relaxed);
}

/// Lines waiting for one client.
#[derive(Default)]
struct Outbox {
    state: Mutex<OutState>,
    ready: Condvar,
}

#[derive(Default)]
struct OutState {
    /// The line and whether it is a snapshot.
    lines: VecDeque<(Arc<str>, bool)>,
    /// Bytes of the lines that are not snapshots.
    bytes: usize,
    closed: bool,
}

impl Outbox {
    /// Queues a line. A snapshot replaces an unsent older snapshot. False
    /// if the client is gone or too far behind: drop it.
    fn push(&self, line: Arc<str>, snapshot: bool) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.closed {
            return false;
        }
        if snapshot {
            s.lines.retain(|(_, snap)| !snap);
        } else {
            let others = s.lines.iter().filter(|(_, snap)| !snap).count();
            if others >= CLIENT_QUEUE || s.bytes + line.len() > CLIENT_BYTES {
                return false;
            }
            s.bytes += line.len();
        }
        s.lines.push_back((line, snapshot));
        self.ready.notify_one();
        true
    }

    /// The next line. Waits for one. None after `close`.
    fn pop(&self) -> Option<Arc<str>> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if s.closed {
                return None;
            }
            if let Some((line, snapshot)) = s.lines.pop_front() {
                if !snapshot {
                    s.bytes -= line.len();
                }
                return Some(line);
            }
            s = self.ready.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.closed = true;
        s.lines.clear();
        self.ready.notify_all();
    }
}

/// Which lines a client gets besides the answers to its own requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stream {
    /// A UI: everything.
    Full,
    /// The notifier: questions and messages only.
    Light,
    /// The relay: read only, the stream it sends to the hub. Snapshots
    /// with flows, the connection log, alerts, listeners, usage, state
    /// statements and write answers; no packets, no DNS log, no status
    /// lines, no backlog.
    Relay,
    /// The aggregator: its hello and its answers, nothing else.
    Answers,
}

impl Stream {
    /// The stream of `peer`; `light` is the hello's flag.
    fn of(peer: Peer, light: bool) -> Stream {
        match peer {
            Peer::Relay => Stream::Relay,
            Peer::Aggregator => Stream::Answers,
            Peer::Root | Peer::Group if light => Stream::Light,
            Peer::Root | Peer::Group => Stream::Full,
        }
    }

    /// Whether a line for every client goes to this one.
    fn gets(self, msg: &ToClient) -> bool {
        match self {
            // State statements and write answers that are not a reply
            // (a write that waited for its head) are for the relay only.
            Stream::Full => !matches!(msg, ToClient::State(_) | ToClient::WriteAck(_)),
            Stream::Light => !matches!(msg, ToClient::Packets(_) | ToClient::Dns(_) | ToClient::Log(_) | ToClient::Usage(_) | ToClient::State(_) | ToClient::WriteAck(_)),
            Stream::Relay => matches!(msg, ToClient::Snapshot(_) | ToClient::Log(_) | ToClient::Alert(_) | ToClient::Listener(_) | ToClient::Usage(_) | ToClient::State(_) | ToClient::WriteAck(_)),
            Stream::Answers => false,
        }
    }
}

enum Incoming {
    Joined { id: u64, out: Arc<Outbox>, stream: Stream },
    /// `user`: the user name of the client's socket peer (SO_PEERCRED).
    Request { id: u64, req: Request, user: Arc<str> },
    Left(u64),
}

/// Entry point of the `sockowld` binary.
pub fn run() -> anyhow::Result<()> {
    let mut args = DaemonArgs::parse();
    // A daemon started by systemd has no SSH session to guard: guard the
    // SSH port, so a rule can never lock the admin out.
    if args.monitor.guard_ports.is_empty() {
        args.monitor.guard_ports.push(DEFAULT_GUARD_PORT);
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("sockowld must run as root");
    }
    let gid = group_id(&args.group);
    if gid.is_none() {
        eprintln!("warning: group {} does not exist: only root can connect", args.group);
    }
    let access = Access { gid, relay: service_uid(RELAY_USER), aggregator: service_uid(AGGREGATOR_USER) };
    // First the socket: it also makes sure no other sockowld runs, whose
    // pins the load below would remove.
    let listener = bind(&args.socket, gid, access.relay)?;
    let (mut mon, warnings) = match Monitor::new(&args.monitor, Some(Path::new(PIN_DIR))) {
        Ok(m) => m,
        Err(e) => {
            let _ = std::fs::remove_file(&args.socket);
            return Err(e);
        }
    };
    if !args.no_log {
        mon.conn_log = Some(crate::connlog::ConnLog::new(&args.log, gid));
    }
    mon.alerts.path = Some(crate::monitor::COUNTRIES_PATH.into());
    mon.alerts.gid = gid;
    if !args.no_usage {
        let (u, err) = crate::usage::Usage::new(&args.usage, gid);
        if let Some(e) = err {
            eprintln!("sockowld: {e}");
        }
        mon.usage = Some(u);
    }
    if !args.no_devices {
        let (d, err) = crate::devices::Discovery::start(Some(args.devices.clone()), gid);
        if let Some(e) = err {
            eprintln!("sockowld: {e}");
        }
        mon.discovery = Some(d);
    }
    let mut warnings = warnings;
    // Before READY: the fleet guard entries are in force with the rules.
    // The private files of the time before the fleet; their writes use
    // the fleet mode from the start of the fleet on.
    let log_old = crate::connlog::rotated(&args.log);
    let private = [
        args.log.as_path(),
        log_old.as_path(),
        args.usage.as_path(),
        &args.usage.with_file_name(crate::usage::HISTORY_FILE),
        args.devices.as_path(),
        Path::new(crate::monitor::COUNTRIES_PATH),
        Path::new(crate::monitor::BLOCKED_PATH),
    ];
    let mut fleet = load_fleet(&mut mon, &private, &mut warnings);
    // Start messages: problems and the rules file summary.
    for w in &warnings {
        eprintln!("sockowld: {w}");
    }
    eprintln!("sockowld: listening on {}", args.socket.display());
    // Programs, pins and rules are in force now: systemd may start the
    // network (Type=notify, Before=network-pre.target).
    notify_ready();
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(sig, on_signal as *const () as libc::sighandler_t) };
    }
    // SAFETY: as above.
    unsafe { libc::signal(libc::SIGHUP, on_hup as *const () as libc::sighandler_t) };
    let (tx, rx) = mpsc::sync_channel(REQUEST_QUEUE);
    std::thread::spawn(move || accept(listener, access, tx, Arc::new(Conns::default())));
    let mut engine = Engine::new(mon, args.monitor.interval());
    let result = serve(&mut engine, &rx, &warnings, &mut fleet);
    // A clean stop: the kernel side goes with the process. A restart and a
    // crash leave the pins, and with them the rules: the next sockowld takes
    // them over when its own rules are in force, so no moment without them.
    let keep = KEEP_RULES.load(Ordering::Relaxed);
    let restart = keep || own_unit().is_some_and(|u| restart_pending(&u));
    if !restart {
        engine.mon.probe.unpin();
    }
    if let Some(e) = engine.mon.usage.as_mut().and_then(|u| u.save(Instant::now(), true)) {
        eprintln!("sockowld: {e}");
    }
    if let Some(e) = engine.mon.alerts.save(Instant::now(), true) {
        eprintln!("sockowld: {e}");
    }
    if let Some(e) = engine.mon.save_blocked(Path::new(crate::monitor::BLOCKED_PATH), gid, Instant::now()) {
        eprintln!("sockowld: {e}");
    }
    if let Some(e) = engine.mon.discovery.as_mut().and_then(|d| d.save(Instant::now(), true)) {
        eprintln!("sockowld: {e}");
    }
    let _ = std::fs::remove_file(&args.socket);
    if restart {
        eprintln!("sockowld: stopped for a restart, the rules stay in force until the new sockowld takes over");
    } else {
        eprintln!("sockowld: stopped, rules removed");
    }
    if keep {
        // As after a crash: `Restart=on-failure` starts sockowld again.
        let _ = std::io::stderr().flush();
        std::process::exit(RESTART_EXIT);
    }
    result
}

/// The systemd service this process runs in, from /proc/self/cgroup.
fn own_unit() -> Option<String> {
    let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    unit_of_cgroup(&text)
}

/// `0::/system.slice/sockowld.service` -> `sockowld.service`.
fn unit_of_cgroup(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix("0::")).and_then(|p| p.rsplit('/').find(|c| c.ends_with(".service"))).map(str::to_string)
}

/// Is systemd restarting the unit right now? Asked at the stop: a restart
/// job (also try-restart and reload-or-restart) is still listed while the
/// old process ends.
fn restart_pending(unit: &str) -> bool {
    std::process::Command::new("systemctl")
        .args(["list-jobs", "--no-legend", "--no-pager", unit])
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|o| restart_job(&String::from_utf8_lossy(&o.stdout), unit))
}

/// Does the `systemctl list-jobs` output hold a restart job of the unit?
fn restart_job(list: &str, unit: &str) -> bool {
    list.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 3 && f[1] == unit && f[2].ends_with("restart")
    })
}

fn serve<K: Kernel>(engine: &mut Engine<K>, rx: &Receiver<Incoming>, warnings: &[String], fleet: &mut Fleet) -> anyhow::Result<()> {
    let mut clients: HashMap<u64, Client> = HashMap::new();
    while !STOP.load(Ordering::Relaxed) {
        if fleet_round(fleet, &mut engine.mon) {
            send(&mut clients, None, &engine.snapshot());
        }
        for m in fleet_out(fleet) {
            send(&mut clients, None, &m);
        }
        if HUP.swap(false, Ordering::Relaxed) {
            if let Some(msg) = fleet_reload(fleet, &mut engine.mon) {
                eprintln!("sockowld: SIGHUP: {msg}");
            }
            let msg = engine.mon.reload_blocklists();
            eprintln!("sockowld: SIGHUP: {msg}");
            send(&mut clients, None, &ToClient::Status(msg));
            send(&mut clients, None, &engine.snapshot());
        }
        let mut next = rx.recv_timeout(engine.wait().min(MAX_WAIT));
        // Requests that wait together get one snapshot, not one each.
        let mut changed = false;
        for _ in 0..REQUEST_BATCH {
            match next {
                Ok(Incoming::Joined { id, out, stream }) => {
                    let hello = ToClient::Hello {
                        version: proto::VERSION,
                        interval_ms: engine.interval().as_millis() as u64,
                        warnings: warnings.to_vec(),
                    };
                    match stream {
                        Stream::Answers => {
                            out.push(proto::line(&hello).into(), false);
                        }
                        // The relay sends only what happens from now on.
                        Stream::Relay | Stream::Light => welcome(&out, stream, &hello, engine.mon.snapshot(), &[]),
                        Stream::Full => welcome(&out, stream, &hello, engine.mon.snapshot(), &engine.mon.catch_up()),
                    }
                    clients.insert(id, Client { out, stream });
                }
                Ok(Incoming::Request { id, req: Request::RestartKeepRules, .. }) => {
                    // Root only (Peer::may_send). The reply goes out before
                    // the stop; the loop ends at its next check.
                    send(&mut clients, Some(id), &ToClient::Reply { req: Request::RestartKeepRules, msg: "restarting, the rules stay in force".into() });
                    KEEP_RULES.store(true, Ordering::Relaxed);
                    STOP.store(true, Ordering::Relaxed);
                }
                Ok(Incoming::Request { id, req, user }) => {
                    if let Some((m, fleet_changed)) = fleet_request(fleet, &req, &mut engine.mon) {
                        changed |= fleet_changed;
                        if let Some(m) = m {
                            send(&mut clients, Some(id), &m);
                        }
                    } else {
                        changed = true;
                        for m in engine.request_quiet(req, &user) {
                            let to = matches!(m, ToClient::Reply { .. }).then_some(id);
                            send(&mut clients, to, &m);
                        }
                    }
                }
                Ok(Incoming::Left(id)) => {
                    if let Some(c) = clients.remove(&id) {
                        c.out.close();
                    }
                }
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => bail!("socket listener stopped"),
            }
            next = match rx.try_recv() {
                Ok(m) => Ok(m),
                Err(TryRecvError::Empty) => Err(RecvTimeoutError::Timeout),
                Err(TryRecvError::Disconnected) => Err(RecvTimeoutError::Disconnected),
            };
        }
        if changed {
            send(&mut clients, None, &engine.snapshot());
        }
        let msgs = engine.step(Instant::now());
        let t = Instant::now();
        for m in &msgs {
            match m {
                ToClient::Status(s) => eprintln!("sockowld: {s}"),
                ToClient::Listener(l) => eprintln!("sockowld: {}", crate::monitor::listen::describe(l)),
                ToClient::Alert(a) => eprintln!("sockowld: alert: {a}"),
                _ => {}
            }
            send(&mut clients, None, m);
        }
        if !msgs.is_empty() {
            engine.mon.prof.add("send to clients (JSON)", t);
        }
    }
    for c in clients.values() {
        c.out.close();
    }
    Ok(())
}

/// A connected UI.
struct Client {
    out: Arc<Outbox>,
    stream: Stream,
}

/// The first lines to a new client: the hello, a snapshot, then the
/// backlog (DNS log, connection log, usage), which a light client never
/// gets. Later lines come through `send`.
fn welcome(out: &Outbox, stream: Stream, hello: &ToClient, snap: proto::Snapshot, backlog: &[ToClient]) {
    out.push(proto::line(hello).into(), false);
    let snap = if stream == Stream::Light { snap.light() } else { snap };
    out.push(proto::line(&ToClient::Snapshot(Box::new(snap))).into(), true);
    for m in backlog.iter().filter(|m| stream.gets(m)) {
        out.push(proto::line(m).into(), false);
    }
}

/// Sends to one client or all. Drops clients that are gone or too far
/// behind.
fn send(clients: &mut HashMap<u64, Client>, to: Option<u64>, msg: &ToClient) {
    if clients.is_empty() {
        return;
    }
    let snapshot = matches!(msg, ToClient::Snapshot(_));
    // A light client gets no packets, no DNS log, no connection log and
    // no usage, and a snapshot with only the questions; the relay and the
    // aggregator get less (`Stream::gets`). Each line is made once, and
    // only if needed.
    let mut full: Option<Arc<str>> = None;
    let mut light: Option<Arc<str>> = None;
    clients.retain(|id, c| {
        if to.is_some_and(|t| t != *id) || (to.is_none() && !c.stream.gets(msg)) {
            return true;
        }
        let line = match (c.stream, msg) {
            (Stream::Light, ToClient::Snapshot(s)) => {
                light.get_or_insert_with(|| proto::line(&ToClient::Snapshot(Box::new(s.light()))).into()).clone()
            }
            _ => full.get_or_insert_with(|| proto::line(msg).into()).clone(),
        };
        if c.out.push(line, snapshot) {
            return true;
        }
        eprintln!("sockowld: client {id} gone or too slow, dropped");
        c.out.close();
        false
    });
}

/// The fleet of this host (cargo feature `fleet`): None without a pin
/// file, so a host in no fleet runs as before.
#[cfg(feature = "fleet")]
type Fleet = Option<crate::fleet::DaemonFleet>;
/// Without the cargo feature `fleet` there is no fleet.
#[cfg(not(feature = "fleet"))]
struct Fleet;

/// Reads the pinned fleet and the verified head and puts its guard entries
/// and the relay's addresses in force. Messages go to `warnings`.
#[cfg(feature = "fleet")]
fn load_fleet<K: Kernel>(mon: &mut Monitor<K>, private: &[&Path], warnings: &mut Vec<String>) -> Fleet {
    let now = Instant::now();
    let paths = sockowl_fleet::host::HostPaths::default();
    // A fleet host (a pin file, even a broken fleet config): its rules and
    // private files are root 0600 from now on.
    if paths.config.join(sockowl_fleet::host::PIN_FILE).exists() {
        crate::rulefile::set_fleet_host(true);
        warnings.extend(mon.tighten_rule_files());
        warnings.extend(private.iter().filter_map(|p| crate::rulefile::tighten_private(p).err()));
    }
    let (mut fleet, notes) = crate::fleet::DaemonFleet::load(paths.clone(), crate::fleet::RelayAllow::spawn(crate::fleet::busctl_runner()), now);
    warnings.extend(notes);
    if let Some(f) = fleet.as_mut() {
        warnings.extend(f.apply(mon, now));
        f.start_ledger(crate::ledger::LedgerHost::start(&paths.config, &paths.state));
    }
    fleet
}

#[cfg(not(feature = "fleet"))]
fn load_fleet<K: Kernel>(_: &mut Monitor<K>, _: &[&Path], _: &mut Vec<String>) -> Fleet {
    Fleet
}

/// Each round of the main loop; whether the guard entries changed (a kept
/// manifest version applied).
#[cfg(feature = "fleet")]
fn fleet_round<K: Kernel>(fleet: &mut Fleet, mon: &mut Monitor<K>) -> bool {
    let Some(f) = fleet.as_mut() else {
        return false;
    };
    let now = Instant::now();
    f.tick(now);
    let ledger = f.ledger_round(mon, now);
    let kept = f.retry_kept(mon, now);
    f.statement_round(mon, now) | kept | ledger
}

/// Lines for the relay stream that are no reply (S25): state statements
/// and the signed answers of writes that waited for a newer head.
#[cfg(feature = "fleet")]
fn fleet_out(fleet: &mut Fleet) -> Vec<ToClient> {
    fleet.as_mut().map(|f| f.take_out()).unwrap_or_default()
}

#[cfg(not(feature = "fleet"))]
fn fleet_out(_: &mut Fleet) -> Vec<ToClient> {
    Vec::new()
}

/// SIGHUP: the host ledger checks the rules file for an edit.
#[cfg(feature = "fleet")]
fn fleet_reload<K: Kernel>(fleet: &mut Fleet, mon: &mut Monitor<K>) -> Option<String> {
    fleet.as_mut()?.reload(mon)
}

#[cfg(not(feature = "fleet"))]
fn fleet_reload<K: Kernel>(_: &mut Fleet, _: &mut Monitor<K>) -> Option<String> {
    None
}

#[cfg(not(feature = "fleet"))]
fn fleet_round<K: Kernel>(_: &mut Fleet, _: &mut Monitor<K>) -> bool {
    false
}

/// Answers a fleet request (for the asking client only) and says whether
/// the snapshot changed. None for every other request.
fn fleet_request<K: Kernel>(fleet: &mut Fleet, req: &Request, mon: &mut Monitor<K>) -> Option<(Option<ToClient>, bool)> {
    #[cfg(feature = "fleet")]
    if let Some(f) = fleet.as_mut() {
        return f.request(req, mon, Instant::now());
    }
    #[cfg(not(feature = "fleet"))]
    let _ = (fleet, mon);
    let why = if cfg!(feature = "fleet") { "this host is in no fleet" } else { "this sockowld is built without fleet support" };
    match req {
        Request::ReadVerifiedHead => Some((Some(ToClient::Head(None)), false)),
        Request::DeliverManifest(_) => Some((Some(ToClient::Reply { req: Request::DeliverManifest(Vec::new()), msg: why.into() }), false)),
        Request::OpenLedger => Some((Some(ToClient::Reply { req: Request::OpenLedger, msg: why.into() }), false)),
        Request::FleetWrite(_) => Some((Some(fleet_write_reply(why.into())), false)),
        Request::FleetBeacon(_) => Some((Some(ToClient::Reply { req: Request::FleetBeacon(Vec::new()), msg: why.into() }), false)),
        _ => None,
    }
}

/// The reply to a fleet write. It names the write with an empty
/// `FleetWrite`, not with its bytes.
pub(crate) fn fleet_write_reply(msg: String) -> ToClient {
    ToClient::Reply { req: Request::FleetWrite(Vec::new()), msg }
}

/// Binds the socket: root:group 0660, or root 0600 without the group. A
/// socket left by a crashed daemon is replaced; a running daemon or any
/// other file at the path is an error.
/// Tells systemd that the start is done (sd_notify READY=1), when it
/// started sockowld with Type=notify. Without NOTIFY_SOCKET nothing
/// happens. A failure is only a warning: systemd then times out the start.
fn notify_ready() {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    if let Err(e) = send_notify(&path, b"READY=1") {
        eprintln!("sockowld: warning: telling systemd that the start is done failed: {e:#}");
    }
}

fn send_notify(path: &std::ffi::OsStr, msg: &[u8]) -> anyhow::Result<()> {
    use std::os::{linux::net::SocketAddrExt, unix::ffi::OsStrExt, unix::net::SocketAddr};
    let bytes = path.as_bytes();
    // '@' names a socket in the abstract namespace.
    let addr = match bytes.strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(Path::new(path))?,
    };
    let sock = std::os::unix::net::UnixDatagram::unbound()?;
    sock.send_to_addr(msg, &addr).context("send to NOTIFY_SOCKET")?;
    Ok(())
}

fn bind(path: &Path, gid: Option<u32>, relay: Option<u32>) -> anyhow::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            if UnixStream::connect(path).is_ok() {
                bail!("sockowld already runs: {} answers", path.display());
            }
            std::fs::remove_file(path).with_context(|| format!("remove stale {}", path.display()))?;
        }
        Ok(_) => bail!("{} exists and is not a socket", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_socket_dir(path)?,
        Err(e) => return Err(e).with_context(|| format!("check {}", path.display())),
    }
    // Created 0600: nobody else can connect before the group is set.
    // SAFETY: umask has no preconditions; restored right after.
    let old = unsafe { libc::umask(0o177) };
    let bound = UnixListener::bind(path);
    unsafe { libc::umask(old) };
    let listener = bound.with_context(|| format!("bind {}", path.display()))?;
    if let Some(gid) = gid {
        open_group(path, gid, relay)?;
    }
    Ok(listener)
}

/// Creates the directory of the socket if it is missing: systemd makes
/// /run/sockowl (RuntimeDirectory), a sockowld started by hand does not.
/// Mode 0755: the socket itself limits access to group sockowl.
fn create_socket_dir(path: &Path) -> anyhow::Result<()> {
    let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return Ok(());
    };
    match std::fs::DirBuilder::new().mode(0o755).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e).with_context(|| format!("create {}", dir.display())),
    }
}

/// Gives the group access to the socket just bound at `path`. Works on
/// the file itself, never through a symlink: with --socket in a directory
/// others can write, a swapped path must not hand some other file to the
/// group.
fn open_group(path: &Path, gid: u32, relay: Option<u32>) -> anyhow::Result<()> {
    let c = CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: valid C string. O_PATH opens without reading or following.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("open {}", path.display()));
    }
    // SAFETY: fd is a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: zeroed stat buffer, valid fd.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("fstat socket");
    }
    // Our socket is root's: anything else was put there by someone else.
    if st.st_mode & libc::S_IFMT != libc::S_IFSOCK || st.st_uid != 0 {
        bail!("{} changed after bind: not sockowld's socket", path.display());
    }
    // SAFETY: valid fd and empty C string with AT_EMPTY_PATH.
    if unsafe { libc::fchownat(fd.as_raw_fd(), c"".as_ptr(), 0, gid, libc::AT_EMPTY_PATH) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("chown {}", path.display()));
    }
    // chmod through the descriptor: /proc/self/fd/N names this inode.
    std::fs::set_permissions(format!("/proc/self/fd/{}", fd.as_raw_fd()), std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("chmod {}", path.display()))?;
    // The relay opens the socket through an ACL entry of its own: it is
    // not in the group, so it cannot read the connection log or the usage
    // and device files (step S19). Only the relay: no package makes the
    // aggregator user yet.
    if let Some(uid) = relay
        && let Err(e) = grant_users(&fd, &[uid])
    {
        eprintln!(
            "warning: no ACL on {} for {RELAY_USER}: {e}; the relay cannot connect: check that the file system of /run supports POSIX ACLs, then restart sockowld",
            path.display()
        );
    }
    Ok(())
}

/// Sets the access ACL of the file of `fd` (an `O_PATH` descriptor) to
/// owner rw, group rw, rw for each of `uids`, nothing for others: the
/// file mode stays 0660.
fn grant_users(fd: &OwnedFd, uids: &[u32]) -> std::io::Result<()> {
    let acl = socket_acl(uids);
    let p = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    // SAFETY: valid C strings and a buffer of acl.len() bytes.
    let r = unsafe { libc::setxattr(p.as_ptr(), c"system.posix_acl_access".as_ptr(), acl.as_ptr().cast(), acl.len(), 0) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A POSIX access ACL in the kernel's xattr format (version 2, then
/// entries of tag u16, permissions u16, id u32, sorted by tag and id).
fn socket_acl(uids: &[u32]) -> Vec<u8> {
    const USER_OBJ: u16 = 0x01;
    const USER: u16 = 0x02;
    const GROUP_OBJ: u16 = 0x04;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;
    const RW: u16 = 6;
    const NO_ID: u32 = u32::MAX;
    let mut uids = uids.to_vec();
    uids.sort_unstable();
    uids.dedup();
    let mut entries = vec![(USER_OBJ, RW, NO_ID)];
    entries.extend(uids.into_iter().map(|u| (USER, RW, u)));
    entries.extend([(GROUP_OBJ, RW, NO_ID), (MASK, RW, NO_ID), (OTHER, 0, NO_ID)]);
    let mut b = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        b.extend_from_slice(&tag.to_le_bytes());
        b.extend_from_slice(&perm.to_le_bytes());
        b.extend_from_slice(&id.to_le_bytes());
    }
    b
}

/// The uid of the fleet service user `name`: only a local user
/// (`/etc/passwd`, not a directory service through NSS) with a system uid
/// (1 to `SYS_UID_MAX` of `/etc/login.defs`, default 999). A directory
/// account with that name gets nothing.
fn service_uid(name: &str) -> Option<u32> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    let defs = std::fs::read_to_string("/etc/login.defs").unwrap_or_default();
    local_system_uid(&passwd, &defs, name)
}

fn local_system_uid(passwd: &str, login_defs: &str, name: &str) -> Option<u32> {
    let max = login_defs
        .lines()
        .find_map(|l| l.trim().strip_prefix("SYS_UID_MAX")?.trim().parse::<u32>().ok())
        .unwrap_or(999);
    let uid = passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next() == Some(name)).then(|| f.nth(1)?.parse::<u32>().ok())?
    })?;
    (1..=max).contains(&uid).then_some(uid)
}

fn group_id(name: &str) -> Option<u32> {
    let c = CString::new(name).ok()?;
    // SAFETY: valid C string; the result is read at once, before any
    // other call that could reuse getgrnam's static buffer (the accept
    // thread starts later).
    let g = unsafe { libc::getgrnam(c.as_ptr()) };
    // SAFETY: non-null pointer to a group entry.
    (!g.is_null()).then(|| unsafe { (*g).gr_gid })
}

/// Open connections, each kind with its own limit.
#[derive(Default)]
struct Conns {
    clients: AtomicUsize,
    relay: AtomicUsize,
    aggregator: AtomicUsize,
    /// The rule change budget of each uid: it outlives the connections,
    /// so a new connection gets no new burst.
    budgets: Budgets,
}

/// One [`RuleBudget`] per peer uid.
type Budgets = Mutex<HashMap<u32, RuleBudget>>;

impl Conns {
    /// The counter and the limit of `peer`.
    fn of(&self, peer: Peer) -> (&AtomicUsize, usize) {
        match peer {
            Peer::Relay => (&self.relay, MAX_SERVICE_CONNS),
            Peer::Aggregator => (&self.aggregator, MAX_SERVICE_CONNS),
            Peer::Root | Peer::Group => (&self.clients, MAX_CLIENTS),
        }
    }
}

/// Who may connect: the group, and the uids of the fleet service users
/// at the start of sockowld ([`service_uid`]).
#[derive(Clone, Copy, Debug, Default)]
struct Access {
    gid: Option<u32>,
    relay: Option<u32>,
    aggregator: Option<u32>,
}

/// Who is on the other end of a connection, from SO_PEERCRED. Never from
/// a field of a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Peer {
    /// `sockowl-relay`: manifest data, the verified head, signed writes
    /// and head beacons of the hub (`FleetWrite`, `FleetBeacon`, checked
    /// by `sockowld` itself); it reads the snapshot and log stream
    /// (`Stream::Relay`).
    Relay,
    /// `sockowl-aggregator`: the verified head only.
    Aggregator,
    Root,
    /// A member of the group: every request but `DeliverManifest`,
    /// `FleetWrite`, `FleetBeacon` and the root requests
    /// `RestartKeepRules` and `OpenLedger`.
    Group,
}

impl Peer {
    fn may_send(self, req: &Request) -> bool {
        match self {
            Peer::Relay => matches!(req, Request::DeliverManifest(_) | Request::ReadVerifiedHead | Request::FleetWrite(_) | Request::FleetBeacon(_)),
            Peer::Aggregator => matches!(req, Request::ReadVerifiedHead),
            Peer::Root => true,
            Peer::Group => !matches!(req, Request::DeliverManifest(_) | Request::FleetWrite(_) | Request::FleetBeacon(_) | Request::RestartKeepRules | Request::OpenLedger),
        }
    }

    /// Longest line: the relay and root may deliver a manifest.
    fn max_line(self) -> u64 {
        match self {
            Peer::Relay | Peer::Root => sockowl_proto::limits::MAX_RELAY_LINE as u64,
            Peer::Aggregator | Peer::Group => proto::MAX_REQUEST_LINE,
        }
    }
}

fn accept(listener: UnixListener, access: Access, tx: SyncSender<Incoming>, conns: Arc<Conns>) {
    let mut next_id = 0u64;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        next_id += 1;
        let (id, tx, conns) = (next_id, tx.clone(), conns.clone());
        std::thread::spawn(move || {
            if let Err(e) = client(stream, id, access, crate::procmap::user_name, &tx, &conns) {
                eprintln!("sockowld: client {id}: {e:#}");
            }
        });
    }
}

/// Serves one connection: checks the peer, reads its hello, starts its
/// writer, then forwards its requests until it leaves. `name_of` gives the
/// user name of a uid now, for each connection: a service user made or
/// made again after the start of sockowld is known all the same.
fn client(stream: UnixStream, id: u64, access: Access, name_of: fn(u32) -> String, tx: &SyncSender<Incoming>, conns: &Conns) -> anyhow::Result<()> {
    let refuse = |mut s: &UnixStream, why: &str| {
        let _ = s.write_all(proto::line(&ToClient::Error(why.into())).as_bytes());
    };
    let cred = peer_cred(&stream)?;
    let name = name_of(cred.uid);
    let Some(peer) = allowed(&cred, &name, &peer_groups(&stream)?, access) else {
        refuse(&stream, "not allowed: root or group sockowl only");
        bail!("refused uid {} ({name}) pid {}", cred.uid, cred.pid);
    };
    let (count, max) = conns.of(peer);
    if count.fetch_add(1, Ordering::SeqCst) >= max {
        count.fetch_sub(1, Ordering::SeqCst);
        refuse(&stream, "too many clients");
        bail!("refused: too many clients of kind {peer:?}");
    }
    let user: Arc<str> = name.into();
    let result = session(stream, id, peer, tx, &user, (&conns.budgets, cred.uid));
    count.fetch_sub(1, Ordering::SeqCst);
    let _ = tx.send(Incoming::Left(id));
    result
}

/// A light client (the notifier) answers questions and saves the rules of
/// an "always" answer. Root may also send its two root requests on a light
/// session: `sockowl fleet enable` does, so it gets no snapshot stream.
fn light_may_send(peer: Peer, req: &Request) -> bool {
    matches!(req, Request::Answer { .. } | Request::SaveRules) || (peer == Peer::Root && matches!(req, Request::RestartKeepRules | Request::OpenLedger))
}

/// True for a request that can change the rules (a ledger entry on a fleet
/// host). An answer "once" makes no rule.
fn changes_rules(req: &Request) -> bool {
    matches!(
        req,
        Request::ToggleBlock(_)
            | Request::RemoveRule { .. }
            | Request::SetRuleTimer { .. }
            | Request::BlockHost { .. }
            | Request::RemoveHost(_)
            | Request::LoadProfile(_)
            | Request::Answer { answer: crate::app::Answer::Rule { .. }, .. }
            | Request::SetLimit { .. }
            | Request::AddRules { .. }
            // A write transaction too (no entry): the budget keeps a
            // member from forcing reloads in a loop (S22 review R2-2).
            | Request::ReloadBlocklists
    )
}

/// A token bucket for the rule changes of one uid.
struct RuleBudget {
    tokens: f64,
    last: Instant,
}

impl RuleBudget {
    fn new(now: Instant) -> RuleBudget {
        RuleBudget { tokens: RULE_CHANGE_BURST, last: now }
    }

    fn take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + dt * RULE_CHANGES_PER_SEC).min(RULE_CHANGE_BURST);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

fn session(stream: UnixStream, id: u64, peer: Peer, tx: &SyncSender<Incoming>, user: &Arc<str>, (budgets, uid): (&Budgets, u32)) -> anyhow::Result<()> {
    let mut lines = BufReader::new(stream.try_clone()?);
    let max = peer.max_line();
    stream.set_read_timeout(Some(HELLO_TIMEOUT))?;
    let light = match read_request(&mut lines, max)? {
        Some(ToDaemon::Hello { version, light }) if version == proto::VERSION => light,
        Some(ToDaemon::Hello { version, .. }) => {
            let why = format!("protocol {version} not supported, sockowld speaks {}", proto::VERSION);
            let _ = (&stream).write_all(proto::line(&ToClient::Error(why.clone())).as_bytes());
            bail!(why);
        }
        _ => bail!("no hello"),
    };
    stream.set_read_timeout(None)?;
    let out = Arc::new(Outbox::default());
    let writer = stream.try_clone()?;
    writer.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let queue = out.clone();
    std::thread::spawn(move || write_lines(writer, &queue));
    let refuse = out.clone();
    tx.send(Incoming::Joined { id, out, stream: Stream::of(peer, light) })?;
    let may_change = || {
        let now = Instant::now();
        let mut b = budgets.lock().unwrap_or_else(|p| p.into_inner());
        b.entry(uid).or_insert_with(|| RuleBudget::new(now)).take(now)
    };
    while let Some(msg) = read_request(&mut lines, max)? {
        match msg {
            // The relay and the aggregator send only their fleet requests;
            // the peer uid says who they are. The relay reads the stream
            // (`Stream::Relay`) but changes nothing.
            ToDaemon::Request(req) if !peer.may_send(&req) => bail!("request not allowed for {peer:?}"),
            // A light client (the notifier) answers questions and saves the
            // rules of an "always" answer; nothing else.
            ToDaemon::Request(req) if light && !light_may_send(peer, &req) => bail!("request not allowed for a light client"),
            // Root is never limited: it must always be able to fix the rules.
            ToDaemon::Request(req) if peer != Peer::Root && changes_rules(&req) && !may_change() => {
                refuse.push(proto::line(&ToClient::Error("too many rule changes: wait a moment and try again".into())).into(), false);
            }
            ToDaemon::Request(req) => tx.send(Incoming::Request { id, req, user: user.clone() })?,
            ToDaemon::Hello { .. } => bail!("second hello"),
        }
    }
    Ok(())
}

/// Writes queued lines until the outbox closes (client dropped) or the
/// socket fails or times out; then shuts the socket so the reader ends
/// too, and the main loop drops the client.
fn write_lines(mut stream: UnixStream, out: &Outbox) {
    while let Some(line) = out.pop() {
        if stream.write_all(line.as_bytes()).is_err() {
            break;
        }
    }
    out.close();
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// The next line, parsed as a wire struct and converted. None at the end
/// of the stream. Lines longer than `max` and malformed lines are errors.
fn read_request(r: &mut BufReader<UnixStream>, max: u64) -> anyhow::Result<Option<ToDaemon>> {
    let mut buf = Vec::new();
    let n = r.by_ref().take(max).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') {
        bail!("line too long or cut off");
    }
    let msg: sockowl_proto::local::ToDaemonV8 = serde_json::from_slice(&buf).context("malformed line")?;
    // Fail closed: no lossy exe path reaches the rules.
    if let sockowl_proto::local::ToDaemonV8::Request(r) = &msg {
        proto::check_exact_exes(r).map_err(anyhow::Error::msg)?;
    }
    Ok(Some(msg.into()))
}

fn peer_cred(s: &UnixStream) -> anyhow::Result<libc::ucred> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid socket fd; cred and len describe a ucred-sized buffer.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if r != 0 {
        return Err(std::io::Error::last_os_error()).context("SO_PEERCRED");
    }
    Ok(cred)
}

/// Groups of the peer when it connected (SO_PEERGROUPS, kernel 4.13).
/// Taken from the socket, not from /proc: no pid reuse race.
fn peer_groups(s: &UnixStream) -> anyhow::Result<Vec<u32>> {
    let mut groups = vec![0 as libc::gid_t; 64];
    loop {
        let mut len = (groups.len() * size_of::<libc::gid_t>()) as libc::socklen_t;
        // SAFETY: valid socket fd; groups and len describe the buffer.
        let r = unsafe {
            libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERGROUPS, groups.as_mut_ptr().cast(), &mut len)
        };
        if r == 0 {
            groups.truncate(len as usize / size_of::<libc::gid_t>());
            return Ok(groups);
        }
        let e = std::io::Error::last_os_error();
        // ERANGE: len holds the size needed.
        if e.raw_os_error() != Some(libc::ERANGE) || groups.len() >= 65_536 {
            return Err(e).context("SO_PEERGROUPS");
        }
        groups.resize((len as usize / size_of::<libc::gid_t>()).max(groups.len() * 2), 0);
    }
}

/// Who the peer is, from its uid and `name`, the user name of that uid at
/// connect time: root (uid 0, whatever its name); then a fleet service
/// user, by its name and the uid that `access` resolved at start (a name
/// with another uid is refused); then a member of the group (primary or
/// supplementary). A group member with another name that starts with
/// `sockowl-` is refused: it is a service user this sockowld does not
/// know, and must not get the rights of a UI. None: not allowed. The
/// socket's file mode already enforces the group; this is the second
/// check.
fn allowed(cred: &libc::ucred, name: &str, groups: &[u32], access: Access) -> Option<Peer> {
    if cred.uid == 0 {
        return Some(Peer::Root);
    }
    match name {
        RELAY_USER => return (access.relay == Some(cred.uid)).then_some(Peer::Relay),
        AGGREGATOR_USER => return (access.aggregator == Some(cred.uid)).then_some(Peer::Aggregator),
        n if n.starts_with("sockowl-") => return None,
        _ => {}
    }
    let gid = access.gid?;
    (cred.gid == gid || groups.contains(&gid)).then_some(Peer::Group)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relay_gets_an_acl_entry_on_the_socket() {
        let acl = socket_acl(&[2000, 1000, 2000]);
        assert_eq!(acl.len(), 4 + 6 * 8, "owner, two users, group, mask, other");
        assert_eq!(&acl[..4], &2u32.to_le_bytes());
        let e = |i: usize| {
            let x = &acl[4 + i * 8..12 + i * 8];
            (u16::from_le_bytes([x[0], x[1]]), u16::from_le_bytes([x[2], x[3]]), u32::from_le_bytes([x[4], x[5], x[6], x[7]]))
        };
        assert_eq!(e(0), (0x01, 6, u32::MAX));
        assert_eq!((e(1), e(2)), ((0x02, 6, 1000), (0x02, 6, 2000)), "sorted, each once");
        assert_eq!((e(3), e(4), e(5)), ((0x04, 6, u32::MAX), (0x10, 6, u32::MAX), (0x20, 0, u32::MAX)));

        // On a real socket of this user (no root needed). A file system
        // without ACLs (EOPNOTSUPP) cannot show it.
        let dir = std::env::temp_dir().join(format!("sockowld-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("s.sock");
        let _l = UnixListener::bind(&path).unwrap();
        let c = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: valid C string.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        assert!(fd >= 0);
        // SAFETY: a new descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        match grant_users(&fd, &[me.wrapping_add(1)]) {
            Ok(()) => {
                let mut buf = [0u8; 256];
                // SAFETY: valid C strings and buffer.
                let n = unsafe { libc::getxattr(c.as_ptr(), c"system.posix_acl_access".as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
                assert_eq!(&buf[..usize::try_from(n).unwrap()], &socket_acl(&[me.wrapping_add(1)])[..]);
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o660, "the mask is the group's bits");
            }
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EOPNOTSUPP), "{e}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_restart_job_keeps_the_rules() {
        assert_eq!(unit_of_cgroup("0::/system.slice/sockowld.service\n").as_deref(), Some("sockowld.service"));
        assert_eq!(unit_of_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"), None);
        let jobs = "1234 sockowld.service restart running\n1240 other.service start waiting\n";
        assert!(restart_job(jobs, "sockowld.service"));
        assert!(!restart_job("1234 sockowld.service stop running\n", "sockowld.service"), "a stop removes the rules");
        assert!(restart_job("7 sockowld.service try-restart running\n", "sockowld.service"));
        assert!(!restart_job(jobs, "other.service"));
        assert!(!restart_job("", "sockowld.service"));
    }

    #[test]
    fn supplementary_groups() {
        let me = libc::ucred { pid: std::process::id() as i32, uid: 1000, gid: 1000 };
        assert_eq!(allowed(&me, "alice", &[973], g(None)), None, "no group: root only");
        assert_eq!(allowed(&me, "alice", &[], g(Some(1000))), Some(Peer::Group), "primary group");
        assert_eq!(allowed(&me, "alice", &[10, 973], g(Some(973))), Some(Peer::Group), "supplementary group");
        assert_eq!(allowed(&me, "alice", &[10, 973], g(Some(97))), None);
        assert_eq!(allowed(&libc::ucred { uid: 0, ..me }, "root", &[], g(None)), Some(Peer::Root));
        let (a, _b) = UnixStream::pair().unwrap();
        peer_groups(&a).expect("SO_PEERGROUPS works on a socket pair");
    }

    #[test]
    fn a_light_client_gets_questions_only() {
        let mut clients = HashMap::new();
        clients.insert(1, Client { out: Arc::new(Outbox::default()), stream: Stream::Full });
        clients.insert(2, Client { out: Arc::new(Outbox::default()), stream: Stream::Light });
        let mut snap = crate::proto::Snapshot {
            collector: crate::collector::Collector::new(1),
            names: Default::default(),
            rules: Default::default(),
            questions: Vec::new(),
            capture: None,
            devices: Vec::new(),
            exe_paths: Default::default(),
        };
        snap.rules.default = crate::rules::Action::Deny;
        send(&mut clients, None, &ToClient::Snapshot(Box::new(snap)));
        send(&mut clients, None, &ToClient::Packets(Vec::new()));
        send(&mut clients, None, &ToClient::Status("s".into()));
        let lines = |id| {
            let c: &Client = &clients[&id];
            std::iter::from_fn(|| {
                let st = c.out.state.lock().unwrap();
                let empty = st.lines.is_empty();
                drop(st);
                if empty { None } else { c.out.pop() }
            })
            .collect::<Vec<_>>()
        };
        let full = lines(1);
        assert_eq!(full.len(), 3);
        assert!(full[0].contains("\"default\":\"Deny\""), "{}", full[0]);
        let light = lines(2);
        assert_eq!(light.len(), 2, "no packets: {light:?}");
        assert!(light[0].contains("\"default\":\"Allow\"") && light[1].contains("Status"), "{light:?}");
    }

    /// A new full client gets the backlog after the hello and the
    /// snapshot, then the live lines; a light client gets neither.
    #[test]
    fn a_new_client_catches_up_then_gets_live_log_and_usage() {
        let snap = || crate::proto::Snapshot {
            collector: crate::collector::Collector::new(1),
            names: Default::default(),
            rules: Default::default(),
            questions: Vec::new(),
            capture: None,
            devices: Vec::new(),
            exe_paths: Default::default(),
        };
        let entry = |port| crate::connlog::Entry {
            time: "2026-12-26T10:00:00Z".into(),
            event: "new".into(),
            dir: "out".into(),
            proto: "tcp".into(),
            remote: "192.0.2.1".parse().unwrap(),
            port,
            host: String::new(),
            pid: 1,
            comm: "curl".into(),
            exe: String::new(),
            ppid: 0,
            parent: String::new(),
            bytes: [0, 0],
        };
        let usage = crate::usage::UsageUpdate { today: "2026-12-26".into(), file: Default::default() };
        let hello = ToClient::Hello { version: proto::VERSION, interval_ms: 1000, warnings: Vec::new() };
        let backlog = [ToClient::Log(vec![entry(1)]), ToClient::Usage(usage.clone())];
        let mut clients = HashMap::new();
        for (id, stream) in [(1, Stream::Full), (2, Stream::Light)] {
            let out = Arc::new(Outbox::default());
            welcome(&out, stream, &hello, snap(), &backlog);
            clients.insert(id, Client { out, stream });
        }
        send(&mut clients, None, &ToClient::Log(vec![entry(2)]));
        send(&mut clients, None, &ToClient::Usage(usage));
        send(&mut clients, None, &ToClient::Status("s".into()));
        let lines = |id| {
            let c: &Client = &clients[&id];
            std::iter::from_fn(|| {
                let empty = c.out.state.lock().unwrap().lines.is_empty();
                if empty { None } else { c.out.pop() }
            })
            .collect::<Vec<_>>()
        };
        let kinds = |lines: Vec<Arc<str>>| lines.iter().map(|l| l.split('"').nth(1).unwrap_or_default().to_string()).collect::<Vec<_>>();
        let full = lines(1);
        assert_eq!(kinds(full.clone()), ["Hello", "Snapshot", "Log", "Usage", "Log", "Usage", "Status"]);
        assert!(full[2].contains("\"port\":1,") && full[4].contains("\"port\":2,"), "backlog, then live: {full:?}");
        assert_eq!(kinds(lines(2)), ["Hello", "Snapshot", "Status"], "a light client gets no log and no usage");
    }

    #[test]
    fn outbox_keeps_one_snapshot_and_limits_the_rest() {
        let out = Outbox::default();
        assert!(out.push("s1".into(), true));
        assert!(out.push("p1".into(), false));
        assert!(out.push("s2".into(), true));
        assert_eq!(out.pop().as_deref(), Some("p1"));
        assert_eq!(out.pop().as_deref(), Some("s2"), "older snapshot replaced");
        for _ in 0..CLIENT_QUEUE {
            assert!(out.push("p".into(), false));
        }
        assert!(!out.push("p".into(), false), "too far behind");
        assert!(out.push("s3".into(), true), "a snapshot always fits");
        out.close();
        assert_eq!(out.pop(), None);
        assert!(!out.push("p".into(), false), "closed");
    }

    /// An exe path in a request is the exact path: one that is not UTF-8
    /// closes the connection, never becomes a rule for the U+FFFD file.
    #[test]
    fn requests_with_an_exe_that_is_not_utf8_are_refused() {
        use sockowl_proto::{RawStr, local as w};
        let bad = || RawStr::from_bytes(b"/usr/bin/x\xffy".to_vec());
        let good = || RawStr::from("/usr/bin/cu\u{200b}rl");
        let m = |exe| w::Match { net: None, proto: None, ports: None, exe: Some(exe), dir: None };
        let reqs = |e: fn() -> RawStr| {
            [
                w::RequestV8::ToggleBlock(w::BlockTarget::Exe(e())),
                w::RequestV8::ToggleBlock(w::BlockTarget::Quic(e())),
                w::RequestV8::SetLimit { exe: e(), up_mb: Some(1.0), down_mb: Some(1.0) },
                w::RequestV8::StartCapture { target: w::Target::Process { pid: 7, comm: "x".into(), exe: e() }, replace: None },
                w::RequestV8::AddRules {
                    action: w::Action::Allow,
                    rules: vec![(m(good()), "".into()), (m(e()), "".into())],
                    time: w::RuleTime::Always,
                    place: w::Place::Bottom,
                    source: w::RuleSource::Local,
                },
            ]
        };
        for (e, ok) in [(bad as fn() -> RawStr, false), (good, true)] {
            for req in reqs(e) {
                let (a, b) = UnixStream::pair().unwrap();
                let mut r = BufReader::new(b);
                (&a).write_all(proto::line(&w::ToDaemonV8::Request(req.clone())).as_bytes()).unwrap();
                let got = read_request(&mut r, proto::MAX_REQUEST_LINE);
                assert_eq!(got.is_ok(), ok, "{req:?}: {got:?}");
                if !ok {
                    assert!(got.unwrap_err().to_string().contains("not UTF-8"));
                }
            }
        }
    }

    #[test]
    fn request_lines_are_limited_and_checked() {
        let (a, b) = UnixStream::pair().unwrap();
        let mut r = BufReader::new(b);
        let mut w = &a;
        w.write_all(b"{\"Hello\":{\"version\":1}}\n").unwrap();
        w.write_all(b"{\"Request\":\"SaveRules\"}\n").unwrap();
        w.write_all(b"not json\n").unwrap();
        assert_eq!(read_request(&mut r, proto::MAX_REQUEST_LINE).unwrap(), Some(ToDaemon::Hello { version: 1, light: false }), "light is optional");
        assert_eq!(read_request(&mut r, proto::MAX_REQUEST_LINE).unwrap(), Some(ToDaemon::Request(Request::SaveRules)));
        assert!(read_request(&mut r, proto::MAX_REQUEST_LINE).is_err(), "malformed");
        let long = vec![b'x'; proto::MAX_REQUEST_LINE as usize + 10];
        let t = std::thread::spawn(move || {
            let _ = (&a).write_all(&long);
        });
        assert!(read_request(&mut r, proto::MAX_REQUEST_LINE).is_err(), "too long");
        drop(r);
        t.join().unwrap();
    }

    /// What a session forwarded to the main loop, and how it ended.
    fn run_session(name_of: fn(u32) -> String, gid: Option<u32>, lines: &[String]) -> (anyhow::Result<()>, Vec<String>) {
        run_session_with(name_of, gid, lines, &Conns::default())
    }

    fn run_session_with(name_of: fn(u32) -> String, gid: Option<u32>, lines: &[String], conns: &Conns) -> (anyhow::Result<()>, Vec<String>) {
        let (a, b) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::sync_channel(REQUEST_QUEUE);
        let input = lines.concat();
        let w = std::thread::spawn(move || {
            let _ = (&a).write_all(input.as_bytes());
        });
        let end = b.try_clone().unwrap();
        // SAFETY: no preconditions.
        let me = Some(unsafe { libc::geteuid() });
        let r = client(b, 1, Access { gid, relay: me, aggregator: me }, name_of, &tx, conns);
        // Ends the writer above if the session stopped reading, and the
        // session's own writer thread.
        let _ = end.shutdown(std::net::Shutdown::Both);
        drop(tx);
        w.join().unwrap();
        let got = rx
            .iter()
            .map(|m| match m {
                Incoming::Joined { stream, .. } => format!("joined {stream:?}"),
                Incoming::Request { req, user, .. } => format!("{req:?} {user}").split(['(', ' ', '{']).next().unwrap_or_default().to_string(),
                Incoming::Left(_) => "left".into(),
            })
            .collect();
        (r, got)
    }

    fn req_line(r: Request) -> String {
        proto::line(&sockowl_proto::local::ToDaemonV8::from(ToDaemon::Request(r)))
    }

    fn hello_line() -> String {
        proto::line(&sockowl_proto::local::ToDaemonV8::from(ToDaemon::Hello { version: proto::VERSION, light: false }))
    }

    fn add_rules() -> Request {
        Request::AddRules { action: crate::rules::Action::Allow, rules: vec![], time: Default::default(), place: Default::default(), source: Default::default() }
    }

    /// User names of this process's uid as `name_of` gives them: the
    /// service users, a user, an unknown `sockowl-` user.
    fn as_relay(_: u32) -> String {
        RELAY_USER.into()
    }

    fn as_aggregator(_: u32) -> String {
        AGGREGATOR_USER.into()
    }

    fn as_alice(_: u32) -> String {
        "alice".into()
    }

    fn as_unknown_service(_: u32) -> String {
        "sockowl-other".into()
    }

    /// The peer uid of the socket (SO_PEERCRED) and its user name at
    /// connect time decide; this process plays the relay, the aggregator
    /// and a group member. Design acceptance: the relay uid cannot send
    /// `AddRules`.
    #[test]
    fn the_relay_and_the_aggregator_send_only_fleet_requests() {
        // SAFETY: no preconditions.
        let (me, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let manifest = || req_line(Request::DeliverManifest(vec![1, 2, 3]));
        let head = || req_line(Request::ReadVerifiedHead);
        let write = || req_line(Request::FleetWrite(vec![4, 5]));
        if me == 0 {
            return; // root is root, whatever its name
        }
        let relay = as_relay;
        let (r, got) = run_session(relay, None, &[hello_line(), head(), manifest(), write(), req_line(add_rules())]);
        assert!(r.unwrap_err().to_string().contains("not allowed for Relay"));
        assert_eq!(got, ["joined Relay", "ReadVerifiedHead", "DeliverManifest", "FleetWrite", "left"], "AddRules never reaches the monitor");
        let (r, _) = run_session(relay, None, &[hello_line(), req_line(Request::SaveRules)]);
        assert!(r.is_err(), "no other request either");

        let agg = as_aggregator;
        let (r, got) = run_session(agg, None, &[hello_line(), head(), manifest()]);
        assert!(r.unwrap_err().to_string().contains("not allowed for Aggregator"));
        assert_eq!(got, ["joined Answers", "ReadVerifiedHead", "left"]);

        // The relay name wins over the group it is in.
        let (r, _) = run_session(relay, Some(gid), &[hello_line(), req_line(add_rules())]);
        assert!(r.is_err());

        let (r, got) = run_session(as_alice, Some(gid), &[hello_line(), req_line(add_rules()), head(), manifest()]);
        assert!(r.unwrap_err().to_string().contains("not allowed for Group"), "a group member cannot deliver manifests");
        assert_eq!(got, ["joined Full", "AddRules", "ReadVerifiedHead", "left"]);
        let (r, got) = run_session(as_alice, Some(gid), &[hello_line(), write()]);
        assert!(r.unwrap_err().to_string().contains("not allowed for Group"), "a group member cannot pass a fleet write");
        assert_eq!(got, ["joined Full", "left"]);
    }

    /// The group only, no service user.
    fn g(gid: Option<u32>) -> Access {
        Access { gid, ..Access::default() }
    }

    /// A service user needs its name and the uid resolved at the start:
    /// the name alone (a directory account, or the user made again with
    /// another uid) gets nothing, and never the rights of a group member.
    /// A `sockowl-` user this sockowld does not know is refused.
    #[test]
    fn a_service_user_needs_its_name_and_its_uid() {
        let me = libc::ucred { pid: 1, uid: 990, gid: 1000 };
        let other_uid = libc::ucred { uid: 1001, ..me };
        let a = Access { gid: Some(1000), relay: Some(990), aggregator: Some(989) };
        assert_eq!(allowed(&me, "alice", &[], a), Some(Peer::Group));
        assert_eq!(allowed(&me, RELAY_USER, &[], a), Some(Peer::Relay));
        assert_eq!(allowed(&other_uid, RELAY_USER, &[1000], a), None, "the name with another uid");
        assert_eq!(allowed(&me, RELAY_USER, &[], g(Some(1000))), None, "no local relay user");
        assert_eq!(allowed(&libc::ucred { uid: 989, ..me }, AGGREGATOR_USER, &[], a), Some(Peer::Aggregator));
        assert_eq!(allowed(&other_uid, AGGREGATOR_USER, &[1000], a), None);
        assert_eq!(allowed(&me, "sockowl-other", &[], a), None, "unknown service user");
        assert_eq!(allowed(&me, "sockowl-relayx", &[], a), None);
        assert_eq!(allowed(&libc::ucred { uid: 0, ..me }, RELAY_USER, &[], g(None)), Some(Peer::Root), "uid 0 is root");
    }

    #[test]
    fn service_users_are_local_system_users() {
        let passwd = "root:x:0:0::/root:/bin/sh\nsockowl-relay:x:977:977::/var/lib/sockowl-relay:/usr/bin/nologin\nsockowl-aggregator:x:1500:1500::/:/bin/sh\nbad:x:nope:1::/:/bin/sh\n";
        assert_eq!(local_system_uid(passwd, "", RELAY_USER), Some(977));
        assert_eq!(local_system_uid(passwd, "", AGGREGATOR_USER), None, "not a system uid");
        assert_eq!(local_system_uid(passwd, "SYS_UID_MAX   1999\n", AGGREGATOR_USER), Some(1500));
        assert_eq!(local_system_uid(passwd, "# SYS_UID_MAX 1999\n", AGGREGATOR_USER), None, "a comment");
        assert_eq!(local_system_uid(passwd, "", "root"), None, "uid 0");
        assert_eq!(local_system_uid(passwd, "", "bad"), None);
        assert_eq!(local_system_uid(passwd, "", "sockowl"), None, "missing");
        // SAFETY: no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        if uid != 0 {
            let (r, got) = run_session(as_unknown_service, Some(gid), &[hello_line(), req_line(add_rules())]);
            assert!(r.unwrap_err().to_string().contains("refused uid"));
            assert!(got.is_empty(), "{got:?}");
        }
    }

    /// At most MAX_SERVICE_CONNS relay and aggregator connections, each
    /// counted on its own; the UIs keep their slots.
    #[test]
    fn the_relay_cannot_take_the_slots_of_the_uis() {
        // SAFETY: no preconditions.
        let (me, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        if me == 0 {
            return;
        }
        let conns = Conns::default();
        conns.relay.store(MAX_SERVICE_CONNS, Ordering::SeqCst);
        let head = req_line(Request::ReadVerifiedHead);
        let (r, got) = run_session_with(as_relay, None, &[hello_line(), head.clone()], &conns);
        assert!(r.unwrap_err().to_string().contains("too many clients of kind Relay"));
        assert!(got.is_empty());
        let (r, got) = run_session_with(as_aggregator, None, &[hello_line(), head.clone()], &conns);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(got[1], "ReadVerifiedHead");
        let (r, _) = run_session_with(as_alice, Some(gid), &[hello_line(), head], &conns);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(conns.relay.load(Ordering::SeqCst), MAX_SERVICE_CONNS);
        assert_eq!(conns.aggregator.load(Ordering::SeqCst), 0, "slot given back");
        conns.aggregator.store(MAX_SERVICE_CONNS, Ordering::SeqCst);
        let (r, _) = run_session_with(as_aggregator, None, &[hello_line()], &conns);
        assert!(r.unwrap_err().to_string().contains("too many clients of kind Aggregator"));
    }

    /// Only the relay and root may send a line as long as a manifest.
    #[test]
    fn only_the_relay_sends_long_lines() {
        // SAFETY: no preconditions.
        let (me, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let big = req_line(Request::DeliverManifest(vec![7; proto::MAX_REQUEST_LINE as usize]));
        if me == 0 {
            return;
        }
        let relay = as_relay;
        let (r, got) = run_session(relay, None, &[hello_line(), big.clone()]);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(got[1], "DeliverManifest");
        let (r, got) = run_session(as_alice, Some(gid), &[hello_line(), big]);
        assert!(r.unwrap_err().to_string().contains("too long"));
        assert_eq!(got, ["joined Full", "left"]);
        let too_big = req_line(Request::DeliverManifest(vec![7; sockowl_proto::limits::MAX_MANIFEST * 2]));
        let (r, _) = run_session(relay, None, &[hello_line(), too_big]);
        assert!(r.is_err(), "the relay too has a limit");
    }

    /// The aggregator gets its hello and the answers to its own requests,
    /// no snapshot and no message for every client.
    #[test]
    fn the_aggregator_gets_only_its_answers() {
        let mut clients = HashMap::new();
        clients.insert(1, Client { out: Arc::new(Outbox::default()), stream: Stream::Answers });
        send(&mut clients, None, &ToClient::Status("s".into()));
        send(&mut clients, None, &ToClient::Packets(Vec::new()));
        send(&mut clients, None, &ToClient::Alert("a".into()));
        send(&mut clients, Some(1), &ToClient::Head(None));
        let c = &clients[&1];
        assert_eq!(c.out.pop().as_deref(), Some("{\"Head\":null}\n"));
        assert!(c.out.state.lock().unwrap().lines.is_empty());
    }

    /// The relay's read-only stream (S17): the hello and a full snapshot
    /// (with flows, not the light one) but no backlog, then snapshots, the
    /// connection log, alerts, listeners and usage as they happen, and its
    /// own answers. No packets, no DNS log, no status lines.
    #[test]
    fn the_relay_reads_the_stream_it_sends_to_the_hub() {
        assert_eq!(Stream::of(Peer::Relay, true), Stream::Relay, "the hello's light flag does not change the relay");
        assert_eq!(Stream::of(Peer::Aggregator, false), Stream::Answers);
        assert_eq!(Stream::of(Peer::Group, true), Stream::Light);
        let mut snap = crate::proto::Snapshot {
            collector: crate::collector::Collector::new(1),
            names: Default::default(),
            rules: Default::default(),
            questions: Vec::new(),
            capture: None,
            devices: Vec::new(),
            exe_paths: Default::default(),
        };
        snap.rules.default = crate::rules::Action::Deny;
        let hello = ToClient::Hello { version: proto::VERSION, interval_ms: 1000, warnings: Vec::new() };
        let out = Arc::new(Outbox::default());
        welcome(&out, Stream::Relay, &hello, snap.clone(), &[]);
        let mut clients = HashMap::new();
        clients.insert(1, Client { out, stream: Stream::Relay });
        let usage = crate::usage::UsageUpdate { today: "2026-12-29".into(), file: Default::default() };
        let listener = crate::monitor::listen::NewListener { proto: 6, addr: "0.0.0.0:8080".parse().unwrap(), pid: 1, comm: "nc".into(), exe: String::new() };
        send(&mut clients, None, &ToClient::Packets(Vec::new()));
        send(&mut clients, None, &ToClient::Dns(Vec::new()));
        send(&mut clients, None, &ToClient::Status("s".into()));
        send(&mut clients, None, &ToClient::Log(Vec::new()));
        send(&mut clients, None, &ToClient::Alert("a".into()));
        send(&mut clients, None, &ToClient::Listener(listener));
        send(&mut clients, None, &ToClient::Usage(usage));
        send(&mut clients, Some(1), &ToClient::Head(None));
        send(&mut clients, Some(2), &ToClient::Head(None));
        send(&mut clients, None, &ToClient::Snapshot(Box::new(snap)));
        let c = &clients[&1];
        let lines = std::iter::from_fn(|| {
            let empty = c.out.state.lock().unwrap().lines.is_empty();
            if empty { None } else { c.out.pop() }
        })
        .collect::<Vec<_>>();
        let kinds = lines.iter().map(|l| l.split('"').nth(1).unwrap_or_default().to_string()).collect::<Vec<_>>();
        // The second snapshot replaces the unsent first one.
        assert_eq!(kinds, ["Hello", "Log", "Alert", "Listener", "Usage", "Head", "Snapshot"], "{lines:?}");
        assert!(lines[6].contains("\"default\":\"Deny\""), "the full snapshot, not the light one: {}", lines[6]);
    }

    /// The relay reads but changes nothing: every request but its two fleet
    /// requests closes the connection before it reaches the monitor.
    #[test]
    fn the_relay_may_send_no_rule_ask_or_device_request() {
        let refused = [
            add_rules(),
            Request::SaveRules,
            Request::ReloadBlocklists,
            Request::LoadProfile("default".into()),
            Request::BlockHost { pattern: "example.com".into(), comment: String::new() },
            Request::RemoveHost(1),
            Request::StopCapture { id: 1 },
            Request::ScanDevices,
            Request::WakeDevice([2, 0, 0, 0, 0, 1]),
            Request::CheckPorts([2, 0, 0, 0, 0, 1]),
            Request::SetLimit { exe: "/usr/bin/curl".into(), up_mb: Some(1.0), down_mb: None },
        ];
        for req in &refused {
            assert!(!Peer::Relay.may_send(req), "{req:?}");
        }
        assert!(Peer::Relay.may_send(&Request::ReadVerifiedHead));
        assert!(Peer::Relay.may_send(&Request::DeliverManifest(Vec::new())));
        // An ask answer, as a raw line: the relay never answers questions.
        let answer = r#"{"Request":{"Answer":{"question":{"boot":7,"n":3},"exe":"/usr/bin/curl","dest":{"remote":"192.0.2.1","port":443,"proto":6},"scope":"Program","answer":{"Once":{"allow":true}}}}}"#;
        // SAFETY: no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        for line in [format!("{answer}\n"), req_line(Request::ReloadBlocklists), req_line(Request::ScanDevices)] {
            let (r, got) = run_session(as_relay, None, &[hello_line(), line.clone()]);
            assert!(r.is_err(), "{line}");
            assert_eq!(got, ["joined Relay", "left"], "{line}");
        }
    }

    /// Without a fleet the fleet requests get a clear answer and change
    /// nothing; other requests go to the monitor.
    #[test]
    fn fleet_requests_without_a_fleet() {
        let (mut m, _) = crate::monitor::tests::monitor();
        #[cfg(feature = "fleet")]
        let mut fleet: Fleet = None;
        #[cfg(not(feature = "fleet"))]
        let mut fleet = Fleet;
        let Some((Some(ToClient::Head(None)), false)) = fleet_request(&mut fleet, &Request::ReadVerifiedHead, &mut m) else { panic!() };
        let Some((Some(ToClient::Reply { msg, .. }), false)) = fleet_request(&mut fleet, &Request::DeliverManifest(vec![1]), &mut m) else { panic!() };
        assert!(msg.contains("no fleet") || msg.contains("without fleet support"), "{msg}");
        assert!(fleet_request(&mut fleet, &Request::SaveRules, &mut m).is_none());
        assert!(m.snapshot().rules.fleet_guard.is_empty());
    }

    /// Design: the root daemon never opens a network socket. The whole
    /// socket server runs here (accept, a session, the main loop with a
    /// fake kernel, the fleet with a verified head) in a child process of
    /// its own, so no other test's socket counts; then this process must
    /// own no listening TCP socket and no UDP socket.
    #[test]
    fn sockowld_opens_no_network_socket() {
        const CHILD: &str = "SOCKOWL_NO_NET_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "daemon::tests::sockowld_opens_no_network_socket", "--test-threads=1", "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            assert!(out.status.success() && text.contains("1 passed"), "{text}");
            return;
        }
        let dir = std::env::temp_dir().join(format!("sockowld-nonet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let listener = bind(&dir.join("s.sock"), None, None).unwrap();
        // SAFETY: no preconditions.
        let gid = Some(unsafe { libc::getegid() });
        let (m, _) = crate::monitor::tests::monitor();
        let mut engine = Engine::new(m, Duration::from_millis(50));
        #[cfg(feature = "fleet")]
        let mut fleet: Fleet = {
            let g = crate::fleet::tests::genesis(&["192.0.2.10"]);
            let p = crate::fleet::tests::paths(&dir, &g);
            std::fs::write(p.config.join(sockowl_fleet::host::SEED_FILE), g.to_file().unwrap()).unwrap();
            let (f, _) = crate::fleet::DaemonFleet::load(p, crate::fleet::tests::runner(Default::default()).0, Instant::now());
            let mut f = f.unwrap();
            f.apply(&mut engine.mon, Instant::now());
            Some(f)
        };
        #[cfg(not(feature = "fleet"))]
        let mut fleet = Fleet;
        let (tx, rx) = mpsc::sync_channel(REQUEST_QUEUE);
        std::thread::spawn(move || accept(listener, Access { gid, ..Access::default() }, tx, Arc::new(Conns::default())));
        let path = dir.join("s.sock");
        let ui = std::thread::spawn(move || {
            let s = UnixStream::connect(&path).unwrap();
            (&s).write_all((hello_line() + &req_line(Request::ReadVerifiedHead)).as_bytes()).unwrap();
            let mut head = None;
            for line in BufReader::new(&s).lines() {
                let line = line.unwrap();
                if line.starts_with("{\"Head\"") {
                    head = Some(line);
                    break;
                }
            }
            let sockets = network_sockets();
            STOP.store(true, Ordering::Relaxed);
            (head, sockets)
        });
        serve(&mut engine, &rx, &[], &mut fleet).unwrap();
        let (head, sockets) = ui.join().unwrap();
        let head = head.expect("an answer to ReadVerifiedHead");
        assert_eq!(head.contains("192.0.2.10"), cfg!(feature = "fleet"), "{head}");
        assert!(sockets.is_empty(), "network sockets of this process: {sockets:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The check above sees a listening TCP and a UDP socket.
    #[test]
    fn network_sockets_are_found() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let found = network_sockets().join("\n");
        let port = |p: u16| format!(":{p:04X} ");
        assert!(found.contains(&port(tcp.local_addr().unwrap().port())), "{found}");
        assert!(found.contains(&port(udp.local_addr().unwrap().port())), "{found}");
    }

    /// The listening TCP sockets and all UDP sockets this process owns,
    /// from /proc/self/net and the socket inodes of /proc/self/fd.
    fn network_sockets() -> Vec<String> {
        let own: std::collections::HashSet<String> = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
            .filter_map(|l| l.to_str()?.strip_prefix("socket:[")?.strip_suffix(']').map(str::to_string))
            .collect();
        assert!(!own.is_empty(), "the unix sockets are there");
        let mut found = Vec::new();
        for (file, listen_only) in [("tcp", true), ("tcp6", true), ("udp", false), ("udp6", false)] {
            let Ok(text) = std::fs::read_to_string(format!("/proc/self/net/{file}")) else { continue };
            for l in text.lines().skip(1) {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() > 9 && own.contains(f[9]) && (!listen_only || f[3] == "0A") {
                    found.push(format!("{file}: {l}"));
                }
            }
        }
        found
    }

    #[test]
    fn light_clients_only_answer_and_save() {
        for peer in [Peer::Group, Peer::Root] {
            assert!(light_may_send(peer, &Request::SaveRules));
            assert!(!light_may_send(peer, &Request::ReloadBlocklists));
            assert!(!light_may_send(peer, &add_rules()));
        }
        // `sockowl fleet enable` (root, light hello).
        for req in [Request::RestartKeepRules, Request::OpenLedger] {
            assert!(light_may_send(Peer::Root, &req));
            assert!(!light_may_send(Peer::Group, &req));
        }
    }

    /// Review F-3: a client that is not root gets a burst of rule changes,
    /// then two per second.
    #[test]
    fn rule_changes_of_a_client_are_limited() {
        let t0 = Instant::now();
        let mut b = RuleBudget::new(t0);
        for _ in 0..RULE_CHANGE_BURST as usize {
            assert!(b.take(t0));
        }
        assert!(!b.take(t0));
        assert!(b.take(t0 + Duration::from_millis(500)));
        assert!(!b.take(t0 + Duration::from_millis(500)));
        // Never more than the burst after a long pause.
        let later = t0 + Duration::from_secs(3600);
        assert_eq!((0..100).filter(|_| b.take(later)).count(), RULE_CHANGE_BURST as usize);
        assert!(changes_rules(&add_rules()) && !changes_rules(&Request::SaveRules) && !changes_rules(&Request::OpenLedger));
        // Review R2-2: only an answer that makes a rule counts.
        let answer = |answer| Request::Answer {
            question: crate::ask::AskId { boot: 7, n: 3 },
            exe: "/usr/bin/x".into(),
            dest: proto::DestId { remote: [192, 0, 2, 1].into(), port: 443, proto: 6 },
            scope: crate::ask::Scope::Program,
            answer,
        };
        assert!(!changes_rules(&answer(crate::app::Answer::Once { allow: true })));
        assert!(changes_rules(&answer(crate::app::Answer::Rule { allow: true, time: crate::rules::RuleTime::Session })));
        assert!(changes_rules(&Request::ReloadBlocklists));
    }

    /// The limit on the request path: a group session gets the burst
    /// through and an error for the rest; root gets all through.
    #[test]
    fn a_group_session_is_limited_and_root_is_not() {
        let n = RULE_CHANGE_BURST as usize + 20;
        let budgets = Budgets::default();
        let run = |peer: Peer, uid: u32| {
            let (a, b) = UnixStream::pair().unwrap();
            let (tx, rx) = mpsc::sync_channel(n + 8);
            let input = std::iter::once(hello_line()).chain((0..n).map(|_| req_line(add_rules()))).collect::<String>();
            (&a).write_all(input.as_bytes()).unwrap();
            a.shutdown(std::net::Shutdown::Write).unwrap();
            session(b, 1, peer, &tx, &Arc::from("u"), (&budgets, uid)).unwrap();
            drop(tx);
            rx.iter().filter(|m| matches!(m, Incoming::Request { .. })).count()
        };
        let group = run(Peer::Group, 1000);
        // Two per second may come back while the test runs.
        assert!((RULE_CHANGE_BURST as usize..RULE_CHANGE_BURST as usize + 5).contains(&group), "{group}");
        // Review R2-1: a new connection of the same uid gets no new burst;
        // another uid has its own budget.
        assert!(run(Peer::Group, 1000) < 5);
        assert!(run(Peer::Group, 1001) >= RULE_CHANGE_BURST as usize);
        assert_eq!(run(Peer::Root, 0), n);
        assert_eq!(run(Peer::Root, 0), n);
    }

    /// The request path of `sockowl fleet enable`: a light root session
    /// forwards `RestartKeepRules` and `OpenLedger` to the main loop; a
    /// light or full group session is refused before the main loop.
    #[test]
    fn root_requests_pass_a_light_root_session_only() {
        let light = proto::line(&sockowl_proto::local::ToDaemonV8::from(ToDaemon::Hello { version: proto::VERSION, light: true }));
        let run = |peer: Peer, hello: &str| {
            let (a, b) = UnixStream::pair().unwrap();
            let (tx, rx) = mpsc::sync_channel(REQUEST_QUEUE);
            let input = format!("{hello}{}{}", req_line(Request::RestartKeepRules), req_line(Request::OpenLedger));
            (&a).write_all(input.as_bytes()).unwrap();
            a.shutdown(std::net::Shutdown::Write).unwrap();
            let r = session(b, 1, peer, &tx, &Arc::from("root"), (&Budgets::default(), 0));
            drop(tx);
            let got: Vec<String> = rx
                .iter()
                .filter_map(|m| match m {
                    Incoming::Request { req, .. } => Some(format!("{req:?}")),
                    _ => None,
                })
                .collect();
            (r, got)
        };
        let (r, got) = run(Peer::Root, &light);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(got, ["RestartKeepRules", "OpenLedger"]);
        let (r, got) = run(Peer::Root, &hello_line());
        assert!(r.is_ok() && got.len() == 2, "{r:?} {got:?}");
        for hello in [&light, &hello_line()] {
            let (r, got) = run(Peer::Group, hello);
            assert!(r.is_err() && got.is_empty(), "{r:?} {got:?}");
        }
    }

    #[test]
    fn notify_sends_ready_to_the_socket() {
        // `bind` narrows the umask for a moment; without the lock the
        // directory below can be made without its search bit.
        let _fs = crate::test_fs_lock();
        let dir = std::env::temp_dir().join(format!("sockowl-notify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify");
        let rx = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        send_notify(path.as_os_str(), b"READY=1").unwrap();
        let mut buf = [0u8; 16];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        assert!(send_notify(dir.join("none").as_os_str(), b"READY=1").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_replaces_stale_socket_only() {
        let _fs = crate::test_fs_lock();
        let dir = std::env::temp_dir().join(format!("sockowld-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let l = bind(&path, None, None).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "no group: owner only");
        assert!(bind(&path, None, None).is_err(), "a listening daemon is not replaced");
        drop(l);
        bind(&path, None, None).expect("stale socket replaced");
        let file = dir.join("plain");
        std::fs::write(&file, b"x").unwrap();
        assert!(bind(&file, None, None).is_err(), "not a socket");
        // A missing directory (sockowld started by hand, no systemd
        // RuntimeDirectory) is created, 0755.
        let nested = dir.join("run").join("s.sock");
        let _l = bind(&nested, None, None).expect("directory created");
        let dmode = std::fs::metadata(dir.join("run")).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o755);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
