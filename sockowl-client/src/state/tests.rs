//! The reader against a fake daemon on a Unix socket in a temp dir.

use super::*;
use sockowl_proto::{
    limits::MAX_REPLY_LINE,
    local::{
        Action, AlertConfig, Collector, DaemonHello, FleetGuard, LogKind, Names, Rules, UsageCount,
        VERSION, current::ToDaemon,
    },
};
use std::{
    io::{BufRead, BufReader, Write},
    net::{IpAddr, Ipv4Addr},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    sync::atomic::AtomicUsize,
    time::Instant,
};

fn empty() -> Snapshot {
    Snapshot {
        exe_paths: BTreeMap::new(),
        collector: Collector {
            flows: Vec::new(),
            ifaces: BTreeMap::new(),
            total_history: Vec::new(),
            counted: Vec::new(),
            expire_ticks: 10,
        },
        names: Names(BTreeMap::new()),
        rules: Rules {
            rules: Vec::new(),
            exe_ids: BTreeMap::new(),
            next_exe_id: 1,
            next_id: 1,
            default: Action::Allow,
            hosts: Vec::new(),
            blocklists: Vec::new(),
            profile: "default".into(),
            alerts: AlertConfig {
                rate_mb: None,
                rate_seconds: 10,
                new_country: false,
                new_device: false,
                device_changes: false,
            },
            limits: Vec::new(),
            profiles_dir: "".into(),
        },
        questions: Vec::new(),
        capture: None,
        devices: Vec::new(),
        fleet_guard: Vec::new(),
        ledger: None,
    }
}

fn line(m: &ToClient) -> Vec<u8> {
    let mut v = serde_json::to_vec(m).unwrap();
    v.push(b'\n');
    v
}

fn hello(version: u32) -> Vec<u8> {
    hello_warning(version, "w")
}

fn hello_warning(version: u32, warning: &str) -> Vec<u8> {
    line(&ToClient::Hello(DaemonHello {
        version,
        interval_ms: 500,
        warnings: vec![warning.into()],
    }))
}

fn snap(s: Snapshot) -> Vec<u8> {
    line(&ToClient::Snapshot(Box::new(s)))
}

fn status(s: &str) -> Vec<u8> {
    line(&ToClient::Status(s.into()))
}

fn log_event(port: u16) -> LogEvent {
    LogEvent {
        time: 1,
        kind: LogKind::Opened,
        dir: None,
        proto: 6,
        remote: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        host: "".into(),
        pid: 0,
        comm: "c".into(),
        exe: "".into(),
        ppid: 0,
        parent: "".into(),
        up: 0,
        down: 0,
    }
}

fn day(day: &str, up: u64) -> UsageDay {
    UsageDay {
        day: day.into(),
        programs: vec![UsageCount {
            name: "p".into(),
            up,
            down: 0,
        }],
        dests: Vec::new(),
    }
}

/// What the fake daemon does with one connection after it wrote its
/// lines.
enum End {
    Close,
    /// Keeps the connection open until the test ends.
    Hold,
    /// Reads one request line, passes it on like a hello, answers it
    /// with a `Reply`, then holds the connection.
    Reply(&'static str),
    /// Waits until the test sends on the gate, writes the line, then
    /// closes.
    Gate(Receiver<()>, Vec<u8>),
}

/// A daemon that, for the n-th connection, reads one line (the hello)
/// if `scripts[n]` says so, writes the lines, then closes or holds the
/// connection. Connections beyond the scripts are closed at once.
struct Fake {
    path: PathBuf,
    dir: PathBuf,
    hellos: Receiver<String>,
    accepts: Arc<AtomicUsize>,
    _release: Sender<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sockowl-desktop-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fake(name: &str, scripts: Vec<(bool, Vec<Vec<u8>>, End)>) -> Fake {
    let dir = dir(name);
    let path = dir.join("s.sock");
    let l = UnixListener::bind(&path).unwrap();
    let (htx, hellos) = mpsc::channel();
    let (release, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let accepts = Arc::new(AtomicUsize::new(0));
    let a = accepts.clone();
    std::thread::spawn(move || {
        let mut scripts = scripts.into_iter();
        for s in l.incoming() {
            let Ok(s) = s else { return };
            a.fetch_add(1, Ordering::SeqCst);
            let Some((read_hello, lines, end)) = scripts.next() else {
                continue;
            };
            let htx = htx.clone();
            let rel = release_rx.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                if read_hello {
                    let mut buf = String::new();
                    let _ = r.read_line(&mut buf);
                    let _ = htx.send(buf);
                }
                let mut w = &s;
                for l in &lines {
                    if w.write_all(l).is_err() {
                        return;
                    }
                }
                match end {
                    End::Close => {}
                    End::Gate(gate, l) => {
                        let _ = gate.recv();
                        let _ = w.write_all(&l);
                    }
                    End::Hold => {
                        let _ = rel.lock().unwrap().recv();
                    }
                    End::Reply(msg) => {
                        let mut buf = String::new();
                        let _ = r.read_line(&mut buf);
                        let _ = htx.send(buf.clone());
                        if let Ok(ToDaemon::Request(req)) = serde_json::from_str(&buf) {
                            let reply = ToClient::Reply(Reply {
                                req,
                                msg: msg.into(),
                            });
                            let _ = w.write_all(&line(&reply));
                        }
                        let _ = rel.lock().unwrap().recv();
                    }
                }
            });
        }
    });
    Fake {
        path,
        dir,
        hellos,
        accepts,
        _release: release,
    }
}

fn fast(path: &Path) -> Config {
    Config {
        socket: path.to_path_buf(),
        handshake: Duration::from_millis(500),
        backoff_start: Duration::from_millis(20),
        backoff_max: Duration::from_millis(100),
    }
}

fn start(cfg: Config) -> (Client, Arc<Shared>, Arc<AtomicUsize>) {
    let shared = Shared::new();
    let wakes = Arc::new(AtomicUsize::new(0));
    let w = wakes.clone();
    let c = Client::start(cfg, shared.clone(), move || {
        w.fetch_add(1, Ordering::SeqCst);
    });
    (c, shared, wakes)
}

/// Waits up to 5 s for `f` to hold.
fn wait_for(shared: &Shared, f: impl Fn(&State) -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if f(&shared.take()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

fn phase(shared: &Shared) -> Phase {
    shared.take().phase.clone()
}

#[test]
fn connects_with_a_full_hello_and_keeps_status() {
    let f = fake(
        "ok",
        vec![(
            true,
            vec![hello(VERSION), snap(empty()), status("s\x1b[31m")],
            End::Hold,
        )],
    );
    let (_c, shared, _) = start(fast(&f.path));
    assert!(
        wait_for(&shared, |s| s.notes.items.len() == 1),
        "{:?}",
        phase(&shared)
    );
    let sent = f.hellos.recv().unwrap();
    let sent: ToDaemon = serde_json::from_str(&sent).unwrap();
    assert_eq!(
        sent,
        ToDaemon::Hello(sockowl_proto::local::current::Hello {
            version: VERSION,
            light: false
        })
    );
    let s = shared.take();
    assert_eq!(s.phase, Phase::Connected);
    assert_eq!(
        (s.interval_ms, s.warnings.clone()),
        (500, vec![RawStr::from("w")])
    );
    assert_eq!(s.snapshots, 1);
    // The escape is shown as `?`, never sent to the screen.
    assert_eq!(s.notes.items[0].text(), "s?[31m");
}

#[test]
fn missing_socket_is_not_running_and_retried() {
    let d = dir("missing");
    let path = d.join("s.sock");
    let (_c, shared, _) = start(fast(&path));
    assert!(wait_for(
        &shared,
        |s| matches!(&s.phase, Phase::NotRunning(w) if w.contains("does not run (no socket"))
    ));
    // It keeps trying: once the daemon is there, it connects.
    let l = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut w = &s;
        w.write_all(&hello(VERSION)).unwrap();
        w.write_all(&snap(empty())).unwrap();
        std::thread::sleep(Duration::from_secs(10));
    });
    assert!(
        wait_for(&shared, |s| s.phase == Phase::Connected),
        "{:?}",
        phase(&shared)
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn refused_connection_is_not_running() {
    let d = dir("refused");
    let path = d.join("s.sock");
    drop(UnixListener::bind(&path).unwrap());
    let (_c, shared, _) = start(fast(&path));
    assert!(wait_for(
        &shared,
        |s| matches!(&s.phase, Phase::NotRunning(w) if w.contains("left from an earlier run"))
    ));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn permission_denied_names_the_group() {
    if rustix::process::geteuid().is_root() {
        return; // root passes every permission check
    }
    let f = fake("perm", vec![]);
    std::fs::set_permissions(&f.path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (_c, shared, _) = start(fast(&f.path));
    assert!(wait_for(
        &shared,
        |s| matches!(&s.phase, Phase::Fatal(w) if w.contains("add your user to group sockowl"))
    ));
    assert_eq!(f.accepts.load(Ordering::SeqCst), 0);
}

#[test]
fn first_line_error_is_shown_through_display() {
    // The daemon refuses before it reads the hello.
    let f = fake(
        "err",
        vec![(
            false,
            vec![line(&ToClient::Error("too many\x07 clients".into()))],
            End::Close,
        )],
    );
    let (_c, shared, _) = start(fast(&f.path));
    assert!(wait_for(&shared, |s| matches!(s.phase, Phase::Fatal(_))));
    assert_eq!(
        phase(&shared),
        Phase::Fatal("sockowld: too many? clients".into())
    );
    // Fatal: no try without the user.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(f.accepts.load(Ordering::SeqCst), 1);
}

#[test]
fn version_errors_on_first_connect_ask_for_matching_packages() {
    let why = format!(
        "protocol {VERSION} not supported, sockowld speaks {}",
        VERSION + 1
    );
    let f = fake(
        "verr",
        vec![(
            true,
            vec![line(&ToClient::Error(why.as_str().into()))],
            End::Close,
        )],
    );
    let (_c, shared, _) = start(fast(&f.path));
    assert!(wait_for(
        &shared,
        |s| matches!(&s.phase, Phase::Fatal(w) if w.contains("install matching versions of sockowl and sockowl-desktop") && w.contains(&why))
    ));

    let f = fake("vhello", vec![(true, vec![hello(VERSION + 1)], End::Hold)]);
    let (_c, shared, _) = start(fast(&f.path));
    assert!(wait_for(
        &shared,
        |s| matches!(&s.phase, Phase::Fatal(w) if w.contains("install matching versions"))
    ));
}

#[test]
fn version_error_after_a_reconnect_asks_for_a_restart() {
    let f = fake(
        "vrestart",
        vec![
            (true, vec![hello(VERSION), snap(empty())], End::Close),
            (true, vec![hello(VERSION + 1)], End::Hold),
        ],
    );
    let (_c, shared, _) = start(fast(&f.path));
    assert!(
        wait_for(
            &shared,
            |s| matches!(&s.phase, Phase::Fatal(w) if w.contains("restart sockowl-desktop"))
        ),
        "{:?}",
        phase(&shared)
    );
}

#[test]
fn no_hello_in_time_is_retried() {
    let f = fake("silent", vec![(true, vec![], End::Hold)]);
    let (_c, shared, _) = start(fast(&f.path));
    assert!(wait_for(
        &shared,
        |s| matches!(&s.phase, Phase::Reconnecting(w) if w == "sockowld does not answer")
    ));
    let f2 = fake("nosnap", vec![(true, vec![hello(VERSION)], End::Hold)]);
    let (_c2, shared2, _) = start(fast(&f2.path));
    assert!(wait_for(
        &shared2,
        |s| matches!(&s.phase, Phase::Reconnecting(w) if w == "sockowld does not answer")
    ));
    assert!(
        wait_for(&shared, |_| f.accepts.load(Ordering::SeqCst) >= 2),
        "tries again"
    );
}

#[test]
fn message_rules() {
    let mut big = empty();
    big.fleet_guard = (0..MAX_LIST + 3)
        .map(|i| FleetGuard::In(i as u16))
        .collect();
    let mut second = empty();
    second.rules.next_id = 42;
    let reply = |m: &str| {
        line(&ToClient::Reply(Reply {
            req: Request::SaveRules,
            msg: m.into(),
        }))
    };
    let usage = |days| {
        line(&ToClient::Usage(Usage {
            today: "2026-12-27".into(),
            days,
        }))
    };
    let mut lines = vec![
        hello(VERSION),
        snap(big),
        snap(second),
        reply("r1"),
        reply("r2"),
    ];
    lines.push(usage(vec![day("2026-12-26", 1), day("2026-12-27", 2)]));
    lines.push(usage(vec![day("2026-12-27", 5)]));
    lines.push(line(&ToClient::Log(
        (0..LOG_ENTRIES as u16 + 7).map(log_event).collect(),
    )));
    for i in 0..NOTES + 4 {
        lines.push(status(&format!("n{i}")));
    }
    lines.push(line(&ToClient::Alert("a".into())));
    let f = fake("rules", vec![(true, lines, End::Hold)]);
    let (_c, shared, _) = start(fast(&f.path));
    assert!(
        wait_for(&shared, |s| matches!(
            s.notes.items.back(),
            Some(Note::Alert(_))
        )),
        "{:?}",
        phase(&shared)
    );
    let s = shared.take();
    // Snapshot: the newest wins; the cut count is of the newest.
    assert_eq!(s.snapshots, 2);
    assert_eq!(s.snapshot.as_ref().unwrap().rules.next_id, 42);
    assert_eq!(s.cut_rows, 0);
    // Reply: never dropped.
    assert_eq!(
        s.replies
            .iter()
            .map(|r| r.msg.display())
            .collect::<Vec<_>>(),
        ["r1", "r2"]
    );
    // Usage: merged by day.
    assert_eq!(s.usage.len(), 2);
    assert_eq!(s.usage[&RawStr::from("2026-12-27")].programs[0].up, 5);
    assert_eq!(s.usage[&RawStr::from("2026-12-26")].programs[0].up, 1);
    // Log: a bounded ring, the oldest dropped and counted.
    assert_eq!((s.log.items.len(), s.log.dropped), (LOG_ENTRIES, 7));
    assert_eq!(s.log.items.front().unwrap().port, 7);
    // Status, Alert, Listener: a bounded list.
    assert_eq!((s.notes.items.len(), s.notes.dropped), (NOTES, 5));
    assert_eq!(s.notes.items.back().unwrap().text(), "ALERT: a");
}

/// Packets of an old capture never show under a new one: a snapshot
/// with another capture id empties the packet ring; the same id keeps it.
#[test]
fn a_new_capture_drops_the_old_packets() {
    use sockowl_proto::local::{Bytes, CaptureInfo, Target};
    let with = |id: Option<u64>| {
        let mut s = empty();
        s.capture = id.map(|id| CaptureInfo {
            id,
            target: Target::Interface {
                index: 2,
                name: "eth0".into(),
            },
            running: true,
            dropped: 0,
        });
        Box::new(s)
    };
    let packets = |n: usize| {
        ToClient::Packets(
            (0..n)
                .map(|i| RawPacket {
                    time: std::time::UNIX_EPOCH,
                    ifindex: 2,
                    egress: true,
                    orig_len: i as u32,
                    data: Bytes(vec![0; 14]),
                })
                .collect(),
        )
    };
    let mut s = State::default();
    s.connected(1000, Vec::new(), with(None));
    s.apply(ToClient::Snapshot(with(Some(1))));
    s.apply(packets(3));
    s.apply(ToClient::Snapshot(with(Some(1))));
    assert_eq!(s.packets.items.len(), 3, "the same capture keeps them");
    s.apply(ToClient::Snapshot(with(Some(2))));
    assert!(s.packets.items.is_empty(), "a new capture drops them");
    s.apply(packets(2));
    // The numbers never repeat: the new packets are not the old rows.
    assert_eq!(s.packets.numbered().next().map(|(n, _)| n), Some(3));
    s.apply(ToClient::Snapshot(with(None)));
    assert!(s.packets.items.is_empty());
}

/// The ring keeps at most `MAX_FRAME` bytes per packet: a larger frame
/// (from a broken or forged daemon) is cut before it is stored.
#[test]
fn the_ring_stores_frames_cut_to_max_frame() {
    use crate::packet::MAX_FRAME;
    use sockowl_proto::local::Bytes;
    let packet = |len: usize| RawPacket {
        time: std::time::UNIX_EPOCH,
        ifindex: 2,
        egress: true,
        orig_len: len as u32,
        data: Bytes(vec![7; len]),
    };
    let mut s = State::default();
    s.connected(1000, Vec::new(), Box::new(empty()));
    s.apply(ToClient::Packets(vec![
        packet(70_000),
        packet(60),
        packet(MAX_FRAME),
    ]));
    let lens: Vec<usize> = s.packets.items.iter().map(|p| p.data.0.len()).collect();
    assert_eq!(lens, [MAX_FRAME, 60, MAX_FRAME]);
    assert!(s.packets.items[0].data.0.capacity() <= MAX_FRAME);
    // orig_len stays: the .pcap file says how long the frame was.
    assert_eq!(s.packets.items[0].orig_len, 70_000);
}

#[test]
fn lists_over_max_list_are_cut_and_counted() {
    let mut big = empty();
    big.fleet_guard = (0..MAX_LIST + 3)
        .map(|i| FleetGuard::In(i as u16))
        .collect();
    big.collector.counted = (0..MAX_LIST as u32 + 2).collect();
    let f = fake(
        "cut",
        vec![(true, vec![hello(VERSION), snap(big)], End::Hold)],
    );
    let (_c, shared, _) = start(fast(&f.path));
    assert!(wait_for(&shared, |s| s.phase == Phase::Connected));
    let s = shared.take();
    assert_eq!(s.cut_rows, 5);
    let snap = s.snapshot.as_ref().unwrap();
    assert_eq!(
        (snap.fleet_guard.len(), snap.collector.counted.len()),
        (MAX_LIST, MAX_LIST)
    );
}

#[test]
fn a_line_over_max_reply_line_stops_without_reconnect() {
    let mut long = vec![b' '; MAX_REPLY_LINE + 1];
    long.push(b'\n');
    let f = fake(
        "long",
        vec![(true, vec![hello(VERSION), snap(empty()), long], End::Hold)],
    );
    let (c, shared, _) = start(fast(&f.path));
    assert!(
        wait_for(
            &shared,
            |s| matches!(&s.phase, Phase::Fatal(w) if w.contains("more than 67108864 bytes"))
        ),
        "{:?}",
        phase(&shared)
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        f.accepts.load(Ordering::SeqCst),
        1,
        "no automatic reconnect"
    );
    // Retry connects again.
    c.retry();
    assert!(wait_for(&shared, |_| f.accepts.load(Ordering::SeqCst) == 2));
}

#[test]
fn a_line_of_max_reply_line_is_read() {
    // The longest allowed line: a status padded with spaces to the limit.
    let mut l = status("ok");
    l.pop();
    l.resize(MAX_REPLY_LINE, b' ');
    l.push(b'\n');
    let f = fake(
        "maxline",
        vec![(true, vec![hello(VERSION), snap(empty()), l], End::Hold)],
    );
    let (_c, shared, _) = start(fast(&f.path));
    assert!(
        wait_for(&shared, |s| s.notes.items.len() == 1),
        "{:?}",
        phase(&shared)
    );
    assert_eq!(phase(&shared), Phase::Connected);
}

#[test]
fn reconnects_after_the_daemon_closes_and_rebuilds_state() {
    let log = |p| line(&ToClient::Log(vec![log_event(p)]));
    let mut second = empty();
    second.rules.next_id = 7;
    let f = fake(
        "reconnect",
        vec![
            (
                true,
                vec![hello(VERSION), snap(empty()), log(1), status("before")],
                End::Close,
            ),
            (
                true,
                vec![hello_warning(VERSION, "new"), snap(second), log(2)],
                End::Hold,
            ),
        ],
    );
    let (_c, shared, _) = start(fast(&f.path));
    assert!(
        wait_for(&shared, |s| s
            .snapshot
            .as_ref()
            .is_some_and(|x| x.rules.next_id == 7)
            && s.log.items.len() == 1),
        "{:?}",
        phase(&shared)
    );
    let s = shared.take();
    assert_eq!(s.phase, Phase::Connected);
    // The log was cleared before the backlog came again: no duplicates.
    assert_eq!(s.log.items[0].port, 2);
    // Messages of the old connection are gone; the new warning is there.
    assert!(s.notes.items.is_empty());
    assert_eq!(s.warnings, vec![RawStr::from("new")]);
    assert_eq!(f.accepts.load(Ordering::SeqCst), 2);
}

#[test]
fn error_after_the_handshake_ends_the_connection_and_is_shown() {
    let f = fake(
        "miderr",
        vec![(
            true,
            vec![
                hello(VERSION),
                snap(empty()),
                line(&ToClient::Error("bye".into())),
            ],
            End::Hold,
        )],
    );
    let (_c, shared, _) = start(fast(&f.path));
    assert!(wait_for(
        &shared,
        |s| matches!(&s.phase, Phase::Reconnecting(w) if w == "sockowld: bye")
    ));
}

#[test]
fn one_pending_wake_up() {
    let mut lines = vec![hello(VERSION), snap(empty())];
    for i in 0..50 {
        lines.push(status(&format!("{i}")));
    }
    let f = fake("wake", vec![(true, lines, End::Hold)]);
    let (_c, shared, wakes) = start(fast(&f.path));
    // Nobody takes: one wake-up for many messages.
    let end = Instant::now() + Duration::from_secs(5);
    while shared.lock().notes.items.len() < 50 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(wakes.load(Ordering::SeqCst), 1);
    // After a take, the next change wakes again.
    drop(shared.take());
    let again = AtomicUsize::new(0);
    shared.update(
        &|| {
            again.fetch_add(1, Ordering::SeqCst);
        },
        |_| {},
    );
    assert_eq!(again.load(Ordering::SeqCst), 1);
}

#[test]
fn bad_json_is_fatal() {
    let f = fake(
        "badjson",
        vec![(
            true,
            vec![hello(VERSION), snap(empty()), b"{nope\n".to_vec()],
            End::Hold,
        )],
    );
    let (_c, shared, _) = start(fast(&f.path));
    assert!(wait_for(
        &shared,
        |s| matches!(&s.phase, Phase::Fatal(w) if w.starts_with("bad line from sockowld"))
    ));
}

#[test]
fn stale_retry_clicks_do_not_reconnect() {
    let refuse = || {
        (
            false,
            vec![line(&ToClient::Error("not allowed".into()))],
            End::Close,
        )
    };
    // The second refusal waits until all three clicks are queued, so
    // clicks 2 and 3 are provably older than the error they would answer.
    let (gate, gate_rx) = mpsc::channel();
    let gated = (
        false,
        Vec::new(),
        End::Gate(gate_rx, line(&ToClient::Error("not allowed".into()))),
    );
    let f = fake("staleretry", vec![refuse(), gated, refuse(), refuse()]);
    let mut cfg = fast(&f.path);
    // The gated try must not time out while the test thread is slow.
    cfg.handshake = Duration::from_secs(10);
    let (c, shared, _) = start(cfg);
    assert!(wait_for(&shared, |s| matches!(s.phase, Phase::Fatal(_))));
    // Three quick clicks: the first tries again, the other two are stale
    // when the second error comes.
    c.retry();
    c.retry();
    c.retry();
    gate.send(()).unwrap();
    assert!(wait_for(&shared, |_| f.accepts.load(Ordering::SeqCst) == 2));
    assert!(wait_for(&shared, |s| matches!(s.phase, Phase::Fatal(_))));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        f.accepts.load(Ordering::SeqCst),
        2,
        "exactly one try per click on a shown button"
    );
    assert!(matches!(phase(&shared), Phase::Fatal(_)));
}

#[test]
fn toggle_block_goes_out_through_the_writer_and_the_reply_arrives() {
    let f = fake(
        "block",
        vec![(
            true,
            vec![hello(VERSION), snap(empty())],
            End::Reply("blocked 1.1.1.1/32"),
        )],
    );
    let (c, shared, _) = start(fast(&f.path));
    assert!(wait_for(&shared, |s| s.phase == Phase::Connected));
    let _hello = f.hellos.recv().unwrap();
    let req = Request::ToggleBlock(sockowl_proto::local::BlockTarget::Net(
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        32,
    ));
    c.send(req.clone());
    let sent = f.hellos.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        serde_json::from_str::<ToDaemon>(&sent).unwrap(),
        ToDaemon::Request(req.clone())
    );
    assert!(wait_for(&shared, |s| !s.replies.is_empty()));
    let r = shared.take().replies.remove(0);
    assert_eq!((r.req, r.msg.display()), (req, "blocked 1.1.1.1/32".into()));
}

#[test]
fn a_request_without_a_connection_gets_a_reply_that_says_so() {
    let d = dir("unsent");
    let (c, shared, _) = start(fast(&d.join("missing.sock")));
    assert!(wait_for(&shared, |s| matches!(
        s.phase,
        Phase::NotRunning(_)
    )));
    c.send(Request::SaveRules);
    assert!(wait_for(&shared, |s| !s.replies.is_empty()));
    let r = shared.take().replies.remove(0);
    assert_eq!(r.req, Request::SaveRules);
    assert_eq!(r.msg.display(), "not sent: not connected to sockowld");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_failed_write_shuts_the_connection_down() {
    // A peer that never reads: the send buffer fills, a write times out
    // after part of a line.
    let (ours, peer) = UnixStream::pair().unwrap();
    let current = Mutex::new(Some(ours));
    let line = vec![b'x'; 4096];
    let mut n = 0;
    let err = loop {
        match send_line(&current, &line, Duration::from_millis(50)) {
            Ok(()) => n += 1,
            Err(e) => break e,
        }
        assert!(n < 100_000, "the send buffer never filled");
    };
    assert!(err.starts_with("not sent: "), "{err}");
    // The connection is gone for the writer and the reader: the reader's
    // read ends, so it reconnects.
    assert!(current.lock().unwrap().is_none());
    let mut r = BufReader::new(peer);
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut r, &mut buf).unwrap();
    assert_eq!(
        send_line(&current, b"y\n", Duration::from_millis(50)),
        Err("not sent: not connected to sockowld".into())
    );
}

#[test]
fn a_rule_request_round_trips_and_its_refusal_is_the_reply() {
    use crate::rules::{self, tests::rule};
    use sockowl_proto::local::{Match, Origin, rule_hash};
    let mut s = empty();
    s.rules.rules = vec![rule(
        5,
        Action::Deny,
        Match {
            net: Some((IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 32)),
            proto: None,
            ports: None,
            exe: Some("/usr/bin/\u{202e}x".into()),
            dir: None,
        },
        Origin::Local { user: "j".into() },
    )];
    let refused = "rule 5 changed since the UI showed it: nothing done, check it and try again";
    let f = fake(
        "rule",
        vec![(true, vec![hello(VERSION), snap(s)], End::Reply(refused))],
    );
    let (c, shared, _) = start(fast(&f.path));
    assert!(wait_for(&shared, |s| s.phase == Phase::Connected));
    let _hello = f.hellos.recv().unwrap();
    let mut t = rules::Table::default();
    {
        let st = shared.take();
        t.update(st.snapshot.as_ref().unwrap(), st.snapshots, 0, |_| {});
    }
    t.select(0);
    let req = rules::remove(t.selected_row().unwrap()).unwrap();
    c.send(req.clone());
    let sent = f.hellos.recv_timeout(Duration::from_secs(5)).unwrap();
    let Ok(ToDaemon::Request(got)) = serde_json::from_str::<ToDaemon>(&sent) else {
        panic!("{sent}")
    };
    assert_eq!(got, req);
    // The daemon checks the hash against its own rule with the same
    // function: the rule as received matches.
    let snapshot_rule = shared.take().snapshot.as_ref().unwrap().rules.rules[0].clone();
    assert_eq!(
        got,
        Request::RemoveRule {
            id: 5,
            hash: rule_hash(&snapshot_rule).unwrap()
        }
    );
    assert!(wait_for(&shared, |s| !s.replies.is_empty()));
    let r = shared.take().replies.remove(0);
    assert_eq!((r.req, r.msg.display()), (req, refused.into()));
}

#[test]
fn an_answer_round_trips_and_a_lost_race_reads_already_answered() {
    use crate::asks::{
        self, ALREADY_ANSWERED, ARM_DELAY, Asks,
        tests::{dest, prompt},
    };
    let mut s = empty();
    s.questions = vec![prompt(
        3,
        "/usr/bin/\u{202e}x",
        vec![dest("192.0.2.1", 443, Some("example.com"))],
    )];
    let f = fake(
        "answer",
        vec![(
            true,
            vec![hello(VERSION), snap(s)],
            End::Reply("question already answered or timed out"),
        )],
    );
    let (c, shared, _) = start(fast(&f.path));
    assert!(wait_for(&shared, |s| s.phase == Phase::Connected));
    let _hello = f.hellos.recv().unwrap();
    let mut a = Asks::default();
    let now = Instant::now();
    {
        let st = shared.take();
        a.update(
            &st.snapshot.as_ref().unwrap().questions,
            st.snapshots,
            now,
            |_| {},
        );
    }
    a.select(0, now);
    let req = a.request(true, false, now + ARM_DELAY).unwrap();
    c.send(req.clone());
    let sent = f.hellos.recv_timeout(Duration::from_secs(5)).unwrap();
    let Ok(ToDaemon::Request(got)) = serde_json::from_str::<ToDaemon>(&sent) else {
        panic!("{sent}")
    };
    assert_eq!(got, req);
    // The id as received, the shown() form of the exe, the picked
    // destination.
    let Request::Answer {
        question,
        exe,
        dest,
        ..
    } = got
    else {
        panic!()
    };
    assert_eq!(question, sockowl_proto::local::AskId { boot: 7, n: 3 });
    assert_eq!(exe.shown(), "/usr/bin/?x");
    assert_eq!(dest.remote, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert!(wait_for(&shared, |s| !s.replies.is_empty()));
    let r = shared.take().replies.remove(0);
    assert_eq!(r.req, req);
    assert_eq!(asks::reply_text(&r), ALREADY_ANSWERED);
}

#[test]
fn the_dns_ring_is_bounded_and_numbers_never_repeat() {
    use crate::logs::tests::dns;
    let mut r: Ring<DnsEntry> = Ring::new(LOG_ENTRIES);
    r.extend((0..LOG_ENTRIES + 3).map(|i| dns(&format!("n{i}"), "ok", &[], false)));
    assert_eq!((r.items.len(), r.dropped), (LOG_ENTRIES, 3));
    assert_eq!(r.items.front().unwrap().name, RawStr::from("n3"));
    let first: Vec<u64> = r.numbered().map(|(n, _)| n).take(2).collect();
    assert_eq!(first, [3, 4]);
    // A new connection clears the ring; the numbers go on.
    r.clear();
    r.extend([dns("n0", "ok", &[], false)]);
    assert_eq!(
        (r.dropped, r.numbered().next().unwrap().0),
        (0, LOG_ENTRIES as u64 + 3)
    );
}

#[test]
fn the_log_tab_after_a_reconnect_shows_the_backlog_once() {
    use crate::logs::{LogRow, Table};
    let backlog = || line(&ToClient::Log(vec![log_event(1), log_event(2)]));
    let dns_backlog = || {
        line(&ToClient::Dns(vec![crate::logs::tests::dns(
            "a.example",
            "ok",
            &[],
            false,
        )]))
    };
    let mut second = empty();
    second.rules.next_id = 7;
    let f = fake(
        "logdup",
        vec![
            (
                true,
                vec![hello(VERSION), snap(empty()), backlog(), dns_backlog()],
                End::Close,
            ),
            (
                true,
                vec![hello(VERSION), snap(second), backlog(), dns_backlog()],
                End::Hold,
            ),
        ],
    );
    let (_c, shared, _) = start(fast(&f.path));
    let mut t: Table<LogRow> = Table::default();
    let mut dns_t: Table<crate::logs::DnsRow> = Table::default();
    // The table as the window would see it on the first connection.
    assert!(wait_for(&shared, |s| s.log.items.len() == 2
        && s.dns.items.len() == 1));
    {
        let s = shared.take();
        t.update(&s.log, |_| {});
    }
    assert!(wait_for(&shared, |s| s
        .snapshot
        .as_ref()
        .is_some_and(|x| x.rules.next_id == 7)
        && s.log.items.len() == 2
        && s.dns.items.len() == 1));
    let s = shared.take();
    t.update(&s.log, |_| {});
    dns_t.update(&s.dns, |_| {});
    assert_eq!(t.rows().iter().map(|r| r.port).collect::<Vec<_>>(), [2, 1]);
    assert_eq!(dns_t.rows().len(), 1);
}

#[test]
fn a_block_from_a_log_line_round_trips_with_the_terminal_ui_fields() {
    use crate::logs::{self, Block, LogRow, Table, tests::event};
    let host = format!("{}\u{200b}.example.com", "h".repeat(1500));
    let f = fake(
        "logblock",
        vec![(
            true,
            vec![
                hello(VERSION),
                snap(empty()),
                line(&ToClient::Log(vec![event(
                    LogKind::Opened,
                    443,
                    &host,
                    "/usr/bin/curl",
                )])),
            ],
            End::Reply("host block added\u{202e}"),
        )],
    );
    let (c, shared, _) = start(fast(&f.path));
    assert!(wait_for(&shared, |s| s.log.items.len() == 1));
    let _hello = f.hellos.recv().unwrap();
    let mut t: Table<LogRow> = Table::default();
    t.update(&shared.take().log, |_| {});
    t.select(0);
    let req = logs::block(t.selected_row().unwrap(), Block::Host, None).unwrap();
    c.send(req.clone());
    let sent = f.hellos.recv_timeout(Duration::from_secs(5)).unwrap();
    let Ok(ToDaemon::Request(got)) = serde_json::from_str::<ToDaemon>(&sent) else {
        panic!("{sent}")
    };
    // The terminal UI's request: the shown() form of the whole name (the
    // zero-width space becomes "?"), its comment.
    assert_eq!(
        got,
        Request::BlockHost {
            pattern: RawStr::from(host.as_str()).shown().as_str().into(),
            comment: "from the connection log".into(),
        }
    );
    assert!(wait_for(&shared, |s| !s.replies.is_empty()));
    let r = shared.take().replies.remove(0);
    assert_eq!((r.req, r.msg.display()), (req, "host block added?".into()));
}
