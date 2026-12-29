use super::*;
use crate::store::TIMESTAMPS;
use crate::testutil::TempDir;
use sockowl_fleet::manifest::{HubAddr, Key32, MemberV1, Role};
use sockowl_fleet::store::Key;
use sockowl_fleet::{KeyKind, Secret, SecretKey, keys::x25519_public};
use sockowl_proto::net::HostProblem;
use sockowl_transport::{Initiator, MemoryTimestampStore, StaticKey};

const HUB: u8 = 0x05;
const HOST: u8 = 0x06;
const USER: u8 = 0x01;
const STRANGER: u8 = 0x30;

fn secret(seed: u8) -> Secret {
    Secret::from_bytes([seed; 32])
}

fn xk(seed: u8) -> Key32 {
    Key32(x25519_public(&secret(seed)))
}

fn edk(kind: KeyKind, seed: u8) -> Key32 {
    Key32(
        SecretKey::new(kind, &secret(seed))
            .unwrap()
            .public()
            .to_bytes(),
    )
}

fn member(name: &str, kind: MemberKind, role: Role, noise: Key32) -> MemberV1 {
    MemberV1 {
        name: ActorId::new(name).unwrap(),
        kind,
        role,
        capture: false,
        noise,
        host_key: None,
        request_key: None,
        controller_key: None,
        data_key: None,
        binding: None,
        valid_until: None,
        aggregator: None,
        forwards: Vec::new(),
        addrs: Vec::new(),
    }
}

fn genesis() -> Genesis {
    let mut ctl = member("laptop", MemberKind::User, Role::Control, xk(USER));
    ctl.request_key = Some(edk(KeyKind::Request, 0x02));
    ctl.controller_key = Some(edk(KeyKind::Controller, 0x03));
    ctl.data_key = Some(xk(0x04));
    let mut hub = member("hub", MemberKind::Hub, Role::None, xk(HUB));
    hub.addrs = vec![HubAddr("192.0.2.10".parse().unwrap())];
    let mut web1 = member("web1", MemberKind::Host, Role::None, xk(HOST));
    web1.host_key = Some(edk(KeyKind::Host, 0x07));
    Genesis::sign(
        1_798_329_600_000,
        edk(KeyKind::Recovery, 0x0a),
        vec![web1, ctl, hub],
        &SecretKey::new(KeyKind::Controller, &secret(0x03)).unwrap(),
    )
    .unwrap()
}

fn fast() -> Settings {
    Settings {
        tick: Duration::from_millis(100),
        ..Settings::default()
    }
}

fn hub_at(dir: &Path, limits: Limits) -> Arc<Hub> {
    let (store, damage) = HubStore::open(dir, &secret(0x40)).unwrap();
    let responder = Responder::new(StaticKey::new(secret(HUB)).unwrap());
    Arc::new(Hub::new(responder, genesis(), store, &damage, fast(), limits).unwrap())
}

use std::path::Path;

/// A listener on 127.0.0.1 whose connections go to `hub`, until the
/// returned flag is set.
fn listen(hub: &Arc<Hub>) -> (std::net::SocketAddr, Arc<AtomicBool>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    l.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (hub, st) = (hub.clone(), stop.clone());
    std::thread::spawn(move || {
        while !st.load(Ordering::Relaxed) {
            match l.accept() {
                Ok((s, a)) => {
                    s.set_nonblocking(false).unwrap();
                    hub.start_connection(Conn::Tcp(s), a.ip());
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    (addr, stop)
}

/// Stops the listener and waits until no thread holds the hub.
fn stop(hub: Arc<Hub>, flag: Arc<AtomicBool>) {
    flag.store(true, Ordering::Relaxed);
    let t0 = Instant::now();
    while Arc::strong_count(&hub) > 1 {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "the hub is still in use"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A TCP connection from the source address `from`.
fn connect_from(from: [u8; 4], to: std::net::SocketAddr) -> TcpStream {
    use rustix::net::{AddressFamily, SocketType, bind, connect, socket};
    let fd = socket(AddressFamily::INET, SocketType::STREAM, None).unwrap();
    bind(&fd, &std::net::SocketAddr::from((from, 0))).unwrap();
    connect(&fd, &to).unwrap();
    TcpStream::from(fd)
}

/// The client side of a session in a test: a relay or a UI.
struct Client {
    s: TcpStream,
    ch: Channel,
    reader: StreamReader,
    spare: Vec<u8>,
}

/// Message 1 of `seed` to the hub, with the timestamps of `ts`.
fn message1(seed: u8, ts: &mut MemoryTimestampStore) -> (Initiator, [u8; 128]) {
    let key = StaticKey::new(secret(seed)).unwrap();
    Initiator::start(&key, &xk(HUB).0, ts, Tai64N::now(), Instant::now()).unwrap()
}

impl Client {
    fn handshake(s: TcpStream, init: Initiator, m1: &[u8]) -> Result<Client, String> {
        let mut s = s;
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        s.write_all(&frame::prefixed(m1).unwrap()).unwrap();
        let mut r = StreamReader::response(Instant::now());
        let mut spare = Vec::new();
        let m2 = loop {
            match read_msg(&mut s, &mut r, &mut spare)? {
                Some(m) => break m,
                None => continue,
            }
        };
        let session = init
            .finish(&m2, Instant::now())
            .map_err(|e| e.to_string())?;
        let ch = Channel::new(session, fast(), Instant::now()).unwrap();
        Ok(Client {
            s,
            ch,
            reader: StreamReader::transport(),
            spare,
        })
    }

    fn connect(addr: std::net::SocketAddr, seed: u8) -> Result<Client, String> {
        let s = TcpStream::connect(addr).unwrap();
        let (init, m1) = message1(seed, &mut MemoryTimestampStore::default());
        Client::handshake(s, init, &m1)
    }

    fn hash(&self) -> [u8; 32] {
        *self.ch.session().handshake_hash()
    }

    fn send(&mut self, envs: &[NetEnvelopeV1]) {
        self.ch.queue(&net::write_update(envs).unwrap()).unwrap();
    }

    fn hello(&mut self, head: Option<ManifestHead>) {
        let h = HelloV1::new(&SUPPORTED, &self.hash(), head, wall_ms()).unwrap();
        self.send(&[h.to_envelope(HelloV1::VERSION).unwrap()]);
    }

    /// Runs the session for `d`: sends the ticks, gives the updates it
    /// got, or the error that ended it.
    fn pump(&mut self, d: Duration) -> Result<Vec<Vec<NetEnvelopeV1>>, String> {
        let t0 = Instant::now();
        let mut out = Vec::new();
        while t0.elapsed() < d {
            for w in self
                .ch
                .poll_send(Instant::now())
                .map_err(|e| e.to_string())?
            {
                self.s.write_all(&w).map_err(|e| e.to_string())?;
            }
            if let Some(m) = read_msg(&mut self.s, &mut self.reader, &mut self.spare)?
                && let Some(u) = self
                    .ch
                    .receive(&m, Instant::now())
                    .map_err(|e| e.to_string())?
            {
                out.push(net::read_update(&u).map_err(|e| e.to_string())?);
            }
        }
        Ok(out)
    }
}

fn read_msg(
    s: &mut TcpStream,
    r: &mut StreamReader,
    spare: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, String> {
    if !spare.is_empty() {
        let (n, m) = r.feed(spare, Instant::now()).map_err(|e| e.to_string())?;
        spare.drain(..n);
        if m.is_some() {
            return Ok(m);
        }
    }
    let mut buf = [0u8; 65536];
    match s.read(&mut buf) {
        Ok(0) => Err("closed".into()),
        Ok(n) => {
            let (used, m) = r
                .feed(&buf[..n], Instant::now())
                .map_err(|e| e.to_string())?;
            spare.extend_from_slice(&buf[used..n]);
            Ok(m)
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            r.check(Instant::now()).map_err(|e| e.to_string())?;
            Ok(None)
        }
        Err(e) => Err(e.to_string()),
    }
}

fn snapshot() -> Snapshot {
    let line = include_str!("../../../sockowl-proto/testdata/sockowl/local/snapshot/v4.jsonl")
        .lines()
        .next()
        .unwrap();
    serde_json::from_str(line).unwrap()
}

fn host_env(m: HostToHubV1) -> NetEnvelopeV1 {
    m.to_envelope(HostToHubV1::VERSION).unwrap()
}

fn hub_messages(updates: &[Vec<NetEnvelopeV1>]) -> Vec<HubToHostV1> {
    updates
        .iter()
        .flatten()
        .filter_map(|e| HubToHostV1::from_envelope(e, 1).ok())
        .collect()
}

fn refused(hub: &Hub, reason: &str) -> u64 {
    hub.status(Instant::now())
        .total
        .refused
        .get(reason)
        .copied()
        .unwrap_or(0)
}

fn head() -> ManifestHead {
    ManifestHead {
        seq: 0,
        hash: genesis().fingerprint(),
    }
}

#[test]
fn a_host_session_gets_the_hello_and_its_updates_count() {
    let t = TempDir::new("sess-host");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut c = Client::connect(addr, HOST).unwrap();
    c.hello(None);
    let got = c.pump(Duration::from_millis(400)).unwrap();
    let first = &got[0];
    let h = HelloV1::from_envelope(&first[0], HelloV1::VERSION).unwrap();
    assert_eq!(h.head, Some(head()));
    // The relay had no head: the manifest comes with the hello.
    let msgs = hub_messages(&got);
    assert!(
        msgs.iter()
            .any(|m| matches!(m, HubToHostV1::Manifest(b) if b.0 == genesis().to_file().unwrap())),
        "{msgs:?}"
    );

    let mut enc = Encoder::new(delta::Settings::default()).unwrap();
    let up = enc.encode(&snapshot(), 5, Instant::now()).unwrap();
    c.send(&[
        host_env(HostToHubV1::Update(up)),
        host_env(HostToHubV1::Problem(HostProblem {
            kind: ProblemKind::SnapshotReduced,
            age_ms: 1000,
            detail: "flows left out".into(),
        })),
        // Not a kind a host may report: dropped.
        host_env(HostToHubV1::Problem(HostProblem {
            kind: ProblemKind::Fork,
            age_ms: 0,
            detail: "".into(),
        })),
    ]);
    c.pump(Duration::from_millis(400)).unwrap();
    let s = hub.status(Instant::now());
    let web1 = s.members.iter().find(|m| m.name == "web1").unwrap();
    assert_eq!(
        (web1.updates, web1.full, web1.sessions),
        (1, 1, 1),
        "{web1:?}"
    );
    assert_eq!(web1.head.as_deref(), Some("none"));
    assert_eq!(web1.update_lag_ms, Some(5));
    assert_eq!(web1.dropped, 1);
    assert_eq!((s.total.hellos, s.total.sessions_open), (1, 1));
    let p: Vec<_> = s
        .problems
        .iter()
        .map(|p| (p.kind.as_str(), p.subject.as_deref()))
        .collect();
    assert_eq!(p, [("SnapshotReduced", Some("web1"))], "{s:?}");
    assert!(s.problems[0].age_s >= 1);

    // A delta that does not follow: the hub asks for a full snapshot.
    let mut other = Encoder::new(delta::Settings::default()).unwrap();
    other.encode(&snapshot(), 0, Instant::now()).unwrap();
    other.encode(&snapshot(), 0, Instant::now()).unwrap();
    let gap = other.encode(&snapshot(), 0, Instant::now()).unwrap();
    assert!(!gap.full);
    c.send(&[host_env(HostToHubV1::Update(gap))]);
    let got = c.pump(Duration::from_millis(400)).unwrap();
    assert!(hub_messages(&got).contains(&HubToHostV1::NeedSnapshot));
    drop(c);
    stop(hub, flag);
}

#[test]
fn a_second_hello_closes_the_session_as_a_bad_message() {
    let t = TempDir::new("sess-hello2");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut c = Client::connect(addr, HOST).unwrap();
    c.hello(Some(head()));
    let got = c.pump(Duration::from_millis(300)).unwrap();
    assert!(
        hub_messages(&got).is_empty(),
        "no manifest for a current head"
    );
    c.hello(Some(head()));
    let e = c.pump(Duration::from_secs(2)).unwrap_err();
    assert_eq!(e, "closed");
    let s = hub.status(Instant::now());
    assert_eq!(
        s.members
            .iter()
            .find(|m| m.name == "web1")
            .unwrap()
            .bad_messages,
        1
    );
    assert!(s.problems.iter().any(|p| p.kind == "BadMessage"), "{s:?}");
    assert_eq!(s.total.sessions_open, 0);
    stop(hub, flag);
}

#[test]
fn a_first_update_without_a_hello_closes() {
    let t = TempDir::new("sess-nohello");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut c = Client::connect(addr, HOST).unwrap();
    c.send(&[host_env(HostToHubV1::Log(Vec::new()))]);
    assert_eq!(c.pump(Duration::from_secs(2)).unwrap_err(), "closed");
    stop(hub, flag);
}

#[test]
fn a_key_not_in_the_manifest_is_refused() {
    let t = TempDir::new("sess-stranger");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    assert!(Client::connect(addr, STRANGER).is_err());
    assert_eq!(refused(&hub, "initiator key is not a member"), 1);
    // Nothing was stored for it.
    assert!(lock(&hub.store).last(&xk(STRANGER).0).is_none());
    stop(hub, flag);
}

#[test]
fn timestamps_and_the_confirmed_table_survive_a_restart() {
    let t = TempDir::new("sess-restart");
    let dir = t.0.join("store");
    let mut ts = MemoryTimestampStore::default();
    let (init, m1) = message1(HOST, &mut ts);
    {
        let hub = hub_at(&dir, Limits::default());
        let (addr, flag) = listen(&hub);
        let mut c = Client::handshake(TcpStream::connect(addr).unwrap(), init, &m1).unwrap();
        c.hello(Some(head()));
        c.pump(Duration::from_millis(300)).unwrap();
        // The same message 1 again: a replay.
        let (init2, _) = message1(HOST, &mut MemoryTimestampStore::default());
        assert!(Client::handshake(TcpStream::connect(addr).unwrap(), init2, &m1).is_err());
        assert_eq!(refused(&hub, "timestamp not newer than the last one"), 1);
        drop(c);
        stop(hub, flag);
    }
    let hub = hub_at(&dir, Limits::default());
    {
        let store = lock(&hub.store);
        let c: Vec<_> = store.confirmed().map(|(k, a)| (*k, *a)).collect();
        assert_eq!(c, [(xk(HOST).0, "127.0.0.1".parse().unwrap())]);
    }
    let (addr, flag) = listen(&hub);
    let (init2, _) = message1(HOST, &mut MemoryTimestampStore::default());
    assert!(Client::handshake(TcpStream::connect(addr).unwrap(), init2, &m1).is_err());
    assert_eq!(refused(&hub, "timestamp not newer than the last one"), 1);
    // A new message 1 gets in.
    let (init3, m3) = message1(HOST, &mut ts);
    Client::handshake(TcpStream::connect(addr).unwrap(), init3, &m3).unwrap();
    stop(hub, flag);
}

#[test]
fn a_damaged_timestamp_is_a_red_problem_and_refuses_its_member_until_a_reset() {
    let t = TempDir::new("sess-damage");
    let dir = t.0.join("store");
    let mut ts = MemoryTimestampStore::default();
    {
        let (mut store, _) = HubStore::open(&dir, &secret(0x40)).unwrap();
        store.store(&xk(HOST).0, Tai64N::now()).unwrap();
        store
            .raw_for_tests()
            .flip_for_tests(TIMESTAMPS, &Key::new(xk(HOST).0, 0), 40)
            .unwrap();
    }
    let hub = hub_at(&dir, Limits::default());
    let s = hub.status(Instant::now());
    let p = s
        .problems
        .iter()
        .find(|p| p.kind == "StoreDamaged")
        .unwrap();
    assert_eq!(
        (p.severity.as_str(), p.subject.as_deref()),
        ("Red", Some("web1"))
    );
    let (addr, flag) = listen(&hub);
    let (init, m1) = message1(HOST, &mut ts);
    assert!(Client::handshake(TcpStream::connect(addr).unwrap(), init, &m1).is_err());
    assert_eq!(refused(&hub, "initiator key is not a member"), 1);
    assert!(hub.reset_timestamp("nope").is_err());
    hub.reset_timestamp("web1").unwrap();
    assert!(hub.status(Instant::now()).problems.is_empty());
    let (init, m1) = message1(HOST, &mut ts);
    Client::handshake(TcpStream::connect(addr).unwrap(), init, &m1).unwrap();
    stop(hub, flag);
}

/// Both caps of connections before the handshake fill; a new source gets
/// in once the accept timeout closed the idle ones.
#[test]
fn full_pending_caps_free_themselves_after_the_accept_timeout() {
    let t = TempDir::new("sess-caps");
    let limits = Limits {
        pending_total: 4,
        pending_per_source: 2,
        ..Limits::default()
    };
    let hub = hub_at(&t.0.join("store"), limits);
    let (addr, flag) = listen(&hub);
    let idle: Vec<TcpStream> = [
        [127, 0, 0, 2],
        [127, 0, 0, 2],
        [127, 0, 0, 3],
        [127, 0, 0, 3],
    ]
    .into_iter()
    .map(|a| connect_from(a, addr))
    .collect();
    let t0 = Instant::now();
    while hub.status(Instant::now()).total.pending < 4 {
        assert!(t0.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(10));
    }
    // A third from the same source and one from a new source are closed
    // at once.
    for from in [[127, 0, 0, 2], [127, 0, 0, 4]] {
        let mut s = connect_from(from, addr);
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = [0u8; 1];
        assert!(matches!(s.read(&mut b), Ok(0) | Err(_)));
    }
    assert_eq!(hub.status(Instant::now()).total.pending_refused, 2);
    // After the accept timeout (3 s) the idle ones are gone.
    std::thread::sleep(frame::ACCEPT_TIMEOUT + Duration::from_millis(500));
    assert_eq!(hub.status(Instant::now()).total.pending, 0);
    let (init, m1) = message1(HOST, &mut MemoryTimestampStore::default());
    Client::handshake(connect_from([127, 0, 0, 4], addr), init, &m1).unwrap();
    drop(idle);
    stop(hub, flag);
}

#[test]
fn a_third_session_of_a_key_evicts_the_oldest() {
    let t = TempDir::new("sess-evict");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut ts = MemoryTimestampStore::default();
    let mut clients = Vec::new();
    for _ in 0..3 {
        let (init, m1) = message1(HOST, &mut ts);
        let mut c = Client::handshake(TcpStream::connect(addr).unwrap(), init, &m1).unwrap();
        c.hello(Some(head()));
        c.pump(Duration::from_millis(250)).unwrap();
        clients.push(c);
    }
    assert_eq!(
        clients[0].pump(Duration::from_secs(1)).unwrap_err(),
        "closed"
    );
    let s = hub.status(Instant::now());
    let web1 = s.members.iter().find(|m| m.name == "web1").unwrap();
    assert_eq!((web1.evictions, web1.sessions), (1, 2));
    drop(clients);
    stop(hub, flag);
}

#[test]
fn a_ui_gets_the_hosts_it_subscribed_and_the_problems() {
    let t = TempDir::new("sess-ui");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(head()));
    let mut enc = Encoder::new(delta::Settings::default()).unwrap();
    let up = enc.encode(&snapshot(), 0, Instant::now()).unwrap();
    host.send(&[
        host_env(HostToHubV1::Update(up)),
        host_env(HostToHubV1::Problem(HostProblem {
            kind: ProblemKind::LogIncomplete,
            age_ms: 0,
            detail: "12 dropped".into(),
        })),
    ]);
    host.pump(Duration::from_millis(400)).unwrap();

    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let web1 = ActorId::new("web1").unwrap();
    let sub = UiToHubV1::Subscribe(vec![web1.clone(), ActorId::new("nope").unwrap()]);
    ui.send(&[sub.to_envelope(1).unwrap()]);
    let got = ui.pump(Duration::from_millis(800)).unwrap();
    let msgs: Vec<HubToUiV1> = got
        .iter()
        .flatten()
        .filter_map(|e| HubToUiV1::from_envelope(e, 1).ok())
        .collect();
    let mut dec = Decoder::new();
    let hosts: Vec<_> = msgs
        .iter()
        .filter_map(|m| match m {
            HubToUiV1::Host { host, update } => Some((host.clone(), update.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(hosts.len(), 1, "{msgs:?}");
    assert_eq!(hosts[0].0, web1);
    assert!(hosts[0].1.full);
    assert_eq!(dec.apply(&hosts[0].1).unwrap(), snapshot());
    assert!(msgs.iter().any(|m| matches!(
        m,
        HubToUiV1::Problem(p) if p.kind == ProblemKind::LogIncomplete && p.subject == Some(web1.clone())
    )));
    drop((host, ui));
    stop(hub, flag);
}

#[test]
fn host_problems_hold_for_two_minutes_and_offline_hosts_show() {
    let t = TempDir::new("sess-hold");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    let web1 = ActorId::new("web1").unwrap();
    let mut st = lock(&hub.state);
    report(
        &mut st,
        ProblemKind::SnapshotReduced,
        Some(web1.clone()),
        "x".repeat(1000).as_str().into(),
        Some(HOST_PROBLEM_HOLD),
        now,
        now,
    );
    let p = active_problems(&mut st, now + Duration::from_secs(119));
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].detail.as_bytes().len(), MAX_DETAIL);
    assert_eq!(p[0].age_ms, 119_000);
    assert!(active_problems(&mut st, now + Duration::from_secs(121)).is_empty());
    st.hosts.insert(
        web1.clone(),
        HostView {
            last_end: Some(now),
            ..HostView::default()
        },
    );
    assert!(active_problems(&mut st, now + Duration::from_secs(10)).is_empty());
    let p = active_problems(&mut st, now + OFFLINE_AFTER);
    assert_eq!(
        (p[0].kind, p[0].subject.clone()),
        (ProblemKind::Offline, Some(web1))
    );
}

#[test]
fn many_sources_with_a_clock_ahead_show_the_hub_clock_behind() {
    let t = TempDir::new("sess-clock");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    for i in 1..=CLOCK_AHEAD_SOURCES as u8 {
        assert!(hub.status(now).problems.is_empty());
        hub.clock_ahead(IpAddr::from([10, 0, 0, i]), now);
        // The same source again does not count twice.
        hub.clock_ahead(IpAddr::from([10, 0, 0, i]), now);
    }
    let s = hub.status(now);
    assert_eq!(s.problems[0].kind, "HubClockBehind");
    assert_eq!(s.problems[0].severity, "Red");
}

#[test]
fn ipv6_sources_share_their_64() {
    let a: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
    let b: IpAddr = "2001:db8:1:2:ffff::1".parse().unwrap();
    assert_eq!(source_key(a), source_key(b));
    let m: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
    assert_eq!(source_key(m), IpAddr::from([10, 0, 0, 1]));
}

#[test]
fn the_noise_key_must_be_the_hubs() {
    let t = TempDir::new("sess-wronghub");
    let (store, damage) = HubStore::open(&t.0.join("store"), &secret(0x40)).unwrap();
    let responder = Responder::new(StaticKey::new(secret(0x55)).unwrap());
    let e = Hub::new(
        responder,
        genesis(),
        store,
        &damage,
        fast(),
        Limits::default(),
    )
    .unwrap_err();
    assert!(e.contains("not the hub's key"), "{e}");
}
