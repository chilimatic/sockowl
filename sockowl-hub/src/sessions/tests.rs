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
/// A second host, only for counts over members.
const HOST2: u8 = 0x08;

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
    let mut web2 = member("web2", MemberKind::Host, Role::None, xk(HOST2));
    web2.host_key = Some(edk(KeyKind::Host, 0x09));
    Genesis::sign(
        1_798_329_600_000,
        edk(KeyKind::Recovery, 0x0a),
        vec![web1, web2, ctl, hub],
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
                    hub.start_tcp(s, a.ip());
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

    /// Runs the session until `ok` holds for all updates so far; panics
    /// after [`WAIT`].
    fn pump_until(
        &mut self,
        what: &str,
        ok: impl Fn(&[Vec<NetEnvelopeV1>]) -> bool,
    ) -> Vec<Vec<NetEnvelopeV1>> {
        let t0 = Instant::now();
        let mut all = Vec::new();
        loop {
            all.extend(self.pump(Duration::from_millis(20)).unwrap());
            if ok(&all) {
                return all;
            }
            assert!(t0.elapsed() < WAIT, "{what}: not after {WAIT:?}: {all:?}");
        }
    }

    /// Runs the session until the hub's status meets `ok`.
    fn pump_until_status(
        &mut self,
        hub: &Hub,
        what: &str,
        ok: impl Fn(&StatusV1) -> bool,
    ) -> StatusV1 {
        let t0 = Instant::now();
        loop {
            self.pump(Duration::from_millis(20)).unwrap();
            let s = hub.status(Instant::now());
            if ok(&s) {
                return s;
            }
            assert!(t0.elapsed() < WAIT, "{what}: not after {WAIT:?}: {s:?}");
        }
    }

    /// Runs the session until the hub closes it; panics after [`WAIT`].
    fn pump_until_closed(&mut self) -> String {
        let t0 = Instant::now();
        loop {
            if let Err(e) = self.pump(Duration::from_millis(20)) {
                return e;
            }
            assert!(
                t0.elapsed() < WAIT,
                "the session is still open after {WAIT:?}"
            );
        }
    }
}

/// Longest a test waits for an event of the hub before it fails. Every
/// wait ends as soon as the event is there.
const WAIT: Duration = Duration::from_secs(10);

/// The hub's status once `ok` holds; panics after [`WAIT`].
fn wait_status(hub: &Hub, what: &str, ok: impl Fn(&StatusV1) -> bool) -> StatusV1 {
    let t0 = Instant::now();
    loop {
        let s = hub.status(Instant::now());
        if ok(&s) {
            return s;
        }
        assert!(t0.elapsed() < WAIT, "{what}: not after {WAIT:?}: {s:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn member_status<'a>(s: &'a StatusV1, name: &str) -> &'a MemberStatus {
    s.members.iter().find(|m| m.name == name).unwrap()
}

/// Waits until the hub counted `n` refused handshakes for `reason`.
fn wait_refused(hub: &Hub, reason: &str, n: u64) {
    wait_status(hub, reason, |s| {
        s.total.refused.get(reason).copied().unwrap_or(0) >= n
    });
    assert_eq!(refused(hub, reason), n);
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
    let got = c.pump_until("the hello and the manifest", |g| {
        hub_messages(g)
            .iter()
            .any(|m| matches!(m, HubToHostV1::Manifest(_)))
    });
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
    let s = c.pump_until_status(&hub, "the update, the problem and the drop", |s| {
        let w = member_status(s, "web1");
        w.updates == 1 && w.dropped == 1 && !s.problems.is_empty()
    });
    let web1 = member_status(&s, "web1");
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
    c.pump_until("NeedSnapshot", |g| {
        hub_messages(g).contains(&HubToHostV1::NeedSnapshot)
    });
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
    // The hub's hello comes alone: no manifest for a current head.
    let got = c.pump_until("the hub's hello", |g| !g.is_empty());
    assert!(
        hub_messages(&got).is_empty(),
        "no manifest for a current head"
    );
    c.hello(Some(head()));
    assert_eq!(c.pump_until_closed(), "closed");
    // The hub counts the end before it closes the connection.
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
    assert_eq!(c.pump_until_closed(), "closed");
    stop(hub, flag);
}

#[test]
fn a_key_not_in_the_manifest_is_refused() {
    let t = TempDir::new("sess-stranger");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    assert!(Client::connect(addr, STRANGER).is_err());
    wait_refused(&hub, "initiator key is not a member", 1);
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
        // Confirmed: the address is stored.
        c.pump_until_status(&hub, "the confirmed session", |s| {
            s.total.sessions_total == 1
        });
        // The same message 1 again: a replay.
        let (init2, _) = message1(HOST, &mut MemoryTimestampStore::default());
        assert!(Client::handshake(TcpStream::connect(addr).unwrap(), init2, &m1).is_err());
        wait_refused(&hub, "timestamp not newer than the last one", 1);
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
    wait_refused(&hub, "timestamp not newer than the last one", 1);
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
    wait_refused(&hub, "initiator key is not a member", 1);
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
        pending_reserved: 0,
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
    wait_status(&hub, "4 pending", |s| s.total.pending == 4);
    // A third from the same source and one from a new source are closed
    // at once.
    for from in [[127, 0, 0, 2], [127, 0, 0, 4]] {
        let mut s = connect_from(from, addr);
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = [0u8; 1];
        assert!(matches!(s.read(&mut b), Ok(0) | Err(_)));
    }
    // Counted before the close.
    assert_eq!(hub.status(Instant::now()).total.pending_refused, 2);
    // After the accept timeout (3 s) the idle ones are gone.
    wait_status(&hub, "the idle ones closed", |s| s.total.pending == 0);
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
    for i in 1..=3 {
        let (init, m1) = message1(HOST, &mut ts);
        let mut c = Client::handshake(TcpStream::connect(addr).unwrap(), init, &m1).unwrap();
        c.hello(Some(head()));
        c.pump_until_status(&hub, "the confirmed session", |s| {
            s.total.sessions_total == i
        });
        clients.push(c);
    }
    assert_eq!(clients[0].pump_until_closed(), "closed");
    // The hub ends the session before it closes the connection.
    let s = hub.status(Instant::now());
    let web1 = member_status(&s, "web1");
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
    host.pump_until_status(&hub, "the update and the problem", |s| {
        member_status(s, "web1").updates == 1 && !s.problems.is_empty()
    });

    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let web1 = ActorId::new("web1").unwrap();
    let sub = UiToHubV1::Subscribe(vec![web1.clone(), ActorId::new("nope").unwrap()]);
    ui.send(&[sub.to_envelope(1).unwrap()]);
    let got = ui.pump_until("the host and the problem", |g| {
        let m = ui_messages(g);
        m.iter()
            .flatten()
            .any(|m| matches!(m, HubToUiV1::Host { .. }))
            && m.iter()
                .flatten()
                .any(|m| matches!(m, HubToUiV1::Problem(_)))
    });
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
fn many_members_with_a_clock_ahead_show_the_hub_clock_behind() {
    let t = TempDir::new("sess-clock");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    // Keys that are not members never count, from any number of sources.
    for i in 1..=10u8 {
        hub.clock_ahead(&xk(STRANGER).0, IpAddr::from([10, 0, 1, i]), now);
    }
    // One member from many addresses (roaming, or a replay of its
    // message 1) counts once.
    for i in 1..=10u8 {
        hub.clock_ahead(&xk(HOST).0, IpAddr::from([10, 0, 2, i]), now);
        hub.clock_ahead(&xk(HOST).0, IpAddr::from([10, 0, 3, i]), now);
    }
    assert!(hub.status(now).problems.is_empty());
    hub.clock_ahead(&xk(USER).0, IpAddr::from([10, 0, 0, 1]), now);
    assert!(hub.status(now).problems.is_empty());
    assert_eq!(CLOCK_AHEAD_MEMBERS, 3);
    hub.clock_ahead(&xk(HOST2).0, IpAddr::from([10, 0, 0, 1]), now);
    let s = hub.status(now);
    assert_eq!(s.problems[0].kind, "HubClockBehind");
    assert_eq!(s.problems[0].severity, "Red");
    assert!(s.problems[0].detail.starts_with("3 members"), "{s:?}");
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

/// Idle connections from 32 unknown /64s (in 32 /48s) take every slot
/// they may; a member from a source in the confirmed table still gets a
/// handshake.
#[test]
fn unknown_sources_cannot_take_the_reserved_slots() {
    let t = TempDir::new("sess-reserve");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    // web1 had a session from 127.0.0.1: a confirmed source.
    let mut c = Client::connect(addr, HOST).unwrap();
    c.hello(Some(head()));
    c.pump_until_status(&hub, "the confirmed session", |s| {
        s.total.sessions_total == 1
    });
    drop(c);
    let now = Instant::now();
    assert!(
        hub.responder
            .is_confirmed_source(IpAddr::from([127, 0, 0, 1]), now)
    );
    let l = Limits::default();
    let mut held = Vec::new();
    for net in 0..32u16 {
        for host in 0..l.pending_per_source as u16 {
            let a = IpAddr::from([0x2a00, 0x1, net, 0, 0, 0, 0, host + 1]);
            held.extend(hub.admit(a, now));
        }
    }
    assert_eq!(held.len(), l.pending_total - l.pending_reserved);
    assert!(hub.admit(IpAddr::from([127, 0, 0, 9]), now).is_none());
    let (init, m1) = message1(HOST, &mut MemoryTimestampStore::default());
    let mut c = Client::handshake(TcpStream::connect(addr).unwrap(), init, &m1).unwrap();
    c.hello(Some(head()));
    c.pump_until_status(&hub, "the second session", |s| s.total.sessions_total == 2);
    drop((c, held));
    stop(hub, flag);
}

#[test]
fn an_unknown_network_has_its_own_cap() {
    let t = TempDir::new("sess-net");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    let l = Limits::default();
    // Many /64s of one /48, and many addresses of one IPv4 /24.
    let v6: Vec<_> = (0..100u16)
        .filter_map(|i| hub.admit(IpAddr::from([0x2a00, 0x1, 7, i, 0, 0, 0, 1]), now))
        .collect();
    assert_eq!(v6.len(), l.pending_per_net);
    let v4: Vec<_> = (1..=100u8)
        .filter_map(|i| hub.admit(IpAddr::from([198, 51, 100, i]), now))
        .collect();
    assert_eq!(v4.len(), l.pending_per_net);
    assert!(hub.admit(IpAddr::from([198, 51, 101, 1]), now).is_some());
    drop((v6, v4));
    assert_eq!(hub.status(now).total.pending, 0);
}

#[test]
fn unix_connections_have_their_own_table_per_uid() {
    let t = TempDir::new("sess-unix");
    let limits = Limits {
        pending_total: 2,
        pending_reserved: 0,
        ..Limits::default()
    };
    let hub = hub_at(&t.0.join("store"), limits);
    let now = Instant::now();
    let tcp: Vec<_> = (1..=2u8)
        .filter_map(|i| hub.admit(IpAddr::from([127, 0, 0, i]), now))
        .collect();
    assert_eq!(tcp.len(), 2);
    assert!(hub.admit(IpAddr::from([127, 0, 0, 3]), now).is_none());
    // The full TCP table does not stop local UIs; each uid has its cap,
    // by the full 32-bit uid.
    let l = Limits::default();
    let a: Vec<_> = (0..10).filter_map(|_| hub.admit_unix(1000, now)).collect();
    assert_eq!(a.len(), l.unix_pending_per_uid);
    let high: Vec<_> = (0..10)
        .filter_map(|_| hub.admit_unix(1000 + (1 << 24), now))
        .collect();
    assert_eq!(high.len(), l.unix_pending_per_uid);
    // Many uids (a subuid range) fill only the unreserved slots.
    let mut b = Vec::new();
    for uid in 100_000..100_100 {
        b.extend(hub.admit_unix(uid, now));
    }
    assert_eq!(
        a.len() + high.len() + b.len(),
        l.unix_pending_total - l.unix_pending_reserved
    );
    assert!(hub.admit_unix(4242, now).is_none());
    // A uid whose source is confirmed still gets in.
    hub.responder.confirmed(unix_source(1001), &xk(USER).0, now);
    let c: Vec<_> = (0..10).filter_map(|_| hub.admit_unix(1001, now)).collect();
    assert_eq!(c.len(), l.unix_pending_per_uid);
    // Each uid is its own /64 for the rate limits, never a TCP source.
    assert_ne!(source_key(unix_source(1000)), source_key(unix_source(1001)));
    assert_ne!(
        source_key(unix_source(1000)),
        source_key(unix_source(1000 + (1 << 24)))
    );
    assert_eq!(
        unix_source(0x0102_0304),
        "2001:db8:102:304::".parse::<IpAddr>().unwrap()
    );
    assert!(is_unix_range(unix_source(u32::MAX)));
    assert!(is_unix_range("2001:db8:ffff::1".parse().unwrap()));
    assert!(!is_unix_range("2001:db9::1".parse().unwrap()));
    assert!(!is_unix_range(IpAddr::from([0, 0, 3, 232])));
    assert!(!is_unix_range(IpAddr::from([127, 0, 0, 1])));
    drop((tcp, a, high, b, c));
    assert_eq!(hub.status(now).total.pending, 0);
}

#[test]
fn a_host_cannot_replace_a_problem_the_hub_found() {
    let t = TempDir::new("sess-origin");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    let web1 = ActorId::new("web1").unwrap();
    let mut st = lock(&hub.state);
    report(
        &mut st,
        ProblemKind::BadMessage,
        Some(web1.clone()),
        "hub saw it".into(),
        Some(HUB_PROBLEM_HOLD),
        now,
        now,
    );
    let p = ProblemV1::new(
        ProblemKind::BadMessage,
        Some(web1.clone()),
        0,
        "fine".into(),
    );
    report_host(&mut st, p.clone(), now, now);
    let a = active_problems(&mut st, now + Duration::from_secs(300));
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].detail, RawStr::from("hub saw it"));
    // A host's own problem is its own, and the hub's report replaces it.
    let skew = ProblemV1::new(ProblemKind::ClockSkew, Some(web1.clone()), 0, "host".into());
    report_host(&mut st, skew, now, now);
    report(
        &mut st,
        ProblemKind::ClockSkew,
        Some(web1),
        "hub".into(),
        Some(HUB_PROBLEM_HOLD),
        now,
        now,
    );
    let a = active_problems(&mut st, now + Duration::from_secs(300));
    assert_eq!(a.len(), 2);
    assert!(a.iter().all(|p| p.detail != RawStr::from("host")));
}

/// A host with a snapshot update to a UI and a problem.
fn ui_with_limit(name: &str, limit: impl Fn(usize) -> usize) -> (Arc<Hub>, TempDir, usize) {
    let t = TempDir::new(name);
    let mut enc = Encoder::new(delta::Settings::default()).unwrap();
    let bound = enc
        .encode(&snapshot(), 0, Instant::now())
        .unwrap()
        .wire_len_bound();
    let limits = Limits {
        ui_update_bytes: limit(bound),
        ..Limits::default()
    };
    (hub_at(&t.0.join("store"), limits), t, bound)
}

fn ui_session(hub: &Hub, addr: std::net::SocketAddr, with_problem: bool) -> (Client, Client) {
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(head()));
    let mut enc = Encoder::new(delta::Settings::default()).unwrap();
    let up = enc.encode(&snapshot(), 0, Instant::now()).unwrap();
    let mut envs = vec![host_env(HostToHubV1::Update(up))];
    if with_problem {
        envs.push(host_env(HostToHubV1::Problem(HostProblem {
            kind: ProblemKind::LogIncomplete,
            age_ms: 0,
            detail: "12 dropped".into(),
        })));
    }
    host.send(&envs);
    // Both are in the hub before the UI subscribes.
    host.pump_until_status(hub, "the update and the problem", |s| {
        member_status(s, "web1").updates == 1 && (!with_problem || !s.problems.is_empty())
    });
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let sub = UiToHubV1::Subscribe(vec![ActorId::new("web1").unwrap()]);
    ui.send(&[sub.to_envelope(1).unwrap()]);
    (host, ui)
}

fn ui_messages(updates: &[Vec<NetEnvelopeV1>]) -> Vec<Vec<HubToUiV1>> {
    updates
        .iter()
        .map(|u| {
            u.iter()
                .filter_map(|e| HubToUiV1::from_envelope(e, 1).ok())
                .collect()
        })
        .collect()
}

#[test]
fn a_host_that_does_not_fit_after_the_problems_goes_first_next_tick() {
    // The host alone fits; with the problem in front it does not.
    let (hub, _t, _) = ui_with_limit("sess-ui-defer", |b| b + 40);
    let (addr, flag) = listen(&hub);
    let (host, mut ui) = ui_session(&hub, addr, true);
    let got = ui_messages(&ui.pump_until("the host as a full update", |g| {
        ui_messages(g)
            .iter()
            .flatten()
            .any(|m| matches!(m, HubToUiV1::Host { update, .. } if update.full))
    }));
    let problem_at = got
        .iter()
        .position(|u| u.iter().any(|m| matches!(m, HubToUiV1::Problem(_))))
        .expect("the problem");
    let host_at = got
        .iter()
        .position(|u| {
            u.iter()
                .any(|m| matches!(m, HubToUiV1::Host { update, .. } if update.full))
        })
        .expect("the host, as a full update");
    assert!(problem_at < host_at, "{got:?}");
    assert_eq!(hub.status(Instant::now()).total.dropped, 0);
    drop((host, ui));
    stop(hub, flag);
}

#[test]
fn a_host_too_big_alone_is_skipped_and_shown() {
    let (hub, _t, _) = ui_with_limit("sess-ui-big", |b| b / 2);
    let (addr, flag) = listen(&hub);
    let (host, mut ui) = ui_session(&hub, addr, false);
    // The problem comes one tick after the skip, so a host update sent
    // instead would have come before it.
    let got = ui_messages(&ui.pump_until("SnapshotReduced", |g| {
        ui_messages(g)
            .iter()
            .flatten()
            .any(|m| matches!(m, HubToUiV1::Problem(p) if p.kind == ProblemKind::SnapshotReduced))
    }));
    assert!(
        !got.iter()
            .flatten()
            .any(|m| matches!(m, HubToUiV1::Host { .. })),
        "{got:?}"
    );
    // The UI gets the problem instead, and the drop counts once.
    assert!(got.iter().flatten().any(|m| matches!(
        m,
        HubToUiV1::Problem(p) if p.kind == ProblemKind::SnapshotReduced
    )));
    let s = hub.status(Instant::now());
    let laptop = s.members.iter().find(|m| m.name == "laptop").unwrap();
    assert_eq!(laptop.dropped, 1);
    drop((host, ui));
    stop(hub, flag);
}

/// A problem whose detail changes at every tick is due at every tick; a
/// deferred host still goes, because deferred hosts go before problems.
#[test]
fn a_deferred_host_goes_before_problems_due_at_every_tick() {
    let (hub, _t, _) = ui_with_limit("sess-ui-busy", |b| b + 40);
    let (addr, flag) = listen(&hub);
    let busy = Arc::new(AtomicBool::new(true));
    let h = hub.clone();
    let b = busy.clone();
    let reporter = std::thread::spawn(move || {
        let mut i = 0u64;
        while b.load(Ordering::Relaxed) {
            h.report_fleet_problem(ProblemKind::StoreDamaged, &format!("count {i}"));
            i += 1;
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let (host, mut ui) = ui_session(&hub, addr, true);
    ui.pump_until("the host as a full update", |g| {
        ui_messages(g)
            .iter()
            .flatten()
            .any(|m| matches!(m, HubToUiV1::Host { update, .. } if update.full))
    });
    busy.store(false, Ordering::Relaxed);
    reporter.join().unwrap();
    assert_eq!(hub.status(Instant::now()).total.dropped, 0);
    drop((host, ui));
    stop(hub, flag);
}

// The manifest chain (S20) -----------------------------------------------

use crate::store::MANIFEST;
use sockowl_fleet::chain::{
    ChangeV1, Diff, DiffItemV1, FloorRaisedV1, MemberAddedV1, MemberChangedV1, MemberOp,
    sign_change,
};
use sockowl_fleet::sign::Context;
use sockowl_proto::hello::TypeName;

/// A third host, added by a version.
const HOST3: u8 = 0x0c;

/// A change on the hub's head, signed by the controller: `pre` names the
/// members as they are now.
fn signed(hub: &Hub, n: u8, names: &[&str], diff: Vec<Diff>) -> (Vec<u8>, Vec<SigV1>) {
    let c = lock(&hub.chain);
    let pre = names
        .iter()
        .map(|x| {
            let id = ActorId::new(x).unwrap();
            let h = c.0.state().member(&id).map(|e| e.hash().unwrap());
            (id, h)
        })
        .collect();
    let change = ChangeV1 {
        ctx: Context::Manifest,
        fleet: genesis().fingerprint(),
        id: sockowl_proto::Hash([n; 32]),
        expiry: u64::MAX,
        pre,
        diff: diff.iter().map(|d| DiffItemV1::new(d).unwrap()).collect(),
    };
    sign_change(
        &change,
        &[&SecretKey::new(KeyKind::Controller, &secret(0x03)).unwrap()],
    )
    .unwrap()
}

fn add_web3(hub: &Hub) -> u64 {
    let mut web3 = member("web3", MemberKind::Host, Role::None, xk(HOST3));
    web3.host_key = Some(edk(KeyKind::Host, 0x0d));
    let (raw, sigs) = signed(
        hub,
        1,
        &["web3"],
        vec![Diff::MemberAdded(MemberAddedV1 { member: web3 })],
    );
    hub.append_change(raw, sigs).unwrap()
}

/// The versions in the manifest messages, by `seq`.
fn versions(updates: &[Vec<NetEnvelopeV1>]) -> Vec<u64> {
    hub_messages(updates)
        .iter()
        .filter_map(|m| match m {
            HubToHostV1::Manifest(b) => SegmentV1::decode(&b.0).ok(),
            _ => None,
        })
        .flatten()
        .map(|e| e.envelope().seq)
        .collect()
}

#[test]
fn hosts_get_the_versions_they_lack_and_new_ones() {
    let t = TempDir::new("sess-chain");
    let dir = t.0.join("store");
    let hub = hub_at(&dir, Limits::default());
    assert_eq!(add_web3(&hub), 1);
    let (addr, flag) = listen(&hub);
    // A relay without a head gets the genesis, then version 1.
    let mut c = Client::connect(addr, HOST).unwrap();
    c.hello(None);
    let got = c.pump_until("the genesis and v1", |g| versions(g) == [1]);
    let first = hub_messages(&got)
        .into_iter()
        .find(|m| matches!(m, HubToHostV1::Manifest(_)))
        .unwrap();
    assert_eq!(
        first,
        HubToHostV1::Manifest(cbor::Bytes(genesis().to_file().unwrap()))
    );
    let h = HelloV1::from_envelope(&got[0][0], HelloV1::VERSION).unwrap();
    assert_eq!(h.head, Some(hub.head()));
    assert_eq!(hub.head().seq, 1);
    // The added host may connect now; web2 has a session.
    Client::connect(addr, HOST3).unwrap();
    let mut web2 = Client::connect(addr, HOST2).unwrap();
    web2.hello(None);
    web2.pump_until("web2 gets v1", |g| versions(g) == [1]);
    // A new version goes to the open session; it removes web2, whose
    // session ends and whose key is refused from now on.
    let (raw, sigs) = signed(
        &hub,
        2,
        &["web2"],
        vec![Diff::MemberChanged(MemberChangedV1 {
            name: ActorId::new("web2").unwrap(),
            entry: None,
            op: Some(MemberOp::Remove),
        })],
    );
    assert_eq!(hub.append_change(raw.clone(), sigs.clone()).unwrap(), 2);
    c.pump_until("v2 to the open session", |g| versions(g) == [2]);
    let why = web2.pump_until_closed();
    assert!(!why.is_empty());
    assert!(Client::connect(addr, HOST2).is_err());
    // The same change again is refused (applied already).
    assert!(hub.append_change(raw, sigs).is_err());
    let head = hub.head();
    drop(c);
    stop(hub, flag);

    // After a restart the hub has the chain; a relay at v1 gets v2 only,
    // without the genesis.
    let hub = hub_at(&dir, Limits::default());
    assert_eq!(hub.head(), head);
    let (addr, flag) = listen(&hub);
    let v1 = {
        let c = lock(&hub.chain);
        ManifestHead {
            seq: 1,
            hash: c.0.hash_at(1).unwrap(),
        }
    };
    let mut c = Client::connect(addr, HOST).unwrap();
    c.hello(Some(v1));
    let got = c.pump_until("v2", |g| versions(g) == [2]);
    let n = hub_messages(&got)
        .iter()
        .filter(|m| matches!(m, HubToHostV1::Manifest(_)))
        .count();
    assert_eq!(n, 1, "no genesis");
    c.pump_until_status(&hub, "behind", |s| {
        member_status(s, "web1").head.as_deref() == Some("behind")
    });
    drop(c);
    stop(hub, flag);
}

#[test]
fn a_damaged_stored_version_stops_the_chain_and_new_versions() {
    let t = TempDir::new("sess-chain-damage");
    let dir = t.0.join("store");
    {
        let hub = hub_at(&dir, Limits::default());
        add_web3(&hub);
    }
    {
        let (store, _) = HubStore::open(&dir, &secret(0x40)).unwrap();
        store
            .raw_for_tests()
            .flip_for_tests(MANIFEST, &Key::new(genesis().fingerprint().0, 1), 60)
            .unwrap();
    }
    let hub = hub_at(&dir, Limits::default());
    assert_eq!(hub.head().seq, 0);
    let s = hub.status(Instant::now());
    assert!(
        s.problems
            .iter()
            .any(|p| p.kind == "StoreDamaged" && p.detail.contains("v1")),
        "{s:?}"
    );
    let mut web3 = member("web4", MemberKind::Host, Role::None, xk(0x0e));
    web3.host_key = Some(edk(KeyKind::Host, 0x0f));
    let (raw, sigs) = signed(
        &hub,
        3,
        &["web4"],
        vec![Diff::MemberAdded(MemberAddedV1 { member: web3 })],
    );
    let e = hub.append_change(raw, sigs).unwrap_err();
    assert!(e.contains("damaged"), "{e}");
}

#[test]
fn a_member_below_the_floor_is_shown_outdated() {
    let t = TempDir::new("sess-floor");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (raw, sigs) = signed(
        &hub,
        4,
        &[],
        vec![Diff::FloorRaised(FloorRaisedV1 {
            floor: [(TypeName::new(HostToHubV1::TYPE).unwrap(), 2)].into(),
        })],
    );
    // This build refuses a floor above what it knows; a newer one wrote it.
    let e = hub.append_change(raw.clone(), sigs.clone()).unwrap_err();
    assert!(e.contains("above v1"), "{e}");
    hub.append(raw, sigs).unwrap();
    let (addr, flag) = listen(&hub);
    let mut c = Client::connect(addr, HOST).unwrap();
    c.hello(None);
    let s = c.pump_until_status(&hub, "ProtocolTooOld", |s| {
        s.problems.iter().any(|p| p.kind == "ProtocolTooOld")
    });
    let p = s
        .problems
        .iter()
        .find(|p| p.kind == "ProtocolTooOld")
        .unwrap();
    assert_eq!(p.subject.as_deref(), Some("web1"));
    assert!(p.detail.contains(HostToHubV1::TYPE), "{p:?}");
    drop(c);
    stop(hub, flag);
}

fn web2_op(hub: &Hub, n: u8, op: MemberOp) -> u64 {
    let (raw, sigs) = signed(
        hub,
        n,
        &["web2"],
        vec![Diff::MemberChanged(MemberChangedV1 {
            name: ActorId::new("web2").unwrap(),
            entry: None,
            op: Some(op),
        })],
    );
    hub.append_change(raw, sigs).unwrap()
}

#[test]
fn a_suspended_member_is_refused_until_it_is_resumed() {
    let t = TempDir::new("sess-suspend");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut web2 = Client::connect(addr, HOST2).unwrap();
    web2.hello(None);
    web2.pump_until("web2 gets the genesis", |g| {
        hub_messages(g)
            .iter()
            .any(|m| matches!(m, HubToHostV1::Manifest(_)))
    });
    // Suspended: its session ends and its key is refused.
    assert_eq!(web2_op(&hub, 5, MemberOp::Suspend), 1);
    assert!(!web2.pump_until_closed().is_empty());
    assert!(Client::connect(addr, HOST2).is_err());
    // It stays listed, flagged, with a red problem that says why.
    let s = hub.status(Instant::now());
    assert_eq!(member_status(&s, "web2").membership, "suspended");
    assert_eq!(member_status(&s, "web1").membership, "active");
    let p = s
        .problems
        .iter()
        .find(|p| p.kind == "MembershipExpired")
        .unwrap();
    assert_eq!(p.subject.as_deref(), Some("web2"));
    assert_eq!(p.severity, "Red");
    assert!(p.detail.contains("suspended"), "{p:?}");
    // A UI gets it as a red problem of web2.
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let is_flag = |m: &HubToUiV1| {
        matches!(m, HubToUiV1::Problem(p)
            if p.kind == ProblemKind::MembershipExpired
                && p.severity == sockowl_proto::net::Severity::Red
                && p.subject.as_ref().map(|s| s.as_str()) == Some("web2")
                && p.detail.shown().contains("suspended"))
    };
    ui.pump_until("the suspended flag", |g| {
        ui_messages(g).iter().flatten().any(is_flag)
    });
    drop(ui);
    // Resumed: it may connect again, and the flag is gone.
    assert_eq!(web2_op(&hub, 6, MemberOp::Resume), 2);
    Client::connect(addr, HOST2).unwrap();
    let s = hub.status(Instant::now());
    assert_eq!(member_status(&s, "web2").membership, "active");
    assert!(!s.problems.iter().any(|p| p.kind == "MembershipExpired"));
    stop(hub, flag);
}

#[test]
fn a_stored_version_too_large_for_a_segment_is_a_red_problem() {
    let t = TempDir::new("sess-big");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    // The chain refuses such a version; only a damaged store has one.
    lock(&hub.store)
        .put_manifest(
            &genesis().fingerprint(),
            1,
            &cbor::to_vec(&cbor::Bytes(vec![0; MAX_SEGMENT_BYTES])).unwrap(),
        )
        .unwrap();
    hub.seq.store(1, Ordering::SeqCst);
    let e = hub.segment(1).unwrap_err();
    assert!(e.contains("too large"), "{e}");
    let (addr, flag) = listen(&hub);
    let mut c = Client::connect(addr, HOST).unwrap();
    c.hello(None);
    assert!(!c.pump_until_closed().is_empty());
    let s = hub.status(Instant::now());
    assert!(
        s.problems
            .iter()
            .any(|p| p.kind == "StoreDamaged" && p.detail.contains("too large")),
        "{s:?}"
    );
    stop(hub, flag);
}

#[test]
fn a_relay_ahead_of_the_hub_is_a_red_problem() {
    let t = TempDir::new("sess-ahead");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut c = Client::connect(addr, HOST).unwrap();
    c.hello(Some(ManifestHead {
        seq: 7,
        hash: sockowl_proto::Hash([9; 32]),
    }));
    let s = c.pump_until_status(&hub, "Fork", |s| {
        s.problems.iter().any(|p| p.kind == "Fork")
    });
    let p = s.problems.iter().find(|p| p.kind == "Fork").unwrap();
    assert_eq!(p.subject.as_deref(), Some("web1"));
    assert!(p.detail.contains("ahead"), "{p:?}");
    assert_eq!(member_status(&s, "web1").head.as_deref(), Some("ahead"));
    // It is only shown: the hub still appends.
    assert_eq!(add_web3(&hub), 1);
    drop(c);
    // A relay whose head is in the chain clears it.
    let mut c = Client::connect(addr, HOST).unwrap();
    c.hello(Some(hub.head()));
    c.pump_until_status(&hub, "no Fork", |s| {
        !s.problems.iter().any(|p| p.kind == "Fork")
    });
    drop(c);
    stop(hub, flag);
}

#[test]
fn a_head_far_ahead_of_the_hub_clock_stops_new_versions() {
    let t = TempDir::new("sess-head-ahead");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    // A version made while the hub clock was 2 h ahead.
    let mut web3 = member("web3", MemberKind::Host, Role::None, xk(HOST3));
    web3.host_key = Some(edk(KeyKind::Host, 0x0d));
    let (raw, sigs) = signed(
        &hub,
        1,
        &["web3"],
        vec![Diff::MemberAdded(MemberAddedV1 { member: web3 })],
    );
    {
        let mut c = lock(&hub.chain);
        let ev = c.0.build(raw, sigs, wall_ms() + 2 * MAX_FUTURE_MS).unwrap();
        c.0.apply(&ev).unwrap();
    }
    let (raw, sigs) = signed(
        &hub,
        2,
        &[],
        vec![Diff::FloorRaised(FloorRaisedV1 {
            floor: [(TypeName::new(HostToHubV1::TYPE).unwrap(), 1)].into(),
        })],
    );
    let e = hub.append_change(raw, sigs).unwrap_err();
    assert!(e.contains("ahead of the hub clock"), "{e}");
    assert_eq!(hub.head().seq, 1, "nothing written");
    let s = hub.status(Instant::now());
    assert!(
        s.problems
            .iter()
            .any(|p| p.kind == "HubClockBehind" && p.severity == "Red"),
        "{s:?}"
    );
}

#[test]
fn a_hub_clock_ahead_of_most_members_stops_new_versions() {
    let t = TempDir::new("sess-hub-ahead");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    let behind = wall_ms() - MAX_FUTURE_MS;
    {
        let mut st = lock(&hub.state);
        st.member_clocks.insert(xk(HOST).0, (behind, now));
        st.member_clocks.insert(xk(HOST2).0, (behind, now));
        st.member_clocks.insert(xk(USER).0, (wall_ms(), now));
    }
    let mut web3 = member("web3", MemberKind::Host, Role::None, xk(HOST3));
    web3.host_key = Some(edk(KeyKind::Host, 0x0d));
    let (raw, sigs) = signed(
        &hub,
        1,
        &["web3"],
        vec![Diff::MemberAdded(MemberAddedV1 { member: web3 })],
    );
    let e = hub.append_change(raw.clone(), sigs.clone()).unwrap_err();
    assert!(e.contains("ahead of most members"), "{e}");
    assert_eq!(hub.head().seq, 0);
    let s = hub.status(Instant::now());
    assert!(
        s.problems
            .iter()
            .any(|p| p.kind == "ClockSkew" && p.subject.is_none()),
        "{s:?}"
    );
    // The members' clocks agree again: the version is written and the
    // problem is gone.
    lock(&hub.state)
        .member_clocks
        .insert(xk(HOST2).0, (wall_ms(), now));
    assert_eq!(hub.append_change(raw, sigs).unwrap(), 1);
    let s = hub.status(Instant::now());
    assert!(!s.problems.iter().any(|p| p.kind == "ClockSkew"), "{s:?}");
}

/// A write of the controller `laptop` for `host`, with nonce `n`.
fn write_for(hub: &Hub, host: &str, n: u8) -> Vec<u8> {
    use sockowl_fleet::write::{Nonce, WriteRequestV1, WriteV1};
    let (fleet, head) = {
        let c = lock(&hub.chain);
        (c.0.state().fleet(), c.0.head())
    };
    let now = wall_ms();
    let w = WriteV1 {
        ctx: sockowl_fleet::sign::Context::Write,
        fleet,
        host: ActorId::new(host).unwrap(),
        base_rev: None,
        head,
        issued_at: now,
        nonce: Nonce([n; 16]),
        expiry: now + 60_000,
        request: WriteRequestV1::ScanDevices,
    };
    let rk = SecretKey::new(KeyKind::Request, &secret(0x02)).unwrap();
    write::sign(ActorId::new("laptop").unwrap(), w, &rk, None).unwrap()
}

/// Acceptance: the hub passes a checked write of a controller to the
/// target host's session with the same bytes; a write for a member that
/// is no host, or with a bad signature, is dropped and counted.
#[test]
fn a_checked_write_goes_to_its_host_and_a_bad_one_is_dropped() {
    let t = TempDir::new("sess-write");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(head()));
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);

    let good = write_for(&hub, "web1", 1);
    let not_a_host = write_for(&hub, "laptop", 2);
    let mut w: write::SignedWriteV1 = cbor::from_slice(&write_for(&hub, "web1", 3)).unwrap();
    w.sig.0[0] ^= 1;
    let bad_sig = cbor::to_vec(&w).unwrap();
    for w in [&not_a_host, &bad_sig, &good] {
        ui.send(&[UiToHubV1::Write(cbor::Bytes(w.clone()))
            .to_envelope(1)
            .unwrap()]);
    }
    ui.pump_until_status(&hub, "two dropped", |s| {
        member_status(s, "laptop").dropped == 2
    });
    let got = host.pump_until("the write", |g| {
        hub_messages(g)
            .iter()
            .any(|m| matches!(m, HubToHostV1::Request(_)))
    });
    let writes: Vec<_> = hub_messages(&got)
        .into_iter()
        .filter_map(|m| match m {
            HubToHostV1::Request(b) => Some(b.0),
            _ => None,
        })
        .collect();
    assert_eq!(writes, [good]);
    assert!(lock(&hub.state).writes.is_empty(), "sent once");
    let st = hub.status(Instant::now());
    assert!(
        st.problems
            .iter()
            .any(|p| p.kind == "InvalidSignature" && p.subject.as_deref() == Some("laptop")),
        "{:?}",
        st.problems
    );
    drop((host, ui));
    stop(hub, flag);
}

/// One signer has at most `MAX_QUEUED_PER_SIGNER` writes queued for a
/// host; more are dropped and shown as `WriteRateLimit` of the host. A UI
/// session sends at most `UI_WRITES_PER_SECOND` (review N3); more are
/// dropped and shown as `WriteRateLimit` of the member.
#[test]
fn a_full_write_queue_drops_and_shows_the_rate_limit() {
    let t = TempDir::new("sess-write-full");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let env = |i: u8| {
        UiToHubV1::Write(cbor::Bytes(write_for(&hub, "web2", i)))
            .to_envelope(1)
            .unwrap()
    };
    let first: Vec<_> = (0..MAX_QUEUED_PER_SIGNER as u8).map(env).collect();
    ui.send(&first);
    ui.pump_until_status(&hub, "queued", |_| {
        lock(&hub.state)
            .writes
            .get(&ActorId::new("web2").unwrap())
            .is_some_and(|q| q.len() == MAX_QUEUED_PER_SIGNER)
    });
    // A new second of the session's rate.
    std::thread::sleep(Duration::from_millis(1100));
    ui.send(&[env(MAX_QUEUED_PER_SIGNER as u8)]);
    let s = ui.pump_until_status(&hub, "one dropped", |s| {
        member_status(s, "laptop").dropped == 1
    });
    assert!(
        s.problems.iter().any(|p| p.kind == "WriteRateLimit"
            && p.subject.as_deref() == Some("web2")
            && p.detail.contains("this controller")),
        "{:?}",
        s.problems
    );
    let st = lock(&hub.state);
    assert_eq!(
        st.writes[&ActorId::new("web2").unwrap()].len(),
        MAX_QUEUED_PER_SIGNER
    );
    assert_eq!(
        st.write_bytes,
        st.writes
            .values()
            .flatten()
            .map(|w| w.bytes.len())
            .sum::<usize>()
    );
    drop(st);
    // Over the rate of the session: dropped before the checks.
    std::thread::sleep(Duration::from_millis(1100));
    let burst: Vec<_> = (10..10 + UI_WRITES_PER_SECOND as u8 + 1).map(env).collect();
    ui.send(&burst);
    let s = ui.pump_until_status(&hub, "rate", |s| {
        member_status(s, "laptop").dropped == 2 + UI_WRITES_PER_SECOND as u64
    });
    assert!(
        s.problems.iter().any(|p| p.kind == "WriteRateLimit"
            && p.subject.as_deref() == Some("laptop")
            && p.detail.contains("a second")),
        "{:?}",
        s.problems
    );
    drop(ui);
    stop(hub, flag);
}

/// One signer has at most `MAX_SIGNER_QUEUE_BYTES` queued for all hosts
/// together (review N3); a write over it is dropped and shown.
#[test]
fn a_signer_has_a_byte_budget() {
    let t = TempDir::new("sess-write-signer");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    {
        let mut st = lock(&hub.state);
        st.writes
            .entry(ActorId::new("web1").unwrap())
            .or_default()
            .push_back(queued(Instant::now(), "laptop", MAX_SIGNER_QUEUE_BYTES));
        st.write_bytes += MAX_SIGNER_QUEUE_BYTES;
    }
    let (addr, flag) = listen(&hub);
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let w = UiToHubV1::Write(cbor::Bytes(write_for(&hub, "web2", 1)))
        .to_envelope(1)
        .unwrap();
    ui.send(&[w]);
    let s = ui.pump_until_status(&hub, "dropped", |s| member_status(s, "laptop").dropped == 1);
    assert!(
        s.problems
            .iter()
            .any(|p| p.kind == "WriteRateLimit" && p.detail.contains("most bytes")),
        "{:?}",
        s.problems
    );
    assert!(
        !lock(&hub.state)
            .writes
            .contains_key(&ActorId::new("web2").unwrap())
    );
    drop(ui);
    stop(hub, flag);
}

fn queued(at: Instant, by: &str, len: usize) -> Queued {
    Queued {
        at,
        by: ActorId::new(by).unwrap(),
        write: sockowl_proto::Hash([0; 32]),
        head_seq: None,
        session: None,
        bytes: vec![0; len],
    }
}

/// All queues together stay within MAX_WRITE_QUEUE_BYTES, the oldest
/// write goes first; expired writes are swept.
#[test]
fn the_write_queues_have_a_byte_budget_and_expire() {
    let t = TempDir::new("sess-write-budget");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    let mut st = lock(&hub.state);
    let big = MAX_WRITE_QUEUE_BYTES / 4;
    for (i, h) in ["web1", "web2", "web3", "web4", "web5"]
        .into_iter()
        .enumerate()
    {
        st.writes
            .entry(ActorId::new(h).unwrap())
            .or_default()
            .push_back(queued(now + Duration::from_millis(i as u64), "laptop", big));
        st.write_bytes += big;
    }
    let dropped = st.total.dropped;
    write_budget(&mut st);
    assert_eq!(st.write_bytes, 4 * big);
    assert!(
        !st.writes.contains_key(&ActorId::new("web1").unwrap()),
        "the oldest went"
    );
    assert_eq!(st.total.dropped, dropped + 1);
    // The signer with the most bytes loses its oldest write first.
    st.writes
        .entry(ActorId::new("web1").unwrap())
        .or_default()
        .push_back(queued(now, "desk", 10));
    st.write_bytes += 10;
    write_budget(&mut st);
    let by = signer_bytes(&st);
    assert_eq!(
        by[&ActorId::new("desk").unwrap()],
        10,
        "the small signer keeps its write"
    );
    assert_eq!(by[&ActorId::new("laptop").unwrap()], 3 * big);
    assert!(st.write_bytes <= MAX_WRITE_QUEUE_BYTES);
    // Expired writes go at the sweep.
    let later = now + WRITE_HOLD + Duration::from_secs(1);
    sweep_writes(&mut st, later, true);
    assert!(st.writes.is_empty());
    assert_eq!(st.write_bytes, 0);
    assert_eq!(st.total.dropped, dropped + 6);
}

/// A host session sends at most HOST_WRITES_PER_SECOND writes a second:
/// the relay passes no more, and holds none.
#[test]
fn writes_go_to_the_host_at_the_rate_of_the_relay() {
    let t = TempDir::new("sess-write-pace");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(head()));
    host.pump(Duration::from_millis(300)).unwrap();
    {
        let mut st = lock(&hub.state);
        let q = st.writes.entry(ActorId::new("web1").unwrap()).or_default();
        for _ in 0..2 * HOST_WRITES_PER_SECOND {
            q.push_back(queued(Instant::now(), "laptop", 3));
        }
        st.write_bytes += 6 * HOST_WRITES_PER_SECOND;
    }
    let requests = |g: &[Vec<NetEnvelopeV1>]| {
        hub_messages(g)
            .iter()
            .filter(|m| matches!(m, HubToHostV1::Request(_)))
            .count()
    };
    let first = host.pump(Duration::from_millis(700)).unwrap();
    assert_eq!(requests(&first), HOST_WRITES_PER_SECOND);
    host.pump_until("the rest", |g| requests(g) == HOST_WRITES_PER_SECOND);
    assert!(lock(&hub.state).writes.is_empty());
    drop(host);
    stop(hub, flag);
}

/// S25-SEC-3: a beacon goes before a flood of queued writes, and beacons
/// leave one of the rate to the writes.
#[test]
fn beacons_pass_a_flood_of_writes() {
    let t = TempDir::new("sess-beacon-flood");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(head()));
    host.pump(Duration::from_millis(300)).unwrap();
    {
        let mut st = lock(&hub.state);
        let q = st.writes.entry(ActorId::new("web1").unwrap()).or_default();
        for _ in 0..4 * HOST_WRITES_PER_SECOND {
            q.push_back(queued(Instant::now(), "laptop", 3));
        }
        st.write_bytes += 12 * HOST_WRITES_PER_SECOND;
        for n in 0..HOST_WRITES_PER_SECOND as u64 + 1 {
            st.beacon_gen += 1;
            let seq_no = st.beacon_gen;
            st.beacons.insert(
                ActorId::new(&format!("ctl{n}")).unwrap(),
                Beacon { at: Instant::now(), head: hub.head().hash, time: wall_ms(), seq_no, bytes: Arc::new(vec![n as u8]) },
            );
        }
    }
    let requests = |g: &[Vec<NetEnvelopeV1>]| {
        hub_messages(g)
            .iter()
            .filter(|m| matches!(m, HubToHostV1::Request(_)))
            .count()
    };
    let first = host.pump(Duration::from_millis(700)).unwrap();
    assert_eq!(beacons_of(&first).len(), HOST_WRITES_PER_SECOND - 1, "beacons first");
    assert_eq!(requests(&first), 1, "one left to the writes");
    let got = host.pump_until("the last beacon", |g| beacons_of(g).len() == 2);
    assert!(requests(&got) >= 1);
    drop(host);
    stop(hub, flag);
}

/// A signed answer of web1 (host key seed 0x07, or `key` if given) to
/// write `w`.
fn answer_for(hub: &Hub, w: &[u8], conflict: bool, key: u8) -> Vec<u8> {
    use sockowl_fleet::ack::{AckResultV1, AckV1, ConflictV1, SignedReplyV1};
    use sockowl_proto::ledger::RevisionV1;
    let (fleet, head) = {
        let c = lock(&hub.chain);
        (c.0.state().fleet(), c.0.head())
    };
    let (by, write) = ack::write_ref(w).unwrap();
    let host = ActorId::new("web1").unwrap();
    let rev = RevisionV1 {
        counter: 3,
        hash: sockowl_proto::Hash([3; 32]),
    };
    let hk = SecretKey::new(KeyKind::Host, &secret(key)).unwrap();
    let (raw, sig) = if conflict {
        let c = ConflictV1 {
            ctx: sockowl_fleet::sign::Context::Conflict,
            fleet,
            host,
            by,
            write,
            controller: false,
            base_rev: Some(2),
            rev,
            rules: Default::default(),
            entries: Vec::new(),
            more: false,
            answer: None,
            head,
        };
        let s = sockowl_fleet::sign::sign(&hk, c).unwrap();
        (s.raw().to_vec(), *s.sig())
    } else {
        let a = AckV1 {
            ctx: sockowl_fleet::sign::Context::Ack,
            fleet,
            host,
            by,
            write,
            controller: false,
            result: AckResultV1::Applied,
            rev,
            head,
        };
        let s = sockowl_fleet::sign::sign(&hk, a).unwrap();
        (s.raw().to_vec(), *s.sig())
    };
    cbor::to_vec(&SignedReplyV1 {
        reply: cbor::Bytes(raw),
        sig: cbor::Bytes(sig.to_vec()),
    })
    .unwrap()
}

/// S24: a host's signed answer to a write the hub passed on goes to the
/// UI session that sent the write, as `Ack` or `Conflict`, once. One
/// with a bad signature, signed by another host than the session's, to
/// a write the hub did not pass on, or a second one to the same write,
/// is dropped and counted. Another session of the same member gets none.
#[test]
fn a_write_answer_goes_to_the_session_that_sent_the_write() {
    let t = TempDir::new("sess-answer");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(head()));
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let w1 = write_for(&hub, "web1", 1);
    let w2 = write_for(&hub, "web1", 2);
    let not_sent = write_for(&hub, "web1", 3);
    for w in [&w1, &w2] {
        ui.send(&[UiToHubV1::Write(cbor::Bytes(w.clone()))
            .to_envelope(1)
            .unwrap()]);
    }
    ui.pump(Duration::from_millis(300)).unwrap();
    host.pump_until("the writes", |g| {
        hub_messages(g)
            .iter()
            .filter(|m| matches!(m, HubToHostV1::Request(_)))
            .count()
            == 2
    });
    assert_eq!(lock(&hub.state).forwarded.len(), 2);
    let applied = answer_for(&hub, &w1, false, 0x07);
    let conflict = answer_for(&hub, &w2, true, 0x07);
    let unknown = answer_for(&hub, &not_sent, false, 0x07);
    // Signed with the key of web2: not the session's host.
    let other = answer_for(&hub, &w1, false, 0x09);
    let mut bad: sockowl_fleet::ack::SignedReplyV1 = cbor::from_slice(&applied).unwrap();
    bad.sig.0[0] ^= 1;
    let bad = cbor::to_vec(&bad).unwrap();
    let envs: Vec<_> = [&bad, &other, &unknown, &applied, &conflict, &applied]
        .into_iter()
        .map(|b| host_env(HostToHubV1::Ack(cbor::Bytes(b.clone()))))
        .collect();
    host.send(&envs);
    host.pump_until_status(&hub, "four dropped", |s| {
        member_status(s, "web1").dropped == 4
    });
    assert!(
        lock(&hub.state).forwarded.is_empty(),
        "one answer per write"
    );
    // A second session of the member: the answers are not its own.
    let mut ui2 = Client::connect(addr, USER).unwrap();
    ui2.hello(None);
    let got = ui.pump_until("the answers", |g| {
        ui_messages(g)
            .iter()
            .flatten()
            .any(|m| matches!(m, HubToUiV1::Conflict { .. }))
    });
    let answers: Vec<_> = ui_messages(&got)
        .into_iter()
        .flatten()
        .filter_map(|m| match m {
            HubToUiV1::Ack { host, ack } => Some(("ack", host, ack.0)),
            HubToUiV1::Conflict { host, conflict } => Some(("conflict", host, conflict.0)),
            _ => None,
        })
        .collect();
    let web1 = ActorId::new("web1").unwrap();
    assert_eq!(
        answers,
        [("ack", web1.clone(), applied), ("conflict", web1, conflict)]
    );
    let st = lock(&hub.state);
    assert!(st.answers.is_empty() && st.answer_bytes == 0, "sent once");
    drop(st);
    let other = ui2.pump(Duration::from_millis(300)).unwrap();
    assert!(
        !ui_messages(&other)
            .iter()
            .flatten()
            .any(|m| matches!(m, HubToUiV1::Ack { .. } | HubToUiV1::Conflict { .. })),
        "the other session gets none"
    );
    drop((host, ui, ui2));
    stop(hub, flag);
}

/// The answers of one host together stay within
/// MAX_ANSWER_BYTES_PER_HOST, and go only to a session that is open;
/// the records of forwarded writes go after WRITE_HOLD.
#[test]
fn write_answers_have_a_budget_per_host() {
    let t = TempDir::new("sess-answer-host");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    let mut st = lock(&hub.state);
    let session = st.sessions.add(&[9; 32]).0;
    st.close.insert(session, Arc::new(AtomicBool::new(false)));
    let laptop = ActorId::new("laptop").unwrap();
    let (web1, web2) = (ActorId::new("web1").unwrap(), ActorId::new("web2").unwrap());
    let record = |st: &mut State, host: &ActorId, n: u8, at, session| {
        st.forwarded.insert(
            (host.clone(), sockowl_proto::Hash([n; 32])),
            Forwarded {
                at,
                by: laptop.clone(),
                session,
                resend: None,
            },
        );
    };
    let big = || vec![0u8; ack::MAX_REPLY_BYTES];
    let n = MAX_ANSWER_BYTES_PER_HOST / ack::MAX_REPLY_BYTES;
    for i in 0..=n as u8 {
        record(&mut st, &web1, i, now, Some(session));
    }
    for i in 0..n as u8 {
        let h = sockowl_proto::Hash([i; 32]);
        assert_eq!(
            keep_answer(&mut st, &web1, (&laptop, &h), false, big(), now),
            0
        );
    }
    let h = sockowl_proto::Hash([n as u8; 32]);
    assert_eq!(
        keep_answer(&mut st, &web1, (&laptop, &h), false, big(), now),
        1,
        "web1 is full"
    );
    // Another host still has room; a write of another signer, or one with
    // no record, does not.
    record(&mut st, &web2, 1, now, Some(session));
    let h = sockowl_proto::Hash([1; 32]);
    assert_eq!(
        keep_answer(&mut st, &web2, (&web1, &h), false, vec![1], now),
        1,
        "other signer"
    );
    record(&mut st, &web2, 1, now, Some(session));
    assert_eq!(
        keep_answer(&mut st, &web2, (&laptop, &h), false, vec![1], now),
        0
    );
    assert_eq!(
        keep_answer(&mut st, &web2, (&laptop, &h), false, vec![1], now),
        1,
        "a second answer"
    );
    // A session that ended gets none.
    record(&mut st, &web2, 2, now, None);
    let h = sockowl_proto::Hash([2; 32]);
    assert_eq!(
        keep_answer(&mut st, &web2, (&laptop, &h), false, vec![1], now),
        1,
        "no session"
    );
    // An old record goes.
    let old = now.checked_sub(WRITE_HOLD).unwrap();
    record(&mut st, &web2, 3, old, Some(session));
    sweep_answers(&mut st, now);
    assert!(st.forwarded.is_empty());
}

/// Kept answers older than WRITE_HOLD are dropped and counted.
#[test]
fn write_answers_expire() {
    let t = TempDir::new("sess-answer-bound");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    let mut st = lock(&hub.state);
    let a = |at| Answer {
        at,
        host: ActorId::new("web1").unwrap(),
        conflict: false,
        bytes: vec![0; 10],
    };
    let old = now.checked_sub(WRITE_HOLD).unwrap();
    let id = st.sessions.add(&[9; 32]).0;
    st.answers.entry(id).or_default().extend([a(old), a(now)]);
    st.answer_bytes = 20;
    let dropped = st.total.dropped;
    sweep_answers(&mut st, now);
    assert_eq!(st.answer_bytes, 10);
    assert_eq!(st.total.dropped, dropped + 1);
    assert_eq!(st.answers.values().map(VecDeque::len).sum::<usize>(), 1);
}

// State statements, head beacons and head lag (S25) ----------------------

use sockowl_fleet::statement::{BeaconV1, sign_beacon};

/// A beacon of `laptop` for the hub's head with `counter`.
fn beacon_for(hub: &Hub, counter: u64) -> Vec<u8> {
    let (fleet, head) = {
        let c = lock(&hub.chain);
        (c.0.state().fleet(), c.0.head())
    };
    let b = BeaconV1 {
        ctx: Context::Beacon,
        fleet,
        by: ActorId::new("laptop").unwrap(),
        head,
        time: wall_ms(),
        counter,
    };
    sign_beacon(&SecretKey::new(KeyKind::Request, &secret(0x02)).unwrap(), b).unwrap()
}

/// A state statement of web1 (host key 0x07) for `head`.
fn state_for(hub: &Hub, head: sockowl_proto::Hash, counter: u64) -> Vec<u8> {
    let fleet = lock(&hub.chain).0.state().fleet();
    let s = StateV1 {
        ctx: Context::State,
        fleet,
        host: ActorId::new("web1").unwrap(),
        rev: sockowl_proto::ledger::RevisionV1 {
            counter: 2,
            hash: sockowl_proto::Hash([2; 32]),
        },
        head,
        time: wall_ms(),
        counter,
    };
    let s = sockowl_fleet::sign::sign(&SecretKey::new(KeyKind::Host, &secret(0x07)).unwrap(), s)
        .unwrap();
    cbor::to_vec(&SignedStatementV1 {
        body: cbor::Bytes(s.raw().to_vec()),
        sig: cbor::Bytes(s.sig().to_vec()),
    })
    .unwrap()
}

fn beacons_of(updates: &[Vec<NetEnvelopeV1>]) -> Vec<Vec<u8>> {
    hub_messages(updates)
        .into_iter()
        .filter_map(|m| match m {
            HubToHostV1::Beacon(b) => Some(b.0),
            _ => None,
        })
        .collect()
}

/// S25: a controller's beacon goes to the host sessions with the same
/// bytes; a beacon with a bad signature, one whose counter does not grow
/// (stored: also after a restart) and one too soon after the last are
/// dropped. One UI session gets one beacon checked per BEACON_MIN_GAP,
/// counted before the signature check (S25-SEC-1): a good beacon right
/// after a bad one in the same session is dropped. The status shows the
/// time since the last beacon.
#[test]
fn a_beacon_goes_to_the_hosts_and_a_bad_one_is_dropped() {
    let t = TempDir::new("sess-beacon");
    let dir = t.0.join("store");
    let hub = hub_at(&dir, Limits::default());
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(head()));
    // The host states the hub's head: a beacon for it counts as passed.
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(state_for(&hub, hub.head().hash, 5))))]);
    host.pump_until_status(&hub, "current", |s| {
        member_status(s, "web1").head.as_deref() == Some("current")
    });
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let good = beacon_for(&hub, 10);
    let mut bad: SignedStatementV1 = cbor::from_slice(&beacon_for(&hub, 11)).unwrap();
    bad.sig.0[0] ^= 1;
    let bad = cbor::to_vec(&bad).unwrap();
    let soon = beacon_for(&hub, 12);
    let send = |ui: &mut Client, bs: &[&Vec<u8>]| {
        for b in bs {
            ui.send(&[UiToHubV1::Beacon(cbor::Bytes((*b).clone()))
                .to_envelope(1)
                .unwrap()]);
        }
    };
    send(&mut ui, &[&bad, &good]);
    ui.pump_until_status(&hub, "both dropped", |s| {
        member_status(s, "laptop").dropped == 2
    });
    assert!(lock(&hub.state).beacons.is_empty(), "the session's gap");
    drop(ui);
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    send(&mut ui, &[&good, &soon]);
    ui.pump_until_status(&hub, "soon dropped", |s| {
        member_status(s, "laptop").dropped == 3
    });
    let got = host.pump_until("the beacon", |g| !beacons_of(g).is_empty());
    assert_eq!(beacons_of(&got), std::slice::from_ref(&good));
    let st = hub.status(Instant::now());
    assert!(member_status(&st, "laptop").last_beacon_s.is_some());
    assert!(member_status(&st, "web1").last_beacon_s.is_some());
    assert_eq!(member_status(&st, "web2").last_beacon_s, None);
    drop((host, ui));
    stop(hub, flag);

    // After a restart the stored counter refuses a replay.
    let hub = hub_at(&dir, Limits::default());
    let (addr, flag) = listen(&hub);
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    ui.send(&[UiToHubV1::Beacon(cbor::Bytes(good)).to_envelope(1).unwrap()]);
    ui.pump_until_status(&hub, "the replay dropped", |s| {
        member_status(s, "laptop").dropped == 1
    });
    assert!(lock(&hub.state).beacons.is_empty());
    drop(ui);
    stop(hub, flag);
}

/// S25: a host's state statement goes to the UIs subscribed to it and
/// sets its head; a head behind the hub's makes the hub send the versions
/// after it again (the host's fetch). A replayed statement and one by
/// another host's key are dropped.
#[test]
fn a_state_statement_goes_to_the_ui_and_a_behind_host_gets_the_versions_again() {
    let t = TempDir::new("sess-state");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    assert_eq!(add_web3(&hub), 1);
    let (addr, flag) = listen(&hub);
    let v1 = hub.head();
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(v1));
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let sub = UiToHubV1::Subscribe(vec![ActorId::new("web1").unwrap()]);
    ui.send(&[sub.to_envelope(1).unwrap()]);
    ui.pump(Duration::from_millis(300)).unwrap();
    let current = state_for(&hub, v1.hash, 5);
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(current.clone())))]);
    host.pump_until_status(&hub, "current", |s| {
        member_status(s, "web1").head.as_deref() == Some("current")
    });
    let got = ui.pump_until("the statement", |g| {
        ui_messages(g)
            .iter()
            .flatten()
            .any(|m| matches!(m, HubToUiV1::State { .. }))
    });
    let states: Vec<_> = ui_messages(&got)
        .into_iter()
        .flatten()
        .filter_map(|m| match m {
            HubToUiV1::State { host, statement } => Some((host, statement.0)),
            _ => None,
        })
        .collect();
    assert_eq!(states, [(ActorId::new("web1").unwrap(), current.clone())]);
    // A replay, then (after the gap) a statement at the genesis: behind,
    // and v1 goes again.
    std::thread::sleep(STATE_MIN_GAP);
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(current)))]);
    host.pump_until_status(&hub, "the replay", |s| member_status(s, "web1").dropped == 1);
    std::thread::sleep(STATE_MIN_GAP);
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(state_for(
        &hub,
        genesis().fingerprint(),
        6,
    ))))]);
    host.pump_until("v1 again", |g| versions(g) == [1]);
    let st = hub.status(Instant::now());
    assert_eq!(member_status(&st, "web1").head.as_deref(), Some("behind"));
    assert_eq!(member_status(&st, "web1").dropped, 1, "the replay");
    assert!(member_status(&st, "web1").head_lag_s.is_some());
    // The same old head again soon after: no second resend (S25-SEC-5).
    std::thread::sleep(STATE_MIN_GAP);
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(state_for(
        &hub,
        genesis().fingerprint(),
        7,
    ))))]);
    host.pump_until_status(&hub, "taken", |s| {
        member_status(s, "web1").dropped == 1 && lock(&hub.state).hosts[&ActorId::new("web1").unwrap()].state_counter == Some(7)
    });
    assert!(versions(&host.pump(Duration::from_millis(1500)).unwrap()).is_empty());
    drop((host, ui));
    stop(hub, flag);
}

/// S25: a host behind the hub's head for the head lag limit is shown as
/// `HeadLag`, and one with a session for the beacon window without a
/// beacon passed to it as `NoHeadBeacon`; neither while it has no
/// session. A new head makes every host with a known head behind.
#[test]
fn head_lag_and_no_beacon_show_while_the_host_has_a_session() {
    let t = TempDir::new("sess-lag");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let now = Instant::now();
    let web1 = ActorId::new("web1").unwrap();
    {
        let mut st = lock(&hub.state);
        let h = st.hosts.entry(web1.clone()).or_default();
        h.open = 1;
        h.online_since = Some(now);
        h.state_counter = Some(1);
    }
    add_web3(&hub);
    let kinds = |at: Instant| -> Vec<ProblemKind> {
        active_problems(&mut lock(&hub.state), at)
            .into_iter()
            .filter(|p| p.subject.as_ref() == Some(&web1))
            .map(|p| p.kind)
            .collect()
    };
    assert!(kinds(now).is_empty());
    let d = Timing::default();
    let later = Instant::now() + d.head_lag_limit.max(d.beacon_window);
    let got = kinds(later);
    assert!(
        got.contains(&ProblemKind::HeadLag) && got.contains(&ProblemKind::NoHeadBeacon),
        "{got:?}"
    );
    lock(&hub.state).hosts.get_mut(&web1).unwrap().beacon_passed = Some(later);
    assert_eq!(kinds(later), [ProblemKind::HeadLag]);
    lock(&hub.state).hosts.get_mut(&web1).unwrap().open = 0;
    assert!(kinds(later).is_empty());
}

/// The head lag limit and the beacon window of the problems are the
/// hub's settings (`--head-lag-limit`, `--beacon-window`).
#[test]
fn head_lag_and_no_beacon_follow_the_settings() {
    let t = TempDir::new("sess-lag-settings");
    let timing = Timing {
        head_lag_limit: Duration::from_secs(60),
        beacon_window: Duration::from_secs(1200),
        ..Timing::default()
    };
    let hub = hub_at(&t.0.join("store"), Limits { timing, ..Limits::default() });
    let now = Instant::now();
    let web1 = ActorId::new("web1").unwrap();
    {
        let mut st = lock(&hub.state);
        let h = st.hosts.entry(web1.clone()).or_default();
        h.open = 1;
        h.online_since = Some(now);
        h.behind_since = Some(now);
    }
    let kinds = |at: Instant| -> Vec<ProblemKind> {
        active_problems(&mut lock(&hub.state), at)
            .into_iter()
            .filter(|p| p.subject.as_ref() == Some(&web1))
            .map(|p| p.kind)
            .collect()
    };
    assert!(kinds(now + Duration::from_secs(59)).is_empty());
    assert_eq!(kinds(now + Duration::from_secs(600)), [ProblemKind::HeadLag]);
    assert_eq!(kinds(now + Duration::from_secs(1200)).len(), 2);
    let bad = Timing { max_beacon_age: Duration::from_secs(700), ..Timing::default() };
    let e = Hub::new(
        Responder::new(StaticKey::new(secret(HUB)).unwrap()),
        genesis(),
        HubStore::open(&t.0.join("store2"), &secret(0x40)).unwrap().0,
        &[],
        fast(),
        Limits { timing: bad, ..Limits::default() },
    )
    .err()
    .unwrap();
    assert!(e.contains("max beacon age"), "{e}");
}

/// S25-SEC-5: a host session sends the versions after a stated head
/// again for another head at once, for the same head only RESEND_EVERY
/// after the last resend.
#[test]
fn a_resend_for_the_same_head_waits() {
    let t0 = Instant::now();
    assert!(resend_due(None, 0, t0));
    let last = Some((0, t0));
    assert!(!resend_due(last, 0, t0 + Duration::from_secs(2)));
    assert!(!resend_due(last, 1, t0 + Duration::from_secs(2)), "S25-R2-5: any head");
    assert!(resend_due(last, 1, t0 + RESEND_MIN_GAP));
    assert!(!resend_due(last, 0, t0 + RESEND_MIN_GAP));
    assert!(resend_due(last, 0, t0 + RESEND_EVERY));
}

/// S25-R2-5: one host session gets one state statement checked per
/// STATE_MIN_GAP, counted before its decode: a good statement right
/// after a malformed one in the same session is dropped.
#[test]
fn a_host_session_gets_one_statement_checked_per_gap() {
    let t = TempDir::new("sess-state-gap");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let v = hub.head();
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(v));
    host.send(&[
        host_env(HostToHubV1::State(cbor::Bytes(b"junk".to_vec()))),
        host_env(HostToHubV1::State(cbor::Bytes(state_for(&hub, v.hash, 5)))),
    ]);
    host.pump_until_status(&hub, "both dropped", |s| member_status(s, "web1").dropped == 2);
    assert_eq!(lock(&hub.state).hosts.get(&ActorId::new("web1").unwrap()).and_then(|h| h.state_counter), None);
    drop(host);
    stop(hub, flag);
}

/// S25-R2-1: a stored beacon whose own time is past the max beacon age
/// is not sent to a new host session (the host would drop it), and does
/// not count as passed, so `NoHeadBeacon` stays.
#[test]
fn a_stale_beacon_is_not_passed() {
    let t = TempDir::new("sess-beacon-stale");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    {
        let mut st = lock(&hub.state);
        st.beacon_gen += 1;
        let seq_no = st.beacon_gen;
        let old = wall_ms() - 3 * 60 * 1000;
        st.beacons.insert(
            ActorId::new("laptop").unwrap(),
            Beacon { at: Instant::now(), head: hub.head().hash, time: old, seq_no, bytes: Arc::new(vec![1]) },
        );
    }
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(head()));
    let got = host.pump(Duration::from_millis(1500)).unwrap();
    assert!(beacons_of(&got).is_empty());
    assert_eq!(lock(&hub.state).hosts[&ActorId::new("web1").unwrap()].beacon_passed, None);
    drop(host);
    stop(hub, flag);
}

/// S25-SEC-4: the counter check and the store of a state statement are
/// one step: statements of one host taken at once from many sessions
/// leave the store at the highest counter taken, the same as the kept
/// one, and a lower counter later is dropped.
#[test]
fn state_statements_of_two_sessions_never_store_a_lower_counter() {
    let t = TempDir::new("sess-state-race");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let head = hub.head().hash;
    let web1 = ActorId::new("web1").unwrap();
    let key = x25519_public(&secret(HOST));
    let t0 = Instant::now();
    let taken: Vec<u64> = std::thread::scope(|sc| {
        let hs: Vec<_> = (1..=16u64)
            .map(|n| {
                let (hub, web1) = (&hub, &web1);
                let bytes = state_for(hub, head, n);
                sc.spawn(move || hub.store_state(&key, web1, n, &bytes, t0 + STATE_MIN_GAP * n as u32).then_some(n))
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().unwrap()).collect()
    });
    let stored = state_counter(&lock(&hub.store).state(&key).unwrap().unwrap()).unwrap();
    let kept = lock(&hub.state).hosts[&web1].state_counter.unwrap();
    assert_eq!(stored, kept);
    assert_eq!(Some(&stored), taken.iter().max(), "{taken:?}");
    let late = state_for(&hub, head, stored - 1);
    assert!(!hub.store_state(&key, &web1, stored - 1, &late, t0 + STATE_MIN_GAP * 40));
}

/// Code review CR-3: a beacon for another head than the hub's is dropped;
/// a host whose stated head is not the beacon's gets the beacon (for the
/// fetch) but it does not count as passed, so `NoHeadBeacon` stays.
#[test]
fn a_beacon_counts_as_passed_only_for_the_hosts_stated_head() {
    let t = TempDir::new("sess-beacon-head");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let g = hub.head();
    assert_eq!(add_web3(&hub), 1);
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(g));
    // The host states the genesis: behind the hub's head.
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(state_for(&hub, g.hash, 5))))]);
    host.pump_until_status(&hub, "behind", |s| {
        member_status(s, "web1").head.as_deref() == Some("behind")
    });
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    // A beacon for the genesis (not the hub's head): dropped.
    let old = {
        let fleet = lock(&hub.chain).0.state().fleet();
        let b = BeaconV1 { ctx: Context::Beacon, fleet, by: ActorId::new("laptop").unwrap(), head: g.hash, time: wall_ms(), counter: 1 };
        sign_beacon(&SecretKey::new(KeyKind::Request, &secret(0x02)).unwrap(), b).unwrap()
    };
    ui.send(&[UiToHubV1::Beacon(cbor::Bytes(old)).to_envelope(1).unwrap()]);
    ui.pump_until_status(&hub, "dropped", |s| member_status(s, "laptop").dropped == 1);
    assert!(lock(&hub.state).beacons.is_empty());
    drop(ui);
    // A beacon for the hub's head goes to the host, but is not passed.
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let good = beacon_for(&hub, 2);
    ui.send(&[UiToHubV1::Beacon(cbor::Bytes(good.clone())).to_envelope(1).unwrap()]);
    ui.pump_until_status(&hub, "taken", |_| !lock(&hub.state).beacons.is_empty());
    let got = host.pump_until("the beacon", |g| !beacons_of(g).is_empty());
    assert_eq!(beacons_of(&got), [good]);
    assert_eq!(lock(&hub.state).hosts[&ActorId::new("web1").unwrap()].beacon_passed, None);
    drop((host, ui));
    stop(hub, flag);
}

/// The writes in the hub's messages to a host.
fn requests_of(updates: &[Vec<NetEnvelopeV1>]) -> Vec<Vec<u8>> {
    hub_messages(updates)
        .into_iter()
        .filter_map(|m| match m {
            HubToHostV1::Request(b) => Some(b.0),
            _ => None,
        })
        .collect()
}

/// A hub at v1 with web1 connected on the genesis and behind; a UI
/// session sent a write for v1, which went to web1 once.
fn write_to_a_host_behind(t: &TempDir) -> (Arc<Hub>, Arc<AtomicBool>, Client, Client, Vec<u8>) {
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let g = hub.head();
    assert_eq!(add_web3(&hub), 1);
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(g));
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(state_for(&hub, g.hash, 5))))]);
    host.pump_until_status(&hub, "behind", |s| {
        member_status(s, "web1").head.as_deref() == Some("behind")
    });
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let w = write_for(&hub, "web1", 1);
    ui.send(&[UiToHubV1::Write(cbor::Bytes(w.clone())).to_envelope(1).unwrap()]);
    ui.pump(Duration::from_millis(300)).unwrap();
    let got = host.pump_until("the write", |g| !requests_of(g).is_empty());
    assert_eq!(requests_of(&got), std::slice::from_ref(&w));
    assert!(lock(&hub.state).forwarded.values().all(|f| f.resend.is_some()), "kept to send again");
    (hub, flag, host, ui, w)
}

/// Owner decision 2026-12-30: a write that went to a host that had not
/// stated its head (the host drops a write of a signer it does not know
/// yet, and asks for the head) goes again, once, when the host states
/// that head; the host's answer then goes to the UI session.
#[test]
fn a_write_goes_again_when_its_host_states_its_head() {
    let t = TempDir::new("sess-resend");
    let (hub, flag, mut host, mut ui, w) = write_to_a_host_behind(&t);
    std::thread::sleep(STATE_MIN_GAP);
    let v1 = hub.head().hash;
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(state_for(&hub, v1, 6))))]);
    let got = host.pump_until("the write again", |g| !requests_of(g).is_empty());
    assert_eq!(requests_of(&got), std::slice::from_ref(&w));
    assert_eq!(lock(&hub.state).forwarded.len(), 1, "the record stays for the answer");
    assert!(lock(&hub.state).forwarded.values().all(|f| f.resend.is_none()), "once");
    // A later statement of the same head: not again.
    std::thread::sleep(STATE_MIN_GAP);
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(state_for(&hub, v1, 7))))]);
    let more = host.pump(Duration::from_millis(500)).unwrap();
    assert!(requests_of(&more).is_empty());
    // The host's signed answer goes to the UI session.
    let applied = answer_for(&hub, &w, false, 0x07);
    host.send(&[host_env(HostToHubV1::Ack(cbor::Bytes(applied.clone())))]);
    host.pump_until_status(&hub, "answer taken", |_| lock(&hub.state).forwarded.is_empty());
    let got = ui.pump_until("the answer", |g| {
        ui_messages(g).iter().flatten().any(|m| matches!(m, HubToUiV1::Ack { .. }))
    });
    assert!(ui_messages(&got).iter().flatten().any(|m| matches!(m, HubToUiV1::Ack { ack, .. } if ack.0 == applied)));
    drop((host, ui));
    stop(hub, flag);
}

/// Owner decision 2026-12-30: a write whose host states its head only
/// after WRITE_HOLD does not go again.
#[test]
fn a_write_does_not_go_again_after_the_write_hold() {
    let t = TempDir::new("sess-resend-late");
    let (hub, flag, mut host, ui, _) = write_to_a_host_behind(&t);
    {
        let mut st = lock(&hub.state);
        let old = Instant::now().checked_sub(WRITE_HOLD).unwrap();
        for f in st.forwarded.values_mut() {
            f.at = old;
            if let Some(r) = &mut f.resend {
                r.queued = old;
            }
        }
    }
    std::thread::sleep(STATE_MIN_GAP);
    let v1 = hub.head().hash;
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(state_for(&hub, v1, 6))))]);
    host.pump_until_status(&hub, "current", |s| {
        member_status(s, "web1").head.as_deref() == Some("current")
    });
    let more = host.pump(Duration::from_millis(500)).unwrap();
    assert!(requests_of(&more).is_empty(), "not again");
    let st = lock(&hub.state);
    assert!(st.forwarded.is_empty() && st.writes.is_empty());
    drop(st);
    drop((host, ui));
    stop(hub, flag);
}

/// Owner decision 2026-12-30: a head beacon of a UI or a state statement
/// of a host with a bad signature is shown like a bad write: a red
/// `InvalidSignature` problem for that member.
#[test]
fn bad_beacon_and_statement_signatures_are_shown() {
    let t = TempDir::new("sess-bad-sigs");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(head()));
    let mut bad_state: SignedStatementV1 = cbor::from_slice(&state_for(&hub, hub.head().hash, 5)).unwrap();
    bad_state.sig.0[0] ^= 1;
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(cbor::to_vec(&bad_state).unwrap())))]);
    let has = |s: &StatusV1, who: &str| s.problems.iter().any(|p| p.kind == "InvalidSignature" && p.subject.as_deref() == Some(who));
    host.pump_until_status(&hub, "the statement shown", |s| has(s, "web1"));
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let bad_beacon = {
        let fleet = lock(&hub.chain).0.state().fleet();
        let b = BeaconV1 { ctx: Context::Beacon, fleet, by: ActorId::new("laptop").unwrap(), head: hub.head().hash, time: wall_ms(), counter: 1 };
        sign_beacon(&SecretKey::new(KeyKind::Request, &secret(0x05)).unwrap(), b).unwrap()
    };
    ui.send(&[UiToHubV1::Beacon(cbor::Bytes(bad_beacon)).to_envelope(1).unwrap()]);
    ui.pump_until_status(&hub, "both shown", |s| has(s, "laptop") && has(s, "web1"));
    assert!(lock(&hub.state).beacons.is_empty());
    drop((host, ui));
    stop(hub, flag);
}

/// Code review CR-14: a beacon or state statement with a bad signature
/// that names an older head than the hub's is dropped as stale, not
/// shown as `InvalidSignature` (the key may have changed since).
#[test]
fn a_bad_signature_on_an_older_head_is_not_shown() {
    let t = TempDir::new("sess-bad-sigs-old");
    let hub = hub_at(&t.0.join("store"), Limits::default());
    let g = hub.head();
    assert_eq!(add_web3(&hub), 1);
    let (addr, flag) = listen(&hub);
    let mut host = Client::connect(addr, HOST).unwrap();
    host.hello(Some(g));
    let mut bad_state: SignedStatementV1 = cbor::from_slice(&state_for(&hub, g.hash, 5)).unwrap();
    bad_state.sig.0[0] ^= 1;
    host.send(&[host_env(HostToHubV1::State(cbor::Bytes(cbor::to_vec(&bad_state).unwrap())))]);
    host.pump_until_status(&hub, "dropped", |s| member_status(s, "web1").dropped == 1);
    let mut ui = Client::connect(addr, USER).unwrap();
    ui.hello(None);
    let bad_beacon = {
        let fleet = lock(&hub.chain).0.state().fleet();
        let b = BeaconV1 { ctx: Context::Beacon, fleet, by: ActorId::new("laptop").unwrap(), head: g.hash, time: wall_ms(), counter: 1 };
        sign_beacon(&SecretKey::new(KeyKind::Request, &secret(0x05)).unwrap(), b).unwrap()
    };
    ui.send(&[UiToHubV1::Beacon(cbor::Bytes(bad_beacon)).to_envelope(1).unwrap()]);
    let s = ui.pump_until_status(&hub, "dropped", |s| member_status(s, "laptop").dropped == 1);
    assert!(!s.problems.iter().any(|p| p.kind == "InvalidSignature"), "{:?}", s.problems);
    drop((host, ui));
    stop(hub, flag);
}
