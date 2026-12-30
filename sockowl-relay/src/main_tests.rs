use super::*;
use sockowl_fleet::Secret;
use sockowl_proto::Versioned;
use sockowl_proto::hello::{HelloV1, SUPPORTED};
use sockowl_proto::local::current::LogEvent;
use sockowl_proto::net::{self, HostToHubV1};
use sockowl_transport::{Channel, MemoryTimestampStore, Responder};
use std::net::{Ipv4Addr, TcpListener};

const S: Duration = Duration::from_secs(1);

fn key(b: u8) -> StaticKey {
    StaticKey::new(Secret::from_bytes([b; 32])).unwrap()
}

/// A full handshake: (relay session, hub session).
fn sessions(now: Instant) -> (Session, Session) {
    let responder = Responder::new(key(2));
    let (mut istore, mut rstore) = (
        MemoryTimestampStore::default(),
        MemoryTimestampStore::default(),
    );
    let rs = *responder.public();
    let (init, m1) = Initiator::start(&key(1), &rs, &mut istore, Tai64N::now(), now).unwrap();
    let src = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let inc = responder
        .read_initiation(&m1, src, now, Tai64N::now(), &rstore)
        .unwrap();
    let (m2, r) = inc.accept(&mut rstore, now, |_| true).unwrap();
    (init.finish(&m2, now).unwrap(), r)
}

fn relay() -> (Relay, Receiver<Event>) {
    let (tx, rx) = mpsc::sync_channel(EVENTS);
    let store = FileTimestampStore::new(std::env::temp_dir().join("sockowl-relay-test-unused"));
    (Relay::new(Arc::new(key(1)), store, tx), rx)
}

fn event() -> LogEvent {
    let line = include_str!("../../sockowl-proto/testdata/sockowl/local/log-event/v1.jsonl")
        .lines()
        .next()
        .unwrap();
    serde_json::from_str(line).unwrap()
}

/// The hub side of one connection: what the relay's writer got.
struct HubSide {
    g: u64,
    ch: Channel,
    hash: [u8; 32],
    rx: Receiver<Vec<u8>>,
    reader: StreamReader,
    peer: TcpStream,
}

impl HubSide {
    /// A connection of generation `g`, given to the relay as after a dial.
    fn connect(relay: &mut Relay, g: u64, now: Instant) -> HubSide {
        let (i, r) = sessions(now);
        let hash = *r.handshake_hash();
        let link = Link::new(i, Settings::default(), None, 0, now).unwrap();
        let (out, rx) = mpsc::sync_channel(1024);
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (peer, _) = l.accept().unwrap();
        relay.adopt(Conn {
            generation: g,
            link,
            out,
            addr: stream.local_addr().unwrap(),
            stream,
            target: Target {
                hub: [2; 32],
                addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                port: 7466,
            },
            ready: false,
        });
        HubSide {
            g,
            ch: Channel::new(r, Settings::default(), now).unwrap(),
            hash,
            rx,
            reader: StreamReader::transport(),
            peer,
        }
    }

    /// Log events the hub got so far, and whether the relay's hello came.
    fn read(&mut self, now: Instant) -> (usize, bool) {
        let (mut logs, mut hello) = (0, false);
        for bytes in self.rx.try_iter().collect::<Vec<_>>() {
            let mut c = &bytes[..];
            while !c.is_empty() {
                let (n, m) = self.reader.feed(c, now).unwrap();
                c = &c[n..];
                let Some(m) = m else { continue };
                let Some(u) = self.ch.receive(&m, now).unwrap() else {
                    continue;
                };
                for e in net::read_update(&u).unwrap() {
                    if HelloV1::from_envelope(&e, HelloV1::VERSION).is_ok() {
                        hello = true;
                    } else if let HostToHubV1::Log(l) = HostToHubV1::from_envelope(&e, 1).unwrap() {
                        logs += l.len();
                    }
                }
            }
        }
        (logs, hello)
    }

    /// The hub's hello to the relay.
    fn hello(&mut self, relay: &mut Relay, now: Instant) {
        let h = HelloV1::new(&SUPPORTED, &self.hash, None, 0).unwrap();
        self.send(relay, &[h.to_envelope(HelloV1::VERSION).unwrap()], now);
    }

    /// One update of the hub to the relay.
    fn send(&mut self, relay: &mut Relay, envs: &[net::NetEnvelopeV1], now: Instant) {
        self.ch.queue(&net::write_update(envs).unwrap()).unwrap();
        for bytes in self.ch.poll_send(now).unwrap() {
            let mut r = StreamReader::transport();
            let (_, m) = r.feed(&bytes, now).unwrap();
            relay.on_event(Event::Net(self.g, Ok(m.unwrap())));
        }
    }
}

fn generation(c: Option<&Conn>) -> Option<u64> {
    c.map(|c| c.generation)
}

/// Review of PR #40: a rekey keeps the old session until the new one has
/// the hub's hello; the old one then sends what it had queued and closes.
/// No log event is lost.
#[test]
fn a_rekey_loses_no_update() {
    let t0 = Instant::now();
    let (mut relay, _events) = relay();
    let mut a = HubSide::connect(&mut relay, 1, t0);
    relay.step(t0);
    assert!(a.read(t0).1, "the relay's hello");
    a.hello(&mut relay, t0);
    assert!(relay.conn.as_ref().unwrap().ready);
    let mut got_a = 0;
    relay.pending.log(vec![event(); 5], t0);
    for i in 1..3 {
        relay.step(t0 + S * i);
        got_a += a.read(t0 + S * i).0;
    }
    assert_eq!(got_a, 5);

    // The rekey: the new session waits for the hub's hello.
    let mut b = HubSide::connect(&mut relay, 2, t0);
    assert_eq!(generation(relay.conn.as_ref()), Some(1));
    assert_eq!(generation(relay.next.as_ref()), Some(2));
    relay.pending.log(vec![event(); 5], t0 + S * 2);
    let t3 = t0 + S * 3;
    relay.step(t3);
    got_a += a.read(t3).0;
    assert!(b.read(t3).1, "the new session sends its hello");
    assert!(
        relay.conn.as_ref().unwrap().link.queued() > 0,
        "the old session has an update queued"
    );
    b.hello(&mut relay, t3);
    assert_eq!(
        generation(relay.conn.as_ref()),
        Some(2),
        "the new one took over"
    );
    assert_eq!(
        generation(relay.draining.as_ref().map(|(c, ..)| c)),
        Some(1),
        "the old one drains"
    );
    relay.pending.log(vec![event(); 5], t3);
    let mut got_b = 0;
    for i in 4..7 {
        relay.step(t0 + S * i);
        got_a += a.read(t0 + S * i).0;
        got_b += b.read(t0 + S * i).0;
    }
    assert!(
        relay
            .draining
            .as_ref()
            .is_some_and(|(_, _, flushed)| *flushed),
        "drained, kept open until the deadline"
    );
    assert_eq!(
        a.rx.try_recv(),
        Err(mpsc::TryRecvError::Disconnected),
        "its writer was let go"
    );
    assert_eq!((got_a, got_b), (10, 5), "no event lost");

    // Security review round 2: at the deadline the old connection is shut
    // down, so a hub that reads slowly cannot keep its threads alive.
    relay.step(t0 + DRAIN_TIMEOUT + S * 2);
    assert!(relay.draining.is_none(), "the old session is gone");
    a.peer
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(a.peer.read(&mut buf).unwrap(), 0, "closed by the relay");
}

/// Review of PR #40: a request to sockowld never makes the main loop wait,
/// even when sockowld reads nothing; deliveries over the queue are
/// dropped. Round 2: the head read is never dropped.
#[test]
fn a_slow_sockowld_does_not_stop_the_main_loop() {
    let (mut relay, _events) = relay();
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    relay.on_event(Event::LocalUp(1, ours));
    let start = Instant::now();
    // Each line is larger than the socket buffer: the writer blocks on the
    // first one, the queue fills, and the rest are dropped.
    for _ in 0..LOCAL_QUEUE + 4 {
        relay.deliver(vec![7; 512 * 1024]);
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    assert!(relay.dropped_requests >= 2, "{}", relay.dropped_requests);
    relay.read_head();
    let out = relay.local.as_ref().unwrap().1.clone();
    assert!(out.with(|q| q.head && q.lines.len() == LOCAL_QUEUE));
    // sockowld reads: after the line the writer was writing, the head read
    // comes first.
    let mut r = BufReader::new(&mut theirs);
    let mut line = Vec::new();
    r.read_until(b'\n', &mut line).unwrap();
    line.clear();
    r.read_until(b'\n', &mut line).unwrap();
    let req: ToDaemon = serde_json::from_slice(&line).unwrap();
    assert!(
        matches!(req, ToDaemon::Request(Request::ReadVerifiedHead)),
        "{req:?}"
    );
}

/// Security review round 2: the head read has its own slot; it goes
/// before the manifest deliveries and is queued once.
#[test]
fn the_head_read_is_never_dropped() {
    let out = LocalOut::default();
    for i in 0..LOCAL_QUEUE {
        assert!(out.push(vec![i as u8]), "{i}");
    }
    assert!(!out.push(vec![99]), "the queue is full");
    out.read_head();
    out.read_head();
    let head = out.next().unwrap();
    assert!(head.windows(16).any(|w| w == b"ReadVerifiedHead"));
    assert_eq!(out.next().unwrap(), [0]);
    out.close();
    assert!(out.next().is_none());
    assert!(!out.push(vec![1]), "closed");
}

/// Security review round 2: at most MANIFESTS_PER_SECOND manifest
/// deliveries per second, however many updates the hub sends.
#[test]
fn manifest_deliveries_are_limited_per_second() {
    let t0 = Instant::now();
    let (mut relay, _events) = relay();
    let out = LocalOut::default();
    relay.local = Some((1, out.clone()));
    let mut hub = HubSide::connect(&mut relay, 1, t0);
    relay.step(t0);
    hub.read(t0);
    hub.hello(&mut relay, t0);
    let manifest = HubToHostV1::Manifest(sockowl_proto::cbor::Bytes(vec![1, 2, 3]))
        .to_envelope(1)
        .unwrap();
    // Three updates of three manifests each; the relay reads them within
    // one second.
    for i in 1..4 {
        let envs = [manifest.clone(), manifest.clone(), manifest.clone()];
        hub.send(&mut relay, &envs, t0 + S * i);
    }
    assert_eq!(out.with(|q| q.lines.len()), MANIFESTS_PER_SECOND as usize);
    assert_eq!(relay.dropped_manifests, 9 - u64::from(MANIFESTS_PER_SECOND));
}

#[test]
fn a_refused_timestamp_far_ahead_offers_the_reset() {
    let dir = std::env::temp_dir().join(format!("sockowl-relay-clock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let hub = *key(2).public();
    // The clock was a day ahead at the last handshake.
    let mut store = FileTimestampStore::new(dir.join(TIMESTAMPS));
    let ahead =
        Tai64N::from_system_time(std::time::SystemTime::now() + Duration::from_secs(86_400));
    sockowl_transport::TimestampStore::store(&mut store, &hub, ahead).unwrap();
    // A hub that refuses: it reads message 1 and closes.
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = l.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut b = [0u8; 512];
        let _ = c.read(&mut b);
    });
    let e = handshake(addr, &hub, &key(1), &mut store).err().unwrap();
    t.join().unwrap();
    assert!(e.contains("too far ahead"), "{e}");
    assert!(
        e.contains(&format!("sockowl-relay reset-timestamp {}", hex(&hub))),
        "{e}"
    );

    // The offered command: the next handshake uses this clock.
    let args = [hex(&hub), "--state".into(), dir.display().to_string()];
    reset_timestamp(args.into_iter()).unwrap();
    assert_eq!(sockowl_transport::TimestampStore::last(&store, &hub), None);
    let (init, _) =
        Initiator::start(&key(1), &hub, &mut store, Tai64N::now(), Instant::now()).unwrap();
    assert!(!init.clock_warning());
    assert!(
        reset_timestamp(["AB".to_string()].into_iter()).is_err(),
        "not a key"
    );
    assert!(reset_timestamp(std::iter::empty()).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Step S23: a signed write of the hub goes to `sockowld` as
/// `FleetWrite` with the same bytes, at most WRITES_PER_SECOND per second;
/// more wait, and only a full queue or a write over the size limit drops
/// one. Head beacons (S25) share that rate, with their own size limit
/// and queue, and go first: a flood of writes cannot crowd them out
/// (S25-SEC-3).
#[test]
fn signed_writes_pass_to_sockowld_within_their_limits() {
    let t0 = Instant::now();
    let (mut relay, _events) = relay();
    let out = LocalOut::default();
    relay.local = Some((1, out.clone()));
    let mut hub = HubSide::connect(&mut relay, 1, t0);
    relay.step(t0);
    hub.read(t0);
    hub.hello(&mut relay, t0);
    let env = |m: HubToHostV1| m.to_envelope(1).unwrap();
    let write = env(HubToHostV1::Request(sockowl_proto::cbor::Bytes(vec![
        0xa4, 1, 2,
    ])));
    let big = env(HubToHostV1::Request(sockowl_proto::cbor::Bytes(
        vec![0; write::MAX_WRITE_BYTES + 1],
    )));
    let beacon = env(HubToHostV1::Beacon(sockowl_proto::cbor::Bytes(vec![7])));
    let big_beacon = env(HubToHostV1::Beacon(sockowl_proto::cbor::Bytes(vec![
        0;
        statement::MAX_STATEMENT_BYTES
            + 1
    ])));
    let lines = || out.with(|q| q.lines.len());
    // A beacon and five writes in one second: four pass, two wait.
    let mut envs = vec![big, big_beacon, beacon.clone()];
    envs.extend(std::iter::repeat_n(write.clone(), 5));
    hub.send(&mut relay, &envs, t0 + S);
    assert_eq!(lines(), WRITES_PER_SECOND);
    assert_eq!(relay.writes.len(), 2);
    assert_eq!(
        relay.dropped_writes, 2,
        "the large write and the large beacon"
    );
    assert!(
        relay.next_wakeup(t0 + S) <= t0 + S * 2,
        "wakes for the waiting writes"
    );
    // A second later the two waiting ones pass.
    relay.step(t0 + S * 2);
    assert_eq!(lines(), WRITES_PER_SECOND + 2);
    for (i, l) in out.with(|q| q.lines.clone()).into_iter().enumerate() {
        let req: ToDaemon = serde_json::from_slice(&l).unwrap();
        if i == 0 {
            assert!(
                matches!(&req, ToDaemon::Request(Request::FleetBeacon(b)) if b.0 == [7]),
                "{req:?}"
            );
            continue;
        }
        assert!(
            matches!(&req, ToDaemon::Request(Request::FleetWrite(b)) if b.0 == [0xa4, 1, 2]),
            "{req:?}"
        );
    }
    // A full queue drops one, counted. (Events take the real clock, so
    // the step first ends the last window.)
    relay.step(t0 + S * 3);
    let burst = vec![write; WRITES_PER_SECOND + WRITE_QUEUE_LEN + 1];
    hub.send(&mut relay, &burst, t0 + S * 3);
    assert_eq!(relay.writes.len(), WRITE_QUEUE_LEN);
    assert_eq!(relay.dropped_writes, 3);
    // A beacon after the flood waits in its own queue and goes first in
    // the next second.
    hub.send(&mut relay, std::slice::from_ref(&beacon), t0 + S * 4);
    assert_eq!((relay.beacons.len(), relay.dropped_writes), (1, 3));
    // The writer took the lines so far.
    out.with(|q| q.lines.clear());
    relay.step(t0 + S * 5);
    assert_eq!(lines(), WRITES_PER_SECOND);
    let first: ToDaemon = serde_json::from_slice(&out.with(|q| q.lines[0].clone())).unwrap();
    assert!(matches!(&first, ToDaemon::Request(Request::FleetBeacon(b)) if b.0 == [7]), "{first:?}");
    // Its queue is bounded too.
    let beacons = vec![beacon; BEACON_QUEUE_LEN + 1];
    hub.send(&mut relay, &beacons, t0 + S * 6);
    assert_eq!((relay.beacons.len(), relay.dropped_writes), (BEACON_QUEUE_LEN, 4));
}

/// S25-R2-2: at the rate the relay passes writes, the nonces a host keeps
/// (each until its write expires: at most the largest allowed max ahead
/// plus the life of a write after now) stay below `MAX_NONCES`, so they
/// cannot be outrun.
#[test]
fn the_write_rate_cannot_fill_the_nonces() {
    use sockowl_fleet::statement::MAX_AHEAD_LIMIT_S;
    const KEPT_S: u64 = MAX_AHEAD_LIMIT_S + write::MAX_LIFETIME_MS / 1000;
    const { assert!(WRITES_PER_SECOND as u64 * KEPT_S < write::MAX_NONCES as u64) };
}
