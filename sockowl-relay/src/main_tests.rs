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
    _peer: TcpStream,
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
            _peer: peer,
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
        let update = net::write_update(&[h.to_envelope(HelloV1::VERSION).unwrap()]).unwrap();
        self.ch.queue(&update).unwrap();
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
        generation(relay.draining.as_ref().map(|(c, _)| c)),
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
    assert!(relay.draining.is_none(), "the old session is gone");
    assert_eq!(
        a.rx.try_recv(),
        Err(mpsc::TryRecvError::Disconnected),
        "its writer was let go"
    );
    assert_eq!((got_a, got_b), (10, 5), "no event lost");
}

/// Review of PR #40: a request to sockowld never makes the main loop wait,
/// even when sockowld reads nothing; requests over the queue are dropped.
#[test]
fn a_slow_sockowld_does_not_stop_the_main_loop() {
    let (mut relay, _events) = relay();
    let (ours, _theirs) = UnixStream::pair().unwrap();
    relay.on_event(Event::LocalUp(1, ours));
    let start = Instant::now();
    // Each line is larger than the socket buffer: the writer blocks on the
    // first one, the queue fills, and the rest are dropped.
    for _ in 0..LOCAL_QUEUE + 4 {
        relay.local_send(Request::DeliverManifest(sockowl_proto::local::Bytes(vec![
            7;
            512 * 1024
        ])));
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    assert!(relay.dropped_requests >= 2, "{}", relay.dropped_requests);
    assert!(relay.local.is_some(), "the connection stays");
}
