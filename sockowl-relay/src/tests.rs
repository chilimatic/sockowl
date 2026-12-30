use super::*;
use sockowl_fleet::Secret;
use sockowl_proto::delta::Decoder;
use sockowl_proto::local::FleetGuard;
use sockowl_proto::net::{Severity, UpdateBudget};
use sockowl_transport::{
    Initiator, MemoryTimestampStore, Responder, StaticKey, StreamReader, Tai64N,
};
use std::net::{IpAddr, Ipv4Addr};

const S: Duration = Duration::from_secs(1);
const WALL: u64 = 1_800_000_000;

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
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let inc = responder
        .read_initiation(&m1, src, now, Tai64N::now(), &rstore)
        .unwrap();
    let (m2, r) = inc.accept(&mut rstore, now, |_| true).unwrap();
    (init.finish(&m2, now).unwrap(), r)
}

/// The messages of `wire` (each length-prefixed) without their prefix.
fn unwrap_stream(wire: &[Vec<u8>], now: Instant) -> Vec<Vec<u8>> {
    let mut r = StreamReader::transport();
    let mut out = Vec::new();
    for w in wire {
        let mut c = &w[..];
        while !c.is_empty() {
            let (n, m) = r.feed(c, now).unwrap();
            c = &c[n..];
            out.extend(m);
        }
    }
    out
}

/// The hub side of a session, as the minimal hub (S18) will do it.
struct Hub {
    ch: Channel,
    hash: [u8; 32],
    version: Option<u16>,
    budget: UpdateBudget,
    decoder: Decoder,
    /// The last snapshot the hub applied.
    last: Option<Snapshot>,
}

impl Hub {
    /// One poll of the relay at `now`: the envelopes of each update the hub
    /// got.
    fn relay_tick(
        &mut self,
        link: &mut Link,
        pending: &mut Pending,
        now: Instant,
    ) -> Vec<Vec<NetEnvelopeV1>> {
        let wire = link.poll(now, pending, WALL).unwrap();
        let mut out = Vec::new();
        for m in unwrap_stream(&wire, now) {
            if let Some(u) = self.ch.receive(&m, now).unwrap() {
                out.push(net::read_update(&u).unwrap());
            }
        }
        out
    }

    /// The messages of a relay update after its hello, as the hub decodes
    /// them; snapshot updates are applied.
    fn decode(&mut self, envs: &[NetEnvelopeV1], now: Instant) -> Vec<HostToHubV1> {
        let msgs = net::host_to_hub(envs, self.version.unwrap(), &mut self.budget, now).unwrap();
        for m in &msgs {
            if let HostToHubV1::Update(u) = m {
                self.last = Some(self.decoder.apply(u).unwrap());
            }
        }
        msgs
    }

    /// Sends one update of `envs` to the relay; the relay's result.
    fn send(
        &mut self,
        link: &mut Link,
        envs: &[NetEnvelopeV1],
        now: Instant,
    ) -> Result<Vec<HubToHostV1>, LinkError> {
        self.ch.queue(&net::write_update(envs).unwrap()).unwrap();
        let wire = self.ch.poll_send(now).unwrap();
        let mut out = Vec::new();
        for m in unwrap_stream(&wire, now) {
            out.extend(link.receive(&m, now)?);
        }
        Ok(out)
    }

    /// One second of both sides from `now`: the relay's updates, decoded
    /// by the hub, and the hub's heartbeat to the relay.
    fn step(&mut self, link: &mut Link, pending: &mut Pending, now: Instant) -> Vec<HostToHubV1> {
        let mut msgs = Vec::new();
        for envs in self.relay_tick(link, pending, now) {
            msgs.extend(self.decode(&envs, now));
        }
        let wire = self.ch.poll_send(now).unwrap();
        for m in unwrap_stream(&wire, now) {
            assert!(link.receive(&m, now).unwrap().is_empty());
        }
        msgs
    }

    fn hello(&self) -> NetEnvelopeV1 {
        HelloV1::new(&SUPPORTED, &self.hash, None, WALL * 1000)
            .unwrap()
            .to_envelope(1)
            .unwrap()
    }
}

/// A relay link and a hub after the handshake; the relay's first tick
/// went (its hello) and the hub read it.
fn pair(now: Instant) -> (Link, Hub, Vec<NetEnvelopeV1>) {
    let (i, r) = sessions(now);
    let head = ManifestHead {
        seq: 0,
        hash: sockowl_proto::Hash([7; 32]),
    };
    let mut link = Link::new(i, Settings::default(), Some(head), WALL * 1000, now).unwrap();
    let hash = *r.handshake_hash();
    let mut hub = Hub {
        ch: Channel::new(r, Settings::default(), now).unwrap(),
        hash,
        version: None,
        budget: UpdateBudget::new(now),
        decoder: Decoder::new(),
        last: None,
    };
    let mut first = hub.relay_tick(&mut link, &mut Pending::default(), now);
    assert_eq!(first.len(), 1, "the hello goes at the first tick");
    (link, hub, first.remove(0))
}

/// `pair`, then the hub's hello: the link is ready.
fn ready(now: Instant) -> (Link, Hub) {
    let (mut link, mut hub, relay_hello) = pair(now);
    let h = HelloV1::from_envelope(&relay_hello[0], 1).unwrap();
    hub.version = Some(
        hello::negotiate(&SUPPORTED, &HOST_SESSION, &h, &hub.hash)
            .unwrap()
            .version(HostToHubV1::TYPE)
            .unwrap(),
    );
    let hello = hub.hello();
    assert!(hub.send(&mut link, &[hello], now).unwrap().is_empty());
    assert!(link.is_ready());
    (link, hub)
}

fn snapshot() -> Box<Snapshot> {
    let line = include_str!("../../sockowl-proto/testdata/sockowl/local/snapshot/v4.jsonl")
        .lines()
        .next()
        .unwrap();
    Box::new(serde_json::from_str(line).unwrap())
}

/// A snapshot with `marker` in a part that goes with every update.
fn marked(marker: u16) -> Box<Snapshot> {
    let mut s = snapshot();
    s.fleet_guard = vec![FleetGuard::In(marker)];
    s
}

fn updates(msgs: &[HostToHubV1]) -> Vec<&UpdateV1> {
    msgs.iter()
        .filter_map(|m| match m {
            HostToHubV1::Update(u) => Some(u),
            _ => None,
        })
        .collect()
}

/// S14 review: the relay's hello is the first envelope of its first
/// update and alone in it; nothing else goes before the hub's hello.
#[test]
fn the_hello_goes_first_and_alone() {
    let t0 = Instant::now();
    let (mut link, mut hub, first) = pair(t0);
    assert_eq!(first.len(), 1);
    let h = HelloV1::from_envelope(&first[0], 1).unwrap();
    assert_eq!(h.handshake.0, hub.hash, "bound to this session");
    assert_eq!(h.head.map(|h| h.hash.0), Some([7; 32]));
    let mut pending = Pending::default();
    pending.snapshot(marked(1), t0, WALL);
    for i in 1..4 {
        let got = hub.relay_tick(&mut link, &mut pending, t0 + S * i);
        assert!(
            got.is_empty(),
            "only heartbeats before the hub's hello: {got:?}"
        );
    }
    assert!(!link.is_ready());
}

/// The hub's hello is read once: a second hello closes the session.
#[test]
fn a_second_hello_of_the_hub_closes_the_session() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let hello = hub.hello();
    let r = hub.send(&mut link, &[hello], t0 + S);
    assert!(
        matches!(r, Err(LinkError::Net(NetError::WrongType(_)))),
        "{r:?}"
    );
}

/// The hub's first update must start with its hello.
#[test]
fn a_first_update_without_a_hello_closes_the_session() {
    let t0 = Instant::now();
    let (mut link, mut hub, _) = pair(t0);
    let need = HubToHostV1::NeedSnapshot.to_envelope(1).unwrap();
    let r = hub.send(&mut link, &[need], t0);
    assert!(matches!(r, Err(LinkError::NoHello)), "{r:?}");
}

#[test]
fn no_hello_in_time_closes_the_session() {
    let t0 = Instant::now();
    let (mut link, _hub, _) = pair(t0);
    let r = link.poll(t0 + HELLO_TIMEOUT + S / 2, &mut Pending::default(), WALL);
    assert!(matches!(r, Err(LinkError::HelloTimeout)), "{r:?}");
}

/// The update after the hub's hello is full; then one snapshot update per
/// tick, made from the latest snapshot only; the hub applies each.
#[test]
fn one_snapshot_update_per_tick_from_the_latest_snapshot() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut pending = Pending::default();
    pending.snapshot(marked(1), t0, WALL);
    // Queued after the hello; it goes at the next tick.
    assert!(hub.relay_tick(&mut link, &mut pending, t0).is_empty());
    let got = hub.relay_tick(&mut link, &mut pending, t0 + S);
    assert_eq!(got.len(), 1);
    let msgs = hub.decode(&got[0], t0 + S);
    let u = updates(&msgs);
    assert_eq!(u.len(), 1);
    assert!(u[0].full && u[0].seq == 1);
    // Five snapshots in one tick: one update, of the last one.
    for m in 2..7 {
        pending.snapshot(marked(m), t0 + S, WALL);
    }
    let mut seen = Vec::new();
    for i in 2..5 {
        for envs in hub.relay_tick(&mut link, &mut pending, t0 + S * i) {
            let msgs = hub.decode(&envs, t0 + S * i);
            seen.extend(updates(&msgs).iter().map(|u| (u.seq, u.full)));
        }
    }
    assert_eq!(seen, [(2, false)], "one delta for five snapshots");
}

/// The applied tree is the last snapshot (the marker goes with every
/// update, not only with the traffic part).
#[test]
fn the_hub_gets_the_latest_snapshot() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut pending = Pending::default();
    for m in [3, 4, 5] {
        pending.snapshot(marked(m), t0, WALL);
    }
    hub.relay_tick(&mut link, &mut pending, t0);
    let got = hub.relay_tick(&mut link, &mut pending, t0 + S);
    let msgs = hub.decode(&got[0], t0 + S);
    let mut d = Decoder::new();
    let s = d.apply(updates(&msgs)[0]).unwrap();
    assert_eq!(s.fleet_guard, [FleetGuard::In(5)]);
}

#[test]
fn need_snapshot_makes_the_next_update_full() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut pending = Pending::default();
    pending.snapshot(marked(1), t0, WALL);
    hub.relay_tick(&mut link, &mut pending, t0);
    hub.relay_tick(&mut link, &mut pending, t0 + S);
    pending.snapshot(marked(2), t0 + S, WALL);
    let need = HubToHostV1::NeedSnapshot.to_envelope(1).unwrap();
    assert!(
        hub.send(&mut link, &[need], t0 + S).unwrap().is_empty(),
        "handled by the link"
    );
    let mut full = Vec::new();
    for i in 2..4 {
        for envs in hub.relay_tick(&mut link, &mut pending, t0 + S * i) {
            full.extend(
                updates(&hub.decode(&envs, t0 + S * i))
                    .iter()
                    .map(|u| u.full),
            );
        }
    }
    assert_eq!(full, [true]);
}

/// Manifest data, writes and beacons go to the caller; the caller decides
/// (manifests to sockowld, writes dropped).
#[test]
fn hub_messages_go_to_the_caller() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let envs = [
        HubToHostV1::Manifest(cbor::Bytes(vec![1, 2])),
        HubToHostV1::Request(cbor::Bytes(vec![3])),
        HubToHostV1::Beacon(cbor::Bytes(vec![4])),
    ]
    .map(|m| m.to_envelope(1).unwrap());
    let got = hub.send(&mut link, &envs, t0 + S).unwrap();
    assert_eq!(
        got,
        [
            HubToHostV1::Manifest(cbor::Bytes(vec![1, 2])),
            HubToHostV1::Request(cbor::Bytes(vec![3])),
            HubToHostV1::Beacon(cbor::Bytes(vec![4])),
        ]
    );
}

/// Log events, alerts, listeners, write answers and usage go with the
/// next update, in order, with ages.
#[test]
fn log_events_alerts_listeners_and_usage_follow() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut pending = Pending::default();
    let event: LogEvent = serde_json::from_str(
        include_str!("../../sockowl-proto/testdata/sockowl/local/log-event/v1.jsonl")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let listener = NewListener {
        proto: 6,
        addr: "0.0.0.0:8080".parse().unwrap(),
        pid: 1,
        comm: "nc".into(),
        exe: RawStr::default(),
    };
    pending.log(vec![event.clone(), event.clone()], t0);
    pending.alert("rate".into(), t0);
    pending.listener(listener.clone(), t0);
    pending.ack(vec![0xa2, 1, 2], t0);
    pending.state(vec![0xa2, 3]);
    pending.log(vec![event], t0);
    pending.usage(Usage {
        today: "2026-12-29".into(),
        days: Vec::new(),
    });
    hub.relay_tick(&mut link, &mut pending, t0);
    let got = hub.relay_tick(&mut link, &mut pending, t0 + S);
    let msgs = hub.decode(&got[0], t0 + S);
    let kinds: Vec<String> = msgs
        .iter()
        .map(|m| match m {
            HostToHubV1::Log(l) => format!("log {}", l.len()),
            HostToHubV1::Alert(a) => format!("alert {}", a.age_ms),
            HostToHubV1::Listener(l) => format!("listener {}", l.listener.comm.display()),
            HostToHubV1::Usage(_) => "usage".into(),
            HostToHubV1::Ack(b) => format!("ack {:?}", b.0),
            HostToHubV1::State(b) => format!("state {:?}", b.0),
            m => format!("{m:?}"),
        })
        .collect();
    // All in one update, in order: the alert ends the first log batch. A
    // signed write answer (S24) and a state statement (S25) go as
    // `sockowld` signed them; the statement before the queued items.
    assert_eq!(
        kinds,
        [
            "usage",
            "state [162, 3]",
            "log 2",
            "alert 0",
            "listener nc",
            "ack [162, 1, 2]",
            "log 1"
        ]
    );
    assert!(matches!(&msgs[4], HostToHubV1::Listener(l) if l.listener == listener));
    assert!(pending.is_empty() && pending.bytes() == 0);
}

/// S25-SEC-2: state statements do not queue with the write answers: in a
/// hub outage they cannot push answers out of the queue, and only the
/// newest goes when the hub is back.
#[test]
fn state_statements_keep_only_the_newest_and_evict_no_answers() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut pending = Pending::default();
    pending.ack(vec![0xa2, 1], t0);
    for n in 0..MAX_PENDING as u16 + 10 {
        pending.state(n.to_be_bytes().to_vec());
    }
    assert_eq!((pending.len(), pending.dropped()), (1, 0), "the answer stays");
    hub.relay_tick(&mut link, &mut pending, t0);
    let got = hub.relay_tick(&mut link, &mut pending, t0 + S);
    let msgs = hub.decode(&got[0], t0 + S);
    let last = (MAX_PENDING as u16 + 9).to_be_bytes().to_vec();
    assert_eq!(
        msgs,
        [
            HostToHubV1::State(cbor::Bytes(last)),
            HostToHubV1::Ack(cbor::Bytes(vec![0xa2, 1]))
        ]
    );
    assert!(pending.is_empty());
}

/// Code review CR-2: on a busy host whose queued items fill every update,
/// the newest state statement still goes in the next update, and the
/// write answers are not pushed out of the queue.
#[test]
fn a_state_statement_goes_out_on_a_busy_host() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut pending = Pending::default();
    pending.ack(vec![0xa2, 1], t0);
    // Far more than one update holds, within the queue's limits.
    let n = MAX_PENDING_BYTES * 3 / 4 / 1200;
    for _ in 0..n {
        pending.alert(RawStr::from("x".repeat(1000).as_str()), t0);
    }
    pending.state(vec![0xa2, 7]);
    assert_eq!(pending.dropped(), 0);
    // The first update the hub gets; a full one takes a few polls of the
    // steady rate.
    let mut msgs = Vec::new();
    for i in 0..600 {
        let got = hub.relay_tick(&mut link, &mut pending, t0 + Duration::from_millis(100 * i));
        if let Some(first) = got.first() {
            msgs = hub.decode(first, t0 + Duration::from_millis(100 * i));
            break;
        }
    }
    assert_eq!(msgs[0], HostToHubV1::State(cbor::Bytes(vec![0xa2, 7])));
    assert_eq!(msgs[1], HostToHubV1::Ack(cbor::Bytes(vec![0xa2, 1])));
    let alerts = msgs.iter().filter(|m| matches!(m, HostToHubV1::Alert(_))).count();
    // A statement over the limit is not kept.
    pending.state(vec![0; sockowl_fleet::statement::MAX_STATEMENT_BYTES + 1]);
    assert!(pending.state.is_none());
    assert!(alerts < n, "the update was full: items wait ({alerts} of {n})");
    assert_eq!(pending.dropped(), 0);
}

fn log_event() -> LogEvent {
    serde_json::from_str(
        include_str!("../../sockowl-proto/testdata/sockowl/local/log-event/v1.jsonl")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap()
}

/// Review of PR #40: a busy host's log goes in more than one `Log`
/// message per update, so the queue drains faster than one batch a tick.
#[test]
fn an_update_holds_more_than_one_log_batch() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut pending = Pending::default();
    pending.log(vec![log_event(); LOG_BATCH * 3 + 5], t0);
    hub.relay_tick(&mut link, &mut pending, t0);
    let got = hub.relay_tick(&mut link, &mut pending, t0 + S);
    let msgs = hub.decode(&got[0], t0 + S);
    let batches: Vec<usize> = msgs
        .iter()
        .filter_map(|m| match m {
            HostToHubV1::Log(l) => Some(l.len()),
            _ => None,
        })
        .collect();
    assert_eq!(batches, [LOG_BATCH, LOG_BATCH, LOG_BATCH, 5]);
    assert!(pending.is_empty());
}

/// Review of PR #40: items dropped from a full queue reach the hub as the
/// yellow problem LogIncomplete, with their count, at most every
/// PROBLEM_EVERY.
#[test]
fn dropped_items_are_reported_to_the_hub() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut pending = Pending::default();
    for _ in 0..MAX_PENDING + 7 {
        pending.alert("a".into(), t0);
    }
    let problems = |msgs: &[HostToHubV1]| -> Vec<String> {
        msgs.iter()
            .filter_map(|m| match m {
                HostToHubV1::Problem(p) => {
                    assert_eq!(p.kind, ProblemKind::LogIncomplete);
                    assert_eq!(p.kind.default_severity(), Severity::Yellow);
                    Some(p.detail.display().to_string())
                }
                _ => None,
            })
            .collect()
    };
    // The alerts take a few ticks at the steady rate.
    let mut first = Vec::new();
    for i in 0..5 {
        first.extend(problems(&hub.step(&mut link, &mut pending, t0 + S * i)));
    }
    assert_eq!(first.len(), 1);
    assert!(first[0].starts_with("7 "), "{first:?}");
    // More drops within PROBLEM_EVERY wait for the next report.
    for _ in 0..MAX_PENDING + 3 {
        pending.alert("b".into(), t0 + S * 5);
    }
    let mut later = Vec::new();
    for i in 5..PROBLEM_EVERY.as_secs() as u32 + 4 {
        later.extend(problems(&hub.step(&mut link, &mut pending, t0 + S * i)));
    }
    assert_eq!(later.len(), 1, "{later:?}");
    assert_eq!(pending.dropped(), 0, "reported");
}

/// Security review round 2: the count of dropped items stays in Pending
/// until a problem with it is in an update; a session that ends first
/// loses nothing.
#[test]
fn the_drop_count_survives_a_session_that_ends_before_the_report() {
    let t0 = Instant::now();
    let mut pending = Pending::default();
    for _ in 0..MAX_PENDING + 7 {
        pending.alert("a".into(), t0);
    }
    // A session without the hub's hello sends no problem, then ends.
    let (mut old, mut old_hub, _) = pair(t0);
    for i in 1..4 {
        old_hub.relay_tick(&mut old, &mut pending, t0 + S * i);
    }
    drop(old);
    assert_eq!(pending.dropped(), 7);
    // The next session reports it.
    let (mut link, mut hub) = ready(t0);
    let mut details = Vec::new();
    for i in 0..5 {
        for m in hub.step(&mut link, &mut pending, t0 + S * i) {
            if let HostToHubV1::Problem(p) = m {
                details.push(p.detail.display().to_string());
            }
        }
    }
    assert_eq!(details.len(), 1, "{details:?}");
    assert!(details[0].starts_with("7 "), "{details:?}");
    assert_eq!(pending.dropped(), 0);
}

/// Security review M2: the queue has a byte limit too; large items push
/// the oldest out.
#[test]
fn pending_items_have_a_byte_limit() {
    let t0 = Instant::now();
    let mut p = Pending::default();
    let mut big = log_event();
    big.exe = RawStr::from_bytes(vec![b'e'; 4096]);
    big.parent = RawStr::from_bytes(vec![b'p'; 4096]);
    for _ in 0..MAX_PENDING {
        p.log(vec![big.clone()], t0);
    }
    assert!(p.bytes() <= MAX_PENDING_BYTES, "{}", p.bytes());
    assert!(p.len() < MAX_PENDING / 10, "{}", p.len());
    assert_eq!(p.dropped() as usize, MAX_PENDING - p.len());
}

/// Security review L2: NeedSnapshot in every update makes one full update
/// per FULL_EVERY, not one per tick.
#[test]
fn need_snapshot_forces_at_most_one_full_update_per_period() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut pending = Pending::default();
    let need = HubToHostV1::NeedSnapshot.to_envelope(1).unwrap();
    let mut full = Vec::new();
    for i in 0..FULL_EVERY.as_secs() as u32 + 5 {
        let now = t0 + S * i;
        pending.snapshot(marked(i as u16), now, WALL);
        hub.send(&mut link, std::slice::from_ref(&need), now)
            .unwrap();
        for envs in hub.relay_tick(&mut link, &mut pending, now) {
            for u in updates(&hub.decode(&envs, now)) {
                full.push((i, u.full));
            }
        }
    }
    let fulls: Vec<u32> = full.iter().filter(|(_, f)| *f).map(|(i, _)| *i).collect();
    // The first update (full anyway), the first forced one, then the next
    // forced one only after FULL_EVERY.
    assert_eq!(fulls.len(), 3, "{full:?}");
    assert_eq!(fulls[2] - fulls[1], FULL_EVERY.as_secs() as u32, "{full:?}");
    assert!(full.len() > 20, "deltas in between: {full:?}");
}

/// Review of PR #40: a list over MAX_LIST (TooMany) is a size error like
/// TreeTooLarge: the snapshot goes without the traffic part, with the
/// problem.
#[test]
fn too_many_items_go_like_a_too_large_snapshot() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut big = snapshot();
    // Under the tree limits, over MAX_LIST.
    big.collector.total_history = vec![(1.0, 2.0); sockowl_proto::limits::MAX_LIST + 1];
    let mut pending = Pending::default();
    pending.snapshot(big, t0, WALL);
    hub.relay_tick(&mut link, &mut pending, t0);
    let notes = link.take_notes();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("too many items") && n.contains("without flows")),
        "{notes:?}"
    );
    let got = hub.relay_tick(&mut link, &mut pending, t0 + S);
    let msgs = hub.decode(&got[0], t0 + S);
    assert_eq!(updates(&msgs).len(), 1, "the snapshot still goes");
    let last = hub.last.as_ref().unwrap();
    assert!(last.collector.flows.is_empty() && last.collector.total_history.is_empty());
    assert!(
        msgs.iter().any(
            |m| matches!(m, HostToHubV1::Problem(p) if p.kind == ProblemKind::SnapshotReduced)
        )
    );
}

/// A snapshot whose tree is over the limits goes without its flows, with
/// the yellow problem; the session stays open. The problem comes again
/// only after PROBLEM_EVERY; the whole snapshot is tried again after
/// REDUCED_RETRY.
#[test]
fn a_snapshot_over_the_limits_goes_without_flows() {
    let t0 = Instant::now();
    let (mut link, mut hub) = ready(t0);
    let mut big = snapshot();
    let flow = big.collector.flows[0].clone();
    // Over MAX_TREE_BYTES (16 MiB) of strings.
    big.collector.flows = (0..4200u32)
        .map(|i| {
            let mut f = flow.clone();
            let mut host = format!("{i:08}");
            host.push_str(&"x".repeat(4000));
            f.host = Some(host.as_str().into());
            f
        })
        .collect();
    let mut pending = Pending::default();
    pending.snapshot(big.clone(), t0, WALL);
    hub.relay_tick(&mut link, &mut pending, t0);
    assert!(
        link.take_notes()
            .iter()
            .any(|n| n.contains("without flows"))
    );
    let got = hub.relay_tick(&mut link, &mut pending, t0 + S);
    let msgs = hub.decode(&got[0], t0 + S);
    let u = updates(&msgs);
    assert_eq!(u.len(), 1, "the snapshot still goes");
    let s = Decoder::new().apply(u[0]).unwrap();
    assert!(s.collector.flows.is_empty() && !s.rules.rules.is_empty());
    let problems: Vec<_> = msgs
        .iter()
        .filter_map(|m| match m {
            HostToHubV1::Problem(p) => Some(p.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(problems.len(), 1);
    let shown = problems[0]
        .clone()
        .into_problem(sockowl_proto::event::ActorId::new("web1").unwrap())
        .unwrap();
    assert_eq!(shown.kind, ProblemKind::SnapshotReduced);
    assert_eq!(shown.severity, Severity::Yellow);

    // Still too large: reduced again, no second problem yet.
    pending.snapshot(big.clone(), t0 + S, WALL);
    let msgs: Vec<_> = (2..4)
        .flat_map(|i| hub.step(&mut link, &mut pending, t0 + S * i))
        .collect();
    assert_eq!(updates(&msgs).len(), 1);
    assert!(!msgs.iter().any(|m| matches!(m, HostToHubV1::Problem(_))));
    assert!(
        link.take_notes().is_empty(),
        "no note while it stays reduced"
    );

    // The whole snapshot is not tried before the retry time: a snapshot
    // that fits goes without flows until then, and whole after it.
    let flows = |hub: &Hub| hub.last.as_ref().unwrap().collector.flows.len();
    pending.snapshot(marked(9), t0 + S * 4, WALL);
    for i in 4..6 {
        hub.step(&mut link, &mut pending, t0 + S * i);
    }
    assert_eq!(flows(&hub), 0, "still reduced before the retry time");
    let mut problems = 0;
    for i in 6..REDUCED_RETRY.as_secs() as u32 + 4 {
        let msgs = hub.step(&mut link, &mut pending, t0 + S * i);
        problems += msgs
            .iter()
            .filter(|m| matches!(m, HostToHubV1::Problem(_)))
            .count();
    }
    assert_eq!(
        problems, 1,
        "the problem again after PROBLEM_EVERY while it lasts"
    );
    let later = t0 + REDUCED_RETRY + S * 4;
    pending.snapshot(marked(10), later, WALL);
    for i in 0..3 {
        hub.step(&mut link, &mut pending, later + S * i);
    }
    assert_eq!(flows(&hub), 1, "whole again after the retry time");
    assert!(link.take_notes().iter().any(|n| n.contains("fits again")));
}

#[test]
fn pending_items_are_bounded() {
    let t0 = Instant::now();
    let mut p = Pending::default();
    for _ in 0..MAX_PENDING + 10 {
        p.alert("a".into(), t0);
    }
    assert_eq!(p.len(), MAX_PENDING);
    assert_eq!(p.dropped(), 10);
}
