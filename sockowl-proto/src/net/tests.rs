use super::*;
use crate::golden::{Cbor, decodes, encodes, every_version_has_a_file};
use crate::hello::ManifestHead;
use crate::local::{UsageCount, UsageDay};
use crate::{Hash, cbor};
use std::time::{Duration, Instant};

fn id(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn update() -> UpdateV1 {
    UpdateV1 {
        seq: u64::MAX,
        full: true,
        age_ms: u64::MAX,
        strings: vec![
            Bytes("ünïcode \"quoted\"".as_bytes().to_vec()),
            Bytes(vec![0xff, 0x00]),
        ],
        numbers_len: u32::MAX,
        numbers: Bytes(vec![0x28, 0xb5, 0x2f, 0xfd, 0x00]),
    }
}

fn problem() -> ProblemV1 {
    ProblemV1 {
        kind: ProblemKind::HubClockBehind,
        severity: Severity::Grey,
        subject: Some(id("web-1.example")),
        age_ms: u64::MAX,
        detail: "cannot read manifest v4".into(),
    }
}

fn log_event() -> NetLogEvent {
    NetLogEvent {
        age_ms: u64::MAX,
        kind: LogKind::Closed,
        dir: Some(Dir::Out),
        proto: 6,
        remote: "2001:db8::1".parse().unwrap(),
        port: u16::MAX,
        host: "example.com".into(),
        pid: u32::MAX,
        comm: "curl".into(),
        exe: "/usr/bin/curl".into(),
        ppid: u32::MAX,
        parent: "/usr/bin/bash".into(),
        up: u64::MAX,
        down: u64::MAX - 1,
    }
}

/// One message of each kind, in the order of the golden file. The match
/// has no wildcard arm: a new kind does not compile until it has a
/// sample here.
fn host_to_hub() -> Vec<HostToHubV1> {
    let all = vec![
        HostToHubV1::Update(update()),
        HostToHubV1::Log(vec![log_event()]),
        HostToHubV1::Usage(UsageV1 {
            today: "2026-12-27".into(),
            days: vec![UsageDay {
                day: "2026-12-27".into(),
                programs: vec![UsageCount {
                    name: "/usr/bin/curl".into(),
                    up: u64::MAX,
                    down: u64::MAX,
                }],
                dests: vec![UsageCount {
                    name: "example.com".into(),
                    up: 1,
                    down: 2,
                }],
            }],
        }),
        HostToHubV1::Alert(NetAlert {
            age_ms: u64::MAX,
            text: "rate over 10 MB/s".into(),
        }),
        HostToHubV1::Listener(NetListener {
            age_ms: u64::MAX,
            listener: NewListener {
                proto: 17,
                addr: "[2001:db8::2]:5353".parse().unwrap(),
                pid: u32::MAX,
                comm: "avahi".into(),
                exe: "/usr/bin/avahi-daemon".into(),
            },
        }),
        HostToHubV1::Problem(HostProblem {
            kind: ProblemKind::ManifestUndecodable,
            age_ms: u64::MAX,
            detail: "cannot read manifest v4".into(),
        }),
        HostToHubV1::Ack(Bytes(vec![0xa1, 0x01, 0x02])),
        HostToHubV1::State(Bytes(vec![0xa1, 0x03, 0x04])),
    ];
    for m in &all {
        match m {
            HostToHubV1::Update(_)
            | HostToHubV1::Log(_)
            | HostToHubV1::Usage(_)
            | HostToHubV1::Alert(_)
            | HostToHubV1::Listener(_)
            | HostToHubV1::Problem(_)
            | HostToHubV1::Ack(_)
            | HostToHubV1::State(_) => {}
        }
    }
    all
}

fn hub_to_host() -> Vec<HubToHostV1> {
    let all = vec![
        HubToHostV1::Request(Bytes(vec![1; 70])),
        HubToHostV1::Manifest(Bytes(vec![2; 3])),
        HubToHostV1::Beacon(Bytes(vec![3])),
        HubToHostV1::NeedSnapshot,
    ];
    for m in &all {
        match m {
            HubToHostV1::Request(_)
            | HubToHostV1::Manifest(_)
            | HubToHostV1::Beacon(_)
            | HubToHostV1::NeedSnapshot => {}
        }
    }
    all
}

fn ui_to_hub() -> Vec<UiToHubV1> {
    let all = vec![
        UiToHubV1::Subscribe(vec![id("web1"), id("db.2")]),
        UiToHubV1::Unsubscribe(vec![id("web1")]),
        UiToHubV1::NeedSnapshot(id("db.2")),
        UiToHubV1::Write(Bytes(vec![4; 5])),
        UiToHubV1::Proposal(Bytes(vec![5])),
        UiToHubV1::Signature(Bytes(vec![6])),
        UiToHubV1::Beacon(Bytes(vec![7])),
        UiToHubV1::Attestation(Bytes(vec![8])),
    ];
    for m in &all {
        match m {
            UiToHubV1::Subscribe(_)
            | UiToHubV1::Unsubscribe(_)
            | UiToHubV1::NeedSnapshot(_)
            | UiToHubV1::Write(_)
            | UiToHubV1::Proposal(_)
            | UiToHubV1::Signature(_)
            | UiToHubV1::Beacon(_)
            | UiToHubV1::Attestation(_) => {}
        }
    }
    all
}

fn hub_to_ui() -> Vec<HubToUiV1> {
    let all = vec![
        HubToUiV1::Host {
            host: id("web1"),
            update: update(),
        },
        HubToUiV1::State {
            host: id("web1"),
            statement: Bytes(vec![9; 2]),
        },
        HubToUiV1::Problem(problem()),
        HubToUiV1::Proposal(Bytes(vec![10])),
        HubToUiV1::Ack {
            host: id("db.2"),
            ack: Bytes(vec![11]),
        },
        HubToUiV1::Conflict {
            host: id("db.2"),
            conflict: Bytes(vec![12]),
        },
    ];
    for m in &all {
        match m {
            HubToUiV1::Host { .. }
            | HubToUiV1::State { .. }
            | HubToUiV1::Problem(_)
            | HubToUiV1::Proposal(_)
            | HubToUiV1::Ack { .. }
            | HubToUiV1::Conflict { .. } => {}
        }
    }
    all
}

fn envelopes() -> Vec<NetEnvelopeV1> {
    vec![
        NetEnvelopeV1 {
            kind: TypeName::new("sockowl/net/host-to-hub").unwrap(),
            version: u16::MAX,
            body: Bytes(cbor::to_vec(&(1u8, "body")).unwrap()),
        },
        HubToHostV1::NeedSnapshot.to_envelope(1).unwrap(),
    ]
}

#[test]
fn every_net_version_has_a_file() {
    every_version_has_a_file::<Cbor>(NetEnvelopeV1::TYPE, NetEnvelopeV1::VERSION).unwrap();
    every_version_has_a_file::<Cbor>(HostToHubV1::TYPE, HostToHubV1::VERSION).unwrap();
    every_version_has_a_file::<Cbor>(HubToHostV1::TYPE, HubToHostV1::VERSION).unwrap();
    every_version_has_a_file::<Cbor>(UiToHubV1::TYPE, UiToHubV1::VERSION).unwrap();
    every_version_has_a_file::<Cbor>(HubToUiV1::TYPE, HubToUiV1::VERSION).unwrap();
}

#[test]
fn net_files_decode() {
    decodes::<Cbor, NetEnvelopeV1, _>(&envelopes()).unwrap();
    decodes::<Cbor, HostToHubV1, _>(&host_to_hub()).unwrap();
    decodes::<Cbor, HubToHostV1, _>(&hub_to_host()).unwrap();
    decodes::<Cbor, UiToHubV1, _>(&ui_to_hub()).unwrap();
    decodes::<Cbor, HubToUiV1, _>(&hub_to_ui()).unwrap();
}

#[test]
fn net_types_encode_to_their_files() {
    encodes::<Cbor, _>(&envelopes()).unwrap();
    encodes::<Cbor, _>(&host_to_hub()).unwrap();
    encodes::<Cbor, _>(&hub_to_host()).unwrap();
    encodes::<Cbor, _>(&ui_to_hub()).unwrap();
    encodes::<Cbor, _>(&hub_to_ui()).unwrap();
}

#[test]
fn current_aliases_are_the_ends_of_the_chains() {
    use crate::version::ToCurrent;
    fn same<T>(_: std::marker::PhantomData<T>, _: std::marker::PhantomData<T>) {}
    use std::marker::PhantomData as P;
    same(
        P::<current::HostToHub>,
        P::<<HostToHubV1 as ToCurrent>::Current>,
    );
    same(
        P::<current::HubToHost>,
        P::<<HubToHostV1 as ToCurrent>::Current>,
    );
    same(
        P::<current::UiToHub>,
        P::<<UiToHubV1 as ToCurrent>::Current>,
    );
    same(
        P::<current::HubToUi>,
        P::<<HubToUiV1 as ToCurrent>::Current>,
    );
    same(P::<current::Hello>, P::<<HelloV1 as ToCurrent>::Current>);
    same(
        P::<current::Envelope>,
        P::<<NetEnvelopeV1 as ToCurrent>::Current>,
    );
}

/// Design "Untrusted data", layer 1: every string of a network message
/// is a `RawStr`, except the ids of hosts and controllers, whose
/// characters are limited (`ActorId`), and type names (`TypeName`).
#[test]
fn every_string_field_is_a_raw_str() {
    let mut found = crate::probe::plain_strings(&host_to_hub());
    found.extend(crate::probe::plain_strings(&hub_to_host()));
    found.extend(crate::probe::plain_strings(&ui_to_hub()));
    found.extend(crate::probe::plain_strings(&hub_to_ui()));
    found.extend(crate::probe::plain_strings(&envelopes()));
    found.sort();
    found.dedup();
    assert_eq!(
        found,
        [
            "[].Ack.host",
            "[].Conflict.host",
            "[].Host.host",
            "[].NeedSnapshot",
            "[].NetEnvelopeV1.type",
            "[].Problem.ProblemV1.subject",
            "[].State.host",
            "[].Subscribe.[]",
            "[].Unsubscribe.[]",
        ],
        "a string field that is not a RawStr, an ActorId or a TypeName"
    );
}

fn all_envelopes() -> Vec<(&'static str, NetEnvelopeV1)> {
    let mut out = Vec::new();
    for m in host_to_hub() {
        out.push((HostToHubV1::TYPE, m.to_envelope(1).unwrap()));
    }
    for m in hub_to_host() {
        out.push((HubToHostV1::TYPE, m.to_envelope(1).unwrap()));
    }
    for m in ui_to_hub() {
        out.push((UiToHubV1::TYPE, m.to_envelope(1).unwrap()));
    }
    for m in hub_to_ui() {
        out.push((HubToUiV1::TYPE, m.to_envelope(1).unwrap()));
    }
    let hello = HelloV1 {
        handshake: Hash([1; 32]),
        versions: Default::default(),
        head: Some(ManifestHead {
            seq: 1,
            hash: Hash([2; 32]),
        }),
        clock_ms: 1,
    };
    out.push((HelloV1::TYPE, hello.to_envelope(1).unwrap()));
    out
}

/// The hub reads only `HostToHub` on a host session: every other type is
/// refused, the hello too (it is read before, with its own function).
#[test]
fn each_type_decodes_only_from_its_own_envelopes() {
    for (name, env) in all_envelopes() {
        let host = HostToHubV1::from_envelope(&env, 1);
        let to_host = HubToHostV1::from_envelope(&env, 1);
        let ui = UiToHubV1::from_envelope(&env, 1);
        let to_ui = HubToUiV1::from_envelope(&env, 1);
        let hello = HelloV1::from_envelope(&env, 1);
        let ok = [
            host.is_ok(),
            to_host.is_ok(),
            ui.is_ok(),
            to_ui.is_ok(),
            hello.is_ok(),
        ];
        let want = [
            name == HostToHubV1::TYPE,
            name == HubToHostV1::TYPE,
            name == UiToHubV1::TYPE,
            name == HubToUiV1::TYPE,
            name == HelloV1::TYPE,
        ];
        assert_eq!(ok, want, "{name}");
        if name != HostToHubV1::TYPE {
            assert!(matches!(host, Err(NetError::WrongType(_))));
        }
    }
}

#[test]
fn versions_must_be_the_negotiated_and_a_known_one() {
    let env = HubToHostV1::NeedSnapshot.to_envelope(1).unwrap();
    assert_eq!(
        HubToHostV1::from_envelope(&env, 2),
        Err(NetError::WrongVersion { got: 1, want: 2 })
    );
    let mut v2 = env.clone();
    v2.version = 2;
    assert_eq!(
        HubToHostV1::from_envelope(&v2, 2),
        Err(NetError::UnknownVersion(2))
    );
    assert_eq!(
        HubToHostV1::NeedSnapshot.to_envelope(2),
        Err(NetError::UnknownVersion(2))
    );
}

#[test]
fn updates_hold_several_envelopes() {
    let envs: Vec<NetEnvelopeV1> = all_envelopes().into_iter().map(|(_, e)| e).collect();
    let bytes = write_update(&envs).unwrap();
    assert_eq!(read_update(&bytes).unwrap(), envs);
    // Each envelope: 4-byte length, then the CBOR.
    let first = cbor::to_vec(&envs[0]).unwrap();
    assert_eq!(&bytes[..4], &(first.len() as u32).to_be_bytes());
    assert_eq!(&bytes[4..4 + first.len()], first.as_slice());
}

#[test]
fn bad_updates_are_refused() {
    assert_eq!(write_update(&[]), Err(NetError::Empty));
    assert_eq!(read_update(&[]), Err(NetError::Empty));
    assert_eq!(read_update(&[0, 0, 0, 0]), Err(NetError::Empty));
    assert_eq!(read_update(&[0, 0, 1]), Err(NetError::Truncated));
    // The length is checked before any byte is decoded: a length over the
    // rest is refused even when the rest is garbage.
    assert_eq!(
        read_update(&[0xff, 0xff, 0xff, 0xff, 0xff]),
        Err(NetError::Truncated)
    );
    assert_eq!(read_update(&[0, 0, 0, 2, 0xa0]), Err(NetError::Truncated));
    assert_eq!(
        read_update(&vec![0; MAX_UPDATE + 1]),
        Err(NetError::TooLarge)
    );
    let big = NetEnvelopeV1 {
        kind: TypeName::new("a").unwrap(),
        version: 1,
        body: Bytes(cbor::to_vec(&Bytes(vec![0; MAX_UPDATE / 2])).unwrap()),
    };
    assert_eq!(write_update(&[big.clone(), big]), Err(NetError::TooLarge));

    // An unknown field in the envelope.
    #[derive(Serialize)]
    struct More {
        #[serde(rename = "type")]
        kind: &'static str,
        version: u16,
        body: Bytes,
        extra: u8,
    }
    let raw = cbor::to_vec(&More {
        kind: "a",
        version: 1,
        body: Bytes(vec![0]),
        extra: 1,
    })
    .unwrap();
    let mut u = (raw.len() as u32).to_be_bytes().to_vec();
    u.extend(raw);
    assert!(matches!(read_update(&u), Err(NetError::Cbor(_))));

    // A body that is not deterministic CBOR.
    let env = NetEnvelopeV1 {
        kind: TypeName::new("a").unwrap(),
        version: 1,
        body: Bytes(vec![0x18, 0x01]),
    };
    let raw = cbor::to_vec(&env).unwrap();
    let mut u = (raw.len() as u32).to_be_bytes().to_vec();
    u.extend(raw);
    assert!(matches!(read_update(&u), Err(NetError::Cbor(_))));

    // An unknown variant of a message.
    let env = NetEnvelopeV1 {
        kind: TypeName::new(HubToHostV1::TYPE).unwrap(),
        version: 1,
        body: Bytes(cbor::to_vec(&"Shutdown").unwrap()),
    };
    assert!(matches!(
        HubToHostV1::from_envelope(&env, 1),
        Err(NetError::Cbor(_))
    ));
}

/// A small deterministic PRNG (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn decode_all(bytes: &[u8]) {
    if let Ok(envs) = read_update(bytes) {
        for e in &envs {
            let _ = HostToHubV1::from_envelope(e, 1);
            let _ = HubToHostV1::from_envelope(e, 1);
            let _ = UiToHubV1::from_envelope(e, 1);
            let _ = HubToUiV1::from_envelope(e, 1);
            let _ = HelloV1::from_envelope(e, 1);
        }
    }
}

#[test]
fn random_truncated_and_damaged_updates_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..3000 {
        let len = rng.below(300);
        let mut buf: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if len >= 4 && rng.below(2) == 0 {
            let n = (len - 4) as u32;
            buf[..4].copy_from_slice(&n.to_be_bytes());
        }
        decode_all(&buf);
    }
    let envs: Vec<NetEnvelopeV1> = all_envelopes().into_iter().map(|(_, e)| e).collect();
    let good = write_update(&envs).unwrap().to_vec();
    for len in 0..good.len() {
        decode_all(&good[..len]);
    }
    for i in 0..good.len() * 8 {
        let mut b = good.clone();
        b[i / 8] ^= 1 << (i % 8);
        decode_all(&b);
    }
}

#[test]
fn problems_have_a_default_severity() {
    use ProblemKind::*;
    let grey = [Sleeping, ControllerDormant];
    let yellow = [
        MembershipExpiring,
        NewNetwork,
        ManifestChangePending,
        HeadLag,
        WriteRateLimit,
        ProtocolTooOld,
        ClockSkew,
        Drift,
        UnknownVersion,
        SnapshotReduced,
        LogIncomplete,
    ];
    for k in grey {
        assert_eq!(k.default_severity(), Severity::Grey);
    }
    for k in yellow {
        assert_eq!(k.default_severity(), Severity::Yellow);
    }
    assert_eq!(Offline.default_severity(), Severity::Red);
    assert_eq!(BadMessage.default_severity(), Severity::Red);
    assert_eq!(StoreDamaged.default_severity(), Severity::Red);
    let p = ProblemV1::new(ClockSkew, None, 5, "70 s".into());
    assert_eq!(p.severity, Severity::Yellow);
}

#[test]
fn log_events_go_as_ages() {
    let local = LogEventV1 {
        time: 1_000,
        kind: LogKind::Opened,
        dir: None,
        proto: 17,
        remote: "192.0.2.1".parse().unwrap(),
        port: 53,
        host: RawStr::default(),
        pid: 1,
        comm: "a".into(),
        exe: RawStr::default(),
        ppid: 0,
        parent: RawStr::default(),
        up: 0,
        down: 0,
    };
    let net = NetLogEvent::from_local(local.clone(), 1_030);
    assert_eq!(net.age_ms, 30_000);
    // The receiver's clock is 500 s ahead: the time is its own.
    let back = net.clone().into_local(1_530_000);
    assert_eq!(back.time, 1_500);
    assert_eq!(
        LogEventV1 {
            time: local.time,
            ..back
        },
        local
    );
    // A time in the future of the host is age 0.
    assert_eq!(NetLogEvent::from_local(local, 10).age_ms, 0);
}

/// One snapshot update per transport update (per host towards a UI): a
/// second one is a protocol error.
#[test]
fn one_snapshot_update_per_transport_update() {
    let now = Instant::now();
    let mut b = UpdateBudget::new(now);
    let up = HostToHubV1::Update(update()).to_envelope(1).unwrap();
    let log = HostToHubV1::Log(vec![log_event()]).to_envelope(1).unwrap();
    let ok = [up.clone(), log.clone()];
    assert_eq!(super::host_to_hub(&ok, 1, &mut b, now).unwrap().len(), 2);
    assert_eq!(
        super::host_to_hub(&[up.clone(), log, up], 1, &mut b, now),
        Err(NetError::TooManyUpdates)
    );
    let other = HubToHostV1::NeedSnapshot.to_envelope(1).unwrap();
    assert!(matches!(
        super::host_to_hub(&[other], 1, &mut b, now),
        Err(NetError::WrongType(_))
    ));

    let host = |h: &str| {
        HubToUiV1::Host {
            host: id(h),
            update: update(),
        }
        .to_envelope(1)
        .unwrap()
    };
    assert_eq!(
        super::hub_to_ui(&[host("a"), host("b")], 1, &mut b, now)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        super::hub_to_ui(&[host("a"), host("b"), host("a")], 1, &mut b, now),
        Err(NetError::TooManyUpdates)
    );
}

/// Many small transport updates with a snapshot update each: the budget
/// refuses them once the burst is used. A sender at one per tick (also at
/// the shortest tick) never goes over it, and messages without an update
/// take nothing.
#[test]
fn the_update_budget_bounds_updates_per_second() {
    let start = Instant::now();
    let up = [HostToHubV1::Update(update()).to_envelope(1).unwrap()];
    let log = [HostToHubV1::Log(vec![log_event()]).to_envelope(1).unwrap()];
    let host = [HubToUiV1::Host {
        host: id("a"),
        update: update(),
    }
    .to_envelope(1)
    .unwrap()];

    // A burst in one instant.
    let mut b = UpdateBudget::new(start);
    for _ in 0..UPDATES_BURST {
        super::host_to_hub(&up, 1, &mut b, start).unwrap();
    }
    assert_eq!(
        super::host_to_hub(&up, 1, &mut b, start),
        Err(NetError::UpdateRate)
    );
    for _ in 0..100 {
        super::host_to_hub(&log, 1, &mut b, start).unwrap();
    }
    // Twice the rate for a long time: refused after the burst.
    let mut b = UpdateBudget::new(start);
    let step = Duration::from_millis(50);
    let refused = (1..=200u32)
        .filter(|&i| super::host_to_hub(&up, 1, &mut b, start + step * i).is_err())
        .count();
    assert!((80..=100).contains(&refused), "{refused}");
    let mut b = UpdateBudget::new(start);
    for _ in 0..UPDATES_BURST {
        super::hub_to_ui(&host, 1, &mut b, start).unwrap();
    }
    assert_eq!(
        super::hub_to_ui(&host, 1, &mut b, start),
        Err(NetError::UpdateRate)
    );

    // One per tick at 1 s and at 100 ms, for a long time.
    for tick in [Duration::from_secs(1), Duration::from_millis(100)] {
        let mut b = UpdateBudget::new(start);
        let mut ui = UpdateBudget::new(start);
        for i in 1..=1000u32 {
            super::host_to_hub(&up, 1, &mut b, start + tick * i).unwrap();
            super::hub_to_ui(&host, 1, &mut ui, start + tick * i).unwrap();
        }
    }
    // A full budget again after an idle time.
    let mut b = UpdateBudget::new(start);
    while super::host_to_hub(&up, 1, &mut b, start).is_ok() {}
    let later = start + Duration::from_secs(10);
    for _ in 0..UPDATES_BURST {
        super::host_to_hub(&up, 1, &mut b, later).unwrap();
    }
}

/// A host cannot name another subject or raise a severity, and reports
/// only its own kinds.
#[test]
fn host_problems_get_their_subject_and_color_from_the_hub() {
    let p = HostProblem {
        kind: ProblemKind::Drift,
        age_ms: 5,
        detail: "x".into(),
    };
    let shown = p.into_problem(id("web1")).unwrap();
    assert_eq!(shown.subject, Some(id("web1")));
    assert_eq!(shown.severity, Severity::Yellow);
    let other = HostProblem {
        kind: ProblemKind::Objection,
        age_ms: 5,
        detail: "x".into(),
    };
    assert_eq!(other.into_problem(id("web1")), None);
}
