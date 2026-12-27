use super::*;
use crate::frame::StreamReader;
use crate::frame::tests::Rng;
use crate::handshake::{Initiator, MemoryTimestampStore, Responder, StaticKey, Tai64N};
use sockowl_fleet::Secret;
use sockowl_proto::limits::MAX_FRAME;
use std::net::{IpAddr, Ipv4Addr};

const S: Duration = Duration::from_secs(1);

fn key(b: u8) -> StaticKey {
    StaticKey::new(Secret::from_bytes([b; 32])).unwrap()
}

/// A full handshake: (initiator session, responder session).
fn sessions(now: Instant) -> (Session, Session) {
    let responder = Responder::new(key(2));
    let mut istore = MemoryTimestampStore::default();
    let mut rstore = MemoryTimestampStore::default();
    let rs = *responder.public();
    let (init, m1) = Initiator::start(&key(1), &rs, &mut istore, Tai64N::now(), now).unwrap();
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let inc = responder
        .read_initiation(&m1, src, now, Tai64N::now(), &rstore)
        .unwrap();
    let (m2, r) = inc.accept(&mut rstore, now, |_| true).unwrap();
    (init.finish(&m2, now).unwrap(), r)
}

fn channels(s: &Settings, now: Instant) -> (Channel, Channel) {
    let (i, r) = sessions(now);
    (
        Channel::new(i, s.clone(), now).unwrap(),
        Channel::new(r, s.clone(), now).unwrap(),
    )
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

/// One tick from `from` to `to`: the sizes on the wire and the updates.
fn tick(from: &mut Channel, to: &mut Channel, now: Instant) -> (Vec<usize>, Vec<Vec<u8>>) {
    let wire = from.poll_send(now).unwrap();
    let sizes = wire.iter().map(Vec::len).collect();
    let mut updates = Vec::new();
    for m in unwrap_stream(&wire, now) {
        updates.extend(to.receive(&m, now).unwrap().map(|u| u.to_vec()));
    }
    (sizes, updates)
}

/// Confirms the responder: the first initiator tick.
fn confirmed(s: &Settings, now: Instant) -> (Channel, Channel) {
    let (mut i, mut r) = channels(s, now);
    assert!(r.poll_send(now).unwrap().is_empty(), "responder sent first");
    let (sizes, u) = tick(&mut i, &mut r, now);
    assert_eq!((sizes.len(), u.len()), (1, 0));
    assert!(r.session().is_confirmed());
    (i, r)
}

/// Writes a raw plaintext as a transport message with `from`.
fn raw(from: &mut Session, plain: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; plain.len() + TAG_LEN];
    let n = from.write(plain, &mut b).unwrap();
    b.truncate(n);
    b
}

#[test]
fn defaults_are_valid_and_bad_settings_are_refused() {
    let d = Settings::default();
    assert!(d.check().is_ok());
    let bad = [
        Settings {
            tick: Duration::from_millis(99),
            ..d.clone()
        },
        Settings {
            tick: Duration::from_secs(61),
            ..d.clone()
        },
        Settings {
            keepalive_timeout: 2 * S,
            ..d.clone()
        },
        Settings {
            keepalive_timeout: MAX_KEEPALIVE_TIMEOUT + S,
            ..d.clone()
        },
        Settings {
            rekey_after: MIN_REKEY_AFTER - S,
            ..d.clone()
        },
        Settings {
            lifetime: d.rekey_after + HANDSHAKE_TIMEOUT,
            ..d.clone()
        },
        Settings {
            lifetime: MAX_LIFETIME + S,
            ..d.clone()
        },
        Settings {
            bytes_per_second: (MAX_FRAME + 17) as u64,
            ..d.clone()
        },
        Settings {
            bytes_burst: (MAX_TRANSPORT + 1) as u64,
            ..d.clone()
        },
        Settings {
            max_queued: MAX_UPDATE - 1,
            ..d.clone()
        },
        Settings {
            max_queued: MAX_MAX_QUEUED + 1,
            ..d.clone()
        },
        Settings {
            update_timeout: d.lifetime + S,
            ..d.clone()
        },
        // 4 MiB at the default rate takes about 4 s, plus two ticks.
        Settings {
            update_timeout: 5 * S,
            ..d.clone()
        },
        // A slow rate needs a longer timeout.
        Settings {
            bytes_per_second: 64 * 1024,
            ..d.clone()
        },
    ];
    for (n, s) in bad.into_iter().enumerate() {
        assert!(s.check().is_err(), "case {n}");
        let (i, _) = sessions(Instant::now());
        assert!(matches!(
            Channel::new(i, s, Instant::now()),
            Err(FrameError::Settings)
        ));
    }
}

#[test]
fn round_trip_around_every_class_border() {
    let t0 = Instant::now();
    let s = Settings::default();
    let (mut i, mut r) = confirmed(&s, t0);
    let mut now = t0;
    let chunk = MAX_FRAME - FRAME_HEADER;
    let mut sizes: Vec<usize> = Vec::new();
    for class in crate::pad::DEFAULT_CLASSES {
        let b = class - FRAME_HEADER;
        sizes.extend([b - 1, b, b + 1]);
    }
    sizes.extend([1, 2 * chunk, 2 * chunk + 1, 3 * chunk - 1, MAX_UPDATE]);
    for (k, &n) in sizes.iter().enumerate() {
        let update: Vec<u8> = (0..n).map(|x| (x * 31 + k) as u8).collect();
        i.queue(&update).unwrap();
        let mut got = Vec::new();
        let mut wire_sizes = Vec::new();
        while got.is_empty() {
            now += S;
            let (w, u) = tick(&mut i, &mut r, now);
            wire_sizes.extend(w);
            got = u;
            // Keep the other direction alive.
            tick(&mut r, &mut i, now);
        }
        assert_eq!(got, vec![update], "size {n}");
        // Full frames of the largest class, then one padded rest of the
        // smallest class that holds it.
        let full = n / chunk;
        let rest = n % chunk;
        let mut want = vec![MAX_FRAME + TAG_LEN + LEN_PREFIX; full];
        if rest > 0 {
            let class = s.classes.class_for(FRAME_HEADER + rest).unwrap();
            want.push(class + TAG_LEN + LEN_PREFIX);
        }
        assert_eq!(wire_sizes, want, "size {n}");
    }
}

#[test]
fn heartbeat_once_per_tick_when_idle() {
    let t0 = Instant::now();
    let s = Settings {
        keepalive_timeout: Duration::from_secs(60),
        ..Settings::default()
    };
    let (mut i, mut r) = confirmed(&s, t0);
    // Nothing before the next tick.
    assert!(i.poll_send(t0 + S / 2).unwrap().is_empty());
    assert!(r.next_wakeup() <= t0 + s.tick);
    // The responder sends its first heartbeat at once after confirmation.
    let (w, u) = tick(&mut r, &mut i, t0);
    assert_eq!((w, u.len()), (vec![1024 + TAG_LEN + LEN_PREFIX], 0));
    for k in 1..=5u32 {
        let (w, u) = tick(&mut i, &mut r, t0 + S * k);
        assert_eq!((w, u.len()), (vec![1024 + TAG_LEN + LEN_PREFIX], 0));
        assert!(i.poll_send(t0 + S * k).unwrap().is_empty());
    }
    // A missed tick is not made up: one heartbeat, then the next a tick later.
    let late = t0 + S * 20;
    assert_eq!(i.poll_send(late).unwrap().len(), 1);
    assert!(i.poll_send(late + S / 2).unwrap().is_empty());
    assert_eq!(i.poll_send(late + S).unwrap().len(), 1);
}

#[test]
fn large_update_is_paced_to_the_byte_rate() {
    let t0 = Instant::now();
    let rate = 4 * (MAX_FRAME + TAG_LEN + LEN_PREFIX) as u64;
    let s = Settings {
        bytes_per_second: rate,
        ..Settings::default()
    };
    let (mut i, mut r) = confirmed(&s, t0);
    let update = vec![5u8; 10 * (MAX_FRAME - FRAME_HEADER)];
    i.queue(&update).unwrap();
    let mut ticks = 0;
    let mut got = Vec::new();
    while got.is_empty() {
        ticks += 1;
        let now = t0 + S * ticks;
        let (w, u) = tick(&mut i, &mut r, now);
        assert!(w.iter().sum::<usize>() as u64 <= rate);
        got = u;
        tick(&mut r, &mut i, now);
    }
    assert_eq!(ticks, 3);
    assert_eq!(got, vec![update]);
    assert_eq!(i.queued(), 0);
}

/// From the S13 review: a peer cannot keep a split update open with
/// tiny data frames for longer than the update timeout.
#[test]
fn a_split_update_must_complete_in_time() {
    let t0 = Instant::now();
    let s = Settings::default();
    let (mut i, mut r) = confirmed(&s, t0);
    // 4 MiB at 1 MiB/s with the frame overhead: 5 s, plus two ticks.
    let ok = Settings {
        update_timeout: 7 * S,
        ..s.clone()
    };
    assert!(ok.check().is_ok());
    // One data frame with "more", then nothing but valid frames that keep
    // the session alive would come too late.
    let plain = frame::encode(Kind::Data, true, 1, b"x", &s.classes).unwrap();
    let msg = raw(&mut i.session, &plain);
    let t1 = t0 + S;
    assert!(r.receive(&msg, t1).unwrap().is_none());
    assert_eq!(
        r.next_wakeup(),
        [t1 + s.update_timeout + Duration::from_nanos(1), r.next_tick]
            .into_iter()
            .min()
            .unwrap()
    );
    let mut now = t1;
    for seq in 2..60 {
        now += S;
        let plain = frame::encode(Kind::Data, true, seq, b"x", &s.classes).unwrap();
        let msg = raw(&mut i.session, &plain);
        r.receive(&msg, now).unwrap();
    }
    assert!(r.check(t1 + s.update_timeout).is_ok());
    assert!(matches!(
        r.check(t1 + s.update_timeout + Duration::from_millis(1)),
        Err(FrameError::UpdateTimeout)
    ));
    assert!(r.is_closed());

    // A complete update clears the deadline.
    let (mut i, mut r) = confirmed(&s, t0);
    let update = vec![7u8; 3 * (MAX_FRAME - FRAME_HEADER)];
    i.queue(&update).unwrap();
    let (_, got) = tick(&mut i, &mut r, t0 + S);
    assert_eq!(got, vec![update]);
    assert!(r.partial_since.is_none());
}

#[test]
fn queue_limits() {
    let t0 = Instant::now();
    let (mut i, _r) = channels(&Settings::default(), t0);
    assert!(matches!(i.queue(&[]), Err(FrameError::Malformed)));
    assert!(matches!(
        i.queue(&vec![0; MAX_UPDATE + 1]),
        Err(FrameError::TooLarge)
    ));
    i.queue(&vec![0; MAX_UPDATE]).unwrap();
    i.queue(&vec![0; MAX_UPDATE]).unwrap();
    // A full queue refuses the update but stays open.
    assert!(matches!(i.queue(&[1]), Err(FrameError::QueueFull)));
    assert!(!i.is_closed());
}

#[test]
fn oversize_messages_and_updates_close_with_an_error() {
    let t0 = Instant::now();
    let s = Settings::default();
    // A stream message over the limit.
    let (_i, mut r) = confirmed(&s, t0);
    assert!(matches!(
        r.receive(&vec![0; MAX_TRANSPORT + 1], t0),
        Err(FrameError::TooLarge)
    ));
    assert!(r.is_closed());
    assert!(matches!(
        r.receive(&[0; MIN_TRANSPORT], t0),
        Err(FrameError::Closed)
    ));

    // A joined update over MAX_UPDATE, from valid frames.
    let (mut iraw, rs) = sessions(t0);
    let mut r = Channel::new(rs, s.clone(), t0).unwrap();
    let body = vec![1u8; MAX_FRAME - FRAME_HEADER];
    let mut seq = 0;
    let res = loop {
        let plain = frame::encode(Kind::Data, true, seq, &body, &s.classes).unwrap();
        seq += 1;
        match r.receive(&raw(&mut iraw, &plain), t0) {
            Ok(None) => continue,
            other => break other,
        }
    };
    assert!(matches!(res, Err(FrameError::TooLarge)));
    assert_eq!(seq as usize, MAX_UPDATE / body.len() + 1);
}

#[test]
fn crafted_frames_are_refused() {
    let t0 = Instant::now();
    let s = Settings::default();
    let c = &s.classes;
    type Case = (Vec<Vec<u8>>, fn(&FrameError) -> bool);
    let cases: Vec<Case> = vec![
        // A sequence gap.
        (
            vec![frame::encode(Kind::Heartbeat, false, 1, &[], c).unwrap()],
            |e| matches!(e, FrameError::Sequence),
        ),
        // A heartbeat inside a split update.
        (
            vec![
                frame::encode(Kind::Data, true, 0, b"a", c).unwrap(),
                frame::encode(Kind::Heartbeat, false, 1, &[], c).unwrap(),
            ],
            |e| matches!(e, FrameError::Malformed),
        ),
        // Padding that is not zero.
        (
            vec![{
                let mut f = frame::encode(Kind::Heartbeat, false, 0, &[], c).unwrap();
                f[1000] = 1;
                f
            }],
            |e| matches!(e, FrameError::BadPadding),
        ),
        // A plaintext shorter than a header.
        (vec![vec![1; FRAME_HEADER - 1]], |e| {
            matches!(e, FrameError::Malformed)
        }),
    ];
    for (n, (frames, want)) in cases.into_iter().enumerate() {
        let (mut iraw, rs) = sessions(t0);
        let mut r = Channel::new(rs, s.clone(), t0).unwrap();
        let mut last: Result<Option<Zeroizing<Vec<u8>>>, FrameError> = Ok(None);
        for f in &frames {
            last = r.receive(&raw(&mut iraw, f), t0);
            if last.is_err() {
                break;
            }
        }
        let e = last.expect_err("case passed");
        assert!(want(&e), "case {n}: {e:?}");
        assert!(r.is_closed());
    }
}

#[test]
fn random_truncated_and_damaged_messages_never_panic() {
    let t0 = Instant::now();
    let s = Settings::default();
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for k in 0..60 {
        let (mut i, mut r) = channels(&s, t0);
        let wire = i.poll_send(t0).unwrap();
        let mut m = unwrap_stream(&wire, t0).remove(0);
        match k % 3 {
            0 => m.truncate(rng.below(m.len())),
            1 => {
                let bit = rng.below(m.len() * 8);
                m[bit / 8] ^= 1 << (bit % 8);
            }
            _ => {
                m = (0..rng.below(2 * MAX_TRANSPORT))
                    .map(|_| rng.next() as u8)
                    .collect()
            }
        }
        assert!(r.receive(&m, t0).is_err());
        assert!(r.is_closed());
        assert!(!r.session().is_confirmed());
    }
    // Random bytes into the stream reader.
    for _ in 0..500 {
        let len = rng.below(300);
        let buf: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let mut sr = StreamReader::transport();
        let _ = sr.feed(&buf, t0);
    }
}

#[test]
fn byte_rate_limit_per_session() {
    let t0 = Instant::now();
    let wire = (1024 + TAG_LEN + LEN_PREFIX) as u64;
    let s = Settings {
        bytes_per_second: (MAX_TRANSPORT + LEN_PREFIX) as u64,
        bytes_burst: (MAX_TRANSPORT + LEN_PREFIX) as u64,
        // The slowest rate needs about 130 s for a full update.
        update_timeout: Duration::from_secs(3600),
        ..Settings::default()
    };
    let (mut iraw, rs) = sessions(t0);
    let mut r = Channel::new(rs, s.clone(), t0).unwrap();
    let fits = s.bytes_burst / wire;
    let mut seq = 0;
    let mut send = |r: &mut Channel, now| {
        let f = frame::encode(Kind::Heartbeat, false, seq, &[], &s.classes).unwrap();
        seq += 1;
        r.receive(&raw(&mut iraw, &f), now)
    };
    for _ in 0..fits {
        send(&mut r, t0).unwrap();
    }
    // One second later the bucket is full again.
    for _ in 0..fits {
        send(&mut r, t0 + S).unwrap();
    }
    assert!(matches!(
        send(&mut r, t0 + S),
        Err(FrameError::RateExceeded)
    ));
    assert!(r.is_closed());
}

#[test]
fn keepalive_timeout_and_handshake_timeout() {
    let t0 = Instant::now();
    let s = Settings::default();
    let (mut i, mut r) = confirmed(&s, t0);
    tick(&mut r, &mut i, t0);
    let late = t0 + s.keepalive_timeout;
    assert!(i.check(late).is_ok());
    assert!(matches!(
        i.check(late + S),
        Err(FrameError::KeepaliveTimeout)
    ));
    assert!(matches!(i.poll_send(late + S), Err(FrameError::Closed)));
    // The responder heard the initiator at t0 too.
    assert!(matches!(
        r.check(late + S),
        Err(FrameError::KeepaliveTimeout)
    ));

    // A responder that is never confirmed closes after the handshake
    // timeout, before the keepalive time.
    let (_i, mut r) = channels(&s, t0);
    let t = t0 + HANDSHAKE_TIMEOUT + Duration::from_millis(1);
    assert!(matches!(
        r.check(t),
        Err(FrameError::Handshake(HandshakeError::Timeout))
    ));
}

#[test]
fn rekey_and_lifetime() {
    let t0 = Instant::now();
    let s = Settings {
        rekey_after: Duration::from_secs(60),
        lifetime: Duration::from_secs(90),
        ..Settings::default()
    };
    let (mut i, mut r) = confirmed(&s, t0);
    let mut now = t0;
    for _ in 0..59 {
        now += S;
        tick(&mut i, &mut r, now);
        tick(&mut r, &mut i, now);
        assert!(!i.needs_rekey(now));
    }
    now += S;
    assert!(i.needs_rekey(now));
    assert!(!r.needs_rekey(now), "the responder never rekeys");
    // The old channel still works until its lifetime ends.
    for _ in 0..30 {
        tick(&mut i, &mut r, now);
        tick(&mut r, &mut i, now);
        now += S;
    }
    assert_eq!(now, t0 + Duration::from_secs(90));
    assert!(i.check(now).is_ok());
    let end = now + Duration::from_millis(1);
    assert!(matches!(i.check(end), Err(FrameError::Expired)));
    assert!(matches!(
        r.receive(&[0; MIN_TRANSPORT], end),
        Err(FrameError::Expired)
    ));

    // The message count gives a rekey and an end too.
    let (mut i, _r) = confirmed(&s, t0);
    i.tx_seq = REKEY_AFTER_MESSAGES;
    assert!(i.needs_rekey(t0));
    i.tx_seq = REJECT_AFTER_MESSAGES;
    assert!(matches!(i.poll_send(t0 + S), Err(FrameError::Expired)));
}

#[test]
fn sessions_per_member() {
    assert!(MemberSessions::new(0).is_err());
    assert!(MemberSessions::new(MAX_SESSIONS_PER_MEMBER + 1).is_err());
    let mut m = MemberSessions::default();
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let (a1, e) = m.add(&a);
    assert_eq!(e, None);
    let (b1, _) = m.add(&b);
    let (a2, e) = m.add(&a);
    assert_eq!(e, None);
    assert_eq!(m.count(&a), DEFAULT_SESSIONS_PER_MEMBER);
    // Over the limit: the oldest session of the same member goes.
    let (a3, e) = m.add(&a);
    assert_eq!(e, Some(a1));
    assert_eq!(m.count(&a), 2);
    assert_eq!(m.count(&b), 1);
    assert!(!m.remove(&a, a1));
    assert!(m.remove(&a, a2));
    assert!(m.remove(&a, a3));
    assert_eq!(m.count(&a), 0);
    assert!(m.remove(&b, b1));
    assert!(m.map.is_empty());
}

#[test]
fn next_wakeup_before_confirmation_is_the_handshake_deadline() {
    let t0 = Instant::now();
    let s = Settings::default();
    let (_i, mut r) = channels(&s, t0);
    // Unconfirmed: no tick in the past, the handshake deadline is first.
    let w = r.next_wakeup();
    assert!(w > t0);
    assert_eq!(w, t0 + HANDSHAKE_TIMEOUT + Duration::from_nanos(1));
    assert!(r.check(w - Duration::from_nanos(1)).is_ok());
    assert!(matches!(
        r.check(w),
        Err(FrameError::Handshake(HandshakeError::Timeout))
    ));
    // Confirmed: the next tick again, then the keepalive time is checked.
    let (mut i, mut r) = confirmed(&s, t0);
    assert_eq!(r.next_wakeup(), t0);
    tick(&mut r, &mut i, t0);
    assert_eq!(r.next_wakeup(), t0 + s.tick);
}
