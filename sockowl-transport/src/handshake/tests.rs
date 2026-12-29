use super::*;
use sockowl_proto::cbor::{hex, unhex};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

fn key(b: u8) -> StaticKey {
    StaticKey::new(Secret::from_bytes([b; 32])).unwrap()
}

/// The responder clock in the tests.
fn rw() -> Tai64N {
    wall(0)
}

fn addr() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2))
}

/// A fixed wall clock time: 2026-12-27 00:00:00 UTC.
fn wall(offset_secs: i64) -> Tai64N {
    let base = UNIX_EPOCH + Duration::from_secs(1_798_329_600);
    let t = if offset_secs >= 0 {
        base + Duration::from_secs(offset_secs.unsigned_abs())
    } else {
        base - Duration::from_secs(offset_secs.unsigned_abs())
    };
    Tai64N::from_system_time(t)
}

struct Pair {
    init_store: MemoryTimestampStore,
    resp_store: MemoryTimestampStore,
    responder: Responder,
    initiator_key: StaticKey,
}

impl Pair {
    fn new() -> Pair {
        Pair {
            init_store: MemoryTimestampStore::default(),
            resp_store: MemoryTimestampStore::default(),
            responder: Responder::new(key(2)),
            initiator_key: key(1),
        }
    }

    fn msg1(&mut self, w: Tai64N, now: Instant) -> (Initiator, [u8; MSG1_LEN]) {
        let rs = *self.responder.public();
        Initiator::start(&self.initiator_key, &rs, &mut self.init_store, w, now).unwrap()
    }

    /// A full handshake; returns (initiator session, responder session).
    fn connect(&mut self, w: Tai64N, now: Instant) -> Result<(Session, Session), HandshakeError> {
        let (init, m1) = self.msg1(w, now);
        let inc = self
            .responder
            .read_initiation(&m1, addr(), now, rw(), &self.resp_store)?;
        let (m2, rs) = inc.accept(&mut self.resp_store, now, |_| true)?;
        let is = init.finish(&m2, now)?;
        Ok((is, rs))
    }
}

fn send(from: &mut Session, to: &mut Session, text: &[u8], now: Instant) -> Vec<u8> {
    let mut wire = vec![0u8; text.len() + 16];
    let n = from.write(text, &mut wire).unwrap();
    let mut out = vec![0u8; n];
    let m = to.read(&wire[..n], &mut out, now).unwrap();
    out.truncate(m);
    out
}

#[test]
fn full_handshake_one_message_each_way() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (mut i, mut r) = p.connect(wall(0), now).unwrap();
    assert_eq!(i.handshake_hash(), r.handshake_hash());
    assert_eq!(i.peer(), p.responder.public());
    assert_eq!(r.peer(), p.initiator_key.public());
    assert!(i.is_initiator() && !r.is_initiator());
    assert_eq!(send(&mut i, &mut r, b"hello hub", now), b"hello hub");
    assert_eq!(send(&mut r, &mut i, b"hello relay", now), b"hello relay");
}

#[test]
fn key_confirmation_after_first_initiator_message() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (mut i, mut r) = p.connect(wall(0), now).unwrap();
    assert!(i.is_confirmed());
    assert!(!r.is_confirmed());
    let mut out = [0u8; 64];
    assert!(matches!(
        r.write(b"early", &mut out),
        Err(HandshakeError::NotConfirmed)
    ));
    // An empty keepalive is enough to confirm.
    send(&mut i, &mut r, b"", now);
    assert!(r.is_confirmed());
    assert_eq!(send(&mut r, &mut i, b"now", now), b"now");
}

#[test]
fn forged_transport_message_does_not_confirm_and_closes() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_i, mut r) = p.connect(wall(0), now).unwrap();
    let mut out = [0u8; 64];
    assert!(matches!(
        r.read(&[0u8; 32], &mut out, now),
        Err(HandshakeError::Decrypt)
    ));
    assert!(!r.is_confirmed());
    assert!(matches!(
        r.read(&[0u8; 32], &mut out, now),
        Err(HandshakeError::Closed)
    ));
}

#[test]
fn replayed_message1_is_refused() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_init, m1) = p.msg1(wall(0), now);
    let inc = p
        .responder
        .read_initiation(&m1, addr(), now, rw(), &p.resp_store)
        .unwrap();
    inc.accept(&mut p.resp_store, now, |_| true).unwrap();
    let again = p
        .responder
        .read_initiation(&m1, addr(), now, rw(), &p.resp_store);
    assert!(matches!(again, Err(HandshakeError::Replay)));
}

#[test]
fn replay_read_before_accept_is_refused_at_accept() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_init, m1) = p.msg1(wall(0), now);
    let a = p
        .responder
        .read_initiation(&m1, addr(), now, rw(), &p.resp_store)
        .unwrap();
    let b = p
        .responder
        .read_initiation(&m1, addr(), now, rw(), &p.resp_store)
        .unwrap();
    a.accept(&mut p.resp_store, now, |_| true).unwrap();
    assert!(matches!(
        b.accept(&mut p.resp_store, now, |_| true),
        Err(HandshakeError::Replay)
    ));
}

#[test]
fn older_timestamp_after_a_newer_one_is_refused() {
    let mut p = Pair::new();
    let now = Instant::now();
    // Two message 1 made with separate initiator stores, so the second
    // carries an older timestamp.
    let rs = *p.responder.public();
    let (_a, old) = Initiator::start(
        &p.initiator_key,
        &rs,
        &mut MemoryTimestampStore::default(),
        wall(0),
        now,
    )
    .unwrap();
    let (_b, new) = Initiator::start(
        &p.initiator_key,
        &rs,
        &mut MemoryTimestampStore::default(),
        wall(10),
        now,
    )
    .unwrap();
    let inc = p
        .responder
        .read_initiation(&new, addr(), now, rw(), &p.resp_store)
        .unwrap();
    inc.accept(&mut p.resp_store, now, |_| true).unwrap();
    assert!(matches!(
        p.responder
            .read_initiation(&old, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::Replay)
    ));
}

#[test]
fn wrong_mac1_costs_no_curve_operation() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_init, m1) = p.msg1(wall(0), now);
    let before = p.responder.curve_ops();

    let mut bad = m1;
    bad[MSG1_LEN - 1] ^= 1;
    assert!(matches!(
        p.responder
            .read_initiation(&bad, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::BadMac1)
    ));
    // A changed Noise byte also breaks mac1, before any DH.
    let mut bad = m1;
    bad[HEADER_LEN + 40] ^= 0x80;
    assert!(matches!(
        p.responder
            .read_initiation(&bad, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::BadMac1)
    ));
    // A message 1 for another responder key.
    let other = key(3);
    let (_x, m_other) = Initiator::start(
        &p.initiator_key,
        other.public(),
        &mut MemoryTimestampStore::default(),
        wall(0),
        now,
    )
    .unwrap();
    assert!(matches!(
        p.responder
            .read_initiation(&m_other, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::BadMac1)
    ));
    assert_eq!(p.responder.curve_ops(), before);

    // A good message 1 does curve operations: set s, es, ss.
    p.responder
        .read_initiation(&m1, addr(), now, rw(), &p.resp_store)
        .unwrap();
    assert!(p.responder.curve_ops() >= before + 3);
}

#[test]
fn bad_header_or_length_is_malformed() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_init, m1) = p.msg1(wall(0), now);
    for i in 0..HEADER_LEN {
        let mut bad = m1;
        bad[i] ^= 0x40;
        assert!(matches!(
            p.responder
                .read_initiation(&bad, addr(), now, rw(), &p.resp_store),
            Err(HandshakeError::Malformed)
        ));
    }
    assert!(matches!(
        p.responder
            .read_initiation(&m1[..MSG1_LEN - 1], addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::Malformed)
    ));
    let mut long = m1.to_vec();
    long.push(0);
    assert!(matches!(
        p.responder
            .read_initiation(&long, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::Malformed)
    ));
    assert_eq!(p.responder.curve_ops(), 0);
}

#[test]
fn clock_step_back_on_the_initiator_still_connects() {
    let mut p = Pair::new();
    let now = Instant::now();
    p.connect(wall(0), now).unwrap();
    let first = p.resp_store.last(p.initiator_key.public()).unwrap();
    // The clock of the initiator steps back 30 minutes, 2 hours, 30 days.
    let mut prev = first;
    for back in [-1800, -7200, -30 * 24 * 3600] {
        let (init, m1) = p.msg1(wall(back), now);
        assert_eq!(init.clock_warning(), back < -3600);
        let inc = p
            .responder
            .read_initiation(&m1, addr(), now, rw(), &p.resp_store)
            .unwrap();
        let (m2, mut r) = inc.accept(&mut p.resp_store, now, |_| true).unwrap();
        let mut i = init.finish(&m2, now).unwrap();
        assert_eq!(send(&mut i, &mut r, b"x", now), b"x");
        let last = p.resp_store.last(p.initiator_key.public()).unwrap();
        assert_eq!(last, prev.succ());
        prev = last;
    }
}

#[test]
fn initiator_sends_wall_time_when_it_is_newer() {
    let mut p = Pair::new();
    let now = Instant::now();
    p.connect(wall(0), now).unwrap();
    p.connect(wall(60), now).unwrap();
    assert_eq!(p.resp_store.last(p.initiator_key.public()), Some(wall(60)));
    assert_eq!(p.init_store.last(p.responder.public()), Some(wall(60)));
}

#[test]
fn store_error_sends_nothing() {
    struct Broken;
    impl TimestampStore for Broken {
        fn last(&self, _: &[u8; 32]) -> Option<Tai64N> {
            None
        }
        fn store(&mut self, _: &[u8; 32], _: Tai64N) -> io::Result<()> {
            Err(io::Error::other("disk full"))
        }
        fn reset(&mut self, _: &[u8; 32]) -> io::Result<()> {
            Err(io::Error::other("disk full"))
        }
    }
    let p = Pair::new();
    let now = Instant::now();
    let r = Initiator::start(
        &p.initiator_key,
        p.responder.public(),
        &mut Broken,
        wall(0),
        now,
    );
    assert!(matches!(r, Err(HandshakeError::Store(_))));
}

#[test]
fn handshake_timeout() {
    let mut p = Pair::new();
    let t0 = Instant::now();
    let late = t0 + HANDSHAKE_TIMEOUT + Duration::from_millis(1);

    // Initiator: message 2 after the timeout.
    let (init, m1) = p.msg1(wall(0), t0);
    let inc = p
        .responder
        .read_initiation(&m1, addr(), t0, rw(), &p.resp_store)
        .unwrap();
    let (m2, _r) = inc.accept(&mut p.resp_store, t0, |_| true).unwrap();
    assert!(matches!(
        init.finish(&m2, late),
        Err(HandshakeError::Timeout)
    ));

    // Responder: accept after the timeout.
    let (_init, m1) = p.msg1(wall(1), t0);
    let inc = p
        .responder
        .read_initiation(&m1, addr(), t0, rw(), &p.resp_store)
        .unwrap();
    assert!(matches!(
        inc.accept(&mut p.resp_store, late, |_| true),
        Err(HandshakeError::Timeout)
    ));

    // Responder: no confirmation within the timeout.
    let (mut i, mut r) = p.connect(wall(2), t0).unwrap();
    assert!(!r.is_expired(t0 + HANDSHAKE_TIMEOUT));
    assert!(r.is_expired(late));
    let mut wire = [0u8; 32];
    let n = i.write(b"late", &mut wire).unwrap();
    let mut out = [0u8; 32];
    assert!(matches!(
        r.read(&wire[..n], &mut out, late),
        Err(HandshakeError::Timeout)
    ));

    // At exactly the timeout it still works, and a confirmed session never
    // expires.
    let (mut i, mut r) = p.connect(wall(3), t0).unwrap();
    assert_eq!(send(&mut i, &mut r, b"ok", t0 + HANDSHAKE_TIMEOUT), b"ok");
    assert!(!r.is_expired(late + Duration::from_secs(3600)));
}

#[test]
fn rate_limit_per_source_address() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    let a = addr();
    for _ in 0..RATE_BURST {
        assert!(l.allow(a, t0));
    }
    assert!(!l.allow(a, t0));
    assert_eq!(l.refused(), 1);
    // Another address is not affected.
    assert!(l.allow(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 3)), t0));
    // One token comes back after 1 / RATE_PER_SECOND seconds.
    let step = Duration::from_nanos(SOURCE_RATE.cost);
    assert!(!l.allow(a, t0 + step - Duration::from_nanos(1)));
    assert!(l.allow(a, t0 + step));
    assert!(!l.allow(a, t0 + step));
    // After a long pause only the burst is back, not more.
    let later = t0 + Duration::from_secs(3600);
    for _ in 0..RATE_BURST {
        assert!(l.allow(a, later));
    }
    assert!(!l.allow(a, later));
    // A clock that goes back does not panic and gives nothing.
    assert!(!l.allow(a, t0));
}

#[test]
fn rate_limit_ipv6_counts_per_64_and_mapped_ipv4_as_ipv4() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    for i in 0..RATE_BURST {
        let a = Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, i as u16);
        assert!(l.allow(IpAddr::V6(a), t0));
    }
    assert!(!l.allow(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 9, 9, 9, 9)),
        t0
    ));
    assert!(l.allow(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1)),
        t0
    ));

    let v4 = Ipv4Addr::new(192, 0, 2, 1);
    for _ in 0..RATE_BURST {
        assert!(l.allow(IpAddr::V6(v4.to_ipv6_mapped()), t0));
    }
    assert!(!l.allow(IpAddr::V4(v4), t0));
}

/// Fills the general table with one /64 per entry from one IPv6 /48, as
/// one attacker can.
fn fill_from_one_48(l: &mut RateLimiter, now: Instant) {
    for i in 0..RATE_MAX_SOURCES as u64 {
        let a = Ipv6Addr::from((0x2001_0db8_0007_0000u128 + i as u128) << 64);
        assert!(l.allow(IpAddr::V6(a), now));
    }
    assert_eq!(l.tracked(), RATE_MAX_SOURCES);
}

#[test]
fn full_table_never_locks_out_a_new_source() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    // The table is full of buckets that are not idle.
    fill_from_one_48(&mut l, t0);
    // Every new address still gets its own bucket at once, also after
    // many new addresses (as an attacker that keeps cycling would send).
    for i in 0..1000u32 {
        assert!(l.allow(IpAddr::V4(Ipv4Addr::from(0xc000_0000 + i)), t0));
    }
    assert_eq!(l.tracked(), RATE_MAX_SOURCES);
    let new = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    for _ in 0..RATE_BURST {
        assert!(l.allow(new, t0));
    }
    // The new source is limited like any other.
    assert!(!l.allow(new, t0));
    // Once the buckets are idle, a sweep removes them.
    let later = t0 + Duration::from_secs(10);
    assert!(l.allow(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)), later));
    assert!(l.tracked() <= 2);
}

#[test]
fn confirmed_source_is_not_locked_out_by_a_full_table() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    let member = addr();
    assert_eq!(l.admit(member, t0), Some(Admission::General));
    l.confirmed(member, &[1; 32], t0);
    fill_from_one_48(&mut l, t0);
    for i in 0..RATE_BURST as u32 {
        l.allow(IpAddr::V4(Ipv4Addr::from(0xc000_0200 + i)), t0);
    }
    // The member still has its own bucket (one token used before).
    for _ in 1..RATE_BURST {
        assert_eq!(l.admit(member, t0), Some(Admission::Exempt));
    }
    // It is still limited per source.
    assert_eq!(l.admit(member, t0), None);
}

#[test]
fn confirmation_does_not_refill_and_expires() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    let a = addr();
    for _ in 0..RATE_BURST {
        assert!(l.allow(a, t0));
    }
    assert!(!l.is_confirmed(a, t0));
    l.confirmed(a, &[1; 32], t0);
    assert_eq!(l.tracked(), 0);
    assert_eq!(l.tracked_confirmed(), 1);
    assert_eq!(l.admit(a, t0), None);
    // Within the time to live it is exempt; the query takes no token.
    let t1 = t0 + RATE_CONFIRMED_TTL;
    assert!(l.is_confirmed(a, t1));
    assert!(!l.is_confirmed(a, t1 + Duration::from_secs(1)));
    assert!(!l.is_confirmed(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), t1));
    assert_eq!(l.admit(a, t1), Some(Admission::Exempt));
    // After it, the source is general again.
    let t2 = t1 + Duration::from_secs(1);
    assert_eq!(l.admit(a, t2), Some(Admission::General));
    assert_eq!(l.tracked_confirmed(), 0);
}

#[test]
fn confirmed_table_is_bounded_and_drops_the_oldest() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    for i in 0..RATE_MAX_CONFIRMED as u32 {
        // One member key per address, so the per-key limit does not act.
        let mut member = [0u8; 32];
        member[..4].copy_from_slice(&i.to_be_bytes());
        l.confirmed(
            IpAddr::V4(Ipv4Addr::from(i)),
            &member,
            t0 + Duration::from_millis(u64::from(i)),
        );
    }
    let last = t0 + Duration::from_secs(3600);
    l.confirmed(IpAddr::V4(Ipv4Addr::from(u32::MAX)), &[0xff; 32], last);
    assert_eq!(l.tracked_confirmed(), RATE_MAX_CONFIRMED);
    // The oldest (address 0) is gone, the next one is still there.
    assert_eq!(
        l.admit(IpAddr::V4(Ipv4Addr::from(0)), last),
        Some(Admission::General)
    );
    assert_eq!(
        l.admit(IpAddr::V4(Ipv4Addr::from(1)), last),
        Some(Admission::Exempt)
    );
}

/// An IPv4 source in its own /24.
fn own_prefix(i: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8)))
}

#[test]
fn global_budget_refills() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    for i in 0..GLOBAL_WORK_BURST as u32 {
        assert!(l.take_work(own_prefix(i), Admission::General, t0));
    }
    let src = own_prefix(GLOBAL_WORK_BURST as u32);
    assert!(!l.take_work(src, Admission::General, t0));
    assert_eq!(l.busy(), 1);
    assert!(l.take_work(
        src,
        Admission::General,
        t0 + Duration::from_nanos(GLOBAL_RATE.cost)
    ));
}

#[test]
fn one_prefix_gets_only_its_share_of_the_work() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    // Many sources of one /24 (or one /48) share one work bucket.
    for i in 0..PREFIX_WORK_BURST as u32 {
        assert!(l.take_work(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, i as u8)),
            Admission::General,
            t0
        ));
    }
    assert!(!l.take_work(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 250)),
        Admission::General,
        t0
    ));
    let v6 = |a: u16, b: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 7, a, b, 0, 0, 1));
    for i in 0..PREFIX_WORK_BURST as u16 {
        assert!(l.take_work(v6(i, i), Admission::General, t0));
    }
    assert!(!l.take_work(v6(0xffff, 1), Admission::General, t0));
    // Another prefix is not affected.
    assert!(l.take_work(
        IpAddr::V4(Ipv4Addr::new(203, 0, 114, 1)),
        Admission::General,
        t0
    ));
    // The share comes back at PREFIX_WORK_PER_SECOND.
    let step = Duration::from_nanos(PREFIX_RATE.cost);
    assert!(l.take_work(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        Admission::General,
        t0 + step
    ));
}

#[test]
fn exempt_budget_is_limited_and_falls_back_to_the_general_one() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    let shared = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    for _ in 0..EXEMPT_WORK_BURST {
        assert!(l.take_work(shared, Admission::Exempt, t0));
    }
    // Then the prefix and global budgets, like any other source.
    for _ in 0..PREFIX_WORK_BURST {
        assert!(l.take_work(shared, Admission::Exempt, t0));
    }
    assert!(!l.take_work(shared, Admission::Exempt, t0));
    assert_eq!(l.busy(), 1);
    assert!(l.take_work(
        shared,
        Admission::Exempt,
        t0 + Duration::from_nanos(EXEMPT_RATE.cost)
    ));
}

#[test]
fn confirmed_entries_per_member_key_are_capped() {
    let mut l = RateLimiter::default();
    let t0 = Instant::now();
    let bad = [7u8; 32];
    let good = [8u8; 32];
    l.confirmed(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)), &good, t0);
    for i in 0..20u8 {
        l.confirmed(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)),
            &bad,
            t0 + Duration::from_secs(u64::from(i) + 1),
        );
    }
    // The bad key keeps only its newest RATE_CONFIRMED_PER_KEY entries.
    assert_eq!(l.tracked_confirmed(), RATE_CONFIRMED_PER_KEY + 1);
    let now = t0 + Duration::from_secs(30);
    assert_eq!(
        l.admit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), now),
        Some(Admission::General)
    );
    assert_eq!(
        l.admit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 19)), now),
        Some(Admission::Exempt)
    );
    // The other key's entry was never removed.
    assert_eq!(
        l.admit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)), now),
        Some(Admission::Exempt)
    );
}

#[test]
fn replayed_message1_from_many_sources_hits_the_global_budget() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_init, m1) = p.msg1(wall(0), now);
    for i in 0..GLOBAL_WORK_BURST as u32 {
        p.responder
            .read_initiation(&m1, own_prefix(i), now, rw(), &p.resp_store)
            .unwrap();
    }
    let ops = p.responder.curve_ops();
    let src = own_prefix(GLOBAL_WORK_BURST as u32);
    assert!(matches!(
        p.responder
            .read_initiation(&m1, src, now, rw(), &p.resp_store),
        Err(HandshakeError::Busy)
    ));
    assert_eq!(p.responder.curve_ops(), ops);
    assert_eq!(p.responder.busy_refused(), 1);
    // A wrong mac1 is refused before the budget is asked.
    let mut bad = m1;
    bad[MSG1_LEN - 1] ^= 1;
    assert!(matches!(
        p.responder
            .read_initiation(&bad, src, now, rw(), &p.resp_store),
        Err(HandshakeError::BadMac1)
    ));
    // A source with a confirmed session uses the exempt budget.
    let me = *p.initiator_key.public();
    p.responder.confirmed(addr(), &me, now);
    let (mut i, mut r) = p.connect(wall(1), now).unwrap();
    assert_eq!(send(&mut i, &mut r, b"in", now), b"in");
}

#[test]
fn initiator_clock_five_days_fast_then_fixed() {
    let mut p = Pair::new();
    let now = Instant::now();
    let five_days = 5 * 24 * 3600;
    // The initiator clock is 5 days fast: the responder (correct clock)
    // refuses and stores nothing. The initiator has stored its value.
    let (init, m1) = p.msg1(wall(five_days), now);
    assert!(!init.clock_warning());
    assert!(matches!(
        p.responder
            .read_initiation(&m1, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::ClockAhead(k)) if k == *p.initiator_key.public()
    ));
    assert_eq!(p.resp_store.last(p.initiator_key.public()), None);
    // NTP fixes the clock. The initiator still sends last + 1, warns, and
    // the responder still refuses while that is more than 1 h ahead.
    let (init, m1) = p.msg1(wall(0), now);
    assert!(init.clock_warning());
    assert!(matches!(
        p.responder
            .read_initiation(&m1, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::ClockAhead(k)) if k == *p.initiator_key.public()
    ));
    // A reset of the initiator's stored value fixes it at once.
    let rs = *p.responder.public();
    p.init_store.reset(&rs).unwrap();
    let (init, m1) = p.msg1(wall(0), now);
    assert!(!init.clock_warning());
    let inc = p
        .responder
        .read_initiation(&m1, addr(), now, rw(), &p.resp_store)
        .unwrap();
    let (m2, mut r) = inc.accept(&mut p.resp_store, now, |_| true).unwrap();
    let mut i = init.finish(&m2, now).unwrap();
    assert_eq!(send(&mut i, &mut r, b"ok", now), b"ok");
}

#[test]
fn initiator_store_slightly_ahead_still_connects() {
    let mut p = Pair::new();
    let now = Instant::now();
    // Sent while the clock was 30 minutes fast, then corrected: within
    // MAX_FUTURE_SKEW the initiator sends last + 1 and connects.
    p.connect(wall(1800), now).unwrap();
    p.connect(wall(0), now).unwrap();
}

#[test]
fn timestamp_far_ahead_is_refused_and_not_stored() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_init, m1) = p.msg1(wall(3601), now);
    assert!(matches!(
        p.responder
            .read_initiation(&m1, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::ClockAhead(k)) if k == *p.initiator_key.public()
    ));
    assert_eq!(p.resp_store.last(p.initiator_key.public()), None);
    // Exactly MAX_FUTURE_SKEW ahead is still accepted.
    let mut p = Pair::new();
    p.connect(wall(MAX_FUTURE_SKEW.as_secs() as i64), now)
        .unwrap();
}

#[test]
fn non_member_is_refused_and_nothing_is_stored() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_init, m1) = p.msg1(wall(0), now);
    let me = *p.initiator_key.public();
    let inc = p
        .responder
        .read_initiation(&m1, addr(), now, rw(), &p.resp_store)
        .unwrap();
    let mut asked = None;
    let r = inc.accept(&mut p.resp_store, now, |k| {
        asked = Some(*k);
        false
    });
    assert!(matches!(r, Err(HandshakeError::NotMember)));
    assert_eq!(asked, Some(me));
    assert_eq!(p.resp_store.last(&me), None);
    // The same message 1 is accepted once the key is a member.
    let inc = p
        .responder
        .read_initiation(&m1, addr(), now, rw(), &p.resp_store)
        .unwrap();
    inc.accept(&mut p.resp_store, now, |k| *k == me).unwrap();
}

#[test]
fn low_order_points_are_listed_and_give_a_zero_dh() {
    let secret = [0x5au8; 32];
    for p in LOW_ORDER {
        // Each listed point really is of low order: X25519 gives zero.
        let zero = MontgomeryPoint(p).mul_clamped(secret).to_bytes();
        assert_eq!(zero, [0u8; 32], "{}", hex(&p));
        assert!(is_low_order(&p));
        let mut high = p;
        high[31] |= 0x80;
        assert!(is_low_order(&high));
    }
    assert!(!is_low_order(key(1).public()));
    assert!(!is_low_order(&[9u8; 32]));

    // Our X25519 refuses a zero result.
    let ops = Arc::new(AtomicU64::new(0));
    let mut dh = CountingDh {
        privkey: Zeroizing::new([0; 32]),
        pubkey: [0; 32],
        ops,
    };
    dh.set(&secret);
    let mut out = [0u8; 32];
    for p in LOW_ORDER {
        assert!(dh.dh(&p, &mut out).is_err());
    }
    assert!(dh.dh(&[1u8; 31], &mut out).is_err());
}

#[test]
fn own_x25519_matches_snow() {
    let ops = Arc::new(AtomicU64::new(0));
    let mut ours = CountingDh {
        privkey: Zeroizing::new([0; 32]),
        pubkey: [0; 32],
        ops: Arc::clone(&ops),
    };
    let mut theirs = DefaultResolver.resolve_dh(&DHChoice::Curve25519).unwrap();
    ours.set(&[7u8; 32]);
    theirs.set(&[7u8; 32]);
    assert_eq!(ours.pubkey(), theirs.pubkey());
    let peer = *key(9).public();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    ours.dh(&peer, &mut a).unwrap();
    theirs.dh(&peer, &mut b).unwrap();
    assert_eq!(a, b);
    assert_eq!(ops.load(Ordering::Relaxed), 2);
    assert_eq!(
        StaticKey::new(Secret::from_bytes([7u8; 32]))
            .unwrap()
            .public()[..],
        *theirs.pubkey()
    );
}

#[test]
fn low_order_ephemeral_in_message1_is_refused() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_init, mut m1) = p.msg1(wall(0), now);
    // Put a low-order point as `e` and make mac1 valid again.
    m1[HEADER_LEN..HEADER_LEN + 32].copy_from_slice(&LOW_ORDER[2]);
    let mac = compute_mac1(&mac1_key(p.responder.public()), &m1[..MSG1_LEN - MAC1_LEN]).unwrap();
    m1[MSG1_LEN - MAC1_LEN..].copy_from_slice(&mac);
    assert!(matches!(
        p.responder
            .read_initiation(&m1, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::Decrypt)
    ));
}

#[test]
fn responder_can_be_shared_between_threads() {
    fn sync<T: Sync + Send>() {}
    sync::<Responder>();
}

#[test]
fn responder_refuses_handshakes_over_the_rate_limit_before_parsing() {
    let mut p = Pair::new();
    let now = Instant::now();
    let junk = [0u8; MSG1_LEN];
    for _ in 0..RATE_BURST {
        assert!(matches!(
            p.responder
                .read_initiation(&junk, addr(), now, rw(), &p.resp_store),
            Err(HandshakeError::Malformed)
        ));
    }
    let (_init, m1) = p.msg1(wall(0), now);
    assert!(matches!(
        p.responder
            .read_initiation(&m1, addr(), now, rw(), &p.resp_store),
        Err(HandshakeError::RateLimited)
    ));
    assert_eq!(p.responder.rate_refused(), 1);
    assert_eq!(p.responder.curve_ops(), 0);
}

#[test]
fn bad_message2_is_refused() {
    let mut p = Pair::new();
    let now = Instant::now();
    let mut m2_good = None;
    for (i, flip) in [0usize, 1, 2, 3, HEADER_LEN, MSG2_LEN - 1]
        .into_iter()
        .enumerate()
    {
        let (init, m1) = p.msg1(wall(i as i64), now);
        let inc = p
            .responder
            .read_initiation(&m1, addr(), now, rw(), &p.resp_store)
            .unwrap();
        let (mut m2, _) = inc.accept(&mut p.resp_store, now, |_| true).unwrap();
        m2_good.get_or_insert(m2);
        m2[flip] ^= 1;
        let e = init.finish(&m2, now).unwrap_err();
        if flip < HEADER_LEN {
            assert!(matches!(e, HandshakeError::Malformed), "{flip}: {e}");
        } else {
            assert!(matches!(e, HandshakeError::Decrypt), "{flip}: {e}");
        }
    }
    let (init, _m1) = p.msg1(wall(99), now);
    assert!(matches!(
        init.finish(&m2_good.unwrap()[..MSG2_LEN - 1], now),
        Err(HandshakeError::Malformed)
    ));
}

#[test]
fn tai64n_order_bytes_and_limits() {
    let a = wall(0);
    assert_eq!(a.nanos & !NANOS_WHITEN_MASK, 0);
    assert!(wall(1) > a);
    assert!(a.succ() > a);
    assert_eq!(Tai64N::from_bytes(&a.to_bytes()).unwrap(), a);
    // Byte order is time order.
    assert!(a.to_bytes() < a.succ().to_bytes());

    let end_of_second = Tai64N {
        secs: 5,
        nanos: NANOS_PER_SEC - 1,
    };
    assert_eq!(end_of_second.succ(), Tai64N { secs: 6, nanos: 0 });
    let max = Tai64N {
        secs: TAI64_MAX_SECS,
        nanos: NANOS_PER_SEC - 1,
    };
    assert_eq!(max.succ(), max);

    let mut b = a.to_bytes();
    b[8..].copy_from_slice(&NANOS_PER_SEC.to_be_bytes());
    assert!(Tai64N::from_bytes(&b).is_err());
    let mut b = a.to_bytes();
    b[0] = 0x80;
    assert!(Tai64N::from_bytes(&b).is_err());
    assert!(Tai64N::from_bytes(&a.to_bytes()[..11]).is_err());
    assert!(Tai64N::from_bytes(&[0u8; 13]).is_err());
    // Before 1970 counts as 1970.
    assert_eq!(
        Tai64N::from_system_time(UNIX_EPOCH - Duration::from_secs(5)),
        Tai64N {
            secs: TAI64_BASE,
            nanos: 0
        }
    );
}

#[cfg(not(feature = "test-clock"))]
#[test]
fn tai64n_now_is_the_wall_clock() {
    let a = Tai64N::from_system_time(SystemTime::now());
    let n = Tai64N::now();
    assert!(n >= a && n.secs - a.secs < 5);
}

#[test]
fn versioned_types() {
    assert_eq!(InitiationV1::VERSION, 1);
    assert_eq!(ResponseV1::VERSION, 1);
    assert_eq!(InitiationV1::TYPE, "sockowl/transport/initiation");
    assert_eq!(ResponseV1::TYPE, "sockowl/transport/response");
}

/// A small deterministic PRNG (xorshift64*), so the no-panic test needs no
/// extra dependency.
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

#[test]
fn random_and_damaged_message1_never_panics_and_never_passes() {
    let mut p = Pair::new();
    let now = Instant::now();
    let (_init, m1) = p.msg1(wall(0), now);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    // Each read uses a new source address, so the rate limit does not hide
    // the parser.
    let mut src = 0u32;
    let mut next_src = || {
        src += 1;
        // One /24 per source, so the prefix budget does not hide the code.
        IpAddr::V4(Ipv4Addr::from(src << 8))
    };

    for _ in 0..2000 {
        let len = rng.below(2 * MSG1_LEN + 1);
        let mut buf: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if rng.below(2) == 0 && len >= HEADER_LEN {
            buf[..HEADER_LEN].copy_from_slice(&header(TYPE_INITIATION));
        }
        let _ = Initiation::parse(&buf);
        assert!(
            p.responder
                .read_initiation(&buf, next_src(), now, rw(), &p.resp_store)
                .is_err()
        );
    }

    // Every truncation of a valid message 1 is refused.
    for len in 0..MSG1_LEN {
        assert!(
            p.responder
                .read_initiation(&m1[..len], next_src(), now, rw(), &p.resp_store)
                .is_err()
        );
    }

    // Every single bit flip of a valid message 1 is refused.
    for i in 0..MSG1_LEN * 8 {
        let mut bad = m1;
        bad[i / 8] ^= 1 << (i % 8);
        assert!(
            p.responder
                .read_initiation(&bad, next_src(), now, rw(), &p.resp_store)
                .is_err()
        );
    }

    // A correct mac1 over random Noise bytes reaches the Noise code and is
    // refused there.
    let mk = mac1_key(p.responder.public());
    for _ in 0..200 {
        let mut msg = [0u8; MSG1_LEN];
        msg[..HEADER_LEN].copy_from_slice(&header(TYPE_INITIATION));
        for b in &mut msg[HEADER_LEN..MSG1_LEN - MAC1_LEN] {
            *b = rng.next() as u8;
        }
        let mac = compute_mac1(&mk, &msg[..MSG1_LEN - MAC1_LEN]).unwrap();
        msg[MSG1_LEN - MAC1_LEN..].copy_from_slice(&mac);
        assert!(matches!(
            p.responder
                .read_initiation(&msg, next_src(), now, rw(), &p.resp_store),
            Err(HandshakeError::Decrypt)
        ));
    }
}

// Golden bytes of format v1 with fixed static keys, fixed ephemeral keys and
// a fixed timestamp.

const GOLDEN_E_INIT: [u8; 32] = [0x31; 32];
const GOLDEN_E_RESP: [u8; 32] = [0x32; 32];

fn golden_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/sockowl/transport/handshake/v1.hex")
}

fn golden_messages() -> (Vec<u8>, Vec<u8>) {
    let init_key = key(1);
    let resp = key(2);
    let rs = *resp.public();
    let responder = Responder::new(resp);
    let now = Instant::now();
    let mut store = MemoryTimestampStore::default();
    let guard = FixedE::set(GOLDEN_E_INIT);
    let (init, m1) = Initiator::start(
        &init_key,
        &rs,
        &mut MemoryTimestampStore::default(),
        wall(0),
        now,
    )
    .unwrap();
    drop(guard);
    let guard = FixedE::set(GOLDEN_E_RESP);
    let inc = responder.read_initiation(&m1, addr(), now, rw(), &store);
    drop(guard);
    assert_eq!(FIXED_E.with(|c| c.get()), None);
    let (m2, _r) = inc.unwrap().accept(&mut store, now, |_| true).unwrap();
    init.finish(&m2, now).unwrap();
    (m1.to_vec(), m2.to_vec())
}

#[test]
fn golden_handshake_v1() {
    let (m1, m2) = golden_messages();
    let text = format!("msg1 {}\nmsg2 {}\n", hex(&m1), hex(&m2));
    let path = golden_path();
    let may_write = std::env::var_os("UPDATE_GOLDEN").is_some_and(|v| v == "1")
        && std::env::var_os("CI").is_none();
    if !path.exists() && may_write {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
    }
    let stored = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e} (run with UPDATE_GOLDEN=1 to create it)",
            path.display()
        )
    });
    assert_eq!(
        stored, text,
        "handshake format v1 changed: make a new version"
    );

    // The stored bytes still decode with the same keys.
    let mut lines = stored.lines();
    let m1 = unhex(lines.next().unwrap().strip_prefix("msg1 ").unwrap()).unwrap();
    let responder = Responder::new(key(2));
    let inc = responder
        .read_initiation(
            &m1,
            addr(),
            Instant::now(),
            rw(),
            &MemoryTimestampStore::default(),
        )
        .unwrap();
    assert_eq!(inc.peer(), key(1).public());
    assert_eq!(inc.timestamp(), wall(0));
    assert_eq!(m1.len(), MSG1_LEN);
    let m2 = unhex(lines.next().unwrap().strip_prefix("msg2 ").unwrap()).unwrap();
    assert_eq!(m2.len(), MSG2_LEN);
}

/// Measures X25519 and the responder handshake on this machine. Run with
/// `cargo test --release -p sockowl-transport -- --ignored --nocapture
/// bench_`; the numbers size `GLOBAL_WORK_*`.
#[test]
#[ignore]
fn bench_x25519_and_responder_handshake() {
    let n = 2000u32;
    let peer = MontgomeryPoint(*key(9).public());
    let t = Instant::now();
    let mut acc = 0u8;
    for i in 0..n {
        let mut s = [0x42u8; 32];
        s[0] = i as u8;
        acc ^= peer.mul_clamped(s).to_bytes()[0];
    }
    let dt = t.elapsed();
    println!(
        "x25519: {:.0} ops/s ({:?} each) [{acc}]",
        f64::from(n) / dt.as_secs_f64(),
        dt / n
    );

    let mut p = Pair::new();
    let now = Instant::now();
    let msgs: Vec<_> = (0..n).map(|i| p.msg1(wall(i64::from(i)), now).1).collect();
    let t = Instant::now();
    for (i, m1) in msgs.iter().enumerate() {
        // A /24 of its own and a clock that moves 2 ms per handshake, so
        // the budgets never refuse and only the curve work is measured.
        let src = own_prefix(i as u32);
        let at = now + Duration::from_millis(2 * i as u64);
        let inc = p
            .responder
            .read_initiation(m1, src, at, wall(0), &p.resp_store)
            .unwrap();
        inc.accept(&mut p.resp_store, at, |_| true).unwrap();
    }
    let dt = t.elapsed();
    println!(
        "responder handshake (read + accept): {:.0} /s ({:?} each)",
        f64::from(n) / dt.as_secs_f64(),
        dt / n
    );
}
