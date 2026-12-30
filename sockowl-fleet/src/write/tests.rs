use super::*;
use crate::chain::tests::{chain3, change, id, version};
use crate::chain::{Diff, MemberAddedV1};
use crate::manifest::tests::{ed, edk, empty, xk};
use crate::sign::tests::fixed_file;
use sockowl_proto::local::Match;

const NOW: u64 = 1_798_329_700_000;

/// The request and controller key of the test controller `laptop-j`.
fn rk() -> SecretKey {
    ed(KeyKind::Request, 0x02)
}

fn ck() -> SecretKey {
    ed(KeyKind::Controller, 0x03)
}

/// A chain of four versions: the golden three (web1 suspended), and a
/// `view` user `phone-v` with a request key.
fn chain() -> Chain {
    let (mut c, _) = chain3();
    let mut v = empty("phone-v", MemberKind::User, Role::View, xk(0x30));
    v.request_key = Some(edk(KeyKind::Request, 0x31));
    let ch = change(
        &c,
        9,
        &["phone-v"],
        vec![Diff::MemberAdded(MemberAddedV1 { member: v })],
    );
    c.apply(&version(&c, &ch).unwrap()).unwrap();
    c
}

/// A synthetic narrowing write for `db1` on the head of `c`.
fn write(c: &Chain, nonce: u8) -> WriteV1 {
    WriteV1 {
        ctx: Context::Write,
        fleet: c.state().fleet(),
        host: id("db1"),
        base_rev: Some(7),
        head: c.head(),
        issued_at: NOW,
        nonce: Nonce([nonce; 16]),
        expiry: NOW + MAX_LIFETIME_MS,
        request: WriteRequestV1::AddRules {
            action: Action::Deny,
            rules: vec![(
                Match {
                    net: None,
                    proto: None,
                    ports: None,
                    exe: Some("/usr/bin/curl".into()),
                    dir: None,
                },
                "".into(),
            )],
            time: RuleTime::Always,
            place: Place::Top,
        },
    }
}

fn signed(w: WriteV1, controller: bool) -> Vec<u8> {
    let c = ck();
    sign(id("laptop-j"), w, &rk(), controller.then_some(&c)).unwrap()
}

fn yes(_: u64) -> bool {
    true
}

fn host_check<'a>(
    c: &'a Chain,
    host: &'a ActorId,
    beacon: &'a dyn Fn(u64) -> bool,
) -> HostCheck<'a> {
    HostCheck {
        chain: c,
        host,
        floor_ms: NOW - 1000,
        now_ms: NOW,
        max_ahead_ms: MAX_AHEAD_MS,
        beacon,
    }
}

/// The default of `Timing::max_ahead`.
const MAX_AHEAD_MS: u64 = 60_000;

fn run(c: &Chain, bytes: &[u8]) -> Result<Verified, WriteError> {
    let host = id("db1");
    check(&host_check(c, &host, &yes), &mut Nonces::default(), bytes)
}

#[test]
fn a_good_write_passes_with_and_without_the_controller_key() {
    let c = chain();
    let v = run(&c, &signed(write(&c, 1), false)).unwrap();
    assert_eq!((v.by.as_str(), v.controller), ("laptop-j", false));
    assert_eq!(v.write, write(&c, 1));
    assert_eq!(v.request_key, rk().public().to_bytes());
    assert!(run(&c, &signed(write(&c, 1), true)).unwrap().controller);
}

/// The signed map and the signed write are fixed: a change of either
/// breaks every signed write in the field.
#[test]
fn golden_signed_write() {
    let c = chain();
    let mut w = write(&c, 0xab);
    w.fleet = Hash([0x11; 32]);
    w.head = Hash([0x22; 32]);
    let bytes = signed(w, true);
    fixed_file(
        "sockowl/write/signed/v1.cborhex",
        format!("{}\n", cbor::hex(&bytes)).as_bytes(),
    );
    let s: SignedWriteV1 = cbor::from_slice(&bytes).unwrap();
    fixed_file(
        "sockowl/write/v1.cborhex",
        format!("{}\n", cbor::hex(&s.write.0)).as_bytes(),
    );
    assert_eq!(cbor::to_vec(&s).unwrap(), bytes);
}

#[test]
fn every_write_request_round_trips_in_cbor() {
    use sockowl_proto::local::FlowKey;
    let ip: std::net::IpAddr = "2001:db8::1".parse().unwrap();
    let all = [
        WriteRequestV1::ToggleBlock(BlockTarget::Net(ip, 64)),
        WriteRequestV1::RemoveRule {
            id: u32::MAX,
            hash: Hash([1; 32]),
        },
        WriteRequestV1::SetRuleTimer {
            id: 1,
            hash: Hash([2; 32]),
            secs: Some(u64::MAX),
        },
        WriteRequestV1::BlockHost {
            pattern: "*.example.com".into(),
            comment: "c".into(),
        },
        WriteRequestV1::RemoveHost {
            id: 3,
            name: "ads.example.com".into(),
        },
        WriteRequestV1::ReloadBlocklists,
        WriteRequestV1::Answer {
            question: AskId {
                boot: u64::MAX,
                n: 1,
            },
            exe: "/usr/b\u{456}n/curl".into(),
            dest: DestId {
                remote: "192.0.2.1".parse().unwrap(),
                port: 443,
                proto: 6,
            },
            scope: Scope::Destination,
            answer: Answer::Rule {
                allow: false,
                time: RuleTime::Hour,
            },
        },
        WriteRequestV1::StartCapture {
            target: Target::Connection {
                key: FlowKey {
                    local_addr: [1; 16],
                    remote_addr: [2; 16],
                    ifindex: 3,
                    local_port: 4,
                    remote_port: 5,
                    proto: 6,
                    family: 6,
                    _pad: [0, 0],
                },
                label: "x".into(),
            },
            replace: None,
        },
        WriteRequestV1::StopCapture { id: 9 },
        WriteRequestV1::ScanDevices,
        WriteRequestV1::WakeDevice([0xff; 6]),
        WriteRequestV1::CheckPorts([1; 6]),
        WriteRequestV1::SetLimit {
            exe: "/usr/bin/curl".into(),
            up_bps: Some(1_000_000),
            down_bps: None,
        },
        WriteRequestV1::AddRules {
            action: Action::Allow,
            rules: Vec::new(),
            time: RuleTime::Session,
            place: Place::Bottom,
        },
        WriteRequestV1::ReplaceRules {
            rules: sockowl_proto::ledger::RuleSetV2 {
                hosts: vec![sockowl_proto::ledger::LedgerHostV1 {
                    pattern: "*.ads.example".into(),
                    comment: "".into(),
                }],
                ..Default::default()
            },
        },
        WriteRequestV1::AcceptBaseline {
            rev: RevisionV1 {
                counter: u64::MAX,
                hash: Hash([3; 32]),
            },
        },
    ];
    for r in all {
        let c = chain();
        let mut w = write(&c, 1);
        w.request = r;
        let bytes = signed(w.clone(), true);
        assert_eq!(run(&c, &bytes).unwrap().write, w);
    }
}

#[test]
fn unsigned_or_wrongly_signed_writes_are_refused() {
    let c = chain();
    let w = write(&c, 1);
    // Signed by another request key.
    let other = ed(KeyKind::Request, 0x55);
    let bytes = sign(id("laptop-j"), w.clone(), &other, None).unwrap();
    assert_eq!(
        run(&c, &bytes),
        Err(WriteError::Signature(SignError::BadSignature))
    );
    // No signature, or a changed byte of the map.
    let mut s: SignedWriteV1 = cbor::from_slice(&signed(w.clone(), false)).unwrap();
    let good = s.clone();
    s.sig = Bytes(Vec::new());
    assert_eq!(
        run(&c, &cbor::to_vec(&s).unwrap()),
        Err(WriteError::Signature(SignError::BadSignature))
    );
    let mut s = good.clone();
    let mut w2 = w.clone();
    w2.base_rev = Some(8);
    s.write = Bytes(cbor::to_vec(&w2).unwrap());
    assert_eq!(
        run(&c, &cbor::to_vec(&s).unwrap()),
        Err(WriteError::Signature(SignError::BadSignature))
    );
    // A controller signature that does not check is refused, not ignored.
    let mut s = good.clone();
    s.controller_sig = Some(Bytes(vec![0; 64]));
    assert_eq!(
        run(&c, &cbor::to_vec(&s).unwrap()),
        Err(WriteError::Signature(SignError::BadSignature))
    );
    // The request key in place of the controller key.
    let mut s = good.clone();
    s.controller_sig = s.sig.clone().into();
    assert_eq!(
        run(&c, &cbor::to_vec(&s).unwrap()),
        Err(WriteError::Signature(SignError::BadSignature))
    );
    // Another context: a beacon signed by the same key is no write.
    let mut s = good;
    s.write = Bytes(b"junk".to_vec());
    assert!(matches!(
        run(&c, &cbor::to_vec(&s).unwrap()),
        Err(WriteError::Signature(_))
    ));
    // Junk and too large bytes.
    assert!(matches!(run(&c, b"\x00"), Err(WriteError::Cbor(_))));
    assert_eq!(
        run(&c, &vec![0; MAX_WRITE_BYTES + 1]),
        Err(WriteError::TooLarge)
    );
    // The wrong key kind for signing.
    assert_eq!(
        sign(id("laptop-j"), w, &ck(), None),
        Err(SignError::WrongKeyType)
    );
}

#[test]
fn only_an_active_controller_may_write() {
    let c = chain();
    // A view user with a request key.
    let v = ed(KeyKind::Request, 0x31);
    let bytes = sign(id("phone-v"), write(&c, 1), &v, None).unwrap();
    assert_eq!(run(&c, &bytes), Err(WriteError::NotController));
    // A host has no request key; an unknown name is no member.
    let bytes = sign(id("db1"), write(&c, 1), &rk(), None).unwrap();
    assert_eq!(run(&c, &bytes), Err(WriteError::UnknownSigner));
    let bytes = sign(id("nobody"), write(&c, 1), &rk(), None).unwrap();
    assert_eq!(run(&c, &bytes), Err(WriteError::UnknownSigner));
}

/// Code review CR-1: a signer that fails check 1 or 2 at the host's head,
/// with a write that names a head the host does not have, may be new in
/// that head: `SignerAtUnknownHead` (the host fetches it), before check 5
/// so the nonce stays unused. At a known head the refusal is as before.
#[test]
fn a_signer_unknown_at_the_hosts_head_with_a_newer_head_asks_for_it() {
    let c = chain();
    let host = id("db1");
    let mut nonces = Nonces::default();
    let newer = |by: &str, key: &SecretKey| {
        let mut w = write(&c, 1);
        w.head = Hash([9; 32]);
        sign(id(by), w, key, None).unwrap()
    };
    let v = ed(KeyKind::Request, 0x31);
    for bytes in [newer("nobody", &rk()), newer("laptop-j", &ed(KeyKind::Request, 0x55)), newer("phone-v", &v)] {
        assert_eq!(check(&host_check(&c, &host, &yes), &mut nonces, &bytes), Err(WriteError::SignerAtUnknownHead));
    }
    // The nonce was not used: the same write with a known signer passes.
    let mut w = write(&c, 1);
    w.head = c.head();
    assert!(check(&host_check(&c, &host, &yes), &mut nonces, &signed(w, false)).is_ok());
    // An older head of this chain: the usual refusal.
    let mut w = write(&c, 2);
    w.head = c.hash_at(0).unwrap();
    let bytes = sign(id("nobody"), w, &rk(), None).unwrap();
    assert_eq!(run(&c, &bytes), Err(WriteError::UnknownSigner));
}

#[test]
fn capture_needs_the_capture_right() {
    let c = chain();
    let capture = |c: &Chain| {
        let mut w = write(c, 1);
        w.request = WriteRequestV1::StartCapture {
            target: Target::Interface {
                index: 1,
                name: "eth0".into(),
            },
            replace: None,
        };
        signed(w, true)
    };
    assert!(run(&c, &capture(&c)).is_ok());
    // The same controller without the right, in a genesis of its own (a
    // controller entry is not changed by member-changed).
    let mut members = crate::manifest::tests::members();
    for m in &mut members {
        m.capture = false;
    }
    let g =
        crate::manifest::Genesis::sign(NOW - 10_000, edk(KeyKind::Recovery, 0x0a), members, &ck())
            .unwrap();
    let c = Chain::new(g).unwrap();
    assert_eq!(run(&c, &capture(&c)), Err(WriteError::NoCaptureRight));
    let mut w = write(&c, 3);
    w.request = WriteRequestV1::StopCapture { id: 4 };
    assert_eq!(
        run(&c, &signed(w, false)),
        Err(WriteError::NoCaptureRight),
        "stop needs it too"
    );
    // Other writes still pass.
    assert!(run(&c, &signed(write(&c, 2), false)).is_ok());
}

#[test]
fn host_times_nonce_head_and_beacon_in_order() {
    let c = chain();
    let ok = |f: &dyn Fn(&mut WriteV1)| {
        let mut w = write(&c, 1);
        f(&mut w);
        run(&c, &signed(w, false))
    };
    assert_eq!(ok(&|w| w.host = id("web1")), Err(WriteError::WrongHost));
    assert!(
        matches!(ok(&|w| w.issued_at = NOW - 1001), Err(WriteError::Time(t)) if t.contains("start"))
    );
    assert!(
        matches!(ok(&|w| { w.issued_at = NOW + MAX_AHEAD_MS + 1; w.expiry = w.issued_at + 1 }), Err(WriteError::Time(t)) if t.contains("ahead"))
    );
    assert!(
        ok(&|w| {
            w.issued_at = NOW + MAX_AHEAD_MS;
            w.expiry = w.issued_at + 1
        })
        .is_ok()
    );
    assert!(
        matches!(ok(&|w| w.expiry = NOW + MAX_LIFETIME_MS + 1), Err(WriteError::Time(t)) if t.contains("5 minutes"))
    );
    assert!(matches!(
        ok(&|w| w.expiry = NOW - 1),
        Err(WriteError::Time(_))
    ));
    assert!(
        matches!(ok(&|w| { w.issued_at = NOW - 1000; w.expiry = NOW - 1 }), Err(WriteError::Time(t)) if t == "expired")
    );
    // The head: an older version of this chain, or one the host lacks.
    let older = c.hash_at(1).unwrap();
    assert_eq!(ok(&|w| w.head = older), Err(WriteError::StaleHead));
    assert_eq!(
        ok(&|w| w.head = Hash([9; 32])),
        Err(WriteError::UnknownHead)
    );
    // No beacon: refused.
    let host = id("db1");
    let r = check(
        &host_check(&c, &host, &no_beacons),
        &mut Nonces::default(),
        &signed(write(&c, 1), false),
    );
    assert_eq!(r, Err(WriteError::NoBeacon));
}

#[test]
fn a_nonce_is_used_once_and_kept_until_it_expires() {
    let c = chain();
    let host = id("db1");
    let hc = host_check(&c, &host, &yes);
    let mut n = Nonces::default();
    let bytes = signed(write(&c, 1), false);
    check(&hc, &mut n, &bytes).unwrap();
    assert_eq!(check(&hc, &mut n, &bytes), Err(WriteError::Replay));
    // A new signature of the same map is still the same nonce.
    assert_eq!(
        check(&hc, &mut n, &signed(write(&c, 1), true)),
        Err(WriteError::Replay)
    );
    // An unknown head does not use the nonce: the host fetches that head
    // and checks the same write again (S25).
    let mut w = write(&c, 3);
    w.head = Hash([9; 32]);
    let unknown = signed(w, false);
    assert_eq!(check(&hc, &mut n, &unknown), Err(WriteError::UnknownHead));
    assert_eq!(check(&hc, &mut n, &unknown), Err(WriteError::UnknownHead));
    assert_eq!(n.len(), 1, "only the first write's nonce");
    // A refused write keeps its nonce: a stale head is not tried again.
    let mut w = write(&c, 2);
    w.head = c.hash_at(1).unwrap();
    assert_eq!(
        check(&hc, &mut n, &signed(w, false)),
        Err(WriteError::StaleHead)
    );
    assert_eq!(n.len(), 2);
    // A full table refuses until old nonces expire.
    let mut n = Nonces::default();
    for i in 0..MAX_NONCES {
        let mut x = [0u8; 16];
        x[..8].copy_from_slice(&(i as u64).to_be_bytes());
        n.insert(Nonce(x), NOW + 10, NOW).unwrap();
    }
    assert_eq!(
        n.insert(Nonce([0xff; 16]), NOW + 10, NOW),
        Err(WriteError::Busy)
    );
    n.insert(Nonce([0xff; 16]), NOW + 100, NOW + 11).unwrap();
    assert_eq!(n.len(), 1);
}

/// A restart: the floor is the new start, so a write recorded before it
/// is refused although the new run has no nonces. A floor file from the
/// last run raises the floor above the start.
#[test]
fn a_write_replayed_after_a_restart_is_refused() {
    let c = chain();
    let host = id("db1");
    let bytes = signed(write(&c, 1), false);
    check(&host_check(&c, &host, &yes), &mut Nonces::default(), &bytes).unwrap();
    let after = HostCheck {
        floor_ms: NOW + 5,
        now_ms: NOW + 10,
        ..host_check(&c, &host, &yes)
    };
    assert!(
        matches!(check(&after, &mut Nonces::default(), &bytes), Err(WriteError::Time(t)) if t.contains("start"))
    );

    let dir = std::env::temp_dir().join(format!("sockowl-write-floor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(read_floor(&dir, NOW), Ok(NOW));
    // A write signed 30 s ahead of this clock, then a restart 10 s later.
    save_floor(&dir, NOW + 30_000).unwrap();
    assert_eq!(read_floor(&dir, NOW + 10_000), Ok(NOW + 30_001));
    assert_eq!(read_floor(&dir, NOW + 60_000), Ok(NOW + 60_000));
    std::fs::write(dir.join(FLOOR_FILE), "x").unwrap();
    assert!(read_floor(&dir, NOW).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_rate_limit_holds() {
    let mut r = RateLimit::new(WRITES_PER_MINUTE);
    let (a, b) = ([1; 32], [2; 32]);
    for i in 0..WRITES_PER_MINUTE as u64 {
        assert!(r.take(&a, 1, NOW + i), "{i}");
    }
    assert!(!r.take(&a, 1, NOW + 100));
    // Another key has its own limit.
    assert!(r.take(&b, 0, NOW + 100), "a write counts as one at least");
    // A minute after the first write one more passes.
    assert!(!r.take(&a, 1, NOW + 59_999));
    assert!(r.take(&a, 1, NOW + 60_000));
    assert!(!r.take(&a, 1, NOW + 60_000));
}

/// The limit counts the rules of a write, not the writes.
#[test]
fn the_rate_limit_counts_rules() {
    let mut r = RateLimit::new(WRITES_PER_MINUTE);
    let a = [1; 32];
    assert!(r.take(&a, MAX_NARROWING_RULES, NOW));
    assert!(
        !r.take(&a, WRITES_PER_MINUTE - MAX_NARROWING_RULES + 1, NOW + 1),
        "nothing taken"
    );
    assert!(r.take(&a, WRITES_PER_MINUTE - MAX_NARROWING_RULES, NOW + 1));
    assert!(!r.take(&a, 1, NOW + 2));
    assert!(r.take(&a, MAX_NARROWING_RULES, NOW + 60_000));
}

#[test]
fn the_hub_checks_signer_role_and_target() {
    let c = chain();
    let st = c.state();
    let bytes = signed(write(&c, 1), false);
    assert_eq!(check_at_hub(st, &id("laptop-j"), &bytes), Ok(id("db1")));
    // Only the session's own member may send its writes.
    assert_eq!(
        check_at_hub(st, &id("phone-v"), &bytes),
        Err(WriteError::NotSigner)
    );
    let mut w = write(&c, 1);
    w.host = id("hub");
    assert_eq!(
        check_at_hub(st, &id("laptop-j"), &signed(w.clone(), false)),
        Err(WriteError::UnknownHost)
    );
    w.host = id("nohost");
    assert_eq!(
        check_at_hub(st, &id("laptop-j"), &signed(w, false)),
        Err(WriteError::UnknownHost)
    );
    let v = ed(KeyKind::Request, 0x31);
    let bytes = sign(id("phone-v"), write(&c, 1), &v, None).unwrap();
    assert_eq!(
        check_at_hub(st, &id("phone-v"), &bytes),
        Err(WriteError::NotController)
    );
}
