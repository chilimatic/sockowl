use super::*;
use crate::manifest::tests::{ed, edk, empty, genesis, xk};
use crate::manifest::{BindingLevel, BindingV1, HubAddr};
use crate::sign::tests::fixed_file;

pub(crate) fn id(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

/// The controller key of the test genesis.
fn ctl() -> SecretKey {
    ed(KeyKind::Controller, 0x03)
}

const T0: u64 = 1_798_329_600_000;

fn hash_of(c: &Chain, name: &str) -> Option<Hash> {
    c.state().member(&id(name)).map(|e| e.hash().unwrap())
}

/// A change on the head of `c` with the preconditions of `names` as they
/// are now.
pub(crate) fn change(c: &Chain, n: u8, names: &[&str], diff: Vec<Diff>) -> ChangeV1 {
    ChangeV1 {
        ctx: Context::Manifest,
        fleet: c.state().fleet(),
        id: Hash([n; 32]),
        expiry: T0 + 7 * 24 * 3600 * 1000,
        pre: names.iter().map(|x| (id(x), hash_of(c, x))).collect(),
        diff: diff.iter().map(|d| DiffItemV1::new(d).unwrap()).collect(),
    }
}

/// The next version of `c` with `change`, signed by the controller.
pub(crate) fn version(c: &Chain, change: &ChangeV1) -> Result<Event, ChainError> {
    version_at(c, change, T0 + c.seq() * 1000)
}

/// [`version`] with the time `at`.
pub(crate) fn version_at(c: &Chain, change: &ChangeV1, at: u64) -> Result<Event, ChainError> {
    let (raw, sigs) = sign_change(change, &[&ctl()]).unwrap();
    c.build(raw, sigs, at)
}

pub(crate) fn host(name: &str, seed: u8) -> MemberV1 {
    let mut m = empty(name, MemberKind::Host, Role::None, xk(seed));
    m.host_key = Some(edk(KeyKind::Host, seed + 1));
    m
}

/// The three versions of the golden chain: a host added; the hub moved
/// and a host suspended; a floor raised.
pub(crate) fn diffs(c: &Chain, step: u8) -> ChangeV1 {
    match step {
        1 => change(
            c,
            1,
            &["web2"],
            vec![Diff::MemberAdded(MemberAddedV1 {
                member: host("web2", 0x20),
            })],
        ),
        2 => {
            let mut hub = c.state().member(&id("hub")).unwrap().member().clone();
            hub.addrs = vec![HubAddr("198.51.100.7".parse().unwrap())];
            change(
                c,
                2,
                &["hub", "web1"],
                vec![
                    Diff::MemberChanged(MemberChangedV1 {
                        name: id("hub"),
                        entry: Some(hub),
                        op: None,
                    }),
                    Diff::MemberChanged(MemberChangedV1 {
                        name: id("web1"),
                        entry: None,
                        op: Some(MemberOp::Suspend),
                    }),
                ],
            )
        }
        _ => change(
            c,
            3,
            &[],
            vec![Diff::FloorRaised(FloorRaisedV1 {
                floor: [(TypeName::new("sockowl/net/host-to-hub").unwrap(), 1)].into(),
            })],
        ),
    }
}

/// The golden chain: the genesis and three versions.
pub(crate) fn chain3() -> (Chain, Vec<Event>) {
    let mut c = Chain::new(genesis()).unwrap();
    let mut evs = Vec::new();
    for step in 1..=3 {
        let ch = diffs(&c, step);
        let ev = version(&c, &ch).unwrap();
        c.apply(&ev).unwrap();
        evs.push(ev);
    }
    (c, evs)
}

#[test]
fn golden_three_version_chain() {
    let (c, evs) = chain3();
    let mut text = format!("{}\n", cbor::hex(&c.genesis().to_file().unwrap()));
    for e in &evs {
        text += &format!("{}\n", cbor::hex(e.raw()));
    }
    text += &format!("{}\n", c.head());
    fixed_file("sockowl/manifest/chain/v1.hex", text.as_bytes());
    assert_eq!(c.seq(), 3);
    assert_eq!(c.head(), evs[2].hash());
    assert_eq!(evs[1].envelope().prev, evs[0].hash());
    assert_eq!(evs[0].envelope().prev, Hash::ZERO);

    // Each type and version of the chain has its own file.
    let v: VersionV1 = cbor::from_slice(&evs[0].envelope().body.0).unwrap();
    fixed_file(
        "sockowl/manifest/version/v1.cborhex",
        format!("{}\n", cbor::hex(&evs[0].envelope().body.0)).as_bytes(),
    );
    fixed_file(
        "sockowl/manifest/change/v1.signed.hex",
        format!(
            "{}\n{}\n{}\n",
            cbor::hex(&v.change.0),
            cbor::hex(&v.sigs[0].sig.0),
            v.sigs[0].key.hex()
        )
        .as_bytes(),
    );
    let mut items = Vec::new();
    for e in &evs {
        let v: VersionV1 = cbor::from_slice(&e.envelope().body.0).unwrap();
        let ch: ChangeV1 = cbor::from_slice(&v.change.0).unwrap();
        items.extend(ch.diff);
    }
    for (file, i) in [
        ("member-added", 0),
        ("member-changed", 1),
        ("floor-raised", 3),
    ] {
        assert!(items[i].kind.ends_with(file));
        fixed_file(
            &format!("sockowl/manifest/{file}/v1.cborhex"),
            format!("{}\n", cbor::hex(&items[i].body.0)).as_bytes(),
        );
    }
    let seg = SegmentV1::encode(evs.iter().map(|e| e.raw())).unwrap();
    fixed_file(
        "sockowl/manifest/segment/v1.cborhex",
        format!("{}\n", cbor::hex(&seg)).as_bytes(),
    );

    // The files replay to the same head.
    let mut again = Chain::new(genesis()).unwrap();
    for e in SegmentV1::decode(&seg).unwrap() {
        again.apply(&e).unwrap();
    }
    assert_eq!(again.head(), c.head());

    // The fold: web2 active, web1 suspended, the hub moved, the floor.
    let s = c.state();
    assert_eq!(
        s.member(&id("web2")).unwrap().word().membership(),
        Membership::Active
    );
    assert_eq!(
        s.member(&id("web1")).unwrap().word().membership(),
        Membership::Suspended
    );
    assert_eq!(
        s.hub().unwrap().addrs,
        [HubAddr("198.51.100.7".parse().unwrap())]
    );
    assert_eq!(s.floor().len(), 1);
}

#[test]
fn rollback_and_replay_are_refused() {
    let (mut c, evs) = chain3();
    // An old version again: not the next one.
    assert_eq!(
        c.apply(&evs[1]).unwrap_err(),
        ChainError::NotNext { head: 3, got: 2 }
    );
    // Another version at a seq this chain has.
    let mut other = Chain::new(genesis()).unwrap();
    let ch = change(
        &other,
        9,
        &["web9"],
        vec![Diff::MemberAdded(MemberAddedV1 {
            member: host("web9", 0x30),
        })],
    );
    let alt = version(&other, &ch).unwrap();
    other.apply(&alt).unwrap();
    assert_eq!(c.apply(&alt).unwrap_err(), ChainError::Conflict { seq: 1 });
    // The same change again as a new version.
    let mut c2 = Chain::new(genesis()).unwrap();
    let ch = diffs(&c2, 1);
    c2.apply(&version(&c2, &ch).unwrap()).unwrap();
    let mut again = ch.clone();
    again.pre = [(id("web2"), None)].into();
    assert!(matches!(
        version(&c2, &again).unwrap_err(),
        ChainError::Invalid { why, .. } if why.contains("applied already")
    ));
    // A gap: v5 on a head of v3.
    let mut env = evs[2].envelope().clone();
    env.seq = 5;
    let ev = Event::encode(env).unwrap();
    assert_eq!(
        c.apply(&ev).unwrap_err(),
        ChainError::NotNext { head: 3, got: 5 }
    );
}

#[test]
fn a_second_chain_is_refused() {
    let c = Chain::new(genesis()).unwrap();
    // Another genesis with the same keys: another fleet. (Earlier, so
    // its version 1 at T0 is not before its genesis.)
    let g2 = Genesis::sign(
        T0 - 1,
        edk(KeyKind::Recovery, 0x0a),
        crate::manifest::tests::members(),
        &ctl(),
    )
    .unwrap();
    let mut other = Chain::new(g2).unwrap();
    let ch = diffs(&other, 1);
    let ev = version(&other, &ch).unwrap();
    other.apply(&ev).unwrap();
    assert!(matches!(
        c.prepare(&ev).unwrap_err(),
        ChainError::Invalid { why, .. } if why.contains("another fleet")
    ));
    // Its version 2 does not have our version 1 as parent.
    let (mut ours, _) = chain3();
    let ch = diffs(&other, 2);
    let ev2 = version(&other, &ch).unwrap();
    assert_eq!(
        ours.apply(&ev2).unwrap_err(),
        ChainError::Conflict { seq: 2 }
    );
}

#[test]
fn a_wrong_parent_is_refused() {
    let (c, evs) = chain3();
    let mut env = evs[2].envelope().clone();
    env.seq = 4;
    env.prev = evs[1].hash();
    let ev = Event::encode(env).unwrap();
    assert_eq!(
        c.prepare(&ev).unwrap_err(),
        ChainError::WrongParent { seq: 4 }
    );
}

#[test]
fn a_lower_or_equal_floor_is_refused() {
    let (c, _) = chain3();
    let t = TypeName::new("sockowl/net/host-to-hub").unwrap();
    for v in [0, 1] {
        let ch = change(
            &c,
            10 + v as u8,
            &[],
            vec![Diff::FloorRaised(FloorRaisedV1 {
                floor: [(t.clone(), v)].into(),
            })],
        );
        let e = version(&c, &ch).unwrap_err();
        assert!(
            matches!(&e, ChainError::Invalid { why, .. } if why.contains("only rises")),
            "{e}"
        );
    }
    let ch = change(
        &c,
        12,
        &[],
        vec![Diff::FloorRaised(FloorRaisedV1 {
            floor: [(t.clone(), 2)].into(),
        })],
    );
    version(&c, &ch).unwrap();
}

#[test]
fn outdated_members_are_found() {
    let (c, _) = chain3();
    let s = c.state();
    assert!(s.outdated([("sockowl/net/host-to-hub", 1)]).is_empty());
    assert!(
        s.outdated([("sockowl/net/other", 1)]).is_empty(),
        "no floor"
    );
    let mut c = c;
    let ch = change(
        &c,
        20,
        &[],
        vec![Diff::FloorRaised(FloorRaisedV1 {
            floor: [(TypeName::new("sockowl/net/host-to-hub").unwrap(), 3)].into(),
        })],
    );
    c.apply(&version(&c, &ch).unwrap()).unwrap();
    let out = c
        .state()
        .outdated([("sockowl/net/host-to-hub", 2), ("x", 1)]);
    assert_eq!(
        out,
        [(TypeName::new("sockowl/net/host-to-hub").unwrap(), 3, 2)]
    );
}

#[test]
fn signatures_follow_the_rules_of_the_parent() {
    let c = Chain::new(genesis()).unwrap();
    let ch = diffs(&c, 1);
    let (raw, sigs) = sign_change(&ch, &[&ctl()]).unwrap();
    let bad = |sigs: Vec<SigV1>| match c.build(raw.clone(), sigs, T0) {
        Err(ChainError::Signatures { why, .. }) => why,
        other => panic!("{other:?}"),
    };
    assert!(bad(Vec::new()).contains("0 of 1"));
    // A controller key that is not in the parent.
    let other = ed(KeyKind::Controller, 0x42);
    let (_, s2) = sign_change(&ch, &[&other]).unwrap();
    assert!(bad(s2.clone()).contains("not a controller"));
    // Twice the same signature.
    assert!(bad(vec![sigs[0].clone(), sigs[0].clone()]).contains("one per controller"));
    // A flipped bit in the signature.
    let mut flipped = sigs[0].clone();
    flipped.sig.0[3] ^= 1;
    assert!(bad(vec![flipped]).contains("bad signature"));
    // A short signature.
    let mut short = sigs[0].clone();
    short.sig.0.pop();
    assert!(bad(vec![short]).contains("signature"));
    // The recovery key is not a controller key here.
    let rec = SigV1 {
        key: edk(KeyKind::Recovery, 0x0a),
        sig: sigs[0].sig.clone(),
    };
    assert!(bad(vec![rec]).contains("not a controller"));
    c.build(raw, sigs, T0).unwrap();
}

#[test]
fn preconditions_must_hold() {
    let (c, _) = chain3();
    // A stale hash: db1 before a change.
    let mut ch = change(
        &c,
        30,
        &["db1"],
        vec![Diff::MemberChanged(MemberChangedV1 {
            name: id("db1"),
            entry: None,
            op: Some(MemberOp::Suspend),
        })],
    );
    ch.pre.insert(id("db1"), Some(Hash([1; 32])));
    assert!(matches!(
        version(&c, &ch).unwrap_err(),
        ChainError::Invalid { why, .. } if why.contains("precondition")
    ));
    // A changed member that the preconditions do not name.
    ch.pre.clear();
    assert!(matches!(
        version(&c, &ch).unwrap_err(),
        ChainError::Invalid { why, .. } if why.contains("not in the preconditions")
    ));
    // A suspended member (web1) does not change its hash with the
    // preconditions of before.
    let ch = change(
        &c,
        31,
        &["web1"],
        vec![Diff::MemberChanged(MemberChangedV1 {
            name: id("web1"),
            entry: None,
            op: Some(MemberOp::Resume),
        })],
    );
    version(&c, &ch).unwrap();
}

/// A change to one member and the error it must give.
fn refused(c: &Chain, n: u8, name: &str, d: Diff, want: &str) {
    let ch = change(c, n, &[name], vec![d]);
    match version(c, &ch) {
        Err(ChainError::Invalid { why, .. }) => assert!(why.contains(want), "{want}: {why}"),
        other => panic!("{want}: {other:?}"),
    }
}

#[test]
fn the_member_state_machine_drives_the_entries() {
    let (mut c, _) = chain3();
    let op = |name: &str, op| {
        Diff::MemberChanged(MemberChangedV1 {
            name: id(name),
            entry: None,
            op: Some(op),
        })
    };
    // Resume of an active member: not in the table.
    refused(&c, 40, "db1", op("db1", MemberOp::Resume), "not allowed");
    // Suspend twice: the second is refused.
    refused(&c, 41, "web1", op("web1", MemberOp::Suspend), "not allowed");
    // The controller and the hub.
    refused(
        &c,
        42,
        "laptop-j",
        op("laptop-j", MemberOp::Remove),
        "controller",
    );
    refused(&c, 43, "hub", op("hub", MemberOp::Remove), "hub");
    // Remove web1, then nothing changes it any more and its keys stay
    // used.
    let ch = change(&c, 44, &["web1"], vec![op("web1", MemberOp::Remove)]);
    c.apply(&version(&c, &ch).unwrap()).unwrap();
    assert_eq!(
        c.state().member(&id("web1")).unwrap().word().membership(),
        Membership::Removed
    );
    refused(&c, 45, "web1", op("web1", MemberOp::Resume), "removed");
    let web1 = c.state().member(&id("web1")).unwrap().member().clone();
    let mut again = host("web3", 0x50);
    again.host_key = web1.host_key;
    refused(
        &c,
        46,
        "web3",
        Diff::MemberAdded(MemberAddedV1 { member: again }),
        "used already",
    );
    // A member with the name of a removed one.
    let ch = change(
        &c,
        47,
        &["web1"],
        vec![Diff::MemberAdded(MemberAddedV1 {
            member: host("web1", 0x60),
        })],
    );
    assert!(version(&c, &ch).is_err());
}

#[test]
fn what_member_changes_may_change() {
    let (c, _) = chain3();
    let db1 = c.state().member(&id("db1")).unwrap().member().clone();
    let with = |f: &dyn Fn(&mut MemberV1)| {
        let mut m = db1.clone();
        f(&mut m);
        Diff::MemberChanged(MemberChangedV1 {
            name: id("db1"),
            entry: Some(m),
            op: None,
        })
    };
    refused(
        &c,
        50,
        "db1",
        with(&|m| m.role = Role::Forwarder),
        "never change",
    );
    refused(&c, 51, "db1", with(&|m| m.noise = xk(0x70)), "never change");
    refused(
        &c,
        52,
        "db1",
        with(&|m| m.host_key = Some(edk(KeyKind::Host, 0x71))),
        "never change",
    );
    refused(&c, 53, "db1", with(&|_| {}), "the same");
    refused(&c, 54, "db1", with(&|m| m.capture = true), "capture");
    let ok = with(&|m| {
        m.valid_until = Some(T0);
        m.binding = Some(BindingV1 {
            level: BindingLevel::File,
            fingerprint: Hash([9; 32]),
        });
    });
    let ch = change(&c, 55, &["db1"], vec![ok]);
    version(&c, &ch).unwrap();
    // Nothing at all.
    refused(
        &c,
        56,
        "db1",
        Diff::MemberChanged(MemberChangedV1 {
            name: id("db1"),
            entry: None,
            op: None,
        }),
        "nothing changes",
    );
    // A new controller or a second hub.
    let mut c2 = empty("ctl2", MemberKind::User, Role::Control, xk(0x72));
    c2.request_key = Some(edk(KeyKind::Request, 0x73));
    c2.controller_key = Some(edk(KeyKind::Controller, 0x74));
    c2.data_key = Some(xk(0x75));
    refused(
        &c,
        57,
        "ctl2",
        Diff::MemberAdded(MemberAddedV1 { member: c2 }),
        "controller",
    );
    let mut hub2 = empty("hub2", MemberKind::Hub, Role::None, xk(0x76));
    hub2.addrs = vec![HubAddr("192.0.2.99".parse().unwrap())];
    refused(
        &c,
        58,
        "hub2",
        Diff::MemberAdded(MemberAddedV1 { member: hub2 }),
        "one hub",
    );
}

#[test]
fn unknown_types_and_versions_cannot_be_read() {
    let c = Chain::new(genesis()).unwrap();
    let mut ch = diffs(&c, 1);
    ch.diff[0].kind = "sockowl/manifest/member-renamed".into();
    assert!(matches!(
        version(&c, &ch).unwrap_err(),
        ChainError::Undecodable { seq: 1, .. }
    ));
    let mut ch = diffs(&c, 1);
    ch.diff[0].version = 2;
    assert!(matches!(
        version(&c, &ch).unwrap_err(),
        ChainError::Undecodable { seq: 1, .. }
    ));
    // A version event of version 2.
    let ch = diffs(&c, 1);
    let ev = version(&c, &ch).unwrap();
    let mut env = ev.envelope().clone();
    env.version = 2;
    assert!(matches!(
        c.prepare(&Event::encode(env).unwrap()).unwrap_err(),
        ChainError::Undecodable { seq: 1, .. }
    ));
}

#[test]
fn the_envelope_is_checked() {
    let c = Chain::new(genesis()).unwrap();
    let ch = diffs(&c, 1);
    let ev = version(&c, &ch).unwrap();
    let bad = |f: &dyn Fn(&mut EnvelopeV1)| {
        let mut env = ev.envelope().clone();
        f(&mut env);
        c.prepare(&Event::encode(env).unwrap()).unwrap_err()
    };
    assert!(matches!(
        bad(&|e| e.stream = StreamId::Ledger(id("web1"))),
        ChainError::Invalid { .. }
    ));
    assert!(matches!(
        bad(&|e| e.sig = Some(Bytes(vec![0; 64]))),
        ChainError::Invalid { .. }
    ));
    assert!(matches!(
        bad(&|e| e.causation = Some(Hash([7; 32]))),
        ChainError::Invalid { .. }
    ));
    assert!(matches!(
        bad(&|e| e.issued_at = ch.expiry + 1),
        ChainError::Invalid { why, .. } if why.contains("expired")
    ));
    assert!(matches!(
        bad(&|e| e.body = Bytes(cbor::to_vec(&1u8).unwrap())),
        ChainError::Cbor(_)
    ));
}

#[test]
fn a_version_has_at_most_max_version_bytes() {
    let c = Chain::new(genesis()).unwrap();
    let ev = version(&c, &diffs(&c, 1)).unwrap();
    let mut env = ev.envelope().clone();
    env.body = Bytes(cbor::to_vec(&Bytes(vec![0; MAX_VERSION_BYTES])).unwrap());
    let big = Event::encode(env).unwrap();
    assert!(big.raw().len() > MAX_VERSION_BYTES);
    assert!(matches!(
        c.prepare(&big).unwrap_err(),
        ChainError::Invalid { why, .. } if why.contains("at most")
    ));
    // Every version fits in a segment.
    let one = vec![0u8; MAX_VERSION_BYTES];
    assert!(SegmentV1::encode([&one[..]]).unwrap().len() <= MAX_SEGMENT_BYTES);
}

#[test]
fn the_times_of_the_chain_only_grow() {
    let mut c = Chain::new(genesis()).unwrap();
    assert_eq!(c.state().issued_at(), T0, "the genesis time");
    // Before the genesis: refused.
    let ch = diffs(&c, 1);
    assert!(matches!(
        version_at(&c, &ch, T0 - 1).unwrap_err(),
        ChainError::Invalid { why, .. } if why.contains("before the time of its parent")
    ));
    c.apply(&version_at(&c, &ch, T0 + 5000).unwrap()).unwrap();
    assert_eq!(c.state().issued_at(), T0 + 5000);
    // Before version 1: refused; the same time: accepted.
    let ch = diffs(&c, 2);
    assert!(version_at(&c, &ch, T0 + 4999).is_err());
    c.apply(&version_at(&c, &ch, T0 + 5000).unwrap()).unwrap();
    // A change that expired before the time of the head cannot come
    // later: the next time is at least the head's.
    let mut ch = diffs(&c, 3);
    ch.expiry = T0 + 4000;
    assert!(matches!(
        version_at(&c, &ch, T0 + 5000).unwrap_err(),
        ChainError::Invalid { why, .. } if why.contains("expired")
    ));
}

#[test]
fn only_a_version_checked_on_the_head_is_applied() {
    let mut c = Chain::new(genesis()).unwrap();
    let ev = version(&c, &diffs(&c, 1)).unwrap();
    let stale = c.prepare(&ev).unwrap();
    let again = c.prepare(&ev).unwrap();
    c.commit(again).unwrap();
    assert_eq!(
        c.commit(stale).unwrap_err(),
        ChainError::NotNext { head: 1, got: 1 }
    );
    // One checked on another chain at the same seq.
    let mut other = Chain::new(genesis()).unwrap();
    let alt = change(
        &other,
        77,
        &["web7"],
        vec![Diff::MemberAdded(MemberAddedV1 {
            member: host("web7", 0x40),
        })],
    );
    other.apply(&version(&other, &alt).unwrap()).unwrap();
    let ev2 = version(&other, &diffs(&other, 2)).unwrap();
    let p = other.prepare(&ev2).unwrap();
    assert_eq!(c.seq(), 1);
    assert_eq!(
        c.commit(p).unwrap_err(),
        ChainError::NotNext { head: 1, got: 2 }
    );
    assert_eq!(c.seq(), 1);
}

#[test]
fn segments_are_bounded() {
    assert!(SegmentV1::decode(&SegmentV1::encode([]).unwrap()).is_err());
    let one = chain3().1.remove(0);
    let many = vec![one.raw(); MAX_SEGMENT + 1];
    assert!(SegmentV1::decode(&SegmentV1::encode(many).unwrap()).is_err());
    assert_eq!(
        SegmentV1::decode(&SegmentV1::encode([one.raw()]).unwrap())
            .unwrap()
            .len(),
        1
    );
}

/// Random, truncated and bit-flipped versions never panic and are never
/// applied.
#[test]
fn random_versions_never_panic() {
    let (_, evs) = chain3();
    let seg = SegmentV1::encode(evs.iter().map(|e| e.raw())).unwrap();
    let base = Chain::new(genesis()).unwrap();
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for i in 0..600 {
        let mut b = seg.clone();
        match i % 3 {
            0 => b.truncate(next() as usize % seg.len()),
            1 => {
                let at = next() as usize % b.len();
                b[at] ^= 1 << (next() % 8);
            }
            _ => b = (0..next() % 400).map(|_| next() as u8).collect(),
        }
        if b == seg {
            continue;
        }
        let mut c = base.clone();
        if let Ok(list) = SegmentV1::decode(&b) {
            let mut all_ok = true;
            for e in &list {
                all_ok &= c.apply(e).is_ok();
            }
            // A flipped bit that still applies must be outside the signed
            // parts; then the version hash differs from the golden one.
            if all_ok && list.len() == 3 {
                assert_ne!(c.head(), evs[2].hash());
            }
        }
    }
}
