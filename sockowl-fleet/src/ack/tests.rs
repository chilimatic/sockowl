use super::*;
use crate::chain::Chain;
use crate::chain::tests::{chain3, id};
use crate::keys::tests::TempDir;
use crate::manifest::tests::ed;
use crate::sign::tests::fixed_file;
use crate::write::Nonce;
use sockowl_proto::local::{Action, Match, RuleTime};

/// A ledger of `db1` (host key seed 0x09) in the fleet of `c`.
fn ledger(t: &TempDir, c: &Chain) -> HostLedger {
    HostLedger::open(
        &t.0.join("ledger"),
        &crate::Secret::from_bytes([1; 32]),
        c.state().fleet(),
        id("db1"),
        ed(KeyKind::Host, 0x09),
    )
    .unwrap()
}

fn rev() -> RevisionV1 {
    RevisionV1 {
        counter: 7,
        hash: Hash([0x33; 32]),
    }
}

fn ack(c: &Chain, result: AckResultV1) -> AckV1 {
    AckV1 {
        ctx: Context::Ack,
        fleet: c.state().fleet(),
        host: id("db1"),
        by: id("laptop-j"),
        write: Hash([0x44; 32]),
        controller: false,
        result,
        rev: rev(),
        head: c.head(),
    }
}

fn rule() -> LedgerRuleV1 {
    LedgerRuleV1 {
        action: Action::Deny,
        m: Match {
            net: None,
            proto: None,
            ports: None,
            exe: Some("/usr/bin/curl".into()),
            dir: None,
        },
        comment: "asked".into(),
        temporary: false,
        until: None,
        origin: Origin::Ask { user: "j".into() },
    }
}

fn conflict(c: &Chain) -> ConflictV1 {
    ConflictV1 {
        ctx: Context::Conflict,
        fleet: c.state().fleet(),
        host: id("db1"),
        by: id("laptop-j"),
        write: Hash([0x44; 32]),
        controller: true,
        base_rev: Some(6),
        rev: rev(),
        rules: RuleSetV2 {
            rules: vec![rule()],
            ..RuleSetV2::default()
        },
        entries: vec![Bytes(vec![0xa0])],
        more: true,
        answer: Some(AnswerConflictV1 {
            question: AskId { boot: 9, n: 2 },
            dest: DestId {
                remote: "192.0.2.7".parse().unwrap(),
                port: 443,
                proto: 6,
            },
            by: Origin::Ask { user: "j".into() },
            answer: Answer::Rule {
                allow: false,
                time: RuleTime::Always,
            },
            rule: Some(rule()),
        }),
        head: c.head(),
    }
}

#[test]
fn an_ack_and_a_conflict_verify_with_the_host_key() {
    let (c, _) = chain3();
    let t = TempDir::new("ack-verify");
    let l = ledger(&t, &c);
    for result in [
        AckResultV1::Applied,
        AckResultV1::CommittedNotApplied,
        AckResultV1::Refused("stale head".into()),
    ] {
        let a = ack(&c, result);
        let b = sign_ack(&l, a.clone()).unwrap();
        let r = verify_reply(c.state(), Some(&id("db1")), &b).unwrap();
        assert_eq!(r, Reply::Ack(a));
        assert_eq!(r.write(), (&id("laptop-j"), &Hash([0x44; 32])));
    }
    let k = conflict(&c);
    let b = sign_conflict(&l, k.clone()).unwrap();
    assert_eq!(
        verify_reply(c.state(), None, &b).unwrap(),
        Reply::Conflict(k)
    );
}

/// An answer of another host, a changed map or signature, another
/// context, or bytes over the limit are refused.
#[test]
fn a_wrong_answer_is_refused() {
    let (c, _) = chain3();
    let t = TempDir::new("ack-wrong");
    let l = ledger(&t, &c);
    let b = sign_ack(&l, ack(&c, AckResultV1::Applied)).unwrap();
    assert_eq!(
        verify_reply(c.state(), Some(&id("web1")), &b),
        Err(ReplyError::UnknownHost),
        "the session's host must be the one that answers"
    );
    // The map names web1, the signature is db1's.
    let mut other = ack(&c, AckResultV1::Applied);
    other.host = id("web1");
    let b2 = sign_ack(&l, other).unwrap();
    assert!(matches!(
        verify_reply(c.state(), None, &b2),
        Err(ReplyError::Signature(SignError::BadSignature))
    ));
    // A controller is not a host.
    let mut ctl = ack(&c, AckResultV1::Applied);
    ctl.host = id("laptop-j");
    let b3 = sign_ack(&l, ctl).unwrap();
    assert_eq!(
        verify_reply(c.state(), None, &b3),
        Err(ReplyError::UnknownHost)
    );
    let mut r: SignedReplyV1 = cbor::from_slice(&b).unwrap();
    r.sig.0[0] ^= 1;
    assert!(matches!(
        verify_reply(c.state(), None, &cbor::to_vec(&r).unwrap()),
        Err(ReplyError::Signature(SignError::BadSignature))
    ));
    // The host key may not sign a write answer of another context here.
    let w = crate::write::WriteV1 {
        ctx: Context::Write,
        fleet: c.state().fleet(),
        host: id("db1"),
        base_rev: None,
        head: c.head(),
        issued_at: 1,
        nonce: Nonce([0; 16]),
        expiry: 2,
        request: crate::write::WriteRequestV1::ScanDevices,
    };
    assert!(l.sign_answer(w).is_err());
    assert_eq!(
        verify_reply(c.state(), None, &vec![0; MAX_REPLY_BYTES + 1]),
        Err(ReplyError::TooLarge)
    );
}

/// A conflict over the size limit goes without its ledger events.
#[test]
fn a_large_conflict_leaves_the_events_out() {
    let (c, _) = chain3();
    let t = TempDir::new("ack-large");
    let l = ledger(&t, &c);
    let mut k = conflict(&c);
    k.more = false;
    k.entries = vec![Bytes(vec![0; 60_000]); 20];
    let b = sign_conflict(&l, k).unwrap();
    assert!(b.len() <= MAX_REPLY_BYTES);
    let Reply::Conflict(got) = verify_reply(c.state(), None, &b).unwrap() else {
        panic!()
    };
    assert!(got.entries.is_empty() && got.more);
}

#[test]
fn write_ref_names_the_signer_and_the_signed_map() {
    let w = SignedWriteV1 {
        by: id("laptop-j"),
        write: Bytes(vec![0xa1, 1, 2]),
        sig: Bytes(vec![0; 64]),
        controller_sig: None,
    };
    let b = cbor::to_vec(&w).unwrap();
    assert_eq!(
        write_ref(&b),
        Some((id("laptop-j"), Hash::of(&[0xa1, 1, 2])))
    );
    assert_eq!(write_ref(&[0xff]), None);
    assert!(!has_controller_sig(&b));
    let with = SignedWriteV1 {
        controller_sig: Some(Bytes(vec![0; 64])),
        ..w
    };
    assert!(has_controller_sig(&cbor::to_vec(&with).unwrap()));
    assert!(!has_controller_sig(&[0xff]));
    assert_eq!(reason(&"é".repeat(MAX_REASON)).as_bytes().len(), MAX_REASON);
}

/// The signed maps are fixed: a change breaks every UI in the field.
#[test]
fn golden_ack_and_conflict() {
    let (c, _) = chain3();
    let t = TempDir::new("ack-golden");
    let l = ledger(&t, &c);
    let mut a = ack(&c, AckResultV1::Refused("rate limit".into()));
    a.fleet = Hash([0x11; 32]);
    a.head = Hash([0x22; 32]);
    let (raw, _) = l.sign_answer(&a).unwrap();
    fixed_file(
        "sockowl/ack/v1.cborhex",
        format!("{}\n", cbor::hex(&raw)).as_bytes(),
    );
    let mut k = conflict(&c);
    k.fleet = Hash([0x11; 32]);
    k.head = Hash([0x22; 32]);
    let (raw, _) = l.sign_answer(&k).unwrap();
    fixed_file(
        "sockowl/conflict/v1.cborhex",
        format!("{}\n", cbor::hex(&raw)).as_bytes(),
    );
    let b = sign_ack(&l, a).unwrap();
    assert_eq!(
        reply_ref(&b),
        Some((id("db1"), id("laptop-j"), Hash([0x44; 32])))
    );
    assert_eq!(reply_ref(&[0xa0]), None);
    let s: SignedReplyV1 = cbor::from_slice(&b).unwrap();
    assert_eq!(cbor::to_vec(&s).unwrap(), b);
    let k2: ConflictV1 = cbor::from_slice(&cbor::to_vec(&k).unwrap()).unwrap();
    assert_eq!(k2, k);
}
