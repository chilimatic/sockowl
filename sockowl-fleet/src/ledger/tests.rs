use super::*;
use crate::keys::tests::TempDir;
use crate::sign::KeyKind;
use sockowl_proto::ledger::{LedgerLimitV1, LedgerRuleV1};
use sockowl_proto::local::{Action, Match};

const FLEET: Hash = Hash([0x5a; 32]);

fn root(seed: u8) -> Secret {
    Secret::from_bytes([seed; 32])
}

fn host_key(seed: u8) -> SecretKey {
    SecretKey::new(KeyKind::Host, &Secret::from_bytes([seed; 32])).unwrap()
}

fn web1() -> ActorId {
    ActorId::new("web1").unwrap()
}

fn open(dir: &Path, root_seed: u8) -> Result<HostLedger, LedgerError> {
    let mut l = HostLedger::open(dir, &root(root_seed), FLEET, web1(), host_key(7))?;
    l.clock = || 1_798_329_600_000;
    Ok(l)
}

/// A rule with strings that must never be on the disk in plain.
fn rule(n: u8, until: Option<u64>) -> LedgerRuleV1 {
    LedgerRuleV1 {
        action: Action::Deny,
        m: Match {
            net: Some(("198.51.100.77".parse().unwrap(), 32)),
            proto: Some(6),
            ports: Some((443, 443)),
            exe: Some(format!("/usr/bin/zzsecretcurl{n}").as_str().into()),
            dir: None,
        },
        comment: "zzsecretcomment".into(),
        temporary: false,
        until,
        origin: Origin::Local { user: "j".into() },
    }
}

fn local() -> Origin {
    Origin::Local { user: "j".into() }
}

/// Three entries: a first rule set from the file, a learned rule, a
/// timed rule that ends (auto).
fn three(l: &mut HostLedger) -> RuleSetV2 {
    let mut set = RuleSetV2 {
        rules: vec![rule(1, None)],
        default: Action::Ask,
        limits: vec![LedgerLimitV1 {
            exe: "/usr/bin/zzsecretsteam".into(),
            up_bps: Some(1),
            down_bps: None,
            comment: "".into(),
        }],
        ..RuleSetV2::default()
    };
    l.record(&Origin::File, &set).unwrap().unwrap();
    set.rules.insert(0, rule(2, Some(5)));
    l.record(&Origin::Learn { user: "j".into() }, &set)
        .unwrap()
        .unwrap();
    set.rules.remove(0);
    l.record(
        &Origin::Auto {
            cause: "timer".into(),
        },
        &set,
    )
    .unwrap()
    .unwrap();
    set
}

/// Acceptance: replaying the ledger gives the host's rule-set hash; the
/// end of a timed rule raises no counter; a learned rule is a `local`
/// entry.
#[test]
fn replay_gives_the_rule_set_and_its_revision() {
    let t = TempDir::new("ledger-replay");
    let dir = t.0.join("ledger");
    let want = {
        let mut l = open(&dir, 1).unwrap();
        assert!(l.is_empty());
        let set = three(&mut l);
        assert_eq!(
            l.record(&local(), &set).unwrap(),
            None,
            "no change, no entry"
        );
        let rev = l.revision();
        assert_eq!(
            rev,
            RevisionV1 {
                counter: 2,
                hash: set.hash().unwrap()
            }
        );
        (set, rev)
    };
    let l = open(&dir, 1).unwrap();
    assert_eq!(
        (l.fold().set.clone(), l.revision(), l.len()),
        (want.0, want.1, 3)
    );
    let classes: Vec<Class> = l.entries().unwrap().iter().map(|e| e.class).collect();
    assert_eq!(classes, [Class::File, Class::Local, Class::Auto]);
    let first = l.entries().unwrap()[0].rev;
    assert_eq!(first.counter, 1);
    assert!(l.set_at(&first).unwrap().is_some());
    assert!(
        l.set_at(&RevisionV1 {
            counter: 1,
            hash: Hash([9; 32])
        })
        .unwrap()
        .is_none()
    );
}

/// A conflict carries the events since a base revision (S24): from the
/// first entry that raised the counter above it, the `auto` entries after
/// it too; at most the newest `max`.
#[test]
fn events_since_a_revision() {
    let t = TempDir::new("ledger-since");
    let mut l = open(&t.0.join("ledger"), 1).unwrap();
    three(&mut l);
    let all: Vec<Vec<u8>> = l.events_since(0, 10).unwrap().0;
    assert_eq!(all.len(), 3);
    let (since1, more) = l.events_since(1, 10).unwrap();
    assert_eq!(
        (since1.as_slice(), more),
        (&all[1..], false),
        "the learned rule and the auto end"
    );
    assert_eq!(
        l.events_since(2, 10).unwrap(),
        (Vec::new(), false),
        "nothing since the head"
    );
    assert_eq!(
        l.events_since(0, 2).unwrap(),
        (all[1..].to_vec(), true),
        "the newest, older left out"
    );
    for raw in &all {
        let ev = Event::decode(raw.clone()).unwrap();
        sign::verify_actor_event(&host_key(7).public(), Context::Ledger, &FLEET, &web1(), &ev)
            .unwrap();
    }
}

/// Acceptance: no rule text, exe path or address is in plain in the
/// ledger files.
#[test]
fn nothing_is_on_the_disk_in_plain() {
    let t = TempDir::new("ledger-plain");
    let dir = t.0.join("ledger");
    {
        let mut l = open(&dir, 1).unwrap();
        three(&mut l);
    }
    let mut all = Vec::new();
    let mut stack = vec![dir.clone()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                all.extend(fs::read(&p).unwrap());
            }
        }
    }
    assert!(all.len() > 1000, "the store wrote its files");
    let addr: [u8; 4] = [198, 51, 100, 77];
    for needle in [
        &b"zzsecret"[..],
        b"198.51.100.77",
        &addr,
        b"web1",
        b"rule-added",
        b"sockowl/ledger",
    ] {
        assert!(
            !all.windows(needle.len()).any(|w| w == needle),
            "{:?} in plain",
            String::from_utf8_lossy(needle)
        );
    }
}

/// Acceptance: a wrong key or a changed value is a red problem, never a
/// panic.
#[test]
fn a_wrong_key_or_a_changed_value_is_damage() {
    let t = TempDir::new("ledger-damage");
    let dir = t.0.join("ledger");
    let key = {
        let mut l = open(&dir, 1).unwrap();
        three(&mut l);
        l.store_for_tests().1
    };
    let e = open(&dir, 2).unwrap_err();
    assert!(matches!(e, LedgerError::Damaged { seq: 1, .. }), "{e}");
    {
        let l = open(&dir, 1).unwrap();
        for at in [0, 30, 10_000] {
            l.store_for_tests()
                .0
                .flip_for_tests(PARTITION, &Key::new(key, 2), at)
                .unwrap();
            l.store_for_tests()
                .0
                .flip_for_tests(PARTITION, &Key::new(key, 2), at)
                .unwrap();
        }
        l.store_for_tests()
            .0
            .flip_for_tests(PARTITION, &Key::new(key, 2), 40)
            .unwrap();
    }
    let e = open(&dir, 1).unwrap_err();
    assert!(matches!(e, LedgerError::Damaged { seq: 2, .. }), "{e}");
}

/// Writes `event` at `seq` of web1's stream as a valid store value.
fn put(l: &HostLedger, seq: u64, event: &Event) {
    let (s, key) = l.store_for_tests();
    let mut b = s.batch();
    b.put(PARTITION, &Key::new(key, seq), event.raw()).unwrap();
    b.commit().unwrap();
}

/// An entry for seq 1 signed by `signer` for `stream`.
fn forged(signer: &SecretKey, stream: StreamId, prev: Hash, seq: u64) -> Event {
    let set = RuleSetV2 {
        rules: vec![rule(1, None)],
        ..RuleSetV2::default()
    };
    let rev = RevisionV1 {
        counter: 1,
        hash: set.hash().unwrap(),
    };
    let entry = Entry {
        fleet: FLEET,
        class: Class::File,
        origin: Origin::File,
        rev,
        change: Change::RulesReplaced(ledger::RulesReplacedV2 {
            before: RuleSetV2::default(),
            after: set,
        }),
    };
    let (kind, version, body) = entry.encode().unwrap();
    let env = EnvelopeV1 {
        kind: kind.into(),
        version,
        stream,
        seq,
        prev,
        causation: None,
        issued_at: 1,
        body: Bytes(body),
        sig: None,
    };
    sign::sign_event(signer, env).unwrap()
}

/// The ledger reader checks that the key that signed an entry is the key
/// of the host whose stream it is (from the S05 review), and invariant 4.
#[test]
fn entries_of_another_key_or_stream_or_chain_are_refused() {
    let t = TempDir::new("ledger-forged");
    let ledger_of = ActorId::new("web1").unwrap();
    let other = ActorId::new("web2").unwrap();
    let cases: [(&str, Event, u64); 5] = [
        (
            "another host key",
            forged(
                &host_key(8),
                StreamId::Ledger(ledger_of.clone()),
                Hash::ZERO,
                1,
            ),
            1,
        ),
        (
            "another host's stream",
            forged(&host_key(7), StreamId::Ledger(other), Hash::ZERO, 1),
            1,
        ),
        (
            "another stream kind",
            forged(
                &host_key(7),
                StreamId::Audit(ledger_of.clone()),
                Hash::ZERO,
                1,
            ),
            1,
        ),
        (
            "a wrong prev",
            forged(
                &host_key(7),
                StreamId::Ledger(ledger_of.clone()),
                Hash([1; 32]),
                2,
            ),
            2,
        ),
        (
            "a seq at another key",
            forged(
                &host_key(7),
                StreamId::Ledger(ledger_of.clone()),
                Hash::ZERO,
                1,
            ),
            3,
        ),
    ];
    for (i, (what, event, at)) in cases.into_iter().enumerate() {
        let dir = t.0.join(format!("l{i}"));
        {
            let mut l = open(&dir, 1).unwrap();
            if at > 1 {
                let set = RuleSetV2 {
                    rules: vec![rule(9, None)],
                    ..RuleSetV2::default()
                };
                l.record(&local(), &set).unwrap();
            }
            put(&l, at, &event);
        }
        let e = open(&dir, 1).unwrap_err();
        assert!(matches!(e, LedgerError::Damaged { .. }), "{what}: {e}");
    }
    // The right key and stream at seq 1 read.
    let dir = t.0.join("good");
    {
        let l = open(&dir, 1).unwrap();
        put(
            &l,
            1,
            &forged(&host_key(7), StreamId::Ledger(ledger_of), Hash::ZERO, 1),
        );
    }
    assert_eq!(open(&dir, 1).unwrap().revision().counter, 1);
}

/// A gap, an entry whose change does not start from the fold, and a
/// type this build cannot read.
#[test]
fn gaps_bad_folds_and_unknown_types_stop_the_ledger() {
    let t = TempDir::new("ledger-gap");
    let dir = t.0.join("gap");
    {
        let mut l = open(&dir, 1).unwrap();
        three(&mut l);
        let (s, key) = l.store_for_tests();
        let mut b = s.batch();
        b.remove(PARTITION, &Key::new(key, 2)).unwrap();
        b.commit().unwrap();
    }
    let e = open(&dir, 1).unwrap_err();
    assert!(matches!(e, LedgerError::Damaged { seq: 2, .. }), "{e}");

    // Seq 1 that does not start from the empty rule set.
    let dir = t.0.join("fold");
    {
        let l = open(&dir, 1).unwrap();
        let set = RuleSetV2 {
            rules: vec![rule(1, None)],
            ..RuleSetV2::default()
        };
        let entry = Entry {
            fleet: FLEET,
            class: Class::Local,
            origin: local(),
            rev: RevisionV1 {
                counter: 1,
                hash: RuleSetV2::default().hash().unwrap(),
            },
            change: Change::RulesReplaced(ledger::RulesReplacedV2 {
                before: set.clone(),
                after: RuleSetV2::default(),
            }),
        };
        let (kind, version, body) = entry.encode().unwrap();
        let env = EnvelopeV1 {
            kind: kind.into(),
            version,
            stream: StreamId::Ledger(web1()),
            seq: 1,
            prev: Hash::ZERO,
            causation: None,
            issued_at: 1,
            body: Bytes(body),
            sig: None,
        };
        put(&l, 1, &sign::sign_event(&host_key(7), env).unwrap());
    }
    let e = open(&dir, 1).unwrap_err();
    assert!(e.to_string().contains("does not start from"), "{e}");

    // Version 3 of a known type (rules-replaced is at version 2).
    let dir = t.0.join("unknown");
    {
        let l = open(&dir, 1).unwrap();
        let mut env = forged(&host_key(7), StreamId::Ledger(web1()), Hash::ZERO, 1)
            .envelope()
            .clone();
        env.version = 3;
        put(&l, 1, &sign::sign_event(&host_key(7), env).unwrap());
    }
    let e = open(&dir, 1).unwrap_err();
    assert!(matches!(e, LedgerError::Unreadable { seq: 1, .. }), "{e}");
    assert!(
        e.to_string()
            .contains("needs version 3 of sockowl/ledger/rules-replaced"),
        "{e}"
    );
}

#[test]
fn an_empty_directory_is_the_only_one_without_data() {
    let t = TempDir::new("ledger-empty");
    assert!(dir_is_empty(&t.0.join("missing")));
    let d = t.0.join("d");
    fs::create_dir(&d).unwrap();
    assert!(dir_is_empty(&d));
    fs::write(d.join("x"), b"").unwrap();
    assert!(!dir_is_empty(&d));
    {
        let _l = open(&t.0.join("store"), 1).unwrap();
    }
    assert!(
        !dir_is_empty(&t.0.join("store")),
        "an opened store holds data"
    );
}
