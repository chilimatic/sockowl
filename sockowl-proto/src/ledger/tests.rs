use super::*;
use crate::golden::{Cbor, decodes, encodes, every_version_has_a_file};
use crate::local::Dir;
use crate::version::ToCurrent;
use std::net::IpAddr;

/// A rule that sets every field, with large values.
fn rule(n: u8) -> LedgerRuleV1 {
    LedgerRuleV1 {
        action: Action::Deny,
        m: Match {
            net: Some(("2001:db8::".parse::<IpAddr>().unwrap(), 32)),
            proto: Some(6),
            ports: Some((u16::MAX - 1, u16::MAX)),
            exe: Some(format!("/usr/bin/curl{n}").as_str().into()),
            dir: Some(Dir::Out),
        },
        comment: "no curl".into(),
        temporary: true,
        until: Some(u64::MAX),
        origin: Origin::Ask { user: "j".into() },
    }
}

fn limit(exe: &str) -> LedgerLimitV1 {
    LedgerLimitV1 {
        exe: exe.into(),
        up_bps: Some(u64::MAX),
        down_bps: Some(5_000_000),
        comment: "games".into(),
    }
}

fn set1() -> RuleSetV1 {
    RuleSetV1 {
        rules: vec![rule(1), rule(2)],
        default: Action::Ask,
        limits: vec![limit("/usr/bin/steam")],
    }
}

fn host(p: &str) -> LedgerHostV1 {
    LedgerHostV1 {
        pattern: p.into(),
        comment: "ads".into(),
    }
}

fn list(p: &str) -> LedgerListV1 {
    LedgerListV1 {
        path: p.into(),
        comment: "lists".into(),
        url: "https://lists.example/hosts".into(),
    }
}

/// The rule set of today: the v1 set with host blocks and lists.
fn set() -> RuleSetV2 {
    let mut s: RuleSetV2 = set1().into();
    s.hosts = vec![host("*.ads.example"), host("tracker.example.com")];
    s.lists = vec![list("/etc/sockowl/lists/a.txt")];
    s
}

fn rev() -> RevisionV1 {
    RevisionV1 {
        counter: u64::MAX,
        hash: Hash([0xab; 32]),
    }
}

fn entry<C>(change: C) -> EntryV1<C> {
    EntryV1 {
        ctx: LedgerCtx,
        fleet: Hash([0x11; 32]),
        class: Class::Local,
        origin: Origin::Learn { user: "j".into() },
        rev: rev(),
        change,
    }
}

fn added() -> Vec<EntryV1<RuleAddedV1>> {
    vec![entry(RuleAddedV1 {
        at: u32::MAX,
        after: rule(1),
    })]
}
fn removed() -> Vec<EntryV1<RuleRemovedV1>> {
    vec![entry(RuleRemovedV1 {
        at: u32::MAX,
        before: rule(1),
    })]
}
fn changed() -> Vec<EntryV1<RuleChangedV1>> {
    vec![entry(RuleChangedV1 {
        at: u32::MAX,
        before: rule(1),
        after: rule(2),
    })]
}
fn default_set() -> Vec<EntryV1<DefaultSetV1>> {
    vec![entry(DefaultSetV1 {
        before: Action::Allow,
        after: Action::Ask,
    })]
}
fn limit_set() -> Vec<EntryV1<LimitSetV1>> {
    vec![
        entry(LimitSetV1 {
            exe: "/usr/bin/steam".into(),
            before: Some(limit("/usr/bin/steam")),
            after: Some(limit("/usr/bin/steam")),
        }),
        entry(LimitSetV1 {
            exe: "/usr/bin/steam".into(),
            before: None,
            after: None,
        }),
    ]
}
fn replaced() -> Vec<EntryV1<RulesReplacedV1>> {
    let mut e = entry(RulesReplacedV1 {
        before: RuleSetV1::default(),
        after: set1(),
    });
    e.class = Class::File;
    e.origin = Origin::File;
    let mut auto = entry(RulesReplacedV1 {
        before: set1(),
        after: RuleSetV1::default(),
    });
    auto.class = Class::Auto;
    auto.origin = Origin::Auto {
        cause: "timer".into(),
    };
    vec![e, auto]
}
fn replaced2() -> Vec<EntryV1<RulesReplacedV2>> {
    let mut e = entry(RulesReplacedV2 {
        before: RuleSetV2::default(),
        after: set(),
    });
    e.class = Class::Control;
    e.origin = Origin::Controller {
        name: "admin".into(),
    };
    vec![e]
}
fn host_set() -> Vec<EntryV1<HostBlockSetV1>> {
    vec![
        entry(HostBlockSetV1 {
            pattern: "*.ads.example".into(),
            before: None,
            after: Some(host("*.ads.example")),
        }),
        entry(HostBlockSetV1 {
            pattern: "tracker.example.com".into(),
            before: Some(host("tracker.example.com")),
            after: None,
        }),
    ]
}
fn list_set() -> Vec<EntryV1<BlocklistSetV1>> {
    vec![entry(BlocklistSetV1 {
        path: "/etc/sockowl/lists/a.txt".into(),
        before: None,
        after: Some(list("/etc/sockowl/lists/a.txt")),
    })]
}
fn baseline() -> Vec<EntryV1<BaselineAcceptedV1>> {
    let mut e = entry(BaselineAcceptedV1 { accepted: rev() });
    e.class = Class::Control;
    e.origin = Origin::Controller {
        name: "admin".into(),
    };
    vec![e]
}

/// One golden file per type, synthetic samples only.
#[test]
fn every_ledger_type_has_its_golden_file() {
    fn check<C>(samples: Vec<EntryV1<C>>)
    where
        EntryV1<C>: Versioned
            + Serialize
            + serde::de::DeserializeOwned
            + crate::version::ToCurrent<Current = EntryV1<C>>
            + PartialEq
            + Clone
            + fmt::Debug,
    {
        encodes::<Cbor, _>(&samples).unwrap();
        every_version_has_a_file::<Cbor>(<EntryV1<C>>::TYPE, 1).unwrap();
        decodes::<Cbor, EntryV1<C>, _>(&samples).unwrap();
    }
    check(added());
    check(removed());
    check(changed());
    check(default_set());
    check(limit_set());
    check(host_set());
    check(list_set());
    check(baseline());
    // rules-replaced: version 1 (no host blocks) upcasts to version 2.
    encodes::<Cbor, _>(&replaced()).unwrap();
    encodes::<Cbor, _>(&replaced2()).unwrap();
    every_version_has_a_file::<Cbor>(<EntryV1<RulesReplacedV2>>::TYPE, 2).unwrap();
    let up: Vec<EntryV1<RulesReplacedV2>> = replaced()
        .into_iter()
        .map(|e| e.to_current().unwrap())
        .collect();
    decodes::<Cbor, EntryV1<RulesReplacedV1>, _>(&up).unwrap();
    decodes::<Cbor, EntryV1<RulesReplacedV2>, _>(&replaced2()).unwrap();
    encodes::<Cbor, _>(&[set1(), RuleSetV1::default()]).unwrap();
    encodes::<Cbor, _>(&[set(), RuleSetV2::default()]).unwrap();
    every_version_has_a_file::<Cbor>(RuleSetV2::TYPE, 2).unwrap();
    decodes::<Cbor, RuleSetV1, _>(&[set1().into(), RuleSetV2::default()]).unwrap();
    encodes::<Cbor, _>(&[rev()]).unwrap();
    every_version_has_a_file::<Cbor>(RevisionV1::TYPE, 1).unwrap();
}

/// The hash of a rule set is a known answer: a change of the encoding or
/// of the hashed fields needs a new version.
#[test]
fn the_rule_set_hash_is_a_known_answer() {
    // A set without host blocks and lists keeps its version 1 hash.
    let now = format!(
        "{}\n{}\n",
        RuleSetV2::from(set1()).hash().unwrap(),
        RuleSetV2::default().hash().unwrap()
    );
    crate::golden::fixed_file(RuleSetV1::TYPE, "v1.blake3", now.as_bytes()).unwrap();
    let now = format!("{}\n", set().hash().unwrap());
    crate::golden::fixed_file(RuleSetV2::TYPE, "v2.blake3", now.as_bytes()).unwrap();
    let mut one_host = RuleSetV2::from(set1());
    one_host.hosts.push(host("x.example"));
    assert_ne!(
        one_host.hash().unwrap(),
        RuleSetV2::from(set1()).hash().unwrap()
    );
}

#[test]
fn entries_encode_and_decode_through_the_current_form() {
    for (kind, body) in [
        (
            <EntryV1<RuleAddedV1>>::TYPE,
            cbor::to_vec(&added()[0]).unwrap(),
        ),
        (
            <EntryV1<LimitSetV1>>::TYPE,
            cbor::to_vec(&limit_set()[1]).unwrap(),
        ),
        (
            <EntryV1<BaselineAcceptedV1>>::TYPE,
            cbor::to_vec(&baseline()[0]).unwrap(),
        ),
    ] {
        let e = Entry::decode(kind, 1, &body).unwrap();
        let (k, v, again) = e.encode().unwrap();
        assert_eq!((k, v, again), (kind, 1, body));
    }
    let body = cbor::to_vec(&added()[0]).unwrap();
    assert!(matches!(
        Entry::decode(<EntryV1<RuleAddedV1>>::TYPE, 2, &body),
        Err(EntryError::Unknown { .. })
    ));
    assert!(matches!(
        Entry::decode("sockowl/ledger/rule-moved", 1, &body),
        Err(EntryError::Unknown { .. })
    ));
    // The body of another type does not read as this one.
    assert!(matches!(
        Entry::decode(<EntryV1<RuleRemovedV1>>::TYPE, 1, &body),
        Err(EntryError::Cbor(_))
    ));
    // Another context is refused.
    let mut v: ciborium::Value = ciborium::Value::serialized(&added()[0]).unwrap();
    if let ciborium::Value::Map(m) = &mut v {
        for (k, val) in m.iter_mut() {
            if k.as_text() == Some("ctx") {
                *val = ciborium::Value::Text("sockowl/state/v1".into());
            }
        }
    }
    let other = cbor::to_vec(&v).unwrap();
    assert!(matches!(
        Entry::decode(<EntryV1<RuleAddedV1>>::TYPE, 1, &other),
        Err(EntryError::Cbor(_))
    ));
}

/// Folds `change` of `class` into `f` with the revision it gives.
fn fold(f: &mut LedgerFold, class: Class, change: Change) -> Result<(), FoldError> {
    let rev = f.after(class, &change)?.revision().unwrap();
    let origin = match class {
        Class::Auto => Origin::Auto {
            cause: "timer".into(),
        },
        _ => Origin::Local { user: "j".into() },
    };
    f.apply(&Entry {
        fleet: Hash([1; 32]),
        class,
        origin,
        rev,
        change,
    })
}

#[test]
fn diff_then_fold_gives_the_new_rule_set() {
    let mut cases = Vec::new();
    let base = set();
    let mut added = base.clone();
    added.rules.insert(1, rule(9));
    cases.push((added, "rule-added"));
    let mut removed = base.clone();
    removed.rules.remove(0);
    cases.push((removed, "rule-removed"));
    let mut changed = base.clone();
    changed.rules[1].until = Some(5);
    cases.push((changed, "rule-changed"));
    let mut default = base.clone();
    default.default = Action::Deny;
    cases.push((default, "default-set"));
    let mut lim = base.clone();
    lim.limits.insert(0, limit("/usr/bin/a"));
    cases.push((lim, "limit-set"));
    let mut lim_gone = base.clone();
    lim_gone.limits.clear();
    cases.push((lim_gone, "limit-set"));
    let mut two = base.clone();
    two.rules.push(rule(7));
    two.rules.push(rule(8));
    cases.push((two, "rules-replaced"));
    let mut both = base.clone();
    both.default = Action::Deny;
    both.rules.clear();
    cases.push((both, "rules-replaced"));
    let mut h = base.clone();
    h.hosts.insert(1, host("b.example"));
    cases.push((h, "host-block-set"));
    let mut h = base.clone();
    h.hosts.remove(0);
    cases.push((h, "host-block-set"));
    let mut h = base.clone();
    h.hosts.clear();
    cases.push((h, "rules-replaced"));
    let mut l = base.clone();
    l.lists[0].url = "".into();
    cases.push((l, "blocklist-set"));
    let mut l = base.clone();
    l.lists.clear();
    l.hosts.clear();
    cases.push((l, "rules-replaced"));
    for (after, kind) in cases {
        let mut f = LedgerFold {
            set: base.clone(),
            counter: 3,
        };
        let change = diff(&base, &after).unwrap();
        let entry = Entry {
            fleet: Hash::ZERO,
            class: Class::Local,
            origin: Origin::File,
            rev: rev(),
            change: change.clone(),
        };
        assert_eq!(entry.encode().unwrap().0, format!("sockowl/ledger/{kind}"));
        fold(&mut f, Class::Local, change).unwrap();
        assert_eq!((f.set, f.counter), (after, 4), "{kind}");
    }
    assert_eq!(diff(&base, &base), None);
}

/// Invariant of the fold: a change that does not start from the state,
/// or names another revision, is refused and changes nothing.
#[test]
fn a_change_from_another_state_or_revision_is_refused() {
    let mut f = LedgerFold {
        set: set(),
        counter: 1,
    };
    let start = f.clone();
    let bad = [
        Change::RuleRemoved(RuleRemovedV1 {
            at: 0,
            before: rule(2),
        }),
        Change::RuleRemoved(RuleRemovedV1 {
            at: 2,
            before: rule(1),
        }),
        Change::RuleAdded(RuleAddedV1 {
            at: 3,
            after: rule(1),
        }),
        Change::RuleChanged(RuleChangedV1 {
            at: 0,
            before: rule(1),
            after: rule(1),
        }),
        Change::DefaultSet(DefaultSetV1 {
            before: Action::Allow,
            after: Action::Deny,
        }),
        Change::LimitSet(LimitSetV1 {
            exe: "/usr/bin/steam".into(),
            before: None,
            after: None,
        }),
        Change::LimitSet(LimitSetV1 {
            exe: "/usr/bin/x".into(),
            before: None,
            after: Some(limit("/usr/bin/y")),
        }),
        Change::RulesReplaced(RulesReplacedV2 {
            before: RuleSetV2::default(),
            after: set(),
        }),
        Change::HostBlockSet(HostBlockSetV1 {
            pattern: "*.ads.example".into(),
            before: None,
            after: Some(host("*.ads.example")),
        }),
        Change::HostBlockSet(HostBlockSetV1 {
            pattern: "z.example".into(),
            before: None,
            after: Some(host("y.example")),
        }),
        Change::BlocklistSet(BlocklistSetV1 {
            path: "/etc/sockowl/lists/b.txt".into(),
            before: Some(list("/etc/sockowl/lists/b.txt")),
            after: None,
        }),
    ];
    for c in bad {
        assert!(fold(&mut f, Class::Local, c.clone()).is_err(), "{c:?}");
        assert_eq!(f, start);
    }
    let good = Change::DefaultSet(DefaultSetV1 {
        before: Action::Ask,
        after: Action::Deny,
    });
    let wrong = Entry {
        fleet: Hash::ZERO,
        class: Class::Local,
        origin: Origin::File,
        rev: rev(),
        change: good,
    };
    assert!(matches!(
        f.apply(&wrong),
        Err(FoldError::WrongRevision { .. })
    ));
    assert_eq!(f, start);
}

/// The end of a timed rule (`auto`) changes the hash, not the counter.
#[test]
fn auto_changes_the_hash_and_not_the_counter() {
    let mut f = LedgerFold {
        set: set(),
        counter: 7,
    };
    let before = f.revision().unwrap();
    fold(
        &mut f,
        Class::Auto,
        Change::RuleRemoved(RuleRemovedV1 {
            at: 0,
            before: rule(1),
        }),
    )
    .unwrap();
    let after = f.revision().unwrap();
    assert_eq!(after.counter, 7);
    assert_ne!(after.hash, before.hash);
    fold(
        &mut f,
        Class::Control,
        Change::BaselineAccepted(BaselineAcceptedV1 { accepted: after }),
    )
    .unwrap();
    assert_eq!(
        f.revision().unwrap(),
        RevisionV1 {
            counter: 8,
            hash: after.hash
        },
        "a baseline raises only the counter"
    );
}

/// An `auto` entry may only take timed or session rules away (review
/// F-8): a reader can check that the counter was not dodged.
#[test]
fn auto_may_only_remove_ending_rules() {
    let mut plain = rule(3);
    plain.temporary = false;
    plain.until = None;
    let mut start = set();
    start.rules.push(plain.clone());
    let f = LedgerFold {
        set: start.clone(),
        counter: 1,
    };
    let refused = |c: &Change| {
        assert!(
            matches!(f.after(Class::Auto, c), Err(FoldError::Malformed(_))),
            "{c:?}"
        );
        assert!(f.after(Class::Local, c).is_ok(), "{c:?}");
    };
    refused(&Change::RuleRemoved(RuleRemovedV1 {
        at: 2,
        before: plain.clone(),
    }));
    refused(&Change::RuleAdded(RuleAddedV1 {
        at: 0,
        after: plain.clone(),
    }));
    refused(&Change::DefaultSet(DefaultSetV1 {
        before: Action::Ask,
        after: Action::Allow,
    }));
    let mut fewer_limits = start.clone();
    fewer_limits.limits.clear();
    fewer_limits.rules.remove(0);
    refused(&Change::RulesReplaced(RulesReplacedV2 {
        before: start.clone(),
        after: fewer_limits,
    }));
    refused(&Change::HostBlockSet(HostBlockSetV1 {
        pattern: "*.ads.example".into(),
        before: Some(host("*.ads.example")),
        after: None,
    }));
    // Two ending rules at once, the plain one kept: allowed.
    let mut ended = start.clone();
    ended.rules = vec![plain];
    assert!(
        f.after(
            Class::Auto,
            &Change::RulesReplaced(RulesReplacedV2 {
                before: start,
                after: ended
            })
        )
        .is_ok()
    );
}

#[test]
fn classes_follow_the_origin() {
    assert_eq!(Class::of(&Origin::Ask { user: "j".into() }), Class::Local);
    assert_eq!(Class::of(&Origin::Learn { user: "j".into() }), Class::Local);
    assert_eq!(Class::of(&Origin::Local { user: "".into() }), Class::Local);
    assert_eq!(Class::of(&Origin::File), Class::File);
    assert_eq!(
        Class::of(&Origin::Controller { name: "a".into() }),
        Class::Control
    );
    assert_eq!(
        Class::of(&Origin::Auto {
            cause: "timer".into()
        }),
        Class::Auto
    );
    assert!(
        SUPPORTED
            .iter()
            .all(|(t, v)| known(t, *v) && !known(t, v + 1))
    );
}
