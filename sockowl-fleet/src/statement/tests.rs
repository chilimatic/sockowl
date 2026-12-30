use super::*;
use crate::chain::tests::{chain3, change, id, version};
use crate::chain::{Chain, Diff, MemberAddedV1};
use crate::keys::tests::TempDir;
use crate::manifest::Role;
use crate::manifest::tests::{ed, edk, empty, xk};
use crate::sign::tests::fixed_file;

const NOW: u64 = 1_798_329_700_000;

/// The golden chain with a `view` user `phone-v` that has a request key.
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

fn state(c: &Chain) -> StateV1 {
    StateV1 {
        ctx: Context::State,
        fleet: c.state().fleet(),
        host: id("db1"),
        rev: RevisionV1 {
            counter: 7,
            hash: Hash([0x33; 32]),
        },
        head: c.head(),
        time: NOW,
        counter: 42,
    }
}

fn beacon(c: &Chain, by: &str) -> BeaconV1 {
    BeaconV1 {
        ctx: Context::Beacon,
        fleet: c.state().fleet(),
        by: id(by),
        head: c.head(),
        time: NOW,
        counter: 5,
    }
}

#[test]
fn a_state_statement_verifies_with_the_host_key() {
    let c = chain();
    let t = TempDir::new("statement-state");
    let l = ledger(&t, &c);
    let b = sign_state(&l, state(&c)).unwrap();
    assert_eq!(verify_state(c.state(), Some(&id("db1")), &b), Ok(state(&c)));
    assert_eq!(verify_state(c.state(), None, &b), Ok(state(&c)));
    // The session's host must be the one that states it.
    assert_eq!(
        verify_state(c.state(), Some(&id("web2")), &b),
        Err(StatementError::UnknownSigner)
    );
    // The map names web2, the signature is db1's.
    let mut other = state(&c);
    other.host = id("web2");
    let b2 = sign_state(&l, other).unwrap();
    assert!(matches!(
        verify_state(c.state(), None, &b2),
        Err(StatementError::Signature(SignError::BadSignature))
    ));
    // A changed signature, another context, too many bytes.
    let mut s: SignedStatementV1 = cbor::from_slice(&b).unwrap();
    s.sig.0[0] ^= 1;
    assert!(matches!(
        verify_state(c.state(), None, &cbor::to_vec(&s).unwrap()),
        Err(StatementError::Signature(_))
    ));
    let bb = sign_beacon(&ed(KeyKind::Request, 0x02), beacon(&c, "laptop-j")).unwrap();
    assert_eq!(
        verify_state(c.state(), None, &bb),
        Err(StatementError::WrongContext)
    );
    assert_eq!(
        verify_state(c.state(), None, &vec![0; MAX_STATEMENT_BYTES + 1]),
        Err(StatementError::TooLarge)
    );
}

#[test]
fn a_beacon_counts_only_from_an_active_controller() {
    let c = chain();
    let b = sign_beacon(&ed(KeyKind::Request, 0x02), beacon(&c, "laptop-j")).unwrap();
    assert_eq!(
        verify_beacon(c.state(), Some(&id("laptop-j")), &b),
        Ok(beacon(&c, "laptop-j"))
    );
    assert_eq!(
        verify_beacon(c.state(), Some(&id("phone-v")), &b),
        Err(StatementError::UnknownSigner),
        "the session's member must be the signer"
    );
    // A view user signs with its own request key: not a controller.
    let v = sign_beacon(&ed(KeyKind::Request, 0x31), beacon(&c, "phone-v")).unwrap();
    assert_eq!(
        verify_beacon(c.state(), None, &v),
        Err(StatementError::NotController)
    );
    // Another key than the member's.
    let wrong = sign_beacon(&ed(KeyKind::Request, 0x31), beacon(&c, "laptop-j")).unwrap();
    assert!(matches!(
        verify_beacon(c.state(), None, &wrong),
        Err(StatementError::Signature(SignError::BadSignature))
    ));
    // A host has no request key.
    let host = sign_beacon(&ed(KeyKind::Request, 0x02), beacon(&c, "db1")).unwrap();
    assert_eq!(
        verify_beacon(c.state(), None, &host),
        Err(StatementError::UnknownSigner)
    );
    // Only a request key signs a beacon.
    assert_eq!(
        sign_beacon(&ed(KeyKind::Controller, 0x03), beacon(&c, "laptop-j")),
        Err(SignError::WrongKeyType)
    );
}

#[test]
fn beacon_times_are_bounded_by_this_clock() {
    let t = Timing::default();
    let (ahead, age) = (t.max_ahead_ms(), 120_000);
    assert_eq!(t.beacon_time(NOW, NOW), Ok(()));
    assert_eq!(t.beacon_time(NOW + ahead, NOW), Ok(()));
    assert!(t.beacon_time(NOW + ahead + 1, NOW).is_err());
    assert_eq!(t.beacon_time(NOW - age, NOW), Ok(()));
    assert!(t.beacon_time(NOW - age - 1, NOW).is_err());
    assert!(t.beacon_time(0, u64::MAX).is_err());
    let short = Timing { max_ahead: Duration::from_secs(5), max_beacon_age: Duration::from_secs(30), ..t };
    assert!(short.beacon_time(NOW + 5_001, NOW).is_err());
    assert!(short.beacon_time(NOW - 30_001, NOW).is_err());
    assert_eq!(short.beacon_time(NOW - 30_000, NOW), Ok(()));
}

/// The defaults are today's values and pass their own bounds; each value
/// is refused just outside its bounds, and a beacon age over the window.
#[test]
fn timing_bounds() {
    let d = Timing::default();
    assert_eq!(d.state_every, Duration::from_secs(60));
    assert_eq!(d.beacon_every, Duration::from_secs(60));
    assert_eq!(d.beacon_window, Duration::from_secs(600));
    assert_eq!(d.head_lag_limit, Duration::from_secs(300));
    assert_eq!(d.max_beacon_age, Duration::from_secs(120));
    assert_eq!(d.max_ahead, Duration::from_secs(60));
    d.validate().unwrap();
    let s = Duration::from_secs;
    type Set = fn(&mut Timing, Duration);
    let fields: [(Set, u64, u64); 6] = [
        (|t, v| t.state_every = v, 10, 600),
        (|t, v| t.beacon_every = v, 10, 600),
        (|t, v| t.beacon_window = v, 120, 3600),
        (|t, v| t.head_lag_limit = v, 60, 3600),
        (|t, v| t.max_beacon_age = v, 30, 600),
        (|t, v| t.max_ahead = v, 5, MAX_AHEAD_LIMIT_S),
    ];
    for (set, min, max) in fields {
        let with = |v| {
            // A long window, so only the bound of this value counts.
            let mut t = Timing { beacon_window: s(3600), ..d };
            set(&mut t, s(v));
            t.validate()
        };
        assert!(with(min).is_ok() && with(max).is_ok(), "{min}..{max}");
        assert!(with(min - 1).unwrap_err().contains(&format!("{min} to {max} s")));
        assert!(with(max + 1).is_err());
    }
    let e = Timing { beacon_window: s(200), max_beacon_age: s(201), ..d }.validate().unwrap_err();
    assert!(e.contains("max beacon age"), "{e}");
}

/// The host settings file: missing keys are defaults, unknown keys and
/// tables are errors, values are checked.
#[test]
fn host_settings_file() {
    assert_eq!(Timing::parse_host(""), Ok(Timing::default()));
    assert_eq!(Timing::parse_host("[timing]\n"), Ok(Timing::default()));
    let t = Timing::parse_host("[timing]\nstate_every_s = 30\nbeacon_window_s = 1200\nmax_beacon_age_s = 300\nmax_ahead_s = 10\n").unwrap();
    let s = Duration::from_secs;
    assert_eq!(
        t,
        Timing { state_every: s(30), beacon_window: s(1200), max_beacon_age: s(300), max_ahead: s(10), ..Timing::default() }
    );
    assert!(Timing::parse_host("[timing]\nbeacon_every_s = 30\n").is_err(), "not a host setting");
    assert!(Timing::parse_host("[timing]\nhead_lag_limit_s = 300\n").is_err(), "hub only");
    assert!(Timing::parse_host("[other]\n").is_err());
    assert!(Timing::parse_host("[timing]\nstate_every_s = \"60\"\n").is_err());
    assert!(Timing::parse_host("[timing]\nstate_every_s = -1\n").is_err());
    let e = Timing::parse_host("[timing]\nbeacon_window_s = 60\n").unwrap_err();
    assert!(e.contains("beacon window"), "{e}");
    let e = Timing::parse_host("[timing]\nbeacon_window_s = 120\nmax_beacon_age_s = 121\n").unwrap_err();
    assert!(e.contains("max beacon age"), "{e}");
}

/// The signed maps are fixed: a change breaks every host and UI in the
/// field. Synthetic keys, fleet and heads.
#[test]
fn golden_state_and_beacon() {
    let c = chain();
    let t = TempDir::new("statement-golden");
    let l = ledger(&t, &c);
    let mut s = state(&c);
    s.fleet = Hash([0x11; 32]);
    s.head = Hash([0x22; 32]);
    let (raw, _) = l.sign_answer(&s).unwrap();
    fixed_file(
        "sockowl/state/v1.cborhex",
        format!("{}\n", cbor::hex(&raw)).as_bytes(),
    );
    let mut b = beacon(&c, "laptop-j");
    b.fleet = Hash([0x11; 32]);
    b.head = Hash([0x22; 32]);
    let bytes = sign_beacon(&ed(KeyKind::Request, 0x02), b.clone()).unwrap();
    let signed: SignedStatementV1 = cbor::from_slice(&bytes).unwrap();
    fixed_file(
        "sockowl/beacon/v1.cborhex",
        format!("{}\n", cbor::hex(&signed.body.0)).as_bytes(),
    );
    fixed_file(
        "sockowl/statement/signed/v1.cborhex",
        format!("{}\n", cbor::hex(&bytes)).as_bytes(),
    );
    assert_eq!(cbor::to_vec(&signed).unwrap(), bytes);
    let back: BeaconV1 = cbor::from_slice(&signed.body.0).unwrap();
    assert_eq!(back, b);
    let back: StateV1 = cbor::from_slice(&raw).unwrap();
    assert_eq!(back, s);
}
