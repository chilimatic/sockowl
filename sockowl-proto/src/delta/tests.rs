use super::*;
use crate::RawStr;
use crate::cbor::hex;
use crate::golden::fixed_file;
use crate::local::{AskId, Prompt, Scope};
use crate::net::HostToHubV1;
use crate::version::Versioned;
use std::collections::BTreeMap;

/// The golden samples of `sockowl/local/snapshot` v4: one sets every
/// field, one is empty.
fn samples() -> Vec<Snapshot> {
    include_str!("../../testdata/sockowl/local/snapshot/v4.jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// A snapshot with `n` flows that differ in port and counters.
fn busy(n: usize) -> Snapshot {
    let mut s = samples().remove(0);
    let f = s.collector.flows[0].clone();
    s.collector.flows = (0..n)
        .map(|i| {
            let mut f = f.clone();
            f.key.local_port = i as u16;
            f.local.set_port(i as u16);
            f.total.tx_bytes = i as u64;
            f.tx_rate = i as f64 * 0.5;
            f
        })
        .collect();
    s
}

/// The next snapshot: rates change, a flow goes and one comes, a rule
/// gets a new comment, a question comes, a device is seen.
fn step(s: &mut Snapshot, k: u64) {
    for (i, f) in s.collector.flows.iter_mut().enumerate() {
        if i as u64 % 3 == k % 3 {
            f.rx_rate += 1.0;
            f.total.rx_bytes = f.total.rx_bytes.wrapping_add(k);
        }
    }
    if !s.collector.flows.is_empty() {
        let mut f = s.collector.flows.remove(0);
        f.key.remote_port = k as u16;
        f.host = Some(format!("new-{k}.example").into());
        s.collector.flows.push(f);
    }
    if let Some(r) = s.rules.rules.first_mut() {
        r.comment = format!("comment {k}").into();
    }
    s.questions.push(Prompt {
        id: AskId { boot: 7, n: k },
        pid: k as u32,
        comm: "curl".into(),
        exe: format!("/usr/bin/tool-{k}").into(),
        user: "alice".into(),
        dests: Vec::new(),
        since: k,
        selected: 0,
        scope: Scope::Program,
    });
    if s.questions.len() > 3 {
        s.questions.remove(0);
    }
    for d in &mut s.devices {
        d.last_seen = d.last_seen.wrapping_add(k);
    }
    s.collector.total_history.push((k as f64, 1.0));
    if s.collector.total_history.len() > 5 {
        s.collector.total_history.remove(0);
    }
}

fn every_time() -> Settings {
    Settings {
        traffic_every: Duration::ZERO,
    }
}

#[test]
fn full_snapshots_round_trip() {
    let now = Instant::now();
    for s in samples().into_iter().chain([busy(200)]) {
        let mut e = Encoder::new(Settings::default()).unwrap();
        let u = e.encode(&s, 7, now).unwrap();
        assert!(u.full);
        assert_eq!((u.seq, u.age_ms), (1, 7));
        let mut d = Decoder::new();
        assert_eq!(d.apply(&u).unwrap(), s);
        assert!(d.has_snapshot());
    }
}

/// Invariant of the step: a chain of deltas gives the same snapshot as
/// the full one.
#[test]
fn deltas_give_the_same_snapshot_as_a_full_one() {
    let now = Instant::now();
    let mut s = busy(300);
    let mut e = Encoder::new(every_time()).unwrap();
    let mut d = Decoder::new();
    let first = e.encode(&s, 0, now).unwrap();
    d.apply(&first).unwrap();
    let mut delta_bytes = 0;
    for k in 1..=20 {
        step(&mut s, k);
        let u = e.encode(&s, 0, now).unwrap();
        assert!(!u.full);
        assert_eq!(u.seq, k + 1);
        delta_bytes += u.numbers.0.len();
        assert_eq!(d.apply(&u).unwrap(), s, "step {k}");
        // A fresh receiver of a full snapshot sees the same.
        let full = Encoder::new(every_time())
            .unwrap()
            .encode(&s, 0, now)
            .unwrap();
        assert_eq!(Decoder::new().apply(&full).unwrap(), s);
    }
    // Deltas are smaller than full snapshots.
    let full = Encoder::new(every_time())
        .unwrap()
        .encode(&s, 0, now)
        .unwrap();
    assert!(delta_bytes / 20 < full.numbers.0.len(), "{delta_bytes}");
    // An unchanged snapshot is one `keep`.
    let same = e.encode(&s, 0, now).unwrap();
    let tokens = zstd::bulk::decompress(&same.numbers.0, MAX_UPDATE).unwrap();
    assert_eq!(tokens, [KEEP]);
    assert!(same.strings.is_empty());
}

#[test]
fn every_kind_of_change_round_trips() {
    let now = Instant::now();
    let base = samples().remove(0);
    let mut changes: Vec<Snapshot> = Vec::new();
    let mut s = base.clone();
    s.collector.flows.clear();
    changes.push(s);
    let mut s = base.clone();
    s.names.0.clear();
    changes.push(s);
    let mut s = base.clone();
    s.collector
        .ifaces
        .insert(4242, s.collector.ifaces.values().next().unwrap().clone());
    changes.push(s);
    let mut s = base.clone();
    s.capture = None;
    changes.push(s);
    let mut s = base.clone();
    s.rules.rules.reverse();
    changes.push(s);
    let mut s = base.clone();
    s.rules.alerts.rate_mb = None;
    s.rules.limits[0].up_mb = Some(f64::MAX);
    changes.push(s);
    let mut s = base.clone();
    // Not UTF-8: goes as a byte string in the table.
    s.devices[0].name = crate::RawStr::from_bytes(vec![b'a', 0xff, 0xfe]);
    changes.push(s);
    changes.push(samples().remove(1));
    changes.push(base.clone());

    let mut e = Encoder::new(every_time()).unwrap();
    let mut d = Decoder::new();
    d.apply(&e.encode(&base, 0, now).unwrap()).unwrap();
    for (i, s) in changes.iter().enumerate() {
        let u = e.encode(s, 0, now).unwrap();
        assert!(!u.full);
        assert_eq!(&d.apply(&u).unwrap(), s, "change {i}");
    }
}

#[test]
fn traffic_goes_out_less_often() {
    let t0 = Instant::now();
    let mut s = busy(10);
    let mut e = Encoder::new(Settings::default()).unwrap();
    let mut d = Decoder::new();
    let first = d.apply(&e.encode(&s, 0, t0).unwrap()).unwrap();
    step(&mut s, 1);
    // One second later: everything but the traffic part.
    let got = d
        .apply(&e.encode(&s, 0, t0 + Duration::from_secs(1)).unwrap())
        .unwrap();
    assert_eq!(got.collector, first.collector);
    assert_eq!(got.rules, s.rules);
    assert_eq!(got.questions, s.questions);
    // Five seconds after the last traffic part: all of it.
    let got = d
        .apply(&e.encode(&s, 0, t0 + DEFAULT_TRAFFIC_EVERY).unwrap())
        .unwrap();
    assert_eq!(got, s);
    // A full snapshot always has the traffic part.
    step(&mut s, 2);
    e.force_full();
    let u = e.encode(&s, 0, t0 + DEFAULT_TRAFFIC_EVERY).unwrap();
    assert!(u.full);
    assert_eq!(Decoder::new().apply(&u).unwrap(), s);
    assert!(
        Encoder::new(Settings {
            traffic_every: MAX_TRAFFIC_EVERY + Duration::from_secs(1)
        })
        .is_err()
    );
}

#[test]
fn a_gap_needs_a_full_snapshot() {
    let now = Instant::now();
    let mut s = busy(5);
    let mut e = Encoder::new(every_time()).unwrap();
    let mut d = Decoder::new();
    let first = e.encode(&s, 0, now).unwrap();
    d.apply(&first).unwrap();
    // A full update always starts over, also one with an old seq.
    assert_eq!(d.apply(&first).unwrap(), busy(5));
    step(&mut s, 1);
    let _lost = e.encode(&s, 0, now).unwrap();
    step(&mut s, 2);
    let after = e.encode(&s, 0, now).unwrap();
    assert_eq!(d.apply(&after), Err(DeltaError::Gap));
    assert!(!d.has_snapshot());
    step(&mut s, 3);
    let next = e.encode(&s, 0, now).unwrap();
    assert_eq!(d.apply(&next), Err(DeltaError::NeedFull));
    assert!(!DeltaError::Gap.is_protocol_error());
    assert!(!DeltaError::NeedFull.is_protocol_error());
    assert!(DeltaError::BadTag.is_protocol_error());
    // The hub asks; the relay sends a full snapshot.
    e.force_full();
    let full = e.encode(&s, 0, now).unwrap();
    assert!(full.full);
    assert_eq!(d.apply(&full).unwrap(), s);
    step(&mut s, 4);
    assert_eq!(d.apply(&e.encode(&s, 0, now).unwrap()).unwrap(), s);
    // A delta with seq 0 or a full update with seq 0 is refused.
    let mut zero = full.clone();
    zero.seq = 0;
    assert_eq!(Decoder::new().apply(&zero), Err(DeltaError::BadSeq));
}

/// A decoder that outlives its encoder (the host reconnects, a UI
/// subscribes again) takes the full update of the new encoder.
#[test]
fn a_new_encoder_after_a_reconnect() {
    let now = Instant::now();
    let mut s = busy(5);
    let mut old = Encoder::new(every_time()).unwrap();
    let mut d = Decoder::new();
    for k in 0..50 {
        step(&mut s, k);
        d.apply(&old.encode(&s, 0, now).unwrap()).unwrap();
    }
    let mut new = Encoder::new(every_time()).unwrap();
    step(&mut s, 99);
    let first = new.encode(&s, 0, now).unwrap();
    assert_eq!(first.seq, 1);
    assert_eq!(d.apply(&first).unwrap(), s);
    step(&mut s, 100);
    assert_eq!(d.apply(&new.encode(&s, 0, now).unwrap()).unwrap(), s);
}

/// Design "What an observer on the network still sees": strings are
/// never compressed. A chosen DNS name next to a secret command line
/// gives the same number part whether it matches the secret or not.
#[test]
fn no_string_is_compressed() {
    let secret = "/opt/secret/bin/run --token=hunter2hunter2hunter2";
    let make = |dns: &str| {
        let mut s = samples().remove(0);
        let owner = s.collector.flows[0].owner.as_mut().unwrap();
        owner.details.as_mut().unwrap().exe = secret.into();
        s.collector.flows[0].host = Some(dns.into());
        s
    };
    // The same length; one guess matches all but the last character.
    let right = &format!("{}X", &secret[..secret.len() - 1]);
    let wrong = &"Q".repeat(secret.len());
    let now = Instant::now();
    let a = Encoder::new(Settings::default())
        .unwrap()
        .encode(&make(right), 0, now)
        .unwrap();
    let b = Encoder::new(Settings::default())
        .unwrap()
        .encode(&make(wrong), 0, now)
        .unwrap();
    assert_eq!(a.numbers, b.numbers);
    assert_eq!(a.numbers_len, b.numbers_len);
    let len = |u: &UpdateV1| u.strings.iter().map(|s| s.0.len()).sum::<usize>();
    assert_eq!(len(&a), len(&b));
    // The number part holds no string bytes.
    let tokens = zstd::bulk::decompress(&a.numbers.0, MAX_UPDATE).unwrap();
    for needle in [secret.as_bytes(), b"hunter2", b"ESTABLISHED", b"collector"] {
        assert!(!tokens.windows(needle.len()).any(|w| w == needle));
    }
    // Each string is in the table once, as it was.
    assert!(a.strings.iter().any(|s| s.0 == secret.as_bytes()));
    assert!(a.strings.iter().any(|s| s.0 == right.as_bytes()));
    let mut seen = std::collections::HashSet::new();
    assert!(a.strings.iter().all(|s| seen.insert(s.0.clone())));
}

/// The number part of the golden snapshots, and their tables, in hex:
/// the format v1 of the module documentation. It must never change.
#[test]
fn number_part_format_is_fixed() {
    let mut lines = String::new();
    for s in samples() {
        let mut t = Table::default();
        let tree = to_tree(&s).unwrap();
        let (added, tokens) = write(&mut t, |w| w.value(&tree, 0)).unwrap();
        lines += &hex(&tokens);
        lines.push('\n');
        for a in added {
            lines += &hex(&a.0);
            lines.push(' ');
        }
        lines.push('\n');
    }
    fixed_file(HostToHubV1::TYPE, "v1.numbers.hex", lines.as_bytes()).unwrap();
}

#[test]
fn varints_and_integers() {
    let mut t = Table::default();
    for (v, want) in [
        (Value::Integer(0u64.into()), "0300"),
        (Value::Integer(127u64.into()), "037f"),
        (Value::Integer(128u64.into()), "038001"),
        (Value::Integer(u64::MAX.into()), "03ffffffffffffffffff01"),
        (Value::Integer((-1i64).into()), "0400"),
        (
            Value::Integer((-1 - i128::from(u64::MAX)).try_into().unwrap()),
            "04ffffffffffffffffff01",
        ),
        (Value::Float(1.5), "053ff8000000000000"),
        (Value::Null, "00"),
        (Value::Bool(true), "02"),
    ] {
        let (_, tokens) = write(&mut t, |w| w.value(&v, 0)).unwrap();
        assert_eq!(hex(&tokens), want);
        let mut r = reader(&tokens, &[]);
        assert_eq!(r.value(0).unwrap(), v);
        assert_eq!(r.pos, tokens.len());
    }
    // Not the shortest form, or too long.
    for bad in [
        "038000",
        "03ffffffffffffffffff02",
        "03ffffffffffffffffffff01",
        "0380",
    ] {
        let b = crate::cbor::unhex(bad).unwrap();
        assert!(reader(&b, &[]).value(0).is_err(), "{bad}");
    }
}

fn reader<'a>(b: &'a [u8], new: &'a [Bytes]) -> Reader<'a> {
    Reader {
        b,
        pos: 0,
        table: Strings { old: &[], new },
        nodes: 0,
        bytes: 0,
    }
}

fn tokens(hex_str: &str) -> Vec<u8> {
    crate::cbor::unhex(&hex_str.replace(' ', "")).unwrap()
}

#[test]
fn bad_number_parts_are_refused() {
    let strings = [Bytes(b"a".to_vec()), Bytes(vec![0xff])];
    let base = Value::Array(vec![Value::Integer(1u64.into())]);
    let op = |hex_str: &str, base: Option<&Value>| {
        let b = tokens(hex_str);
        let mut r = reader(&b, &strings);
        r.op(base, 0)
    };
    assert_eq!(op("", None), Err(DeltaError::Truncated));
    assert_eq!(op("ff", None), Err(DeltaError::BadTag));
    // Ops need a base of the right kind.
    for o in ["10", "1100", "1200", "1300"] {
        assert_eq!(op(o, None), Err(DeltaError::BadTag), "{o}");
    }
    assert_eq!(op("1200", Some(&base)), Err(DeltaError::BadTag));
    assert_eq!(op("1101 1301 10", Some(&base)), Err(DeltaError::BadIndex));
    assert_eq!(
        op("1101 1300 10", Some(&base)).unwrap(),
        Value::Array(vec![Value::Integer(1u64.into())])
    );
    // An op inside a plain value.
    assert_eq!(op("0801 10", Some(&base)), Err(DeltaError::BadTag));
    // Strings: index, UTF-8.
    assert_eq!(op("0602", None), Err(DeltaError::BadIndex));
    assert_eq!(op("0601", None), Err(DeltaError::InvalidUtf8));
    assert_eq!(op("0701", None).unwrap(), Value::Bytes(vec![0xff]));
    // Counts and nesting.
    let mut many = vec![LIST];
    let mut w = Writer {
        table: &mut Table::default(),
        added: Vec::new(),
        out: Zeroizing::new(Vec::new()),
    };
    w.varint(MAX_LIST as u64 + 1);
    many.extend_from_slice(&w.out);
    assert_eq!(reader(&many, &[]).op(None, 0), Err(DeltaError::TooMany));
    let mut deep = [LIST, 1].repeat(MAX_DEPTH + 1);
    deep.push(NULL);
    assert_eq!(reader(&deep, &[]).op(None, 0), Err(DeltaError::TooDeep));
    let mut ok = [LIST, 1].repeat(MAX_DEPTH);
    ok.push(NULL);
    assert!(reader(&ok, &[]).op(None, 0).is_ok());
    assert_eq!(op("05 0000", None), Err(DeltaError::Truncated));
}

#[test]
fn repeated_indexes_and_keys_are_refused() {
    let list = Value::Array(vec![
        Value::Integer(1u64.into()),
        Value::Integer(2u64.into()),
    ]);
    let map = Value::Map(vec![
        (Value::Text("a".into()), Value::Integer(1u64.into())),
        (Value::Text("b".into()), Value::Integer(2u64.into())),
    ]);
    let strings = [Bytes(b"a".to_vec()), Bytes(b"b".to_vec())];
    let op = |hex_str: &str, base: Option<&Value>| {
        let b = tokens(hex_str);
        reader(&b, &strings).op(base, 0)
    };
    assert!(op("1102 1300 10 1301 10", Some(&list)).is_ok());
    assert_eq!(
        op("1102 1300 10 1300 10", Some(&list)),
        Err(DeltaError::Repeated)
    );
    assert!(op("1202 1300 10 1301 10", Some(&map)).is_ok());
    assert_eq!(
        op("1202 1301 10 1301 10", Some(&map)),
        Err(DeltaError::Repeated)
    );
    // A new key equal to a key taken with `at`.
    assert_eq!(
        op("1202 1300 10 0600 0300", Some(&map)),
        Err(DeltaError::Repeated)
    );
    // A new map with a key twice.
    assert_eq!(
        op("0902 0600 0300 0600 0301", None),
        Err(DeltaError::Repeated)
    );
    assert!(op("0902 0600 0300 0601 0301", None).is_ok());
}

/// Equal items (zeros in a history) take each base index once.
#[test]
fn equal_items_round_trip() {
    let now = Instant::now();
    let mut s = samples().remove(0);
    s.collector.total_history = vec![(0.0, 0.0); 6];
    let mut e = Encoder::new(every_time()).unwrap();
    let mut d = Decoder::new();
    d.apply(&e.encode(&s, 0, now).unwrap()).unwrap();
    s.collector
        .total_history
        .extend([(0.0, 0.0), (1.0, 0.0), (0.0, 0.0)]);
    assert_eq!(d.apply(&e.encode(&s, 0, now).unwrap()).unwrap(), s);
    s.collector.total_history.drain(..4);
    assert_eq!(d.apply(&e.encode(&s, 0, now).unwrap()).unwrap(), s);
}

/// Two keys of 5000 bytes with the same first 4096 bytes stay two keys,
/// in a full update and in a delta, as text and as bytes.
#[test]
fn long_keys_with_the_same_start_stay_different() {
    let now = Instant::now();
    let start = "é".repeat(2100); // 4200 bytes; a cut in a char must step back.
    let key = |tail: &str| -> RawStr { format!("{start}{tail:a<800}").into() };
    let raw = |tail: u8| RawStr::from_bytes([&[0xFF; 4200][..], &[tail; 800]].concat());
    for (a, b, c) in [(key("x"), key("y"), key("z")), (raw(1), raw(2), raw(3))] {
        assert_eq!(a.as_bytes()[..4096], b.as_bytes()[..4096]);
        let mut s = samples().remove(0);
        s.rules.exe_ids = BTreeMap::from([(a.clone(), 1), (b.clone(), 2)]);
        let mut e = Encoder::new(every_time()).unwrap();
        let mut d = Decoder::new();
        let got = d.apply(&e.encode(&s, 0, now).unwrap()).unwrap();
        assert_eq!(got.rules.exe_ids.len(), 2);
        assert_eq!(got.rules.exe_ids.values().sum::<u32>(), 3);
        for k in got.rules.exe_ids.keys() {
            assert!(k.as_bytes().len() <= MAX_STRING);
            assert!(k.as_bytes().starts_with(&a.as_bytes()[..4000]));
        }
        // The same cut each time: a delta adds a third key, keeps the others.
        s.rules.exe_ids.insert(c, 3);
        let got = d.apply(&e.encode(&s, 0, now).unwrap()).unwrap();
        assert_eq!(got.rules.exe_ids.len(), 3);
        assert_eq!(got.rules.exe_ids.values().sum::<u32>(), 6);
    }
    // The cut text is valid UTF-8 and has the suffix.
    let k = key("x");
    let c = cut(k.as_bytes(), true);
    let text = std::str::from_utf8(&c).unwrap();
    assert!(text.len() <= MAX_STRING && text.len() > MAX_STRING - CUT_SUFFIX - 4);
    assert_eq!(text.as_bytes()[text.len() - CUT_SUFFIX], b'~');
    assert_eq!(cut(b"short", true).as_ref(), b"short");
}

#[test]
fn floats_must_be_finite() {
    for bits in [
        f64::NAN.to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
    ] {
        let mut b = vec![FLOAT];
        b.extend_from_slice(&bits.to_be_bytes());
        assert_eq!(reader(&b, &[]).op(None, 0), Err(DeltaError::BadFloat));
    }
    // The sender writes a NaN rate as 0.
    let mut s = samples().remove(0);
    s.collector.flows[0].tx_rate = f64::NAN;
    s.collector.flows[0].rx_rate = f64::INFINITY;
    let u = Encoder::new(Settings::default())
        .unwrap()
        .encode(&s, 0, Instant::now())
        .unwrap();
    let got = Decoder::new().apply(&u).unwrap();
    assert_eq!(got.collector.flows[0].tx_rate, 0.0);
    assert_eq!(got.collector.flows[0].rx_rate, 0.0);
}

/// `keep` copies count: a small delta cannot make a tree over the limit.
#[test]
fn copies_count_against_the_tree_limit() {
    // A base over the byte limit (built here, not by a decoder): keeping
    // each item once is refused when the copies pass the limit.
    let n = MAX_TREE_BYTES / MAX_STRING + 10;
    let base = Value::Array(vec![Value::Text("x".repeat(MAX_STRING)); n]);
    let mut w = Writer {
        table: &mut Table::default(),
        added: Vec::new(),
        out: Zeroizing::new(Vec::new()),
    };
    w.out.push(LIST_PATCH);
    w.varint(n as u64);
    for i in 0..n {
        w.at(i);
        w.out.push(KEEP);
    }
    let b = w.out.to_vec();
    assert_eq!(
        reader(&b, &[]).op(Some(&base), 0),
        Err(DeltaError::TreeTooLarge)
    );
}

#[test]
fn table_limits() {
    let now = Instant::now();
    let s = samples().remove(1);
    let mut d = Decoder::new();
    let long = [Bytes(vec![b'a'; MAX_STRING + 1])];
    assert_eq!(
        d.apply_plain(1, true, &long, &[NULL]),
        Err(DeltaError::StringTooLong)
    );
    let many: Vec<Bytes> = (0..=MAX_STRINGS).map(|_| Bytes(Vec::new())).collect();
    assert_eq!(
        d.apply_plain(1, true, &many, &[NULL]),
        Err(DeltaError::TableFull)
    );
    // Not a snapshot.
    assert!(matches!(
        d.apply_plain(1, true, &[], &[NULL]),
        Err(DeltaError::Type(_))
    ));
    assert!(!d.has_snapshot());

    // A sender with a full table starts a new one with a full snapshot.
    let mut e = Encoder::new(every_time()).unwrap();
    d.apply(&e.encode(&s, 0, now).unwrap()).unwrap();
    let n = e.table.ids.len() as u64;
    for i in n..MAX_STRINGS as u64 {
        e.table.ids.insert(i.to_be_bytes().to_vec(), i);
    }
    let mut s2 = samples().remove(0);
    s2.rules.profile = "a new string".into();
    let u = e.encode(&s2, 0, now).unwrap();
    assert!(u.full);
    assert_eq!(d.apply(&u).unwrap(), s2);
    assert!(e.table.ids.len() < 1000);
}

#[test]
fn a_failed_write_takes_its_strings_back() {
    let mut t = Table::default();
    let ok = Value::Text("kept".into());
    write(&mut t, |w| w.value(&ok, 0)).unwrap();
    let bad = Value::Array(vec![
        Value::Text("new".into()),
        Value::Tag(1, Box::new(Value::Null)),
    ]);
    assert!(write(&mut t, |w| w.value(&bad, 0)).is_err());
    assert_eq!(t.ids.len(), 1);
    assert_eq!(t.bytes, 4);
}

#[test]
fn a_bad_update_changes_nothing() {
    let now = Instant::now();
    let mut s = busy(5);
    let mut e = Encoder::new(every_time()).unwrap();
    let mut d = Decoder::new();
    d.apply(&e.encode(&s, 0, now).unwrap()).unwrap();
    step(&mut s, 1);
    let good = e.encode(&s, 0, now).unwrap();
    let mut bad = good.clone();
    bad.numbers.0.truncate(bad.numbers.0.len() - 1);
    assert_eq!(d.apply(&bad), Err(DeltaError::Compression));
    let mut bad = good.clone();
    bad.numbers_len += 1;
    assert_eq!(d.apply(&bad), Err(DeltaError::Compression));
    let mut bad = good.clone();
    bad.numbers_len = MAX_UPDATE as u32 + 1;
    assert_eq!(d.apply(&bad), Err(DeltaError::TooLarge));
    let tokens = zstd::bulk::decompress(&good.numbers.0, MAX_UPDATE).unwrap();
    let mut extra = tokens.clone();
    extra.push(NULL);
    assert_eq!(
        d.apply_plain(good.seq, false, &good.strings, &extra),
        Err(DeltaError::TrailingBytes)
    );
    assert_eq!(d.apply(&good).unwrap(), s);
}

#[test]
fn random_truncated_and_damaged_number_parts_never_panic() {
    let now = Instant::now();
    let mut s = busy(4);
    let mut e = Encoder::new(every_time()).unwrap();
    let mut base = Decoder::new();
    let first = e.encode(&s, 0, now).unwrap();
    base.apply(&first).unwrap();
    step(&mut s, 1);
    let delta = e.encode(&s, 0, now).unwrap();
    let full_tokens = zstd::bulk::decompress(&first.numbers.0, MAX_UPDATE).unwrap();
    let delta_tokens = zstd::bulk::decompress(&delta.numbers.0, MAX_UPDATE).unwrap();

    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..3000 {
        let len = rng.below(200);
        let buf: Vec<u8> = (0..len).map(|_| (rng.next() % 24) as u8).collect();
        let _ = base.clone().apply_plain(2, false, &delta.strings, &buf);
        let _ = Decoder::new().apply_plain(1, true, &first.strings, &buf);
    }
    for len in 0..delta_tokens.len() {
        let _ = base
            .clone()
            .apply_plain(2, false, &delta.strings, &delta_tokens[..len]);
    }
    for len in (0..full_tokens.len()).step_by(11) {
        let _ = Decoder::new().apply_plain(1, true, &first.strings, &full_tokens[..len]);
    }
    for i in 0..delta_tokens.len() * 8 {
        let mut b = delta_tokens.clone();
        b[i / 8] ^= 1 << (i % 8);
        let _ = base.clone().apply_plain(2, false, &delta.strings, &b);
    }
    for i in (0..full_tokens.len() * 8).step_by(13) {
        let mut b = full_tokens.clone();
        b[i / 8] ^= 1 << (i % 8);
        let _ = Decoder::new().apply_plain(1, true, &first.strings, &b);
    }
    // Garbage in place of the zstd data.
    for i in (0..delta.numbers.0.len() * 8).step_by(3) {
        let mut u = delta.clone();
        u.numbers.0[i / 8] ^= 1 << (i % 8);
        let _ = base.clone().apply(&u);
    }
}

#[test]
fn times_go_as_ages() {
    let mut s = samples().remove(0);
    s.rules.rules[0].until = Some(1_000_100);
    s.devices[0].first_seen = 999_000;
    s.devices[0].last_seen = 1_000_000;
    let mut wire = s.clone();
    to_ages(&mut wire, 1_000_000);
    assert_eq!(wire.rules.rules[0].until, Some(100));
    assert_eq!(wire.devices[0].first_seen, 1_000);
    assert_eq!(wire.devices[0].last_seen, 0);
    // The receiver's clock is 50 s behind: the times are its own.
    let mut back = wire.clone();
    from_ages(&mut back, 999_950);
    assert_eq!(back.rules.rules[0].until, Some(1_000_050));
    assert_eq!(back.devices[0].first_seen, 998_950);
    // With the same clock the snapshot is the same.
    let mut same = wire;
    from_ages(&mut same, 1_000_000);
    assert_eq!(same, s);
    // An ended rule has 0 seconds left.
    let mut old = s.clone();
    old.rules.rules[0].until = Some(5);
    to_ages(&mut old, 1_000_000);
    assert_eq!(old.rules.rules[0].until, Some(0));
}

#[test]
fn the_update_is_a_host_to_hub_message() {
    let now = Instant::now();
    let u = Encoder::new(Settings::default())
        .unwrap()
        .encode(&samples().remove(0), 0, now)
        .unwrap();
    let env = HostToHubV1::Update(u.clone()).to_envelope(1).unwrap();
    let bytes = crate::net::write_update(&[env]).unwrap();
    let envs = crate::net::read_update(&bytes).unwrap();
    let HostToHubV1::Update(back) = HostToHubV1::from_envelope(&envs[0], 1).unwrap() else {
        panic!("not an update");
    };
    assert_eq!(back, u);
    assert_eq!(HostToHubV1::TYPE, "sockowl/net/host-to-hub");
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

/// The encoder refuses what the receiver would refuse, and commits
/// nothing: the next update is full and has the next seq.
#[test]
fn the_encoder_checks_the_limits_of_the_receiver() {
    let now = Instant::now();
    let mut e = Encoder::new(every_time()).unwrap();
    let small = busy(3);
    e.encode(&small, 0, now).unwrap();

    // Over the node limit of the receiver's tree.
    let huge = busy(MAX_TREE_NODES / 100);
    assert_eq!(
        to_tree(&huge).map(|t| sent_size(&t).0 > MAX_TREE_NODES),
        Ok(true)
    );
    assert_eq!(e.encode(&huge, 0, now), Err(DeltaError::TreeTooLarge));

    // Strings over one transport update: 1 500 distinct strings of 4 KiB
    // (6 MiB) fit the table, not the update.
    let mut big = busy(1500);
    for (i, f) in big.collector.flows.iter_mut().enumerate() {
        let mut name = format!("{i:08}").into_bytes();
        name.resize(MAX_STRING, b'x');
        f.host = Some(crate::RawStr::from_bytes(name));
    }
    assert_eq!(e.encode(&big, 0, now), Err(DeltaError::TooLarge));

    let next = e.encode(&small, 0, now).unwrap();
    assert!(next.full);
    assert_eq!(next.seq, 2);
}

/// [`UpdateV1::wire_len_bound`] is an upper bound of the real bytes, also
/// with the longest host id towards a UI.
#[test]
fn the_wire_length_bound_holds() {
    use crate::net::{HubToUiV1, write_update};
    let now = Instant::now();
    let mut u = Encoder::new(Settings::default())
        .unwrap()
        .encode(&busy(50), u64::MAX, now)
        .unwrap();
    u.seq = u64::MAX;
    u.numbers_len = u32::MAX;
    let host = crate::event::ActorId::new(&"h".repeat(crate::event::MAX_ACTOR_ID)).unwrap();
    for env in [
        HostToHubV1::Update(u.clone()).to_envelope(1).unwrap(),
        HubToUiV1::Host {
            host: host.clone(),
            update: u.clone(),
        }
        .to_envelope(1)
        .unwrap(),
    ] {
        let real = write_update(&[env]).unwrap().len();
        assert!(real <= u.wire_len_bound(), "{real} {}", u.wire_len_bound());
    }
}
