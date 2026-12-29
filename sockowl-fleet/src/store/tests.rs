use super::*;
use crate::keys::tests::TempDir;
use std::time::Instant;

const PARTS: [&str; 2] = ["timestamps", "manifest"];

fn root(seed: u8) -> Secret {
    Secret::from_bytes([seed; 32])
}

fn open(dir: &Path, seed: u8) -> Store {
    Store::open(
        dir,
        StoreKey::derive(&root(seed), HUB_STORE_CONTEXT),
        &PARTS,
    )
    .unwrap()
}

fn value(n: u64) -> Vec<u8> {
    cbor::to_vec(&(n, "value")).unwrap()
}

fn put(s: &Store, part: &str, key: Key, plain: &[u8]) {
    let mut b = s.batch();
    b.put(part, &key, plain).unwrap();
    b.commit().unwrap();
}

#[test]
fn keys_keep_stream_order() {
    let k = Key::new([7; 32], 0x0102);
    let b = k.to_bytes();
    assert_eq!(b.len(), KEY_LEN);
    assert_eq!(&b[32..], &[0, 0, 0, 0, 0, 0, 1, 2]);
    assert_eq!(Key::from_bytes(&b), Some(k));
    assert!(Key::new([7; 32], 1).to_bytes() < Key::new([7; 32], 256).to_bytes());
    assert_eq!(Key::from_bytes(&b[1..]), None);
}

#[test]
fn store_and_model_keys_differ() {
    let r = root(1);
    let a = StoreKey::derive(&r, HUB_STORE_CONTEXT);
    let b = StoreKey::derive(&r, HUB_MODEL_MAC_CONTEXT);
    assert_ne!(*a.0, *b.0);
    assert_ne!(*a.0, *r.expose());
    assert_eq!(format!("{a:?}"), "StoreKey(..)");
}

#[test]
fn values_survive_a_reopen_and_scan_in_order() {
    let t = TempDir::new("store-reopen");
    let dir = t.0.join("store");
    {
        let s = open(&dir, 1);
        let mut b = s.batch();
        for seq in [3u64, 1, 2] {
            b.put("timestamps", &Key::new([1; 32], seq), &value(seq))
                .unwrap();
        }
        b.put("timestamps", &Key::new([2; 32], 0), &value(9))
            .unwrap();
        b.commit().unwrap();
    }
    let s = open(&dir, 1);
    let got = s.get("timestamps", &Key::new([1; 32], 2)).unwrap().unwrap();
    assert_eq!(&got[..], &value(2)[..]);
    let seqs: Vec<u64> = s
        .scan("timestamps", Some(&[1; 32]), 100)
        .unwrap()
        .into_iter()
        .map(|e| e.unwrap().0.seq)
        .collect();
    assert_eq!(seqs, [1, 2, 3]);
    assert_eq!(s.scan("timestamps", None, 100).unwrap().len(), 4);
    assert_eq!(s.scan("timestamps", None, 2).unwrap().len(), 2);
    let (k, v) = s.last("timestamps", &[1; 32]).unwrap().unwrap().unwrap();
    assert_eq!((k.seq, &v[..]), (3, &value(3)[..]));
    assert!(s.last("manifest", &[1; 32]).unwrap().is_none());
    assert!(s.get("manifest", &Key::new([1; 32], 2)).unwrap().is_none());
    let mut b = s.batch();
    b.remove("timestamps", &Key::new([1; 32], 3)).unwrap();
    b.commit().unwrap();
    assert!(
        s.get("timestamps", &Key::new([1; 32], 3))
            .unwrap()
            .is_none()
    );
    assert!(s.disk_space() > 0);
}

#[test]
fn a_changed_byte_fails_its_tag() {
    let t = TempDir::new("store-tag");
    let s = open(&t.0.join("s"), 1);
    let k = Key::new([1; 32], 0);
    put(&s, "timestamps", k, &value(1));
    for at in [0, NONCE_LEN + 1, usize::MAX] {
        s.flip_for_tests("timestamps", &k, at).unwrap();
        let e = s.get("timestamps", &k).unwrap_err();
        assert!(matches!(e, StoreError::Tag { .. }), "{e}");
        assert!(e.is_damage());
        s.flip_for_tests("timestamps", &k, at).unwrap();
        assert!(s.get("timestamps", &k).is_ok());
    }
}

#[test]
fn a_value_cannot_move_to_another_key_or_partition() {
    let t = TempDir::new("store-move");
    let s = open(&t.0.join("s"), 1);
    let k = Key::new([1; 32], 0);
    put(&s, "timestamps", k, &value(1));
    let raw = s
        .part("timestamps")
        .unwrap()
        .get(k.to_bytes())
        .unwrap()
        .unwrap();
    let other = Key::new([1; 32], 1);
    s.insert_raw_for_tests("timestamps", &other.to_bytes(), &raw)
        .unwrap();
    s.insert_raw_for_tests("manifest", &k.to_bytes(), &raw)
        .unwrap();
    assert!(matches!(
        s.get("timestamps", &other),
        Err(StoreError::Tag { .. })
    ));
    assert!(matches!(s.get("manifest", &k), Err(StoreError::Tag { .. })));
    // The scan goes on after a damaged entry.
    let all = s.scan("timestamps", None, 10).unwrap();
    assert_eq!(all.len(), 2);
    assert!(all[0].is_ok() && all[1].is_err());
}

#[test]
fn another_root_key_reads_nothing() {
    let t = TempDir::new("store-key");
    let dir = t.0.join("s");
    let k = Key::new([1; 32], 0);
    {
        let s = open(&dir, 1);
        put(&s, "manifest", k, &value(1));
    }
    let s = open(&dir, 2);
    assert!(matches!(s.get("manifest", &k), Err(StoreError::Tag { .. })));
}

#[test]
fn bad_keys_and_values_are_refused() {
    let t = TempDir::new("store-bad");
    let s = open(&t.0.join("s"), 1);
    s.insert_raw_for_tests("timestamps", b"short", &[0u8; 64])
        .unwrap();
    let e = s
        .scan("timestamps", None, 10)
        .unwrap()
        .remove(0)
        .unwrap_err();
    assert!(matches!(e, StoreError::BadKey { len: 5, .. }), "{e}");
    assert!(e.is_damage());
    let k = Key::new([3; 32], 0);
    s.insert_raw_for_tests("timestamps", &k.to_bytes(), &[0u8; 10])
        .unwrap();
    assert!(matches!(
        s.get("timestamps", &k),
        Err(StoreError::Size { .. })
    ));

    let mut b = s.batch();
    // Not CBOR, CBOR with bytes after it, too large.
    for plain in [
        vec![0xff],
        [value(1), vec![0]].concat(),
        vec![0; MAX_VALUE + 1],
    ] {
        let e = b.put("timestamps", &k, &plain).unwrap_err();
        assert!(
            matches!(e, StoreError::Cbor { .. } | StoreError::Size { .. }),
            "{e}"
        );
    }
    assert!(matches!(
        b.put("nope", &k, &value(1)),
        Err(StoreError::Partition(_))
    ));
}

#[test]
fn unsafe_directories_and_names_are_refused() {
    let t = TempDir::new("store-dir");
    let open_at = |d: &Path, parts: &[&'static str]| {
        Store::open(d, StoreKey::derive(&root(1), HUB_STORE_CONTEXT), parts)
    };
    let open_dir = t.0.join("open");
    fs::create_dir(&open_dir).unwrap();
    fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        open_at(&open_dir, &PARTS),
        Err(StoreError::Unsafe { .. })
    ));
    let link = t.0.join("link");
    let real = t.0.join("real");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(matches!(
        open_at(&link, &PARTS),
        Err(StoreError::Unsafe { .. })
    ));
    let file = t.0.join("file");
    fs::write(&file, b"x").unwrap();
    assert!(matches!(
        open_at(&file, &PARTS),
        Err(StoreError::Unsafe { .. })
    ));
    for bad in [&["Big"][..], &[""], &["a/b"], &["dup", "dup"]] {
        assert!(matches!(
            open_at(&t.0.join("names"), bad),
            Err(StoreError::Partition(_))
        ));
    }
    // A new directory gets mode 0700.
    let made = t.0.join("made");
    drop(open_at(&made, &PARTS).unwrap());
    assert_eq!(crate::keys::tests::mode(&made), 0o700);
}

#[test]
fn a_second_open_is_refused() {
    let t = TempDir::new("store-lock");
    let dir = t.0.join("s");
    let _s = open(&dir, 1);
    let e = Store::open(&dir, StoreKey::derive(&root(1), HUB_STORE_CONTEXT), &PARTS).unwrap_err();
    assert!(matches!(e, StoreError::Db(_)), "{e}");
}

/// The storage benchmark of the design, with XChaCha20-Poly1305:
/// `cargo test --release -p sockowl-fleet store::tests::benchmark -- --ignored --nocapture`.
#[test]
#[ignore = "benchmark; run by hand"]
fn benchmark() {
    const EVENTS: u64 = 200_000;
    let plain = cbor::to_vec(&sockowl_proto::cbor::Bytes(vec![7u8; 290])).unwrap();
    for batch in [100u64, 1000] {
        let mut rates = Vec::new();
        let mut p99s = Vec::new();
        let mut scans = Vec::new();
        for run in 0..3 {
            let t = TempDir::new(&format!("store-bench-{batch}-{run}"));
            let s = open(&t.0.join("s"), 1);
            let mut commits = Vec::new();
            let t0 = Instant::now();
            for start in (0..EVENTS).step_by(batch as usize) {
                let mut b = s.batch();
                for seq in start..start + batch {
                    b.put("timestamps", &Key::new([1; 32], seq), &plain)
                        .unwrap();
                }
                let c = Instant::now();
                b.commit().unwrap();
                commits.push(c.elapsed());
            }
            let secs = t0.elapsed().as_secs_f64();
            commits.sort();
            rates.push(EVENTS as f64 / secs);
            p99s.push(commits[commits.len() * 99 / 100]);
            let t1 = Instant::now();
            let n = s.scan("timestamps", None, usize::MAX).unwrap().len();
            assert_eq!(n as u64, EVENTS);
            scans.push(EVENTS as f64 / t1.elapsed().as_secs_f64());
        }
        let med = |v: &mut Vec<f64>| {
            v.sort_by(f64::total_cmp);
            v[1]
        };
        p99s.sort();
        println!(
            "batch {batch}: {:.0} writes/s, p99 commit {:?}, scan {:.0}/s",
            med(&mut rates),
            p99s[1],
            med(&mut scans)
        );
    }
}
