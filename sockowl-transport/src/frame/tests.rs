use super::*;
use sockowl_proto::cbor::{hex, unhex};
use std::path::PathBuf;
use std::time::Duration;

fn small() -> SizeClasses {
    SizeClasses::new(&[64, 128]).unwrap()
}

#[test]
fn encode_pads_to_the_class_and_decodes() {
    let c = SizeClasses::default();
    for class in crate::pad::DEFAULT_CLASSES {
        for n in [class - FRAME_HEADER - 1, class - FRAME_HEADER] {
            let body = vec![0xab; n];
            let f = encode(Kind::Data, false, 7, &body, &c).unwrap();
            assert_eq!(f.len(), class);
            let d = decode(&f).unwrap();
            assert_eq!(
                d,
                Frame {
                    kind: Kind::Data,
                    more: false,
                    seq: 7,
                    body: &body
                }
            );
        }
        let over = vec![1; class - FRAME_HEADER + 1];
        match encode(Kind::Data, false, 0, &over, &c) {
            Ok(f) => assert!(f.len() > class),
            Err(e) => assert!(matches!(e, FrameError::TooLarge) && class == MAX_FRAME),
        }
    }
    let hb = encode(Kind::Heartbeat, false, 0, &[], &c).unwrap();
    assert_eq!(hb.len(), 1024);
}

#[test]
fn bad_frames_are_refused() {
    let c = small();
    let good = encode(Kind::Data, true, 1, b"abc", &c).unwrap();
    assert!(decode(&good).is_ok());
    let cases: [(usize, u8, &str); 5] = [
        (0, 2, "version"),
        (1, 0, "kind 0"),
        (1, 3, "kind 3"),
        (2, 0x02, "flag"),
        (3, 1, "reserved"),
    ];
    for (i, v, what) in cases {
        let mut b = good.clone();
        b[i] = v;
        assert!(matches!(decode(&b), Err(FrameError::Malformed)), "{what}");
    }
    let mut b = good.clone();
    b[63] = 1;
    assert!(matches!(decode(&b), Err(FrameError::BadPadding)));
    let mut b = good.clone();
    b[12..16].copy_from_slice(&49u32.to_be_bytes());
    assert!(matches!(decode(&b), Err(FrameError::TooLarge)));
    b[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(decode(&b), Err(FrameError::TooLarge)));
    assert!(matches!(
        decode(&good[..FRAME_HEADER - 1]),
        Err(FrameError::Malformed)
    ));
    assert!(matches!(
        decode(&vec![0; MAX_FRAME + 1]),
        Err(FrameError::TooLarge)
    ));
    // A heartbeat with a body or a flag, a data frame without a body.
    let mut hb = encode(Kind::Heartbeat, false, 0, &[], &c).unwrap();
    hb[2] = FLAG_MORE;
    assert!(matches!(decode(&hb), Err(FrameError::Malformed)));
    let mut d = encode(Kind::Data, false, 0, b"x", &c).unwrap();
    d[12..16].copy_from_slice(&0u32.to_be_bytes());
    d[16] = 0;
    assert!(matches!(decode(&d), Err(FrameError::Malformed)));
    assert!(encode(Kind::Data, false, 0, &[], &c).is_err());
    assert!(encode(Kind::Heartbeat, false, 0, b"x", &c).is_err());
    assert!(encode(Kind::Heartbeat, true, 0, &[], &c).is_err());
}

/// A small deterministic PRNG (xorshift64*).
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn random_truncated_and_damaged_frames_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..5000 {
        let len = rng.below(2 * 128 + 1);
        let mut buf: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if rng.below(2) == 0 && len >= 4 {
            buf[..4].copy_from_slice(&[1, 2, 0, 0]);
        }
        let _ = decode(&buf);
    }
    let good = encode(Kind::Data, false, 3, b"hello", &small()).unwrap();
    // A cut in the header or the body is refused; a cut in the padding
    // gives the same frame (the AEAD tag protects the length on the wire).
    for len in 0..good.len() {
        match decode(&good[..len]) {
            Ok(f) => assert!(len >= FRAME_HEADER + 5 && f.body == b"hello"),
            Err(_) => assert!(len < FRAME_HEADER + 5),
        }
    }
    // Every bit flip in the header or the padding is refused, except in the
    // sequence number, the body, the "more" flag and a length that grows
    // into the zero padding (the channel checks the sequence; the AEAD tag
    // protects all of it on the wire).
    for i in 0..good.len() * 8 {
        let mut b = good.clone();
        b[i / 8] ^= 1 << (i % 8);
        let byte = i / 8;
        let in_seq = (4..12).contains(&byte);
        let in_body = (16..21).contains(&byte);
        let more = i == 2 * 8;
        let may_pass = in_seq || in_body || more;
        match decode(&b) {
            Ok(f) if (12..16).contains(&byte) => {
                assert!(f.body.starts_with(b"hello") && crate::pad::is_zero(&f.body[5..]))
            }
            Ok(f) => assert!(may_pass, "flip at byte {byte} passed: {f:?}"),
            Err(_) => assert!(!may_pass || (12..16).contains(&byte)),
        }
    }
}

#[test]
fn prefix_round_trip_and_limits() {
    assert_eq!(prefixed(&[9; 3]).unwrap(), vec![0, 3, 9, 9, 9]);
    assert!(prefixed(&[]).is_err());
    assert!(prefixed(&vec![0; MAX_NOISE_MESSAGE + 1]).is_err());
    assert_eq!(
        prefixed(&vec![0; MAX_NOISE_MESSAGE]).unwrap()[..2],
        [0xff, 0xff]
    );
}

#[test]
fn stream_reader_any_split_and_stops_at_the_end() {
    let now = Instant::now();
    let mut wire = prefixed(&[1; 40]).unwrap();
    wire.extend(prefixed(&[2; 33]).unwrap());
    for step in 1..wire.len() {
        let mut r = StreamReader::new(32, 40, None);
        let mut got = Vec::new();
        for chunk in wire.chunks(step) {
            let mut c = chunk;
            while !c.is_empty() {
                let (n, m) = r.feed(c, now).unwrap();
                assert!(n > 0);
                c = &c[n..];
                got.extend(m);
            }
        }
        assert_eq!(got, vec![vec![1; 40], vec![2; 33]]);
        assert!(!r.is_partial());
    }
    // It takes no byte of the next message.
    let mut r = StreamReader::new(32, 40, None);
    let (n, m) = r.feed(&wire, now).unwrap();
    assert_eq!((n, m.map(|m| m.len())), (42, Some(40)));
}

#[test]
fn stream_reader_refuses_bad_lengths_at_once() {
    let now = Instant::now();
    let mut r = StreamReader::transport();
    assert!(matches!(r.feed(&[0, 0], now), Err(FrameError::Malformed)));
    let mut r = StreamReader::transport();
    let big = u16::try_from(MAX_TRANSPORT + 1).unwrap().to_be_bytes();
    assert!(matches!(r.feed(&big, now), Err(FrameError::TooLarge)));
    let mut r = StreamReader::transport();
    let small = u16::try_from(MIN_TRANSPORT - 1).unwrap().to_be_bytes();
    assert!(matches!(r.feed(&small, now), Err(FrameError::Malformed)));
    let mut r = StreamReader::initiation(now);
    let other = u16::try_from(MSG1_LEN + 1).unwrap().to_be_bytes();
    assert!(matches!(r.feed(&other, now), Err(FrameError::TooLarge)));
    let mut r = StreamReader::response(now);
    let m1 = u16::try_from(MSG1_LEN).unwrap().to_be_bytes();
    assert!(matches!(r.feed(&m1, now), Err(FrameError::TooLarge)));
}

#[test]
fn slow_sender_of_message1_times_out() {
    let t0 = Instant::now();
    let msg = prefixed(&[7; MSG1_LEN]).unwrap();
    // In time: one byte every 10 ms.
    let mut r = StreamReader::initiation(t0);
    let mut out = None;
    for (i, b) in msg.iter().enumerate() {
        let (_, m) = r
            .feed(&[*b], t0 + Duration::from_millis(10 * i as u64))
            .unwrap();
        out = out.or(m);
    }
    assert_eq!(out.unwrap().len(), MSG1_LEN);
    // Too slow: one byte every 100 ms passes the deadline on the way.
    let mut r = StreamReader::initiation(t0);
    let mut res = Ok(());
    for (i, b) in msg.iter().enumerate() {
        if let Err(e) = r.feed(&[*b], t0 + Duration::from_millis(100 * i as u64)) {
            res = Err(e);
            break;
        }
    }
    assert!(matches!(res, Err(FrameError::Timeout)));
    // No bytes at all: the timer check closes it.
    let r = StreamReader::initiation(t0);
    assert!(r.check(t0 + ACCEPT_TIMEOUT).is_ok());
    assert!(matches!(
        r.check(t0 + ACCEPT_TIMEOUT + Duration::from_millis(1)),
        Err(FrameError::Timeout)
    ));
    // The initiator waits for message 2 at most the handshake timeout.
    let r = StreamReader::response(t0);
    assert!(
        r.check(t0 + HANDSHAKE_TIMEOUT + Duration::from_millis(1))
            .is_err()
    );
    // The transport reader has no deadline.
    assert!(
        StreamReader::transport()
            .check(t0 + Duration::from_secs(1 << 20))
            .is_ok()
    );
}

#[test]
fn versioned_type() {
    assert_eq!(FrameV1::TYPE, "sockowl/transport/frame");
    assert_eq!(FrameV1::VERSION, 1);
}

// Golden bytes of frame format v1 with the classes 64 and 128.

fn golden_frames() -> Vec<(&'static str, Vec<u8>)> {
    let c = small();
    let body: Vec<u8> = (0..150u8).collect();
    let chunk = c.largest() - FRAME_HEADER;
    vec![
        (
            "heartbeat",
            encode(Kind::Heartbeat, false, 0, &[], &c).unwrap(),
        ),
        (
            "data",
            encode(Kind::Data, false, 1, b"sockowl", &c).unwrap(),
        ),
        (
            "split1",
            encode(Kind::Data, true, 2, &body[..chunk], &c).unwrap(),
        ),
        (
            "split2",
            encode(Kind::Data, false, 3, &body[chunk..], &c).unwrap(),
        ),
        (
            "maxseq",
            encode(Kind::Data, false, u64::MAX, &[0xff], &c).unwrap(),
        ),
        ("prefixed", prefixed(b"noise").unwrap()),
    ]
}

#[test]
fn golden_frame_v1() {
    let frames = golden_frames();
    let text: String = frames
        .iter()
        .map(|(name, b)| format!("{name} {}\n", hex(b)))
        .collect();
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/sockowl/transport/frame/v1.hex");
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
    assert_eq!(stored, text, "frame format v1 changed: make a new version");
    // The stored frames decode, and the split update joins again.
    let mut joined = Vec::new();
    for line in stored.lines() {
        let (name, h) = line.split_once(' ').unwrap();
        let b = unhex(h).unwrap();
        if name == "prefixed" {
            continue;
        }
        let f = decode(&b).unwrap();
        if name.starts_with("split") {
            joined.extend_from_slice(f.body);
        }
    }
    assert_eq!(joined, (0..150u8).collect::<Vec<_>>());
}

#[test]
fn stream_reader_stays_closed_after_an_error() {
    let now = Instant::now();
    let mut r = StreamReader::transport();
    assert!(matches!(r.feed(&[0, 0], now), Err(FrameError::Malformed)));
    let good = prefixed(&[1; MIN_TRANSPORT]).unwrap();
    assert!(matches!(r.feed(&good, now), Err(FrameError::Closed)));
    assert!(matches!(r.feed(&[], now), Err(FrameError::Closed)));
}
