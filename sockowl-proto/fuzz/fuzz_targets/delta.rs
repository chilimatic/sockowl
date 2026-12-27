//! The delta decoder: a delta number part against the tree of a golden
//! snapshot.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sockowl_proto::delta::{Decoder, Encoder, Settings, Snapshot};
use std::sync::OnceLock;
use std::time::Instant;

fn base() -> &'static (Decoder, Vec<sockowl_proto::cbor::Bytes>) {
    static BASE: OnceLock<(Decoder, Vec<sockowl_proto::cbor::Bytes>)> = OnceLock::new();
    BASE.get_or_init(|| {
        let line = include_str!("../../testdata/sockowl/local/snapshot/v4.jsonl")
            .lines()
            .next()
            .expect("a golden snapshot");
        let s: Snapshot = serde_json::from_str(line).expect("the golden snapshot decodes");
        let mut e = Encoder::new(Settings::default()).expect("default settings");
        let u = e
            .encode(&s, 0, Instant::now())
            .expect("the snapshot encodes");
        let mut d = Decoder::new();
        d.apply(&u).expect("the full update applies");
        (d, u.strings)
    })
}

fuzz_target!(|data: &[u8]| {
    let (d, strings) = base();
    // With and without new strings in the table.
    let _ = d.clone().apply_plain(2, false, &[], data);
    let _ = d.clone().apply_plain(2, false, strings, data);
});
