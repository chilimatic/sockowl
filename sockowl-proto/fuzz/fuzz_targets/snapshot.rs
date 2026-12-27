//! The decoder of full snapshots: as a whole network update (envelopes,
//! `HostToHub`, zstd, number part), and as a number part alone.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sockowl_proto::cbor::Bytes;
use sockowl_proto::delta::Decoder;
use sockowl_proto::net::{HostToHubV1, read_update};

fuzz_target!(|data: &[u8]| {
    if let Ok(envs) = read_update(data) {
        let mut d = Decoder::new();
        for e in &envs {
            if let Ok(HostToHubV1::Update(u)) = HostToHubV1::from_envelope(e, 1) {
                let _ = d.apply(&u);
            }
        }
    }
    // The number part alone, with a small table of text and bytes.
    let strings = [
        Bytes(b"collector".to_vec()),
        Bytes(b"flows".to_vec()),
        Bytes(vec![0xff, 0xfe]),
    ];
    let _ = Decoder::new().apply_plain(1, true, &strings, data);
});
