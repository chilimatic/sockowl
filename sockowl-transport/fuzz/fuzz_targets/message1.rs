//! Message 1 parsing and the responder checks up to the Noise read.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sockowl_fleet::Secret;
use sockowl_transport::handshake::Initiation;
use sockowl_transport::{MemoryTimestampStore, Responder, StaticKey, Tai64N};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::Instant;

static STATE: Mutex<Option<(Responder, u32)>> = Mutex::new(None);

fuzz_target!(|data: &[u8]| {
    let _ = Initiation::parse(data);
    let mut guard = STATE.lock().unwrap();
    let (responder, n) = guard.get_or_insert_with(|| {
        let key = StaticKey::new(Secret::from_bytes([2; 32])).unwrap();
        (Responder::new(key), 0)
    });
    // A new source address each time, so the rate limit does not hide the
    // parser.
    *n = n.wrapping_add(1);
    let src = IpAddr::V4(Ipv4Addr::from(*n));
    let store = MemoryTimestampStore::default();
    let _ = responder.read_initiation(data, src, Instant::now(), Tai64N::now(), &store);
});
