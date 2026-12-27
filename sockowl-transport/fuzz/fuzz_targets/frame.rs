//! The frame decoder and the stream reader of the transport messages.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sockowl_transport::StreamReader;
use sockowl_transport::frame::decode;
use std::time::Instant;

fuzz_target!(|data: &[u8]| {
    let _ = decode(data);
    let mut r = StreamReader::transport();
    let mut rest = data;
    // Keep feeding after an error too: a closed reader must refuse.
    let mut failed = false;
    while !rest.is_empty() {
        match r.feed(rest, Instant::now()) {
            Ok((n, _)) => {
                assert!(!failed && n > 0);
                rest = &rest[n..];
            }
            Err(_) if failed => break,
            Err(_) => failed = true,
        }
    }
});
