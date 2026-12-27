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
    while let Ok((n, _)) = r.feed(rest, Instant::now()) {
        if n == 0 {
            break;
        }
        rest = &rest[n..];
    }
});
