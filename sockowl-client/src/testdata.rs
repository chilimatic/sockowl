//! Test frames for the tests of this crate and of `sockowl` (feature
//! `test-util`).

use std::time::SystemTime;

use crate::packet::{Captured, RawPacket};

/// Ethernet + IPv4 + TCP SYN 10.0.0.2:40000 -> 1.1.1.1:443.
pub fn tcp_syn() -> Vec<u8> {
    let mut b = vec![0u8; 54];
    b[0..6].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    b[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    b[12..14].copy_from_slice(&[0x08, 0x00]);
    b[14] = 0x45;
    b[16..18].copy_from_slice(&40u16.to_be_bytes());
    b[22] = 64;
    b[23] = 6;
    b[26..30].copy_from_slice(&[10, 0, 0, 2]);
    b[30..34].copy_from_slice(&[1, 1, 1, 1]);
    b[34..36].copy_from_slice(&40000u16.to_be_bytes());
    b[36..38].copy_from_slice(&443u16.to_be_bytes());
    b[38..42].copy_from_slice(&1000u32.to_be_bytes());
    b[46] = 0x50;
    b[47] = 0x02;
    b[48..50].copy_from_slice(&64240u16.to_be_bytes());
    b
}

/// An IPv4 TCP frame from 10.0.0.2:40000 (client) or 1.1.1.1:80.
pub fn tcp_frame(client: bool, seq: u32, flags: u8, payload: &[u8]) -> Captured {
    let mut d = vec![0u8; 12];
    d.extend_from_slice(&[0x08, 0x00]);
    let total = (20 + 20 + payload.len()) as u16;
    let (src, dst) = if client {
        ([10, 0, 0, 2], [1, 1, 1, 1])
    } else {
        ([1, 1, 1, 1], [10, 0, 0, 2])
    };
    let (sport, dport) = if client {
        (40000u16, 80u16)
    } else {
        (80, 40000)
    };
    d.extend_from_slice(&[0x45, 0]);
    d.extend_from_slice(&total.to_be_bytes());
    d.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0]);
    d.extend_from_slice(&src);
    d.extend_from_slice(&dst);
    d.extend_from_slice(&sport.to_be_bytes());
    d.extend_from_slice(&dport.to_be_bytes());
    d.extend_from_slice(&seq.to_be_bytes());
    d.extend_from_slice(&[0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0]);
    d.extend_from_slice(payload);
    let orig_len = d.len() as u32;
    Captured::from_raw(RawPacket {
        time: SystemTime::now(),
        ifindex: 1,
        egress: client,
        orig_len,
        data: d,
    })
}
