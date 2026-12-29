//! A captured packet: as it leaves the monitor ([`RawPacket`]) and as the
//! UI keeps it, decoded ([`Captured`]).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sockowl_common::PacketEvent;

use crate::decode::{Decoded, decode};

/// One captured packet as it leaves the monitor. The UI decodes it.
#[derive(Clone, Debug, PartialEq)]
pub struct RawPacket {
    pub time: SystemTime,
    pub ifindex: u32,
    pub egress: bool,
    /// Original length on the wire, including the Ethernet header.
    pub orig_len: u32,
    /// Ethernet-framed bytes.
    pub data: Vec<u8>,
}

pub struct Captured {
    pub time: SystemTime,
    pub ifindex: u32,
    pub egress: bool,
    /// Original length on the wire, including the Ethernet header.
    pub orig_len: u32,
    /// Ethernet-framed bytes, at most CAPTURE_LEN (+14 if a header was added).
    pub data: Vec<u8>,
    pub decoded: Decoded,
    /// Protocol, addresses and ports, for the display filter.
    pub fields: crate::pfilter::Fields,
}

/// Builds a packet from a ring buffer event. Devices without a link layer
/// get a dummy Ethernet header (zero MACs) so every packet in a capture,
/// and in the .pcap file, has the same framing.
pub fn raw_packet(ev: &PacketEvent, mono_to_wall: i128) -> RawPacket {
    let cap = (ev.cap_len as usize).min(ev.data.len());
    let mut data = Vec::with_capacity(cap + 14);
    let mut orig_len = ev.len;
    if ev.has_l2 == 0 {
        data.extend_from_slice(&[0; 12]);
        data.extend_from_slice(&ev.ethertype.to_be_bytes());
        orig_len += 14;
    }
    data.extend_from_slice(&ev.data[..cap]);
    let wall_ns = (ev.ts_ns as i128 + mono_to_wall).max(0) as u64;
    RawPacket {
        time: UNIX_EPOCH + Duration::from_nanos(wall_ns),
        ifindex: ev.ifindex,
        egress: ev.egress != 0,
        orig_len,
        data,
    }
}

impl Captured {
    /// Decodes a packet from the monitor.
    pub fn from_raw(p: RawPacket) -> Self {
        let decoded = decode(&p.data);
        let fields = crate::pfilter::fields(&p.data);
        Captured {
            time: p.time,
            ifindex: p.ifindex,
            egress: p.egress,
            orig_len: p.orig_len,
            data: p.data,
            decoded,
            fields,
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn from_event(ev: &PacketEvent, mono_to_wall: i128) -> Self {
        Captured::from_raw(raw_packet(ev, mono_to_wall))
    }
}
