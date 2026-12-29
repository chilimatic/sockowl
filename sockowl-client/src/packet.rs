//! A captured packet: as it leaves the monitor ([`RawPacket`]) and as the
//! UI keeps it, decoded ([`Captured`]); and the `.pcap` file both UIs
//! write ([`write_pcap`], [`create_pcap`]).

use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use sockowl_common::{CAPTURE_LEN, PacketEvent};
use sockowl_proto::local::RawPacket as WirePacket;

/// Most bytes of a frame: the capture length and an Ethernet header the
/// monitor adds for devices without one. A wire packet with more is cut.
pub const MAX_FRAME: usize = CAPTURE_LEN + 14;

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

    /// Decodes a packet from the socket. The data is cut to
    /// [`MAX_FRAME`] bytes, as the reader's ring already cuts it
    /// (`State::apply`).
    pub fn from_wire(p: &WirePacket) -> Self {
        let data = &p.data.0;
        Captured::from_raw(RawPacket {
            time: p.time,
            ifindex: p.ifindex,
            egress: p.egress,
            orig_len: p.orig_len,
            data: data[..data.len().min(MAX_FRAME)].to_vec(),
        })
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn from_event(ev: &PacketEvent, mono_to_wall: i128) -> Self {
        Captured::from_raw(raw_packet(ev, mono_to_wall))
    }
}

const LINKTYPE_ETHERNET: u32 = 1;

/// Writes packets as a classic pcap file (microsecond timestamps).
pub fn write_pcap<'a>(
    w: &mut impl Write,
    packets: impl IntoIterator<Item = &'a Captured>,
) -> std::io::Result<()> {
    w.write_all(&0xa1b2_c3d4u32.to_le_bytes())?;
    w.write_all(&2u16.to_le_bytes())?;
    w.write_all(&4u16.to_le_bytes())?;
    w.write_all(&0i32.to_le_bytes())?; // thiszone
    w.write_all(&0u32.to_le_bytes())?; // sigfigs
    w.write_all(&65_535u32.to_le_bytes())?; // snaplen
    w.write_all(&LINKTYPE_ETHERNET.to_le_bytes())?;
    for p in packets {
        let t = p.time.duration_since(UNIX_EPOCH).unwrap_or_default();
        w.write_all(&(t.as_secs() as u32).to_le_bytes())?;
        w.write_all(&t.subsec_micros().to_le_bytes())?;
        w.write_all(&(p.data.len() as u32).to_le_bytes())?;
        w.write_all(&p.orig_len.max(p.data.len() as u32).to_le_bytes())?;
        w.write_all(&p.data)?;
    }
    Ok(())
}

/// Creates a new file `dir/sockowl-<unix time>.pcap` for a capture.
///
/// The directory may be writable by other users. So the file is created
/// new (never overwritten), a symlink in its place is not followed, and
/// the mode is 0600 because captures hold payloads. A name that is taken
/// (two saves in one second, or a planted file) gets a number:
/// `sockowl-<unix time>-<n>.pcap`, up to 99.
pub fn create_pcap(dir: &Path) -> std::io::Result<(PathBuf, File)> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let open = |path: &Path| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    };
    (0..100)
        .map(|n| match n {
            0 => dir.join(format!("sockowl-{secs}.pcap")),
            n => dir.join(format!("sockowl-{secs}-{n}.pcap")),
        })
        .find_map(|p| match open(&p) {
            Ok(f) => Some(Ok((p, f))),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => None,
            Err(e) => Some(Err(e)),
        })
        .unwrap_or_else(|| Err(std::io::Error::other("no free file name")))
}
