//! Follow stream: in `sockowl_client::stream` since U7. The tests of the
//! terminal UI's view of a stream (`client::stream_view`) stay here.

pub use sockowl_client::stream::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{capture::Captured, proto::RawPacket};
    use sockowl_client::testdata::tcp_frame as frame;
    use std::time::SystemTime;

    #[test]
    fn view_lines_split_text_and_name_holes() {
        let p = [frame(true, 1000, 0x02, b""), frame(true, 1001, 0x18, b"a\r\nb"), frame(false, 9, 0x18, b"ok")];
        let v = crate::client::stream_view(&follow(p.iter(), &p[1]).unwrap());
        assert_eq!(v.lines, [(Some(true), "a".to_string()), (Some(true), "b".to_string()), (Some(false), "ok".to_string())]);
        assert!(v.title.contains("10.0.0.2:40000 (client, red, 4 bytes)"), "{}", v.title);
        let tls = [frame(true, 1, 0x18, &[0x16, 0x03, 0x01, 0, 1, 1])];
        let v = crate::client::stream_view(&follow(tls.iter(), &tls[0]).unwrap());
        assert!(v.lines[0].1.starts_with("TLS: the payload is encrypted"));
    }

    /// Follows a real recorded HTTP exchange when SOCKOWL_STREAM_PCAP names
    /// a classic pcap file; else it does nothing.
    #[test]
    fn real_capture_when_present() {
        let Some(path) = std::env::var_os("SOCKOWL_STREAM_PCAP") else { return };
        let b = std::fs::read(path).unwrap();
        let mut packets = Vec::new();
        let mut i = 24;
        while i + 16 <= b.len() {
            let len = u32::from_le_bytes(b[i + 8..i + 12].try_into().unwrap()) as usize;
            let orig = u32::from_le_bytes(b[i + 12..i + 16].try_into().unwrap());
            let data = b[i + 16..i + 16 + len].to_vec();
            packets.push(Captured::from_raw(RawPacket { time: SystemTime::now(), ifindex: 1, egress: true, orig_len: orig, data }));
            i += 16 + len;
        }
        let s = follow(packets.iter(), &packets[0]).unwrap();
        let v = crate::client::stream_view(&s);
        let side = |c: bool| v.lines.iter().filter(|(x, _)| *x == Some(c)).map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
        eprintln!("{}\n--- client ---\n{}\n--- server (first lines) ---\n{}", v.title, side(true), side(false).lines().take(12).collect::<Vec<_>>().join("\n"));
        assert!(side(true).starts_with("GET /COPYING HTTP/1.1"));
        assert!(side(false).contains("200 OK") && side(false).contains("COPYRIGHT AND PERMISSION NOTICE"));
        let notes: Vec<_> = v.lines.iter().filter(|(x, _)| x.is_none()).collect();
        assert!(notes.is_empty(), "nothing missing: {notes:?}");
    }
}
