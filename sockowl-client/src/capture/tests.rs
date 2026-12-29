//! The Capture tab against synthetic packets. The expected rows, detail
//! and stream are what `draw_capture` and `stream_view` of the terminal UI
//! show for the same packets.

use std::{collections::BTreeMap, time::Duration};

use super::*;
use crate::{
    conns::Options,
    logs::{LogOp, Table},
    procs::{
        iface_rows, proc_rows,
        tests::{fill_paths, flow, snap},
    },
    state::PACKETS,
    testdata::{tcp_frame, tcp_syn},
};
use sockowl_proto::local::{Bytes, IfaceStats, Kind};

fn wire(data: Vec<u8>, egress: bool) -> RawPacket {
    RawPacket {
        time: UNIX_EPOCH + Duration::from_millis(1_767_000_000_123),
        ifindex: 2,
        egress,
        orig_len: data.len() as u32,
        data: Bytes(data),
    }
}

fn of(c: &Captured) -> RawPacket {
    RawPacket {
        time: c.time,
        ifindex: c.ifindex,
        egress: c.egress,
        orig_len: c.orig_len,
        data: Bytes(c.data.clone()),
    }
}

/// A DNS query for the name with these label bytes, UDP to port 53.
fn dns(label: &[u8]) -> Vec<u8> {
    let mut d = tcp_syn()[..34].to_vec();
    d[23] = 17;
    let mut dnsq = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    dnsq.push(label.len() as u8);
    dnsq.extend_from_slice(label);
    dnsq.extend_from_slice(&[0, 0, 1, 0, 1]);
    let udp_len = (8 + dnsq.len()) as u16;
    d.extend_from_slice(&5353u16.to_be_bytes());
    d.extend_from_slice(&53u16.to_be_bytes());
    d.extend_from_slice(&udp_len.to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(&dnsq);
    let total = (d.len() - 14) as u16;
    d[16..18].copy_from_slice(&total.to_be_bytes());
    d
}

fn ring(packets: Vec<RawPacket>) -> Ring<RawPacket> {
    let mut r = Ring::new(PACKETS);
    r.extend(packets);
    r
}

fn names() -> Names {
    Names(BTreeMap::from([(2, ("eth0".into(), Kind::Physical))]))
}

fn update(t: &mut Table<PacketRow>, r: &Ring<RawPacket>) {
    t.update(r, |_: LogOp<PacketRow>| {});
}

#[test]
fn rows_cells_and_display_filter() {
    let r = ring(vec![
        wire(tcp_syn(), true),
        wire(dns(b"example"), false),
        wire(tcp_syn(), true),
    ]);
    let mut t = Table::<PacketRow>::default();
    update(&mut t, &r);
    // Newest first, each numbered from the capture's start.
    let cells: Vec<PacketCells> = t
        .rows()
        .iter()
        .map(|p| p.cells(base(&r), &names()))
        .collect();
    assert_eq!(
        cells.iter().map(|c| c.no.as_str()).collect::<Vec<_>>(),
        ["3", "2", "1"]
    );
    let syn = &cells[2];
    assert_eq!(
        (
            syn.time.as_str(),
            syn.dir.as_str(),
            syn.iface.as_str(),
            syn.src.as_str(),
            syn.dst.as_str(),
            syn.proto.as_str(),
            syn.len.as_str()
        ),
        (
            "09:20:00.123",
            "↑",
            "eth0",
            "10.0.0.2:40000",
            "1.1.1.1:443",
            "TCP",
            "54"
        )
    );
    assert!(syn.info.starts_with("[SYN] seq 1000"), "{}", syn.info);
    assert_eq!(cells[1].proto, "DNS");
    assert!(
        cells[1].info.contains("query 0x1234 A example"),
        "{}",
        cells[1].info
    );
    assert_eq!(cells[1].dir, "↓");
    // An interface without a name.
    assert_eq!(t.rows()[0].cells(0, &Names(BTreeMap::new())).iface, "if2");
    // The display filter, as the terminal UI's: hides rows, keeps the
    // packets.
    t.set_filter_to(parse_filter("tls").unwrap());
    update(&mut t, &r);
    assert_eq!(t.rows().iter().map(|p| p.n).collect::<Vec<_>>(), [2, 0]);
    t.set_filter_to(parse_filter("  ").unwrap());
    update(&mut t, &r);
    assert_eq!(t.rows().len(), 3);
    assert!(parse_filter("port").is_err());
    assert!(parse_filter("tcp or").is_err());
}

#[test]
fn decoded_text_is_sanitized() {
    // A DNS name with an escape sequence, a bidi override and a zero-width
    // space: the network chooses it.
    let mut label = b"a\x1b[31mb".to_vec();
    label.extend_from_slice("\u{202e}c\u{200b}d".as_bytes());
    let r = ring(vec![wire(dns(&label), false)]);
    let mut t = Table::<PacketRow>::default();
    update(&mut t, &r);
    let c = t.rows()[0].cells(base(&r), &names());
    let clean = |s: &str| {
        !s.chars()
            .any(|c| c.is_control() || matches!(c, '\u{202e}' | '\u{200b}'))
    };
    for cell in [&c.info, &c.src, &c.dst, &c.proto, &c.iface] {
        assert!(clean(cell), "{cell:?}");
    }
    assert!(c.info.contains("a?[31mb?c?d"), "{}", c.info);
    let d = detail(&r, 0, &names()).unwrap();
    for l in d.decoded.lines().chain(d.bytes.lines()) {
        assert!(clean(l), "{l:?}");
    }
    // The hex dump shows printable ASCII only.
    assert!(
        d.bytes
            .lines()
            .all(|l| l.chars().all(|c| c.is_ascii_graphic() || c == ' ')),
        "{}",
        d.bytes
    );
    assert!(!d.tcp);
    // A name of the interface is sanitized too.
    let mut n = names();
    n.0.insert(2, ("e\u{202e}th".into(), Kind::Physical));
    assert_eq!(t.rows()[0].cells(0, &n).iface, "e?th");
}

#[test]
fn packet_ring_and_frames_are_bounded() {
    // The reader's ring keeps the newest PACKETS.
    let mut r = Ring::new(PACKETS);
    r.extend((0..PACKETS + 5).map(|_| wire(tcp_syn(), true)));
    assert_eq!((r.items.len(), r.dropped), (PACKETS, 5));
    let info = CaptureInfo {
        id: 1,
        target: Target::Interface {
            index: 2,
            name: "eth0".into(),
        },
        running: true,
        dropped: 7,
    };
    let h = header(Some(&info), &r);
    assert!(
        h.starts_with(&format!(
            "capturing interface eth0   kept {PACKETS}  received {}  ring drops 7",
            PACKETS + 5
        )),
        "{h}"
    );
    assert!(
        h.contains("5 older packets dropped (the window keeps 20000)"),
        "{h}"
    );
    assert!(header(None, &r).starts_with("No capture."));
    // A frame larger than the capture length (a broken or forged daemon)
    // is cut to MAX_FRAME: the detail never holds more.
    let mut big = tcp_syn();
    big.resize(70_000, b'x');
    let r = ring(vec![wire(big, true)]);
    assert_eq!(Captured::from_wire(&r.items[0]).data.len(), MAX_FRAME);
    let d = detail(&r, 0, &names()).unwrap();
    assert_eq!(d.bytes.lines().count(), MAX_FRAME.div_ceil(16));
    assert!(
        d.decoded.contains(&format!("{MAX_FRAME} captured")),
        "{}",
        d.decoded
    );
    // The No. column counts from the first packet of the capture, also
    // after the ring dropped older ones.
    let mut r = Ring::new(3);
    r.extend((0..5).map(|_| wire(tcp_syn(), true)));
    let mut t = Table::<PacketRow>::default();
    update(&mut t, &r);
    assert_eq!(t.rows()[0].cells(base(&r), &names()).no, "5");
    assert_eq!(t.rows()[2].cells(base(&r), &names()).no, "3");
}

#[test]
fn the_selection_stays_on_its_packet() {
    let mut r = Ring::new(4);
    r.extend((0..3).map(|_| wire(tcp_syn(), true)));
    let mut t = Table::<PacketRow>::default();
    update(&mut t, &r);
    t.select(1);
    let n = t.selected_row().unwrap().n;
    // New packets wait while one is selected: no row moves.
    r.extend([wire(dns(b"x"), false)]);
    update(&mut t, &r);
    assert_eq!((t.selected_row().unwrap().n, t.pending()), (n, 1));
    assert_eq!(t.rows().len(), 3);
    // A click outside the list shows them; the selection stays.
    t.show_pending();
    update(&mut t, &r);
    assert_eq!((t.selected_row().unwrap().n, t.pending()), (n, 0));
    // The selected packet leaves the ring: no selection, never another
    // packet.
    r.extend((0..3).map(|_| wire(tcp_syn(), true)));
    update(&mut t, &r);
    assert!(t.selected_row().is_none());
    assert!(detail(&r, n, &names()).is_none());
    // A new capture empties the ring: every row goes.
    r.clear();
    update(&mut t, &r);
    assert!(t.rows().is_empty());
    assert_eq!(base(&r), r.pushed);
}

#[test]
fn stop_acts_only_on_the_shown_capture() {
    let info = |id, running| CaptureInfo {
        id,
        target: Target::Process {
            pid: 7,
            comm: "curl".into(),
            exe: "/usr/bin/curl".into(),
        },
        running,
        dropped: 0,
    };
    assert_eq!(
        stop(Some(3), Some(&info(3, true))),
        Ok(Request::StopCapture { id: 3 })
    );
    assert!(stop(Some(3), Some(&info(3, false))).is_err());
    assert!(
        stop(Some(3), Some(&info(4, true)))
            .unwrap_err()
            .contains("another capture")
    );
    assert!(stop(None, Some(&info(4, true))).is_err());
    assert!(stop(Some(3), None).is_err());
    assert_eq!(target_label(&info(1, true).target), "process curl (7)");
    let t = Target::Connection {
        key: flow(1, 7, 0.0, "c", "", 2).key,
        label: "tcp a\u{202e}b".into(),
    };
    assert_eq!(target_label(&t), "connection tcp a?b");
}

#[test]
fn start_checks_the_newest_snapshot() {
    let all = Options {
        show_virtual: true,
        ..Options::default()
    };
    let mut s = snap(vec![
        flow(1, 7, 10.0, "curl", "/usr/bin/curl", 2),
        flow(2, 7, 5.0, "curl", "/usr/bin/curl", 5),
        flow(3, 8, 1.0, "firefox", "/usr/lib/firefox/firefox", 2),
    ]);
    let mut no_owner = flow(4, 0, 1.0, "", "", 2);
    no_owner.owner = None;
    s.collector.flows.push(no_owner);
    let stats = || IfaceStats {
        tx_rate: 0.0,
        rx_rate: 0.0,
        tx_total: 0,
        rx_total: 0,
        history: Vec::new(),
    };
    s.collector.ifaces = BTreeMap::from([(2, stats()), (5, stats())]);
    // Processes: the pid and the process label.
    let procs = proc_rows(&s, &all);
    let curl = procs.iter().find(|r| r.pid == "7").unwrap();
    assert_eq!(
        process_target(curl, &s, None),
        Ok(Request::StartCapture {
            target: Target::Process {
                pid: 7,
                comm: "curl".into(),
                exe: "/usr/bin/curl".into(),
            },
            replace: None,
        })
    );
    assert_eq!(
        flows_of(&s, 7, &"/usr/bin/curl".into()).len(),
        2,
        "also the veth flow"
    );
    assert!(flows_of(&s, 7, &"/usr/bin/cu?rl".into()).is_empty());
    let none = procs.iter().find(|r| r.pid == "-").unwrap();
    assert!(
        process_target(none, &s, None)
            .unwrap_err()
            .contains("owner unknown")
    );
    // The pid now belongs to another program, or has no flows.
    let mut reused = s.clone();
    let o = reused.collector.flows[1].owner.as_mut().unwrap();
    o.details.as_mut().unwrap().exe = "/usr/bin/evil".into();
    fill_paths(&mut reused);
    assert!(
        process_target(curl, &reused, None)
            .unwrap_err()
            .contains("another program")
    );
    // Another program with the same label is another program too.
    let mut same_label = s.clone();
    same_label
        .collector
        .flows
        .push(flow(9, 7, 1.0, "curl", "/tmp/curl", 2));
    fill_paths(&mut same_label);
    assert!(process_target(curl, &same_label, None).is_err());
    let mut gone = s.clone();
    gone.collector
        .flows
        .retain(|f| f.owner.as_ref().is_none_or(|o| o.pid != 7));
    assert!(
        process_target(curl, &gone, None)
            .unwrap_err()
            .contains("no flows")
    );
    // Interfaces: the index with the same name.
    let ifaces = iface_rows(&s, &all);
    let eth0 = ifaces.iter().find(|r| r.index == 2).unwrap();
    assert_eq!(
        iface_target(eth0, &s, None),
        Ok(Request::StartCapture {
            target: Target::Interface {
                index: 2,
                name: "eth0".into()
            },
            replace: None,
        })
    );
    let mut renamed = s.clone();
    renamed.names.0.insert(2, ("wlan0".into(), Kind::Physical));
    assert!(iface_target(eth0, &renamed, None).is_err());
    let mut removed = s.clone();
    removed.collector.ifaces.remove(&2);
    assert!(iface_target(eth0, &removed, None).is_err());
    // Connections: the key, labelled by address.
    let conns = conns::rows(
        &s,
        &Options {
            show_virtual: true,
            show_hosts: true,
            ..Options::default()
        },
    );
    let c = conns.iter().find(|r| r.key.local_port == 3).unwrap();
    assert_eq!(
        conn_target(c, &s, None),
        Ok(Request::StartCapture {
            target: Target::Connection {
                key: c.key.clone(),
                label: "tcp 10.0.0.2:3 → 1.1.1.1:443 on eth0".into()
            },
            replace: None,
        })
    );
    let mut closed = s.clone();
    closed.collector.flows.retain(|f| f.key != c.key);
    assert!(conn_target(c, &closed, None).is_err());
    // A capture runs: each start names it, a stopped one is not named.
    let mut running = s.clone();
    running.capture = Some(CaptureInfo {
        id: 41,
        target: Target::Interface {
            index: 5,
            name: "veth1".into(),
        },
        running: true,
        dropped: 0,
    });
    let replace = |r: Result<Request, String>| match r {
        Ok(Request::StartCapture { replace, .. }) => replace,
        r => panic!("{r:?}"),
    };
    assert_eq!(replace(process_target(curl, &running, Some(41))), Some(41));
    assert_eq!(replace(iface_target(eth0, &running, Some(41))), Some(41));
    assert_eq!(replace(conn_target(c, &running, Some(41))), Some(41));
    // The window showed no capture, or another one: the newest snapshot
    // has capture 41 running, so nothing is sent.
    for shown in [None, Some(40)] {
        for r in [
            process_target(curl, &running, shown),
            iface_target(eth0, &running, shown),
            conn_target(c, &running, shown),
        ] {
            assert!(r.unwrap_err().contains("another capture"));
        }
    }
    running.capture.as_mut().unwrap().running = false;
    assert_eq!(replace(conn_target(c, &running, None)), None);
    // The window showed 41 running, but it stopped since: nothing sent.
    assert!(conn_target(c, &running, Some(41)).is_err());
}

/// A path that shows as another one (`?` for a zero-width space) is sent
/// as the exact path of the snapshot, never as the row's shown text.
#[test]
fn a_process_capture_names_the_exact_path() {
    let real = "/usr/bin/cu\u{200b}rl";
    let mut s = snap(vec![flow(1, 7, 1.0, "curl", "/usr/bin/cu?rl", 2)]);
    s.exe_paths.insert(7, real.into());
    let row = proc_rows(&s, &Options::default()).remove(0);
    assert_eq!(row.exe, "/usr/bin/cu?rl");
    assert_eq!(
        process_target(&row, &s, None),
        Ok(Request::StartCapture {
            target: Target::Process {
                pid: 7,
                comm: "curl".into(),
                exe: real.into(),
            },
            replace: None,
        })
    );
    // No exact path (not UTF-8, a control character, two files): nothing.
    s.exe_paths.clear();
    let row = proc_rows(&s, &Options::default()).remove(0);
    assert!(
        process_target(&row, &s, None)
            .unwrap_err()
            .contains("no exact program path")
    );
}

/// One program, many thread labels: the kernel records the thread that
/// opened the socket. Every row of the pid starts the capture; only
/// another exe refuses. Flows without details yet are skipped.
#[test]
fn a_process_with_thread_labels_can_be_captured() {
    let all = Options {
        show_virtual: true,
        ..Options::default()
    };
    let ff = "/usr/lib/firefox/firefox";
    let mut s = snap(vec![
        flow(1, 8, 3.0, "firefox", ff, 2),
        flow(2, 8, 2.0, "DNS Resolver #3", ff, 2),
        flow(3, 8, 1.0, "Socket Thread", ff, 2),
        // Details not read yet.
        flow(4, 8, 0.5, "Socket Thread", "", 2),
    ]);
    let rows = proc_rows(&s, &all);
    assert_eq!(rows.len(), 3, "one row per label");
    for r in &rows {
        assert_eq!(
            process_target(r, &s, None),
            Ok(Request::StartCapture {
                target: Target::Process {
                    pid: 8,
                    comm: r.process.as_str().into(),
                    exe: ff.into(),
                },
                replace: None,
            }),
            "{r:?}"
        );
    }
    // A row without an exe: no exact path, nothing sent.
    let mut fresh = snap(vec![flow(4, 9, 1.0, "app", "", 2)]);
    let row = proc_rows(&fresh, &all).remove(0);
    assert_eq!(row.exe, "");
    assert!(process_target(&row, &fresh, None).is_err());
    fresh
        .collector
        .flows
        .push(flow(5, 9, 1.0, "app", "/usr/bin/other", 2));
    fill_paths(&mut fresh);
    assert!(process_target(&row, &fresh, None).is_err());
    // The pid reused by another exe, while one label stays the same.
    s.collector.flows[0] = flow(1, 8, 3.0, "firefox", "/tmp/evil", 2);
    fill_paths(&mut s);
    assert!(
        process_target(&rows[0], &s, None)
            .unwrap_err()
            .contains("another program")
    );
}

#[test]
fn follow_shows_the_stream_bounded_and_sanitized() {
    let frames = [
        tcp_frame(true, 100, 0x02, b""),
        tcp_frame(false, 500, 0x12, b""),
        tcp_frame(true, 101, 0x18, b"GET /\x1b[2J\tx HTTP/1.1\r\n\r\n"),
        tcp_frame(false, 501, 0x18, b"HTTP/1.1 200 OK\r\n\r\nhi"),
    ];
    let mut r = ring(frames.iter().map(of).collect());
    // A packet of another protocol between them.
    r.extend([wire(dns(b"x"), false)]);
    let v = follow(&r, 2).unwrap();
    assert_eq!(
        v.title,
        "TCP stream 10.0.0.2:40000 (client, 24 bytes) ↔ 1.1.1.1:80 (server, 21 bytes)"
    );
    assert_eq!(
        v.lines,
        [
            (Side::Client, "GET /.[2J    x HTTP/1.1".to_string()),
            (Side::Client, String::new()),
            (Side::Client, String::new()),
            (Side::Server, "HTTP/1.1 200 OK".to_string()),
            (Side::Server, String::new()),
            (Side::Server, "hi".to_string()),
        ]
    );
    assert!(follow(&r, 4).unwrap_err().contains("not TCP"));
    assert!(follow(&r, 99).is_err());
    // A long stream: at most STREAM_LINES lines and STREAM_CHARS
    // characters, and a note says so.
    let mut seq = 101;
    let mut big = vec![of(&frames[0]), of(&frames[1])];
    for _ in 0..3000 {
        let payload = b"line\n".repeat(200);
        big.push(of(&tcp_frame(true, seq, 0x18, &payload)));
        seq += payload.len() as u32;
    }
    let v = follow(&ring(big), 0).unwrap();
    assert!(v.lines.len() <= STREAM_LINES + 1, "{}", v.lines.len());
    let chars: usize = v.lines.iter().map(|(_, l)| l.chars().count() + 1).sum();
    assert!(chars <= STREAM_CHARS + 200, "{chars}");
    assert_eq!(v.lines.last().unwrap().0, Side::Note);
    assert!(v.lines.last().unwrap().1.starts_with("[cut:"));
    // One long line goes on in a second row: nothing of it is hidden.
    let mut long = vec![b'a'; 1400];
    long[700] = b'M';
    let v = follow(
        &ring(vec![of(&frames[0]), of(&tcp_frame(true, 101, 0x18, &long))]),
        0,
    )
    .unwrap();
    let rows: Vec<&str> = v.lines.iter().map(|(_, l)| l.as_str()).collect();
    assert_eq!(
        rows.iter().map(|l| l.len()).collect::<Vec<_>>(),
        [rawstr::MAX_DISPLAY_CHARS, 1400 - rawstr::MAX_DISPLAY_CHARS]
    );
    assert_eq!(rows.concat(), String::from_utf8(long).unwrap());
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sockowl-client-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn save_writes_what_the_filter_shows_to_a_new_private_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("save");
    let r = ring(vec![
        wire(tcp_syn(), true),
        wire(dns(b"x"), false),
        wire(tcp_syn(), true),
    ]);
    let f = parse_filter("tls").unwrap();
    let (a, n) = save(&r, f.as_ref(), &dir).unwrap();
    assert_eq!(n, 2);
    assert_eq!(std::fs::read(&a).unwrap().len(), 24 + 2 * (16 + 54));
    let mode = std::fs::metadata(&a).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let (b, n) = save(&r, None, &dir).unwrap();
    assert_ne!(a, b, "a second save never overwrites the first");
    assert_eq!(n, 3);
    assert_eq!(
        save(&ring(Vec::new()), None, &dir),
        Err("nothing to save".into())
    );
    assert_eq!(
        save(&r, parse_filter("arp").unwrap().as_ref(), &dir),
        Err("nothing to save".into())
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn save_does_not_follow_a_planted_symlink() {
    let dir = tmpdir("symlink");
    let victim = dir.join("victim");
    std::fs::write(&victim, b"keep me").unwrap();
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for s in [secs, secs + 1] {
        std::os::unix::fs::symlink(&victim, dir.join(format!("sockowl-{s}.pcap"))).unwrap();
    }
    let (path, _) = save(&ring(vec![wire(tcp_syn(), true)]), None, &dir).unwrap();
    assert!(
        !std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
    std::fs::remove_dir_all(&dir).unwrap();
}
