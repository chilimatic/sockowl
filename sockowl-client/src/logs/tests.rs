//! The Log tab against sample log events and DNS entries. The expected
//! labels are what `draw_log` and `draw_dns` of the terminal UI show for
//! the same entries.

use super::*;
use sockowl_proto::RawStr;

/// 2026-12-27 10:05:09 UTC.
const T: u64 = 1_798_365_909;

pub(crate) fn event(kind: LogKind, port: u16, host: &str, exe: &str) -> LogEvent {
    LogEvent {
        time: T,
        kind,
        dir: Some(Dir::Out),
        proto: 6,
        remote: "192.0.2.7".parse().unwrap(),
        port,
        host: host.into(),
        pid: 42,
        comm: "curl".into(),
        exe: exe.into(),
        ppid: 0,
        parent: "".into(),
        up: 0,
        down: 0,
    }
}

pub(crate) fn dns(name: &str, rcode: &str, answers: &[&str], blocked: bool) -> DnsEntry {
    DnsEntry {
        time: T,
        program: "/usr/bin/firefox".into(),
        pid: Some(7),
        server: "127.0.0.53".parse().unwrap(),
        name: name.into(),
        qtype: "A".into(),
        rcode: rcode.into(),
        answers: answers.iter().map(|a| (*a).into()).collect(),
        blocked,
    }
}

fn ring<T>(cap: usize, items: Vec<T>) -> Ring<T> {
    let mut r = Ring::new(cap);
    r.extend(items);
    r
}

fn table<R: Line>(r: &Ring<R::Entry>) -> Table<R> {
    let mut t = Table::default();
    t.update(r, |_| {});
    t
}

#[test]
fn utc_matches_the_terminal_ui() {
    assert_eq!(utc(0), "1970-01-01 00:00:00");
    assert_eq!(utc(T), "2026-12-27 10:05:09");
    // A leap day.
    assert_eq!(utc(951_868_799), "2000-02-29 23:59:59");
}

#[test]
fn log_rows_are_newest_first_with_the_terminal_ui_labels() {
    let mut closed = event(LogKind::Closed, 443, "example.com", "/usr/bin/curl");
    closed.up = 2048;
    closed.down = 10;
    closed.parent = "/usr/bin/bash".into();
    closed.ppid = 9;
    let mut denied = event(LogKind::Denied, 53, "", "");
    denied.proto = 17;
    denied.dir = None;
    denied.pid = 0;
    let mut other = event(LogKind::Opened, 0, "", "/usr/bin/ping");
    other.proto = 1;
    other.dir = Some(Dir::In);
    other.remote = "2001:db8::1".parse().unwrap();
    let r = ring(10, vec![closed, denied, other]);
    let t: Table<LogRow> = table(&r);
    let cells: Vec<LogCells> = t.rows().iter().map(|r| r.cells()).collect();
    // Newest first, as `App::add_log`.
    assert_eq!(
        cells[0],
        LogCells {
            time: "2026-12-27 10:05:09".into(),
            event: "new".into(),
            dir: "in".into(),
            proto: "ip".into(),
            remote: "[2001:db8::1]:0".into(),
            host: "".into(),
            pid: "42".into(),
            bytes: "".into(),
            program: "/usr/bin/ping (curl)".into(),
            denied: false,
            closed: false,
        }
    );
    assert_eq!(
        cells[1],
        LogCells {
            time: "2026-12-27 10:05:09".into(),
            event: "denied".into(),
            dir: "".into(),
            proto: "udp".into(),
            remote: "192.0.2.7:53".into(),
            host: "".into(),
            pid: "?".into(),
            bytes: "".into(),
            program: "curl".into(),
            denied: true,
            closed: false,
        }
    );
    assert_eq!(
        cells[2],
        LogCells {
            time: "2026-12-27 10:05:09".into(),
            event: "closed".into(),
            dir: "out".into(),
            proto: "tcp".into(),
            remote: "192.0.2.7:443".into(),
            host: "example.com".into(),
            pid: "42".into(),
            bytes: "2.0K↑ 10B↓".into(),
            program: "/usr/bin/curl (curl) < /usr/bin/bash".into(),
            denied: false,
            closed: true,
        }
    );
    assert_eq!(
        t.rows()[2].detail(),
        "2026-12-27 10:05:09 UTC  closed out tcp 192.0.2.7:443\n\
         name example.com\n\
         pid 42   exe /usr/bin/curl   comm curl\n\
         parent pid 9   exe /usr/bin/bash\n\
         2.0K↑ 10B↓\n\
         buttons act on: address 192.0.2.7/32; port tcp port 443; hostname example.com; program /usr/bin/curl"
    );
}

#[test]
fn every_log_cell_and_the_detail_go_through_display() {
    let bad = "a\u{2028}b\u{1b}[31m";
    let mut e = event(LogKind::Opened, 443, bad, bad);
    e.comm = bad.into();
    e.parent = bad.into();
    let r = ring(10, vec![e]);
    let t: Table<LogRow> = table(&r);
    let c = t.rows()[0].cells();
    let shown = rawstr::display(bad);
    assert_eq!(shown, "a?b?[31m");
    assert_eq!(c.host, shown);
    assert_eq!(c.program, format!("{shown} ({shown}) < {shown}"));
    for s in [
        &c.time, &c.event, &c.dir, &c.proto, &c.remote, &c.host, &c.pid, &c.bytes, &c.program,
    ] {
        assert!(!s.contains(['\u{2028}', '\u{1b}']), "{s:?}");
    }
    let d = t.rows()[0].detail();
    assert!(!d.contains(['\u{2028}', '\u{1b}']), "{d:?}");
    // A non-ASCII name also shows its punycode form.
    let r = ring(10, vec![event(LogKind::Opened, 443, "bücher.example", "")]);
    let t: Table<LogRow> = table(&r);
    assert!(
        t.rows()[0]
            .detail()
            .contains("name bücher.example, punycode xn--bcher-kva.example"),
        "{}",
        t.rows()[0].detail()
    );
}

#[test]
fn the_filter_matches_any_column_as_the_terminal_ui() {
    let r = ring(
        10,
        vec![
            event(LogKind::Opened, 443, "Example.com", "/usr/bin/curl"),
            event(LogKind::Denied, 22, "", "/usr/bin/ssh"),
        ],
    );
    let mut t: Table<LogRow> = table(&r);
    for (f, n) in [
        ("EXAMPLE", 1),
        ("denied", 1),
        ("192.0.2", 2),
        ("22", 1),
        ("nothing", 0),
    ] {
        t.set_filter(f);
        assert!(t.stale(&r));
        let mut reset = false;
        t.update(&r, |op| reset |= matches!(op, LogOp::Reset(_)));
        assert!(reset, "a new filter replaces the rows");
        assert_eq!(t.rows().len(), n, "{f}");
    }
    assert!(!t.stale(&r));
}

#[test]
fn new_lines_keep_the_selection_and_a_line_that_goes_away_clears_it() {
    let mut r = ring(
        3,
        vec![
            event(LogKind::Opened, 1, "", ""),
            event(LogKind::Opened, 2, "", ""),
        ],
    );
    let mut t: Table<LogRow> = table(&r);
    t.select(1);
    assert!(t.frozen());
    assert_eq!(t.selected_row().unwrap().port, 1);
    // A new line waits: a selected line holds the list, so no row moves.
    r.extend([event(LogKind::Opened, 3, "", "")]);
    assert!(t.stale(&r));
    t.update(&r, |_| {});
    assert_eq!(t.rows().iter().map(|l| l.port).collect::<Vec<_>>(), [2, 1]);
    assert_eq!((t.selected(), t.pending()), (Some(1), 1));
    // The block buttons still name and act on the selected line.
    let sel = t.selected_row().unwrap();
    assert_eq!(sel.port, 1);
    assert!(sel.targets().contains("tcp port 1;"), "{}", sel.targets());
    assert_eq!(
        block(sel, Block::Port, None),
        Ok(Request::ToggleBlock(BlockTarget::Port(6, 1)))
    );
    // The ring drops the oldest line, the selected one: no selection, the
    // list is free again and the waiting lines go on top.
    r.extend([event(LogKind::Opened, 4, "", "")]);
    t.update(&r, |_| {});
    assert_eq!(r.dropped, 1);
    assert_eq!(t.selected(), None);
    assert!(t.selected_row().is_none());
    assert_eq!(
        t.rows().iter().map(|l| l.port).collect::<Vec<_>>(),
        [4, 3, 2]
    );
    assert_eq!(t.pending(), 0);
    // Two equal entries are two lines.
    r.extend([event(LogKind::Opened, 4, "", "")]);
    t.update(&r, |_| {});
    assert_eq!(
        t.rows().iter().map(|l| l.port).collect::<Vec<_>>(),
        [4, 4, 3]
    );
}

#[test]
fn a_frozen_list_keeps_every_row_at_its_index_until_shown() {
    let mut r = ring(
        10,
        vec![
            event(LogKind::Opened, 1, "", ""),
            event(LogKind::Opened, 2, "", ""),
        ],
    );
    let mut t: Table<LogRow> = table(&r);
    // The pointer is over the list.
    t.set_hover(true);
    for p in 3..6 {
        r.extend([event(LogKind::Opened, p, "", "")]);
        assert!(t.stale(&r));
        let mut ops = Vec::new();
        t.update(&r, |op| ops.push(format!("{op:?}")));
        assert!(ops.is_empty(), "{ops:?}");
        assert_eq!(t.rows().iter().map(|l| l.port).collect::<Vec<_>>(), [2, 1]);
    }
    assert_eq!(t.pending(), 3);
    // A click outside the list cannot show them while the pointer is over
    // it; the pointer leaves, they go on top in one change.
    t.show_pending();
    t.update(&r, |_| {});
    assert_eq!(t.rows().len(), 2);
    t.set_hover(false);
    assert!(t.stale(&r));
    let mut prepends = Vec::new();
    t.update(&r, |op| {
        if let LogOp::Prepend(rows) = op {
            prepends.push(rows.iter().map(|l| l.port).collect::<Vec<_>>());
        }
    });
    assert_eq!(prepends, [vec![5, 4, 3]]);
    assert_eq!(t.pending(), 0);
    // With a line selected, the button shows the waiting lines and keeps
    // the selection on its line.
    t.select(4);
    r.extend([event(LogKind::Opened, 6, "", "")]);
    t.update(&r, |_| {});
    assert_eq!((t.selected(), t.pending()), (Some(4), 1));
    t.show_pending();
    t.update(&r, |_| {});
    assert_eq!(t.rows()[0].port, 6);
    assert_eq!(t.selected_row().unwrap().port, 1);
}

#[test]
fn one_new_line_on_a_full_ring_builds_one_row() {
    use crate::state::LOG_ENTRIES;
    let mut r = ring(
        LOG_ENTRIES,
        (0..LOG_ENTRIES)
            .map(|i| event(LogKind::Opened, i as u16, "", ""))
            .collect(),
    );
    let mut t: Table<LogRow> = table(&r);
    assert_eq!(
        (t.built(), t.rows().len()),
        (LOG_ENTRIES as u64, LOG_ENTRIES)
    );
    r.extend([event(LogKind::Opened, 9, "", "")]);
    let mut ops = Vec::new();
    t.update(&r, |op| {
        ops.push(match op {
            LogOp::Truncate(n) => format!("truncate {n}"),
            LogOp::Prepend(rows) => format!("prepend {}", rows.len()),
            LogOp::Reset(rows) => format!("reset {}", rows.len()),
        })
    });
    assert_eq!(t.built(), LOG_ENTRIES as u64 + 1, "one row built");
    assert_eq!(
        ops,
        [format!("truncate {}", LOG_ENTRIES - 1), "prepend 1".into()]
    );
    assert_eq!((t.rows().len(), t.rows()[0].port), (LOG_ENTRIES, 9));
    // Nothing new: nothing built, no change.
    assert!(!t.stale(&r));
}

#[test]
fn the_backlog_after_a_reconnect_makes_no_duplicates() {
    let backlog = vec![
        event(LogKind::Opened, 1, "", ""),
        event(LogKind::Opened, 2, "", ""),
    ];
    let mut r = ring(10, backlog.clone());
    let mut t: Table<LogRow> = table(&r);
    t.select(0);
    // The reader clears the ring on a new connection; the daemon sends
    // the same backlog again.
    r.clear();
    assert!(t.stale(&r));
    t.update(&r, |_| {});
    assert!(t.rows().is_empty());
    r.extend(backlog);
    t.update(&r, |_| {});
    assert_eq!(t.rows().iter().map(|l| l.port).collect::<Vec<_>>(), [2, 1]);
    // The lines of the old connection are other lines: no selection.
    assert_eq!(t.selected(), None);
}

#[test]
fn block_requests_carry_the_terminal_ui_fields_and_the_exact_exe() {
    let long = format!("/opt/{}\u{200b}/x", "d".repeat(2000));
    let host = format!("{}.example.com", "h".repeat(1500));
    let mut row = LogRow::new(0, &event(LogKind::Opened, 853, &host, &long));
    assert_eq!(
        block(&row, Block::Addr, None),
        Ok(Request::ToggleBlock(BlockTarget::Net(
            "192.0.2.7".parse().unwrap(),
            32
        )))
    );
    assert_eq!(
        block(&row, Block::Port, None),
        Ok(Request::ToggleBlock(BlockTarget::Port(6, 853)))
    );
    // Host and exe: the full shown() form, not the display() cut.
    let Ok(Request::BlockHost { pattern, comment }) = block(&row, Block::Host, None) else {
        panic!()
    };
    assert_eq!(pattern.shown(), host);
    assert_ne!(pattern.shown(), rawstr::display(&host));
    assert_eq!(comment.shown(), "from the connection log");
    // The exe shows "?": the line may be of an exited file really named
    // so, so a running file that only shows like it is never named.
    let shown = RawStr::from(long.as_str()).shown();
    assert!(block(&row, Block::Exe, None).is_err());
    let mut s = crate::rules::tests::snapshot(Vec::new(), Vec::new());
    s.exe_paths.insert(42, long.as_str().into());
    assert!(block(&row, Block::Exe, Some(&s)).is_err());
    // The file named as shown runs, and no other: that file.
    s.exe_paths.insert(42, shown.as_str().into());
    let Ok(Request::ToggleBlock(BlockTarget::Exe(exe))) = block(&row, Block::Exe, Some(&s)) else {
        panic!()
    };
    assert_eq!(exe.shown(), shown);
    assert!(exe.shown().contains("?/x"));
    // An IPv4-mapped address is blocked as IPv4; IPv6 as /128.
    row.remote = "::ffff:192.0.2.9".parse().unwrap();
    assert_eq!(
        block(&row, Block::Addr, None),
        Ok(Request::ToggleBlock(BlockTarget::Net(
            "192.0.2.9".parse().unwrap(),
            32
        )))
    );
    row.remote = "2001:db8::1".parse().unwrap();
    assert_eq!(
        block(&row, Block::Addr, None),
        Ok(Request::ToggleBlock(BlockTarget::Net(
            "2001:db8::1".parse().unwrap(),
            128
        )))
    );
    // What the line lacks is refused, as in the terminal UI.
    row.host.clear();
    row.exe.clear();
    row.port = 0;
    assert!(block(&row, Block::Host, None).is_err());
    assert!(block(&row, Block::Exe, None).is_err());
    assert_eq!(
        block(&row, Block::Port, None),
        Err("this line has no port".into())
    );
    row.proto = 1;
    row.port = 1;
    assert_eq!(
        block(&row, Block::Port, None),
        Err("no port block for protocol \"ip\"".into())
    );
}

#[test]
fn dns_rows_have_the_terminal_ui_labels() {
    let r = ring(
        10,
        vec![
            dns(
                "example.com",
                "ok",
                &["93.184.216.34", "2606:2800::1"],
                false,
            ),
            dns("nx.example", "NXDOMAIN", &[], false),
            dns("ads.example", "ok", &[], true),
        ],
    );
    let t: Table<DnsRow> = table(&r);
    let c: Vec<DnsCells> = t.rows().iter().map(|r| r.cells()).collect();
    assert_eq!(
        c[0],
        DnsCells {
            time: "2026-12-27 10:05:09".into(),
            program: "pid 7: firefox".into(),
            name: "ads.example".into(),
            qtype: "A".into(),
            result: "blocked: no address".into(),
            server: "127.0.0.53".into(),
            blocked: true,
            failed: false,
        }
    );
    assert_eq!((c[1].result.as_str(), c[1].failed), ("NXDOMAIN", true));
    assert_eq!(c[2].result, "93.184.216.34 2606:2800::1");
    assert_eq!(
        t.rows()[2].detail(),
        "2026-12-27 10:05:09 UTC  A from server 127.0.0.53\n\
         name example.com\n\
         pid 7   program /usr/bin/firefox\n\
         result 93.184.216.34 2606:2800::1\n\
         Block name acts on: example.com"
    );
    // Without a pid: the file name only.
    let mut e = dns("a.example", "ok", &[], false);
    e.pid = None;
    assert_eq!(DnsRow::new(0, &e).cells().program, "firefox");
}

#[test]
fn dns_cells_go_through_display_and_the_block_carries_the_shown_name() {
    let bad = "a\u{2028}b\u{202e}c";
    let mut e = dns(bad, bad, &[bad], false);
    e.program = bad.into();
    e.qtype = bad.into();
    let row = DnsRow::new(3, &e);
    let c = row.cells();
    for s in [&c.time, &c.program, &c.name, &c.qtype, &c.result, &c.server] {
        assert!(!s.contains(['\u{2028}', '\u{202e}']), "{s:?}");
    }
    assert_eq!(c.name, "a?b?c");
    assert!(!row.detail().contains(['\u{2028}', '\u{202e}']));
    // The request: the shown() form (U+2028 stays; only display()
    // replaces it), with the terminal UI's comment.
    assert_eq!(
        block_name(&row),
        Request::BlockHost {
            pattern: RawStr::from(bad).shown().as_str().into(),
            comment: "from the DNS log".into()
        }
    );
}

#[test]
fn the_dns_filter_matches_as_the_terminal_ui() {
    let r = ring(
        10,
        vec![
            dns("example.com", "ok", &["93.184.216.34"], false),
            dns("ads.example", "ok", &[], true),
        ],
    );
    let mut t: Table<DnsRow> = table(&r);
    for (f, n) in [
        ("93.184", 1),
        ("BLOCKED", 1),
        ("firefox", 2),
        ("127.0.0.53", 2),
        ("7", 2),
    ] {
        t.set_filter(f);
        t.update(&r, |_| {});
        assert_eq!(t.rows().len(), n, "{f}");
    }
}
