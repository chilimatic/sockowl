//! The Log (connections and DNS), Usage and Devices tabs.

use super::*;

/// The Usage header. An arrow marks the sort column: ▼ for the normal order, ▲ when reversed.
pub(super) fn usage_header(sort: usize, reverse: bool, dests: bool) -> Row<'static> {
    let cells = crate::app::USAGE_COLUMNS.iter().enumerate().map(|(i, c)| {
        let c = if i == 0 && dests { "Destination" } else { c };
        if i == sort { format!("{c} {}", if reverse { "▲" } else { "▼" }) } else { c.to_string() }
    });
    Row::new(cells).style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
}

/// The Usage tab: traffic per program for today, yesterday, 7 and 30 days.
pub(super) fn draw_usage(f: &mut Frame, app: &mut App, area: Rect) {
    if app.usage.is_empty() {
        let why = if app.usage_error.is_empty() { "No traffic counted yet.".to_string() } else { app.usage_error.clone() };
        f.render_widget(
            Paragraph::new(format!(
                "\n  {why}\n\n  sockowld adds up the traffic of each program per day in {} and writes it every\n  \
                 60 s (see README).",
                crate::usage::DEFAULT_PATH
            ))
            .block(Block::new().borders(Borders::TOP)),
            area,
        );
        return;
    }
    let [area, chart] = Layout::vertical([Constraint::Min(4), Constraint::Length(8)]).areas(area);
    let rows = app.usage_rows();
    let ids: Vec<RowId> = rows.iter().map(|r| RowId::Usage(r.program.clone())).collect();
    if let Some(r) = app.selected_in(&ids).map(|i| rows[i]) {
        draw_usage_days(f, app, &r.program, chart);
    }
    let bytes = |n: u64| Cell::from(Line::from(human(n as f64)).right_aligned());
    let sum = |w: [u64; 2]| w[0] + w[1];
    let lines: Vec<Row> = rows
        .iter()
        .map(|r| {
            Row::new(vec![
                Cell::from(r.program.clone()),
                bytes(r.today[1]),
                bytes(r.today[0]),
                bytes(sum(r.yesterday)),
                bytes(sum(r.week)),
                bytes(sum(r.month)),
            ])
        })
        .collect();
    let table = Table::new(
        lines,
        [
            Constraint::Fill(1),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(11),
        ],
    )
    .header(usage_header(app.usage_sort, app.usage_reverse, app.usage_dests));
    render_table(f, app, table, &ids, area);
}

/// The Devices tab: devices on the LANs of the host.
pub(super) fn draw_devices(f: &mut Frame, app: &mut App, area: Rect) {
    if app.devices.is_empty() {
        f.render_widget(
            Paragraph::new(
                "\n  No devices found yet.\n\n  The monitor sends ARP requests to every address of each LAN at start, every 10 min\n  \
                 and when you press r. It also reads the ARP traffic it hears (see README).",
            )
            .block(Block::new().borders(Borders::TOP)),
            area,
        );
        return;
    }
    let now = crate::rules::unix_now();
    let [area, detail] = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(area);
    let rows = app.device_rows();
    let ids: Vec<RowId> = rows.iter().map(|d| RowId::Device(d.mac)).collect();
    // The selected device's IPv6 addresses and port check.
    if let Some(d) = app.selected_in(&ids).map(|i| rows[i]) {
        let v6: Vec<String> = d.ipv6.iter().map(|a| a.to_string()).collect();
        let v6 = if v6.is_empty() { "no IPv6 address".to_string() } else { format!("IPv6 {}", v6.join("  ")) };
        let ports = if d.ports_checked == 0 {
            "ports not checked (o)".to_string()
        } else {
            match crate::devices::ago(d.ports_checked, now).as_str() {
                "now" => "ports checked just now".to_string(),
                t => format!("ports checked {t} ago"),
            }
        };
        f.render_widget(Paragraph::new(format!(" {}   {v6}   {ports}", crate::devices::mac_text(&d.mac))).style(Style::new().fg(Color::Cyan)), detail);
    }
    let lines: Vec<Row> = rows
        .iter()
        .map(|d| {
            let mut name = d.name.clone();
            for (on, tag) in [(d.this_host, "this host"), (d.gateway, "router")] {
                if on {
                    name = if name.is_empty() { format!("({tag})") } else { format!("{name} ({tag})") };
                }
            }
            let ip = match (d.ip.is_unspecified(), d.ipv6.first()) {
                (true, Some(v6)) => v6.to_string(),
                _ => d.ip.to_string(),
            };
            let ports = match (d.ports_checked, d.open_ports.is_empty()) {
                (0, _) => String::new(),
                (_, true) => "none".to_string(),
                _ => d.open_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" "),
            };
            let row = Row::new(vec![
                Cell::from(ip),
                Cell::from(crate::devices::mac_text(&d.mac)),
                Cell::from(d.vendor.clone()),
                Cell::from(name),
                Cell::from(ports),
                Cell::from(d.iface.clone()),
                Cell::from(Line::from(crate::devices::ago(d.last_seen, now)).right_aligned()),
                Cell::from(crate::rulefile::utc(d.first_seen).get(..10).unwrap_or_default().to_string()),
            ]);
            if now.saturating_sub(d.last_seen) > crate::devices::ONLINE_SECS {
                row.style(Style::new().fg(Color::DarkGray))
            } else {
                row
            }
        })
        .collect();
    let table = Table::new(
        lines,
        [
            Constraint::Length(15),
            Constraint::Length(17),
            Constraint::Fill(1),
            Constraint::Fill(1),
            Constraint::Length(14),
            Constraint::Length(10),
            Constraint::Length(5),
            Constraint::Length(10),
        ],
    )
    .header(header_row(&["IP", "MAC", "Maker", "Name", "Open ports", "Iface", "Seen", "First seen"]));
    render_table(f, app, table, &ids, area);
}

/// The DNS view of the Log tab: the newest DNS answers.
pub(super) fn draw_dns(f: &mut Frame, app: &mut App, area: Rect) {
    if app.dns.is_empty() {
        f.render_widget(
            Paragraph::new(
                "\n  No DNS answers yet.\n\n  The monitor logs every DNS answer the host receives, with the program that asked.\n  \
                 Encrypted DNS (DNS over HTTPS or TLS) is not visible (see README).",
            )
            .block(Block::new().borders(Borders::TOP)),
            area,
        );
        return;
    }
    let rows = app.dns_rows();
    let ids: Vec<RowId> = rows.iter().map(|(_, id)| id.clone()).collect();
    let lines: Vec<Row> = rows
        .iter()
        .map(|(e, _)| {
            let color = if e.blocked {
                Color::Red
            } else if e.rcode != "ok" {
                Color::Yellow
            } else {
                Color::Reset
            };
            let program = std::path::Path::new(&e.program).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(e.program.clone());
            let program = match e.pid {
                Some(p) => format!("{program} ({p})"),
                None => program,
            };
            let result = if e.blocked { format!("blocked: {}", e.result()) } else { e.result() };
            Row::new(vec![
                Cell::from(crate::rulefile::utc(e.time).replace('T', " ").trim_end_matches('Z').to_string()),
                Cell::from(program),
                Cell::from(e.name.clone()),
                Cell::from(e.qtype.clone()),
                Cell::from(result),
                Cell::from(e.server.to_string()),
            ])
            .style(Style::new().fg(color))
        })
        .collect();
    let table = Table::new(
        lines,
        [
            Constraint::Length(19),
            Constraint::Length(22),
            Constraint::Fill(2),
            Constraint::Length(6),
            Constraint::Fill(3),
            Constraint::Length(15),
        ],
    )
    .header(header_row(&["Time (UTC)", "Program", "Name", "Type", "Result", "Server"]));
    render_table(f, app, table, &ids, area);
}

/// Traffic per day of one program or destination: the last 30 days, or as
/// many as fit.
pub(super) fn draw_usage_days(f: &mut Frame, app: &App, key: &str, area: Rect) {
    let n = (area.width.saturating_sub(2) / 3).clamp(1, 30) as i64;
    let days = app.usage_file.series(app.usage_dests, key, &app.usage_day(), n);
    let peak = days.iter().map(|d| d.1).max().unwrap_or(0);
    let bars: Vec<Bar> = days
        .iter()
        .map(|(d, v)| Bar::default().value(*v).text_value(String::new()).label(Line::from(d.clone())))
        .collect();
    let title = format!(" {key}: traffic per day, last {n} days, peak {} ", human(peak as f64));
    f.render_widget(
        BarChart::default()
            .block(Block::new().borders(Borders::TOP).title(title))
            .data(BarGroup::default().bars(&bars))
            .bar_width(2)
            .bar_gap(1)
            .bar_style(Style::new().fg(Color::Green)),
        area,
    );
}

/// The Log tab: the newest lines of the connection log.
pub(super) fn draw_log(f: &mut Frame, app: &mut App, area: Rect) {
    if app.show_dns {
        draw_dns(f, app, area);
        return;
    }
    if app.log.is_empty() {
        let why = if app.log_error.is_empty() { "The log is empty.".to_string() } else { app.log_error.clone() };
        f.render_widget(
            Paragraph::new(format!(
                "\n  {why}\n\n  sockowld writes one line per new connection of a program to a destination, and per\n  \
                 denied outbound connection, to {} (see README).",
                crate::connlog::DEFAULT_PATH
            ))
            .block(Block::new().borders(Borders::TOP)),
            area,
        );
        return;
    }
    let rows = app.log_rows();
    let ids: Vec<RowId> = rows.iter().map(|(_, id)| id.clone()).collect();
    let lines: Vec<Row> = rows
        .iter()
        .map(|(e, _)| {
            let color = match e.event.as_str() {
                "denied" => Color::Red,
                "closed" => Color::DarkGray,
                _ => Color::Reset,
            };
            let mut program = if e.exe.is_empty() { e.comm.clone() } else { format!("{} ({})", e.comm, e.exe) };
            if !e.parent.is_empty() {
                program = format!("{program} < {}", e.parent);
            }
            let host = if e.host.is_empty() { String::new() } else { e.host.clone() };
            let bytes = if e.bytes == [0, 0] { String::new() } else { format!("{}↑ {}↓", human(e.bytes[0] as f64), human(e.bytes[1] as f64)) };
            Row::new(vec![
                Cell::from(e.time.replace('T', " ").trim_end_matches('Z').to_string()),
                Cell::from(e.event.clone()),
                Cell::from(e.dir.clone()),
                Cell::from(e.proto.clone()),
                Cell::from(std::net::SocketAddr::new(e.remote, e.port).to_string()),
                Cell::from(host),
                Cell::from(if e.pid == 0 { "?".to_string() } else { e.pid.to_string() }),
                Cell::from(Line::from(bytes).right_aligned()),
                Cell::from(program),
            ])
            .style(Style::new().fg(color))
        })
        .collect();
    let table = Table::new(
        lines,
        [
            Constraint::Length(19),
            Constraint::Length(6),
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Length(30),
            Constraint::Fill(1),
            Constraint::Length(8),
            Constraint::Length(19),
            Constraint::Fill(2),
        ],
    )
    .header(header_row(&["Time (UTC)", "Event", "Dir", "Proto", "Remote", "Host", "PID", "Bytes", "Program"]));
    render_table(f, app, table, &ids, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::screen;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn log_tab_lists_entries_and_filters() {
        let e = |event: &str, port: u16, comm: &str| crate::connlog::Entry {
            time: "2026-11-23T14:08:08Z".into(),
            event: event.into(),
            dir: "out".into(),
            proto: "tcp".into(),
            remote: "1.1.1.1".parse().unwrap(),
            port,
            host: "one.one.one.one".into(),
            pid: 7,
            comm: comm.into(),
            exe: format!("/usr/bin/{comm}"),
            ppid: 0,
            parent: String::new(),
            bytes: [0, 0],
        };
        let mut app = App { tab: Tab::Log, show_graph: false, ..App::default() };
        app.log = vec![e("denied", 25, "curl"), e("new", 443, "firefox")];
        let closed = crate::connlog::Entry { ppid: 4400, parent: "/usr/bin/bash".into(), bytes: [2_000, 3_000_000], ..e("closed", 8443, "wget") };
        // From sockowld: oldest first, the tab shows the newest first.
        app.add_log(vec![closed]);
        assert_eq!(app.log[0].port, 8443);
        let draw_log_tab = |app: &mut App| {
            let mut term = Terminal::new(TestBackend::new(180, 12)).unwrap();
            term.draw(|f| draw(f, app, &Collector::new(1), &Names::default(), None, &Rules::default())).unwrap();
            screen(&term)
        };
        let s = draw_log_tab(&mut app);
        assert!(s.contains("8 Log") && s.contains("Time (UTC)"), "{s}");
        assert!(s.contains("2026-11-23 14:08:08") && s.contains("1.1.1.1:25") && s.contains("curl (/usr/bin/curl)"), "{s}");
        let row = s.lines().find(|l| l.contains("1.1.1.1:8443")).unwrap();
        assert!(row.contains("closed") && row.contains(&human(3_000_000.0)) && row.contains("< /usr/bin/bash"), "{row}");
        app.filter = "firefox".into();
        let s = draw_log_tab(&mut app);
        assert!(s.contains("1.1.1.1:443") && !s.contains("1.1.1.1:25"), "{s}");
        app.log.clear();
        app.log_error = "/var/log/sockowl/connections.log: No such file or directory".into();
        assert!(draw_log_tab(&mut app).contains("No such file"));
    }

    #[test]
    fn usage_tab_lists_programs() {
        let mut app = App { tab: Tab::Usage, show_graph: false, ..App::default() };
        let mut f = crate::usage::UsageFile::default();
        f.add("2026-11-23", "/usr/lib/firefox/firefox", 2_000_000, 300_000_000);
        f.add("2026-11-22", "/usr/lib/firefox/firefox", 0, 1_000_000_000);
        f.add("2026-11-23", "/usr/bin/curl", 10, 1000);
        app.usage = f.rows("2026-11-23");
        let mut term = Terminal::new(TestBackend::new(120, 12)).unwrap();
        term.draw(|fr| draw(fr, &mut app, &Collector::new(1), &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        assert!(s.contains("9 Usage") && s.contains("Today ↓") && s.contains("30 days"), "{s}");
        let ff = s.lines().find(|l| l.contains("firefox")).unwrap();
        assert!(ff.contains(&human(300_000_000.0)) && ff.contains(&human(1_000_000_000.0)), "{ff}");
        assert!(s.find("firefox").unwrap() < s.find("curl").unwrap(), "busiest first");
        assert!(s.contains("Today ↓ ▼"), "{s}");
    }

    #[test]
    fn log_tab_switches_to_the_dns_log() {
        let mut app = App { tab: Tab::Log, show_graph: false, ..App::default() };
        let e = |name: &str, rcode: &str, blocked: bool| crate::dnslog::DnsEntry {
            time: 1_764_000_000,
            program: "/usr/bin/curl".into(),
            pid: Some(77),
            server: "100.95.0.251".parse().unwrap(),
            name: name.into(),
            qtype: "A".into(),
            rcode: rcode.into(),
            answers: if rcode == "ok" { vec!["93.184.215.14".into()] } else { Vec::new() },
            blocked,
        };
        app.add_dns(vec![e("example.com", "ok", false), e("nope.invalid", "NXDOMAIN", false), e("ad.doubleclick.net", "ok", true)]);
        assert_eq!(app.on_key(crate::app::Key::Char('d')), None);
        assert!(app.show_dns);
        let mut term = Terminal::new(TestBackend::new(140, 12)).unwrap();
        term.draw(|fr| draw(fr, &mut app, &Collector::new(1), &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        assert!(s.contains("Result") && s.contains("b block name"), "{s}");
        let row = |n: &str| s.lines().find(|l| l.contains(n)).unwrap().to_string();
        assert!(row("example.com").contains("curl (77)") && row("example.com").contains("93.184.215.14"));
        assert!(row("nope.invalid").contains("NXDOMAIN"));
        assert!(row("ad.doubleclick.net").contains("blocked: 93.184.215.14"));
        assert!(s.find("ad.doubleclick.net").unwrap() < s.find("example.com ").unwrap(), "newest first");
        assert_eq!(app.on_key(crate::app::Key::Char('b')), Some(crate::app::Action::BlockDnsName));
        app.filter = "nxdomain".into();
        assert_eq!(app.dns_rows().len(), 1);
    }

    #[test]
    fn devices_tab_lists_devices_and_grays_old_ones() {
        let mut app = App { tab: Tab::Devices, show_graph: false, ..App::default() };
        let now = crate::rules::unix_now();
        let dev = |last: u64, ip: [u8; 4], name: &str| crate::devices::Device {
            mac: [0xe8, 0x1b, 0x69, 0x50, 0xb4, ip[3]],
            ip: ip.into(),
            iface: "enp5s0".into(),
            vendor: "Sagemcom".into(),
            name: name.into(),
            first_seen: 1_764_000_000,
            last_seen: last,
            this_host: false,
            gateway: ip[3] == 1,
            ipv6: vec!["2a02::1".parse().unwrap()],
            open_ports: vec![80, 443],
            ports_checked: if ip[3] == 1 { now } else { 0 },
            other_ips: Vec::new(),
        };
        app.devices = vec![dev(now, [192, 168, 1, 1], "router-box"), dev(now - 7200, [192, 168, 1, 50], "")];
        let mut term = Terminal::new(TestBackend::new(140, 12)).unwrap();
        term.draw(|fr| draw(fr, &mut app, &Collector::new(1), &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        assert!(s.contains("0 Devices") && s.contains("Maker"), "{s}");
        let r = s.lines().find(|l| l.contains("192.168.1.1 ")).unwrap();
        assert!(r.contains("e8:1b:69:50:b4:01") && r.contains("router-box (router)") && r.contains("now") && r.contains("2025-11-24"), "{r}");
        assert!(r.contains("80 443"), "{r}");
        assert!(s.contains("IPv6 2a02::1") && s.contains("ports checked just now"), "detail line of the selected row: {s}");
        let old = s.lines().find(|l| l.contains("192.168.1.50")).unwrap();
        assert!(old.contains("2h"), "{old}");
        let y = s.lines().position(|l| l.contains("192.168.1.50")).unwrap() as u16;
        let x = s.lines().nth(y as usize).unwrap().find("192.168.1.50").unwrap() as u16;
        assert_eq!(term.backend().buffer()[(x, y)].fg, Color::DarkGray, "not seen for 2 h: gray");
        app.filter = "router".into();
        assert_eq!(app.device_rows().len(), 1);
    }

    #[test]
    fn usage_shows_destinations_and_a_chart_per_day() {
        let mut app = App { tab: Tab::Usage, show_graph: false, ..App::default() };
        let today = crate::usage::today();
        let mut f = crate::usage::UsageFile::default();
        f.add(&today, "/usr/bin/curl", 1000, 5_000_000);
        f.add_dest(&today, "example.com", 1000, 5_000_000);
        app.set_usage(f);
        let mut term = Terminal::new(TestBackend::new(140, 20)).unwrap();
        term.draw(|fr| draw(fr, &mut app, &Collector::new(1), &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        assert!(s.contains(&format!("/usr/bin/curl: traffic per day, last 30 days, peak {}", human(5_001_000.0))), "{s}");
        assert!(s.contains("d destinations"), "{s}");
        app.on_key(crate::app::Key::Char('d'));
        term.draw(|fr| draw(fr, &mut app, &Collector::new(1), &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        assert!(s.contains("Destination") && s.contains("example.com: traffic per day"), "{s}");
    }

    #[test]
    fn usage_sorts_by_the_chosen_column() {
        let mut app = App { tab: Tab::Usage, ..App::default() };
        let mut f = crate::usage::UsageFile::default();
        f.add("2026-11-23", "b", 500, 10);
        f.add("2026-11-23", "a", 1, 20);
        f.add("2026-11-20", "c", 0, 9999);
        app.usage = f.rows("2026-11-23");
        let names = |app: &App| app.usage_rows().iter().map(|r| r.program.clone()).collect::<Vec<_>>().join(",");
        assert_eq!(names(&app), "a,b,c", "today down, then name");
        app.on_key(crate::app::Key::Char('s'));
        assert_eq!(names(&app), "b,a,c", "today up");
        app.on_key(crate::app::Key::Char('S'));
        assert_eq!(names(&app), "c,a,b", "reversed");
        for _ in 0..3 {
            app.on_key(crate::app::Key::Char('s'));
        }
        assert!(!app.usage_reverse, "a new column starts in the normal order");
        assert_eq!(names(&app), "c,b,a", "30 days");
        app.on_key(crate::app::Key::Char('s'));
        assert_eq!(names(&app), "a,b,c", "program A to Z");
    }
}
