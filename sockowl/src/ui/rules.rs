//! The Rules and Hosts tabs.

use super::*;

pub(super) fn draw_rules(f: &mut Frame, app: &mut App, rules: &Rules, area: Rect) {
    if rules.rules.is_empty() && rules.fleet_guard.is_empty() {
        f.render_widget(
            Paragraph::new(
                "\n  No rules.\n\n  In Connections, b blocks the selected row's remote address and B its\n  \
                 remote port; in Processes, b blocks the process's exe. Blocks end when the monitor stops, unless saved with s.\n  \
                 Rules that load at start go in /etc/sockowl/rules.toml (see README). Loopback, this SSH\n  \
                 session and DNS to the resolvers in /etc/resolv.conf are never blocked.",
            )
            .block(Block::new().borders(Borders::TOP)),
            area,
        );
        return;
    }
    let widths = [
        Constraint::Length(4),
        Constraint::Length(14),
        Constraint::Fill(2),
        Constraint::Fill(1),
        Constraint::Length(16),
        Constraint::Length(12),
    ];
    let header = header_row(&["#", "Action", "Match", "Comment", "Origin", "Hits"]);
    // Fleet guard rows go first, in their own table above the rules: they
    // are always in view, and as they are not rules the selection (d, t)
    // never reaches them.
    let mut area = area;
    if !rules.fleet_guard.is_empty() {
        let fleet = rules.fleet_guard.iter().map(|g| {
            let what = match g {
                sockowl_proto::local::FleetGuard::Out(ep) => format!("out tcp {ep}"),
                sockowl_proto::local::FleetGuard::In(port) => format!("in tcp port {port}"),
            };
            Row::new(vec![Cell::from(""), Cell::from("guard (fleet)"), Cell::from(what), Cell::from(""), Cell::from(""), Cell::from("")])
                .style(Style::new().fg(Color::Magenta))
        });
        // Top border, header and one line per entry.
        let [top, rest] = Layout::vertical([Constraint::Length(rules.fleet_guard.len() as u16 + 2), Constraint::Fill(1)]).areas(area);
        f.render_widget(Table::new(fleet, widths).header(header.clone()).block(Block::new().borders(Borders::TOP)), top);
        area = rest;
    }
    let ids: Vec<RowId> = rules.rules.iter().map(|r| RowId::Rule(r.id)).collect();
    let now = crate::rules::unix_now();
    let table = Table::new(
        rules.rules.iter().enumerate().map(|(i, r)| {
            let color = if r.action == Action::Deny { Color::Red } else { Color::Green };
            Row::new(vec![
                Cell::from((i + 1).to_string()),
                Cell::from(action_label(r, now)),
                Cell::from(r.m.to_string()),
                Cell::from(r.comment.clone()),
                Cell::from(crate::text::sanitize(&r.origin.to_string())),
                Cell::from(Line::from(r.hits.to_string()).right_aligned()),
            ])
            .style(Style::new().fg(color))
        }),
        widths,
    );
    // With fleet rows above, their header names the columns.
    let table = if rules.fleet_guard.is_empty() { table.header(header) } else { table };
    render_table(f, app, table, &ids, area);
}

/// The Action cell of a rule: "allow", "deny tmp", "allow 59m".
pub(super) fn action_label(r: &crate::rules::Rule, now: u64) -> String {
    let mut s = r.action.to_string();
    if r.temporary {
        s.push_str(" tmp");
    }
    if let Some(u) = r.until {
        s.push(' ');
        s.push_str(&crate::rules::time_left(u, now));
    }
    s
}

/// The Hosts tab: blocked hostnames, the addresses learned for them and
/// the connections they denied.
pub(super) fn draw_hosts(f: &mut Frame, app: &mut App, rules: &Rules, area: Rect) {
    if rules.hosts.is_empty() && rules.blocklists.is_empty() {
        f.render_widget(
            Paragraph::new(
                "\n  No blocked hosts.\n\n  a blocks a hostname: ads.example.com blocks that name, *.example.com also every\n  \
                 name below it. In Connections, H blocks the hostname of the selected row.\n\n  \
                 sockowl learns the addresses from DNS answers and TLS server names and blocks them in\n  \
                 the kernel, also on open connections. s saves the list with the rules.\n\n  \
                 Lists of many names (hosts files, adblock lists) go in the rules file as [[blocklist]]\n  \
                 sections (see README). r reads them again.",
            )
            .block(Block::new().borders(Borders::TOP)),
            area,
        );
        return;
    }
    let ids = host_row_ids(rules);
    let lists = rules.blocklists.iter().map(|l| {
        let what = if l.error.is_empty() {
            format!("{} names{}", l.count, if l.skipped > 0 { format!(", {} lines skipped", l.skipped) } else { String::new() })
        } else {
            format!("not read: {}", l.error)
        };
        Row::new(vec![
            Cell::from(format!("list {}", l.path)),
            Cell::from(Line::from(l.addrs.to_string()).right_aligned()),
            Cell::from(what),
            Cell::from(l.comment.clone()),
            Cell::from(Line::from(l.hits.to_string()).right_aligned()),
        ])
        .style(Style::new().fg(if l.error.is_empty() { Color::Red } else { Color::Yellow }))
    });
    let table = Table::new(
        rules.hosts.iter().map(|h| {
            let mut addrs: Vec<String> = h.addrs.iter().take(4).map(|a| a.to_string()).collect();
            if h.addrs.len() > 4 {
                addrs.push(format!("+{} more", h.addrs.len() - 4));
            }
            let addrs = if addrs.is_empty() { "none seen yet".to_string() } else { addrs.join(", ") };
            Row::new(vec![
                Cell::from(h.pattern.clone()),
                Cell::from(Line::from(h.addrs.len().to_string()).right_aligned()),
                Cell::from(addrs),
                Cell::from(h.comment.clone()),
                Cell::from(Line::from(h.hits.to_string()).right_aligned()),
            ])
            .style(Style::new().fg(Color::Red))
        })
        .chain(lists),
        [Constraint::Fill(1), Constraint::Length(6), Constraint::Fill(2), Constraint::Fill(1), Constraint::Length(10)],
    )
    .header(header_row(&["Host", "Addrs", "Addresses", "Comment", "Hits"]));
    render_table(f, app, table, &ids, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::screen;
    use ratatui::{Terminal, backend::TestBackend};
    use sockowl_common::{FlowKey, FlowStats};

    #[test]
    fn blocked_rows_and_rules_tab() {
        use crate::rules::BlockTarget;
        let mut c = Collector::new(30);
        let mut k = FlowKey { family: 4, proto: 6, local_port: 1, remote_port: 443, ifindex: 2, ..Default::default() };
        k.remote_addr[..4].copy_from_slice(&[1, 1, 1, 1]);
        c.ingest([(k, FlowStats { tx_bytes: 5, ..Default::default() })], 1.0);
        let mut rules = Rules::default();
        let id = rules.block(BlockTarget::host("1.1.1.1".parse().unwrap())).unwrap();
        rules.set_origin(id, crate::rules::Origin::Ask { user: "j".into() });
        rules.rules[0].hits = 42;
        let mut app = App { show_graph: false, ..App::default() };
        let mut term = Terminal::new(TestBackend::new(120, 12)).unwrap();
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &rules)).unwrap();
        let buf = term.backend().buffer();
        let row = (0..10).find(|y| (0..120).map(|x| buf[(x, *y)].symbol()).collect::<String>().contains("1.1.1.1:443")).unwrap();
        assert_eq!(buf[(0, row)].fg, Color::Red, "blocked row is red");
        assert!(screen(&term).contains("RULES 1"));
        rules.default = Action::Deny;
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &rules)).unwrap();
        assert!(screen(&term).contains("DEFAULT DENY"));
        let dest = |last: u8, port, n| crate::ask::Dest {
            remote: std::net::IpAddr::from([93, 184, 215, last]),
            port,
            proto: 6,
            host: (last == 14).then(|| "example.com".to_string()),
            conns: vec![sockowl_common::ConnKey::default(); n],
        };
        app.ask = Some((
            crate::ask::Prompt {
                id: crate::ask::AskId { boot: 1, n: 1 },
                pid: 42,
                comm: "curl".into(),
                exe: "/usr/bin/curl".into(),
                path: None,
                user: "j".into(),
                dests: vec![dest(14, 443, 2), dest(15, 80, 1)],
                since: std::time::Instant::now(),
                selected: 1,
                scope: crate::ask::Scope::Port,
            },
            2,
        ));
        let mut big = Terminal::new(TestBackend::new(120, 20)).unwrap();
        big.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &rules)).unwrap();
        let s = screen(&big);
        println!("{s}");
        assert!(s.contains("sockowl asks") && s.contains("wants 3 connections to 2 destinations"), "{s}");
        assert!(s.contains("example.com (93.184.215.14)  tcp 443  ×2"), "{s}");
        assert!(s.contains("> 93.184.215.15  tcp 80"), "{s}");
        assert!(s.contains("rule: out exe /usr/bin/curl tcp port 80") && s.contains("2 more waiting"), "{s}");
        app.ask = None;
        app.tab = Tab::Rules;
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &rules)).unwrap();
        let s = screen(&term);
        println!("{s}");
        assert!(s.contains("deny") && s.contains("host 1.1.1.1") && s.contains("42"));
        assert!(s.contains("Origin") && s.contains("ask:j"), "{s}");
    }

    /// Fleet guard entries show as `guard (fleet)` rows above the rules,
    /// also with many rules in a small area. The header does not count
    /// them as rules, and the selection stays on the rules.
    #[test]
    fn fleet_guard_rows_are_not_rules() {
        use sockowl_proto::local::FleetGuard;
        let c = Collector::new(30);
        let mut rules = Rules::default();
        rules.block(crate::rules::BlockTarget::host("1.1.1.1".parse().unwrap())).unwrap();
        rules.fleet_guard = vec![FleetGuard::Out("192.0.2.7:7466".parse().unwrap()), FleetGuard::In(7466)];
        let mut app = App { show_graph: false, tab: Tab::Rules, ..App::default() };
        let mut term = Terminal::new(TestBackend::new(120, 12)).unwrap();
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &rules)).unwrap();
        let s = screen(&term);
        assert!(s.contains("RULES 1"), "{s}");
        let out = s.find("guard (fleet)  out tcp 192.0.2.7:7466").expect(&s);
        assert!(s.contains("guard (fleet)  in tcp port 7466"), "{s}");
        assert!(out < s.find("host 1.1.1.1").unwrap(), "fleet rows first: {s}");
        // The highlighted row is the rule.
        let buf = term.backend().buffer();
        let row = (0..12).find(|y| (0..120).map(|x| buf[(x, *y)].symbol()).collect::<String>().contains("host 1.1.1.1")).unwrap();
        assert_eq!(buf[(10, row)].bg, Color::DarkGray, "{s}");
        // Many rules in a small area: the fleet rows stay in view, also
        // with the last rule selected.
        for i in 2..40u8 {
            rules.block(crate::rules::BlockTarget::host(std::net::IpAddr::from([10, 0, 0, i]))).unwrap();
        }
        app.selected = 1000;
        app.anchor = None;
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &rules)).unwrap();
        let s = screen(&term);
        assert!(s.contains("guard (fleet)  out tcp 192.0.2.7:7466") && s.contains("guard (fleet)  in tcp port 7466"), "{s}");
        assert!(s.contains("39   deny           host 1.1.1.1"), "the last rule is in view: {s}");
        // Only the fleet entries: the table, not the "No rules." text.
        rules.rules.clear();
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &rules)).unwrap();
        let s = screen(&term);
        assert!(!s.contains("No rules.") && s.contains("guard (fleet)"), "{s}");
    }
}
