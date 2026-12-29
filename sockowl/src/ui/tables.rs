//! The Connections, Processes and Interfaces tabs.

use super::*;

/// Column widths of the Connections tab, with the Geo column or without.
pub(super) fn conn_columns(geo: bool) -> Vec<Constraint> {
    let mut c = vec![Constraint::Length(16), Constraint::Length(7), Constraint::Length(5), Constraint::Fill(1), Constraint::Fill(1)];
    if geo {
        c.push(Constraint::Fill(1));
    }
    c.extend([Constraint::Length(12), Constraint::Length(10), Constraint::Length(10), Constraint::Length(10), Constraint::Length(8)]);
    c
}

pub(super) fn conn_headers(geo: bool) -> Vec<&'static str> {
    let mut h = vec!["Process", "PID", "Proto", "Local", "Remote"];
    if geo {
        h.push("Geo (DB-IP)");
    }
    h.extend(["Iface", "State", "↑", "↓", "Total"]);
    h
}

/// " (name from tls)" when the row has a hostname.
pub(super) fn name_source(r: &ConnRow) -> String {
    if r.host.is_some() { format!(" (name from {})", r.host_source) } else { String::new() }
}

/// "   opened out, allowed" from the kernel's connection state.
pub(super) fn verdict(r: &ConnRow) -> String {
    match r.conn {
        Some(c) => format!(
            "   opened {}, {}",
            if c.dir == DIR_IN { "in" } else { "out" },
            if c.action == ACTION_DENY { "denied" } else { "allowed" }
        ),
        None => String::new(),
    }
}

pub(super) fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

pub(super) fn draw_conns(f: &mut Frame, app: &mut App, c: &Collector, names: &Names, rules: &Rules, area: Rect) {
    let rows = app.conn_rows(c, names);
    let ids: Vec<RowId> = rows.iter().map(|r| r.id()).collect();
    let [area, detail] = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(area);
    let geo_col = app.geo.loaded();
    let line = match app.selected_in(&ids).map(|i| &rows[i]) {
        Some(r) if !r.source.is_empty() => format!(
            " {}{}{}   exe {}   user {}   unit {}   owner from {}{}",
            r.remote_addr,
            name_source(r),
            if r.geo.is_empty() { String::new() } else { format!("   {}", r.geo) },
            or_dash(&r.exe),
            or_dash(&r.user),
            or_dash(&r.unit),
            r.source,
            verdict(r)
        ),
        Some(r) => format!(" {}{}   owner unknown{}", r.remote_addr, name_source(r), verdict(r)),
        None => String::new(),
    };
    f.render_widget(Paragraph::new(line).style(Style::new().fg(Color::Cyan)), detail);
    let table = Table::new(
        rows.into_iter().map(|r| {
            let remote = addr(r.key.family, &r.key.remote_addr, r.key.remote_port);
            // The kernel's verdict when it has one; else what the rules say
            // for a new outbound connection.
            let blocked = match r.conn {
                Some(c) => c.action == ACTION_DENY,
                None => rules.denies(r.key.proto, remote, &r.exe, Dir::Out),
            };
            let style = if blocked { Style::new().fg(Color::Red) } else { Style::new() };
            let mut cells = vec![
                Cell::from(r.process),
                Cell::from(r.pid),
                Cell::from(r.proto),
                Cell::from(r.local),
                Cell::from(r.remote),
            ];
            if geo_col {
                cells.push(Cell::from(r.geo));
            }
            cells.extend([
                Cell::from(r.iface),
                Cell::from(r.state),
                Cell::from(Line::from(rate(r.tx_rate)).right_aligned()),
                Cell::from(Line::from(rate(r.rx_rate)).right_aligned()),
                Cell::from(Line::from(human(r.total as f64)).right_aligned()),
            ]);
            Row::new(cells).style(style)
        }),
        conn_columns(geo_col),
    )
    .header(header_row(&conn_headers(geo_col)));
    render_table(f, app, table, &ids, area);
}

pub(super) fn draw_procs(f: &mut Frame, app: &mut App, c: &Collector, names: &Names, rules: &Rules, area: Rect) {
    let rows = app.proc_rows(c, names);
    let ids: Vec<RowId> = rows.iter().map(|r| r.id()).collect();
    let table = Table::new(
        rows.into_iter().map(|r| {
            let blocked = rules.denies_exe(&r.exe);
            let limit = rules.limit_of(&r.exe).map(|l| l.label()).unwrap_or_default();
            let style = if blocked {
                Style::new().fg(Color::Red)
            } else if !limit.is_empty() {
                Style::new().fg(Color::Yellow)
            } else {
                Style::new()
            };
            Row::new(vec![
                Cell::from(r.process),
                Cell::from(r.pid),
                Cell::from(r.user),
                Cell::from(r.exe),
                Cell::from(limit),
                Cell::from(Line::from(r.conns.to_string()).right_aligned()),
                Cell::from(Line::from(rate(r.tx_rate)).right_aligned()),
                Cell::from(Line::from(rate(r.rx_rate)).right_aligned()),
                Cell::from(Line::from(human(r.total as f64)).right_aligned()),
            ])
            .style(style)
        }),
        [
            Constraint::Length(16),
            Constraint::Length(8),
            Constraint::Length(10),
            Constraint::Fill(1),
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(10),
        ],
    )
    .header(header_row(&["Process", "PID", "User", "Exe", "Limit", "Flows", "↑", "↓", "Total"]));
    render_table(f, app, table, &ids, area);
}

pub(super) fn draw_ifaces(f: &mut Frame, app: &mut App, c: &Collector, names: &Names, area: Rect) {
    let rows = app.iface_rows(c, names);
    let [list, spark] = Layout::vertical([Constraint::Min(3), Constraint::Length(8)]).areas(area);
    let ids: Vec<RowId> = rows.iter().map(|r| r.id()).collect();
    let selected = app.selected_in(&ids).map(|i| (rows[i].index, rows[i].name.clone()));
    let table = Table::new(
        rows.into_iter().map(|r| {
            Row::new(vec![
                Cell::from(r.name),
                Cell::from(r.kind),
                Cell::from(Line::from(rate(r.tx_rate)).right_aligned()),
                Cell::from(Line::from(rate(r.rx_rate)).right_aligned()),
                Cell::from(Line::from(human(r.total as f64)).right_aligned()),
            ])
        }),
        [Constraint::Fill(1), Constraint::Length(10), Constraint::Length(12), Constraint::Length(12), Constraint::Length(10)],
    )
    .header(header_row(&["Interface", "Kind", "↑", "↓", "Total"]));
    render_table(f, app, table, &ids, list);

    if let Some((idx, name)) = selected {
        let data: Vec<u64> = c.ifaces.get(&idx).map(|s| s.history.iter().copied().collect()).unwrap_or_default();
        let peak = data.iter().copied().max().unwrap_or(0);
        f.render_widget(
            Sparkline::default()
                .block(Block::bordered().title(format!(" {name}: history, peak {} ", rate(peak as f64))))
                .data(&data)
                .style(Style::new().fg(Color::Green)),
            spark,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::{render, screen};
    use ratatui::{Terminal, backend::TestBackend};
    use sockowl_common::{FlowKey, FlowStats};

    #[test]
    fn geo_column_only_with_databases() {
        assert_eq!(conn_columns(false).len(), conn_headers(false).len());
        assert_eq!(conn_columns(true).len(), conn_headers(true).len());
        assert!(!render(140, 20, false).contains("Geo (DB-IP)"), "no files, no column");
        let Some(dir) = std::env::var_os("SOCKOWL_GEO_TEST_DIR") else { return };
        let mut c = Collector::new(30);
        let mut k = FlowKey { family: 4, proto: 6, local_port: 1, remote_port: 443, ifindex: 2, ..Default::default() };
        k.remote_addr[..4].copy_from_slice(&[1, 1, 1, 1]);
        c.ingest([(k, FlowStats { tx_bytes: 5, ..Default::default() })], 1.0);
        let mut app = App { show_graph: false, ..App::default() };
        app.geo = crate::geo::Geo::open(std::path::Path::new(&dir));
        let mut term = Terminal::new(TestBackend::new(160, 12)).unwrap();
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        assert!(s.contains("Geo (DB-IP)") && s.contains("AS13335 Cloudflare"), "{s}");
        app.filter = "cloudflare".into();
        assert_eq!(app.conn_rows(&c, &Names::default()).len(), 1, "the filter finds the AS name");
    }

    #[test]
    fn owner_details_in_detail_line_and_process_tab() {
        use crate::procmap::{Owner, ProcDetails};
        let mut c = Collector::new(30);
        let mut k = FlowKey { family: 4, proto: 6, local_port: 1, remote_port: 443, ifindex: 2, ..Default::default() };
        k.local_addr[..4].copy_from_slice(&[10, 0, 0, 2]);
        c.ingest([(k, FlowStats { tx_bytes: 5, cookie: 9, ..Default::default() })], 1.0);
        let f = c.flows.get_mut(&k).unwrap();
        f.owner_cookie = 9;
        f.owner_source = crate::collector::OwnerSource::Kernel;
        f.owner = Some(Owner {
            details: Some(ProcDetails {
                name: String::new(),
                exe: "/usr/bin/curl".into(),
                path: None,
                user: "j".into(),
                unit: "app-foo.scope".into(),
                cgroup: "/user.slice/app-foo.scope".into(),
            }),
            ..Owner::new(7, "renamed")
        });
        let mut app = App { show_graph: false, ..App::default() };
        let mut term = Terminal::new(TestBackend::new(140, 12)).unwrap();
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        println!("{s}");
        assert!(s.contains("exe /usr/bin/curl   user j   unit app-foo.scope   owner from kernel"));
        app.tab = Tab::Processes;
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        println!("{s}");
        assert!(s.contains("renamed") && s.contains("/usr/bin/curl"));
    }
}
