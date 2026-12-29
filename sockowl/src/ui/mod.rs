//! Rendering with ratatui.

mod capture;
mod charts;
mod logs;
mod overlays;
mod rules;
mod tables;

use self::{capture::*, charts::*, logs::*, overlays::*, rules::*, tables::*};

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    symbols::Marker,
    text::{Line, Span},
    widgets::{
        Axis, Bar, BarChart, BarGroup, Block, Borders, Cell, Chart, Clear, Dataset, GraphType, Paragraph, Row, Sparkline,
        Table, TableState, Tabs,
        canvas::{Canvas, Line as CanvasLine, Points},
    },
};

use sockowl_common::{ACTION_DENY, DIR_IN};

use crate::{
    ask::{ASK_TIMEOUT, Prompt},
    rules::{Action, Dir, Rules, proto_name},
    app::{App, ConnRow, Modal, RowId, Sort, Tab, host_row_ids, human},
    capture::Capture,
    decode::hexdump,
    collector::{Collector, HISTORY, addr},
    graph::{self, Kind, Verdict},
    ifaces::Names,
};

fn rate(v: f64) -> String {
    format!("{}/s", human(v))
}

/// Rows the traffic graph takes. Hidden when the terminal is too short.
const GRAPH_HEIGHT: u16 = 10;

pub fn draw(f: &mut Frame, app: &mut App, c: &Collector, names: &Names, cap: Option<&Capture>, rules: &Rules) {
    // The Graph tab needs the height more than the traffic chart.
    let chart = app.show_graph && app.tab != Tab::Graph;
    let graph_height = if chart && f.area().height >= GRAPH_HEIGHT + 10 { GRAPH_HEIGHT } else { 0 };
    let [header, graph, tabs, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(graph_height),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .areas(f.area());

    // Loopback is excluded from the totals because both ends of each
    // packet are local.
    let (tx, rx) = c.total_history.back().copied().unwrap_or_default();
    if graph_height > 0 {
        draw_graph(f, app, c, graph);
    }
    let paused = if app.paused { "  [PAUSED]" } else { "" };
    let profile = if rules.profile.is_empty() { String::new() } else { format!("  PROFILE {}", rules.profile) };
    let capturing = match cap {
        Some(k) if k.running => format!("  ● capturing {}", k.target.label()),
        Some(k) => format!("  ■ stopped {}", k.target.label()),
        None => String::new(),
    };
    f.render_widget(
        Paragraph::new(format!(
            " sockowl   ↑ {}  ↓ {}   flows {}{}{}{}   {}",
            rate(tx),
            rate(rx),
            c.flows.len(),
            match (rules.rules.len(), rules.default) {
                (0, Action::Allow) => String::new(),
                (n, Action::Allow) => format!("  RULES {n}"),
                (n, Action::Deny) => format!("  RULES {n}  DEFAULT DENY"),
                (n, Action::Ask) => format!("  RULES {n}  ASK"),
            },
            match &app.ask {
                Some((_, more)) if app.ask_hidden => format!("  {} QUESTIONS WAITING (? shows)", more + 1),
                _ => String::new(),
            } + &profile
                + paused,
            capturing,
            // Replies carry paths and names from other programs: no bidi
            // or invisible characters reach the terminal.
            crate::text::display(&app.status)
        ))
        .style(Style::new().add_modifier(Modifier::BOLD)),
        header,
    );

    let idx = Tab::ALL.iter().position(|t| *t == app.tab).unwrap_or(0);
    f.render_widget(
        Tabs::new(Tab::ALL.iter().enumerate().map(|(i, t)| format!("{} {}", (i + 1) % 10, t.title())))
            .select(idx)
            .highlight_style(Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
        tabs,
    );

    match app.tab {
        Tab::Connections => draw_conns(f, app, c, names, rules, body),
        Tab::Rules => draw_rules(f, app, rules, body),
        Tab::Processes => draw_procs(f, app, c, names, rules, body),
        Tab::Interfaces => draw_ifaces(f, app, c, names, body),
        Tab::Capture => draw_capture(f, cap, names, body),
        Tab::Graph => draw_conn_graph(f, app, body),
        Tab::Hosts => draw_hosts(f, app, rules, body),
        Tab::Log => draw_log(f, app, body),
        Tab::Usage => draw_usage(f, app, body),
        Tab::Devices => draw_devices(f, app, body),
    }

    let sort = match app.sort {
        Sort::Rate => "rate",
        Sort::Total => "total",
        Sort::Process => "name",
    };
    // The key that clears the filter, shown only while a filter is set.
    let esc = if app.filter.is_empty() { "" } else { " Esc clear" };
    let footer_text = if let Some(Modal::Host(input)) = &app.modal {
        format!(" block host (name or *.domain): {}█   (Enter block, Esc cancel)", input)
    } else if matches!(app.modal, Some(Modal::CaptureFilter)) {
        format!(
            " capture filter (tcp, udp, port 443, host 1.1.1.1, net 10.0.0.0/8, dns, tls, not, and, or): {}█   (Enter apply, empty clears, Esc cancel)",
            app.capture_filter_input
        )
    } else if matches!(app.modal, Some(Modal::Filter)) {
        format!(" filter: {}█   (Enter keep, Esc clear)", app.filter)
    } else if app.tab == Tab::Capture {
        format!(
            " q quit  ←→/0-9 view  ↑↓ PgUp/PgDn Home select  End/f follow  / filter{}  S tcp stream  s save shown as .pcap  c clear  x stop  g graph",
            if app.capture_filter_input.is_empty() { "" } else { " Esc clear" }
        )
    } else if app.tab == Tab::Hosts {
        " q quit  ←→/0-9 view  ↑↓ select  a block a host  d remove  r reload lists  s save to rules file".to_string()
    } else if app.tab == Tab::Graph {
        format!(
            " q quit  ←→/0-9 view  ↑↓ select node  Enter its connections  e show all/fold  a rule  b block it  z level [{}]  p pause  h names  v veth/bridge [{}]",
            app.graph_level.label(),
            if app.show_virtual { "on" } else { "off" }
        )
    } else if app.tab == Tab::Usage {
        format!(
            " q quit  ←→/0-9 view  ↑↓ select  s sort column [{}]  S reverse  d {}  / filter [{}]{esc}   local days, 400 kept",
            crate::app::USAGE_COLUMNS[app.usage_sort],
            if app.usage_dests { "programs" } else { "destinations" },
            app.filter
        )
    } else if app.tab == Tab::Devices {
        format!(
            " q quit  ←→/0-9 view  ↑↓ select  r scan now  o check ports  w wake (WoL)  / filter [{}]{esc}   gray: not seen for 15 min",
            app.filter
        )
    } else if app.tab == Tab::Log {
        if app.show_dns {
            format!(
                " q quit  ←→/0-9 view  ↑↓ select  d connection log  b block name  / filter [{}]{esc}   DNS answers, newest first",
                app.filter
            )
        } else {
            format!(
                " q quit  ←→/0-9 view  ↑↓ select  d DNS log  b/B/H/P block ip/port/host/program  / filter [{}]{esc}   newest first, read every 2 s",
                app.filter
            )
        }
    } else if app.tab == Tab::Rules {
        " q quit  ←→/0-9 view  ↑↓ select  d remove rule  t end time 1h/1d/never  P profile  G learn rules  s save to rules file   tmp rules end when the monitor stops".to_string()
    } else {
        let block = match app.tab {
            Tab::Connections => "  a rule  b/B/H block ip/port/host",
            Tab::Processes => "  a rule  b block exe  Q QUIC off  L limit",
            _ => "",
        };
        format!(
            " q quit  ←→/0-9 view  Enter capture{block}  r/t/n sort [{sort}]  / filter [{}]{esc}  h names  v veth/bridge [{}]  p pause  g graph",
            app.filter,
            if app.show_virtual { "on" } else { "off" }
        )
    };
    f.render_widget(Paragraph::new(footer_text).style(Style::new().fg(Color::DarkGray)), footer);
    match &app.modal {
        Some(Modal::Profiles) => draw_profiles(f, app, rules),
        Some(Modal::Suggestions) => draw_suggestions(f, app),
        Some(Modal::Stream(v)) => draw_stream(f, v),
        _ => {}
    }
    if let Some((p, more)) = &app.ask
        && !app.ask_hidden
    {
        draw_ask(f, p, *more, &app.status);
    }
    // Last: it takes the keys before the question window.
    if let Some(Modal::RuleMenu(menu)) = &app.modal {
        draw_rule_menu(f, menu);
    }
}

fn header_row(cols: &[&'static str]) -> Row<'static> {
    Row::new(cols.iter().copied()).style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
}

fn render_table(f: &mut Frame, app: &mut App, table: Table, ids: &[RowId], area: Rect) {
    let selected = app.sync_selection(ids);
    let mut state = TableState::default().with_selected(Some(selected));
    f.render_stateful_widget(
        table
            .block(Block::new().borders(Borders::TOP))
            .row_highlight_style(Style::new().bg(Color::DarkGray)),
        area,
        &mut state,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use sockowl_common::{FlowKey, FlowStats};
    use ratatui::{Terminal, backend::TestBackend};

    /// Renders with fake traffic: a download ramp and a small upload.
    pub(super) fn render(width: u16, height: u16, show_graph: bool) -> String {
        let mut c = Collector::new(1000);
        let mut k = FlowKey { family: 4, proto: 6, local_port: 1, remote_port: 443, ifindex: 2, ..Default::default() };
        k.local_addr[..4].copy_from_slice(&[10, 0, 0, 2]);
        k.remote_addr[..4].copy_from_slice(&[1, 1, 1, 1]);
        let (mut tx, mut rx) = (0u64, 0u64);
        for i in 0..90u64 {
            tx += 20_000 + (i % 7) * 3_000;
            rx += (i % 30) * 40_000;
            c.ingest([(k, FlowStats { tx_bytes: tx, rx_bytes: rx, ..Default::default() })], 1.0);
        }
        let mut app = App { show_graph, ..App::default() };
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &Rules::default())).unwrap();
        let buf = term.backend().buffer();
        (0..height)
            .map(|y| (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub(super) fn screen(term: &Terminal<TestBackend>) -> String {
        let buf = term.backend().buffer();
        let (w, h) = (buf.area.width, buf.area.height);
        (0..h).map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn graph_shows_on_top() {
        let screen = render(100, 30, true);
        println!("{screen}");
        assert!(screen.lines().nth(1).unwrap().contains("traffic (excl. lo)"));
        assert!(screen.contains("now"));
    }

    /// A reply in the status line (a path from another program) reaches
    /// the terminal without bidi, invisible or control characters.
    #[test]
    fn status_line_is_sanitized() {
        let mut app = App { status: "limit removed for /usr/bin/\u{202e}lruc\u{200b}\u{1b}[2J".into(), ..App::default() };
        let mut term = Terminal::new(TestBackend::new(160, 10)).unwrap();
        term.draw(|f| draw(f, &mut app, &Collector::new(1), &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        assert!(s.contains("limit removed for /usr/bin/?lruc??[2J"), "{s}");
        assert!(!s.contains(['\u{202e}', '\u{200b}', '\u{1b}']));
    }

    #[test]
    fn graph_hidden_by_toggle_or_small_terminal() {
        assert!(!render(100, 30, false).contains("traffic (excl. lo)"));
        assert!(!render(100, 15, true).contains("traffic (excl. lo)"));
    }
}
