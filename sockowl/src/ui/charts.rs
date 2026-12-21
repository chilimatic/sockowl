//! The traffic chart on top and the Graph tab.

use super::*;

/// Color of an edge by the kernel's verdict. Idle edges are gray.
pub(super) fn verdict_color(v: Verdict, rate: f64) -> Color {
    match v {
        Verdict::Deny => Color::Red,
        Verdict::Ask => Color::Yellow,
        _ if rate < 1.0 => Color::DarkGray,
        Verdict::Allow => Color::Green,
        Verdict::None => Color::Blue,
    }
}

/// The Graph tab: processes around this host, their remote ends outside.
/// Dots run along each line: outward for upload, inward for download.
pub(super) fn draw_conn_graph(f: &mut Frame, app: &App, area: Rect) {
    let g = &app.graph;
    let motion = &app.graph_motion;
    let edge_key = |e: &graph::Edge| (g.nodes[e.from].label.clone(), g.nodes[e.to].label.clone());
    let [canvas_area, info] = Layout::vertical([Constraint::Min(5), Constraint::Length(1)]).areas(area);
    let sel = app.graph_sel;
    let canvas = Canvas::default()
        .block(Block::default().borders(Borders::ALL).title(format!(" connections by {} ", app.graph_level.label())))
        .marker(Marker::Braille)
        .x_bounds([-1.3, 1.3])
        .y_bounds([-1.15, 1.15])
        .paint(|ctx| {
            for e in &g.edges {
                let (a, b) = (&g.nodes[e.from], &g.nodes[e.to]);
                let color = verdict_color(e.traffic.verdict, e.traffic.tx + e.traffic.rx);
                ctx.draw(&CanvasLine { x1: a.x, y1: a.y, x2: b.x, y2: b.y, color });
                // Process to host, thin: every process belongs to this host.
                ctx.draw(&CanvasLine { x1: 0.0, y1: 0.0, x2: a.x, y2: a.y, color: Color::DarkGray });
            }
            ctx.layer();
            for e in &g.edges {
                let (a, b) = (&g.nodes[e.from], &g.nodes[e.to]);
                let at = |s: f64| (a.x + (b.x - a.x) * s, a.y + (b.y - a.y) * s);
                let m = motion.get(&edge_key(e)).copied().unwrap_or_default();
                let up: Vec<(f64, f64)> =
                    graph::dots_at(m.phase_up, graph::dot_count(m.up)).into_iter().map(at).collect();
                let down: Vec<(f64, f64)> =
                    graph::dots_at(m.phase_down, graph::dot_count(m.down)).into_iter().map(|s| at(1.0 - s)).collect();
                ctx.draw(&Points { coords: &up, color: Color::LightMagenta });
                ctx.draw(&Points { coords: &down, color: Color::LightCyan });
            }
            ctx.layer();
            for (i, n) in g.nodes.iter().enumerate() {
                let mut label: String = n.label.chars().take(22).collect();
                if n.label.chars().count() > 22 {
                    label.push('…');
                }
                let style = match n.kind {
                    _ if i == sel => Style::new().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD),
                    Kind::Host => Style::new().add_modifier(Modifier::BOLD),
                    Kind::Process => Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
                    Kind::Remote => Style::new().fg(Color::Gray),
                    Kind::More => Style::new().fg(Color::DarkGray),
                };
                // Centered on the node; labels on the left half end at it.
                let w = label.chars().count() as f64 * 2.6 / f64::from(canvas_area.width.max(1));
                let x = if n.x < -0.05 { n.x - w } else if n.x > 0.05 { n.x } else { n.x - w / 2.0 };
                ctx.print(x, n.y, Line::styled(label, style));
            }
        });
    f.render_widget(canvas, canvas_area);
    let text = match g.nodes.get(sel) {
        Some(n) => {
            let a = &n.traffic;
            let hidden = if g.hidden > 0 { format!("   {} quiet processes not shown", g.hidden) } else { String::new() };
            format!(" {}   ↑ {}  ↓ {}   {} connections{hidden}", n.label, rate(a.tx), rate(a.rx), a.conns)
        }
        None => " no connections".into(),
    };
    f.render_widget(Paragraph::new(text).style(Style::new().add_modifier(Modifier::BOLD)), info);
}

/// Mirrored histogram of total traffic: download above the zero line,
/// upload below. Each half has its own scale, shown on the y axis, so a
/// small upload stays visible next to a large download.
/// The newest sample is on the right.
pub(super) fn draw_graph(f: &mut Frame, app: &App, c: &Collector, area: Rect) {
    let hist = &c.total_history;
    let peak_down = hist.iter().map(|h| h.1).fold(0.0, f64::max).max(1.0);
    let peak_up = hist.iter().map(|h| h.0).fold(0.0, f64::max).max(1.0);
    let start = HISTORY - hist.len();
    // Each sample becomes 4 points across its slot, so Braille bars have no
    // gaps on terminals wider than the history length.
    const SUB: usize = 4;
    let bars = |value: &dyn Fn(&(f64, f64)) -> f64| -> Vec<(f64, f64)> {
        hist.iter()
            .enumerate()
            .flat_map(|(i, h)| {
                let v = value(h);
                (0..SUB).map(move |j| ((start + i) as f64 + j as f64 / SUB as f64, v))
            })
            .collect()
    };
    let down = bars(&|h| h.1 / peak_down);
    let up = bars(&|h| -h.0 / peak_up);
    let (now_up, now_down) = hist.back().copied().unwrap_or_default();

    let down_style = Style::new().fg(Color::Green);
    let up_style = Style::new().fg(Color::Magenta);
    let title = Line::from(vec![
        Span::raw(" traffic (excl. lo)  "),
        Span::styled(format!("↓ {}", rate(now_down)), down_style.add_modifier(Modifier::BOLD)),
        Span::raw(format!(" peak {}   ", rate(peak_down))),
        Span::styled(format!("↑ {}", rate(now_up)), up_style.add_modifier(Modifier::BOLD)),
        Span::raw(format!(" peak {} ", rate(peak_up))),
    ]);
    let span_secs = (HISTORY as f64 * app.interval_secs).round();
    let chart = Chart::new(vec![
        Dataset::default().marker(Marker::Braille).graph_type(GraphType::Bar).style(down_style).data(&down),
        Dataset::default().marker(Marker::Braille).graph_type(GraphType::Bar).style(up_style).data(&up),
    ])
    .block(Block::bordered().title(title))
    .x_axis(
        Axis::default()
            .bounds([0.0, HISTORY as f64])
            .labels([format!("-{span_secs}s"), "now".to_string()])
            .style(Style::new().fg(Color::DarkGray)),
    )
    .y_axis(
        Axis::default()
            .bounds([-1.0, 1.0])
            .labels([
                Span::styled(format!("↑{}", rate(peak_up)), up_style),
                Span::raw("0"),
                Span::styled(format!("↓{}", rate(peak_down)), down_style),
            ])
            .style(Style::new().fg(Color::DarkGray)),
    );
    f.render_widget(chart, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};
    use sockowl_common::{FlowKey, FlowStats};

    #[test]
    fn graph_tab_draws_nodes_and_labels() {
        let mut c = Collector::new(30);
        let mut k = FlowKey { family: 4, proto: 6, local_port: 40000, remote_port: 443, ifindex: 2, ..Default::default() };
        k.local_addr[..4].copy_from_slice(&[10, 0, 0, 2]);
        k.remote_addr[..4].copy_from_slice(&[1, 1, 1, 1]);
        c.ingest([(k, FlowStats { tx_bytes: 0, ..Default::default() })], 1.0);
        c.ingest([(k, FlowStats { tx_bytes: 50_000, rx_bytes: 900_000, ..Default::default() })], 1.0);
        let mut app = App { tab: Tab::Graph, anim: 1.3, ..App::default() };
        let build = |app: &App| graph::build(&c, &Names::default(), app.show_virtual, app.show_hosts, app.graph_level, &app.graph_open);
        app.set_graph(build(&app));
        app.step_graph_motion();
        let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &Rules::default())).unwrap();
        let buf = term.backend().buffer();
        let text: String = (0..40).map(|y| (0..120).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect();
        assert!(text.contains("this host"), "{text}");
        assert!(text.contains("1.1.1.1"), "{text}");
        assert!(text.contains("6 Graph"));
        let labels: Vec<&str> = app.graph.nodes.iter().map(|n| n.label.as_str()).collect();
        assert_eq!(labels, vec!["this host", "(forwarded)", "1.1.1.1"]);
        assert_eq!(app.graph.nodes[2].target, graph::Target::Addr("1.1.1.1".parse().unwrap()), "b blocks the address");
        assert_eq!(app.graph.nodes[1].target, graph::Target::None, "no exe known");
        // z: containers; the host's own processes share one node.
        app.on_key(crate::app::Key::Char('z'));
        app.set_graph(build(&app));
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), None, &Rules::default())).unwrap();
        assert_eq!(app.graph.nodes[1].label, "host processes");
    }
}
