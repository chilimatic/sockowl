//! The Capture tab.

use super::*;

pub(super) fn draw_capture(f: &mut Frame, cap: Option<&Capture>, names: &Names, area: Rect) {
    let Some(cap) = cap else {
        f.render_widget(
            Paragraph::new(
                "\n  No capture running.\n\n  Select a row in Connections, Processes or Interfaces and press Enter.\n  \
                 Process and connection captures start with the flows known at that moment;\n  \
                 new flows of a process join within about a second.",
            )
            .block(Block::new().borders(Borders::TOP)),
            area,
        );
        return;
    };
    let [info, list, detail] =
        Layout::vertical([Constraint::Length(1), Constraint::Percentage(55), Constraint::Min(5)]).areas(area);
    let shown = cap.shown();
    let follow = match (cap.running, cap.follow) {
        (false, _) => "STOPPED (Enter on a row in tabs 1-3 starts a new capture)",
        (true, true) => "following",
        (true, false) => "paused view (End to follow)",
    };
    f.render_widget(
        Paragraph::new(format!(
            " {}   kept {}  received {}  ring drops {}   {follow}{}",
            cap.target.label(),
            cap.packets.len(),
            cap.received,
            cap.dropped,
            match &cap.filter {
                Some(flt) => format!("   filter [{}] shows {}", flt.text(), shown.len()),
                None => String::new(),
            }
        ))
        .style(Style::new().fg(Color::Yellow)),
        info,
    );

    // Only build rows for the visible window: a capture can hold 20k packets.
    let visible = list.height.saturating_sub(2).max(1) as usize;
    let pos = shown.partition_point(|i| *i <= cap.selected).saturating_sub(1);
    let start = pos.saturating_sub(visible - 1);
    let first_no = cap.received - cap.packets.len() as u64 + 1;
    let rows = shown.iter().skip(start).take(visible).filter_map(|&i| cap.packets.get(i).map(|p| (i, p))).map(|(i, p)| {
        let t = p.time.duration_since(cap.started).unwrap_or_default().as_secs_f64();
        let s = &p.decoded.summary;
        let dir = if p.egress {
            Cell::from("↑").style(Style::new().fg(Color::Magenta))
        } else {
            Cell::from("↓").style(Style::new().fg(Color::Green))
        };
        Row::new(vec![
            Cell::from(Line::from((first_no + i as u64).to_string()).right_aligned()),
            Cell::from(format!("{t:.3}")),
            dir,
            Cell::from(names.get(p.ifindex)),
            Cell::from(s.src.clone()),
            Cell::from(s.dst.clone()),
            Cell::from(s.proto.clone()),
            Cell::from(Line::from(p.orig_len.to_string()).right_aligned()),
            Cell::from(s.info.clone()),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Length(1),
            Constraint::Length(10),
            Constraint::Length(24),
            Constraint::Length(24),
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Fill(1),
        ],
    )
    .header(header_row(&["No.", "Time", "", "Iface", "Source", "Destination", "Proto", "Len", "Info"]))
    .block(Block::new().borders(Borders::TOP))
    .row_highlight_style(Style::new().bg(Color::DarkGray));
    let mut state = TableState::default().with_selected((!shown.is_empty()).then_some(pos - start));
    f.render_stateful_widget(table, list, &mut state);

    let Some(p) = shown.get(pos).and_then(|i| cap.packets.get(*i)) else { return };
    let [fields, hex] = Layout::horizontal([Constraint::Fill(1), Constraint::Length(76)]).areas(detail);
    let mut lines: Vec<Line> = vec![Line::from(format!(
        "{}  {}  {} bytes on wire, {} captured",
        if p.egress { "egress" } else { "ingress" },
        names.get(p.ifindex),
        p.orig_len,
        p.data.len()
    ))];
    lines.extend(p.decoded.lines.iter().map(|l| Line::from(l.clone())));
    f.render_widget(
        Paragraph::new(lines)
            .wrap(ratatui::widgets::Wrap { trim: false })
            .block(Block::bordered().title(" decoded ")),
        fields,
    );
    let dump: Vec<Line> = hexdump(&p.data).into_iter().map(Line::from).collect();
    f.render_widget(Paragraph::new(dump).block(Block::bordered().title(" bytes ")), hex);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::screen;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn capture_view_lists_and_decodes() {
        use crate::capture::{Capture, Captured, Target};
        use crate::decode::tests::tcp_syn;
        use sockowl_common::{CAPTURE_LEN, PacketEvent};
        let syn = tcp_syn();
        let mut ev = PacketEvent {
            ts_ns: 0, ifindex: 2, len: syn.len() as u32, cap_len: syn.len() as u32,
            ethertype: 0x0800, egress: 1, has_l2: 1, data: [0; CAPTURE_LEN],
        };
        ev.data[..syn.len()].copy_from_slice(&syn);
        let mut cap = Capture::new(Target::Interface { index: 2, name: "eth0".into() });
        for _ in 0..3 {
            cap.push(Captured::from_event(&ev, 0));
        }
        cap.dropped = 7;
        let mut app = App { tab: Tab::Capture, show_graph: false, ..App::default() };
        let mut term = Terminal::new(TestBackend::new(140, 30)).unwrap();
        let c = Collector::new(30);
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), Some(&cap), &Rules::default())).unwrap();
        let buf = term.backend().buffer();
        let screen = (0..30)
            .map(|y| (0..140).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        println!("{screen}");
        assert!(screen.contains("capturing interface eth0"));
        assert!(screen.contains("ring drops 7"));
        assert!(screen.contains("[SYN] seq 1000"));
        assert!(screen.contains("TCP     40000 → 443"));
        assert!(screen.contains("0000  aa bb cc dd ee ff"));
        // A filter that shows nothing: an empty list, no detail.
        cap.set_filter(Some(crate::pfilter::Filter::parse("dns").unwrap()));
        term.draw(|f| draw(f, &mut app, &c, &Names::default(), Some(&cap), &Rules::default())).unwrap();
        let s = self::screen(&term);
        assert!(s.contains("filter [dns] shows 0") && !s.contains("[SYN] seq 1000"), "{s}");
    }
}
