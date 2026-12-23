//! Windows over the tabs: the stream view, the suggestion list, the
//! profile picker, the rule menu and the ask-mode question.

use super::*;

/// The "follow stream" view over the whole screen.
pub(super) fn draw_stream(f: &mut Frame, v: &crate::app::StreamView) {
    let r = f.area();
    let height = r.height.saturating_sub(3) as usize;
    let lines: Vec<Line> = v
        .lines
        .iter()
        .skip(v.scroll)
        .take(height)
        .map(|(side, text)| {
            let style = match side {
                Some(true) => Style::new().fg(Color::Red),
                Some(false) => Style::new().fg(Color::Blue),
                None => Style::new().fg(Color::Yellow).add_modifier(Modifier::ITALIC),
            };
            Line::from(Span::styled(text.clone(), style))
        })
        .collect();
    let footer = format!(" ↑↓ PgUp/PgDn Home/End scroll   Esc close   line {}/{} ", v.scroll + 1, v.lines.len().max(1));
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(v.title.clone()).title_bottom(footer).border_style(Style::new().fg(Color::Cyan))),
        r,
    );
}

/// The profile picker over the Rules tab.
/// Learning mode: the suggested allow rules, each picked or not.
pub(super) fn draw_suggestions(f: &mut Frame, app: &App) {
    let a = f.area();
    let h = a.height.saturating_sub(4).max(6);
    let w = a.width.saturating_sub(6).max(20);
    let r = Rect { x: a.x + (a.width - w) / 2, y: a.y + (a.height - h) / 2, width: w, height: h };
    let rows = (h as usize).saturating_sub(5);
    let first = app.suggest_sel.saturating_sub(rows.saturating_sub(1));
    let mut lines: Vec<Line> = app
        .suggestions
        .iter()
        .enumerate()
        .skip(first)
        .take(rows)
        .map(|(i, s)| {
            let mark = if s.picked { "[x]" } else { "[ ]" };
            let style = if i == app.suggest_sel { Style::new().fg(Color::Black).bg(Color::Cyan) } else { Style::new() };
            Line::from(vec![
                Span::styled(format!(" {mark} allow {} ", s.m), style),
                Span::styled(format!(" {} dest: {}", s.count, s.examples.join(", ")), Style::new().fg(Color::DarkGray)),
            ])
        })
        .collect();
    lines.push(Line::from(""));
    let picked = app.suggestions.iter().filter(|s| s.picked).count();
    lines.push(Line::from(Span::styled(
        format!("{picked} of {} picked   ↑↓ select  Space pick  a all/none  Enter add at the end  Esc cancel", app.suggestions.len()),
        Style::new().fg(Color::Yellow),
    )));
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(lines).block(
            Block::new()
                .borders(Borders::ALL)
                .title(" allow rules learned from the connection log ")
                .border_style(Style::new().fg(Color::Cyan)),
        ),
        r,
    );
}

pub(super) fn draw_profiles(f: &mut Frame, app: &App, rules: &Rules) {
    let active = if rules.profile.is_empty() { "default" } else { rules.profile.as_str() };
    let a = f.area();
    let h = (app.profiles.len() as u16 + 4).min(a.height.saturating_sub(2));
    let w = 50.min(a.width.saturating_sub(4));
    let r = Rect { x: a.x + (a.width - w) / 2, y: a.y + (a.height - h) / 2, width: w, height: h };
    let mut lines: Vec<Line> = app
        .profiles
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mark = if p == active { " (active)" } else { "" };
            let style = if i == app.profile_sel { Style::new().fg(Color::Black).bg(Color::Cyan) } else { Style::new() };
            Line::from(Span::styled(format!(" {p}{mark} "), style))
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("↑↓ select  Enter load  Esc cancel", Style::new().fg(Color::Yellow))));
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(lines).block(Block::new().borders(Borders::ALL).title(" rule profile ").border_style(Style::new().fg(Color::Cyan))),
        r,
    );
}

/// The rule menu: one line per scope, the time, and the keys.
pub(super) fn draw_rule_menu(f: &mut Frame, menu: &crate::app::RuleMenu) {
    let a = f.area();
    let widest = menu.scopes.iter().map(|s| s.label.chars().count()).max().unwrap_or(0).max(menu.title.chars().count());
    // Never clamp(): a terminal narrower than the minimum would panic.
    let w = (widest as u16).saturating_add(6).max(50).min(a.width.saturating_sub(4).max(1));
    let h = (menu.scopes.len() as u16 + 5).min(a.height.saturating_sub(2));
    let r = Rect { x: a.x + (a.width.saturating_sub(w)) / 2, y: a.y + (a.height.saturating_sub(h)) / 2, width: w, height: h };
    let mut lines: Vec<Line> = menu
        .scopes
        .iter()
        .enumerate()
        .map(|(i, sc)| {
            let style = if i == menu.sel { Style::new().fg(Color::Black).bg(Color::Cyan) } else { Style::new() };
            Line::from(Span::styled(format!(" {} ", sc.label), style))
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(format!(" time: {}", menu.time.label())));
    lines.push(Line::from(Span::styled(
        "↑↓ select  a allow  d deny  t time  Esc cancel",
        Style::new().fg(Color::Yellow),
    )));
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(lines).block(
            Block::new().borders(Borders::ALL).title(format!(" rule for {} ", menu.title)).border_style(Style::new().fg(Color::Cyan)),
        ),
        r,
    );
}

/// The oldest unanswered question, over everything.
pub(super) fn draw_ask(f: &mut Frame, p: &Prompt, more: usize, status: &str) {
    const LIST: usize = 6;
    let area = f.area();
    let shown = p.dests.len().min(LIST);
    let w = area.width.saturating_sub(4).min(110);
    let h = (shown as u16 + 10).min(area.height);
    let r = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h };
    let who = if p.pid == 0 {
        "unknown process (no local socket: forwarded, container or VM traffic)".to_string()
    } else {
        format!("{} (pid {}, user {})   exe {}", p.comm, p.pid, or_dash(&p.user), or_dash(&p.exe))
    };
    let mut text = vec![
        Line::from(Span::styled(who, Style::new().add_modifier(Modifier::BOLD))),
        Line::from(format!("wants {} connections to {} destinations:", p.conns(), p.dests.len())),
    ];
    // A window of LIST destinations that keeps the selected one visible.
    let start = p.selected.saturating_sub(LIST - 1).min(p.dests.len().saturating_sub(LIST));
    for (i, d) in p.dests.iter().enumerate().skip(start).take(LIST) {
        let ip = d.remote.to_string();
        let target = match &d.host {
            Some(h) => format!("{h} ({ip})"),
            None => ip,
        };
        let line = format!("{} {target}  {} {}  ×{}", if i == p.selected { ">" } else { " " }, proto_name(d.proto), d.port, d.conns.len());
        let style = if i == p.selected { Style::new().bg(Color::DarkGray) } else { Style::new() };
        text.push(Line::from(Span::styled(line, style)));
    }
    let rule = match p.rule_match() {
        Some(m) if p.exe.is_empty() => format!("rule: {m} (any process)"),
        Some(m) => format!("rule: {m}"),
        None => "process unknown: no program rule, pick port or destination".into(),
    };
    let left = ASK_TIMEOUT.saturating_sub(p.since.elapsed()).as_secs();
    let more = if more > 0 { format!("   {more} more waiting") } else { String::new() };
    text.push(Line::from(""));
    text.push(Line::from(vec![
        Span::raw("scope ←→ "),
        Span::styled(p.scope.label(), Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(format!("   {rule}")),
    ]));
    text.push(Line::from(Span::styled(
        "a allow  A allow always  h/H allow/deny 1 h  d deny  D deny always   o/x allow/deny selected once   ↑↓ select   Esc later",
        Style::new().fg(Color::Yellow),
    )));
    text.push(Line::from(format!("no answer in {left} s: deny once{more}")));
    text.push(Line::from(Span::styled(status.to_string(), Style::new().fg(Color::Cyan))));
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(text).block(
            Block::new().borders(Borders::ALL).title(" sockowl asks ").border_style(Style::new().fg(Color::Yellow)),
        ),
        r,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::screen;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn stream_view_colors_sides_and_notes() {
        let v = crate::app::StreamView {
            title: " tcp stream 10.0.0.2:40000 ↔ 1.1.1.1:80 ".into(),
            lines: vec![
                (Some(true), "GET / HTTP/1.1".into()),
                (None, "[4 bytes from the server missing: not captured]".into()),
                (Some(false), "HTTP/1.1 200 OK".into()),
            ],
            scroll: 0,
        };
        let mut app = App { tab: Tab::Capture, show_graph: false, modal: Some(Modal::Stream(v)), ..App::default() };
        let mut term = Terminal::new(TestBackend::new(100, 12)).unwrap();
        term.draw(|f| draw(f, &mut app, &Collector::new(1), &Names::default(), None, &Rules::default())).unwrap();
        let s = self::screen(&term);
        assert!(s.contains("tcp stream 10.0.0.2:40000") && s.contains("GET / HTTP/1.1") && s.contains("line 1/3"), "{s}");
        let buf = term.backend().buffer();
        let row = (0..12).find(|y| (0..100).map(|x| buf[(x, *y)].symbol()).collect::<String>().contains("200 OK")).unwrap();
        let x = (0..100).find(|x| buf[(*x, row)].symbol() == "H").unwrap();
        assert_eq!(buf[(x, row)].fg, Color::Blue, "server text is blue");
    }

    #[test]
    fn learned_rules_list_picks_and_adds() {
        use crate::app::{Action, Key};
        let mut app = App { tab: Tab::Rules, show_graph: false, ..App::default() };
        let sug = |port: u16| crate::learn::Suggestion {
            m: crate::rules::Match {
                exe: Some("/usr/bin/curl".into()),
                dir: Some(crate::rules::Dir::Out),
                proto: Some(6),
                ports: Some((port, port)),
                ..Default::default()
            },
            count: 2,
            examples: vec!["example.com".into()],
            picked: true,
        };
        app.suggestions = vec![sug(80), sug(443)];
        app.modal = Some(Modal::Suggestions);
        let mut term = Terminal::new(TestBackend::new(140, 20)).unwrap();
        term.draw(|fr| draw(fr, &mut app, &Collector::new(1), &Names::default(), None, &Rules::default())).unwrap();
        let s = screen(&term);
        assert!(s.contains("[x] allow out exe /usr/bin/curl tcp port 443") && s.contains("2 of 2 picked"), "{s}");
        assert_eq!(app.on_key(Key::Down), None);
        assert_eq!(app.on_key(Key::Char(' ')), None);
        assert!(app.suggestions[0].picked && !app.suggestions[1].picked);
        app.on_key(Key::Char('a'));
        assert!(app.suggestions.iter().all(|s| s.picked), "a: all");
        app.on_key(Key::Char('a'));
        assert!(app.suggestions.iter().all(|s| !s.picked), "a again: none");
        app.on_key(Key::Char(' '));
        assert_eq!(app.on_key(Key::Enter), Some(Action::AddSuggested));
        assert!(app.modal.is_none());
        assert_eq!(app.on_key(Key::Char('G')), Some(Action::SuggestRules));
    }

    #[test]
    fn profile_picker_marks_the_active_profile() {
        let mut app = App { tab: Tab::Rules, show_graph: false, modal: Some(Modal::Profiles), ..App::default() };
        app.profiles = vec!["default".into(), "home".into(), "work".into()];
        app.profile_sel = 2;
        let mut rules = Rules::default();
        rules.profile = "home".into();
        let mut term = Terminal::new(TestBackend::new(100, 20)).unwrap();
        term.draw(|f| draw(f, &mut app, &Collector::new(1), &Names::default(), None, &rules)).unwrap();
        let s = screen(&term);
        assert!(s.contains("rule profile") && s.contains("home (active)") && s.contains(" work "), "{s}");
        assert!(s.contains("PROFILE home"), "header: {s}");
    }

    #[test]
    fn rule_menu_draws_its_lines_and_time() {
        let scopes = vec![
            crate::app::RuleScope { label: "/usr/bin/curl to github.com (2 addresses)".into(), rules: Vec::new(), host: None },
            crate::app::RuleScope { label: "all programs to github.com (2 addresses)".into(), rules: Vec::new(), host: None },
        ];
        let menu = crate::app::RuleMenu { title: "curl to github.com".into(), scopes, sel: 1, time: crate::proto::RuleTime::Day };
        let mut app = App { modal: Some(Modal::RuleMenu(menu)), ..App::default() };
        let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
        term.draw(|f| draw(f, &mut app, &Collector::new(30), &Names::default(), None, &Rules::default())).unwrap();
        let buf = term.backend().buffer();
        let text: String = (0..30).map(|y| (0..100).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect();
        assert!(text.contains(" rule for curl to github.com "), "{text}");
        assert!(text.contains("all programs to github.com (2 addresses)"), "{text}");
        assert!(text.contains("time: 1 day"), "{text}");
        assert!(text.contains("a allow  d deny  t time"), "{text}");
        // A tiny terminal draws without a panic.
        let mut term = Terminal::new(TestBackend::new(30, 8)).unwrap();
        term.draw(|f| draw(f, &mut app, &Collector::new(30), &Names::default(), None, &Rules::default())).unwrap();
    }
}
