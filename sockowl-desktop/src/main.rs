//! sockowl-desktop: a desktop window for sockowl, a client of `sockowld`
//! like the terminal UI. See `docs/DESKTOP-UI.md`.

use std::{cell::RefCell, path::PathBuf, process::ExitCode, rc::Rc, sync::Arc, time::Duration};

use slint::{Model, VecModel};
use sockowl_desktop::{
    conn::{self, Failure},
    conns::{self, Op, Options, Sort, Table},
    diff, rulemenu, rules,
    state::{self, Client, Config, Phase, Shared},
};
use sockowl_proto::{local::DEFAULT_SOCKET, rawstr};

slint::include_modules!();

const HELP: &str = "\
sockowl-desktop: desktop window of sockowl, a client of sockowld

Usage: sockowl-desktop [--socket PATH] [--check]

  --socket PATH  the socket of sockowld (default /run/sockowl/sockowl.sock)
  --check        connect, read the hello and the first snapshot, print a
                 summary and exit; opens no window and sends no request
  -h, --help     this text
  -V, --version  the version
";

struct Args {
    socket: PathBuf,
    check: bool,
}

/// No option sends a request; `--socket` is the only one that names a
/// resource.
fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<Args>, String> {
    let mut out = Args {
        socket: PathBuf::from(DEFAULT_SOCKET),
        check: false,
    };
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => out.socket = args.next().ok_or("--socket needs a path")?.into(),
            "--check" => out.check = true,
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("sockowl-desktop {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            _ => return Err(format!("unknown argument {a:?}; see --help")),
        }
    }
    Ok(Some(out))
}

fn main() -> ExitCode {
    let args = match parse(std::env::args().skip(1)) {
        Ok(Some(a)) => a,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sockowl-desktop: {e}");
            return ExitCode::from(2);
        }
    };
    // The window adds no protection; as root it would only widen what an
    // X11 or AT-SPI client could reach.
    if rustix::process::geteuid().is_root() {
        eprintln!("sockowl-desktop: refusing to run as root; run it as a member of group sockowl");
        return ExitCode::FAILURE;
    }
    let result = if args.check {
        check(&args)
    } else {
        window(args)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sockowl-desktop: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--check`: one handshake without a window, for the smoke test.
fn check(args: &Args) -> Result<(), String> {
    let (_conn, hello, snapshot) =
        conn::connect(&args.socket, state::HANDSHAKE).map_err(|f| match f {
            Failure::NotRunning(e) | Failure::Lost(e) | Failure::Fatal(e) => e,
            Failure::Version(e) => {
                format!("{e}: install matching versions of sockowl and sockowl-desktop")
            }
        })?;
    println!(
        "connected: protocol {}, {} flows, {} rules, {} open questions",
        hello.version,
        snapshot.collector.flows.len(),
        snapshot.rules.rules.len(),
        snapshot.questions.len()
    );
    Ok(())
}

fn window(args: Args) -> Result<(), String> {
    let ui = MainWindow::new().map_err(|e| format!("open the window: {e}"))?;
    ui.set_version(env!("CARGO_PKG_VERSION").into());
    let shared = Shared::new();
    let view = Rc::new(View::new(&ui));
    let weak = ui.as_weak();
    let s = shared.clone();
    let wake = move || {
        let weak = weak.clone();
        let s = s.clone();
        // One pending wake-up at most: `Shared` posts this only when none
        // waits, so the event loop's queue stays short.
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                VIEW.with(|v| {
                    if let Some(v) = v.borrow().as_ref() {
                        refresh(&ui, &s, v);
                    }
                });
            }
        });
    };
    VIEW.with(|v| *v.borrow_mut() = Some(view.clone()));
    let client = Rc::new(Client::start(
        Config::new(args.socket),
        shared.clone(),
        wake,
    ));
    let c = client.clone();
    ui.on_retry(move || c.retry());
    connect_table(&ui, &shared, &view, &client);
    connect_rules(&ui, &shared, &view, &client);
    // No diff runs while the window is hidden or minimized, and nothing
    // wakes the window when it shows again: look once a second.
    let timer = slint::Timer::default();
    let (weak, s, v) = (ui.as_weak(), shared.clone(), view.clone());
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_secs(1),
        move || {
            if let Some(ui) = weak.upgrade() {
                refresh(&ui, &s, &v);
            }
        },
    );
    let result = ui.run().map_err(|e| format!("window: {e}"));
    drop(timer);
    VIEW.with(|v| *v.borrow_mut() = None);
    drop(ui);
    drop(client);
    result
}

thread_local! {
    /// The view of the window, for the wake-up closure, which must be
    /// `Send` and so cannot hold the `Rc`.
    static VIEW: RefCell<Option<Rc<View>>> = const { RefCell::new(None) };
}

/// The tables on the UI thread: the rows by identity and the window's
/// models, changed one row at a time; and the open rule menu.
struct View {
    table: RefCell<Table>,
    model: Rc<VecModel<ConnRow>>,
    rules: RefCell<rules::Table>,
    rule_model: Rc<VecModel<RuleRow>>,
    fleet_model: Rc<VecModel<slint::SharedString>>,
    /// The rule menu as it was opened; Allow and Deny use it.
    menu: RefCell<Option<rulemenu::Menu>>,
    menu_model: Rc<VecModel<slint::SharedString>>,
}

impl View {
    fn new(ui: &MainWindow) -> Self {
        let model = Rc::new(VecModel::default());
        ui.set_conns(model.clone().into());
        let rule_model = Rc::new(VecModel::default());
        ui.set_rules(rule_model.clone().into());
        let fleet_model = Rc::new(VecModel::default());
        ui.set_fleet(fleet_model.clone().into());
        let menu_model = Rc::new(VecModel::default());
        ui.set_menu_scopes(menu_model.clone().into());
        View {
            table: RefCell::new(Table::default()),
            model,
            rules: RefCell::new(rules::Table::default()),
            rule_model,
            fleet_model,
            menu: RefCell::new(None),
            menu_model,
        }
    }

    /// Shows the selected row and its detail.
    fn show_selection(&self, ui: &MainWindow) {
        let t = self.table.borrow();
        ui.set_selected(t.selected().map_or(-1, |i| i as i32));
        ui.set_detail(
            t.selected_row()
                .map(|r| r.detail())
                .unwrap_or_default()
                .into(),
        );
    }

    /// Shows the selected rule and its detail.
    fn show_rule_selection(&self, ui: &MainWindow) {
        let t = self.rules.borrow();
        ui.set_rule_selected(t.selected().map_or(-1, |i| i as i32));
        ui.set_rule_detail(
            t.selected_row()
                .map(|r| r.detail())
                .unwrap_or_default()
                .into(),
        );
    }
}

fn slint_row(r: &conns::Row) -> ConnRow {
    let c = r.cells();
    ConnRow {
        process: c.process.into(),
        pid: c.pid.into(),
        proto: c.proto.into(),
        local: c.local.into(),
        remote: c.remote.into(),
        iface: c.iface.into(),
        state: c.state.into(),
        up: c.up.into(),
        down: c.down.into(),
        total: c.total.into(),
        blocked: c.blocked,
    }
}

/// The table's callbacks: selection, filter and sort, and the two
/// requests, which only a pointer click on their buttons sends.
fn connect_table(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>, client: &Rc<Client>) {
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.table.borrow_mut().select(i.max(0) as usize);
            v.show_selection(&ui);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_options_changed(move || {
        if let Some(ui) = weak.upgrade() {
            v.table.borrow_mut().set_options(options(&ui));
            refresh(&ui, &s, &v);
        }
    });
    for port in [false, true] {
        let (weak, v, c) = (ui.as_weak(), view.clone(), client.clone());
        let send = move || {
            let Some(ui) = weak.upgrade() else { return };
            let t = v.table.borrow();
            let Some(row) = t.selected_row() else {
                ui.set_reply("no connection selected".into());
                return;
            };
            let req = if port {
                conns::block_port(&row.key)
            } else {
                Ok(conns::block_addr(&row.key))
            };
            match req {
                Ok(r) => {
                    c.send(r);
                    ui.set_reply("sent, waiting for sockowld".into());
                }
                Err(e) => ui.set_reply(e.into()),
            }
        };
        if port {
            ui.on_block_port(send);
        } else {
            ui.on_block_addr(send);
        }
    }
}

fn slint_rule(r: &rules::Row) -> RuleRow {
    let c = r.cells();
    RuleRow {
        number: c.number.into(),
        action: c.action.into(),
        what: c.what.into(),
        comment: c.comment.into(),
        origin: c.origin.into(),
        hits: c.hits.into(),
        deny: c.deny,
    }
}

/// Sends a request built on the UI thread, or shows why there is none.
fn send(
    ui: &MainWindow,
    client: &Client,
    req: Result<sockowl_proto::local::current::Request, String>,
) {
    match req {
        Ok(r) => {
            client.send(r);
            ui.set_reply("sent, waiting for sockowld".into());
        }
        Err(e) => ui.set_reply(rawstr::display(&e).into()),
    }
}

/// The Rules tab, the host block and the rule menu of a connection. Only
/// a pointer click on their buttons sends a request.
fn connect_rules(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>, client: &Rc<Client>) {
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select_rule(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.rules.borrow_mut().select(i.max(0) as usize);
            v.show_rule_selection(&ui);
        }
    });
    for timer in [false, true] {
        let (weak, v, c) = (ui.as_weak(), view.clone(), client.clone());
        let f = move || {
            let Some(ui) = weak.upgrade() else { return };
            let t = v.rules.borrow();
            let req = match t.selected_row() {
                Some(r) if timer => rules::timer(r, rules::unix_now()),
                Some(r) => rules::remove(r),
                None => Err("no rule selected".into()),
            };
            send(&ui, &c, req);
        };
        if timer {
            ui.on_rule_timer(f);
        } else {
            ui.on_remove_rule(f);
        }
    }
    let (weak, c) = (ui.as_weak(), client.clone());
    ui.on_save_rules(move || {
        if let Some(ui) = weak.upgrade() {
            send(
                &ui,
                &c,
                Ok(sockowl_proto::local::current::Request::SaveRules),
            );
        }
    });
    let (weak, v, c) = (ui.as_weak(), view.clone(), client.clone());
    ui.on_block_host(move || {
        let Some(ui) = weak.upgrade() else { return };
        let req = match v.table.borrow().selected_row() {
            Some(r) => rulemenu::block_host(r),
            None => Err("no connection selected".into()),
        };
        send(&ui, &c, req);
    });
    // The menu is built once, from the selected row and the newest
    // snapshot, as the terminal UI does; a later snapshot does not
    // change it.
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_open_menu(move || {
        let Some(ui) = weak.upgrade() else {
            return false;
        };
        let menu = {
            let t = v.table.borrow();
            let state = s.take();
            match (t.selected_row(), &state.snapshot) {
                (Some(r), Some(snap)) => rulemenu::for_connection(r, snap),
                _ => Err("no connection selected".into()),
            }
        };
        match menu {
            Ok(m) => {
                ui.set_menu_title(rawstr::display(&m.title).into());
                ui.set_menu_time(rulemenu::time_label(&m.time).into());
                ui.set_menu_selected(0);
                v.menu_model.set_vec(
                    m.scopes
                        .iter()
                        .map(|sc| rawstr::display(&sc.label).into())
                        .collect::<Vec<slint::SharedString>>(),
                );
                *v.menu.borrow_mut() = Some(m);
                true
            }
            Err(e) => {
                ui.set_reply(rawstr::display(&e).into());
                false
            }
        }
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_menu_time_next(move || {
        let Some(ui) = weak.upgrade() else { return };
        if let Some(m) = v.menu.borrow_mut().as_mut() {
            m.time = rulemenu::next_time(&m.time);
            ui.set_menu_time(rulemenu::time_label(&m.time).into());
        }
    });
    let (weak, v, c) = (ui.as_weak(), view.clone(), client.clone());
    ui.on_menu_add(move |allow| {
        let Some(ui) = weak.upgrade() else { return };
        let req = match v.menu.borrow_mut().take() {
            Some(m) => m.request(ui.get_menu_selected().max(0) as usize, allow),
            None => Err("the rule menu is closed".into()),
        };
        send(&ui, &c, req);
    });
}

fn options(ui: &MainWindow) -> Options {
    Options {
        filter: ui.get_filter().to_string(),
        sort: match ui.get_sort() {
            1 => Sort::Total,
            2 => Sort::Process,
            _ => Sort::Rate,
        },
        show_hosts: ui.get_show_hosts(),
        show_virtual: ui.get_show_virtual(),
    }
}

/// Copies the state into the window's properties.
fn refresh(ui: &MainWindow, shared: &Arc<Shared>, view: &View) {
    let mut s = shared.take();
    let (text, connected, fatal) = match &s.phase {
        Phase::Connecting => ("connecting".to_string(), false, false),
        Phase::Connected => ("connected".to_string(), true, false),
        Phase::Reconnecting(why) => (format!("reconnecting: {why}"), false, false),
        Phase::NotRunning(why) => (
            format!("daemon not running, trying again: {why}"),
            false,
            false,
        ),
        Phase::Fatal(why) => (why.clone(), false, true),
    };
    ui.set_connection(rawstr::display(&text).into());
    ui.set_connected(connected);
    ui.set_fatal(fatal);
    let mut status = s.notes.items.back().map(|n| n.text()).unwrap_or_default();
    if s.notes.dropped > 0 {
        status = format!("{status} ({} older messages dropped)", s.notes.dropped);
    }
    // The hello's warnings always show, on their own line.
    let warnings: Vec<String> = s.warnings.iter().map(|w| w.display()).collect();
    ui.set_warnings(warnings.join("; ").into());
    ui.set_status(status.into());
    if let Some(r) = s.replies.drain(..).next_back() {
        ui.set_reply(r.msg.display().into());
    }
    // A hidden window keeps the newest snapshot for later; the timer in
    // `window` looks again.
    let w = ui.window();
    if !w.is_visible() || w.is_minimized() {
        return;
    }
    let Some(snapshot) = &s.snapshot else { return };
    let mut table = view.table.borrow_mut();
    if table.stale(s.snapshots) {
        let m = &view.model;
        table.update(snapshot, s.snapshots, |op| match op {
            Op::Remove(i) => {
                m.remove(i);
            }
            Op::Set(i, r) => m.set_row_data(i, slint_row(r)),
            Op::Push(r) => m.push(slint_row(r)),
            Op::Reset(rows) => m.set_vec(rows.iter().map(slint_row).collect::<Vec<_>>()),
        });
        ui.set_cut(if s.cut_rows > 0 {
            format!("{} rows over the list limit not shown", s.cut_rows).into()
        } else {
            Default::default()
        });
        drop(table);
        view.show_selection(ui);
    } else {
        drop(table);
    }
    let mut rules = view.rules.borrow_mut();
    if rules.stale(s.snapshots) {
        let m = &view.rule_model;
        let fleet = rules.update(snapshot, s.snapshots, rules::unix_now(), |op| match op {
            diff::Op::Remove(i) => {
                m.remove(i);
            }
            diff::Op::Set(i, r) => m.set_row_data(i, slint_rule(r)),
            diff::Op::Push(r) => m.push(slint_rule(r)),
            diff::Op::Reset(rows) => m.set_vec(rows.iter().map(slint_rule).collect::<Vec<_>>()),
        });
        if fleet {
            view.fleet_model.set_vec(
                rules
                    .fleet()
                    .iter()
                    .map(|g| rawstr::display(g).into())
                    .collect::<Vec<slint::SharedString>>(),
            );
        }
        drop(rules);
        view.show_rule_selection(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sockowl_desktop::state::Note;
    use sockowl_proto::{
        RawStr,
        local::{
            Action, AlertConfig, Collector, Flow, FlowKey, FlowStats, Names, Owner, OwnerSource,
            Reply, Rules,
            current::{Request, Snapshot},
        },
    };
    use std::collections::BTreeMap;

    #[test]
    fn window_builds_and_shows_the_state() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        let view = View::new(&ui);
        let refresh = |ui: &MainWindow, s: &Arc<Shared>| super::refresh(ui, s, &view);
        let shared = Shared::new();
        {
            let mut s = shared.take();
            s.phase = Phase::Fatal("sockowld: not allowed\u{202e}".into());
            s.notes.extend([Note::Alert("rate".into())]);
        }
        refresh(&ui, &shared);
        assert_eq!(ui.get_connection(), "sockowld: not allowed?");
        assert!(ui.get_fatal() && !ui.get_connected());
        assert_eq!(ui.get_status(), "ALERT: rate");
        // Warnings show next to a message, not only without one.
        shared.take().warnings = vec!["exe rules match the started path only".into()];
        refresh(&ui, &shared);
        assert_eq!(ui.get_status(), "ALERT: rate");
        assert_eq!(ui.get_warnings(), "exe rules match the started path only");
        shared.take().phase = Phase::Connected;
        refresh(&ui, &shared);
        assert!(ui.get_connected() && !ui.get_fatal());
        assert_eq!(ui.get_connection(), "connected");
    }

    fn snapshot(flows: Vec<Flow>) -> Box<Snapshot> {
        Box::new(Snapshot {
            collector: Collector {
                flows,
                ifaces: BTreeMap::new(),
                total_history: Vec::new(),
                counted: Vec::new(),
                expire_ticks: 10,
            },
            names: Names(BTreeMap::new()),
            rules: Rules {
                rules: Vec::new(),
                exe_ids: BTreeMap::new(),
                next_exe_id: 1,
                next_id: 1,
                default: Action::Allow,
                hosts: Vec::new(),
                blocklists: Vec::new(),
                profile: "default".into(),
                alerts: AlertConfig {
                    rate_mb: None,
                    rate_seconds: 10,
                    new_country: false,
                    new_device: false,
                    device_changes: false,
                },
                limits: Vec::new(),
                profiles_dir: "".into(),
            },
            questions: Vec::new(),
            capture: None,
            devices: Vec::new(),
            fleet_guard: Vec::new(),
        })
    }

    fn flow(port: u16, rate: f64, comm: &str) -> Flow {
        let mut key = FlowKey {
            local_addr: [0; 16],
            remote_addr: [0; 16],
            ifindex: 2,
            local_port: port,
            remote_port: 443,
            proto: 6,
            family: 4,
            _pad: [0; 2],
        };
        key.remote_addr[..4].copy_from_slice(&[1, 1, 1, 1]);
        Flow {
            key,
            local: format!("10.0.0.2:{port}").parse().unwrap(),
            remote: "1.1.1.1:443".parse().unwrap(),
            total: FlowStats {
                tx_bytes: 1,
                rx_bytes: 1,
                tx_pkts: 1,
                rx_pkts: 1,
                cookie: 0,
            },
            tx_rate: rate,
            rx_rate: 0.0,
            idle_ticks: 0,
            owner: Some(Owner {
                pid: port.into(),
                comm: comm.into(),
                uid: None,
                details: None,
                container: None,
            }),
            owner_cookie: 0,
            owner_source: OwnerSource::Kernel,
            state: "ESTABLISHED".into(),
            conn: None,
            host: None,
            host_source: "".into(),
            trusted_host: None,
        }
    }

    #[test]
    fn table_follows_snapshots_only_while_shown() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        let view = Rc::new(View::new(&ui));
        let shared = Shared::new();
        // A client without a daemon: a request gets "not sent".
        let client_shared = Shared::new();
        let client = Rc::new(Client::start(
            Config::new("/nonexistent/sockowl.sock".into()),
            client_shared.clone(),
            || {},
        ));
        connect_table(&ui, &shared, &view, &client);
        let long = format!("{}\u{2028}x", "c".repeat(300));
        {
            let mut s = shared.take();
            s.phase = Phase::Connected;
            s.snapshot = Some(snapshot(vec![flow(1, 1.0, "a"), flow(2, 9.0, &long)]));
            s.snapshots = 1;
        }
        // Hidden: no diff; the snapshot waits.
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_conns().row_count(), 0);
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        let rows = ui.get_conns();
        assert_eq!(rows.row_count(), 2);
        // Cells and the detail carry the display() form, never raw text.
        let shown = RawStr::from(long.as_str()).display();
        assert_eq!(rows.row_data(0).unwrap().process, shown.as_str());
        assert!(!shown.contains('\u{2028}'));
        ui.invoke_select(0);
        assert_eq!(ui.get_selected(), 0);
        assert!(ui.get_detail().starts_with(&shown), "{}", ui.get_detail());
        // A new snapshot re-sorts: the selection follows its flow.
        {
            let mut s = shared.take();
            s.snapshot = Some(snapshot(vec![flow(1, 99.0, "a"), flow(2, 9.0, &long)]));
            s.snapshots = 2;
            s.replies.push(Reply {
                req: Request::SaveRules,
                msg: "blocked\u{1b}[31m".into(),
            });
        }
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_selected(), 1);
        assert_eq!(ui.get_conns().row_data(0).unwrap().process, "a");
        assert_eq!(ui.get_reply(), "blocked?[31m");
        // A filter that hides the selected flow clears the selection.
        ui.set_filter("A".into());
        ui.invoke_options_changed();
        assert_eq!(ui.get_conns().row_count(), 1);
        assert_eq!((ui.get_selected(), ui.get_detail()), (-1, "".into()));
        ui.invoke_block_port();
        assert_eq!(ui.get_reply(), "no connection selected");
        // The selected flow expires and another flow takes its index: the
        // selection does not move, and a click sends nothing.
        ui.set_filter("".into());
        ui.invoke_options_changed();
        ui.invoke_select(0);
        assert_eq!(ui.get_conns().row_data(0).unwrap().process, "a");
        {
            let mut s = shared.take();
            s.snapshot = Some(snapshot(vec![flow(3, 99.0, "b"), flow(2, 9.0, &long)]));
            s.snapshots = 3;
        }
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_conns().row_data(0).unwrap().process, "b");
        assert_eq!(ui.get_selected(), -1);
        ui.invoke_block_addr();
        ui.invoke_block_port();
        assert_eq!(ui.get_reply(), "no connection selected");
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            client_shared.take().replies.is_empty(),
            "a request was sent"
        );
        // A click on a row picks it again; the request goes to the writer,
        // built from its key.
        ui.invoke_select(0);
        ui.invoke_block_port();
        assert_eq!(ui.get_reply(), "sent, waiting for sockowld");
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while client_shared.take().replies.is_empty() && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        let r = client_shared.take().replies.remove(0);
        assert_eq!(
            r.req,
            Request::ToggleBlock(sockowl_proto::local::BlockTarget::Port(6, 443))
        );
        ui.hide().unwrap();
    }

    /// Waits up to 5 s for the client's writer to answer a request (no
    /// daemon: "not sent") and returns the request.
    fn sent(client_shared: &Arc<Shared>) -> Request {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while client_shared.take().replies.is_empty() && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        client_shared.take().replies.remove(0).req
    }

    #[test]
    fn rules_tab_and_rule_menu() {
        use sockowl_proto::local::{FleetGuard, Match, Origin, Rule, rule_hash};
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        let view = Rc::new(View::new(&ui));
        let shared = Shared::new();
        let client_shared = Shared::new();
        let client = Rc::new(Client::start(
            Config::new("/nonexistent/sockowl.sock".into()),
            client_shared.clone(),
            || {},
        ));
        connect_table(&ui, &shared, &view, &client);
        connect_rules(&ui, &shared, &view, &client);
        let rule = |id: u32, comment: &str| Rule {
            id,
            action: Action::Deny,
            m: Match {
                net: Some(("1.1.1.1".parse().unwrap(), 32)),
                proto: None,
                ports: None,
                exe: None,
                dir: None,
            },
            comment: comment.into(),
            hits: 3,
            hits_base: 0,
            temporary: false,
            until: None,
            origin: Origin::Ask { user: "j".into() },
        };
        let mut f = flow(1, 1.0, "curl");
        f.host = Some("example.com".into());
        let mut snap = snapshot(vec![f]);
        snap.rules.rules = vec![rule(1, "a\u{2028}b"), rule(2, "")];
        snap.fleet_guard = vec![FleetGuard::In(7466)];
        {
            let mut s = shared.take();
            s.phase = Phase::Connected;
            s.snapshot = Some(snap.clone());
            s.snapshots = 1;
        }
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        let rules = ui.get_rules();
        assert_eq!(rules.row_count(), 2);
        let r0 = rules.row_data(0).unwrap();
        assert_eq!(
            (r0.number.as_str(), r0.action.as_str(), r0.what.as_str()),
            ("1", "deny", "host 1.1.1.1")
        );
        assert_eq!((r0.comment.as_str(), r0.origin.as_str()), ("a?b", "ask:j"));
        assert!(r0.deny);
        assert_eq!(
            ui.get_fleet().row_data(0).unwrap(),
            "guard (fleet)  in tcp port 7466"
        );
        // No rule selected: the buttons send nothing.
        assert_eq!(ui.get_rule_selected(), -1);
        ui.invoke_remove_rule();
        assert_eq!(ui.get_reply(), "no rule selected");
        // Select rule 2 and remove it: id and hash of the shown rule.
        ui.invoke_select_rule(1);
        assert_eq!(ui.get_rule_selected(), 1);
        assert!(ui.get_rule_detail().contains("origin ask:j"));
        ui.invoke_remove_rule();
        assert_eq!(ui.get_reply(), "sent, waiting for sockowld");
        assert_eq!(
            sent(&client_shared),
            Request::RemoveRule {
                id: 2,
                hash: rule_hash(&rule(2, "")).unwrap()
            }
        );
        ui.invoke_rule_timer();
        assert!(matches!(
            sent(&client_shared),
            Request::SetRuleTimer {
                id: 2,
                secs: Some(3600),
                ..
            }
        ));
        ui.invoke_save_rules();
        assert_eq!(sent(&client_shared), Request::SaveRules);
        // The daemon refused: its reply shows (display() form).
        shared.take().replies.push(Reply {
            req: Request::SaveRules,
            msg: "rule 2 changed since the UI showed it\u{202e}".into(),
        });
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_reply(), "rule 2 changed since the UI showed it?");
        // Rule 2 goes and rule 3 takes its index: the selection is gone,
        // not moved; the buttons send nothing.
        snap.rules.rules = vec![rule(1, ""), rule(3, "")];
        {
            let mut s = shared.take();
            s.snapshot = Some(snap.clone());
            s.snapshots = 2;
        }
        refresh(&ui, &shared, &view);
        assert_eq!(
            (ui.get_rule_selected(), ui.get_rule_detail()),
            (-1, "".into())
        );
        ui.invoke_rule_timer();
        assert_eq!(ui.get_reply(), "no rule selected");
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            client_shared.take().replies.is_empty(),
            "a request was sent"
        );
        // The rule menu of a connection: needs a selected row.
        assert!(!ui.invoke_open_menu());
        assert_eq!(ui.get_reply(), "no connection selected");
        ui.invoke_select(0);
        assert!(ui.invoke_open_menu());
        assert_eq!(ui.get_menu_title(), "curl to example.com");
        assert_eq!(
            ui.get_menu_scopes().row_data(0).unwrap(),
            "all programs to example.com (1.1.1.1); Deny always: host block"
        );
        assert_eq!(ui.get_menu_time(), "always");
        ui.invoke_menu_time_next();
        assert_eq!(ui.get_menu_time(), "1 hour");
        ui.invoke_menu_add(false);
        let Request::AddRules { action, time, .. } = sent(&client_shared) else {
            panic!()
        };
        assert_eq!(
            (action, time),
            (Action::Deny, sockowl_proto::local::RuleTime::Hour)
        );
        // The menu closed with the click: a second one sends nothing.
        ui.invoke_menu_add(true);
        assert_eq!(ui.get_reply(), "the rule menu is closed");
        ui.invoke_block_host();
        assert_eq!(
            sent(&client_shared),
            Request::BlockHost {
                pattern: "example.com".into(),
                comment: "".into()
            }
        );
        ui.hide().unwrap();
    }

    #[test]
    fn options() {
        let a = parse(
            ["--socket", "/x.sock", "--check"]
                .map(String::from)
                .into_iter(),
        )
        .unwrap()
        .unwrap();
        assert_eq!((a.socket, a.check), (PathBuf::from("/x.sock"), true));
        let a = parse(std::iter::empty()).unwrap().unwrap();
        assert_eq!((a.socket, a.check), (PathBuf::from(DEFAULT_SOCKET), false));
        assert!(parse(["--rules".to_string()].into_iter()).is_err());
        assert!(parse(["--socket".to_string()].into_iter()).is_err());
    }
}
