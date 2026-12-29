//! sockowl-desktop: a desktop window for sockowl, a client of `sockowld`
//! like the terminal UI. See `docs/DESKTOP-UI.md`.

use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    process::ExitCode,
    rc::Rc,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use slint::{Model, VecModel};
use sockowl_client::{
    asks,
    capture::{self, PacketRow},
    conn::{self, Failure},
    conns::{self, Op, Options, Sort, Table},
    devices, diff, graph, hosts, learn,
    logs::{self, DnsRow, LogRow},
    procs::{self, IfaceRow, ProcRow},
    profiles, rulemenu, rules,
    state::{self, Client, Config, Phase, Shared},
    usage,
};
use sockowl_desktop::{instance, tray};
use sockowl_proto::{local::DEFAULT_SOCKET, rawstr};

slint::include_modules!();

const HELP: &str = "\
sockowl-desktop: desktop window of sockowl, a client of sockowld

Usage: sockowl-desktop [--socket PATH] [--check]

  --socket PATH  the socket of sockowld (default /run/sockowl/sockowl.sock)
  --check        connect, read the hello and the first snapshot, print a
                 summary and exit; opens no window and sends no request

One window per user: a second start raises the window and exits. With a
tray icon, closing the window hides it; Quit is in the tray menu.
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
        match instance::runtime_dir().and_then(|d| instance::start(&d)) {
            Ok(instance::Start::Raised) => {
                eprintln!("sockowl-desktop: already running; raised its window");
                return ExitCode::SUCCESS;
            }
            Ok(instance::Start::First(i)) => window(args, Some(i)),
            Err(e) => {
                eprintln!(
                    "sockowl-desktop: no single-instance lock ({e}); a second start opens a second window"
                );
                window(args, None)
            }
        }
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

fn window(args: Args, instance: Option<instance::Instance>) -> Result<(), String> {
    let ui = MainWindow::new().map_err(|e| format!("open the window: {e}"))?;
    // The name of the installed .desktop file (dist/), so the desktop
    // shows its icon for the window. Before the window is shown.
    slint::set_xdg_app_id("sockowl-desktop").map_err(|e| format!("open the window: {e}"))?;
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
    connect_profiles(&ui, &shared, &view, &client);
    connect_asks(&ui, &view, &client);
    connect_logs(&ui, &shared, &view, &client);
    connect_usage(&ui, &shared, &view);
    connect_graph(&ui, &shared, &view, &client);
    connect_procs(&ui, &shared, &view, &client);
    connect_hosts(&ui, &shared, &view, &client);
    connect_devices(&ui, &shared, &view, &client);
    connect_capture(&ui, &shared, &view, &client);
    // A second start, a tray click: the window comes to the front. Both
    // run on other threads and reach the window only through this.
    // True: the event loop took it.
    let act = {
        let (weak, s) = (ui.as_weak(), shared.clone());
        move |a: tray::Action| {
            let (weak, s) = (weak.clone(), s.clone());
            slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    VIEW.with(|v| {
                        if let Some(v) = v.borrow().as_ref() {
                            on_tray(&ui, &s, v, a);
                        }
                    });
                }
            })
            .is_ok()
        }
    };
    if let Some(i) = instance {
        let act = act.clone();
        i.serve(move || act(tray::Action::Open));
    }
    let icons = ui
        .get_app_icon()
        .to_rgba8()
        .map(|b| tray::Icons::from_rgba(b.as_bytes(), b.width() as usize, b.height() as usize))
        .unwrap_or_default();
    *view.tray.borrow_mut() = Some(tray::start(icons, move |a| {
        act(a);
    }));
    // With the tray icon, closing hides the window and the program keeps
    // running; without it, closing ends the program.
    let v = view.clone();
    ui.window().on_close_requested(move || {
        if !v.tray_on.get() {
            let _ = slint::quit_event_loop();
        }
        slint::CloseRequestResponse::HideWindow
    });
    // The window gets the focus back, or is no longer covered (a restore
    // from minimized, another window moved away): what is under the
    // pointer may be new to the user, so Allow waits again.
    {
        use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
        let weak = ui.as_weak();
        ui.window().on_winit_window_event(move |_, ev| {
            if matches!(
                ev,
                WindowEvent::Focused(true) | WindowEvent::Occluded(false)
            ) && let Some(ui) = weak.upgrade()
            {
                VIEW.with(|v| {
                    if let Some(v) = v.borrow().as_ref() {
                        v.rearm(&ui);
                    }
                });
            }
            EventResult::Propagate
        });
    }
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
    let result = ui
        .show()
        .and_then(|()| slint::run_event_loop_until_quit())
        .map_err(|e| format!("window: {e}"));
    let _ = ui.hide();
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
    asks: RefCell<asks::Asks>,
    ask_model: Rc<VecModel<AskRow>>,
    dest_model: Rc<VecModel<slint::SharedString>>,
    log: RefCell<logs::Table<LogRow>>,
    log_model: Rc<VecModel<LogLine>>,
    dns: RefCell<logs::Table<DnsRow>>,
    dns_model: Rc<VecModel<DnsLine>>,
    usage: RefCell<usage::Table>,
    usage_model: Rc<VecModel<UsageLine>>,
    usage_titles: Rc<VecModel<slint::SharedString>>,
    graph: RefCell<graph::Table>,
    graph_model: Rc<VecModel<GraphNode>>,
    procs: RefCell<procs::Table<ProcRow>>,
    proc_model: Rc<VecModel<ProcLine>>,
    ifaces: RefCell<procs::Table<IfaceRow>>,
    iface_model: Rc<VecModel<IfaceLine>>,
    hosts: RefCell<procs::Table<hosts::Row>>,
    host_model: Rc<VecModel<HostLine>>,
    devices: RefCell<procs::Table<devices::Row>>,
    device_model: Rc<VecModel<DeviceLine>>,
    packets: RefCell<logs::Table<PacketRow>>,
    packet_model: Rc<VecModel<PacketLine>>,
    /// The display filter in use (the last one that parsed); Save uses it.
    capture_filter: RefCell<Option<sockowl_client::pfilter::Filter>>,
    /// The id of the capture the Capture tab showed at its last refresh;
    /// Stop acts only on it.
    capture_shown: Cell<Option<u64>>,
    /// The running capture of the snapshot of the last refresh (None:
    /// none ran). Each "Capture packets" names it as the capture it
    /// replaces, and sends nothing when the newest snapshot has another.
    capture_seen: Cell<Option<u64>>,
    stream_model: Rc<VecModel<StreamLine>>,
    /// The snapshot count the chart shows; None: draw it at the next
    /// refresh.
    chart_applied: Cell<Option<u64>>,
    /// Enables Allow when its delay is over.
    arm_timer: slint::Timer,
    /// The open profile picker; None when it is closed.
    profiles: RefCell<Option<profiles::Picker>>,
    profile_model: Rc<VecModel<slint::SharedString>>,
    /// The open suggestion dialog; None when it is closed.
    learn: RefCell<Option<learn::Picker>>,
    learn_model: Rc<VecModel<LearnRow>>,
    /// The connection log for the suggestions (the terminal UI's `--log`
    /// default).
    log_path: PathBuf,
    /// Enables Load and Add when their delay is over.
    pick_timer: slint::Timer,
    /// The window was hidden or minimized at the last refresh.
    hidden: Cell<bool>,
    /// Sends what the tray icon shows; None without a tray thread.
    tray: RefCell<Option<mpsc::Sender<tray::Model>>>,
    /// The last model sent to the tray.
    tray_sent: Cell<Option<tray::Model>>,
    /// A tray host shows the icon: closing the window only hides it.
    tray_on: Cell<bool>,
    /// Spaces the raises of a tray click or a second start.
    raises: RefCell<tray::Raises>,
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
        let ask_model = Rc::new(VecModel::default());
        ui.set_asks(ask_model.clone().into());
        let dest_model = Rc::new(VecModel::default());
        ui.set_ask_dests(dest_model.clone().into());
        let log_model = Rc::new(VecModel::default());
        ui.set_log_lines(log_model.clone().into());
        let dns_model = Rc::new(VecModel::default());
        ui.set_dns_lines(dns_model.clone().into());
        let usage_model = Rc::new(VecModel::default());
        ui.set_usage_lines(usage_model.clone().into());
        let usage_titles = Rc::new(VecModel::default());
        ui.set_usage_titles(usage_titles.clone().into());
        let graph_model = Rc::new(VecModel::default());
        ui.set_graph_nodes(graph_model.clone().into());
        let proc_model = Rc::new(VecModel::default());
        ui.set_proc_lines(proc_model.clone().into());
        let iface_model = Rc::new(VecModel::default());
        ui.set_iface_lines(iface_model.clone().into());
        let host_model = Rc::new(VecModel::default());
        ui.set_host_lines(host_model.clone().into());
        let device_model = Rc::new(VecModel::default());
        ui.set_device_lines(device_model.clone().into());
        let packet_model = Rc::new(VecModel::default());
        ui.set_packet_lines(packet_model.clone().into());
        let stream_model = Rc::new(VecModel::default());
        ui.set_stream_lines(stream_model.clone().into());
        let profile_model = Rc::new(VecModel::default());
        ui.set_profile_names(profile_model.clone().into());
        let learn_model = Rc::new(VecModel::default());
        ui.set_learn_rows(learn_model.clone().into());
        View {
            table: RefCell::new(Table::default()),
            model,
            rules: RefCell::new(rules::Table::default()),
            rule_model,
            fleet_model,
            menu: RefCell::new(None),
            menu_model,
            asks: RefCell::new(asks::Asks::default()),
            ask_model,
            dest_model,
            log: RefCell::new(logs::Table::default()),
            log_model,
            dns: RefCell::new(logs::Table::default()),
            dns_model,
            usage: RefCell::new(usage::Table::default()),
            usage_model,
            usage_titles,
            graph: RefCell::new(graph::Table::default()),
            graph_model,
            procs: RefCell::new(procs::Table::default()),
            proc_model,
            ifaces: RefCell::new(procs::Table::default()),
            iface_model,
            hosts: RefCell::new(procs::Table::default()),
            host_model,
            devices: RefCell::new(procs::Table::default()),
            device_model,
            packets: RefCell::new(logs::Table::default()),
            packet_model,
            capture_filter: RefCell::new(None),
            capture_shown: Cell::new(None),
            capture_seen: Cell::new(None),
            stream_model,
            chart_applied: Cell::new(None),
            arm_timer: slint::Timer::default(),
            profiles: RefCell::new(None),
            profile_model,
            learn: RefCell::new(None),
            learn_model,
            log_path: learn::DEFAULT_LOG.into(),
            pick_timer: slint::Timer::default(),
            hidden: Cell::new(true),
            tray: RefCell::new(None),
            tray_sent: Cell::new(None),
            tray_on: Cell::new(false),
            raises: RefCell::new(tray::Raises::default()),
        }
    }

    /// Sends the tray what it shows, when that changed.
    fn update_tray(&self, m: tray::Model) {
        if self.tray_sent.replace(Some(m)) != Some(m)
            && let Some(tx) = self.tray.borrow().as_ref()
        {
            let _ = tx.send(m);
        }
    }

    /// What is under the pointer changed (the window showed again, a tab
    /// or popup changed): Allow waits again.
    fn rearm(&self, ui: &MainWindow) {
        let now = Instant::now();
        self.asks.borrow_mut().rearm(now);
        self.show_ask(ui, now);
        if let Some(p) = self.profiles.borrow_mut().as_mut() {
            p.rearm(now);
        }
        if let Some(p) = self.learn.borrow_mut().as_mut() {
            p.rearm(now);
        }
        self.show_pickers(ui, now);
    }

    /// Shows the pick and the Load button of the profile picker, and the
    /// count and the Add button of the suggestions. While one waits, a
    /// timer shows them again when the delay is over.
    fn show_pickers(&self, ui: &MainWindow, now: Instant) {
        let mut wait: Option<Duration> = None;
        match self.profiles.borrow().as_ref() {
            Some(p) => {
                ui.set_profile_selected(p.selected().map_or(-1, |i| i as i32));
                ui.set_profile_load_text(p.button().into());
                ui.set_profile_can_load(p.ready(now));
                wait = p.wait(now);
            }
            None => ui.set_profile_can_load(false),
        }
        match self.learn.borrow().as_ref() {
            Some(p) => {
                ui.set_learn_summary(p.summary().into());
                ui.set_learn_add_text(p.button().into());
                ui.set_learn_can_add(p.ready(now));
                wait = match (wait, p.wait(now)) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
            }
            None => ui.set_learn_can_add(false),
        }
        if let Some(wait) = wait {
            let weak = ui.as_weak();
            self.pick_timer
                .start(slint::TimerMode::SingleShot, wait, move || {
                    if let Some(ui) = weak.upgrade() {
                        VIEW.with(|v| {
                            if let Some(v) = v.borrow().as_ref() {
                                v.show_pickers(&ui, Instant::now());
                            }
                        });
                    }
                });
        }
    }

    /// Shows the selected question, its destinations and which answer
    /// buttons work. While Allow waits, a timer shows it again when the
    /// delay is over.
    fn show_ask(&self, ui: &MainWindow, now: Instant) {
        let a = self.asks.borrow();
        ui.set_ask_selected(a.selected().map_or(-1, |i| i as i32));
        ui.set_ask_detail(a.detail().into());
        let dests: Vec<slint::SharedString> = a
            .selected_row()
            .map(|r| {
                r.q.dests
                    .iter()
                    .map(|d| asks::dest_label(d).into())
                    .collect()
            })
            .unwrap_or_default();
        if self.dest_model.iter().ne(dests.iter().cloned()) {
            self.dest_model.set_vec(dests);
        }
        ui.set_ask_dest_picked(a.picked().map_or(-1, |(i, _)| i as i32));
        ui.set_ask_scope(
            match a.scope() {
                sockowl_proto::local::Scope::Program => "program",
                sockowl_proto::local::Scope::Port => "port",
                sockowl_proto::local::Scope::Destination => "destination",
            }
            .into(),
        );
        ui.set_ask_time(asks::time_label(a.time()).into());
        ui.set_ask_allow_text(a.rule_label(true).into());
        ui.set_ask_deny_text(a.rule_label(false).into());
        let ready = a.allow_ready(now);
        ui.set_ask_allow_rule(ready && a.can_rule());
        ui.set_ask_allow_once(ready);
        ui.set_ask_deny_rule(a.can_rule());
        ui.set_ask_deny_once(a.can_answer());
        if let Some(wait) = a.allow_wait(now) {
            let weak = ui.as_weak();
            self.arm_timer
                .start(slint::TimerMode::SingleShot, wait, move || {
                    if let Some(ui) = weak.upgrade() {
                        VIEW.with(|v| {
                            if let Some(v) = v.borrow().as_ref() {
                                v.show_ask(&ui, Instant::now());
                            }
                        });
                    }
                });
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

    /// Shows the selected line of the connection log or the DNS log and
    /// its detail.
    fn show_log_selection(&self, ui: &MainWindow) {
        let (log, dns) = (self.log.borrow(), self.dns.borrow());
        ui.set_log_selected(log.selected().map_or(-1, |i| i as i32));
        ui.set_dns_selected(dns.selected().map_or(-1, |i| i as i32));
        let detail = if ui.get_show_dns() {
            dns.selected_row().map(|r| r.detail())
        } else {
            log.selected_row().map(|r| r.detail())
        };
        ui.set_log_detail(detail.unwrap_or_default().into());
    }

    /// Shows the sort, the selected row of the Usage tab and its detail.
    fn show_usage_selection(&self, ui: &MainWindow) {
        let t = self.usage.borrow();
        let o = t.options();
        let titles: Vec<slint::SharedString> = (0..usage::COLUMNS.len())
            .map(|i| o.title(i).into())
            .collect();
        if self.usage_titles.iter().ne(titles.iter().cloned()) {
            self.usage_titles.set_vec(titles);
        }
        ui.set_usage_sort_column(o.sort as i32);
        ui.set_usage_selected(t.selected().map_or(-1, |i| i as i32));
        ui.set_usage_detail(
            t.selected_row()
                .map(|r| r.detail())
                .unwrap_or_default()
                .into(),
        );
    }

    /// Shows the selected graph node, its detail and what its buttons do.
    fn show_graph_selection(&self, ui: &MainWindow) {
        let t = self.graph.borrow();
        ui.set_graph_selected(t.selected().map_or(-1, |i| i as i32));
        ui.set_graph_detail(t.detail().into());
        let b = t.block_state();
        ui.set_graph_can_block(matches!(
            b,
            graph::BlockState::Block | graph::BlockState::Unblock
        ));
        ui.set_graph_block_text(b.button().into());
        ui.set_graph_open(t.selected_open());
        ui.set_graph_level(t.options().level.label().into());
        ui.set_graph_hidden(match t.hidden() {
            0 => Default::default(),
            n => format!("{n} quiet processes not shown").into(),
        });
    }

    /// Shows the selected process, its detail and what its buttons do.
    fn show_proc_selection(&self, ui: &MainWindow) {
        let t = self.procs.borrow();
        let r = t.selected_row();
        ui.set_proc_selected(t.selected().map_or(-1, |i| i as i32));
        ui.set_proc_detail(r.map(|r| r.detail()).unwrap_or_default().into());
        let toggle = |t: Option<procs::Toggle>, what: &str| {
            let t = t.unwrap_or_default();
            let text = match t {
                procs::Toggle::Unblock => format!("Unblock {what}"),
                procs::Toggle::Unknown => format!("{what}: unknown"),
                _ => format!("Block {what}"),
            };
            let can = matches!(t, procs::Toggle::Block | procs::Toggle::Unblock);
            (slint::SharedString::from(text), can)
        };
        let (text, can) = toggle(r.map(|r| r.block), "program");
        ui.set_proc_block_text(text);
        ui.set_proc_can_block(can);
        let (text, can) = toggle(r.map(|r| r.quic), "QUIC");
        ui.set_proc_quic_text(text);
        ui.set_proc_can_quic(can);
        let limit = r.map_or(procs::Found::Absent, |r| r.limit_set);
        ui.set_proc_limit_text(procs::limit_button(limit).into());
        ui.set_proc_can_limit(
            r.is_some_and(|r| !r.exe.is_empty()) && limit != procs::Found::Unknown,
        );
    }

    /// Shows the selected interface, its detail and its history, from
    /// the newest snapshot.
    fn show_iface_selection(
        &self,
        ui: &MainWindow,
        snapshot: Option<&sockowl_proto::local::current::Snapshot>,
    ) {
        let t = self.ifaces.borrow();
        ui.set_iface_selected(t.selected().map_or(-1, |i| i as i32));
        let (detail, history) = match (t.selected_row(), snapshot) {
            (Some(r), Some(s)) => procs::iface_detail(s, r),
            _ => Default::default(),
        };
        ui.set_iface_detail(detail.into());
        ui.set_iface_history(history.into());
    }

    /// Shows the selected host block or list, its detail and the Remove
    /// button, and what Block does with the typed text, against `rules`
    /// (the newest snapshot's).
    fn show_host_selection(&self, ui: &MainWindow, rules: Option<&sockowl_proto::local::Rules>) {
        let t = self.hosts.borrow();
        let r = t.selected_row();
        ui.set_host_selected(t.selected().map_or(-1, |i| i as i32));
        ui.set_host_detail(r.map(|r| r.detail()).unwrap_or_default().into());
        let unknown = r.is_some_and(|r| r.remove == hosts::Remove::Unknown);
        ui.set_host_remove_text(if unknown { "Remove: unknown" } else { "Remove" }.into());
        ui.set_host_can_remove(r.is_some() && !unknown);
        let text = ui.get_host_input();
        let (detail, can) = match rules {
            Some(rules) => (
                hosts::block_detail(&text, rules),
                matches!(
                    hosts::block_state(&text, rules),
                    hosts::BlockState::Block(_)
                ),
            ),
            None => ("no snapshot".to_string(), false),
        };
        ui.set_host_block_detail(detail.into());
        ui.set_host_can_block(can);
    }

    /// Shows the selected device, its detail and what Wake and Check
    /// ports act on.
    fn show_device_selection(&self, ui: &MainWindow) {
        let t = self.devices.borrow();
        let r = t.selected_row();
        ui.set_device_selected(t.selected().map_or(-1, |i| i as i32));
        ui.set_device_detail(
            r.map(|r| r.detail(rules::unix_now()))
                .unwrap_or_default()
                .into(),
        );
        ui.set_device_wake_text(r.map_or("Wake".into(), |r| r.wake_button()).into());
        ui.set_device_can_wake(r.is_some_and(|r| r.wake_state().is_ok()));
        ui.set_device_can_ports(r.is_some_and(|r| r.ports_state().is_ok()));
    }

    /// Shows the selected packet: its decoded headers, its bytes, and
    /// whether its TCP stream can be followed. `names`: the interfaces of
    /// the newest snapshot.
    fn show_packet_selection(
        &self,
        ui: &MainWindow,
        ring: &state::Ring<sockowl_proto::local::RawPacket>,
        names: Option<&sockowl_proto::local::Names>,
    ) {
        let t = self.packets.borrow();
        ui.set_packet_selected(t.selected().map_or(-1, |i| i as i32));
        let empty = sockowl_proto::local::Names(Default::default());
        let d = t
            .selected_row()
            .and_then(|r| capture::detail(ring, r.n, names.unwrap_or(&empty)))
            .unwrap_or_default();
        ui.set_packet_detail(d.decoded.into());
        ui.set_packet_bytes(d.bytes.into());
        ui.set_packet_tcp(d.tcp);
    }

    /// Closes the followed TCP stream.
    fn close_stream(&self, ui: &MainWindow) {
        ui.set_stream_open(false);
        ui.set_stream_title(Default::default());
        self.stream_model.set_vec(Vec::new());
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

fn slint_learn(s: &learn::Suggestion) -> LearnRow {
    LearnRow {
        picked: s.picked,
        rule: s.label().into(),
        dests: s.dests().into(),
    }
}

/// Whether the window is hidden now. The 1 s poll in `refresh` can miss a
/// hide and show between two polls, so a request button looks too; a
/// window shown again makes the delays start again.
fn hidden_now(ui: &MainWindow, view: &View) -> bool {
    let w = ui.window();
    if !w.is_visible() || w.is_minimized() {
        view.hidden.set(true);
        ui.set_reply("the window is hidden: nothing sent".into());
        return true;
    }
    if view.hidden.replace(false) {
        view.rearm(ui);
    }
    false
}

/// The profile picker and the suggestions of learning mode (Rules tab).
/// Both are made when they open, from the newest snapshot, and nothing is
/// read while they are closed. Load and Add change the firewall: as Allow
/// of a question they work only by a pointer click, 1 s after the pick
/// changed or the window showed, and the request is checked again
/// against the newest snapshot at the click.
fn connect_profiles(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>, client: &Rc<Client>) {
    let newest_rules = |s: &Arc<Shared>| s.take().snapshot.as_ref().map(|snap| snap.rules.clone());
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_open_profiles(move || {
        let Some(ui) = weak.upgrade() else {
            return false;
        };
        let Some(rules) = newest_rules(&s) else {
            ui.set_reply("no rules from sockowld yet".into());
            return false;
        };
        let now = Instant::now();
        let p = profiles::Picker::open(&rules, now);
        v.profile_model.set_vec(
            p.names()
                .iter()
                .map(|n| rawstr::display(n).into())
                .collect::<Vec<slint::SharedString>>(),
        );
        ui.set_profile_summary(p.summary().into());
        *v.profiles.borrow_mut() = Some(p);
        v.show_pickers(&ui, now);
        true
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select_profile(move |i| {
        let Some(ui) = weak.upgrade() else { return };
        let now = Instant::now();
        if let Some(p) = v.profiles.borrow_mut().as_mut() {
            p.select(i.max(0) as usize, now);
        }
        v.show_pickers(&ui, now);
    });
    let (weak, v, s, c) = (ui.as_weak(), view.clone(), shared.clone(), client.clone());
    ui.on_load_profile(move || {
        let Some(ui) = weak.upgrade() else {
            return false;
        };
        if hidden_now(&ui, &v) {
            return false;
        }
        let rules = newest_rules(&s);
        let req = match v.profiles.borrow().as_ref() {
            Some(p) => p.request(rules.as_ref(), Instant::now()),
            None => Err("the profile list is closed".into()),
        };
        let ok = req.is_ok();
        send(&ui, &c, req);
        if ok {
            *v.profiles.borrow_mut() = None;
        }
        ok
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_close_profiles(move || {
        *v.profiles.borrow_mut() = None;
        if let Some(ui) = weak.upgrade() {
            v.show_pickers(&ui, Instant::now());
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_open_learn(move || {
        let Some(ui) = weak.upgrade() else {
            return false;
        };
        let Some(rules) = newest_rules(&s) else {
            ui.set_reply("no rules from sockowld yet".into());
            return false;
        };
        let loaded = learn::load(&v.log_path, || {
            learn::from_events(s.take().log.numbered().map(|(_, e)| e))
        });
        let now = Instant::now();
        let picker = loaded.and_then(|(log, source)| {
            learn::Picker::open(log, source, &rules, learn::read_resolvers(), now)
        });
        match picker {
            Ok(p) => {
                v.learn_model
                    .set_vec(p.rows().iter().map(slint_learn).collect::<Vec<_>>());
                ui.set_learn_detail(Default::default());
                ui.set_learn_selected(-1);
                *v.learn.borrow_mut() = Some(p);
                v.show_pickers(&ui, now);
                true
            }
            Err(e) => {
                ui.set_reply(rawstr::display(&e).into());
                false
            }
        }
    });
    // The detail of a row: the rule and its comment in full, so a cut row
    // can be read without unpicking it.
    let show_learn = |ui: &MainWindow, v: &View, i: usize| {
        if let Some(s) = v.learn.borrow().as_ref().and_then(|p| p.rows().get(i)) {
            ui.set_learn_selected(i as i32);
            ui.set_learn_detail(
                rawstr::display(&format!("{} ({})", s.label(), s.comment())).into(),
            );
        }
    };
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_show_learn(move |i| {
        if let Some(ui) = weak.upgrade() {
            show_learn(&ui, &v, i.max(0) as usize);
        }
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_toggle_learn(move |i| {
        let Some(ui) = weak.upgrade() else { return };
        let now = Instant::now();
        let i = i.max(0) as usize;
        if let Some(p) = v.learn.borrow_mut().as_mut() {
            p.toggle(i, now);
            if let Some(s) = p.rows().get(i) {
                v.learn_model.set_row_data(i, slint_learn(s));
            }
        }
        show_learn(&ui, &v, i);
        v.show_pickers(&ui, now);
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_toggle_learn_all(move || {
        let Some(ui) = weak.upgrade() else { return };
        let now = Instant::now();
        if let Some(p) = v.learn.borrow_mut().as_mut() {
            p.toggle_all(now);
            v.learn_model
                .set_vec(p.rows().iter().map(slint_learn).collect::<Vec<_>>());
        }
        v.show_pickers(&ui, now);
    });
    let (weak, v, s, c) = (ui.as_weak(), view.clone(), shared.clone(), client.clone());
    ui.on_learn_add(move || {
        let Some(ui) = weak.upgrade() else {
            return false;
        };
        if hidden_now(&ui, &v) {
            return false;
        }
        let rules = newest_rules(&s);
        // The exact exe paths of the newest snapshot: a rule names one.
        let paths = s
            .take()
            .snapshot
            .as_ref()
            .map(|snap| snap.exe_paths.clone())
            .unwrap_or_default();
        let req = match v.learn.borrow().as_ref() {
            Some(p) => p.request(rules.as_ref(), &paths, Instant::now()),
            None => Err("the suggestions are closed".into()),
        };
        let ok = req.is_ok();
        send(&ui, &c, req);
        if ok {
            *v.learn.borrow_mut() = None;
        }
        ok
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_close_learn(move || {
        *v.learn.borrow_mut() = None;
        if let Some(ui) = weak.upgrade() {
            v.show_pickers(&ui, Instant::now());
        }
    });
}

fn slint_ask(r: &asks::Row) -> AskRow {
    let c = r.cells();
    AskRow {
        exe: c.exe.into(),
        who: c.who.into(),
        dests: c.dests.into(),
    }
}

/// The Questions tab. Only a pointer click on its buttons answers; the
/// answer names the selected question by its id, and Allow is refused
/// (here, not only by the disabled button) until its delay is over.
fn connect_asks(ui: &MainWindow, view: &Rc<View>, client: &Rc<Client>) {
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select_ask(move |i| {
        if let Some(ui) = weak.upgrade() {
            let now = Instant::now();
            v.asks.borrow_mut().select(i.max(0) as usize, now);
            v.show_ask(&ui, now);
        }
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_pick_dest(move |i| {
        if let Some(ui) = weak.upgrade() {
            let now = Instant::now();
            v.asks.borrow_mut().pick_dest(i.max(0) as usize, now);
            v.show_ask(&ui, now);
        }
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_ask_scope_next(move || {
        if let Some(ui) = weak.upgrade() {
            let now = Instant::now();
            v.asks.borrow_mut().next_scope(now);
            v.show_ask(&ui, now);
        }
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_ask_time_next(move || {
        if let Some(ui) = weak.upgrade() {
            let now = Instant::now();
            v.asks.borrow_mut().next_time(now);
            v.show_ask(&ui, now);
        }
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_layout_changed(move || {
        if let Some(ui) = weak.upgrade() {
            v.rearm(&ui);
        }
    });
    let (weak, v, c) = (ui.as_weak(), view.clone(), client.clone());
    ui.on_answer(move |allow, once| {
        let Some(ui) = weak.upgrade() else { return };
        // The 1 s poll in `refresh` can miss a hide and show between two
        // polls; look here too.
        let w = ui.window();
        if !w.is_visible() || w.is_minimized() {
            v.hidden.set(true);
            ui.set_reply("the window is hidden: nothing sent".into());
            return;
        }
        if v.hidden.replace(false) {
            v.rearm(&ui);
        }
        let req = v.asks.borrow().request(allow, once, Instant::now());
        send(&ui, &c, req);
    });
}

fn slint_log(r: &LogRow) -> LogLine {
    let c = r.cells();
    LogLine {
        time: c.time.into(),
        event: c.event.into(),
        dir: c.dir.into(),
        proto: c.proto.into(),
        remote: c.remote.into(),
        host: c.host.into(),
        pid: c.pid.into(),
        bytes: c.bytes.into(),
        program: c.program.into(),
        denied: c.denied,
        closed: c.closed,
    }
}

/// The index of the Processes tab in the window's tab bar.
const PROCS_TAB: i32 = 1;
/// The index of the Interfaces tab in the window's tab bar.
const IFACES_TAB: i32 = 2;
/// The index of the Capture tab in the window's tab bar.
const CAPTURE_TAB: i32 = 3;
/// The index of the Graph tab in the window's tab bar.
const GRAPH_TAB: i32 = 5;
/// The index of the Hosts tab in the window's tab bar.
const HOSTS_TAB: i32 = 6;
/// The index of the Log tab in the window's tab bar.
const LOG_TAB: i32 = 7;
/// The index of the Devices tab in the window's tab bar.
const DEVICES_TAB: i32 = 9;
/// The index of the Questions tab in the window's tab bar.
const QUESTIONS_TAB: i32 = 10;

/// Shows the window, out of the tray or minimized, and in front where the
/// desktop lets it. A window that was hidden or minimized shows something
/// new under the pointer: Allow waits again. A window that was shown
/// re-arms only through the focus event, so raises in a loop cannot keep
/// Allow off. `limited`: drop the raise if the last one was less than
/// `tray::RAISE_GAP` ago (a click or a second start; not a lost tray host).
/// False: dropped.
fn raise(ui: &MainWindow, shared: &Arc<Shared>, view: &View, limited: bool) -> bool {
    use slint::winit_030::WinitWindowAccessor;
    if limited && !view.raises.borrow_mut().allow(Instant::now()) {
        return false;
    }
    let w = ui.window();
    let was_shown = w.is_visible() && !w.is_minimized();
    w.set_minimized(false);
    if let Err(e) = ui.show() {
        eprintln!("sockowl-desktop: show the window: {e}");
        return false;
    }
    // X11 only; on Wayland winit cannot take focus without an
    // activation token.
    w.with_winit_window(|w| w.focus_window());
    refresh(ui, shared, view);
    if !was_shown {
        view.rearm(ui);
    }
    true
}

/// A tray click or a second start. Nothing here sends a request.
fn on_tray(ui: &MainWindow, shared: &Arc<Shared>, view: &View, a: tray::Action) {
    match a {
        tray::Action::Open => {
            raise(ui, shared, view, true);
        }
        tray::Action::Questions => {
            if raise(ui, shared, view, true) {
                // A new tab re-arms Allow (`layout-changed`), so does a
                // new selection; the same question again changes nothing.
                ui.set_current_tab(QUESTIONS_TAB);
                let now = Instant::now();
                view.asks.borrow_mut().select(0, now);
                view.show_ask(ui, now);
            }
        }
        tray::Action::Quit => {
            let _ = slint::quit_event_loop();
        }
        tray::Action::Online(on) => {
            view.tray_on.set(on);
            // Never a running program without a window and without an
            // icon.
            if !on && !ui.window().is_visible() {
                raise(ui, shared, view, false);
            }
        }
    }
}

/// Applies one change of a log table to its model. New lines go on top
/// row by row, and lines that left the ring go from the end, so the rows
/// in between keep their data; a large batch replaces the rows at once
/// (the list is not frozen then, see `logs::Table`).
fn apply_log_op<R, L: Clone + 'static>(
    m: &VecModel<L>,
    op: logs::LogOp<R>,
    line: impl Fn(&R) -> L,
) {
    match op {
        logs::LogOp::Truncate(n) => {
            for i in (n..m.row_count()).rev() {
                m.remove(i);
            }
        }
        logs::LogOp::Prepend(rows) if rows.len() > diff::MAX_REMOVALS => {
            let mut v: Vec<L> = rows.iter().map(&line).collect();
            v.extend(m.iter());
            m.set_vec(v);
        }
        logs::LogOp::Prepend(rows) => {
            for r in rows.iter().rev() {
                m.insert(0, line(r));
            }
        }
        logs::LogOp::Reset(rows) => m.set_vec(rows.iter().map(&line).collect::<Vec<_>>()),
    }
}

fn slint_dns(r: &DnsRow) -> DnsLine {
    let c = r.cells();
    DnsLine {
        time: c.time.into(),
        program: c.program.into(),
        name: c.name.into(),
        qtype: c.qtype.into(),
        result: c.result.into(),
        server: c.server.into(),
        blocked: c.blocked,
        failed: c.failed,
    }
}

fn slint_usage(r: &usage::Row) -> UsageLine {
    let c = r.cells();
    UsageLine {
        name: c.name.into(),
        today_down: c.today_down.into(),
        today_up: c.today_up.into(),
        yesterday: c.yesterday.into(),
        week: c.week.into(),
        month: c.month.into(),
    }
}

/// The Log tab: selection, filter, the DNS log on or off, and the block
/// requests of a line, which only a pointer click on their buttons sends.
fn connect_logs(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>, client: &Rc<Client>) {
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select_log(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.log.borrow_mut().select(i.max(0) as usize);
            v.show_log_selection(&ui);
        }
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select_dns(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.dns.borrow_mut().select(i.max(0) as usize);
            v.show_log_selection(&ui);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_log_options_changed(move || {
        if let Some(ui) = weak.upgrade() {
            let f = ui.get_log_filter();
            v.log.borrow_mut().set_filter(&f);
            v.dns.borrow_mut().set_filter(&f);
            refresh(&ui, &s, &v);
        }
    });
    // Other buttons take the place of the old ones: no line stays
    // selected, so the next click on a button needs a click on a line
    // first (the terminal UI's `d` resets the selection too).
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_log_view_changed(move || {
        if let Some(ui) = weak.upgrade() {
            v.log.borrow_mut().unselect();
            v.dns.borrow_mut().unselect();
            v.show_log_selection(&ui);
            refresh(&ui, &s, &v);
        }
    });
    // The pointer over the list holds it: no new line moves a row under
    // the pointer.
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_log_hover(move |hover| {
        if let Some(ui) = weak.upgrade() {
            v.log.borrow_mut().set_hover(hover);
            v.dns.borrow_mut().set_hover(hover);
            refresh(&ui, &s, &v);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_show_new_lines(move || {
        if let Some(ui) = weak.upgrade() {
            v.log.borrow_mut().show_pending();
            v.dns.borrow_mut().show_pending();
            refresh(&ui, &s, &v);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_tab_changed(move || {
        if let Some(ui) = weak.upgrade() {
            refresh(&ui, &s, &v);
        }
    });
    let (weak, v, c, s) = (ui.as_weak(), view.clone(), client.clone(), shared.clone());
    ui.on_log_block(move |part| {
        let Some(ui) = weak.upgrade() else { return };
        let part = match part {
            0 => logs::Block::Addr,
            1 => logs::Block::Port,
            2 => logs::Block::Host,
            _ => logs::Block::Exe,
        };
        // The line has the shown exe: the newest snapshot's exact paths
        // give the one a block names.
        let req = match v.log.borrow().selected_row() {
            Some(r) if !ui.get_show_dns() => logs::block(r, part, s.take().snapshot.as_deref()),
            _ => Err("no log line selected".into()),
        };
        send(&ui, &c, req);
    });
    let (weak, v, c) = (ui.as_weak(), view.clone(), client.clone());
    ui.on_block_dns_name(move || {
        let Some(ui) = weak.upgrade() else { return };
        let req = match v.dns.borrow().selected_row() {
            Some(r) if ui.get_show_dns() => Ok(logs::block_name(r)),
            _ => Err("no DNS entry selected".into()),
        };
        send(&ui, &c, req);
    });
}

/// The Usage tab: selection, filter, sort and destinations. It sends no
/// request.
fn connect_usage(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>) {
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select_usage(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.usage.borrow_mut().select(i.max(0) as usize);
            v.show_usage_selection(&ui);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_usage_sort(move |i| {
        if let Some(ui) = weak.upgrade() {
            let mut o = v.usage.borrow().options().clone();
            o.click(i.max(0) as usize);
            v.usage.borrow_mut().set_options(o);
            refresh(&ui, &s, &v);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_usage_options_changed(move || {
        if let Some(ui) = weak.upgrade() {
            let o = usage::Options {
                dests: ui.get_usage_dests(),
                filter: ui.get_usage_filter().to_string(),
                ..v.usage.borrow().options().clone()
            };
            v.usage.borrow_mut().set_options(o);
            refresh(&ui, &s, &v);
        }
    });
}

fn slint_node(r: &graph::NodeRow) -> GraphNode {
    GraphNode {
        text: r.text.as_str().into(),
        kind: match r.kind {
            graph::Kind::Host => 0,
            graph::Kind::Process => 1,
            graph::Kind::Remote | graph::Kind::Name => 2,
            graph::Kind::More => 3,
        },
        x: r.x,
        y: r.y,
        left: r.left,
    }
}

/// The Graph tab and the chart. A click on a node only selects it; only
/// a pointer click on Block sends a request.
fn connect_graph(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>, client: &Rc<Client>) {
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select_node(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.graph.borrow_mut().select(i.max(0) as usize);
            v.show_graph_selection(&ui);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_graph_level_next(move || {
        if let Some(ui) = weak.upgrade() {
            let mut o = v.graph.borrow().options();
            o.level = o.level.next();
            v.graph.borrow_mut().set_options(o);
            refresh(&ui, &s, &v);
            v.show_graph_selection(&ui);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_graph_open_toggle(move || {
        if let Some(ui) = weak.upgrade() {
            let r = v.graph.borrow_mut().toggle_open();
            if let Err(e) = r {
                ui.set_reply(e.into());
            }
            refresh(&ui, &s, &v);
            v.show_graph_selection(&ui);
        }
    });
    let (weak, v, c, s) = (ui.as_weak(), view.clone(), client.clone(), shared.clone());
    ui.on_graph_block(move || {
        let Some(ui) = weak.upgrade() else { return };
        // Checked against the newest snapshot's rules: what the button
        // said must still be true. Its exact paths name the exe.
        let req = match &s.take().snapshot {
            Some(snap) => v.graph.borrow().block(snap),
            None => Err("no snapshot".into()),
        };
        send(&ui, &c, req);
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_chart_changed(move || {
        if let Some(ui) = weak.upgrade() {
            v.chart_applied.set(None);
            refresh(&ui, &s, &v);
        }
    });
}

fn slint_proc(r: &ProcRow) -> ProcLine {
    let c = r.cells();
    ProcLine {
        pid: c.pid.into(),
        user: c.user.into(),
        exe: c.exe.into(),
        process: c.process.into(),
        limit: c.limit.into(),
        flows: c.flows.into(),
        up: c.up.into(),
        down: c.down.into(),
        total: c.total.into(),
        denied: c.denied,
        limited: c.limited,
    }
}

fn slint_iface(r: &IfaceRow) -> IfaceLine {
    let c = r.cells();
    IfaceLine {
        name: c.name.into(),
        kind: c.kind.into(),
        up: c.up.into(),
        down: c.down.into(),
        total: c.total.into(),
    }
}

/// The Processes and Interfaces tabs: selection, the held lists, and the
/// three requests of a process, which only a pointer click on their
/// buttons sends. Each request is checked against the newest snapshot's
/// rules: what the button said must still be true.
fn connect_procs(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>, client: &Rc<Client>) {
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select_proc(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.procs.borrow_mut().select(i.max(0) as usize);
            v.show_proc_selection(&ui);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_select_iface(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.ifaces.borrow_mut().select(i.max(0) as usize);
            v.show_iface_selection(&ui, s.take().snapshot.as_deref());
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_procs_hover(move |hover| {
        if let Some(ui) = weak.upgrade() {
            v.procs.borrow_mut().set_hover(hover);
            refresh(&ui, &s, &v);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_ifaces_hover(move |hover| {
        if let Some(ui) = weak.upgrade() {
            v.ifaces.borrow_mut().set_hover(hover);
            refresh(&ui, &s, &v);
        }
    });
    for what in 0..3 {
        let (weak, v, c, s) = (ui.as_weak(), view.clone(), client.clone(), shared.clone());
        let f = move || {
            let Some(ui) = weak.upgrade() else { return };
            let req = match (v.procs.borrow().selected_row(), &s.take().snapshot) {
                (None, _) => Err("no process selected".into()),
                (Some(_), None) => Err("no snapshot".into()),
                (Some(r), Some(snap)) if what == 2 => procs::set_limit(r, &snap.rules),
                (Some(r), Some(snap)) => procs::toggle(r, &snap.rules, what == 1),
            };
            send(&ui, &c, req);
        };
        match what {
            0 => ui.on_proc_block(f),
            1 => ui.on_proc_quic(f),
            _ => ui.on_proc_limit(f),
        }
    }
}

fn slint_host(r: &hosts::Row) -> HostLine {
    let c = r.cells();
    HostLine {
        kind: c.kind.into(),
        addrs: c.addrs.into(),
        hits: c.hits.into(),
        name: c.name.into(),
        what: c.what.into(),
        comment: c.comment.into(),
        error: c.error,
    }
}

/// The Hosts tab: selection, the held list, the typed pattern and the
/// three requests, which only a pointer click on their buttons sends.
/// Block and Remove are checked against the newest snapshot's rules.
fn connect_hosts(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>, client: &Rc<Client>) {
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_select_host(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.hosts.borrow_mut().select(i.max(0) as usize);
            v.show_host_selection(&ui, s.take().snapshot.as_deref().map(|s| &s.rules));
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_host_input_changed(move || {
        if let Some(ui) = weak.upgrade() {
            v.show_host_selection(&ui, s.take().snapshot.as_deref().map(|s| &s.rules));
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_hosts_hover(move |hover| {
        if let Some(ui) = weak.upgrade() {
            v.hosts.borrow_mut().set_hover(hover);
            refresh(&ui, &s, &v);
        }
    });
    let (weak, c, s) = (ui.as_weak(), client.clone(), shared.clone());
    ui.on_host_block(move || {
        let Some(ui) = weak.upgrade() else { return };
        let req = match &s.take().snapshot {
            Some(snap) => hosts::block(&ui.get_host_input(), &snap.rules),
            None => Err("no snapshot".into()),
        };
        send(&ui, &c, req);
    });
    let (weak, v, c, s) = (ui.as_weak(), view.clone(), client.clone(), shared.clone());
    ui.on_host_remove(move || {
        let Some(ui) = weak.upgrade() else { return };
        let req = match (v.hosts.borrow().selected_row(), &s.take().snapshot) {
            (None, _) => Err("no host block selected".into()),
            (Some(_), None) => Err("no snapshot".into()),
            (Some(r), Some(snap)) => r.remove(&snap.rules),
        };
        send(&ui, &c, req);
    });
    let (weak, c) = (ui.as_weak(), client.clone());
    ui.on_host_reload(move || {
        if let Some(ui) = weak.upgrade() {
            send(&ui, &c, Ok(hosts::reload()));
        }
    });
}

fn slint_device(r: &devices::Row) -> DeviceLine {
    let c = r.cells();
    DeviceLine {
        ip: c.ip.into(),
        mac: c.mac.into(),
        role: c.role.into(),
        iface: c.iface.into(),
        seen: c.seen.into(),
        first: c.first.into(),
        ports: c.ports.into(),
        vendor: c.vendor.into(),
        name: c.name.into(),
        offline: c.offline,
    }
}

/// The Devices tab: selection, the held list, its filter and the three
/// requests, which only a pointer click on their buttons sends. Wake and
/// Check ports carry the MAC of the selected row and are checked against
/// the newest snapshot: the daemon must reach the device the row showed.
fn connect_devices(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>, client: &Rc<Client>) {
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_select_device(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.devices.borrow_mut().select(i.max(0) as usize);
            v.show_device_selection(&ui);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_devices_hover(move |hover| {
        if let Some(ui) = weak.upgrade() {
            v.devices.borrow_mut().set_hover(hover);
            refresh(&ui, &s, &v);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_device_options_changed(move || {
        if let Some(ui) = weak.upgrade() {
            refresh(&ui, &s, &v);
        }
    });
    for wake in [true, false] {
        let (weak, v, c, s) = (ui.as_weak(), view.clone(), client.clone(), shared.clone());
        let f = move || {
            let Some(ui) = weak.upgrade() else { return };
            let req = match (v.devices.borrow().selected_row(), &s.take().snapshot) {
                (None, _) => Err("no device selected".into()),
                (Some(_), None) => Err("no snapshot".into()),
                (Some(r), Some(snap)) if wake => r.wake(&snap.devices),
                (Some(r), Some(snap)) => r.check_ports(&snap.devices),
            };
            send(&ui, &c, req);
        };
        if wake {
            ui.on_device_wake(f);
        } else {
            ui.on_device_ports(f);
        }
    }
    let (weak, c) = (ui.as_weak(), client.clone());
    ui.on_device_scan(move || {
        if let Some(ui) = weak.upgrade() {
            send(&ui, &c, Ok(devices::scan()));
        }
    });
}

fn slint_packet(r: &PacketRow, base: u64, names: &sockowl_proto::local::Names) -> PacketLine {
    let c = r.cells(base, names);
    PacketLine {
        no: c.no.into(),
        time: c.time.into(),
        dir: c.dir.into(),
        iface: c.iface.into(),
        src: c.src.into(),
        dst: c.dst.into(),
        proto: c.proto.into(),
        len: c.len.into(),
        info: c.info.into(),
        egress: c.egress,
    }
}

/// The Capture tab and the "Capture packets" buttons of Connections,
/// Processes and Interfaces. Only a pointer click on a button sends a
/// request (`StartCapture`, `StopCapture`), each checked against the
/// newest snapshot. Filter, Clear, Save and the stream stay in the window.
fn connect_capture(ui: &MainWindow, shared: &Arc<Shared>, view: &Rc<View>, client: &Rc<Client>) {
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_select_packet(move |i| {
        if let Some(ui) = weak.upgrade() {
            v.packets.borrow_mut().select(i.max(0) as usize);
            let st = s.take();
            v.show_packet_selection(&ui, &st.packets, st.snapshot.as_ref().map(|x| &x.names));
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_capture_hover(move |hover| {
        if let Some(ui) = weak.upgrade() {
            v.packets.borrow_mut().set_hover(hover);
            refresh(&ui, &s, &v);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_show_new_packets(move || {
        if let Some(ui) = weak.upgrade() {
            v.packets.borrow_mut().show_pending();
            refresh(&ui, &s, &v);
        }
    });
    // A filter that does not parse leaves the last one in use, and says
    // so.
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_capture_filter_changed(move || {
        let Some(ui) = weak.upgrade() else { return };
        match capture::parse_filter(&ui.get_capture_filter()) {
            Ok(f) => {
                *v.capture_filter.borrow_mut() = f.clone();
                v.packets.borrow_mut().set_filter_to(f);
                ui.set_capture_filter_error(Default::default());
                refresh(&ui, &s, &v);
            }
            Err(e) => {
                let now = match v.capture_filter.borrow().as_ref() {
                    Some(f) => format!("the list keeps the filter [{}]", f.text()),
                    None => "the list shows every packet".into(),
                };
                ui.set_capture_filter_error(rawstr::display(&format!("filter: {e}; {now}")).into());
            }
        }
    });
    let (weak, v, c, s) = (ui.as_weak(), view.clone(), client.clone(), shared.clone());
    ui.on_capture_stop(move || {
        let Some(ui) = weak.upgrade() else { return };
        let newest = s.take().snapshot.as_ref().and_then(|x| x.capture.clone());
        send(
            &ui,
            &c,
            capture::stop(v.capture_shown.get(), newest.as_ref()),
        );
    });
    // The packets go from the window only; the daemon keeps capturing.
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_capture_clear(move || {
        if let Some(ui) = weak.upgrade() {
            s.take().packets.clear();
            v.close_stream(&ui);
            refresh(&ui, &s, &v);
        }
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_capture_save(move || {
        let Some(ui) = weak.upgrade() else { return };
        // A copy, taken under the lock: the reader goes on while the file
        // is written.
        let ring = s.take().packets.clone();
        let saved = capture::save_dir()
            .and_then(|dir| capture::save(&ring, v.capture_filter.borrow().as_ref(), &dir));
        let text = match saved {
            Ok((path, n)) => format!("saved {n} packets to {}", path.display()),
            Err(e) => e,
        };
        ui.set_reply(rawstr::display(&text).into());
    });
    let (weak, v, s) = (ui.as_weak(), view.clone(), shared.clone());
    ui.on_follow_stream(move || {
        let Some(ui) = weak.upgrade() else { return };
        let Some(n) = v.packets.borrow().selected_row().map(|r| r.n) else {
            ui.set_reply("no packet selected".into());
            return;
        };
        // A copy, taken under the lock: the reader goes on while every
        // packet is decoded.
        let ring = s.take().packets.clone();
        match capture::follow(&ring, n) {
            Ok(view) => {
                v.stream_model.set_vec(
                    view.lines
                        .into_iter()
                        .map(|(side, text)| StreamLine {
                            text: text.into(),
                            side: match side {
                                capture::Side::Client => 0,
                                capture::Side::Server => 1,
                                capture::Side::Note => 2,
                            },
                        })
                        .collect::<Vec<_>>(),
                );
                ui.set_stream_title(view.title.into());
                ui.set_stream_open(true);
            }
            Err(e) => ui.set_reply(rawstr::display(&e).into()),
        }
    });
    let (weak, v) = (ui.as_weak(), view.clone());
    ui.on_close_stream(move || {
        if let Some(ui) = weak.upgrade() {
            v.close_stream(&ui);
        }
    });
    for tab in [0, PROCS_TAB, IFACES_TAB] {
        let (weak, v, c, s) = (ui.as_weak(), view.clone(), client.clone(), shared.clone());
        let f = move || {
            let Some(ui) = weak.upgrade() else { return };
            let st = s.take();
            let Some(snap) = st.snapshot.as_ref() else {
                ui.set_reply("no snapshot".into());
                return;
            };
            let req = match tab {
                PROCS_TAB => v
                    .procs
                    .borrow()
                    .selected_row()
                    .ok_or_else(|| "no process selected".to_string())
                    .and_then(|r| capture::process_target(r, snap, v.capture_seen.get())),
                IFACES_TAB => v
                    .ifaces
                    .borrow()
                    .selected_row()
                    .ok_or_else(|| "no interface selected".to_string())
                    .and_then(|r| capture::iface_target(r, snap, v.capture_seen.get())),
                _ => v
                    .table
                    .borrow()
                    .selected_row()
                    .ok_or_else(|| "no connection selected".to_string())
                    .and_then(|r| capture::conn_target(r, snap, v.capture_seen.get())),
            };
            drop(st);
            send(&ui, &c, req);
        };
        match tab {
            PROCS_TAB => ui.on_capture_proc(f),
            IFACES_TAB => ui.on_capture_iface(f),
            _ => ui.on_capture_conn(f),
        }
    }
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
    view.capture_seen.set(
        s.snapshot
            .as_ref()
            .and_then(|x| x.capture.as_ref())
            .filter(|c| c.running)
            .map(|c| c.id),
    );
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
    // Also while the window is hidden: then the tray is all the user sees.
    view.update_tray(tray::Model {
        questions: match (&s.snapshot, connected) {
            (Some(snap), true) => snap.questions.len(),
            _ => 0,
        },
        offline: !connected,
    });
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
        ui.set_reply(asks::reply_text(&r).into());
    }
    // A hidden window keeps the newest snapshot for later; the timer in
    // `window` looks again.
    let w = ui.window();
    if !w.is_visible() || w.is_minimized() {
        view.hidden.set(true);
        return;
    }
    let now = Instant::now();
    // The window shows again: what is under the pointer is new to the
    // user, so Allow waits again.
    if view.hidden.replace(false) {
        view.rearm(ui);
    }
    let dns = ui.get_show_dns();
    let dropped = if dns { s.dns.dropped } else { s.log.dropped };
    ui.set_log_dropped(if dropped > 0 {
        format!(
            "{dropped} older lines dropped (the window keeps {})",
            state::LOG_ENTRIES
        )
        .into()
    } else {
        Default::default()
    });
    // The log costs only while its tab is open; it catches up when the
    // tab opens. Only the shown view and only a changed ring.
    if ui.get_current_tab() == LOG_TAB {
        let pending = if dns {
            let mut t = view.dns.borrow_mut();
            if t.stale(&s.dns) {
                t.update(&s.dns, |op| apply_log_op(&view.dns_model, op, slint_dns));
            }
            t.pending()
        } else {
            let mut t = view.log.borrow_mut();
            if t.stale(&s.log) {
                t.update(&s.log, |op| apply_log_op(&view.log_model, op, slint_log));
            }
            t.pending()
        };
        ui.set_log_pending(if pending > 0 {
            format!("{pending} new lines, click to show").into()
        } else {
            Default::default()
        });
        view.show_log_selection(ui);
    }
    // The Capture tab costs only while open; it catches up when it opens.
    // Rows are built once per packet; a held list takes no new rows.
    if ui.get_current_tab() == CAPTURE_TAB {
        let info = s.snapshot.as_ref().and_then(|x| x.capture.as_ref());
        let id = info.map(|c| c.id);
        // Another capture: the stream of the old one closes.
        if view.capture_shown.replace(id) != id {
            view.close_stream(ui);
        }
        ui.set_capture_running(info.is_some_and(|c| c.running));
        ui.set_capture_header(capture::header(info, &s.packets).into());
        let names = s.snapshot.as_ref().map(|x| &x.names);
        let mut t = view.packets.borrow_mut();
        if t.stale(&s.packets) {
            let base = capture::base(&s.packets);
            let empty = sockowl_proto::local::Names(Default::default());
            let n = names.unwrap_or(&empty);
            t.update(&s.packets, |op| {
                apply_log_op(&view.packet_model, op, |r| slint_packet(r, base, n))
            });
        }
        ui.set_capture_pending(match t.pending() {
            0 => Default::default(),
            n => format!("{n} new packets, click to show").into(),
        });
        drop(t);
        view.show_packet_selection(ui, &s.packets, names);
    }
    let mut u = view.usage.borrow_mut();
    if u.stale(s.usage_updates) {
        let today = s
            .usage_today
            .as_ref()
            .map(|t| t.shown())
            .unwrap_or_default();
        let m = &view.usage_model;
        u.update(&s.usage, &today, s.usage_updates, |op| match op {
            diff::Op::Remove(i) => {
                m.remove(i);
            }
            diff::Op::Set(i, r) => m.set_row_data(i, slint_usage(r)),
            diff::Op::Push(r) => m.push(slint_usage(r)),
            diff::Op::Reset(rows) => m.set_vec(rows.iter().map(slint_usage).collect::<Vec<_>>()),
        });
        drop(u);
        view.show_usage_selection(ui);
    } else {
        drop(u);
    }
    let Some(snapshot) = &s.snapshot else { return };
    // The chart: at most once per snapshot, nothing while it is off.
    if ui.get_show_chart() && view.chart_applied.get() != Some(s.snapshots) {
        view.chart_applied.set(Some(s.snapshots));
        let c = graph::chart(&snapshot.collector.total_history);
        ui.set_chart_down(c.down.into());
        ui.set_chart_up(c.up.into());
        ui.set_chart_down_label(c.down_label.into());
        ui.set_chart_up_label(c.up_label.into());
    }
    // The graph costs only while its tab is open: at most once per
    // snapshot or new options; it catches up when the tab opens.
    if ui.get_current_tab() == GRAPH_TAB {
        let mut g = view.graph.borrow_mut();
        let level = g.options().level;
        g.set_options(graph::Options {
            level,
            show_hosts: ui.get_show_hosts(),
            show_virtual: ui.get_show_virtual(),
        });
        if g.stale(s.snapshots) {
            let m = &view.graph_model;
            let edges = g.update(snapshot, s.snapshots, |op| match op {
                diff::Op::Remove(i) => {
                    m.remove(i);
                }
                diff::Op::Set(i, r) => m.set_row_data(i, slint_node(r)),
                diff::Op::Push(r) => m.push(slint_node(r)),
                diff::Op::Reset(rows) => m.set_vec(rows.iter().map(slint_node).collect::<Vec<_>>()),
            });
            if edges {
                let p = g.paths();
                ui.set_graph_spokes(p.spokes.as_str().into());
                ui.set_graph_idle(p.idle.as_str().into());
                ui.set_graph_none(p.none.as_str().into());
                ui.set_graph_allow(p.allow.as_str().into());
                ui.set_graph_ask(p.ask.as_str().into());
                ui.set_graph_deny(p.deny.as_str().into());
            }
            drop(g);
            view.show_graph_selection(ui);
        }
    }
    // The Processes and Interfaces tabs cost only while open; they catch
    // up when the tab opens. They share the Connections options.
    if ui.get_current_tab() == PROCS_TAB {
        let mut t = view.procs.borrow_mut();
        t.set_options(options(ui));
        if t.stale(s.snapshots) {
            let m = &view.proc_model;
            let new = procs::proc_rows(snapshot, t.options());
            t.update(new, s.snapshots, |op| match op {
                diff::Op::Remove(i) => {
                    m.remove(i);
                }
                diff::Op::Set(i, r) => m.set_row_data(i, slint_proc(r)),
                diff::Op::Push(r) => m.push(slint_proc(r)),
                diff::Op::Reset(rows) => m.set_vec(rows.iter().map(slint_proc).collect::<Vec<_>>()),
            });
            drop(t);
            view.show_proc_selection(ui);
        }
    }
    if ui.get_current_tab() == IFACES_TAB {
        let mut t = view.ifaces.borrow_mut();
        t.set_options(options(ui));
        if t.stale(s.snapshots) {
            let m = &view.iface_model;
            let new = procs::iface_rows(snapshot, t.options());
            t.update(new, s.snapshots, |op| match op {
                diff::Op::Remove(i) => {
                    m.remove(i);
                }
                diff::Op::Set(i, r) => m.set_row_data(i, slint_iface(r)),
                diff::Op::Push(r) => m.push(slint_iface(r)),
                diff::Op::Reset(rows) => {
                    m.set_vec(rows.iter().map(slint_iface).collect::<Vec<_>>())
                }
            });
            drop(t);
            view.show_iface_selection(ui, Some(snapshot));
        }
    }
    // The Hosts tab costs only while open; it catches up when it opens.
    if ui.get_current_tab() == HOSTS_TAB {
        let mut t = view.hosts.borrow_mut();
        if t.stale(s.snapshots) {
            let m = &view.host_model;
            t.update(hosts::rows(&snapshot.rules), s.snapshots, |op| match op {
                diff::Op::Remove(i) => {
                    m.remove(i);
                }
                diff::Op::Set(i, r) => m.set_row_data(i, slint_host(r)),
                diff::Op::Push(r) => m.push(slint_host(r)),
                diff::Op::Reset(rows) => m.set_vec(rows.iter().map(slint_host).collect::<Vec<_>>()),
            });
            drop(t);
            view.show_host_selection(ui, Some(&snapshot.rules));
        }
    }
    // The Devices tab costs only while open; it catches up when it opens.
    if ui.get_current_tab() == DEVICES_TAB {
        let mut t = view.devices.borrow_mut();
        t.set_options(Options {
            filter: ui.get_device_filter().to_string(),
            ..Options::default()
        });
        if t.stale(s.snapshots) {
            let m = &view.device_model;
            let new = devices::rows(&snapshot.devices, &t.options().filter, rules::unix_now());
            t.update(new, s.snapshots, |op| match op {
                diff::Op::Remove(i) => {
                    m.remove(i);
                }
                diff::Op::Set(i, r) => m.set_row_data(i, slint_device(r)),
                diff::Op::Push(r) => m.push(slint_device(r)),
                diff::Op::Reset(rows) => {
                    m.set_vec(rows.iter().map(slint_device).collect::<Vec<_>>())
                }
            });
            drop(t);
            view.show_device_selection(ui);
        }
    }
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
        let p = &snapshot.rules.profile;
        ui.set_profile_active(
            if p.is_empty() {
                profiles::DEFAULT.into()
            } else {
                p.display()
            }
            .into(),
        );
    }
    let mut a = view.asks.borrow_mut();
    if a.stale(s.snapshots) {
        let m = &view.ask_model;
        a.update(&snapshot.questions, s.snapshots, now, |op| match op {
            diff::Op::Remove(i) => {
                m.remove(i);
            }
            diff::Op::Set(i, r) => m.set_row_data(i, slint_ask(r)),
            diff::Op::Push(r) => m.push(slint_ask(r)),
            diff::Op::Reset(rows) => m.set_vec(rows.iter().map(slint_ask).collect::<Vec<_>>()),
        });
        drop(a);
        view.show_ask(ui, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sockowl_client::state::Note;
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
            exe_paths: BTreeMap::new(),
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
            ledger: None,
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
        // The host ledger revision, read-only above the guard entries.
        snap.ledger = Some(sockowl_proto::local::LedgerStatusV1 {
            revision: Some(sockowl_proto::ledger::RevisionV1 {
                counter: 3,
                hash: sockowl_proto::Hash([0x0f; 32]),
            }),
            key: Some(sockowl_proto::local::KeySource::HostTpm2),
            problem: None,
        });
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
            "ledger  revision 3  0f0f0f0f0f0f  key host+tpm2"
        );
        assert_eq!(
            ui.get_fleet().row_data(1).unwrap(),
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
    fn questions_tab_answers_only_by_pointer_and_only_the_shown_question() {
        use i_slint_backend_testing::{ElementHandle, ElementRoot};
        use slint::platform::{Key, PointerEventButton, WindowEvent};
        use sockowl_client::asks::ALREADY_ANSWERED;
        use sockowl_proto::local::{Answer, AskId, ConnKey, Dest, Prompt, Scope};
        let dest = |remote: &str| Dest {
            remote: remote.parse().unwrap(),
            port: 443,
            proto: 6,
            host: None,
            conns: vec![ConnKey {
                remote_addr: [0; 16],
                local_port: 40_000,
                remote_port: 443,
                family: 4,
                proto: 6,
                _pad: [0; 2],
            }],
        };
        let prompt = |n: u64, exe: &str, dests: Vec<Dest>| Prompt {
            id: AskId { boot: 7, n },
            pid: 100 + n as u32,
            comm: "curl".into(),
            exe: exe.into(),
            user: "j".into(),
            dests,
            since: 0,
            selected: 0,
            scope: Scope::Program,
        };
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
        connect_asks(&ui, &view, &client);
        connect_logs(&ui, &shared, &view, &client);
        connect_usage(&ui, &shared, &view);
        let none_sent = |why: &str| {
            std::thread::sleep(Duration::from_millis(100));
            assert!(
                client_shared.take().replies.is_empty(),
                "{why}: a request was sent"
            );
        };
        let set = |questions: Vec<Prompt>, n: u64| {
            let mut snap = snapshot(Vec::new());
            snap.questions = questions;
            let mut s = shared.take();
            s.phase = Phase::Connected;
            s.snapshot = Some(snap);
            s.snapshots = n;
        };
        let d = |ip| vec![dest(ip)];
        set(
            vec![
                prompt(1, "/usr/bin/a", d("1.1.1.1")),
                prompt(2, "/usr/bin/b\u{2028}", d("2.2.2.2")),
            ],
            1,
        );
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        let rows = ui.get_asks();
        assert_eq!(rows.row_count(), 2);
        assert_eq!(rows.row_data(1).unwrap().exe, "b?   in /usr/bin");
        assert_eq!(rows.row_data(1).unwrap().who, "pid 102, user j: curl");
        // Nothing is selected: no question gets an answer by default.
        assert_eq!(ui.get_ask_selected(), -1);
        assert!(!ui.get_ask_deny_once() && !ui.get_ask_allow_once() && !ui.get_ask_allow_rule());
        ui.invoke_answer(false, true);
        assert_eq!(ui.get_reply(), "no question selected");
        // Select question 2: Allow waits, Deny works.
        ui.invoke_select_ask(1);
        assert_eq!(ui.get_ask_selected(), 1);
        assert!(
            ui.get_ask_detail().starts_with("/usr/bin/b?\npid 102"),
            "{}",
            ui.get_ask_detail()
        );
        assert_eq!(
            ui.get_ask_dests().row_data(0).unwrap(),
            "2.2.2.2  tcp 443  ×1"
        );
        assert_eq!(ui.get_ask_dest_picked(), 0);
        assert_eq!(
            ui.get_ask_allow_text(),
            "Allow this program to any destination until sockowld stops"
        );
        assert!(ui.get_ask_deny_rule() && ui.get_ask_deny_once());
        assert!(!ui.get_ask_allow_rule() && !ui.get_ask_allow_once());
        ui.invoke_answer(true, false);
        ui.invoke_answer(true, true);
        assert!(
            ui.get_reply().starts_with("Allow works 1 s after"),
            "{}",
            ui.get_reply()
        );
        none_sent("Allow during the delay");
        // Question 1 goes and question 3 comes before the click: the
        // answer still names question 2, now at index 0.
        set(
            vec![
                prompt(2, "/usr/bin/b\u{2028}", d("2.2.2.2")),
                prompt(3, "/evil", d("6.6.6.6")),
            ],
            2,
        );
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_ask_selected(), 0);
        assert_eq!(ui.get_asks().row_data(1).unwrap().exe, "evil   in /");
        std::thread::sleep(asks::ARM_DELAY + Duration::from_millis(50));
        // The timer of the delay would do this.
        view.show_ask(&ui, Instant::now());
        assert!(ui.get_ask_allow_rule() && ui.get_ask_allow_once());
        // Enter, Space and Tab never answer: the answer buttons take no
        // focus and there is no default button.
        for _ in 0..12 {
            for k in [Key::Tab, Key::Return, Key::Space] {
                let text: slint::SharedString = k.into();
                ui.window()
                    .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
                ui.window()
                    .dispatch_event(WindowEvent::KeyReleased { text });
            }
        }
        none_sent("keys");
        // No accessibility action (AT-SPI with the `accessibility`
        // feature) of any element sends a request. The answer buttons
        // have none; the std widgets that have one send nothing.
        // A tab builds its elements only while it is open: one pass per
        // tab. Debug info is in (build.rs), so the testing backend sees
        // the elements.
        assert!(ui.get_show_hosts());
        for (tab, buttons) in [
            ("Connections", 5),
            ("Capture", 4),
            ("Rules", 5),
            ("Graph", 1),
            ("Log", 4),
            ("Usage", 0),
            ("Questions (2)", 6),
        ] {
            let tab = ElementHandle::find_by_accessible_label(&ui, tab)
                .find(|e| e.accessible_role() == Some(i_slint_backend_testing::AccessibleRole::Tab))
                .unwrap();
            tab.invoke_accessible_default_action();
            let all = ui.root_element().query_descendants().find_all();
            let pointer_buttons = all
                .iter()
                .filter(|e| e.type_name().as_deref() == Some("PointerButton"))
                .count();
            assert_eq!(pointer_buttons, buttons);
            for e in &all {
                if e.accessible_role() != Some(i_slint_backend_testing::AccessibleRole::Tab) {
                    e.invoke_accessible_default_action();
                }
            }
        }
        // The actions ran: the std CheckBox "Names" toggled.
        assert!(!ui.get_show_hosts());
        none_sent("accessibility actions");
        // A pointer click on Allow does (the Questions tab is open). The
        // About action opened its popup, which would take the click.
        if let Some(close) = ElementHandle::find_by_accessible_label(&ui, "Close").next() {
            close.invoke_accessible_default_action();
        }
        // The event loop runs `changed` handlers (the tab switches) on
        // each turn; here by hand. The tab and popup changes made Allow
        // wait again.
        slint::platform::update_timers_and_animations();
        assert!(!ui.get_ask_allow_once());
        std::thread::sleep(asks::ARM_DELAY + Duration::from_millis(50));
        view.show_ask(&ui, Instant::now());
        let allow = ElementHandle::find_by_accessible_label(
            &ui,
            "Allow this program to any destination until sockowld stops",
        )
        .next()
        .unwrap();
        allow.mock_single_click(PointerEventButton::Left);
        let Request::Answer {
            question,
            exe,
            answer,
            ..
        } = sent(&client_shared)
        else {
            panic!()
        };
        assert_eq!(question, AskId { boot: 7, n: 2 });
        // The shown() form (U+2028 is not a control character there);
        // only display() replaces it.
        assert_eq!(exe.shown(), RawStr::from("/usr/bin/b\u{2028}").shown());
        assert_eq!(
            answer,
            Answer::Rule {
                allow: true,
                time: sockowl_proto::local::RuleTime::Session
            }
        );
        // The daemon says the race was lost: "already answered".
        let req = view
            .asks
            .borrow()
            .request(false, true, Instant::now())
            .unwrap();
        shared.take().replies.push(Reply {
            req,
            msg: "question already answered or timed out".into(),
        });
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_reply(), ALREADY_ANSWERED);
        // The selected question goes away: no selection, every answer
        // button off, a click sends nothing.
        set(vec![prompt(3, "/evil", d("6.6.6.6"))], 4);
        refresh(&ui, &shared, &view);
        assert_eq!(
            (ui.get_ask_selected(), ui.get_ask_detail()),
            (-1, "".into())
        );
        assert!(!ui.get_ask_deny_once() && !ui.get_ask_deny_rule());
        assert!(!ui.get_ask_allow_once() && !ui.get_ask_allow_rule());
        assert_eq!(ui.get_ask_dests().row_count(), 0);
        for (allow, once) in [(true, true), (true, false), (false, true), (false, false)] {
            ui.invoke_answer(allow, once);
        }
        assert_eq!(ui.get_reply(), "no question selected");
        allow.mock_single_click(PointerEventButton::Left);
        none_sent("a question that went away");
        // What lies under the pointer changes: Allow waits again, and a
        // click in the delay is refused.
        ui.invoke_select_ask(0);
        let armed = || {
            std::thread::sleep(asks::ARM_DELAY + Duration::from_millis(50));
            view.show_ask(&ui, Instant::now());
            assert!(ui.get_ask_allow_once());
        };
        let refused = |why: &str| {
            assert!(!ui.get_ask_allow_once(), "{why}");
            ui.invoke_answer(true, true);
            assert!(
                ui.get_reply().starts_with("Allow works 1 s after"),
                "{why}: {}",
                ui.get_reply()
            );
            none_sent(why);
        };
        let tab = |label: &str| {
            ElementHandle::find_by_accessible_label(&ui, label)
                .find(|e| e.accessible_role() == Some(i_slint_backend_testing::AccessibleRole::Tab))
                .unwrap()
                .invoke_accessible_default_action();
            slint::platform::update_timers_and_animations();
        };
        // A tab switch away and back (AT-SPI can do it).
        armed();
        tab("Rules");
        tab("Questions (1)");
        refused("tab switch");
        armed();
        tab("Usage");
        tab("Log");
        tab("Graph");
        tab("Questions (1)");
        refused("tab switch to Usage, Log and Graph");
        // The About popup opens and closes.
        armed();
        ElementHandle::find_by_accessible_label(&ui, "About")
            .next()
            .unwrap()
            .invoke_accessible_default_action();
        refused("About opened");
        armed();
        ElementHandle::find_by_accessible_label(&ui, "Close")
            .next()
            .unwrap()
            .invoke_accessible_default_action();
        refused("About closed");
        // The chart above the tabs is turned off: every button moves.
        armed();
        ElementHandle::find_by_accessible_label(&ui, "Chart")
            .next()
            .unwrap()
            .invoke_accessible_default_action();
        refused("chart turned off");
        // The window is hidden and shown again between two polls: the
        // click handler sees it.
        armed();
        ui.hide().unwrap();
        ui.invoke_answer(true, true);
        assert_eq!(ui.get_reply(), "the window is hidden: nothing sent");
        none_sent("hidden window");
        ui.show().unwrap();
        // No poll ran: the click itself sees the window shown again.
        assert!(ui.get_ask_allow_once());
        ui.invoke_answer(true, true);
        refused("shown again, seen by the click");
        // The same through the poll.
        armed();
        ui.hide().unwrap();
        refresh(&ui, &shared, &view);
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        refused("shown again, seen by the poll");
        ui.hide().unwrap();
    }

    #[test]
    fn log_and_usage_tabs() {
        use i_slint_backend_testing::ElementHandle;
        use slint::platform::PointerEventButton;
        use sockowl_proto::local::{
            BlockTarget, Dir, DnsEntry, LogKind, UsageCount, UsageDay, current::LogEvent,
        };
        let event = |kind, port, host: &str, exe: &str| LogEvent {
            time: 1_798_365_909,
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
        };
        let dns = |name: &str| DnsEntry {
            time: 1_798_365_909,
            program: "/usr/bin/firefox".into(),
            pid: Some(7),
            server: "127.0.0.53".parse().unwrap(),
            name: name.into(),
            qtype: "A".into(),
            rcode: "ok".into(),
            answers: Vec::new(),
            blocked: true,
        };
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
        connect_logs(&ui, &shared, &view, &client);
        connect_usage(&ui, &shared, &view);
        connect_asks(&ui, &view, &client);
        let none_sent = |why: &str| {
            std::thread::sleep(Duration::from_millis(100));
            assert!(
                client_shared.take().replies.is_empty(),
                "{why}: a request was sent"
            );
        };
        {
            let mut s = shared.take();
            s.phase = Phase::Connected;
            s.log = state::Ring::new(3);
            s.log.extend([
                event(LogKind::Opened, 443, "example.com", "/usr/bin/curl"),
                event(LogKind::Denied, 53, "", "/usr/bin/a\u{2028}b"),
            ]);
            s.dns.extend([dns("ads.example")]);
            s.usage_today = Some("2026-11-23".into());
            s.usage.insert(
                "2026-11-23".into(),
                UsageDay {
                    day: "2026-11-23".into(),
                    programs: vec![
                        UsageCount {
                            name: "/usr/bin/curl".into(),
                            up: 10,
                            down: 100,
                        },
                        UsageCount {
                            name: "/usr/bin/firefox".into(),
                            up: 1,
                            down: 1,
                        },
                    ],
                    dests: vec![UsageCount {
                        name: "example.com".into(),
                        up: 5,
                        down: 50,
                    }],
                },
            );
            s.usage_updates = 1;
        }
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        // The Log tab is not open: no log work.
        assert_eq!(ui.get_log_lines().row_count(), 0);
        ui.set_current_tab(LOG_TAB);
        refresh(&ui, &shared, &view);
        // The log: newest first, the terminal UI's labels, display() form.
        let lines = ui.get_log_lines();
        assert_eq!(lines.row_count(), 2);
        let l0 = lines.row_data(0).unwrap();
        assert_eq!(
            (l0.event.as_str(), l0.remote.as_str(), l0.program.as_str()),
            ("denied", "192.0.2.7:53", "/usr/bin/a?b (curl)")
        );
        assert!(l0.denied);
        assert_eq!(lines.row_data(1).unwrap().host, "example.com");
        // Only the shown view is built.
        assert_eq!(ui.get_dns_lines().row_count(), 0);
        // Nothing selected: the buttons send nothing.
        assert_eq!(
            (ui.get_log_selected(), ui.get_log_detail()),
            (-1, "".into())
        );
        for part in 0..4 {
            ui.invoke_log_block(part);
        }
        assert_eq!(ui.get_reply(), "no log line selected");
        none_sent("no line selected");
        // A click on a line, then on a button: the terminal UI's request.
        ui.invoke_select_log(1);
        assert!(ui.get_log_detail().contains("name example.com"));
        ui.invoke_log_block(2);
        assert_eq!(ui.get_reply(), "sent, waiting for sockowld");
        assert_eq!(
            sent(&client_shared),
            Request::BlockHost {
                pattern: "example.com".into(),
                comment: "from the connection log".into()
            }
        );
        ui.invoke_log_block(1);
        assert_eq!(
            sent(&client_shared),
            Request::ToggleBlock(BlockTarget::Port(6, 443))
        );
        // The detail names what each button toggles.
        assert!(
            ui.get_log_detail().contains(
                "buttons act on: address 192.0.2.7/32; port tcp port 443; \
                 hostname example.com; program /usr/bin/curl"
            ),
            "{}",
            ui.get_log_detail()
        );
        // A new line waits while a line is selected: no row changes at
        // any index, and the button still acts on the selected line.
        let rows = |ui: &MainWindow| -> Vec<LogLine> { ui.get_log_lines().iter().collect() };
        let before = rows(&ui);
        shared
            .take()
            .log
            .extend([event(LogKind::Closed, 22, "", "")]);
        refresh(&ui, &shared, &view);
        assert_eq!(rows(&ui), before);
        assert_eq!(ui.get_log_selected(), 1);
        assert_eq!(ui.get_log_pending(), "1 new lines, click to show");
        ui.invoke_log_block(1);
        assert_eq!(
            sent(&client_shared),
            Request::ToggleBlock(BlockTarget::Port(6, 443))
        );
        // The ring drops the selected line: no selection, buttons off,
        // nothing sent; the drop count shows.
        shared
            .take()
            .log
            .extend([event(LogKind::Opened, 8080, "", "")]);
        refresh(&ui, &shared, &view);
        assert_eq!(
            (ui.get_log_selected(), ui.get_log_detail()),
            (-1, "".into())
        );
        assert_eq!(
            ui.get_log_dropped(),
            "1 older lines dropped (the window keeps 5000)"
        );
        ui.invoke_log_block(0);
        assert_eq!(ui.get_reply(), "no log line selected");
        none_sent("a line that went away");
        // The pointer over the list holds it too; the button cannot show
        // the new lines while it is there. When it leaves, they come in
        // one go.
        assert_eq!(ui.get_log_pending(), "");
        ui.invoke_log_hover(true);
        let before = rows(&ui);
        shared.take().log.extend([
            event(LogKind::Opened, 1, "", ""),
            event(LogKind::Opened, 2, "", ""),
        ]);
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_log_pending(), "2 new lines, click to show");
        ui.invoke_show_new_lines();
        // The ring (3 lines here) dropped its two oldest: they go from the
        // end; every row left keeps its index.
        assert_eq!(rows(&ui), before[..1]);
        ui.invoke_log_hover(false);
        assert_eq!(ui.get_log_pending(), "");
        assert_eq!(
            rows(&ui)
                .iter()
                .map(|l| l.remote.to_string())
                .collect::<Vec<_>>(),
            ["192.0.2.7:2", "192.0.2.7:1", "192.0.2.7:8080"]
        );
        // The DNS log: switching clears the selection of both views.
        ui.invoke_select_log(0);
        ui.set_show_dns(true);
        ui.invoke_log_view_changed();
        assert_eq!((ui.get_log_selected(), ui.get_dns_selected()), (-1, -1));
        assert_eq!(ui.get_log_dropped(), "");
        ui.invoke_log_block(0);
        assert_eq!(ui.get_reply(), "no log line selected");
        ui.invoke_block_dns_name();
        assert_eq!(ui.get_reply(), "no DNS entry selected");
        none_sent("DNS log, nothing selected");
        assert_eq!(
            ui.get_dns_lines().row_data(0).unwrap().result,
            "blocked: no address"
        );
        ui.invoke_select_dns(0);
        assert!(ui.get_log_detail().contains("name ads.example"));
        assert!(
            ui.get_log_detail()
                .ends_with("Block name acts on: ads.example")
        );
        // Only a pointer click on the button sends; the Log tab is open.
        ElementHandle::find_by_accessible_label(&ui, "Log")
            .find(|e| e.accessible_role() == Some(i_slint_backend_testing::AccessibleRole::Tab))
            .unwrap()
            .invoke_accessible_default_action();
        slint::platform::update_timers_and_animations();
        let button = ElementHandle::find_by_accessible_label(&ui, "Block name")
            .next()
            .unwrap();
        button.invoke_accessible_default_action();
        none_sent("accessibility action");
        button.mock_single_click(PointerEventButton::Left);
        assert_eq!(
            sent(&client_shared),
            Request::BlockHost {
                pattern: "ads.example".into(),
                comment: "from the DNS log".into()
            }
        );
        // The filter applies to both views.
        ui.set_log_filter("nothing".into());
        ui.invoke_log_options_changed();
        assert_eq!(ui.get_dns_lines().row_count(), 0);
        // The hidden view catches up when it shows.
        ui.set_show_dns(false);
        ui.invoke_log_view_changed();
        assert_eq!(ui.get_log_lines().row_count(), 0);
        // Usage: today's download first, the terminal UI's titles.
        let u = ui.get_usage_lines();
        assert_eq!(u.row_count(), 2);
        assert_eq!(u.row_data(0).unwrap().name, "/usr/bin/curl");
        assert_eq!(u.row_data(0).unwrap().today_down, "100B");
        assert_eq!(ui.get_usage_titles().row_data(1).unwrap(), "Today ↓ ▼");
        assert_eq!(ui.get_usage_sort_column(), 1);
        ui.invoke_select_usage(1);
        assert!(ui.get_usage_detail().starts_with("/usr/bin/firefox\n"));
        // A click on the name column sorts A to Z; the selection follows.
        ui.invoke_usage_sort(0);
        assert_eq!(ui.get_usage_titles().row_data(0).unwrap(), "Program ▼");
        assert_eq!(ui.get_usage_selected(), 1);
        ui.invoke_usage_sort(0);
        assert_eq!(ui.get_usage_titles().row_data(0).unwrap(), "Program ▲");
        assert_eq!(ui.get_usage_selected(), 0);
        // Destinations: another list, no selection.
        ui.set_usage_dests(true);
        ui.invoke_usage_options_changed();
        assert_eq!(ui.get_usage_titles().row_data(0).unwrap(), "Destination ▲");
        assert_eq!(
            ui.get_usage_lines().row_data(0).unwrap().name,
            "example.com"
        );
        assert_eq!(
            (ui.get_usage_selected(), ui.get_usage_detail()),
            (-1, "".into())
        );
        none_sent("usage tab");
        ui.hide().unwrap();
    }

    #[test]
    fn graph_tab_and_chart() {
        use i_slint_backend_testing::ElementHandle;
        use slint::platform::PointerEventButton;
        use sockowl_proto::local::BlockTarget;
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
        connect_graph(&ui, &shared, &view, &client);
        let none_sent = |why: &str| {
            std::thread::sleep(Duration::from_millis(100));
            assert!(
                client_shared.take().replies.is_empty(),
                "{why}: a request was sent"
            );
        };
        let evil = format!("\u{202e}x\u{2028}{}", "y".repeat(80));
        let set = |flows: Vec<Flow>, history: Vec<(f64, f64)>, n: u64| {
            let mut snap = snapshot(flows);
            snap.collector.total_history = history;
            let mut s = shared.take();
            s.phase = Phase::Connected;
            s.snapshot = Some(snap);
            s.snapshots = n;
        };
        let mut other = flow(2, 50.0, "b");
        other.key.remote_addr[..4].copy_from_slice(&[9, 9, 9, 9]);
        other.remote = "9.9.9.9:443".parse().unwrap();
        set(
            vec![flow(1, 10.0, &evil), other.clone()],
            vec![(10.0, 2048.0)],
            1,
        );
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        // The chart shows on every tab; the graph does no work while its
        // tab is not open.
        assert_eq!(ui.get_chart_down_label(), "↓ 2.0K/s  peak 2.0K/s");
        assert_eq!(
            ui.get_chart_up(),
            "M 119 100 L 120 100 L 120 200.0 L 119 200.0 Z "
        );
        assert_eq!(ui.get_graph_nodes().row_count(), 0);
        assert_eq!(ui.get_graph_spokes(), "");
        // Turned off, the chart is not redrawn.
        ui.set_show_chart(false);
        ui.invoke_chart_changed();
        set(
            vec![flow(1, 10.0, &evil), other.clone()],
            vec![(1.0, 1.0)],
            2,
        );
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_chart_down_label(), "↓ 2.0K/s  peak 2.0K/s");
        ui.set_show_chart(true);
        ui.invoke_chart_changed();
        assert_eq!(ui.get_chart_down_label(), "↓ 1B/s  peak 1B/s");
        // The Graph tab opens: this host, two processes, two remote ends.
        ui.set_current_tab(GRAPH_TAB);
        refresh(&ui, &shared, &view);
        let nodes = ui.get_graph_nodes();
        assert_eq!(nodes.row_count(), 5);
        let texts: Vec<String> = nodes.iter().map(|n| n.text.to_string()).collect();
        let at = |label: &str| texts.iter().position(|t| t == label).unwrap() as i32;
        let x = texts.iter().find(|t| t.contains("yyy")).unwrap();
        assert!(x.chars().count() <= graph::LABEL_CHARS && x.ends_with('…'));
        assert!(!x.contains('\u{2028}') && !x.contains('\u{202e}'), "{x}");
        assert!(ui.get_graph_spokes().matches('M').count() == 2);
        assert!(!ui.get_graph_allow().is_empty() || !ui.get_graph_none().is_empty());
        // Nothing selected: Block is off and sends nothing.
        assert!(!ui.get_graph_can_block());
        ui.invoke_graph_block();
        assert_eq!(ui.get_reply(), "no node selected");
        // A click on a node selects it and shows its detail, nothing more.
        ui.invoke_select_node(at("9.9.9.9"));
        assert_eq!(ui.get_graph_selected(), at("9.9.9.9"));
        assert!(ui.get_graph_can_block());
        assert!(
            ui.get_graph_detail()
                .ends_with("Block acts on: address 9.9.9.9/32"),
            "{}",
            ui.get_graph_detail()
        );
        none_sent("a click on a node");
        // New rates, the same nodes: no row changes, the selection stays.
        let before: Vec<GraphNode> = ui.get_graph_nodes().iter().collect();
        other.tx_rate = 5e6;
        set(vec![flow(1, 10.0, &evil), other.clone()], vec![], 3);
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_graph_nodes().iter().collect::<Vec<_>>(), before);
        assert_eq!(ui.get_graph_selected(), at("9.9.9.9"));
        assert!(ui.get_graph_detail().contains("↑ 4.8M/s"));
        // A pointer click on Block sends the block of the node's address.
        ElementHandle::find_by_accessible_label(&ui, "Block")
            .next()
            .unwrap()
            .mock_single_click(PointerEventButton::Left);
        assert_eq!(
            sent(&client_shared),
            Request::ToggleBlock(BlockTarget::Net("9.9.9.9".parse().unwrap(), 32))
        );
        // The block exists now: the button says Unblock.
        assert_eq!(ui.get_graph_block_text(), "Block");
        {
            let mut s = shared.take();
            let snap = s.snapshot.as_mut().unwrap();
            snap.rules.rules.push(sockowl_proto::local::Rule {
                id: 1,
                action: Action::Deny,
                m: sockowl_proto::local::Match {
                    net: Some(("9.9.9.9".parse().unwrap(), 32)),
                    proto: None,
                    ports: None,
                    exe: None,
                    dir: None,
                },
                comment: "".into(),
                hits: 0,
                hits_base: 0,
                temporary: true,
                until: None,
                origin: sockowl_proto::local::Origin::Local { user: "j".into() },
            });
            s.snapshots = 4;
        }
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_graph_block_text(), "Unblock");
        assert!(ui.get_graph_can_block());
        // The rule goes again before the click: nothing is sent.
        shared.take().snapshot.as_mut().unwrap().rules.rules.clear();
        ui.invoke_graph_block();
        assert!(
            ui.get_reply().contains("changed since"),
            "{}",
            ui.get_reply()
        );
        none_sent("a block state that changed");
        // Another tab: the node goes, the graph waits.
        ui.set_current_tab(0);
        set(vec![flow(1, 10.0, &evil)], vec![], 5);
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_graph_nodes().row_count(), 5);
        // Back on the Graph tab it catches up; the selection is gone, not
        // moved, and Block sends nothing.
        ui.set_current_tab(GRAPH_TAB);
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_graph_nodes().row_count(), 3);
        assert_eq!(
            (ui.get_graph_selected(), ui.get_graph_detail()),
            (-1, "".into())
        );
        assert!(!ui.get_graph_can_block());
        ui.invoke_graph_block();
        none_sent("a node that went away");
        // The level button switches the rings; no request.
        ui.invoke_graph_level_next();
        assert_eq!(ui.get_graph_level(), "container");
        assert_eq!(
            ui.get_graph_nodes().row_data(1).unwrap().text,
            "host processes"
        );
        none_sent("level");
        ui.hide().unwrap();
    }

    /// The tray and a second start only show the window; the tray shows
    /// counts, also while the window is hidden.
    #[test]
    fn tray_and_second_start_only_show_the_window() {
        use sockowl_proto::local::{AskId, Dest, Prompt, Scope};
        let prompt = |n: u64| Prompt {
            id: AskId { boot: 7, n },
            pid: 100 + n as u32,
            comm: "curl".into(),
            exe: "/usr/bin/curl".into(),
            user: "j".into(),
            dests: vec![Dest {
                remote: "1.1.1.1".parse().unwrap(),
                port: 443,
                proto: 6,
                host: None,
                conns: Vec::new(),
            }],
            since: 0,
            selected: 0,
            scope: Scope::Program,
        };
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
        connect_asks(&ui, &view, &client);
        let (tx, sent) = mpsc::channel();
        *view.tray.borrow_mut() = Some(tx);
        {
            let mut snap = snapshot(Vec::new());
            snap.questions = vec![prompt(1), prompt(2)];
            let mut s = shared.take();
            s.phase = Phase::Connected;
            s.snapshot = Some(snap);
            s.snapshots = 1;
        }
        // Hidden: no diff, but the tray gets the count, once.
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_asks().row_count(), 0);
        let m = |questions, offline| tray::Model { questions, offline };
        assert_eq!(sent.try_recv(), Ok(m(2, false)));
        refresh(&ui, &shared, &view);
        assert!(sent.try_recv().is_err());
        let act = |a| on_tray(&ui, &shared, &view, a);
        act(tray::Action::Online(true));
        assert!(view.tray_on.get() && !ui.window().is_visible());
        let allow_waits = |why: &str| {
            assert!(ui.window().is_visible(), "{why}: shown");
            assert!(!ui.get_ask_allow_once(), "{why}: Allow waits");
        };
        // "N open questions": the window at the first question.
        act(tray::Action::Questions);
        allow_waits("questions");
        assert_eq!(ui.get_current_tab(), QUESTIONS_TAB);
        assert_eq!((ui.get_asks().row_count(), ui.get_ask_selected()), (2, 0));
        // "Open sockowl", a click on the icon, a second start: less than
        // RAISE_GAP after the last raise it is dropped.
        ui.hide().unwrap();
        act(tray::Action::Open);
        assert!(!ui.window().is_visible(), "a raise right after a raise");
        std::thread::sleep(tray::RAISE_GAP);
        act(tray::Action::Open);
        allow_waits("open");
        // Raises of a shown window, in a loop, do not keep Allow off.
        std::thread::sleep(asks::ARM_DELAY + Duration::from_millis(50));
        view.show_ask(&ui, Instant::now());
        assert!(ui.get_ask_allow_once());
        for a in [tray::Action::Open, tray::Action::Questions] {
            std::thread::sleep(tray::RAISE_GAP);
            act(a);
            assert!(ui.get_ask_allow_once(), "{a:?} of a shown window");
        }
        // The tray host goes away while the window is hidden: it shows,
        // even right after a raise.
        ui.hide().unwrap();
        act(tray::Action::Online(false));
        allow_waits("tray host gone");
        assert!(!view.tray_on.get());
        // The daemon goes away: the tray turns grey, without a count.
        shared.take().phase = Phase::NotRunning("gone".into());
        refresh(&ui, &shared, &view);
        assert_eq!(sent.try_recv(), Ok(m(0, true)));
        // Nothing of this sent a request.
        std::thread::sleep(Duration::from_millis(100));
        assert!(client_shared.take().replies.is_empty());
        // The window icon, which the tray icon is made from.
        let icon = ui.get_app_icon().to_rgba8().unwrap();
        assert_eq!((icon.width(), icon.height()), (256, 256));
        let icons = tray::Icons::from_rgba(icon.as_bytes(), 256, 256);
        assert_eq!(icons.normal.len(), tray::SIZES.len());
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
    /// The Slint royalty-free license: the AboutSlint widget in an About
    /// dialog reached from the top level menu (Help > About).
    #[test]
    fn help_menu_opens_about_with_the_slint_credit() {
        use i_slint_backend_testing::{ElementHandle, ElementRoot};
        use slint::platform::{Key, PointerEventButton, WindowEvent};
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.show().unwrap();
        let find = |name: &str| {
            ElementHandle::query_descendants(&ui.root_element())
                .match_type_name(name)
                .find_all()
        };
        assert!(find("AboutSlint").is_empty());
        let help = find("MenuBarItem");
        assert_eq!(help.len(), 1);
        help[0].mock_single_click(PointerEventButton::Left);
        assert_eq!(
            ElementHandle::find_by_accessible_label(&ui, "About sockowl-desktop").count(),
            1
        );
        // The item by keyboard: in the testing backend a pointer click
        // does not reach the menu's popup window.
        for key in [Key::DownArrow, Key::Return] {
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text: key.into() });
        }
        assert_eq!(find("AboutSlint").len(), 1);
        assert_eq!(
            ElementHandle::find_by_accessible_label(&ui, "Close").count(),
            1
        );
    }
    #[test]
    fn processes_and_interfaces_tabs() {
        use i_slint_backend_testing::ElementHandle;
        use slint::platform::PointerEventButton;
        use sockowl_proto::local::{BandwidthLimit, BlockTarget, IfaceStats, Kind, ProcDetails};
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
        connect_procs(&ui, &shared, &view, &client);
        connect_hosts(&ui, &shared, &view, &client);
        let none_sent = |why: &str| {
            std::thread::sleep(Duration::from_millis(100));
            assert!(client_shared.take().replies.is_empty(), "{why}");
        };
        let with_exe = |port: u16, rate: f64, comm: &str, exe: &str| {
            let mut f = flow(port, rate, comm);
            f.owner.as_mut().unwrap().details = Some(ProcDetails {
                name: comm.into(),
                exe: exe.into(),
                user: "j".into(),
                unit: "".into(),
                cgroup: "".into(),
            });
            f
        };
        let evil = "\u{202e}evil";
        {
            let mut s = shared.take();
            s.phase = Phase::Connected;
            let mut snap = snapshot(vec![
                with_exe(1, 1.0, evil, "/usr/bin/cu\u{200b}rl"),
                with_exe(2, 9.0, "wget", "/usr/bin/wget"),
            ]);
            // The exact paths sockowld sends with the flows.
            snap.exe_paths = snap
                .collector
                .flows
                .iter()
                .filter_map(|f| {
                    let o = f.owner.as_ref()?;
                    Some((o.pid, o.details.as_ref()?.exe.clone()))
                })
                .collect();
            snap.names = Names(BTreeMap::from([(2, ("eth0".into(), Kind::Physical))]));
            snap.collector.ifaces = BTreeMap::from([(
                2,
                IfaceStats {
                    tx_rate: 10.0,
                    rx_rate: 0.0,
                    tx_total: 1,
                    rx_total: 1,
                    history: vec![5, 10],
                },
            )]);
            s.snapshot = Some(snap);
            s.snapshots = 1;
        }
        ui.show().unwrap();
        // Not the current tab: no rows built.
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_proc_lines().row_count(), 0);
        assert_eq!(ui.get_iface_lines().row_count(), 0);
        // The tab opens: it catches up.
        ui.set_current_tab(PROCS_TAB);
        refresh(&ui, &shared, &view);
        let lines: Vec<ProcLine> = ui.get_proc_lines().iter().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].exe, "/usr/bin/wget");
        assert_eq!(lines[1].exe, "/usr/bin/cu?rl");
        assert!(!lines[1].process.contains('\u{202e}'));
        // Nothing selected: the buttons are off and send nothing.
        assert!(!ui.get_proc_can_block() && ui.get_proc_selected() == -1);
        ui.invoke_proc_block();
        assert_eq!(ui.get_reply(), "no process selected");
        // A click on a row selects it, and sends nothing.
        ui.invoke_select_proc(1);
        assert!(ui.get_proc_can_block() && ui.get_proc_can_quic() && ui.get_proc_can_limit());
        assert!(ui.get_proc_detail().starts_with("exe /usr/bin/cu?rl\n"));
        assert_eq!(ui.get_proc_limit_text(), "Limit to 1 MB/s");
        none_sent("a click on a row");
        // The pointer over the list holds it: a new order waits.
        ui.invoke_procs_hover(true);
        {
            let mut s = shared.take();
            s.snapshot.as_mut().unwrap().collector.flows[0].tx_rate = 50.0;
            s.snapshots = 2;
        }
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_proc_lines().iter().collect::<Vec<_>>(), lines);
        assert_eq!(ui.get_proc_selected(), 1);
        // The pointer leaves: the rows move, the selection follows its process.
        ui.invoke_procs_hover(false);
        assert_eq!(
            ui.get_proc_lines().row_data(0).unwrap().exe,
            "/usr/bin/cu?rl"
        );
        assert_eq!(ui.get_proc_selected(), 0);
        // Pointer clicks send the exact path of the exe, never its shown() form.
        let raw = "/usr/bin/cu\u{200b}rl";
        let click = |label: &str| {
            ElementHandle::find_by_accessible_label(&ui, label)
                .next()
                .unwrap()
                .mock_single_click(PointerEventButton::Left);
        };
        click("Block program");
        assert_eq!(
            sent(&client_shared),
            Request::ToggleBlock(BlockTarget::Exe(raw.into()))
        );
        click("Block QUIC");
        assert_eq!(
            sent(&client_shared),
            Request::ToggleBlock(BlockTarget::Quic(raw.into()))
        );
        click("Limit to 1 MB/s");
        assert_eq!(
            sent(&client_shared),
            Request::SetLimit {
                exe: raw.into(),
                up_mb: Some(1.0),
                down_mb: Some(1.0)
            }
        );
        // The limit comes: the button names the next step.
        {
            let mut s = shared.take();
            s.snapshot.as_mut().unwrap().rules.limits = vec![BandwidthLimit {
                id: 1,
                exe: "/usr/bin/cu\u{200b}rl".into(),
                up_mb: Some(1.0),
                down_mb: Some(1.0),
                comment: "".into(),
            }];
            s.snapshots = 3;
        }
        refresh(&ui, &shared, &view);
        // The limit names the exact path: the window knows it is this
        // program's.
        assert_eq!(ui.get_proc_limit_text(), "Limit to 5 MB/s");
        assert!(ui.get_proc_lines().row_data(0).unwrap().limited);
        // Without the exact path the window cannot name the program: the
        // button is off and sends nothing. The cell still shows the limit.
        let paths = std::mem::take(&mut shared.take().snapshot.as_mut().unwrap().exe_paths);
        shared.take().snapshots = 31;
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_proc_limit_text(), "Limit: unknown");
        assert!(!ui.get_proc_can_limit() && !ui.get_proc_can_block());
        assert!(ui.get_proc_lines().row_data(0).unwrap().limited);
        ui.invoke_proc_limit();
        assert!(
            ui.get_reply().contains("no exact path"),
            "{}",
            ui.get_reply()
        );
        none_sent("a program without an exact path");
        shared.take().snapshot.as_mut().unwrap().exe_paths = paths;
        // It goes again: the first step again.
        shared
            .take()
            .snapshot
            .as_mut()
            .unwrap()
            .rules
            .limits
            .clear();
        shared.take().snapshots = 4;
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_proc_limit_text(), "Limit to 1 MB/s");
        // It comes back before the click: nothing is sent.
        shared.take().snapshot.as_mut().unwrap().rules.limits = vec![BandwidthLimit {
            id: 2,
            exe: "/usr/bin/cu\u{200b}rl".into(),
            up_mb: Some(1.0),
            down_mb: Some(1.0),
            comment: "".into(),
        }];
        ui.invoke_proc_limit();
        assert!(
            ui.get_reply().contains("changed since"),
            "{}",
            ui.get_reply()
        );
        none_sent("a limit that changed");
        // Keys and accessibility actions send nothing.
        for k in [" ", "\n"] {
            ui.window()
                .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: k.into() });
        }
        for label in ["Block program", "Block QUIC", "Limit to 1 MB/s"] {
            for e in ElementHandle::find_by_accessible_label(&ui, label) {
                e.invoke_accessible_default_action();
            }
        }
        none_sent("keys and accessibility actions");
        // The selected process goes: no selection, the buttons are off.
        {
            let mut s = shared.take();
            s.snapshot.as_mut().unwrap().collector.flows.remove(0);
            s.snapshots = 5;
        }
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_proc_selected(), -1);
        assert!(!ui.get_proc_can_block() && !ui.get_proc_can_quic() && !ui.get_proc_can_limit());
        ui.invoke_proc_quic();
        assert_eq!(ui.get_reply(), "no process selected");
        none_sent("a process that went");
        // The Interfaces tab: rows, selection, history; no request.
        ui.set_current_tab(IFACES_TAB);
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_iface_lines().row_data(0).unwrap().name, "eth0");
        ui.invoke_select_iface(0);
        assert!(
            ui.get_iface_detail()
                .starts_with("eth0   physical   index 2")
        );
        assert_eq!(ui.get_iface_history().matches('M').count(), 2);
        none_sent("the Interfaces tab");
        ui.hide().unwrap();
    }

    /// The keys of `screenshots.sh`: the first Tab reaches the Chart check
    /// box (Space turns the chart off), two more reach the tab bar, then
    /// Right and Return select each next tab.
    #[test]
    fn keyboard_walk_of_the_screenshot_script() {
        use slint::platform::{Key, WindowEvent};
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.show().unwrap();
        let key = |k: slint::SharedString| {
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: k.clone() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text: k });
        };
        key(Key::Tab.into());
        assert!(ui.get_show_chart());
        key(" ".into());
        assert!(!ui.get_show_chart());
        key(Key::Tab.into());
        key(Key::Tab.into());
        assert_eq!(ui.get_current_tab(), 0);
        for want in 1..11 {
            key(Key::RightArrow.into());
            key(Key::Return.into());
            assert_eq!(ui.get_current_tab(), want);
        }
    }

    /// The Hosts tab: rows only while open, the held list, Block of a
    /// typed pattern (its `shown()` form, only when sockowld would add
    /// it), Remove of the selected entry checked at the click, Reload.
    #[test]
    fn profiles_and_suggestions() {
        use sockowl_proto::local::{
            Dir, LogEventV1, LogKind, Match, Origin, Place, Rule, RuleSource,
        };
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        let dir = std::env::temp_dir().join(format!("sockowl-desktop-u12-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("profiles")).unwrap();
        for f in ["home.toml", "work.toml", "Bad.toml"] {
            std::fs::write(dir.join("profiles").join(f), "").unwrap();
        }
        let line = |exe: &str, port: u16| {
            format!(
                r#"{{"time":"2026-11-25T10:00:00Z","event":"new","dir":"out","proto":"tcp","remote":"1.1.1.1","port":{port},"host":"","pid":1,"comm":"x","exe":"{exe}"}}"#
            ) + "\n"
        };
        let log = dir.join("connections.log");
        std::fs::write(
            &log,
            line("/usr/bin/curl", 443) + &line("/usr/bin/curl", 80) + &line("/usr/bin/git", 22),
        )
        .unwrap();
        let mut view = View::new(&ui);
        view.log_path = log.clone();
        let view = Rc::new(view);
        let shared = Shared::new();
        let client_shared = Shared::new();
        let client = Rc::new(Client::start(
            Config::new("/nonexistent/sockowl.sock".into()),
            client_shared.clone(),
            || {},
        ));
        connect_rules(&ui, &shared, &view, &client);
        connect_profiles(&ui, &shared, &view, &client);
        let none_sent = |why: &str| {
            std::thread::sleep(Duration::from_millis(100));
            assert!(client_shared.take().replies.is_empty(), "{why}");
        };
        let wait = || std::thread::sleep(asks::ARM_DELAY + Duration::from_millis(50));
        let profiles_dir = dir.join("profiles").to_str().unwrap().to_string();
        let set = |n: u64, pdir: &str, rules: Vec<Rule>| {
            let mut s = shared.take();
            s.phase = Phase::Connected;
            let mut snap = snapshot(Vec::new());
            snap.rules.profiles_dir = pdir.into();
            snap.rules.profile = "work".into();
            snap.rules.exe_ids = rules
                .iter()
                .filter_map(|r| r.m.exe.clone())
                .enumerate()
                .map(|(i, e)| (e, i as u32 + 1))
                .collect();
            snap.rules.rules = rules;
            s.snapshot = Some(snap);
            s.snapshots = n;
        };
        // Nothing from sockowld yet: no list.
        assert!(!ui.invoke_open_profiles());
        assert!(!ui.invoke_open_learn());
        set(1, &profiles_dir, Vec::new());
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_profile_active(), "work");

        // The profile picker: the active profile is picked, Load waits.
        assert!(ui.invoke_open_profiles());
        let names: Vec<String> = ui
            .get_profile_names()
            .iter()
            .map(|n| n.to_string())
            .collect();
        assert_eq!(names, ["default", "home", "work"]);
        assert_eq!(ui.get_profile_selected(), 2);
        assert_eq!(
            ui.get_profile_load_text(),
            "Load profile work again: unsaved rule changes are lost"
        );
        assert!(!ui.get_profile_can_load());
        assert!(!ui.invoke_load_profile());
        assert!(
            ui.get_reply().starts_with("Load works 1 s after"),
            "{}",
            ui.get_reply()
        );
        none_sent("Load during the delay");
        // A new pick waits again and names what Load loads.
        wait();
        ui.invoke_select_profile(1);
        assert_eq!(ui.get_profile_load_text(), "Load profile home");
        assert!(!ui.invoke_load_profile());
        none_sent("Load after a new pick");
        wait();
        assert!(ui.invoke_load_profile());
        assert_eq!(sent(&client_shared), Request::LoadProfile("home".into()));
        // Sent once: the list closed.
        assert!(!ui.invoke_load_profile());
        assert_eq!(ui.get_reply(), "the profile list is closed");
        // The newest snapshot names another directory: nothing sent.
        assert!(ui.invoke_open_profiles());
        wait();
        set(2, "/elsewhere/profiles", Vec::new());
        assert!(!ui.invoke_load_profile());
        assert!(
            ui.get_reply().contains("profiles directory changed"),
            "{}",
            ui.get_reply()
        );
        none_sent("another directory");
        ui.invoke_close_profiles();
        assert!(!ui.get_profile_can_load());
        set(3, &profiles_dir, Vec::new());
        // A hidden window sends nothing, and Load waits again after it shows.
        assert!(ui.invoke_open_profiles());
        wait();
        ui.hide().unwrap();
        assert!(!ui.invoke_load_profile());
        assert_eq!(ui.get_reply(), "the window is hidden: nothing sent");
        ui.show().unwrap();
        assert!(!ui.invoke_load_profile());
        none_sent("hidden, then shown again");
        ui.invoke_close_profiles();

        // The suggestions: all picked, Add waits.
        assert!(ui.invoke_open_learn());
        let rows = ui.get_learn_rows();
        assert_eq!(rows.row_count(), 3);
        let r0 = rows.row_data(0).unwrap();
        assert!(r0.picked);
        assert_eq!(
            r0.rule,
            "allow out tcp port 80 to any address: exe /usr/bin/curl"
        );
        assert_eq!(r0.dests, "1 dest: 1.1.1.1");
        assert_eq!(ui.get_learn_add_text(), "Add 3 allow rules at the end");
        assert_eq!(
            ui.get_learn_summary(),
            "3 of 3 picked, from the connection log file"
        );
        assert!(!ui.get_learn_can_add());
        assert!(!ui.invoke_learn_add());
        none_sent("Add during the delay");
        // A click on a row shows it in full and picks nothing.
        ui.invoke_show_learn(2);
        assert_eq!(ui.get_learn_selected(), 2);
        assert_eq!(
            ui.get_learn_detail(),
            "allow out tcp port 22 to any address: exe /usr/bin/git (learned: 1 destination, e.g. 1.1.1.1)"
        );
        assert!(ui.get_learn_rows().row_data(2).unwrap().picked);
        assert_eq!(ui.get_learn_add_text(), "Add 3 allow rules at the end");
        // A click on the box unpicks a row; Add waits again.
        wait();
        ui.invoke_toggle_learn(0);
        assert!(!ui.get_learn_rows().row_data(0).unwrap().picked);
        assert!(ui.get_learn_detail().starts_with(
            "allow out tcp port 80 to any address: exe /usr/bin/curl (learned: 1 destination"
        ));
        assert_eq!(ui.get_learn_add_text(), "Add 2 allow rules at the end");
        assert!(!ui.invoke_learn_add());
        none_sent("Add after a change");
        wait();
        assert!(ui.invoke_learn_add());
        let Request::AddRules {
            action,
            rules,
            place,
            source,
            ..
        } = sent(&client_shared)
        else {
            panic!("not AddRules")
        };
        assert_eq!(
            (action, place, source),
            (Action::Allow, Place::Bottom, RuleSource::Learn)
        );
        let got: Vec<String> = rules
            .iter()
            .map(|(m, _)| sockowl_client::rules::match_label(m))
            .collect();
        assert_eq!(
            got,
            [
                "out exe /usr/bin/curl tcp port 443",
                "out exe /usr/bin/git tcp port 22"
            ]
        );
        // A rule added since covers a picked row: nothing sent.
        assert!(ui.invoke_open_learn());
        wait();
        let curl = Rule {
            id: 1,
            action: Action::Allow,
            m: Match {
                net: None,
                proto: None,
                ports: Some((443, 443)),
                exe: Some("/usr/bin/curl".into()),
                dir: None,
            },
            comment: "".into(),
            hits: 0,
            hits_base: 0,
            temporary: false,
            until: None,
            origin: Origin::File,
        };
        set(4, &profiles_dir, vec![curl.clone()]);
        assert!(!ui.invoke_learn_add());
        assert!(
            ui.get_reply().starts_with("the rules changed"),
            "{}",
            ui.get_reply()
        );
        none_sent("rules changed");
        ui.invoke_close_learn();
        // Opened again against these rules: curl port 443 is no suggestion.
        assert!(ui.invoke_open_learn());
        assert_eq!(ui.get_learn_rows().row_count(), 2);
        ui.invoke_toggle_learn_all();
        assert_eq!(ui.get_learn_add_text(), "Add allow rules");
        ui.invoke_toggle_learn_all();
        assert_eq!(ui.get_learn_add_text(), "Add 2 allow rules at the end");
        ui.invoke_close_learn();
        // Without the file: the events sockowld sent, with their shown() text.
        std::fs::remove_file(&log).unwrap();
        assert!(!ui.invoke_open_learn());
        assert!(
            ui.get_reply().starts_with("connection log: "),
            "{}",
            ui.get_reply()
        );
        shared.take().log.extend([LogEventV1 {
            time: 0,
            kind: LogKind::Opened,
            dir: Some(Dir::Out),
            proto: 6,
            remote: "9.9.9.9".parse().unwrap(),
            port: 853,
            host: "dns\u{202e}.example".into(),
            pid: 1,
            comm: "x".into(),
            exe: "/usr/bin/res\u{200b}olved".into(),
            ppid: 0,
            parent: "".into(),
            up: 0,
            down: 0,
        }]);
        assert!(ui.invoke_open_learn());
        let r = ui.get_learn_rows().row_data(0).unwrap();
        assert_eq!(
            r.rule,
            "allow out tcp port 853 to any address: exe /usr/bin/res?olved"
        );
        assert_eq!(r.dests, "1 dest: dns?.example");
        assert!(
            ui.get_learn_summary()
                .contains("the 1 new connections sockowld sent")
        );
        ui.invoke_close_learn();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hosts_tab() {
        use i_slint_backend_testing::ElementHandle;
        use slint::platform::PointerEventButton;
        use sockowl_proto::local::{Blocklist, HostBlock};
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
        connect_hosts(&ui, &shared, &view, &client);
        let none_sent = |why: &str| {
            std::thread::sleep(Duration::from_millis(100));
            assert!(client_shared.take().replies.is_empty(), "{why}");
        };
        let host = |id: u32, p: &str| HostBlock {
            id,
            pattern: p.into(),
            comment: "".into(),
            addrs: Vec::new(),
            hits: 0,
        };
        let set = |hosts: Vec<HostBlock>, n: u64| {
            let mut s = shared.take();
            s.phase = Phase::Connected;
            let mut snap = s.snapshot.take().unwrap_or_else(|| snapshot(Vec::new()));
            snap.rules.hosts = hosts;
            snap.rules.blocklists = vec![Blocklist {
                id: 9,
                path: "/l\u{202e}txt".into(),
                comment: "".into(),
                url: "".into(),
                count: 3,
                skipped: 0,
                error: "".into(),
                addrs: 0,
                hits: 0,
            }];
            s.snapshot = Some(snap);
            s.snapshots = n;
        };
        set(
            vec![host(1, "*.example.com"), host(2, "ads.example.net")],
            1,
        );
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_host_lines().row_count(), 0, "not the current tab");
        ui.set_current_tab(HOSTS_TAB);
        refresh(&ui, &shared, &view);
        let lines = ui.get_host_lines();
        assert_eq!(lines.row_count(), 3);
        assert_eq!(lines.row_data(2).unwrap().name, "/l?txt");
        let click = |label: &str| {
            ElementHandle::find_by_accessible_label(&ui, label)
                .next()
                .unwrap()
                .mock_single_click(PointerEventButton::Left);
        };
        // Nothing selected, nothing typed: Remove and Block are off.
        assert!(!ui.get_host_can_remove() && !ui.get_host_can_block());
        click("Remove");
        click("Block host");
        none_sent("buttons off");
        // A row click selects and sends nothing; Remove names its id.
        ui.invoke_select_host(1);
        none_sent("a click on a row");
        assert!(ui.get_host_can_remove());
        assert!(
            ui.get_host_detail()
                .contains("Remove acts on: host block ads.example.net")
        );
        click("Remove");
        assert_eq!(sent(&client_shared), Request::RemoveHost(2));
        // The held list: a new snapshot changes no row under the pointer.
        ui.invoke_hosts_hover(true);
        set(
            vec![host(1, "*.example.com"), host(3, "new.example.org")],
            2,
        );
        refresh(&ui, &shared, &view);
        assert_eq!(
            ui.get_host_lines().row_data(1).unwrap().name,
            "ads.example.net"
        );
        // Held, the click is checked against the newest snapshot: id 2 is
        // gone there, so nothing is sent.
        click("Remove");
        none_sent("a removed entry");
        assert!(ui.get_reply().contains("changed since it was shown"));
        ui.invoke_hosts_hover(false);
        refresh(&ui, &shared, &view);
        assert_eq!(
            ui.get_host_lines().row_data(1).unwrap().name,
            "new.example.org"
        );
        assert_eq!(ui.get_host_selected(), -1, "the selection never moves");
        assert!(!ui.get_host_can_remove());
        // Block: the typed text goes as its shown() form, only when valid
        // and new.
        ui.set_host_input("*.EXAMPLE.com".into());
        ui.invoke_host_input_changed();
        assert!(!ui.get_host_can_block(), "already blocked");
        click("Block host");
        none_sent("already blocked");
        ui.set_host_input("ads.exa\u{200b}mple.com".into());
        ui.invoke_host_input_changed();
        assert!(!ui.get_host_can_block());
        assert!(ui.get_host_block_detail().contains("ads.exa?mple.com"));
        ui.set_host_input(" Ads.Example.NET ".into());
        ui.invoke_host_input_changed();
        assert!(ui.get_host_can_block());
        assert_eq!(ui.get_host_block_detail(), "Block acts on: ads.example.net");
        click("Block host");
        assert_eq!(
            sent(&client_shared),
            Request::BlockHost {
                pattern: " Ads.Example.NET ".into(),
                comment: "".into()
            }
        );
        click("Reload block lists");
        assert_eq!(sent(&client_shared), Request::ReloadBlocklists);
        // Two host blocks with one id: a click on the second selects the
        // second; sockowld would remove the first, so Remove is off.
        set(vec![host(5, "x.com"), host(5, "y.com")], 3);
        refresh(&ui, &shared, &view);
        ui.invoke_select_host(1);
        assert_eq!(ui.get_host_selected(), 1);
        assert!(ui.get_host_detail().starts_with("host block y.com"));
        assert_eq!(ui.get_host_remove_text(), "Remove: unknown");
        assert!(!ui.get_host_can_remove());
        click("Remove: unknown");
        none_sent("a shadowed entry");
        ui.hide().unwrap();
    }

    /// The Devices tab: rows only while open, its filter, the held list,
    /// Wake and Check ports with the MAC of the selected row (checked
    /// against the newest snapshot), Scan; no key sends a request.
    #[test]
    fn devices_tab() {
        use i_slint_backend_testing::ElementHandle;
        use slint::platform::PointerEventButton;
        use sockowl_proto::local::Device;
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
        connect_devices(&ui, &shared, &view, &client);
        let none_sent = |why: &str| {
            std::thread::sleep(Duration::from_millis(100));
            assert!(client_shared.take().replies.is_empty(), "{why}");
        };
        let now = rules::unix_now();
        let dev = |last: u8, name: &str| Device {
            mac: [0x02, 0, 0, 0, 0, last],
            ip: std::net::Ipv4Addr::new(192, 0, 2, last),
            iface: "eth0".into(),
            vendor: "Maker".into(),
            name: name.into(),
            first_seen: 1_764_000_000,
            last_seen: now,
            this_host: false,
            gateway: last == 1,
            ipv6: Vec::new(),
            open_ports: Vec::new(),
            ports_checked: 0,
            other_ips: Vec::new(),
        };
        let set = |devices: Vec<Device>, n: u64| {
            let mut s = shared.take();
            s.phase = Phase::Connected;
            let mut snap = s.snapshot.take().unwrap_or_else(|| snapshot(Vec::new()));
            snap.devices = devices;
            s.snapshot = Some(snap);
            s.snapshots = n;
        };
        let mut no_v4 = dev(3, "tv\u{202e}txt");
        no_v4.ip = std::net::Ipv4Addr::UNSPECIFIED;
        no_v4.ipv6 = vec!["2001:db8::3".parse().unwrap()];
        set(vec![dev(1, "router"), dev(2, "nas"), no_v4.clone()], 1);
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_device_lines().row_count(), 0, "not the current tab");
        ui.set_current_tab(DEVICES_TAB);
        refresh(&ui, &shared, &view);
        let lines = ui.get_device_lines();
        assert_eq!(lines.row_count(), 3);
        assert_eq!(lines.row_data(0).unwrap().role, "router");
        assert_eq!(lines.row_data(2).unwrap().name, "tv?txt");
        assert_eq!(lines.row_data(2).unwrap().ip, "2001:db8::3");
        let click = |label: &str| {
            ElementHandle::find_by_accessible_label(&ui, label)
                .next()
                .unwrap()
                .mock_single_click(PointerEventButton::Left);
        };
        // Nothing selected: Wake and Check ports are off.
        assert!(!ui.get_device_can_wake() && !ui.get_device_can_ports());
        click("Wake");
        click("Check ports");
        none_sent("buttons off");
        // A row click selects and sends nothing; the button names the MAC.
        ui.invoke_select_device(1);
        none_sent("a click on a row");
        assert_eq!(ui.get_device_wake_text(), "Wake 02:00:00:00:00:02");
        assert!(ui.get_device_detail().contains(
            "Wake acts on: a Wake-on-LAN packet for 02:00:00:00:00:02 to the broadcast address of eth0"
        ));
        click("Wake 02:00:00:00:00:02");
        assert_eq!(
            sent(&client_shared),
            Request::WakeDevice([2, 0, 0, 0, 0, 2])
        );
        click("Check ports");
        assert_eq!(
            sent(&client_shared),
            Request::CheckPorts([2, 0, 0, 0, 0, 2])
        );
        // Keys and accessibility actions send nothing.
        for k in [" ", "\n"] {
            ui.window()
                .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: k.into() });
        }
        for label in ["Wake 02:00:00:00:00:02", "Check ports", "Scan now"] {
            for e in ElementHandle::find_by_accessible_label(&ui, label) {
                e.invoke_accessible_default_action();
            }
        }
        none_sent("keys and accessibility actions");
        // No IPv4 address: Wake works, Check ports is off.
        ui.invoke_select_device(2);
        assert!(ui.get_device_can_wake() && !ui.get_device_can_ports());
        click("Check ports");
        none_sent("no IPv4 address");
        // The held list: a new snapshot changes no row under the pointer;
        // the click is checked against the newest snapshot, where the
        // device has a new address.
        ui.invoke_select_device(1);
        ui.invoke_devices_hover(true);
        let mut moved = dev(2, "nas");
        moved.ip = std::net::Ipv4Addr::new(192, 0, 2, 99);
        set(vec![dev(1, "router"), moved, no_v4.clone()], 2);
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_device_lines().row_data(1).unwrap().ip, "192.0.2.2");
        click("Wake 02:00:00:00:00:02");
        none_sent("a device that changed");
        assert!(
            ui.get_reply().contains("changed since it was shown"),
            "{}",
            ui.get_reply()
        );
        ui.invoke_devices_hover(false);
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_device_lines().row_data(1).unwrap().ip, "192.0.2.99");
        assert_eq!(ui.get_device_selected(), -1, "the selection never moves");
        assert!(!ui.get_device_can_wake());
        assert_eq!(ui.get_device_wake_text(), "Wake");
        // The filter is the tab's own; the selection stays on its device.
        ui.invoke_select_device(0);
        ui.set_device_filter("ROUTER".into());
        ui.invoke_device_options_changed();
        assert_eq!(ui.get_device_lines().row_count(), 1);
        assert_eq!(ui.get_device_selected(), 0);
        assert_eq!(ui.get_filter(), "", "not the Connections filter");
        ui.set_device_filter("".into());
        ui.invoke_device_options_changed();
        click("Scan now");
        assert_eq!(sent(&client_shared), Request::ScanDevices);
        // Two rows with one MAC: a click on the second selects it; the
        // daemon keeps one device per MAC, so nothing is sent.
        let mut twin = dev(1, "twin");
        twin.ip = std::net::Ipv4Addr::new(198, 51, 100, 1);
        set(vec![dev(1, "router"), twin], 3);
        refresh(&ui, &shared, &view);
        ui.invoke_select_device(1);
        assert_eq!(ui.get_device_selected(), 1);
        assert_eq!(ui.get_device_lines().row_data(1).unwrap().name, "twin");
        assert_eq!(ui.get_device_wake_text(), "Wake: unknown");
        assert!(!ui.get_device_can_wake() && !ui.get_device_can_ports());
        click("Wake: unknown");
        none_sent("two rows with one MAC");
        ui.hide().unwrap();
    }

    /// The Capture tab: rows only while open, newest first, the held list
    /// and a selection that stays on its packet, the display filter, the
    /// stream, Clear; Stop only for the shown capture; the "Capture
    /// packets" buttons checked against the newest snapshot. No key and no
    /// accessibility action sends a request. Save is tested in
    /// `sockowl-client` (it writes into the home directory).
    #[test]
    fn capture_tab() {
        use i_slint_backend_testing::ElementHandle;
        use slint::platform::PointerEventButton;
        use sockowl_proto::local::{Bytes, CaptureInfo, IfaceStats, Kind, RawPacket, Target};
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
        connect_procs(&ui, &shared, &view, &client);
        connect_capture(&ui, &shared, &view, &client);
        let none_sent = |why: &str| {
            std::thread::sleep(Duration::from_millis(100));
            assert!(client_shared.take().replies.is_empty(), "{why}");
        };
        // Ethernet + IPv4 + TCP SYN 10.0.0.2:40000 -> 1.1.1.1:443.
        let syn = || {
            let mut b = vec![0u8; 54];
            b[0..6].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
            b[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
            b[12..14].copy_from_slice(&[0x08, 0x00]);
            b[14] = 0x45;
            b[16..18].copy_from_slice(&40u16.to_be_bytes());
            b[23] = 6;
            b[26..30].copy_from_slice(&[10, 0, 0, 2]);
            b[30..34].copy_from_slice(&[1, 1, 1, 1]);
            b[34..36].copy_from_slice(&40000u16.to_be_bytes());
            b[36..38].copy_from_slice(&443u16.to_be_bytes());
            b[46] = 0x50;
            b[47] = 0x02;
            RawPacket {
                time: std::time::UNIX_EPOCH,
                ifindex: 2,
                egress: true,
                orig_len: 54,
                data: Bytes(b),
            }
        };
        let info = |id: u64| CaptureInfo {
            id,
            target: Target::Interface {
                index: 2,
                name: "eth0".into(),
            },
            running: true,
            dropped: 0,
        };
        // A flow of pid 40001 whose details name this exe.
        let curl = |comm: &str, exe: &str| {
            let mut f = flow(40001, 1.0, comm);
            f.owner.as_mut().unwrap().details = Some(sockowl_proto::local::ProcDetails {
                name: "curl".into(),
                exe: exe.into(),
                user: "j".into(),
                unit: "".into(),
                cgroup: "".into(),
            });
            f
        };
        let set = |flows: Vec<Flow>, capture: Option<CaptureInfo>, n: u64| {
            let mut s = shared.take();
            s.phase = Phase::Connected;
            let mut snap = snapshot(flows);
            snap.names = Names(BTreeMap::from([(2, ("eth0".into(), Kind::Physical))]));
            snap.collector.ifaces = BTreeMap::from([(
                2,
                IfaceStats {
                    tx_rate: 0.0,
                    rx_rate: 0.0,
                    tx_total: 0,
                    rx_total: 0,
                    history: Vec::new(),
                },
            )]);
            snap.capture = capture;
            // The exact path of each pid, as sockowld sends it.
            snap.exe_paths = snap
                .collector
                .flows
                .iter()
                .filter_map(|f| {
                    let o = f.owner.as_ref()?;
                    Some((o.pid, o.details.as_ref()?.exe.clone()))
                })
                .collect();
            s.snapshot = Some(snap);
            s.snapshots = n;
        };
        set(vec![curl("curl", "/usr/bin/curl")], Some(info(1)), 1);
        shared.take().packets.extend((0..3).map(|_| syn()));
        ui.show().unwrap();
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_packet_lines().row_count(), 0, "not the current tab");
        ui.set_current_tab(CAPTURE_TAB);
        refresh(&ui, &shared, &view);
        let lines = ui.get_packet_lines();
        assert_eq!(lines.row_count(), 3);
        let top = lines.row_data(0).unwrap();
        assert_eq!(
            (
                top.no.as_str(),
                top.proto.as_str(),
                top.src.as_str(),
                top.iface.as_str()
            ),
            ("3", "TCP", "10.0.0.2:40000", "eth0")
        );
        assert!(
            ui.get_capture_header()
                .starts_with("capturing interface eth0")
        );
        assert!(ui.get_capture_running());
        let click = |label: &str| {
            ElementHandle::find_by_accessible_label(&ui, label)
                .next()
                .unwrap()
                .mock_single_click(PointerEventButton::Left);
        };
        // A row click selects and sends nothing; the detail shows the
        // packet.
        click("Follow TCP stream");
        assert!(!ui.get_stream_open(), "off without a selection");
        ui.invoke_select_packet(1);
        none_sent("a click on a row");
        assert_eq!(ui.get_packet_selected(), 1);
        assert!(
            ui.get_packet_detail().contains("TCP     40000 → 443"),
            "{}",
            ui.get_packet_detail()
        );
        assert!(ui.get_packet_bytes().starts_with("0000  aa bb cc dd ee ff"));
        assert!(ui.get_packet_tcp());
        // A selected packet holds the list: new packets wait.
        shared.take().packets.extend([syn()]);
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_packet_lines().row_count(), 3);
        assert_eq!(ui.get_capture_pending(), "1 new packets, click to show");
        ui.invoke_show_new_packets();
        assert_eq!(ui.get_packet_lines().row_count(), 4);
        assert_eq!(ui.get_packet_selected(), 2, "the same packet");
        assert_eq!(ui.get_capture_pending(), "");
        // The stream of the selected packet, and Close.
        click("Follow TCP stream");
        assert!(ui.get_stream_open());
        assert!(
            ui.get_stream_title()
                .starts_with("TCP stream 10.0.0.2:40000 (client")
        );
        click("Close stream");
        assert!(!ui.get_stream_open());
        // The display filter; a bad one keeps the last and says why.
        ui.set_capture_filter("dns".into());
        ui.invoke_capture_filter_changed();
        assert_eq!(ui.get_packet_lines().row_count(), 0);
        assert_eq!(ui.get_packet_selected(), -1);
        ui.set_capture_filter("port".into());
        ui.invoke_capture_filter_changed();
        assert!(
            ui.get_capture_filter_error()
                .contains("the list keeps the filter [dns]")
        );
        ui.set_capture_filter("tls".into());
        ui.invoke_capture_filter_changed();
        assert_eq!(ui.get_packet_lines().row_count(), 4);
        assert_eq!(ui.get_capture_filter_error(), "");
        // Keys and accessibility actions send nothing.
        for k in [" ", "\n"] {
            ui.window()
                .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: k.into() });
        }
        for label in ["Stop capture", "Save .pcap", "Clear", "Follow TCP stream"] {
            for e in ElementHandle::find_by_accessible_label(&ui, label) {
                e.invoke_accessible_default_action();
            }
        }
        none_sent("keys and accessibility actions");
        assert_eq!(
            ui.get_packet_lines().row_count(),
            4,
            "Clear needs a pointer click"
        );
        // Stop: the shown capture only.
        click("Stop capture");
        assert_eq!(sent(&client_shared), Request::StopCapture { id: 1 });
        set(vec![curl("curl", "/usr/bin/curl")], Some(info(2)), 2);
        click("Stop capture");
        none_sent("another client's capture");
        assert!(
            ui.get_reply().contains("another capture started"),
            "{}",
            ui.get_reply()
        );
        // Clear empties the window, not the daemon's capture.
        refresh(&ui, &shared, &view);
        click("Clear");
        none_sent("Clear");
        assert_eq!(ui.get_packet_lines().row_count(), 0);
        assert!(shared.take().packets.items.is_empty());
        // A capture another client started after the last refresh: the
        // window did not show it, so "Capture packets" sends nothing.
        set(vec![curl("curl", "/usr/bin/curl")], Some(info(3)), 3);
        ui.invoke_select(0);
        ui.invoke_capture_conn();
        none_sent("a capture the window did not show");
        assert!(
            ui.get_reply().contains("another capture started"),
            "{}",
            ui.get_reply()
        );
        set(vec![curl("curl", "/usr/bin/curl")], Some(info(2)), 2);
        // "Capture packets" of a connection, a process, an interface.
        ui.invoke_select(0);
        ui.invoke_capture_conn();
        // Each start names the running capture of the newest snapshot.
        let Request::StartCapture {
            target: Target::Connection { label, .. },
            replace: Some(2),
        } = sent(&client_shared)
        else {
            panic!()
        };
        assert_eq!(label.shown(), "tcp 10.0.0.2:40001 → 1.1.1.1:443 on eth0");
        ui.set_current_tab(PROCS_TAB);
        refresh(&ui, &shared, &view);
        ui.invoke_select_proc(0);
        ui.invoke_capture_proc();
        assert_eq!(
            sent(&client_shared),
            Request::StartCapture {
                target: Target::Process {
                    pid: 40001,
                    comm: "curl".into(),
                    exe: "/usr/bin/curl".into(),
                },
                replace: Some(2),
            }
        );
        // A flow of a thread with another name: the same program.
        set(
            vec![curl("curl", "/usr/bin/curl"), {
                let mut f = curl("worker", "/usr/bin/curl");
                f.key.local_port = 40002;
                f
            }],
            Some(info(2)),
            2,
        );
        ui.invoke_capture_proc();
        assert!(matches!(
            sent(&client_shared),
            Request::StartCapture {
                target: Target::Process { pid: 40001, .. },
                ..
            }
        ));
        // The pid now belongs to another program in the newest snapshot.
        set(vec![curl("curl", "/usr/bin/other")], Some(info(2)), 2);
        ui.invoke_capture_proc();
        none_sent("a reused pid");
        assert!(
            ui.get_reply().contains("another program"),
            "{}",
            ui.get_reply()
        );
        ui.set_current_tab(IFACES_TAB);
        refresh(&ui, &shared, &view);
        ui.invoke_select_iface(0);
        ui.invoke_capture_iface();
        assert_eq!(
            sent(&client_shared),
            Request::StartCapture {
                target: Target::Interface {
                    index: 2,
                    name: "eth0".into()
                },
                replace: Some(2),
            }
        );
        // sockowld's empty answer to a start says where to look.
        shared.take().replies.push(Reply {
            req: Request::StartCapture {
                target: Target::Interface {
                    index: 2,
                    name: "eth0".into(),
                },
                replace: None,
            },
            msg: "".into(),
        });
        refresh(&ui, &shared, &view);
        assert_eq!(ui.get_reply(), "capture started: see the Capture tab");
        ui.hide().unwrap();
    }
}
