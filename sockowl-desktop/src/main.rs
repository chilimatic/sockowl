//! sockowl-desktop: a desktop window for sockowl, a client of `sockowld`
//! like the terminal UI. See `docs/DESKTOP-UI.md`.

use std::{cell::RefCell, path::PathBuf, process::ExitCode, rc::Rc, sync::Arc, time::Duration};

use slint::{Model, VecModel};
use sockowl_desktop::{
    conn::{self, Failure},
    conns::{self, Op, Options, Sort, Table},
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

/// The Connections table on the UI thread: the rows by `FlowKey` and the
/// window's model, changed one row at a time.
struct View {
    table: RefCell<Table>,
    model: Rc<VecModel<ConnRow>>,
}

impl View {
    fn new(ui: &MainWindow) -> Self {
        let model = Rc::new(VecModel::default());
        ui.set_conns(model.clone().into());
        View {
            table: RefCell::new(Table::default()),
            model,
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
    let mut table = view.table.borrow_mut();
    if !w.is_visible() || w.is_minimized() || !table.stale(s.snapshots) {
        return;
    }
    let Some(snapshot) = &s.snapshot else { return };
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
