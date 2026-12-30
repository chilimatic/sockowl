//! Terminal UI loop and the `--once` table. The UI runs the monitor in
//! this process (local mode, root) or talks to `sockowld`.

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail};
use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::{
    app::{App, Key, Tab, human},
    client::Client,
    engine::Engine,
    monitor::{self, Monitor},
    proto::{self, Request, Snapshot, ToClient},
    remote::Remote,
    ui,
};

/// Live view of network connections: owning process, interface and
/// traffic. Talks to sockowld if it runs, else monitors in this process
/// (needs root).
#[derive(Parser)]
#[command(version)]
struct TuiArgs {
    #[command(flatten)]
    monitor: monitor::Args,
    /// Sample for N seconds, print the connections once and exit (no TUI).
    #[arg(long, value_name = "SECONDS")]
    once: Option<u64>,
    /// Socket of sockowld. Used if it exists, unless --local.
    #[arg(long, value_name = "PATH", default_value = proto::DEFAULT_SOCKET)]
    socket: PathBuf,
    /// Monitor in this process (needs root), even if sockowld runs.
    #[arg(long)]
    local: bool,
    /// Connection log that sockowld writes. In local mode the Log tab
    /// reads it; with sockowld the Log tab comes over the socket and the
    /// file is used only for the suggestions (G). Default
    /// /var/log/sockowl/connections.log.
    #[arg(long, value_name = "PATH")]
    log: Option<PathBuf>,
    /// Usage file that sockowld writes, for the Usage tab in local mode
    /// (with sockowld the Usage tab comes over the socket). Default
    /// /var/lib/sockowl/usage.json.
    #[arg(long, value_name = "PATH")]
    usage: Option<PathBuf>,
    /// Directory with the DB-IP Lite files dbip-country-lite.mmdb and
    /// dbip-asn-lite.mmdb, for the Geo column.
    #[arg(long, value_name = "DIR", default_value = crate::geo::DEFAULT_DIR)]
    geoip: PathBuf,
}

/// How often the UI reads sockowld's messages.
const REMOTE_POLL: Duration = Duration::from_millis(50);

/// Where the UI's data comes from.
enum Backend {
    /// `user`: who runs local mode, for the origin of new rules.
    Local { engine: Box<Engine>, out: Vec<ToClient>, user: String },
    Remote(Remote),
}

impl Backend {
    fn send(&mut self, req: Request) -> anyhow::Result<()> {
        match self {
            Backend::Local { engine, out, user } => {
                out.extend(engine.request(req, user));
                Ok(())
            }
            Backend::Remote(r) => r.send(req),
        }
    }

    /// Messages ready now. Local mode does the monitor's due work here.
    fn poll(&mut self) -> anyhow::Result<Vec<ToClient>> {
        match self {
            Backend::Local { engine, out, .. } => {
                let mut msgs = std::mem::take(out);
                msgs.extend(engine.step(Instant::now()));
                Ok(msgs)
            }
            Backend::Remote(r) => r.poll(),
        }
    }

    /// Longest wait for a key before the next poll.
    fn wait(&self) -> Duration {
        match self {
            Backend::Local { engine, out, .. } if out.is_empty() => engine.wait(),
            Backend::Local { .. } => Duration::ZERO,
            Backend::Remote(_) => REMOTE_POLL,
        }
    }
}

/// Entry point of the `sockowl` binary.
pub fn run() -> anyhow::Result<()> {
    let mut args = TuiArgs::parse();
    args.socket = proto::client_socket(&args.socket);
    let remote = !args.local && std::fs::symlink_metadata(&args.socket).is_ok();
    // SAFETY: geteuid has no preconditions.
    if !remote && !args.local && unsafe { libc::geteuid() } != 0 {
        bail!(
            "sockowld does not run ({} missing): start it with `sudo systemctl start sockowld`, \
             or run sockowl as root to monitor in this process",
            args.socket.display()
        );
    }
    if !remote {
        let (mut mon, errors) = Monitor::new(&args.monitor, None)?;
        for e in &errors {
            eprintln!("warning: {e}");
        }
        if let Some(secs) = args.once {
            return print_once(&mut mon, secs);
        }
        // Local mode keeps no devices file.
        mon.discovery = Some(crate::devices::Discovery::start(None, None).0);
        let engine = Box::new(Engine::new(mon, args.monitor.interval()));
        let snapshot = engine.mon.snapshot();
        let interval = engine.interval();
        // SAFETY: geteuid has no preconditions.
        let user = crate::procmap::user_name(unsafe { libc::geteuid() });
        return run_tui(Backend::Local { engine, out: Vec::new(), user }, snapshot, interval, errors.join("; "), &args);
    }
    remote_flags(&args)?;
    let m = &args.monitor;
    if m.rules.is_some() || m.ask {
        bail!("--rules and --ask set up sockowld: give them to sockowld, or use --local");
    }
    if m.interval_ms != monitor::DEFAULT_INTERVAL_MS || m.expire_secs != monitor::DEFAULT_EXPIRE_SECS {
        bail!("--interval-ms and --expire-secs set up sockowld: give them to sockowld, or use --local");
    }
    let (remote, welcome) = Remote::connect(&args.socket)?;
    if let Some(secs) = args.once {
        return print_remote_once(remote, welcome.snapshot, secs);
    }
    run_tui(Backend::Remote(remote), welcome.snapshot, welcome.interval, welcome.warnings.join("; "), &args)
}

/// Flags that only local mode uses: refused with sockowld.
fn remote_flags(args: &TuiArgs) -> anyhow::Result<()> {
    if args.usage.is_some() {
        bail!("--usage is for local mode: with sockowld the Usage tab comes over the socket (use --local)");
    }
    Ok(())
}

fn print_once(mon: &mut Monitor, secs: u64) -> anyhow::Result<()> {
    mon.tick();
    std::thread::sleep(Duration::from_secs(secs.max(1)));
    mon.tick();
    print_rows(&mon.snapshot());
    Ok(())
}

/// Waits `secs` and prints sockowld's latest snapshot.
fn print_remote_once(mut remote: Remote, mut snap: Snapshot, secs: u64) -> anyhow::Result<()> {
    let end = Instant::now() + Duration::from_secs(secs.max(1));
    while Instant::now() < end {
        std::thread::sleep(REMOTE_POLL);
        for m in remote.poll()? {
            if let ToClient::Snapshot(s) = m {
                snap = *s;
            }
        }
    }
    print_rows(&snap);
    Ok(())
}

/// Prints the connections as a table. A closed pipe (`sockowl --once 2 |
/// head`) ends the output without an error.
fn print_rows(snap: &Snapshot) {
    use std::io::Write as _;
    let rows = App::default().conn_rows(&snap.collector, &snap.names);
    let mut out = std::io::stdout().lock();
    let write = || -> std::io::Result<()> {
        writeln!(
            out,
            "{:<16} {:>7} {:<5} {:<40} {:<40} {:<12} {:<10} {:>10} {:>10} {:>8}",
            "PROCESS", "PID", "PROTO", "LOCAL", "REMOTE", "IFACE", "STATE", "UP/s", "DOWN/s", "TOTAL"
        )?;
        for r in rows {
            writeln!(
                out,
                "{:<16} {:>7} {:<5} {:<40} {:<40} {:<12} {:<10} {:>10} {:>10} {:>8}",
                r.process, r.pid, r.proto, r.local, r.remote, r.iface, r.state,
                human(r.tx_rate), human(r.rx_rate), human(r.total as f64)
            )?;
        }
        out.flush()
    };
    if let Err(e) = write()
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("sockowl: {e}");
    }
}

/// How often the Log tab reads the connection log (local mode).
const LOG_READ: Duration = Duration::from_secs(2);
/// How often the Usage tab reads the usage file (local mode; sockowld
/// writes it every 60 s).
const USAGE_READ: Duration = Duration::from_secs(10);

/// Time between two frames of the graph animation.
const ANIM_FRAME: Duration = Duration::from_millis(100);

/// Longest time without a new frame: the text has timers that count down.
const REDRAW_AT_LEAST: Duration = Duration::from_secs(1);

fn run_tui(
    mut backend: Backend,
    snapshot: Snapshot,
    interval: Duration,
    status: String,
    args: &TuiArgs,
) -> anyhow::Result<()> {
    let log = args.log.clone().unwrap_or_else(|| crate::connlog::DEFAULT_PATH.into());
    let usage = args.usage.clone().unwrap_or_else(|| crate::usage::DEFAULT_PATH.into());
    // Local mode reads the files; sockowld sends the log and the usage.
    let files = matches!(backend, Backend::Local { .. });
    let mut app = App { interval_secs: interval.as_secs_f64(), status, log_path: log.clone(), log_from_file: files, ..App::default() };
    app.geo = crate::geo::Geo::open(&args.geoip);
    if !app.geo.error.is_empty() {
        app.status = format!("geo databases: {}", app.geo.error);
    }
    let mut client = Client::new(snapshot, &mut app);
    let mut terminal = ratatui::init();
    let mut frame = std::time::Instant::now();
    let mut log_read: Option<Instant> = None;
    let mut usage_read: Option<Instant> = None;
    // Draw only after a change: building the rows of up to 65 536 flows
    // and the graph 20 times a second costs CPU for nothing.
    let mut dirty = true;
    let mut drawn = Instant::now();
    let result = (|| -> anyhow::Result<()> {
        while !app.quit {
            if files && app.tab == Tab::Usage && usage_read.is_none_or(|t| t.elapsed() >= USAGE_READ) {
                usage_read = Some(Instant::now());
                dirty = true;
                match crate::usage::load(&usage) {
                    Ok(f) => {
                        app.set_usage(f);
                        app.usage_error = String::new();
                    }
                    Err(e) => {
                        app.set_usage(Default::default());
                        app.usage_error = e;
                    }
                }
            }
            if files && app.tab == Tab::Log && log_read.is_none_or(|t| t.elapsed() >= LOG_READ) {
                log_read = Some(Instant::now());
                dirty = true;
                match crate::connlog::tail(&log, crate::connlog::MAX_ENTRIES) {
                    Ok(l) => (app.log, app.log_error) = (l, String::new()),
                    Err(e) => (app.log, app.log_error) = (Vec::new(), e),
                }
            }
            // The graph's dots move only while it shows and runs.
            let now = std::time::Instant::now();
            let animated = app.tab == Tab::Graph && !app.paused;
            if animated {
                app.anim += now.duration_since(frame).as_secs_f64();
            }
            frame = now;
            // Timers in the text (rule end times, question timeouts) count
            // down: at least one frame a second.
            if (animated && drawn.elapsed() >= ANIM_FRAME) || drawn.elapsed() >= REDRAW_AT_LEAST {
                dirty = true;
            }
            if dirty {
                if app.tab == Tab::Graph {
                    client.refresh_graph(&mut app);
                    app.step_graph_motion();
                }
                terminal.draw(|f| {
                    let s = &client.snap;
                    ui::draw(f, &mut app, &s.collector, &s.names, client.capture.as_ref(), &s.rules)
                })?;
                dirty = false;
                drawn = Instant::now();
            }
            let was_paused = app.paused;
            let mut wait = backend.wait();
            if animated {
                wait = wait.min(ANIM_FRAME);
            }
            if files && app.tab == Tab::Log {
                wait = wait.min(LOG_READ);
            }
            if files && app.tab == Tab::Usage {
                wait = wait.min(USAGE_READ);
            }
            if event::poll(wait).context("poll terminal events")? {
                // Any event can change the screen: a key, a resize.
                dirty = true;
                if let Event::Key(k) = event::read()?
                    && k.kind == KeyEventKind::Press
                    && let Some(key) = map_key(k)
                    && let Some(action) = app.on_key(key)
                    && let Some(req) = client.action(&mut app, action)
                {
                    backend.send(req)?;
                }
            }
            // Resume shows live data at once.
            if was_paused && !app.paused {
                client.resume();
            }
            for m in backend.poll()? {
                dirty = true;
                match m {
                    ToClient::Snapshot(s) => client.apply(*s, &mut app),
                    ToClient::Packets(p) => client.add_packets(p),
                    ToClient::Reply { req, msg } => client.replied(&mut app, &req, msg),
                    ToClient::Status(s) => app.status = crate::text::display(&s),
                    ToClient::Listener(l) => app.status = crate::monitor::listen::describe(&l),
                    ToClient::Alert(a) => app.status = format!("ALERT: {}", crate::text::display(&a)),
                    ToClient::Dns(d) => app.add_dns(d),
                    ToClient::Log(l) => app.add_log(l),
                    ToClient::Usage(u) => app.add_usage(u),
                    ToClient::Error(e) => bail!("sockowld: {e}"),
                    // The TUI never asks for the verified head.
                    ToClient::Hello { .. } | ToClient::Head(_) | ToClient::WriteAck(_) | ToClient::State(_) => {}
                }
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}

fn map_key(k: KeyEvent) -> Option<Key> {
    // Raw mode turns Ctrl-C into a key press; treat it as quit.
    if k.modifiers.contains(KeyModifiers::CONTROL) {
        return (k.code == KeyCode::Char('c')).then_some(Key::Char('q'));
    }
    Some(match k.code {
        KeyCode::Char(c) => Key::Char(c),
        KeyCode::Backspace => Key::Backspace,
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Tab => Key::Tab,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Left => Key::Left,
        KeyCode::Right => Key::Right,
        KeyCode::PageUp => Key::PageUp,
        KeyCode::PageDown => Key::PageDown,
        KeyCode::Home => Key::Home,
        KeyCode::End => Key::End,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--usage` names a file for local mode (with --local, or as root
    /// without sockowld): with sockowld it is refused after the choice.
    /// `--log` also names the file for the suggestions with sockowld.
    #[test]
    fn log_and_usage_files() {
        let a = TuiArgs::try_parse_from(["sockowl", "--log", "/l", "--usage", "/u"]).unwrap();
        assert_eq!((a.log.clone(), a.usage.clone()), (Some("/l".into()), Some("/u".into())));
        assert!(remote_flags(&a).unwrap_err().to_string().contains("--usage"));
        let a = TuiArgs::try_parse_from(["sockowl", "--log", "/l"]).unwrap();
        assert!(remote_flags(&a).is_ok());
        let a = TuiArgs::try_parse_from(["sockowl"]).unwrap();
        assert_eq!((a.log, a.usage), (None, None));
    }
}
