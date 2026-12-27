//! sockowl-desktop: a desktop window for sockowl, a client of `sockowld`
//! like the terminal UI. See `docs/DESKTOP-UI.md`.

use std::{path::PathBuf, process::ExitCode, rc::Rc, sync::Arc};

use sockowl_desktop::{
    conn::{self, Failure},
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
    let weak = ui.as_weak();
    let s = shared.clone();
    let wake = move || {
        let weak = weak.clone();
        let s = s.clone();
        // One pending wake-up at most: `Shared` posts this only when none
        // waits, so the event loop's queue stays short.
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak.upgrade() {
                refresh(&ui, &s);
            }
        });
    };
    let client = Rc::new(Client::start(Config::new(args.socket), shared, wake));
    let c = client.clone();
    ui.on_retry(move || c.retry());
    let result = ui.run().map_err(|e| format!("window: {e}"));
    drop(ui);
    drop(client);
    result
}

/// Copies the state into the window's properties.
fn refresh(ui: &MainWindow, shared: &Arc<Shared>) {
    let s = shared.take();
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use sockowl_desktop::state::Note;

    #[test]
    fn window_builds_and_shows_the_state() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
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
