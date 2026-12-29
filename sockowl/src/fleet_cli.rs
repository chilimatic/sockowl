//! `sockowl fleet ...`: keys and the static genesis manifest (cargo
//! feature `fleet`). The work is in `sockowl_fleet`; this reads the
//! arguments and the passphrases and prints the results.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use sockowl_fleet::init::{self, RecoveryOut};
use sockowl_fleet::keys::{self, Publics};
use sockowl_fleet::manifest::MemberKind;

/// Fleet setup: keys and the static genesis manifest.
#[derive(Parser)]
#[command(name = "sockowl fleet", bin_name = "sockowl fleet", version)]
struct FleetArgs {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start a new fleet: make your keys as its first controller, the
    /// recovery key and the signed genesis manifest.
    Init {
        /// Members file (TOML): the hub, the hosts and you as controller.
        #[arg(long, value_name = "FILE")]
        members: PathBuf,
        /// Key directory. Default ~/.config/sockowl/fleet.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Put the recovery key into this new file, with its own
        /// passphrase, instead of printing it once.
        #[arg(long, value_name = "FILE")]
        recovery_file: Option<PathBuf>,
    },
    /// Make the keys of this machine and print its member entry for the
    /// members file of the controller.
    #[command(subcommand)]
    Keygen(Keygen),
    /// Print the fleet metrics of the hub on this machine: sessions,
    /// handshakes, updates, bytes per member, and the active problems
    /// (run as root or as the hub user).
    Status {
        /// The admin socket of sockowl-hub.
        #[arg(long, value_name = "PATH", default_value = HUB_ADMIN_SOCKET)]
        socket: PathBuf,
        /// Print the answer of the hub as one JSON line.
        #[arg(long)]
        json: bool,
    },
}

/// The admin socket of `sockowl-hub` (`sockowl_hub::metrics::DEFAULT_ADMIN_SOCKET`).
const HUB_ADMIN_SOCKET: &str = "/run/sockowl-hub/admin.sock";

/// Longest answer of the hub.
const MAX_STATUS: u64 = 64 * 1024 * 1024;

#[derive(Subcommand)]
enum Keygen {
    /// Host key and relay Noise key of this host (run as root).
    Host {
        /// Member name. Default: the host name.
        #[arg(long)]
        name: Option<String>,
        #[arg(long, value_name = "DIR", default_value = keys::SYSTEM_DIR)]
        dir: PathBuf,
    },
    /// Noise key and disk key of the hub (run as root).
    Hub {
        /// Member name. Default: hub.
        #[arg(long, default_value = "hub")]
        name: String,
        #[arg(long, value_name = "DIR", default_value = keys::SYSTEM_DIR)]
        dir: PathBuf,
        /// Store the disk key without a passphrase. Only on an encrypted
        /// (LUKS) volume.
        #[arg(long)]
        disk_plain: bool,
    },
    /// Noise key and request key of a person without control.
    User {
        /// Member name. Default: the user name.
        #[arg(long)]
        name: Option<String>,
        /// Key directory. Default ~/.config/sockowl/fleet.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
    },
}

/// Entry point of `sockowl fleet`.
pub fn run() -> anyhow::Result<()> {
    // The first argument is `fleet`: it stands in for the binary name.
    let args = FleetArgs::parse_from(std::env::args_os().skip(1));
    match args.cmd {
        Cmd::Init { members, dir, recovery_file } => run_init(&members, dir, recovery_file),
        Cmd::Keygen(Keygen::Host { name, dir }) => {
            let p = keys::host_keys(&dir)?;
            print_member(&name.unwrap_or_else(host_name), MemberKind::Host, &p, &dir);
            Ok(())
        }
        Cmd::Keygen(Keygen::Hub { name, dir, disk_plain }) => {
            let pass = if disk_plain { None } else { Some(init::new_passphrase("hub disk key")?) };
            let p = keys::hub_keys(&dir, pass.as_ref().map(|p| p.as_slice()))?;
            print_member(&name, MemberKind::Hub, &p, &dir);
            Ok(())
        }
        Cmd::Status { socket, json } => run_status(&socket, json),
        Cmd::Keygen(Keygen::User { name, dir }) => {
            let dir = user_dir(dir)?;
            let p = keys::user_keys(&dir)?;
            let name = name.or_else(|| std::env::var("USER").ok()).unwrap_or_else(|| "CHANGE-ME".into());
            print_member(&name, MemberKind::User, &p, &dir);
            Ok(())
        }
    }
}

fn user_dir(dir: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    match dir {
        Some(d) => Ok(d),
        None => keys::user_dir().context("HOME is not set: give --dir"),
    }
}

/// The host name, or a placeholder if it cannot be read.
fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "CHANGE-ME".into())
}

fn print_member(name: &str, kind: MemberKind, p: &Publics, dir: &Path) {
    eprintln!("Keys written to {}.", dir.display());
    eprintln!("Give this entry to the controller for the members file:\n");
    print!("{}", init::member_snippet(name, kind, p));
}

fn run_init(members: &Path, dir: Option<PathBuf>, recovery_file: Option<PathBuf>) -> anyhow::Result<()> {
    // Check the file before any passphrase is asked.
    let parsed = init::parse_members(&init::read_members(members)?)?;
    let dir = user_dir(dir)?;
    // The recovery key is shown on the terminal only, never on stdout,
    // which may be a pipe or a file. Without a terminal, refuse before
    // any key is made.
    let tty = match &recovery_file {
        Some(_) => None,
        None => Some(init::open_tty().context("the recovery key is shown on the terminal only; use --recovery-file")?),
    };
    let pass = init::new_passphrase("controller key and data key")?;
    let rec_pass = match &recovery_file {
        Some(_) => Some(init::new_passphrase("recovery key file")?),
        None => None,
    };
    let recovery = match (&recovery_file, &rec_pass) {
        (Some(path), Some(p)) => RecoveryOut::File { path: path.clone(), passphrase: p },
        _ => RecoveryOut::Print,
    };
    let now = sockowl_fleet::clock::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("clock before 1970")?;
    let Ok(now_ms) = u64::try_from(now.as_millis()) else {
        bail!("clock out of range");
    };
    let out = init::init(&parsed, &dir, &pass, recovery, now_ms)?;
    println!("Fleet created.");
    println!("Fingerprint: {}", out.genesis.fingerprint());
    println!("Genesis manifest: {}", out.genesis_path.display());
    println!("Keys: {}", dir.display());
    match (&out.recovery, tty, &recovery_file) {
        (Some(secret), Some(mut tty), _) => {
            use std::io::Write as _;
            let text = init::recovery_text(secret);
            let shown = (|| {
                tty.write_all(b"\nRecovery key (shown only now on this terminal; write it down and keep it offline):\n  ")?;
                tty.write_all(text.as_bytes())?;
                tty.write_all(b"\n\n")?;
                tty.flush()
            })();
            if let Err(e) = shown {
                bail!(
                    "the recovery key could not be shown ({e}): the fleet has no usable recovery key; \
                     remove the files in {} and run init again",
                    dir.display()
                );
            }
        }
        (None, _, Some(path)) => println!("Recovery key file: {} (keep it offline)", path.display()),
        _ => {}
    }
    println!("Recovery public key: {}", out.recovery_public.hex());
    Ok(())
}

/// Asks the hub for its status and prints it. Every string is shown with
/// control and format characters replaced: names and problem details
/// come from the members.
fn run_status(socket: &Path, json: bool) -> anyhow::Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(socket).with_context(|| format!("connect {} (is sockowl-hub running?)", socket.display()))?;
    let timeout = Some(std::time::Duration::from_secs(10));
    s.set_read_timeout(timeout)?;
    s.set_write_timeout(timeout)?;
    s.write_all(b"{\"Status\":{}}\n")?;
    let mut line = String::new();
    BufReader::new(s.take(MAX_STATUS)).read_line(&mut line)?;
    let v: serde_json::Value = serde_json::from_str(&line).context("the hub's answer is not JSON")?;
    if let Some(e) = v.get("Error") {
        bail!("the hub refused: {}", show(&e["message"]));
    }
    let st = v.get("Status").context("the hub's answer has no status")?;
    if json {
        println!("{st}");
        return Ok(());
    }
    print!("{}", status_text(st));
    Ok(())
}

/// A JSON value as one line of text, with control characters replaced.
fn show(v: &serde_json::Value) -> String {
    let s = match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => "-".into(),
        other => other.to_string(),
    };
    sockowl_proto::rawstr::sanitize(&s)
}

fn status_text(st: &serde_json::Value) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Fleet {}, hub up {} s", show(&st["fleet"]), show(&st["uptime_s"]));
    let _ = writeln!(out, "\nTotal:");
    if let Some(t) = st["total"].as_object() {
        for (k, v) in t {
            let _ = writeln!(out, "  {:<20} {}", sockowl_proto::rawstr::sanitize(k), show(v));
        }
    }
    let cols = ["name", "kind", "sessions", "handshakes", "refused", "evictions", "bad_messages", "updates", "update_lag_ms", "log_events", "dropped", "bytes_per_second", "head", "last_beacon_s"];
    let _ = writeln!(out, "\nMembers:");
    let _ = writeln!(out, "  {}", cols.join("  "));
    for m in st["members"].as_array().map(Vec::as_slice).unwrap_or_default() {
        let row: Vec<String> = cols.iter().map(|c| show(&m[*c])).collect();
        let _ = writeln!(out, "  {}", row.join("  "));
    }
    let problems = st["problems"].as_array().map(Vec::as_slice).unwrap_or_default();
    let _ = writeln!(out, "\nProblems: {}", problems.len());
    for p in problems {
        let _ = writeln!(out, "  {} {} {} since {} s: {}", show(&p["severity"]), show(&p["kind"]), show(&p["subject"]), show(&p["age_s"]), show(&p["detail"]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_text_escapes_member_strings() {
        let st = serde_json::json!({
            "fleet": "ab",
            "uptime_s": 5,
            "total": {"sessions_open": 1},
            "members": [{"name": "web1\u{1b}[31m", "kind": "host", "sessions": 1, "head": null}],
            "problems": [{"kind": "SnapshotReduced", "severity": "Yellow", "subject": "web1", "age_s": 60, "detail": "a\nb"}],
            "closed": [],
        });
        let t = status_text(&st);
        assert!(t.contains("web1?[31m  host  1"), "{t}");
        assert!(t.contains("Yellow SnapshotReduced web1 since 60 s: a?b"), "{t}");
        assert!(!t.contains('\u{1b}'));
        assert!(t.contains("sessions_open"));
    }
}
