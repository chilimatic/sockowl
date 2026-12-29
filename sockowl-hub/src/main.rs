//! `sockowl-hub`: the minimal fleet hub of phase 1.
//!
//! Runs as the user `sockowl-hub` (`dist/sockowl-hub.service`), no root.
//! It accepts the Noise sessions of relays and remote UIs on TCP port
//! 7466 (the hub addresses of the manifest, or `--listen`) and of local
//! UIs on a unix socket, checks each key against the pinned genesis
//! manifest, and keeps its store encrypted with the hub disk key.
//!
//! Usage:
//!
//! ```text
//! sockowl-hub [--config DIR] [--state DIR] [--listen IP[:PORT]]...
//!             [--ui-socket PATH] [--admin-socket PATH]
//!             [--ui-group GROUP] [--disk-passphrase-file PATH]
//! sockowl-hub reset-timestamp MEMBER [--admin-socket PATH]
//! ```
//!
//! The fleet files are `fleet.pin`, `genesis.manifest`, `hub-noise.key`
//! and `hub-disk.key`: from `--config DIR` (checked as files of this
//! user), else from `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`,
//! checked as credentials), else from `/etc/sockowl/fleet`. A disk key
//! with a passphrase needs `--disk-passphrase-file`. The store is in
//! `STATE/store` (default `$STATE_DIRECTORY`, else `/var/lib/sockowl-hub`).
//!
//! `ui.sock` is mode 0660 with the group `--ui-group` (default
//! `sockowl-ui`; local users who may run a UI are in it). Without that
//! group it is mode 0600: only this user.
//!
//! `reset-timestamp` forgets the stored handshake timestamp of one member
//! over the admin socket of the running hub: for a member whose clock was
//! far ahead, or whose stored value is damaged. It allows a replay of
//! that member's older message 1, so use it only for that.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use sockowl_fleet::host::{FLEET_PORT, PIN_FILE, SEED_FILE};
use sockowl_fleet::keys::{HUB_DISK_KEY, HUB_NOISE_KEY, SYSTEM_DIR};
use sockowl_fleet::manifest::{Genesis, MemberKind, UnpinnedGenesis};
use sockowl_fleet::{KeyKind, Secret, keyfile};
use sockowl_hub::metrics::{self, AdminReply, AdminRequest, DEFAULT_ADMIN_SOCKET};
use sockowl_hub::sessions::{Hub, Limits};
use sockowl_hub::store::HubStore;
use sockowl_proto::Hash;
use sockowl_proto::limits::MAX_MANIFEST;
use sockowl_proto::net::ProblemKind;
use sockowl_transport::{Responder, Settings, StaticKey};
use zeroize::Zeroizing;

/// The state directory when systemd sets none.
const DEFAULT_STATE: &str = "/var/lib/sockowl-hub";
/// The unix socket of local UIs.
const DEFAULT_UI_SOCKET: &str = "/run/sockowl-hub/ui.sock";
/// The group of the local UIs.
const DEFAULT_UI_GROUP: &str = "sockowl-ui";
/// Longest pin file and passphrase file.
const MAX_SMALL_FILE: usize = 1024;

/// Where the fleet files come from.
enum Source {
    /// A directory of this user: keys with the strict checks.
    Dir(PathBuf),
    /// `$CREDENTIALS_DIRECTORY`: keys with the checks of a credential.
    Credentials(PathBuf),
}

impl Source {
    fn path(&self, name: &str) -> PathBuf {
        match self {
            Source::Dir(d) | Source::Credentials(d) => d.join(name),
        }
    }
}

struct Args {
    source: Source,
    state: PathBuf,
    listen: Vec<SocketAddr>,
    ui_socket: PathBuf,
    ui_group: String,
    admin_socket: PathBuf,
    passphrase: Option<PathBuf>,
}

fn usage() -> String {
    "usage: sockowl-hub [--config DIR] [--state DIR] [--listen IP[:PORT]]... \
     [--ui-socket PATH] [--admin-socket PATH] [--ui-group GROUP] \
     [--disk-passphrase-file PATH]\n       \
     sockowl-hub reset-timestamp MEMBER [--admin-socket PATH]"
        .into()
}

fn parse_listen(s: &str) -> Result<SocketAddr, String> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Ok(a);
    }
    s.parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, FLEET_PORT))
        .map_err(|_| format!("--listen {s:?}: not an address"))
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut config = None;
    let mut state = None;
    let mut listen = Vec::new();
    let mut ui_socket = PathBuf::from(DEFAULT_UI_SOCKET);
    let mut ui_group = String::from(DEFAULT_UI_GROUP);
    let mut admin_socket = PathBuf::from(DEFAULT_ADMIN_SOCKET);
    let mut passphrase = None;
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--config" => config = Some(PathBuf::from(val()?)),
            "--state" => state = Some(PathBuf::from(val()?)),
            "--listen" => listen.push(parse_listen(&val()?)?),
            "--ui-socket" => ui_socket = val()?.into(),
            "--ui-group" => ui_group = val()?,
            "--admin-socket" => admin_socket = val()?.into(),
            "--disk-passphrase-file" => passphrase = Some(PathBuf::from(val()?)),
            _ => return Err(usage()),
        }
    }
    let source = match (config, std::env::var_os("CREDENTIALS_DIRECTORY")) {
        (Some(d), _) => Source::Dir(d),
        (None, Some(c)) => Source::Credentials(c.into()),
        (None, None) => Source::Dir(SYSTEM_DIR.into()),
    };
    let state = state
        .or_else(|| std::env::var_os("STATE_DIRECTORY").map(PathBuf::from))
        .unwrap_or_else(|| DEFAULT_STATE.into());
    Ok(Args {
        source,
        state,
        listen,
        ui_socket,
        ui_group,
        admin_socket,
        passphrase,
    })
}

/// Reads a small file without following a symlink: a regular file of at
/// most `max` bytes, owned by root or this user, that the group and
/// others may not write. With `secret`, others may not read it either.
fn read_file(path: &Path, max: usize, secret: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    let show = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| show(&e))?;
    let meta = f.metadata().map_err(|e| show(&e))?;
    if !meta.file_type().is_file() {
        return Err(show(&"not a regular file"));
    }
    let me = rustix::process::geteuid().as_raw();
    if meta.uid() != 0 && meta.uid() != me {
        return Err(show(&format!("owned by uid {}", meta.uid())));
    }
    let refused = if secret { 0o027 } else { 0o022 };
    if meta.permissions().mode() & refused != 0 {
        return Err(show(&format!(
            "mode {:04o}",
            meta.permissions().mode() & 0o7777
        )));
    }
    let mut data = Zeroizing::new(Vec::new());
    f.take(max as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| show(&e))?;
    if data.len() > max {
        return Err(show(&format!("more than {max} bytes")));
    }
    Ok(data)
}

fn read_pin(path: &Path) -> Result<Hash, String> {
    let b = read_file(path, MAX_SMALL_FILE, false)?;
    let text = b.strip_suffix(b"\n").unwrap_or(&b);
    let ok = text.len() == 64 && text.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let text = std::str::from_utf8(text).ok().filter(|_| ok);
    text.and_then(|t| t.parse().ok())
        .ok_or_else(|| format!("{}: not 64 lowercase hex digits", path.display()))
}

fn read_key(args: &Args, name: &str, kind: KeyKind, pass: Option<&[u8]>) -> Result<Secret, String> {
    let path = args.source.path(name);
    let r = match (&args.source, pass) {
        (Source::Dir(_), None) => keyfile::read_plain(&path, kind),
        (Source::Dir(_), Some(p)) => keyfile::read_locked(&path, kind, p),
        (Source::Credentials(_), None) => keyfile::read_credential(&path, kind),
        (Source::Credentials(_), Some(p)) => keyfile::read_locked_credential(&path, kind, p),
    };
    r.map_err(|e| format!("{}: {e}", path.display()))
}

/// The genesis: the stored one, else the seed file (then stored). A
/// stored one that fails its check is a red problem; the seed is used.
fn load_genesis(
    args: &Args,
    pin: &Hash,
    store: &mut HubStore,
    notes: &mut Vec<String>,
) -> Result<(Genesis, Option<String>), String> {
    let check = |b: &[u8]| -> Result<Genesis, String> {
        UnpinnedGenesis::from_file(b)
            .and_then(|g| g.pin(pin))
            .map_err(|e| e.to_string())
    };
    let mut damage = None;
    let stored = match store.manifest(pin, 0) {
        Ok(Some(b)) => match check(&b) {
            Ok(g) => Some(g),
            Err(e) => {
                damage = Some(format!("stored manifest: {e}"));
                None
            }
        },
        Ok(None) => None,
        Err(e) if e.is_damage() => {
            damage = Some(e.to_string());
            None
        }
        Err(e) => return Err(e.to_string()),
    };
    if let Some(g) = stored {
        return Ok((g, damage));
    }
    let seed_path = args.source.path(SEED_FILE);
    let seed = read_file(&seed_path, MAX_MANIFEST, false)?;
    let g = check(&seed).map_err(|e| format!("{}: {e}", seed_path.display()))?;
    if damage.is_none() {
        store
            .put_manifest(pin, 0, &g.to_file().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        notes.push("sockowl-hub: stored the genesis manifest".into());
    }
    Ok((g, damage))
}

/// The id of the group `name`, if it exists.
fn group_id(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: valid C string; called before any thread starts, so nothing
    // else uses getgrnam's static buffer.
    let g = unsafe { libc::getgrnam(c.as_ptr()) };
    // SAFETY: non-null pointer to a group entry.
    (!g.is_null()).then(|| unsafe { (*g).gr_gid })
}

/// Binds a unix socket at `path` with mode 0600; with `group`, it then
/// gets that group and mode 0660. A group that cannot be set (the hub is
/// not in it, or the gid is not mapped) keeps 0600 and is logged. A stale
/// socket file is removed first; any other file there is an error. The
/// umask is changed for the bind, so call it before any thread starts.
fn bind_unix(path: &Path, group: Option<u32>) -> Result<UnixListener, String> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(_) => return Err(format!("{}: exists and is not a socket", path.display())),
        Err(_) => {}
    }
    // SAFETY: umask has no preconditions; restored right after.
    let old = unsafe { libc::umask(0o177) };
    let l = UnixListener::bind(path);
    // SAFETY: as above.
    unsafe { libc::umask(old) };
    let l = l.map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(gid) = group {
        let shared = std::os::unix::fs::chown(path, None, Some(gid))
            .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(0o660)));
        if let Err(e) = shared {
            eprintln!(
                "sockowl-hub: {}: group {gid}: {e}; it stays mode 0600, only for this user",
                path.display()
            );
        }
    }
    Ok(l)
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> Result<(), String> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .map(|_| ())
        .map_err(|e| format!("cannot start thread {name}: {e}"))
}

fn run(args: Args) -> Result<(), String> {
    // The unit's SocketBindDeny=any next to SocketBindAllow=tcp:7466 (S19).
    if sockowl_fleet::sandbox::under_systemd() {
        use sockowl_fleet::sandbox::{check_bind_deny, warning};
        if let Some(w) = warning("SocketBindDeny=", check_bind_deny()) {
            eprintln!("sockowl-hub: {w}");
        }
    }
    let ui_gid = group_id(&args.ui_group);
    if ui_gid.is_none() {
        eprintln!(
            "sockowl-hub: group {} does not exist: {} is only for this user",
            args.ui_group,
            args.ui_socket.display()
        );
    }
    // Before the store opens (its threads) and before any thread of this
    // hub: bind_unix changes the umask of the process.
    let ui = bind_unix(&args.ui_socket, ui_gid)?;
    let admin = bind_unix(&args.admin_socket, None)?;
    let pin = read_pin(&args.source.path(PIN_FILE))?;
    let pass = match &args.passphrase {
        Some(p) => {
            let mut b = read_file(p, MAX_SMALL_FILE, true)?;
            while b.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
                b.pop();
            }
            Some(b)
        }
        None => None,
    };
    let disk = read_key(
        &args,
        HUB_DISK_KEY,
        KeyKind::Disk,
        pass.as_deref().map(|p| &p[..]),
    )?;
    let noise = read_key(&args, HUB_NOISE_KEY, KeyKind::Noise, None)?;
    let (mut store, damage) =
        HubStore::open(&args.state.join("store"), &disk).map_err(|e| e.to_string())?;
    drop(disk);
    let mut notes = Vec::new();
    let (genesis, manifest_damage) = load_genesis(&args, &pin, &mut store, &mut notes)?;
    let responder = Responder::new(StaticKey::new(noise).map_err(|e| e.to_string())?);
    let listen = if args.listen.is_empty() {
        genesis
            .manifest()
            .members
            .iter()
            .find(|m| m.kind == MemberKind::Hub)
            .map(|m| {
                m.addrs
                    .iter()
                    .map(|a| SocketAddr::new(a.0, FLEET_PORT))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        args.listen.clone()
    };
    let hub = Arc::new(Hub::new(
        responder,
        genesis,
        store,
        &damage,
        Settings::default(),
        Limits::default(),
    )?);
    for n in notes {
        eprintln!("{n}");
    }
    for d in &damage {
        eprintln!("sockowl-hub: store damaged: {}: {}", d.partition, d.why);
    }
    if let Some(d) = manifest_damage {
        eprintln!("sockowl-hub: store damaged: {d}; the genesis file is used");
        hub.report_fleet_problem(ProblemKind::StoreDamaged, &d);
    }
    if listen.is_empty() {
        return Err("no address to listen on".into());
    }
    for a in &listen {
        let l = TcpListener::bind(a).map_err(|e| format!("listen on {a}: {e}"))?;
        let h = hub.clone();
        spawn("hub-tcp", move || h.serve_tcp(l))?;
    }
    let h = hub.clone();
    spawn("hub-ui", move || h.serve_unix(ui))?;
    let shown: Vec<String> = listen.iter().map(ToString::to_string).collect();
    println!(
        "sockowl-hub: fleet {} on {}, local UIs on {}",
        hub.genesis().fingerprint(),
        shown.join(", "),
        args.ui_socket.display()
    );
    metrics::serve_admin(hub, admin);
    Err("the admin socket failed".into())
}

fn reset(mut it: impl Iterator<Item = String>) -> Result<(), String> {
    let member = it.next().ok_or_else(usage)?;
    let mut socket = PathBuf::from(DEFAULT_ADMIN_SOCKET);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--admin-socket" => socket = it.next().ok_or_else(usage)?.into(),
            _ => return Err(usage()),
        }
    }
    match metrics::ask(
        &socket,
        &AdminRequest::ResetTimestamp {
            member: member.clone(),
        },
    )? {
        AdminReply::Done {} => {
            println!("The stored handshake timestamp of {member} is reset.");
            Ok(())
        }
        AdminReply::Error { message } => Err(message),
        AdminReply::Status(_) => Err("unexpected answer".into()),
    }
}

fn main() -> ExitCode {
    let mut it = std::env::args().skip(1).peekable();
    let r = if it.peek().map(String::as_str) == Some("reset-timestamp") {
        it.next();
        reset(it)
    } else {
        parse_args(it).and_then(run)
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sockowl-hub: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Result<Args, String> {
        parse_args(v.iter().map(|s| s.to_string()))
    }

    #[test]
    fn listen_addresses_take_the_fleet_port() {
        let a = args(&[
            "--config",
            "/x",
            "--listen",
            "10.0.0.1",
            "--listen",
            "[::1]:9000",
        ])
        .unwrap();
        assert_eq!(
            a.listen,
            [
                "10.0.0.1:7466".parse::<SocketAddr>().unwrap(),
                "[::1]:9000".parse().unwrap()
            ]
        );
        assert!(matches!(a.source, Source::Dir(_)));
        assert!(args(&["--listen", "nope"]).is_err());
        assert!(args(&["--what"]).is_err());
        assert!(args(&["--state"]).is_err());
        assert_eq!(a.ui_group, "sockowl-ui");
        assert_eq!(args(&["--ui-group", "ui"]).unwrap().ui_group, "ui");
    }

    #[test]
    fn the_ui_socket_takes_the_group_and_mode() {
        let dir = std::env::temp_dir().join(format!("sockowl-hub-ui-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let p = dir.join("ui.sock");
        // SAFETY: getegid has no preconditions.
        let gid = unsafe { libc::getegid() };
        let _l = bind_unix(&p, Some(gid)).unwrap();
        let m = fs::metadata(&p).unwrap();
        assert_eq!((m.permissions().mode() & 0o777, m.gid()), (0o660, gid));
        // A stale socket is replaced; without a group only this user.
        let _l = bind_unix(&p, None).unwrap();
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A group the hub cannot set (here root's, as another user): the
        // hub still starts, with mode 0600.
        if gid != 0 {
            let _l = bind_unix(&p, Some(0)).unwrap();
            let m = fs::metadata(&p).unwrap();
            assert_eq!((m.permissions().mode() & 0o777, m.gid()), (0o600, gid));
        }
        fs::write(dir.join("f"), b"").unwrap();
        assert!(bind_unix(&dir.join("f"), None).is_err(), "not a socket");
        fs::remove_dir_all(&dir).unwrap();
    }
}
