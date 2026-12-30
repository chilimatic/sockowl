//! `sockowl fleet ...`: keys, the static genesis manifest and signed
//! writes (cargo feature `fleet`). The work is in `sockowl_fleet`; this
//! reads the arguments and the passphrases and prints the results.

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
    /// Turn on the fleet part of sockowld on this host (run as root, after
    /// the pin is in /etc/sockowl/fleet): writes the systemd drop-in for
    /// the TPM and the ledger key, restarts sockowld with its rules kept,
    /// and has it make the host ledger key and open the ledger.
    Enable {
        /// The socket of sockowld.
        #[arg(long, value_name = "PATH", default_value = crate::proto::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Sign one write to a host and send it through the hub (a stop-gap
    /// until the UIs sign writes, S40). The write is shown before it is
    /// signed; the host's signed answer is checked and printed.
    Write {
        /// The host member the write is for.
        #[arg(long)]
        host: String,
        /// The revision counter the write is based on: needed by every
        /// write that changes rules.
        #[arg(long, value_name = "N")]
        base_rev: Option<u64>,
        /// Sign with the controller key too (asks its passphrase).
        #[arg(long)]
        controller: bool,
        /// Key directory. Default ~/.config/sockowl/fleet.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// The manifest head the write is signed for, as hex. Default: the
        /// genesis, which a host refuses once the fleet has a newer
        /// manifest version.
        #[arg(long, value_name = "HEX")]
        head: Option<sockowl_proto::Hash>,
        /// The manifest versions after the genesis, one file per version
        /// (`<seq, 20 digits>.version`, as in /var/lib/sockowl/fleet/chain
        /// on a host): the host's answer is checked against the manifest
        /// at `--head`. Needed when `--head` is not the genesis and the
        /// write is sent.
        #[arg(long, value_name = "DIR")]
        chain: Option<PathBuf>,
        /// Put the signed write into this new file instead of sending it.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// The request as JSON, for example '"ScanDevices"'.
        request: String,
    },
    /// Send head beacons through the hub (a stop-gap until the UIs send
    /// them, S38): a host takes fleet writes only while it got a beacon
    /// of an active controller in its beacon window (default 10 minutes).
    /// Sends one, or with --loop one every --every seconds until stopped.
    /// The beacon window of the hosts and the hub must be at least twice
    /// --every. Every beacon names the fixed --head: the hub drops beacons
    /// for any other head than its own, so restart a --loop after the
    /// manifest head moves.
    Beacon {
        /// Key directory. Default ~/.config/sockowl/fleet.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// The manifest head this controller has, as hex. Default: the
        /// genesis.
        #[arg(long, value_name = "HEX")]
        head: Option<sockowl_proto::Hash>,
        /// The manifest versions after the genesis up to `--head` (see
        /// `fleet write --chain`): the hub's address comes from it.
        #[arg(long, value_name = "DIR")]
        chain: Option<PathBuf>,
        /// Send one beacon every --every seconds on one session until
        /// stopped or an error.
        #[arg(long = "loop")]
        repeat: bool,
        /// Seconds between two beacons with --loop: 10 to 600, default
        /// 60.
        #[arg(long, value_name = "SECS", default_value_t = 60)]
        every: u64,
    },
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
        Cmd::Write { host, base_rev, controller, dir, head, chain, out, request } => run_write(&host, base_rev, controller, dir, (head, chain.as_deref()), out.as_deref(), &request),
        Cmd::Enable { socket } => run_enable(&socket),
        Cmd::Beacon { dir, head, chain, repeat, every } => run_beacon(dir, head, chain.as_deref(), repeat, every),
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

/// Signs one write with the keys in `dir`, and sends it through the hub
/// or, with `out`, puts it into that new file. The fleet is that of the
/// genesis manifest in `dir`, the head `head` or the genesis (with the
/// versions up to it in `chain`, to check the answer); the signer is the
/// member with this request key.
pub(crate) fn run_write(host: &str, base_rev: Option<u64>, controller: bool, dir: Option<PathBuf>, (head, chain): (Option<sockowl_proto::Hash>, Option<&Path>), out: Option<&Path>, request: &str) -> anyhow::Result<()> {
    use sockowl_fleet::keyfile;
    use sockowl_fleet::sign::Context;
    use sockowl_fleet::write::{self, MAX_LIFETIME_MS, Nonce, WriteRequestV1, WriteV1};
    use sockowl_fleet::{KeyKind, SecretKey};
    use sockowl_proto::event::ActorId;
    let request: WriteRequestV1 = serde_json::from_str(request).context("the request is not a write request in JSON")?;
    let host = ActorId::new(host).map_err(|e| anyhow::anyhow!("--host: {e}"))?;
    let dir = user_dir(dir)?;
    let (genesis, rk, by) = request_signer(&dir)?;
    let head = head.unwrap_or_else(|| genesis.fingerprint());
    // The manifest at the head, to check the answer: before signing, so
    // a missing version fails first.
    let at_head = if out.is_none() { Some(chain_at(&genesis, head, chain)?) } else { None };
    let now = sockowl_fleet::clock::now().duration_since(std::time::UNIX_EPOCH).context("clock before 1970")?;
    let now_ms = u64::try_from(now.as_millis()).context("clock out of range")?;
    let w = WriteV1 {
        ctx: Context::Write,
        fleet: genesis.fingerprint(),
        host,
        base_rev,
        head,
        issued_at: now_ms,
        nonce: Nonce::random().context("random nonce")?,
        expiry: now_ms + MAX_LIFETIME_MS,
        request,
    };
    // What is signed, decoded again: the prompt shows that, not the
    // command line.
    let shown: WriteV1 = sockowl_proto::cbor::from_slice(&sockowl_proto::cbor::to_vec(&w)?)?;
    let text = format!("Write of {} for {}:\n{}\n", by.as_str(), shown.host.as_str(), ascii(&serde_json::to_string_pretty(&shown.request)?));
    let ck = if controller {
        let pass = init::read_passphrase(&format!("{text}base_rev {:?}, valid for 5 minutes.\nPassphrase of the controller key: ", shown.base_rev))?;
        Some(SecretKey::new(KeyKind::Controller, &keyfile::read_locked(&dir.join(keys::CONTROLLER_KEY), KeyKind::Controller, &pass)?)?)
    } else {
        eprint!("{text}");
        None
    };
    let shown_host = shown.host.clone();
    let signed = write::sign(by, shown, &rk, ck.as_ref())?;
    if let Some(out) = out {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(out).with_context(|| format!("{}", out.display()))?;
        f.write_all(&signed)?;
        println!("Signed write: {} ({} bytes)", out.display(), signed.len());
        return Ok(());
    }
    let Some(at_head) = at_head else {
        bail!("no manifest to check the answer");
    };
    let reply = crate::fleet_send::send(&dir, &at_head, &shown_host, &signed)?;
    println!("{}", answer_text(&reply));
    Ok(())
}

/// The genesis manifest in the key directory `dir`, the request key there
/// and the member it belongs to.
fn request_signer(dir: &Path) -> anyhow::Result<(sockowl_fleet::manifest::Genesis, sockowl_fleet::SecretKey, sockowl_proto::event::ActorId)> {
    use sockowl_fleet::{KeyKind, SecretKey, keyfile};
    let file = std::fs::read(dir.join(init::GENESIS_FILE)).context("genesis manifest")?;
    let unpinned = sockowl_fleet::manifest::UnpinnedGenesis::from_file(&file)?;
    let fp = unpinned.fingerprint();
    let genesis = unpinned.pin(&fp)?;
    let rk = SecretKey::new(KeyKind::Request, &keyfile::read_plain(&dir.join(keys::REQUEST_KEY), KeyKind::Request)?)?;
    let me = rk.public().to_bytes();
    let Some(by) = genesis.manifest().members.iter().find(|m| m.request_key.is_some_and(|k| k.0 == me)).map(|m| m.name.clone()) else {
        bail!("no member of the genesis manifest has the request key in {}", dir.display());
    };
    Ok((genesis, rk, by))
}

/// The file in the key directory with the counter of the last beacon.
const BEACON_COUNTER: &str = "beacon.counter";

/// The next beacon counter: above the stored one and at least the clock
/// in ms, so beacons from two machines of one member still grow. Stored
/// (0600) before the beacon is signed.
pub(crate) fn next_beacon_counter(dir: &Path, now_ms: u64) -> anyhow::Result<u64> {
    use sockowl_fleet::keyfile::{self, Replace};
    let path = dir.join(BEACON_COUNTER);
    let stored = match std::fs::read_to_string(&path) {
        Ok(t) => t.trim().parse::<u64>().with_context(|| format!("{}: not a number", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e).with_context(|| format!("{}", path.display())),
    };
    let n = stored.checked_add(1).context("beacon counter at its end")?.max(now_ms);
    keyfile::write_file(&path, format!("{n}\n").as_bytes(), 0o600, Replace::Yes).with_context(|| format!("{}", path.display()))?;
    Ok(n)
}

/// Signs head beacons with the request key in `dir` for the manifest at
/// `head` (the genesis by default), and sends one, or with `repeat` one
/// every `every` seconds, through the hub (see `fleet_send::beacons`).
pub(crate) fn run_beacon(dir: Option<PathBuf>, head: Option<sockowl_proto::Hash>, chain: Option<&Path>, repeat: bool, every: u64) -> anyhow::Result<()> {
    use sockowl_fleet::sign::Context;
    use sockowl_fleet::statement::{BeaconV1, Timing, sign_beacon};
    let timing = Timing { beacon_every: std::time::Duration::from_secs(every), ..Timing::default() };
    timing.validate().map_err(|e| anyhow::anyhow!("--every: {e}"))?;
    let dir = user_dir(dir)?;
    let (genesis, rk, by) = request_signer(&dir)?;
    let head = head.unwrap_or_else(|| genesis.fingerprint());
    let at_head = chain_at(&genesis, head, chain)?;
    if !at_head.state().member(&by).is_some_and(sockowl_fleet::write::active_controller) {
        bail!("{} is not an active controller in the manifest at {head}: hosts do not count its beacons", by.as_str());
    }
    let mut sent = 0u64;
    let next = || {
        let now = sockowl_fleet::clock::now().duration_since(std::time::UNIX_EPOCH).context("clock before 1970")?;
        let now_ms = u64::try_from(now.as_millis()).context("clock out of range")?;
        let counter = next_beacon_counter(&dir, now_ms)?;
        let b = BeaconV1 { ctx: Context::Beacon, fleet: genesis.fingerprint(), by: by.clone(), head, time: now_ms, counter };
        sent += 1;
        if sent == 1 || !repeat {
            eprintln!("Head beacon of {} for {head} (counter {counter}).", by.as_str());
        }
        Ok(sign_beacon(&rk, b)?)
    };
    crate::fleet_send::beacons(&dir, &at_head, next, repeat, timing.beacon_every)?;
    println!("Head beacon sent.");
    Ok(())
}

/// The manifest at `head`: the genesis, or the genesis and the versions
/// in `chain` (see `--chain`) up to `head`.
pub(crate) fn chain_at(genesis: &sockowl_fleet::manifest::Genesis, head: sockowl_proto::Hash, chain: Option<&Path>) -> anyhow::Result<sockowl_fleet::chain::Chain> {
    use sockowl_fleet::chain::Chain;
    use sockowl_proto::event::Event;
    let mut c = Chain::new(genesis.clone()).context("genesis manifest")?;
    while c.head() != head {
        let Some(dir) = chain else {
            bail!("--head is not the genesis: give --chain DIR with the manifest versions up to it, to check the answer");
        };
        let path = dir.join(sockowl_fleet::host::version_file(c.seq() + 1));
        let bytes = sockowl_fleet::host::read_own(&path, sockowl_proto::limits::MAX_MANIFEST).with_context(|| format!("--head {head} is not in the versions in {}", dir.display()))?;
        c.apply(&Event::decode(bytes)?).with_context(|| format!("{}", path.display()))?;
    }
    Ok(c)
}

/// The host's checked answer as text; host text is escaped.
fn answer_text(r: &sockowl_fleet::ack::Reply) -> String {
    use sockowl_fleet::ack::{AckResultV1, Reply};
    let host = sockowl_proto::rawstr::sanitize(r.host().as_str());
    match r {
        Reply::Ack(a) => {
            let what = match &a.result {
                AckResultV1::Applied => "applied".to_string(),
                AckResultV1::CommittedNotApplied => "committed, not applied (the host is Stuck: its kernel table differs until a retry works)".to_string(),
                AckResultV1::Refused(why) => format!("refused: {}", why.shown()),
            };
            format!("{host}: {what}; revision {} {}", a.rev.counter, a.rev.hash)
        }
        Reply::Conflict(c) => {
            let mut t = format!("{host}: conflict; the host is at revision {} {} with {} rules", c.rev.counter, c.rev.hash, c.rules.rules.len());
            if let Some(a) = &c.answer {
                t.push_str(&format!("; the question was answered before by {}", sockowl_proto::rawstr::sanitize(&format!("{:?}", a.by))));
            } else {
                t.push_str(&format!("; {} ledger entries since your base{}", c.entries.len(), if c.more { " (older ones left out)" } else { "" }));
            }
            t
        }
    }
}

/// Text with every character outside printable ASCII (but the line end)
/// written as `\u{..}`: a request can hold any text.
fn ascii(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\n' || (' '..='~').contains(&c) { c.to_string() } else { format!("\\u{{{:x}}}", c as u32) })
        .collect()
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

/// The drop-in of `sockowld` on a fleet host.
const FLEET_DROP_IN: &str = include_str!("../../dist/sockowld-fleet.conf");
/// Where `fleet enable` writes it.
/// systemctl by its full path: never one of the caller's PATH.
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// Whether a unit with `Restart=<value>` starts again after sockowld ends
/// with exit code 75.
fn restarts_after_exit_75(value: &str) -> bool {
    matches!(value, "on-failure" | "always")
}

const DROP_IN_PATH: &str = "/etc/systemd/system/sockowld.service.d/fleet.conf";
/// The TPM resource manager node.
const TPM_DEV: &str = "/dev/tpmrm0";

/// The drop-in, with `SupplementaryGroups=` for the TPM node's group when
/// it is not root (Arch: `tss`; Debian and Fedora differ).
fn drop_in(tpm_group: Option<&str>) -> String {
    match tpm_group {
        Some(g) if g != "root" && g != "0" => format!("{FLEET_DROP_IN}# The group of {TPM_DEV}.\nSupplementaryGroups={g}\n"),
        _ => FLEET_DROP_IN.to_string(),
    }
}

/// The name of group `gid` in an /etc/group text.
fn group_name(etc_group: &str, gid: u32) -> Option<String> {
    etc_group.lines().find_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        let id: u32 = f.nth(1)?.parse().ok()?;
        (id == gid && !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))).then(|| name.to_string())
    })
}

/// `sockowl fleet enable`: the drop-in, `daemon-reload`, a restart with
/// the rules kept (never a plain `systemctl restart`, whose clean stop
/// would remove the rules), then `OpenLedger`, so the key is made inside
/// the sandbox of the drop-in.
fn run_enable(socket: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("run as root: sudo sockowl fleet enable");
    }
    let pin = Path::new(keys::SYSTEM_DIR).join(sockowl_fleet::host::PIN_FILE);
    if !pin.exists() {
        bail!("{} is missing: this host is in no fleet yet", pin.display());
    }
    crate::ledgerkey::check_systemd(&crate::ledgerkey::SystemdCreds::default()).map_err(|e| anyhow::anyhow!("{e}"))?;
    let group = std::fs::metadata(TPM_DEV).ok().map(|m| {
        let names = std::fs::read_to_string("/etc/group").unwrap_or_default();
        group_name(&names, m.gid()).unwrap_or_else(|| m.gid().to_string())
    });
    let path = Path::new(DROP_IN_PATH);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    sockowl_fleet::keyfile::write_file(path, drop_in(group.as_deref()).as_bytes(), 0o644, sockowl_fleet::keyfile::Replace::Yes)
        .with_context(|| format!("write {}", path.display()))?;
    println!("Wrote {}.", path.display());
    let systemctl = Path::new(SYSTEMCTL);
    let st = crate::ledgerkey::clean(systemctl).arg("daemon-reload").status().context("systemctl daemon-reload")?;
    if !st.success() {
        bail!("systemctl daemon-reload: {st}");
    }
    // sockowld ends with exit code 75 to restart: only a unit that
    // restarts on a failure starts it again.
    let out = crate::ledgerkey::clean(systemctl).args(["show", "--property=Restart", "--value", "sockowld"]).output().context("systemctl show sockowld")?;
    let restart = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !restarts_after_exit_75(&restart) {
        bail!("sockowld.service has Restart={restart}: it needs Restart=on-failure (as in the shipped unit), else sockowld would not come back");
    }
    println!("Restarting sockowld with its rules kept ...");
    let r = local_request(socket, crate::proto::Request::RestartKeepRules, std::time::Duration::from_secs(10))?;
    println!("sockowld: {r}");
    // The old sockowld ends; systemd starts the new one after RestartSec.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut seen_gone = false;
    loop {
        if std::time::Instant::now() > deadline {
            bail!("sockowld did not come back within 60 s: see journalctl -u sockowld");
        }
        let up = std::os::unix::net::UnixStream::connect(socket).is_ok();
        seen_gone |= !up;
        if up && seen_gone {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let r = local_request(socket, crate::proto::Request::OpenLedger, std::time::Duration::from_secs(60))?;
    println!("sockowld: {r}");
    println!("The ledger status shows in the Rules tab of the UIs.");
    Ok(())
}

/// Sends one request to sockowld and returns its reply.
fn local_request(socket: &Path, req: crate::proto::Request, timeout: std::time::Duration) -> anyhow::Result<String> {
    let s = std::os::unix::net::UnixStream::connect(socket).with_context(|| format!("connect {} (is sockowld running?)", socket.display()))?;
    request_on(s, req, timeout)
}

/// [`local_request`] on a connected socket. A light hello: sockowld lets
/// root send its root requests on a light session, and a light session
/// gets no full snapshot ahead of the reply.
fn request_on(mut s: std::os::unix::net::UnixStream, req: crate::proto::Request, timeout: std::time::Duration) -> anyhow::Result<String> {
    use crate::proto::{ToClient, ToDaemon};
    use std::io::{BufRead, BufReader, Read, Write};
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    let hello = sockowl_proto::local::ToDaemonV8::from(ToDaemon::Hello { version: crate::proto::VERSION, light: true });
    let line = sockowl_proto::local::ToDaemonV8::from(ToDaemon::Request(req.clone()));
    s.write_all(crate::proto::line(&hello).as_bytes())?;
    s.write_all(crate::proto::line(&line).as_bytes())?;
    let mut r = BufReader::new(s.take(sockowl_proto::limits::MAX_REPLY_LINE as u64 * 4));
    let want = std::mem::discriminant(&req);
    loop {
        let mut l = String::new();
        if r.read_line(&mut l)? == 0 {
            bail!("sockowld closed the connection without a reply");
        }
        match serde_json::from_str::<ToClient>(&l) {
            Ok(ToClient::Reply { req, msg }) if std::mem::discriminant(&req) == want => return Ok(sockowl_proto::rawstr::sanitize(&msg)),
            Ok(ToClient::Error(e)) => bail!("sockowld: {}", sockowl_proto::rawstr::sanitize(&e)),
            _ => {}
        }
    }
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
    /// `fleet beacon --every` is 60 s by default and is refused out of its
    /// bounds before any key is read.
    #[test]
    fn beacon_every_is_bounded() {
        use clap::Parser;
        let every = |a: &[&str]| match super::FleetArgs::try_parse_from(a).unwrap().cmd {
            super::Cmd::Beacon { every, .. } => every,
            _ => unreachable!(),
        };
        assert_eq!(every(&["fleet", "beacon"]), 60);
        assert_eq!(every(&["fleet", "beacon", "--loop", "--every", "30"]), 30);
        let d = crate::fleet::tests::Dir::new("cli-beacon-every");
        for bad in [9, 601] {
            let e = super::run_beacon(Some(d.0.join("none")), None, None, true, bad).unwrap_err().to_string();
            assert!(e.starts_with("--every: beacon interval must be 10 to 600 s"), "{e}");
        }
    }

    /// `fleet write` signs a write of the member with the request key in
    /// the key directory, for the fleet of its genesis, into a new file;
    /// the head is the genesis or `--head`.
    #[test]
    fn write_signs_one_write_into_a_new_file() {
        use sockowl_fleet::{KeyKind, Secret, SecretKey, keys::x25519_public};
        let d = crate::fleet::tests::Dir::new("cli-write");
        let dir = d.0.join("keys");
        let hex = |b: &[u8]| sockowl_proto::cbor::hex(b);
        let host_key = SecretKey::new(KeyKind::Host, &Secret::from_bytes([7; 32])).unwrap().public().to_bytes();
        let members = format!(
            "[[member]]\nname = \"ctl\"\nkind = \"user\"\nrole = \"control\"\n\n[[member]]\nname = \"hub\"\nkind = \"hub\"\nnoise = \"{}\"\naddrs = [\"192.0.2.10\"]\n\n[[member]]\nname = \"web1\"\nkind = \"host\"\nnoise = \"{}\"\nhost_key = \"{}\"\n",
            hex(&x25519_public(&Secret::from_bytes([5; 32]))),
            hex(&x25519_public(&Secret::from_bytes([6; 32]))),
            hex(&host_key),
        );
        let m = init::parse_members(&members).unwrap();
        let rec = d.0.join("recovery.key");
        init::init(&m, &dir, b"controller passphrase", init::RecoveryOut::File { path: rec, passphrase: b"recovery passphrase" }, 1_798_329_600_000).unwrap();
        let out = d.0.join("w.signed");
        super::run_write("web1", None, false, Some(dir.clone()), (None, None), Some(&out), "\"ScanDevices\"").unwrap();
        let w: sockowl_fleet::write::SignedWriteV1 = sockowl_proto::cbor::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(w.by.as_str(), "ctl");
        let w: sockowl_fleet::write::WriteV1 = sockowl_proto::cbor::from_slice(&w.write.0).unwrap();
        assert_eq!(w.head, w.fleet, "the genesis is the default head");
        assert!(super::run_write("web1", None, false, Some(dir.clone()), (None, None), Some(&out), "\"ScanDevices\"").is_err(), "never over a file");
        let other = d.0.join("w2.signed");
        let head: sockowl_proto::Hash = "09".repeat(32).parse().unwrap();
        super::run_write("web1", None, false, Some(dir), (Some(head), None), Some(&other), "\"ScanDevices\"").unwrap();
        let w: sockowl_fleet::write::SignedWriteV1 = sockowl_proto::cbor::from_slice(&std::fs::read(&other).unwrap()).unwrap();
        let w: sockowl_fleet::write::WriteV1 = sockowl_proto::cbor::from_slice(&w.write.0).unwrap();
        assert_eq!(w.head, head);
    }

    /// The write prompt shows only printable ASCII.
    #[test]
    fn the_write_prompt_escapes_other_characters() {
        assert_eq!(super::ascii("a\u{202e}b\n\u{1b}[2J"), "a\\u{202e}b\n\\u{1b}[2J");
    }

    /// The client side of `fleet enable`: a light hello, the request, and
    /// the reply to this request picked out of the other lines.
    #[test]
    fn enable_sends_a_light_hello_and_reads_its_reply() {
        use std::io::{BufRead, BufReader, Write};
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut r = BufReader::new(b.try_clone().unwrap());
            let (mut hello, mut req) = (String::new(), String::new());
            r.read_line(&mut hello).unwrap();
            r.read_line(&mut req).unwrap();
            let mut w = &b;
            w.write_all(b"{\"Status\":\"x\"}\n{\"Reply\":{\"req\":\"SaveRules\",\"msg\":\"other\"}}\n").unwrap();
            w.write_all(b"{\"Reply\":{\"req\":\"OpenLedger\",\"msg\":\"ledger key made\\u001b\"}}\n").unwrap();
            (hello, req)
        });
        let got = super::request_on(a, crate::proto::Request::OpenLedger, std::time::Duration::from_secs(10)).unwrap();
        assert_eq!(got, "ledger key made?");
        let (hello, req) = server.join().unwrap();
        assert_eq!(hello, format!("{{\"Hello\":{{\"version\":{},\"light\":true}}}}\n", crate::proto::VERSION));
        assert_eq!(req, "{\"Request\":\"OpenLedger\"}\n");
    }

    #[test]
    fn the_drop_in_adds_the_tpm_group_only_when_not_root() {
        let plain = super::drop_in(None);
        for line in ["PrivateDevices=no", "DevicePolicy=closed", "DeviceAllow=/dev/tpmrm0 rw", "Wants=tpm2.target", "After=tpm2.target", "ExecStartPre=-+/usr/bin/systemd-creds setup"] {
            assert!(plain.lines().any(|l| l == line), "{line}");
        }
        assert!(!plain.contains("LoadCredentialEncrypted"), "a bad credential must never stop sockowld");
        assert!(plain.lines().any(|l| l == "LimitCORE=0"), "keys never in a core dump");
        assert!(super::restarts_after_exit_75("on-failure") && super::restarts_after_exit_75("always"));
        for no in ["no", "on-success", "on-abnormal", "on-abort", "on-watchdog", ""] {
            assert!(!super::restarts_after_exit_75(no), "{no}");
        }
        assert_eq!(super::drop_in(Some("root")), plain);
        assert!(super::drop_in(Some("tss")).ends_with("SupplementaryGroups=tss\n"));
        let groups = "root:x:0:\ntss:x:59:\nbad name:x:60:\n";
        assert_eq!(super::group_name(groups, 59).as_deref(), Some("tss"));
        assert_eq!(super::group_name(groups, 60), None);
        assert_eq!(super::group_name(groups, 61), None);
    }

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
