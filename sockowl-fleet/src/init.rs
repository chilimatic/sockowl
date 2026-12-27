//! `sockowl fleet init`: the members file, the keys of the first
//! controller, the recovery key and the static genesis.
//!
//! The members file is TOML with one `[[member]]` table per member:
//!
//! ```toml
//! [[member]]          # the person who runs `fleet init`
//! name = "laptop-j"
//! kind = "user"
//! role = "control"
//! capture = true
//!
//! [[member]]
//! name = "hub"
//! kind = "hub"
//! noise = "<64 hex digits>"
//! addrs = ["192.0.2.10", "2001:db8::10"]
//!
//! [[member]]
//! name = "web1"
//! kind = "host"
//! noise = "<64 hex digits>"
//! host_key = "<64 hex digits>"
//! ```
//!
//! Each member makes its own keys on its own machine (`sockowl fleet
//! keygen host|hub|user`, see [`crate::keys`]) and gives only the public
//! keys. The controller entry has no keys: `fleet init` makes them. Fields
//! that phase 1 does not use (binding, valid until, aggregators) are not
//! accepted in the file and stay empty in the genesis.

use serde::Deserialize;
use sockowl_proto::event::ActorId;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::keyfile::{self, Cost, KeyFileError, MIN_PASSPHRASE, Replace, Secret};
use crate::keys::{
    self, CONTROLLER_KEY, DATA_KEY, KeysError, NewKey, Publics, REQUEST_KEY, USER_NOISE_KEY,
};
use crate::manifest::{Genesis, HubAddr, Key32, ManifestError, MemberKind, MemberV1, Role};
use crate::sign::KeyKind;

/// Largest members file, in bytes.
pub const MAX_MEMBERS_FILE: u64 = 1024 * 1024;

/// The genesis file in the key directory of the controller.
pub const GENESIS_FILE: &str = "genesis.manifest";

/// Longest passphrase read from the terminal, in bytes.
const MAX_PASSPHRASE: usize = 1024;

/// Why `fleet init` stopped.
#[derive(Debug)]
pub enum InitError {
    /// The members file breaks a rule.
    Members(String),
    Keys(KeysError),
    Manifest(ManifestError),
    /// A file other than a key file (the members file, the recovery file,
    /// the genesis file) failed.
    File {
        path: PathBuf,
        err: KeyFileError,
    },
    /// A passphrase was refused.
    Passphrase(String),
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InitError::Members(s) => write!(f, "members file: {s}"),
            InitError::Keys(e) => e.fmt(f),
            InitError::Manifest(e) => e.fmt(f),
            InitError::File { path, err } => write!(f, "{}: {err}", path.display()),
            InitError::Passphrase(s) => write!(f, "passphrase: {s}"),
        }
    }
}

impl std::error::Error for InitError {}

impl From<KeysError> for InitError {
    fn from(e: KeysError) -> Self {
        InitError::Keys(e)
    }
}

impl From<ManifestError> for InitError {
    fn from(e: ManifestError) -> Self {
        InitError::Manifest(e)
    }
}

/// One `[[member]]` of the members file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberDraft {
    name: ActorId,
    kind: MemberKind,
    role: Option<Role>,
    #[serde(default)]
    capture: bool,
    noise: Option<Key32>,
    host_key: Option<Key32>,
    request_key: Option<Key32>,
    #[serde(default)]
    addrs: Vec<HubAddr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MembersFile {
    member: Vec<MemberDraft>,
}

/// A checked members file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Members {
    /// The controller entry, without keys yet.
    controller: MemberV1,
    /// All other members.
    others: Vec<MemberV1>,
}

/// Reads the members file: at most [`MAX_MEMBERS_FILE`] bytes of UTF-8.
pub fn read_members(path: &Path) -> Result<String, InitError> {
    let file_err = |err: io::Error| InitError::File {
        path: path.to_owned(),
        err: KeyFileError::Io(err),
    };
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(file_err)?;
    if !f.metadata().map_err(file_err)?.is_file() {
        return Err(InitError::File {
            path: path.to_owned(),
            err: KeyFileError::NotAFile,
        });
    }
    let mut data = Vec::new();
    f.take(MAX_MEMBERS_FILE + 1)
        .read_to_end(&mut data)
        .map_err(file_err)?;
    if data.len() as u64 > MAX_MEMBERS_FILE {
        return Err(InitError::Members(format!(
            "larger than {MAX_MEMBERS_FILE} bytes"
        )));
    }
    String::from_utf8(data).map_err(|_| InitError::Members("not UTF-8".into()))
}

/// Parses and checks the members file. The full rules of the manifest
/// are checked again on the genesis.
pub fn parse_members(text: &str) -> Result<Members, InitError> {
    if text.len() as u64 > MAX_MEMBERS_FILE {
        return Err(InitError::Members(format!(
            "larger than {MAX_MEMBERS_FILE} bytes"
        )));
    }
    let file: MembersFile =
        toml::from_str(text).map_err(|e| InitError::Members(e.to_string().trim_end().into()))?;
    if file.member.len() > crate::manifest::MAX_MEMBERS {
        return Err(InitError::Members(format!(
            "more than {} members",
            crate::manifest::MAX_MEMBERS
        )));
    }
    let mut controller = None;
    let mut others = Vec::with_capacity(file.member.len());
    for d in file.member {
        let who = format!("member {}", d.name.as_str());
        let bad = |s: &str| Err(InitError::Members(format!("{who}: {s}")));
        let role = match (d.kind, d.role) {
            (MemberKind::User, None) => return bad("a user needs role = \"view\" or \"control\""),
            (_, Some(Role::Forwarder)) => return bad("aggregators come in phase 3b"),
            (_, Some(r)) => r,
            (_, None) => Role::None,
        };
        let m = MemberV1 {
            name: d.name,
            kind: d.kind,
            role,
            capture: d.capture,
            noise: d.noise.unwrap_or(Key32([0; 32])),
            host_key: d.host_key,
            request_key: d.request_key,
            controller_key: None,
            data_key: None,
            binding: None,
            valid_until: None,
            aggregator: None,
            forwards: Vec::new(),
            addrs: d.addrs,
        };
        if role == Role::Control {
            if d.noise.is_some() || m.host_key.is_some() || m.request_key.is_some() {
                return bad("the controller lists no keys: `fleet init` makes them");
            }
            if controller.replace(m).is_some() {
                return Err(InitError::Members(
                    "more than one member with role = \"control\"".into(),
                ));
            }
        } else {
            if d.noise.is_none() {
                return bad("needs noise = \"<64 hex digits>\"");
            }
            others.push(m);
        }
    }
    let controller = controller.ok_or_else(|| {
        InitError::Members("no member with role = \"control\" (the person who runs init)".into())
    })?;
    Ok(Members { controller, others })
}

/// Where the recovery key goes.
pub enum RecoveryOut<'a> {
    /// Returned once in [`Initialized::recovery`], to be printed.
    Print,
    /// Into a new passphrase file.
    File { path: PathBuf, passphrase: &'a [u8] },
}

/// What [`init`] made.
#[derive(Debug)]
pub struct Initialized {
    pub genesis: Genesis,
    pub genesis_path: PathBuf,
    /// The recovery secret, with [`RecoveryOut::Print`] only.
    pub recovery: Option<Secret>,
    /// The public recovery key.
    pub recovery_public: Key32,
}

/// Makes the keys of the controller in `dir` (the Noise key and the
/// request key plain, the controller key and the data key with
/// `passphrase`), the recovery key, and the genesis file
/// `dir/genesis.manifest`. Refuses before it writes anything if any of
/// these files exists. When a file cannot be written, the files of this
/// run are removed again.
pub fn init(
    members: &Members,
    dir: &Path,
    passphrase: &[u8],
    recovery: RecoveryOut<'_>,
    now_ms: u64,
) -> Result<Initialized, InitError> {
    init_with(
        members,
        dir,
        passphrase,
        recovery,
        now_ms,
        keyfile::DEFAULT_COST,
    )
}

pub(crate) fn init_with(
    members: &Members,
    dir: &Path,
    passphrase: &[u8],
    recovery: RecoveryOut<'_>,
    now_ms: u64,
    cost: Cost,
) -> Result<Initialized, InitError> {
    if passphrase.len() < MIN_PASSPHRASE {
        return Err(InitError::Passphrase(format!(
            "at least {MIN_PASSPHRASE} bytes"
        )));
    }
    if let RecoveryOut::File { passphrase: p, .. } = &recovery {
        if p.len() < MIN_PASSPHRASE {
            return Err(InitError::Passphrase(format!(
                "recovery: at least {MIN_PASSPHRASE} bytes"
            )));
        }
        if *p == passphrase {
            return Err(InitError::Passphrase(
                "the recovery passphrase must differ from the controller passphrase".into(),
            ));
        }
    }
    keys::make_dir(dir)?;
    let genesis_path = dir.join(GENESIS_FILE);
    let mut targets: Vec<PathBuf> = [USER_NOISE_KEY, REQUEST_KEY, CONTROLLER_KEY, DATA_KEY]
        .iter()
        .map(|n| dir.join(n))
        .collect();
    targets.push(genesis_path.clone());
    if let RecoveryOut::File { path, .. } = &recovery {
        targets.push(path.clone());
    }
    keys::refuse_existing(targets.iter().cloned())?;

    let (noise_secret, noise) = keys::new_x25519()?;
    let (request_secret, request) = keys::new_signing(KeyKind::Request)?;
    let (controller_secret, controller) = keys::new_signing(KeyKind::Controller)?;
    let (data_secret, data) = keys::new_x25519()?;
    let (recovery_secret, recovery_key) = keys::new_signing(KeyKind::Recovery)?;
    let recovery_public = Key32(recovery_key.public().to_bytes());

    let mut ctl = members.controller.clone();
    ctl.noise = Key32(noise);
    ctl.request_key = Some(Key32(request.public().to_bytes()));
    ctl.controller_key = Some(Key32(controller.public().to_bytes()));
    ctl.data_key = Some(Key32(data));
    let mut all = members.others.clone();
    all.push(ctl);
    let genesis = Genesis::sign(now_ms, recovery_public, all, &controller)?;
    let genesis_bytes = genesis.to_file()?;

    keys::write_new_keys_with(
        dir,
        &[
            NewKey {
                name: USER_NOISE_KEY,
                kind: KeyKind::Noise,
                secret: noise_secret,
                passphrase: None,
            },
            NewKey {
                name: REQUEST_KEY,
                kind: KeyKind::Request,
                secret: request_secret,
                passphrase: None,
            },
            NewKey {
                name: CONTROLLER_KEY,
                kind: KeyKind::Controller,
                secret: controller_secret,
                passphrase: Some(passphrase),
            },
            NewKey {
                name: DATA_KEY,
                kind: KeyKind::Data,
                secret: data_secret,
                passphrase: Some(passphrase),
            },
        ],
        cost,
    )?;
    let mut written: Vec<PathBuf> = targets[..4].to_vec();
    let fail = |written: &[PathBuf], path: &Path, err: KeyFileError| {
        keys::remove_all(written);
        // The file is in place, only the directory sync failed.
        if matches!(err, KeyFileError::ReplacedNotSynced(_)) {
            keys::remove_all(&[path.to_owned()]);
        }
        InitError::File {
            path: path.to_owned(),
            err,
        }
    };
    let recovery = match recovery {
        RecoveryOut::Print => Some(recovery_secret),
        RecoveryOut::File { path, passphrase } => {
            keyfile::write_locked_with(
                &path,
                KeyKind::Recovery,
                &recovery_secret,
                passphrase,
                cost,
                Replace::No,
            )
            .map_err(|e| fail(&written, &path, e))?;
            written.push(path);
            None
        }
    };
    keyfile::write_file(&genesis_path, &genesis_bytes, 0o644, Replace::No)
        .map_err(|e| fail(&written, &genesis_path, e))?;
    Ok(Initialized {
        genesis,
        genesis_path,
        recovery,
        recovery_public,
    })
}

/// The `[[member]]` table for a new key set, to paste into the members
/// file of the controller.
pub fn member_snippet(name: &str, kind: MemberKind, p: &Publics) -> String {
    let kind = match kind {
        MemberKind::Host => "host",
        MemberKind::User => "user",
        MemberKind::Hub => "hub",
    };
    let mut s = format!("[[member]]\nname = {name:?}\nkind = \"{kind}\"\n");
    if kind == "user" {
        s += "role = \"view\"\n";
    }
    s += &format!("noise = \"{}\"\n", sockowl_proto::cbor::hex(&p.noise));
    if let Some(k) = p.host_key {
        s += &format!("host_key = \"{}\"\n", sockowl_proto::cbor::hex(&k));
    }
    if let Some(k) = p.request_key {
        s += &format!("request_key = \"{}\"\n", sockowl_proto::cbor::hex(&k));
    }
    if kind == "hub" {
        s += "addrs = [\"<hub IP address>\"]\n";
    }
    s
}

/// The recovery secret as text to write down: `sockowl-recovery-v1:`
/// and 64 hex digits in groups of 8.
pub fn recovery_text(secret: &Secret) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(20 + 72));
    s.push_str("sockowl-recovery-v1:");
    for (i, chunk) in secret.expose().chunks(4).enumerate() {
        if i > 0 {
            s.push('-');
        }
        for b in chunk {
            s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
            s.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
        }
    }
    s
}

/// Restores the terminal mode on drop.
struct EchoOff<'a> {
    tty: &'a File,
    saved: rustix::termios::Termios,
}

impl Drop for EchoOff<'_> {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            self.tty,
            rustix::termios::OptionalActions::Now,
            &self.saved,
        );
    }
}

/// What one byte typed at the passphrase prompt does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Typed {
    More,
    Done,
    Cancel,
    TooLong,
}

/// Handles one byte typed at the passphrase prompt. The terminal is in
/// raw mode (no line editing, no signals), so this does the editing:
/// Enter ends, Ctrl-C and Ctrl-D cancel, Backspace and Ctrl-U erase.
fn type_byte(out: &mut Zeroizing<Vec<u8>>, b: u8) -> Typed {
    match b {
        b'\n' | b'\r' => Typed::Done,
        0x03 | 0x04 => Typed::Cancel,
        0x7f | 0x08 => {
            if let Some(last) = out.last_mut() {
                *last = 0;
            }
            out.pop();
            Typed::More
        }
        0x15 => {
            out.iter_mut().for_each(|x| *x = 0);
            out.clear();
            Typed::More
        }
        _ if out.len() >= MAX_PASSPHRASE => Typed::TooLong,
        _ => {
            out.push(b);
            Typed::More
        }
    }
}

/// Opens the terminal of this process for reading and writing.
pub fn open_tty() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| io::Error::new(e.kind(), format!("needs a terminal (/dev/tty): {e}")))
}

/// Reads one passphrase from the terminal (`/dev/tty`) without echo. The
/// bytes are zeroed on drop. Never from a pipe or an argument, so a
/// passphrase is not in the shell history or the process list.
///
/// The terminal is in raw mode while it reads, so Ctrl-C is a byte that
/// cancels and restores the terminal, and never a signal that would end
/// the process with echo off.
pub fn read_passphrase(prompt: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    use rustix::termios::{self, LocalModes, OptionalActions, SpecialCodeIndex};
    let tty = open_tty()?;
    let saved = termios::tcgetattr(&tty)?;
    let mut quiet = saved.clone();
    quiet
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
    quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
    termios::tcsetattr(&tty, OptionalActions::Now, &quiet)?;
    let guard = EchoOff { tty: &tty, saved };
    let mut io: &File = guard.tty;
    io.write_all(prompt.as_bytes())?;
    io.flush()?;
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE));
    let mut b = Zeroizing::new([0u8; 1]);
    let end = loop {
        if io.read(&mut b[..])? == 0 {
            break Typed::Cancel;
        }
        match type_byte(&mut out, b[0]) {
            Typed::More => {}
            other => break other,
        }
    };
    drop(guard);
    let mut io: &File = &tty;
    io.write_all(b"\n")?;
    match end {
        Typed::Done => Ok(out),
        Typed::TooLong => Err(io::Error::other("passphrase too long")),
        _ => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
    }
}

/// Asks for a new passphrase twice. Refuses a short one or a mismatch.
pub fn new_passphrase(what: &str) -> Result<Zeroizing<Vec<u8>>, InitError> {
    let io = |e: io::Error| InitError::Passphrase(e.to_string());
    let first = read_passphrase(&format!("New passphrase for the {what}: ")).map_err(io)?;
    if first.len() < MIN_PASSPHRASE {
        return Err(InitError::Passphrase(format!(
            "at least {MIN_PASSPHRASE} bytes"
        )));
    }
    let again = read_passphrase("Same passphrase again: ").map_err(io)?;
    if *first != *again {
        return Err(InitError::Passphrase("the two passphrases differ".into()));
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyfile::{MIN_COST, read_locked, read_plain};
    use crate::keys::tests::{TempDir, mode};
    use crate::keys::x25519_public;
    use crate::manifest::UnpinnedGenesis;
    use crate::sign::SecretKey;
    use std::fs;

    const PASS: &[u8] = b"controller passphrase";

    /// The X25519 public key of a fixed seed, as hex.
    fn hex(seed: u8) -> String {
        sockowl_proto::cbor::hex(&x25519_public(&Secret::from_bytes([seed; 32])))
    }

    fn ed_hex(kind: KeyKind, seed: u8) -> String {
        let k = SecretKey::new(kind, &Secret::from_bytes([seed; 32])).unwrap();
        sockowl_proto::cbor::hex(&k.public().to_bytes())
    }

    fn members_text() -> String {
        format!(
            r#"
[[member]]
name = "laptop-j"
kind = "user"
role = "control"
capture = true

[[member]]
name = "hub"
kind = "hub"
noise = "{}"
addrs = ["192.0.2.10", "2001:db8::10"]

[[member]]
name = "web1"
kind = "host"
noise = "{}"
host_key = "{}"
"#,
            hex(5),
            hex(6),
            ed_hex(KeyKind::Host, 7)
        )
    }

    fn run(dir: &Path, recovery: RecoveryOut<'_>) -> Result<Initialized, InitError> {
        let m = parse_members(&members_text()).unwrap();
        init_with(&m, dir, PASS, recovery, 1_798_329_600_000, MIN_COST)
    }

    #[test]
    fn init_makes_keys_and_a_signed_genesis() {
        let d = TempDir::new("init");
        let dir = d.0.join("home/.config/sockowl/fleet");
        let out = run(&dir, RecoveryOut::Print).unwrap();
        assert_eq!(mode(&dir), 0o700);
        for name in [USER_NOISE_KEY, REQUEST_KEY, CONTROLLER_KEY, DATA_KEY] {
            assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
        }
        // The genesis file reads back and names the keys on disk.
        let bytes = fs::read(&out.genesis_path).unwrap();
        let g = UnpinnedGenesis::from_file(&bytes)
            .unwrap()
            .pin(&out.genesis.fingerprint())
            .unwrap();
        assert_eq!(g, out.genesis);
        let ctl = g
            .manifest()
            .members
            .iter()
            .find(|m| m.role == Role::Control)
            .unwrap();
        assert!(ctl.capture);
        let c = read_locked(&dir.join(CONTROLLER_KEY), KeyKind::Controller, PASS).unwrap();
        let c = SecretKey::new(KeyKind::Controller, &c).unwrap();
        assert_eq!(ctl.controller_key, Some(Key32(c.public().to_bytes())));
        let data = read_locked(&dir.join(DATA_KEY), KeyKind::Data, PASS).unwrap();
        assert_eq!(ctl.data_key, Some(Key32(x25519_public(&data))));
        let noise = read_plain(&dir.join(USER_NOISE_KEY), KeyKind::Noise).unwrap();
        assert_eq!(ctl.noise, Key32(x25519_public(&noise)));
        // The recovery key is given back once and is not on disk.
        let rec = out.recovery.unwrap();
        let rec = SecretKey::new(KeyKind::Recovery, &rec).unwrap();
        assert_eq!(g.manifest().recovery, Key32(rec.public().to_bytes()));
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);
        let text = recovery_text(&Secret::from_bytes([0xab; 32]));
        assert!(text.starts_with("sockowl-recovery-v1:abababab-"));
        assert_eq!(text.len(), 20 + 64 + 7);
    }

    #[test]
    fn init_twice_refuses_and_changes_nothing() {
        let d = TempDir::new("twice");
        run(&d.0, RecoveryOut::Print).unwrap();
        let before: Vec<_> = [CONTROLLER_KEY, GENESIS_FILE]
            .iter()
            .map(|n| fs::read(d.0.join(n)).unwrap())
            .collect();
        assert!(matches!(
            run(&d.0, RecoveryOut::Print),
            Err(InitError::Keys(KeysError::Exists(_)))
        ));
        let after: Vec<_> = [CONTROLLER_KEY, GENESIS_FILE]
            .iter()
            .map(|n| fs::read(d.0.join(n)).unwrap())
            .collect();
        assert_eq!(before, after);
        // Only the genesis left from an old run also refuses.
        let only = TempDir::new("onlygenesis");
        fs::write(only.0.join(GENESIS_FILE), b"old").unwrap();
        assert!(matches!(
            run(&only.0, RecoveryOut::Print),
            Err(InitError::Keys(KeysError::Exists(p))) if p.ends_with(GENESIS_FILE)
        ));
        assert_eq!(fs::read_dir(&only.0).unwrap().count(), 1);
    }

    #[test]
    fn recovery_file_and_rollback() {
        let d = TempDir::new("recfile");
        let rec = d.0.join("recovery.key");
        let out = run(
            &d.0.join("keys"),
            RecoveryOut::File {
                path: rec.clone(),
                passphrase: b"recovery passphrase",
            },
        )
        .unwrap();
        assert!(out.recovery.is_none());
        assert_eq!(mode(&rec), 0o600);
        let s = read_locked(&rec, KeyKind::Recovery, b"recovery passphrase").unwrap();
        let s = SecretKey::new(KeyKind::Recovery, &s).unwrap();
        assert_eq!(out.recovery_public, Key32(s.public().to_bytes()));

        // The recovery file cannot be made (its directory is missing):
        // every key of the run is removed again.
        let fail = TempDir::new("recfail");
        let got = run(
            &fail.0.join("keys"),
            RecoveryOut::File {
                path: fail.0.join("missing/recovery.key"),
                passphrase: b"recovery passphrase",
            },
        );
        assert!(matches!(got, Err(InitError::File { .. })), "{got:?}");
        assert_eq!(fs::read_dir(fail.0.join("keys")).unwrap().count(), 0);

        // Same passphrase as the controller: refused before anything.
        let same = TempDir::new("recsame");
        let got = run(
            &same.0,
            RecoveryOut::File {
                path: same.0.join("r.key"),
                passphrase: PASS,
            },
        );
        assert!(matches!(got, Err(InitError::Passphrase(_))));
        assert_eq!(fs::read_dir(&same.0).unwrap().count(), 0);
    }

    #[test]
    fn a_failed_dir_sync_removes_every_file_of_the_run() {
        // Syncs: 4 key files, the recovery file, the genesis file.
        for n in [5, 6] {
            let d = TempDir::new("initsync");
            let rec = d.0.join("recovery.key");
            keyfile::FAIL_DIR_SYNC.with(|f| f.set(n));
            let got = run(
                &d.0.join("keys"),
                RecoveryOut::File {
                    path: rec.clone(),
                    passphrase: b"recovery passphrase",
                },
            );
            keyfile::FAIL_DIR_SYNC.with(|f| f.set(0));
            assert!(
                matches!(
                    got,
                    Err(InitError::File {
                        err: KeyFileError::ReplacedNotSynced(_),
                        ..
                    })
                ),
                "{n}: {got:?}"
            );
            assert_eq!(fs::read_dir(d.0.join("keys")).unwrap().count(), 0, "{n}");
            assert!(!rec.exists(), "{n}");
        }
    }

    #[test]
    fn typed_bytes_edit_the_passphrase() {
        let mut out = Zeroizing::new(Vec::new());
        for &b in b"abX" {
            assert_eq!(type_byte(&mut out, b), Typed::More);
        }
        assert_eq!(type_byte(&mut out, 0x7f), Typed::More);
        assert_eq!(&out[..], b"ab");
        assert_eq!(type_byte(&mut out, 0x15), Typed::More);
        assert!(out.is_empty());
        assert_eq!(type_byte(&mut out, 0x08), Typed::More);
        assert_eq!(type_byte(&mut out, b'z'), Typed::More);
        assert_eq!(type_byte(&mut out, b'\r'), Typed::Done);
        assert_eq!(type_byte(&mut out, b'\n'), Typed::Done);
        assert_eq!(&out[..], b"z");
        assert_eq!(type_byte(&mut out, 0x03), Typed::Cancel);
        assert_eq!(type_byte(&mut out, 0x04), Typed::Cancel);
        let mut full = Zeroizing::new(vec![b'a'; MAX_PASSPHRASE]);
        assert_eq!(type_byte(&mut full, b'a'), Typed::TooLong);
        assert_eq!(type_byte(&mut full, b'\n'), Typed::Done);
    }

    #[test]
    fn short_passphrase_is_refused() {
        let d = TempDir::new("shortpass");
        let m = parse_members(&members_text()).unwrap();
        let got = init_with(&m, &d.0, b"short", RecoveryOut::Print, 0, MIN_COST);
        assert!(matches!(got, Err(InitError::Passphrase(_))));
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 0);
    }

    fn members_err(text: &str) -> String {
        match parse_members(text) {
            Err(InitError::Members(s)) => s,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn members_file_errors_are_clear() {
        let ctl = "[[member]]\nname = \"me\"\nkind = \"user\"\nrole = \"control\"\n";
        let host = |name: &str| {
            format!(
                "[[member]]\nname = \"{name}\"\nkind = \"host\"\nnoise = \"{}\"\nhost_key = \"{}\"\n",
                hex(6),
                ed_hex(KeyKind::Host, 7)
            )
        };
        let cases = [
            (format!("{ctl}color = 1\n"), "unknown field"),
            (
                "[[member]]\nname = \"me\"\nkind = \"user\"\n".to_string(),
                "needs role",
            ),
            (
                format!("{ctl}{}", ctl.replace("\"me\"", "\"you\"")),
                "more than one",
            ),
            (host("web1"), "no member with role"),
            (format!("{ctl}noise = \"{}\"\n", hex(1)), "lists no keys"),
            (
                format!("{ctl}[[member]]\nname = \"web1\"\nkind = \"host\"\n"),
                "needs noise",
            ),
            (format!("{ctl}{}", host("../etc")), "bad id"),
            (
                format!("{ctl}{}", host("web1").replace(&hex(6), "ABCD")),
                "64 lowercase hex",
            ),
            (
                format!("{ctl}[[member]]\nname = \"a\"\nkind = \"host\"\nrole = \"forwarder\"\n"),
                "phase 3b",
            ),
            (
                format!(
                    "{ctl}[[member]]\nname = \"h\"\nkind = \"hub\"\naddrs = [\"hub.example\"]\n"
                ),
                "not an IP address",
            ),
            (format!("{ctl}valid_until = 5\n"), "unknown field"),
        ];
        for (text, want) in cases {
            let e = members_err(&text);
            assert!(e.contains(want), "{want}: {e}");
        }
        assert!(members_err(&"#".repeat(MAX_MEMBERS_FILE as usize + 1)).contains("larger"));
    }

    #[test]
    fn manifest_rules_are_checked_at_init() {
        // A host with the hub's Noise key: valid as a file, refused by
        // the genesis rules, and nothing is written.
        let d = TempDir::new("reuse");
        let text = members_text().replace(&hex(6), &hex(5));
        let m = parse_members(&text).unwrap();
        let got = init_with(&m, &d.0, PASS, RecoveryOut::Print, 0, MIN_COST);
        assert!(
            matches!(&got, Err(InitError::Manifest(ManifestError::Invalid(s))) if s.contains("used twice")),
            "{:?}",
            got.err()
        );
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 0);
    }

    #[test]
    fn snippets_parse_as_members() {
        let p = Publics {
            noise: x25519_public(&Secret::from_bytes([6; 32])),
            host_key: Some(
                SecretKey::new(KeyKind::Host, &Secret::from_bytes([7; 32]))
                    .unwrap()
                    .public()
                    .to_bytes(),
            ),
            request_key: None,
        };
        let text = format!(
            "[[member]]\nname = \"me\"\nkind = \"user\"\nrole = \"control\"\n{}",
            member_snippet("web1", MemberKind::Host, &p)
        );
        let m = parse_members(&text).unwrap();
        assert_eq!(m.others[0].host_key, p.host_key.map(Key32));
    }

    #[test]
    fn a_members_file_that_is_too_big_is_not_read() {
        let d = TempDir::new("bigfile");
        let p = d.0.join("members.toml");
        fs::write(&p, vec![b'#'; MAX_MEMBERS_FILE as usize + 1]).unwrap();
        assert!(matches!(read_members(&p), Err(InitError::Members(_))));
        assert!(matches!(read_members(&d.0), Err(InitError::File { .. })));
        fs::write(&p, members_text()).unwrap();
        parse_members(&read_members(&p).unwrap()).unwrap();
    }
}
