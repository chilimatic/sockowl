//! The host ledger key: 32 random bytes sealed with `systemd-creds`
//! (design "Storage", owner decision of the S21 plan).
//!
//! - Made only on a fleet host, only when `ledger.cred` does not exist and
//!   the ledger directory is empty; an existing credential is never
//!   written over, and a directory with data never gets a new key (its
//!   values could not be read with it).
//! - Sealed with `--with-key=host+tpm2` on a host with a TPM 2.0
//!   (`/sys/class/tpm/tpm0/tpm_version_major` is `2` and `/dev/tpmrm0`
//!   exists), else `--with-key=host`. Never `auto`, and no fallback from
//!   `host+tpm2` to `host`: a TPM host whose TPM fails gets no key and a
//!   red problem. The source goes to `ledger.source` next to the
//!   credential for the UI.
//! - At each start `systemd-creds decrypt` writes the key to a pipe; it is
//!   read straight into `mlock`ed memory that is zeroed on drop. A failed
//!   decrypt is tried again, 5 tries within 30 s, then it is a red problem
//!   and `sockowld` runs on as a local firewall.
//! - systemd older than 252 has no `--tpm2-public-key` options: the fleet
//!   part does not start.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use sockowl_fleet::keyfile::{self, Replace, Secret};
use sockowl_proto::local::KeySource;

/// The credential name; `decrypt` checks it, so another credential cannot
/// be passed off as this one.
pub(crate) const CRED_NAME: &str = "sockowl-ledger";
/// In the fleet config directory: the sealed key (root 0600).
pub(crate) const CRED_FILE: &str = "ledger.cred";
/// Next to it: `host+tpm2` or `host`, what the key is sealed with.
pub(crate) const SOURCE_FILE: &str = "ledger.source";
/// The oldest systemd with `--tpm2-public-key=` and friends.
pub(crate) const MIN_SYSTEMD: u32 = 252;
/// The largest credential `sockowld` reads (a sealed 32-byte key is a few
/// hundred bytes).
const MAX_CRED: usize = 64 * 1024;
/// The decrypt tries and the waits before each: 5 tries within 30 s.
pub(crate) const DECRYPT_WAITS: [Duration; 5] =
    [Duration::ZERO, Duration::from_secs(2), Duration::from_secs(4), Duration::from_secs(8), Duration::from_secs(14)];

/// `systemd-creds`, behind a trait for the tests.
pub(crate) trait Creds: Send + Sync {
    /// The major version of systemd.
    fn version(&self) -> Result<u32, String>;
    /// `plain` sealed as credential `CRED_NAME` with `--with-key=<src>`.
    fn encrypt(&self, src: KeySource, plain: &Secret) -> Result<Vec<u8>, String>;
    /// The 32 bytes of the credential in `cred`, written into `out`.
    fn decrypt(&self, cred: &Path, out: &mut [u8; 32]) -> Result<(), String>;
}

/// The `--with-key=` value of a source.
pub(crate) fn with_key(src: KeySource) -> &'static str {
    match src {
        KeySource::HostTpm2 => "host+tpm2",
        KeySource::Host => "host",
    }
}

fn parse_source(text: &str) -> Option<KeySource> {
    match text.trim() {
        "host+tpm2" => Some(KeySource::HostTpm2),
        "host" => Some(KeySource::Host),
        _ => None,
    }
}

/// The systemd major version from the first line of
/// `systemd-creds --version` ("systemd 255 (255.4-1-arch)").
pub(crate) fn parse_version(out: &str) -> Option<u32> {
    let mut words = out.lines().next()?.split_whitespace();
    (words.next()? == "systemd").then_some(())?;
    words.next()?.parse().ok()
}

/// The real `systemd-creds` at `bin`.
pub(crate) struct SystemdCreds {
    pub(crate) bin: PathBuf,
}

impl Default for SystemdCreds {
    fn default() -> Self {
        SystemdCreds { bin: "/usr/bin/systemd-creds".into() }
    }
}

impl Creds for SystemdCreds {
    fn version(&self) -> Result<u32, String> {
        let out = clean(&self.bin).arg("--version").stdin(Stdio::null()).stderr(Stdio::null()).output().map_err(|e| format!("{}: {e}", self.bin.display()))?;
        if !out.status.success() {
            return Err(format!("{} --version: {}", self.bin.display(), out.status));
        }
        parse_version(&String::from_utf8_lossy(&out.stdout)).ok_or_else(|| format!("{} --version: no systemd version", self.bin.display()))
    }

    fn encrypt(&self, src: KeySource, plain: &Secret) -> Result<Vec<u8>, String> {
        let mut cmd = clean(&self.bin);
        cmd.arg("encrypt").arg(format!("--name={CRED_NAME}")).arg(format!("--with-key={}", with_key(src)));
        if src == KeySource::HostTpm2 {
            // No PCR policy: a firmware or kernel update must not lock the
            // ledger out. The TPM binds the key to this machine.
            cmd.args(["--tpm2-pcrs=", "--tpm2-public-key=", "--tpm2-public-key-pcrs="]);
        }
        let mut child = cmd.args(["-", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("{}: {e}", self.bin.display()))?;
        let fed = child.stdin.take().map(|mut i| i.write_all(plain.expose()));
        let out = child.wait_with_output().map_err(|e| format!("systemd-creds encrypt: {e}"))?;
        if !out.status.success() {
            return Err(format!("systemd-creds encrypt: {}: {}", out.status, String::from_utf8_lossy(&out.stderr).trim()));
        }
        if let Some(Err(e)) = fed {
            return Err(format!("systemd-creds encrypt: {e}"));
        }
        if out.stdout.is_empty() || out.stdout.len() > MAX_CRED {
            return Err(format!("systemd-creds encrypt: a credential of {} bytes", out.stdout.len()));
        }
        Ok(out.stdout)
    }

    fn decrypt(&self, cred: &Path, out: &mut [u8; 32]) -> Result<(), String> {
        let mut child = clean(&self.bin)
            .arg("decrypt")
            .arg(format!("--name={CRED_NAME}"))
            .arg(cred)
            .arg("-")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{}: {e}", self.bin.display()))?;
        let read = child.stdout.take().map(|mut o| read_key(&mut o, out));
        let done = child.wait_with_output().map_err(|e| format!("systemd-creds decrypt: {e}"))?;
        if !done.status.success() {
            out.fill(0);
            return Err(format!("systemd-creds decrypt: {}: {}", done.status, String::from_utf8_lossy(&done.stderr).trim()));
        }
        match read {
            Some(Ok(())) => Ok(()),
            Some(Err(e)) => {
                out.fill(0);
                Err(format!("systemd-creds decrypt: {e}"))
            }
            None => Err("systemd-creds decrypt: no output".into()),
        }
    }
}

/// `bin` with an empty environment and a fixed `PATH`: nothing of the
/// caller's environment (`SYSTEMD_CREDENTIAL_SECRET`, `SYSTEMD_LOG_*`, a
/// `PATH` of sudo) changes what `systemd-creds` does.
pub(crate) fn clean(bin: &Path) -> Command {
    let mut c = Command::new(bin);
    c.env_clear().env("PATH", "/usr/bin:/bin");
    c
}

/// Reads exactly 32 bytes into `out` and checks that nothing follows.
pub(crate) fn read_key(r: &mut impl Read, out: &mut [u8; 32]) -> Result<(), String> {
    r.read_exact(out).map_err(|_| "the key is shorter than 32 bytes".to_string())?;
    let mut more = [0u8; 1];
    match r.read(&mut more) {
        Ok(0) => Ok(()),
        Ok(_) => Err("the key is longer than 32 bytes".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// The host ledger key in memory that is locked (never swapped out) and
/// zeroed on drop.
pub(crate) struct LedgerKey {
    secret: Box<Secret>,
    locked: bool,
}

impl LedgerKey {
    /// A zeroed key in locked memory. A failed `mlock` (RLIMIT_MEMLOCK)
    /// is no error: the key works, it is only not locked.
    pub(crate) fn new() -> LedgerKey {
        let mut secret = Box::new(Secret::from_bytes([0; 32]));
        let p = secret.expose_mut().as_mut_ptr();
        // SAFETY: `p` points to 32 bytes owned by `secret`, which lives at
        // this heap address until `drop` unlocks it.
        let locked = unsafe { libc::mlock(p.cast(), 32) } == 0;
        // Never in a core dump (the drop-in also sets LimitCORE=0). The
        // advice covers the whole page of the key.
        // SAFETY: sysconf has no preconditions; madvise gets the start of
        // the page that holds `p` and one page, all mapped heap memory.
        unsafe {
            let page = usize::try_from(libc::sysconf(libc::_SC_PAGESIZE)).unwrap_or(4096).max(1);
            let start = (p as usize) & !(page - 1);
            let end = (p as usize + 32).div_ceil(page) * page;
            libc::madvise(start as *mut libc::c_void, end - start, libc::MADV_DONTDUMP);
        }
        LedgerKey { secret, locked }
    }

    pub(crate) fn secret(&self) -> &Secret {
        &self.secret
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8; 32] {
        self.secret.expose_mut()
    }
}

impl Drop for LedgerKey {
    fn drop(&mut self) {
        self.secret.expose_mut().fill(0);
        if self.locked {
            let p = self.secret.expose_mut().as_mut_ptr();
            // SAFETY: the same 32 bytes `new` locked; still owned.
            unsafe { libc::munlock(p.cast(), 32) };
        }
    }
}

/// The files of the key in the fleet config directory, and the TPM nodes.
#[derive(Clone, Debug)]
pub(crate) struct KeyPaths {
    pub(crate) config: PathBuf,
    pub(crate) tpm_version: PathBuf,
    pub(crate) tpm_dev: PathBuf,
}

impl KeyPaths {
    pub(crate) fn system(config: &Path) -> KeyPaths {
        KeyPaths { config: config.into(), tpm_version: "/sys/class/tpm/tpm0/tpm_version_major".into(), tpm_dev: "/dev/tpmrm0".into() }
    }

    pub(crate) fn cred(&self) -> PathBuf {
        self.config.join(CRED_FILE)
    }

    fn source(&self) -> PathBuf {
        self.config.join(SOURCE_FILE)
    }

    /// `host+tpm2` on a host with a TPM 2.0, `host` on one without. A TPM
    /// 2.0 whose node `sockowld` cannot see (the fleet drop-in is missing,
    /// so `PrivateDevices=yes` hides it) is an error: a key sealed without
    /// the TPM would stay weaker for good.
    pub(crate) fn tpm_source(&self) -> Result<KeySource, KeyError> {
        let v2 = std::fs::read_to_string(&self.tpm_version).is_ok_and(|v| v.trim() == "2");
        match (v2, self.tpm_dev.exists()) {
            (true, true) => Ok(KeySource::HostTpm2),
            (true, false) => Err(KeyError::Failed(format!(
                "this host has a TPM 2.0, but {} is not visible to sockowld: no key is made (run `sudo sockowl fleet enable`)",
                self.tpm_dev.display()
            ))),
            (false, _) => Ok(KeySource::Host),
        }
    }

    /// What the key is sealed with, from `ledger.source`.
    pub(crate) fn read_source(&self) -> Option<KeySource> {
        let bytes = sockowl_fleet::host::read_own(&self.source(), 64).ok()?;
        parse_source(&String::from_utf8_lossy(&bytes))
    }
}

/// Why the key cannot be had.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyError {
    /// No credential, and the ledger directory holds data: a new key could
    /// not read it, so none is made.
    NoKeyForData,
    /// systemd is older than `MIN_SYSTEMD` (or its version is unknown).
    OldSystemd(String),
    /// Sealing, writing or decrypting failed.
    Failed(String),
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::NoKeyForData => f.write_str("the ledger directory has data but there is no ledger.cred: no new key is made (restore ledger.cred)"),
            KeyError::OldSystemd(why) => write!(f, "fleet part off: {why}"),
            KeyError::Failed(why) => f.write_str(why),
        }
    }
}

/// Checks that systemd is new enough for the credential.
pub(crate) fn check_systemd(creds: &dyn Creds) -> Result<(), KeyError> {
    match creds.version() {
        Ok(v) if v >= MIN_SYSTEMD => Ok(()),
        Ok(v) => Err(KeyError::OldSystemd(format!("systemd {v} is older than {MIN_SYSTEMD}"))),
        Err(e) => Err(KeyError::OldSystemd(format!("systemd version unknown: {e}"))),
    }
}

/// Makes the key if there is none and `ledger_dir` is empty: seals 32
/// random bytes and writes `ledger.cred` (0600, never over a file) and
/// `ledger.source`. Ok(false): a credential exists already.
pub(crate) fn make(creds: &dyn Creds, paths: &KeyPaths, ledger_dir: &Path) -> Result<bool, KeyError> {
    let cred = paths.cred();
    if std::fs::symlink_metadata(&cred).is_ok() {
        return Ok(false);
    }
    if !sockowl_fleet::ledger::dir_is_empty(ledger_dir) {
        return Err(KeyError::NoKeyForData);
    }
    check_systemd(creds)?;
    let src = paths.tpm_source()?;
    // The new key is made in locked memory too.
    let mut key = LedgerKey::new();
    getrandom::fill(key.bytes_mut()).map_err(|e| KeyError::Failed(format!("random key: {e}")))?;
    let sealed = creds.encrypt(src, key.secret()).map_err(KeyError::Failed)?;
    drop(key);
    keyfile::write_file(&cred, &sealed, 0o600, Replace::No).map_err(|e| KeyError::Failed(format!("{}: {e}", cred.display())))?;
    // After the credential: a source without a credential would name a
    // key that does not exist. A credential without its source shows
    // "key unknown"; the label is for the UI only.
    keyfile::write_file(&paths.source(), with_key(src).as_bytes(), 0o600, Replace::Yes).map_err(|e| KeyError::Failed(format!("{}: {e}", paths.source().display())))?;
    Ok(true)
}

/// Decrypts the key with up to 5 tries (`DECRYPT_WAITS`); `wait` waits
/// between tries (a real wait in `sockowld`, none in tests).
pub(crate) fn open(creds: &dyn Creds, paths: &KeyPaths, mut wait: impl FnMut(Duration)) -> Result<LedgerKey, KeyError> {
    let cred = paths.cred();
    if std::fs::symlink_metadata(&cred).is_err() {
        return Err(KeyError::Failed(format!("{} is missing", cred.display())));
    }
    check_systemd(creds)?;
    let mut last = String::new();
    for d in DECRYPT_WAITS {
        wait(d);
        let mut key = LedgerKey::new();
        match creds.decrypt(&cred, key.bytes_mut()) {
            Ok(()) => return Ok(key),
            Err(e) => last = e,
        }
    }
    Err(KeyError::Failed(format!("ledger key not decrypted after {} tries: {last}", DECRYPT_WAITS.len())))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A fake systemd-creds: "seals" by prefixing the source, counts calls.
    #[derive(Clone, Default)]
    pub(crate) struct Fake {
        pub(crate) version: u32,
        pub(crate) fail_decrypts: Arc<Mutex<u32>>,
        pub(crate) calls: Arc<Mutex<Vec<String>>>,
    }

    impl Creds for Fake {
        fn version(&self) -> Result<u32, String> {
            Ok(self.version)
        }
        fn encrypt(&self, src: KeySource, plain: &Secret) -> Result<Vec<u8>, String> {
            self.calls.lock().unwrap().push(format!("encrypt {}", with_key(src)));
            let mut v = with_key(src).as_bytes().to_vec();
            v.push(b':');
            v.extend(plain.expose().iter().map(|b| b ^ 0x55));
            Ok(v)
        }
        fn decrypt(&self, cred: &Path, out: &mut [u8; 32]) -> Result<(), String> {
            self.calls.lock().unwrap().push("decrypt".into());
            let mut f = self.fail_decrypts.lock().unwrap();
            if *f > 0 {
                *f -= 1;
                return Err("TPM busy".into());
            }
            let data = std::fs::read(cred).map_err(|e| e.to_string())?;
            let at = data.iter().position(|b| *b == b':').ok_or("bad")?;
            let body: Vec<u8> = data[at + 1..].iter().map(|b| b ^ 0x55).collect();
            read_key(&mut &body[..], out)
        }
    }

    pub(crate) fn paths(dir: &Path, tpm: bool) -> KeyPaths {
        let p = KeyPaths { config: dir.join("etc"), tpm_version: dir.join("tpm_version_major"), tpm_dev: dir.join("tpmrm0") };
        std::fs::create_dir_all(&p.config).unwrap();
        if tpm {
            std::fs::write(&p.tpm_version, "2\n").unwrap();
            std::fs::write(&p.tpm_dev, "").unwrap();
        }
        p
    }

    fn tmp(name: &str) -> crate::fleet::tests::Dir {
        crate::fleet::tests::Dir::new(&format!("ledgerkey-{name}"))
    }

    #[test]
    fn versions_parse() {
        assert_eq!(parse_version("systemd 255 (255.4-1-arch)\n+PAM +AUDIT"), Some(255));
        assert_eq!(parse_version("systemd 251\n"), Some(251));
        assert_eq!(parse_version("udev 255"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn a_key_is_made_once_with_the_tpm_source_and_opens() {
        let t = tmp("make");
        let p = paths(&t.0, true);
        let fake = Fake { version: 255, ..Fake::default() };
        let ledger = t.0.join("ledger");
        assert_eq!(make(&fake, &p, &ledger), Ok(true));
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(p.cred()).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(p.read_source(), Some(KeySource::HostTpm2));
        let first = std::fs::read(p.cred()).unwrap();
        // An existing credential is never written over.
        assert_eq!(make(&fake, &p, &ledger), Ok(false));
        assert_eq!(std::fs::read(p.cred()).unwrap(), first);
        let k1 = open(&fake, &p, |_| {}).unwrap();
        let k2 = open(&fake, &p, |_| {}).unwrap();
        assert_eq!(k1.secret().expose(), k2.secret().expose());
        assert_ne!(k1.secret().expose(), &[0; 32]);
    }

    #[test]
    fn no_tpm_gives_a_host_key() {
        let t = tmp("host");
        let p = paths(&t.0, false);
        let fake = Fake { version: 252, ..Fake::default() };
        assert_eq!(make(&fake, &p, &t.0.join("ledger")), Ok(true));
        assert_eq!(p.read_source(), Some(KeySource::Host));
        assert_eq!(*fake.calls.lock().unwrap(), ["encrypt host"]);
        // TPM version 1 is no TPM 2.0.
        std::fs::write(&p.tpm_version, "1").unwrap();
        std::fs::write(&p.tpm_dev, "").unwrap();
        assert_eq!(p.tpm_source(), Ok(KeySource::Host));
    }

    /// Live check "TPM hidden" (review F-2): sysfs names a TPM 2.0 but
    /// the node is not visible: no key, no fallback to `host`.
    #[test]
    fn a_hidden_tpm_gives_no_key() {
        let t = tmp("hidden");
        let p = paths(&t.0, true);
        std::fs::remove_file(&p.tpm_dev).unwrap();
        let fake = Fake { version: 255, ..Fake::default() };
        let e = make(&fake, &p, &t.0.join("ledger")).unwrap_err();
        assert!(e.to_string().contains("not visible to sockowld"), "{e}");
        assert!(!p.cred().exists() && p.read_source().is_none());
        assert!(fake.calls.lock().unwrap().is_empty(), "nothing sealed");
    }

    /// systemd-creds runs with an empty environment and a fixed PATH.
    #[test]
    fn systemd_creds_gets_a_clean_environment() {
        let c = clean(Path::new("/usr/bin/systemd-creds"));
        let envs: Vec<_> = c.get_envs().map(|(k, v)| (k.to_owned(), v.map(|v| v.to_owned()))).collect();
        assert_eq!(envs, [("PATH".into(), Some("/usr/bin:/bin".into()))]);
    }

    /// Acceptance: a ledger directory with data and no key never gets a
    /// new key.
    #[test]
    fn a_directory_with_data_never_gets_a_new_key() {
        let t = tmp("data");
        let p = paths(&t.0, true);
        let fake = Fake { version: 255, ..Fake::default() };
        let ledger = t.0.join("ledger");
        std::fs::create_dir_all(&ledger).unwrap();
        std::fs::write(ledger.join("journal"), b"x").unwrap();
        assert_eq!(make(&fake, &p, &ledger), Err(KeyError::NoKeyForData));
        assert!(!p.cred().exists());
        assert!(fake.calls.lock().unwrap().is_empty(), "systemd-creds not run");
    }

    #[test]
    fn old_systemd_makes_and_opens_nothing() {
        let t = tmp("old");
        let p = paths(&t.0, true);
        let fake = Fake { version: 251, ..Fake::default() };
        assert!(matches!(make(&fake, &p, &t.0.join("ledger")), Err(KeyError::OldSystemd(_))));
        assert!(!p.cred().exists());
        std::fs::write(p.cred(), b"host:x").unwrap();
        assert!(matches!(open(&fake, &p, |_| {}), Err(KeyError::OldSystemd(_))));
    }

    #[test]
    fn decrypt_is_tried_five_times_within_30_seconds() {
        let t = tmp("retry");
        let p = paths(&t.0, false);
        let fake = Fake { version: 255, ..Fake::default() };
        make(&fake, &p, &t.0.join("ledger")).unwrap();
        *fake.fail_decrypts.lock().unwrap() = 4;
        let mut waited = Duration::ZERO;
        assert!(open(&fake, &p, |d| waited += d).is_ok(), "the fifth try works");
        assert!(waited <= Duration::from_secs(30), "{waited:?}");
        *fake.fail_decrypts.lock().unwrap() = 5;
        let e = open(&fake, &p, |_| {}).err().unwrap();
        assert!(e.to_string().contains("after 5 tries: TPM busy"), "{e}");
        // A broken credential is an error, never a panic.
        std::fs::write(p.cred(), b"host:short").unwrap();
        *fake.fail_decrypts.lock().unwrap() = 0;
        assert!(open(&fake, &p, |_| {}).is_err());
        std::fs::remove_file(p.cred()).unwrap();
        assert!(open(&fake, &p, |_| {}).err().unwrap().to_string().contains("missing"));
    }

    #[test]
    fn the_key_must_be_exactly_32_bytes() {
        let mut out = [0u8; 32];
        assert!(read_key(&mut &[1u8; 32][..], &mut out).is_ok());
        assert!(read_key(&mut &[1u8; 31][..], &mut out).is_err());
        assert!(read_key(&mut &[1u8; 33][..], &mut out).is_err());
    }
}
