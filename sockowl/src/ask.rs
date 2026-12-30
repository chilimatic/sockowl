//! Pending questions in ask mode: outbound connections that no rule
//! decides. The kernel drops their packets until the answer is written into
//! its connection state (once) or a rule decides them (scope answers); TCP
//! retransmits then get through.
//!
//! One question per program: a browser opening 200 connections asks once.
//! The question lists the destinations; the answer can cover the whole
//! program, one port, one destination, or only the waiting connections.

use std::{
    collections::VecDeque,
    net::IpAddr,
    time::{Duration, Instant},
};

use sockowl_common::ConnKey;
/// The id of a question: (boot nonce, counter). See the wire type.
pub use sockowl_proto::local::AskId;

use crate::{
    collector::addr,
    rules::{BlockTarget, Dir, Match},
};

/// No answer in this time: deny the waiting connections once.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(30);
/// Questions kept at most; further connections are denied at once.
const MAX_PROMPTS: usize = 64;
/// Destinations per question at most; further ones are denied at once.
const MAX_DESTS: usize = 64;
/// Connections per destination at most.
const MAX_CONNS: usize = 256;

/// What a scope answer covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The program, any destination.
    Program,
    /// The program, this protocol and port, any host.
    Port,
    /// The program, this address, protocol and port.
    Destination,
}

impl Scope {
    pub const ALL: [Scope; 3] = [Scope::Program, Scope::Port, Scope::Destination];

    pub fn label(self) -> &'static str {
        match self {
            Scope::Program => "program",
            Scope::Port => "port",
            Scope::Destination => "destination",
        }
    }

    /// The next scope in `step` direction, wrapping around.
    pub fn step(self, step: isize) -> Scope {
        let i = Scope::ALL.iter().position(|s| *s == self).unwrap_or(0) as isize;
        Scope::ALL[(i + step).rem_euclid(Scope::ALL.len() as isize) as usize]
    }
}

/// One remote end a program wants to reach.
#[derive(Clone, Debug, PartialEq)]
pub struct Dest {
    pub remote: IpAddr,
    pub port: u16,
    pub proto: u8,
    /// DNS name of the remote address, if known.
    pub host: Option<String>,
    pub conns: Vec<ConnKey>,
}

/// One question: a program wants to connect.
#[derive(Clone, Debug, PartialEq)]
pub struct Prompt {
    /// Names the question in answers. Never reused, also not after a
    /// restart: it holds the boot nonce of the monitor.
    pub id: AskId,
    pub pid: u32,
    pub comm: String,
    /// Empty if the process is unknown (forwarded traffic has no local
    /// socket) or was gone before sockowl could read it. Then rules cannot
    /// name the program: only the port and destination scopes work.
    pub exe: String,
    /// The exact path of `exe` (`ProcDetails::path`): the rule of an
    /// answer names it. None if no rule can name the file; only the
    /// monitor knows it (a UI's copy has None).
    pub path: Option<String>,
    pub user: String,
    pub dests: Vec<Dest>,
    pub since: Instant,
    /// Destination the "once" answers and the destination scope use.
    pub selected: usize,
    pub scope: Scope,
}

impl Prompt {
    fn same_program(&self, exe: &str, path: Option<&str>, pid: u32) -> bool {
        // Without an exe the pid is all that identifies the process. Two
        // files that show the same path are two programs.
        if exe.is_empty() { self.exe.is_empty() && self.pid == pid } else { self.exe == exe && self.path.as_deref() == path }
    }

    pub fn conns(&self) -> usize {
        self.dests.iter().map(|d| d.conns.len()).sum()
    }

    pub fn selected_dest(&self) -> Option<&Dest> {
        self.dests.get(self.selected)
    }

    /// The rule match for the current scope. Without an exe the rule
    /// covers every process, and the program scope (which would be "all
    /// traffic") gives None. The question is about outbound connections,
    /// so the rule is too: an answer never opens inbound traffic (from
    /// source port 53, or to the program's listeners).
    pub fn rule_match(&self) -> Option<Match> {
        let exe = (!self.exe.is_empty()).then(|| self.exe.clone());
        let d = self.selected_dest()?;
        let dir = Some(Dir::Out);
        Some(match self.scope {
            Scope::Program if exe.is_none() => return None,
            Scope::Program => Match { exe, dir, ..Match::default() },
            Scope::Port => Match { exe, dir, proto: Some(d.proto), ports: Some((d.port, d.port)), ..Match::default() },
            Scope::Destination => Match {
                exe,
                dir,
                proto: Some(d.proto),
                ports: Some((d.port, d.port)),
                ..Match::from(BlockTarget::host(d.remote))
            },
        })
    }

    pub fn move_selection(&mut self, step: isize) {
        let n = self.dests.len() as isize;
        if n > 0 {
            self.selected = (self.selected as isize + step).clamp(0, n - 1) as usize;
        }
    }

    /// Removes the destinations `decided` says are now decided by a rule.
    /// Returns their connections.
    pub fn drop_decided(&mut self, decided: impl Fn(&Dest) -> bool) -> Vec<ConnKey> {
        let mut out = Vec::new();
        self.dests.retain(|d| {
            let gone = decided(d);
            if gone {
                out.extend_from_slice(&d.conns);
            }
            !gone
        });
        self.selected = self.selected.min(self.dests.len().saturating_sub(1));
        out
    }
}

pub fn remote(key: &ConnKey) -> IpAddr {
    addr(key.family, &key.remote_addr, 0).ip()
}

/// What a new connection did to the questions.
#[derive(Debug, PartialEq)]
pub enum Added {
    /// A new question.
    New,
    /// Joined an open question (or was already in it).
    Joined,
    /// Too many open questions or destinations: deny this connection now.
    Full,
}

/// Answers kept for a late answer of a controller (step S24): the first
/// valid answer wins, a later one gets a `conflict` with this record.
pub const MAX_CLOSED: usize = 256;

/// An answer that closed a destination of a question.
#[derive(Clone, Debug, PartialEq)]
pub struct Closed {
    pub id: AskId,
    pub dest: sockowl_proto::local::DestId,
    /// Who answered: `ask` for a local user, `controller` for a fleet
    /// write.
    pub by: sockowl_proto::local::Origin,
    pub answer: sockowl_proto::local::Answer,
    /// The rule the answer made; None for an answer once.
    pub rule: Option<sockowl_proto::ledger::LedgerRuleV1>,
}

#[derive(Default)]
pub struct Asks {
    /// Oldest first; the first is the one shown.
    pub pending: VecDeque<Prompt>,
    /// The newest answers, at most [`MAX_CLOSED`], oldest first.
    pub closed: VecDeque<Closed>,
    /// The boot nonce in every id: random per start of the monitor.
    boot: u64,
    next_id: u64,
}

impl Asks {
    /// Questions whose ids carry boot nonce `boot`. Use `boot_nonce`.
    pub fn new(boot: u64) -> Asks {
        Asks { boot, ..Asks::default() }
    }

    pub fn boot(&self) -> u64 {
        self.boot
    }

    /// Keeps an answer for later answers to the same destination.
    pub fn close(&mut self, c: Closed) {
        if self.closed.len() >= MAX_CLOSED {
            self.closed.pop_front();
        }
        self.closed.push_back(c);
    }

    /// The answer that closed destination `dest` of question `id`: its
    /// own answer, or else a rule of an answer to the same question (a
    /// rule decides the other destinations it covers too).
    #[cfg_attr(not(feature = "fleet"), allow(dead_code))]
    pub fn closed_by(&self, id: AskId, dest: &sockowl_proto::local::DestId) -> Option<&Closed> {
        self.closed
            .iter()
            .find(|c| c.id == id && c.dest == *dest)
            .or_else(|| self.closed.iter().find(|c| c.id == id && c.rule.is_some()))
    }

    /// Adds a connection of process `pid` running `exe`. `info` describes
    /// the process; its dests are ignored. `host` names the remote end.
    pub fn add(&mut self, key: ConnKey, info: Prompt, host: Option<String>) -> Added {
        let (remote, port, proto) = (remote(&key), key.remote_port, key.proto);
        let new_dest = || Dest { remote, port, proto, host: host.clone(), conns: vec![key] };
        if let Some(q) = self.pending.iter_mut().find(|q| q.same_program(&info.exe, info.path.as_deref(), info.pid)) {
            let full = q.dests.len() >= MAX_DESTS;
            match q.dests.iter_mut().find(|d| d.remote == remote && d.port == port && d.proto == proto) {
                Some(d) => {
                    if !d.conns.contains(&key) {
                        // Not kept: no answer or timeout would reach it.
                        if d.conns.len() >= MAX_CONNS {
                            return Added::Full;
                        }
                        d.conns.push(key);
                    }
                }
                None if full => return Added::Full,
                None => q.dests.push(new_dest()),
            }
            return Added::Joined;
        }
        if self.pending.len() >= MAX_PROMPTS {
            return Added::Full;
        }
        // An unknown process cannot get a program rule: start at port.
        let scope = if info.exe.is_empty() { Scope::Port } else { Scope::Program };
        self.next_id += 1;
        let id = AskId { boot: self.boot, n: self.next_id };
        self.pending.push_back(Prompt { id, dests: vec![new_dest()], selected: 0, scope, ..info });
        Added::New
    }

    /// Takes the questions older than ASK_TIMEOUT.
    pub fn expired(&mut self, now: Instant) -> Vec<Prompt> {
        let (old, keep): (Vec<_>, Vec<_>) =
            self.pending.drain(..).partition(|p| now.duration_since(p.since) >= ASK_TIMEOUT);
        self.pending = keep.into();
        old
    }
}

/// A random boot nonce, never 0: questions of an older wire version upcast
/// with nonce 0 and must never match.
pub fn boot_nonce() -> std::io::Result<u64> {
    loop {
        let mut b = [0; 8];
        getrandom::fill(&mut b).map_err(std::io::Error::other)?;
        let n = u64::from_ne_bytes(b);
        if n != 0 {
            return Ok(n);
        }
    }
}

// The wire form of a question carries its age, not the `Instant`: an
// `Instant` means something only inside one process.

impl From<&Prompt> for sockowl_proto::local::Prompt {
    fn from(p: &Prompt) -> Self {
        Self {
            id: p.id,
            pid: p.pid,
            comm: p.comm.as_str().into(),
            exe: p.exe.as_str().into(),
            user: p.user.as_str().into(),
            dests: p
                .dests
                .iter()
                .map(|d| sockowl_proto::local::Dest {
                    remote: d.remote,
                    port: d.port,
                    proto: d.proto,
                    host: d.host.as_deref().map(Into::into),
                    conns: d.conns.iter().map(crate::collector::conn_key).collect(),
                })
                .collect(),
            since: p.since.elapsed().as_millis() as u64,
            selected: p.selected as u64,
            scope: p.scope.into(),
        }
    }
}

impl From<sockowl_proto::local::Prompt> for Prompt {
    fn from(w: sockowl_proto::local::Prompt) -> Self {
        let now = Instant::now();
        Prompt {
            id: w.id,
            pid: w.pid,
            comm: w.comm.shown(),
            exe: w.exe.shown(),
            path: None,
            user: w.user.shown(),
            dests: w
                .dests
                .into_iter()
                .map(|d| Dest {
                    remote: d.remote,
                    port: d.port,
                    proto: d.proto,
                    host: d.host.map(|h| h.shown()),
                    conns: d.conns.into_iter().map(crate::collector::from_conn_key).collect(),
                })
                .collect(),
            since: now.checked_sub(Duration::from_millis(w.since)).unwrap_or(now),
            selected: usize::try_from(w.selected).unwrap_or(usize::MAX),
            scope: w.scope.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use sockowl_common::IPPROTO_TCP;

    use super::*;

    fn key(last: u8, local_port: u16, remote_port: u16) -> ConnKey {
        let mut k = ConnKey { family: 4, proto: IPPROTO_TCP, local_port, remote_port, ..Default::default() };
        k.remote_addr[..4].copy_from_slice(&[93, 184, 215, last]);
        k
    }

    pub fn info(exe: &str, pid: u32, since: Instant) -> Prompt {
        Prompt {
            id: AskId { boot: 0, n: 0 },
            pid,
            comm: "firefox".into(),
            exe: exe.into(),
            path: (!exe.is_empty()).then(|| exe.into()),
            user: "j".into(),
            dests: Vec::new(),
            since,
            selected: 0,
            scope: Scope::Program,
        }
    }

    #[test]
    fn one_question_per_program() {
        let t0 = Instant::now();
        let mut a = Asks::default();
        let ff = "/usr/lib/firefox/firefox";
        assert_eq!(a.add(key(14, 1, 443), info(ff, 10, t0), None), Added::New);
        assert_eq!(a.add(key(14, 2, 443), info(ff, 11, t0), None), Added::Joined, "other pid, same exe");
        assert_eq!(a.add(key(14, 2, 443), info(ff, 10, t0), None), Added::Joined, "duplicate");
        assert_eq!(a.add(key(15, 3, 443), info(ff, 10, t0), Some("cdn.example".into())), Added::Joined);
        assert_eq!(a.add(key(14, 4, 80), info(ff, 10, t0), None), Added::Joined);
        let p = &a.pending[0];
        assert_eq!((a.pending.len(), p.dests.len(), p.conns()), (1, 3, 4));
        assert_eq!(p.dests[1].host.as_deref(), Some("cdn.example"));
        // Unknown exe: only the same pid joins.
        assert_eq!(a.add(key(16, 1, 1), info("", 20, t0), None), Added::New);
        assert_eq!(a.add(key(16, 2, 1), info("", 21, t0), None), Added::New);
    }

    #[test]
    fn ids_carry_the_boot_nonce() {
        let t0 = Instant::now();
        let mut a = Asks::new(42);
        a.add(key(14, 1, 443), info("/bin/a", 1, t0), None);
        a.add(key(14, 1, 443), info("/bin/b", 1, t0), None);
        let ids: Vec<_> = a.pending.iter().map(|p| p.id).collect();
        assert_eq!(ids, [AskId { boot: 42, n: 1 }, AskId { boot: 42, n: 2 }]);
        assert_ne!(boot_nonce().unwrap(), 0);
    }

    #[test]
    fn scopes_make_matches() {
        let t0 = Instant::now();
        let mut a = Asks::default();
        a.add(key(14, 1, 443), info("/usr/bin/curl", 1, t0), None);
        a.add(key(15, 2, 80), info("/usr/bin/curl", 1, t0), None);
        let p = &mut a.pending[0];
        p.move_selection(5);
        assert_eq!(p.selected, 1, "clamped");
        assert_eq!(p.rule_match().unwrap().to_string(), "out exe /usr/bin/curl");
        p.scope = p.scope.step(1);
        assert_eq!(p.rule_match().unwrap().to_string(), "out exe /usr/bin/curl tcp port 80");
        p.scope = p.scope.step(1);
        assert_eq!(p.rule_match().unwrap().to_string(), "out exe /usr/bin/curl tcp port 80 host 93.184.215.15");
        assert_eq!(p.scope.step(1), Scope::Program, "wraps");
        assert_eq!(Scope::Program.step(-1), Scope::Destination);
        let gone = p.drop_decided(|d| d.port == 80);
        assert_eq!((gone.len(), p.dests.len(), p.selected), (1, 1, 0));
        let mut unknown = info("", 1, t0);
        unknown.dests = p.dests.clone();
        assert_eq!(unknown.rule_match(), None, "no exe: no program rule");
        unknown.scope = Scope::Port;
        assert_eq!(unknown.rule_match().unwrap().to_string(), "out tcp port 443", "any process, outbound only");
        let mut a2 = Asks::default();
        a2.add(key(9, 1, 53), info("", 0, t0), None);
        assert_eq!(a2.pending[0].scope, Scope::Port, "unknown process starts at port scope");
    }

    #[test]
    fn timeout_and_limits() {
        let t0 = Instant::now();
        let mut a = Asks::default();
        for i in 0..MAX_PROMPTS {
            let exe = format!("/bin/p{i}");
            assert_eq!(a.add(key(1, 1, 1), info(&exe, 1, t0 + Duration::from_secs(i as u64)), None), Added::New);
        }
        assert_eq!(a.add(key(1, 1, 1), info("/bin/new", 1, t0), None), Added::Full);
        for port in 2..=MAX_DESTS as u16 {
            assert_eq!(a.add(key(1, 1, port), info("/bin/p0", 1, t0), None), Added::Joined);
        }
        assert_eq!(a.add(key(1, 1, 9999), info("/bin/p0", 1, t0), None), Added::Full, "too many destinations");
        let old = a.expired(t0 + ASK_TIMEOUT + Duration::from_secs(2));
        assert_eq!(old.len(), 3, "asked at 0, 1 and 2 s");
        assert_eq!(a.pending.len(), MAX_PROMPTS - 3);
    }
}
