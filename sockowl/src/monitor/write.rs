//! The write transaction of a rule change (design "Transactions"), driven
//! by the S06 table `sockowl_proto::fsm::WriteFsm`:
//!
//! 1. Received, 2. Verified: a local request was checked by the socket
//!    (uid, group, rule budget) before it got here; a Stuck host refuses
//!    all but `auto` changes (the end of a timed rule).
//! 3. Prepared: the new rules and the kernel table are built and checked
//!    in memory only ([`Prepared`]), with room in the kernel maps for the
//!    switch; nothing else changed.
//! 4. Committed: under the rule lock, the base is compared (a change in
//!    between is a conflict and the prepared table is thrown away), and
//!    the ledger entry is appended with one `fsync`.
//! 5. Applied: still under the lock, the table goes into the inactive
//!    half of the kernel map (after the flip grace time) and `CFG_ACTIVE`
//!    flips; then the lock goes. A failed map write after the entry is
//!    Stuck: the new rules stay (the ledger is the truth), new changes
//!    other than `auto` are refused, and the table is written again from
//!    the fold every [`STUCK_RETRY`] (`retry_kernel`); any later commit
//!    that flips ends Stuck too.
//! 6. Saved: after the unlock, the rules file is written from the fold
//!    with its revision line (fleet host with an open ledger only).
//! 7. Acked: the reply.
//!
//! Every rule change of the host (the local UI, ask answers, learn mode,
//! timers, profile loads, the rules file watch, and the fleet from S23)
//! goes through [`Monitor::prepare`] and [`Monitor::commit`], so two
//! changes never write the inactive half one after the other.
//!
//! A fleet write (S23) runs its request with a [`WriteGate`] set, only
//! inside [`Monitor::with_gate`]: in step 3 `prepare` makes the change as
//! the controller (the origin of the entry and of the new rules), checks
//! `base_rev` (check 11), decides the class by the rule diff
//! ([`classify`], check 8) and keeps free rule slots for local changes
//! and the controller key, before anything is committed. The outcome of
//! the transaction (applied or refused) is recorded in the gate.
//!
//! Invariant 8 by structure: the lock is a `MutexGuard` (not `Send`, so
//! no `await` and no other thread can hold it), taken and dropped inside
//! `commit` and `retry_kernel`, which make no socket call and wait for no
//! person.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use sockowl_proto::fsm::{Machine, WriteEvent, WriteFsm, WriteState};
use sockowl_proto::ledger::RevisionV1;

use super::*;
use crate::probe::Table;

/// Time between two kernel writes of a Stuck transaction.
pub(crate) const STUCK_RETRY: Duration = Duration::from_secs(10);

/// The reply while the host is Stuck.
pub(crate) const STUCK: &str =
    "the kernel table differs from the rule history (a kernel map write failed): rule changes are refused until a retry works";

/// The one lock of every rule change.
#[derive(Clone, Default)]
pub(crate) struct RuleLock(Arc<Mutex<()>>);

/// The rule lock, held from the compare of step 4 to the flip of step 5.
pub(crate) struct Locked<'a>(#[allow(dead_code)] MutexGuard<'a, ()>);

impl RuleLock {
    fn lock(&self) -> Locked<'_> {
        // A poisoned lock guards no data: the next change may go on.
        Locked(self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

// `Locked` is not `Send` (invariant 8): this fails to compile if it were.
trait AmbiguousIfSend<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfSend<()> for T {}
impl<T: ?Sized + Send> AmbiguousIfSend<u8> for T {}
const _: fn() = || {
    let _ = <Locked<'static> as AmbiguousIfSend<_>>::some_item;
};

/// Where a test stops `sockowld` as a crash would (test hooks; outside
/// tests nothing stops there).
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CrashAt {
    Prepared,
    Committed,
    /// The inactive half is written, the flip did not happen.
    Inactive,
    Applied,
    Saved,
}

/// The reply of a crash hook (tests only).
#[cfg(test)]
pub(crate) const CRASHED: &str = "test crash";

/// The state of one transaction, moved only along the S06 table.
#[derive(Debug)]
pub(crate) struct Tx(WriteState);

impl Tx {
    fn step(&mut self, e: WriteEvent) {
        match WriteFsm::transition(self.0, e) {
            Ok(s) => self.0 = s,
            // A bug of this module; the table is the design.
            Err(_) => debug_assert!(false, "write transaction: {e:?} from {:?}", self.0),
        }
    }

    #[cfg(all(test, feature = "fleet"))]
    pub(crate) fn state(&self) -> WriteState {
        self.0
    }
}

/// A fleet write being carried out (step S23), set on the monitor while
/// its request runs: see the module documentation.
#[cfg_attr(not(feature = "fleet"), allow(dead_code))]
#[derive(Debug)]
pub(crate) struct WriteGate {
    /// The controller's member name: the origin of the change.
    pub(crate) name: String,
    /// The controller key signed the write too.
    pub(crate) controller_key: bool,
    /// The host is read-only (outdated or expired): only narrowing
    /// writes and removals.
    pub(crate) read_only: bool,
    /// The revision counter the write is based on; a change of rules
    /// without one is refused.
    pub(crate) base_rev: Option<u64>,
    /// An ask answer: the ask id binds it, not `base_rev` (S24, owner
    /// decision): a `base_rev` that differs does not refuse it.
    pub(crate) answer: bool,
    /// `ReplaceRules`: the rules keep the origins the set names (a revert
    /// gives the baseline's hash); the entry is the controller's all the
    /// same.
    pub(crate) keep_origins: bool,
    /// Write transactions prepared for this write: a write is one.
    pub(crate) prepared: u32,
    /// The result of its transaction: None when the request made none
    /// (it was refused before, or changes no rules).
    pub(crate) outcome: Option<bool>,
    /// The write was refused because `base_rev` is not the revision
    /// counter: the answer is a `conflict`, not an ack.
    pub(crate) conflict: bool,
}

impl WriteGate {
    /// The gate of a write of controller `name`.
    #[cfg_attr(not(feature = "fleet"), allow(dead_code))]
    pub(crate) fn new(name: String, controller_key: bool, read_only: bool, base_rev: Option<u64>) -> WriteGate {
        WriteGate { name, controller_key, read_only, base_rev, answer: false, keep_origins: false, prepared: 0, outcome: None, conflict: false }
    }
}

/// Rule slots (of `MAX_RULES`), program slots and limit slots that a
/// write with only the request key never takes: they stay for local
/// changes and writes with the controller key.
pub(crate) const RULE_HEADROOM: usize = 32;

/// Most rules a write with only the request key adds
/// (`sockowl_fleet::write::MAX_NARROWING_RULES`, checked equal in
/// `fleet.rs`).
pub(crate) const MAX_NARROWING_RULES: usize = 16;

/// Is `ip/len` an address narrow enough for a deny rule without the
/// controller key: IPv4 /24 or longer, a v4-mapped IPv6 /120 or longer,
/// other IPv6 /48 or longer? Shorter prefixes, split in parts, would deny
/// every address.
fn specific(ip: &std::net::IpAddr, len: u8) -> bool {
    match ip {
        std::net::IpAddr::V4(_) => len >= 24,
        std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => len >= 120,
        std::net::IpAddr::V6(_) => len >= 48,
    }
}

/// Is host pattern `p` (normal form, `rules::host_pattern`) narrow enough
/// for a block without the controller key? Its base (without `*.`) has
/// at least 2 labels, and at least 3 when the last label is a 2-letter
/// country code and the one before it has at most 3 characters (`co.uk`,
/// `com.au`, `co.jp`: a suffix, not a domain). So `*.com` or `*.co.uk`,
/// which block a whole top-level domain, need the controller key.
fn specific_host(p: &str) -> bool {
    let labels: Vec<&str> = p.strip_prefix("*.").unwrap_or(p).split('.').collect();
    match labels.as_slice() {
        [.., second, last] if last.len() == 2 && second.len() <= 3 => labels.len() >= 3,
        _ => labels.len() >= 2,
    }
}

/// What a change does to the rules, for the class of a fleet write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiffClass {
    /// Nothing that the class looks at changed.
    Same,
    /// Only added deny rules that name a program or a specific address
    /// (`specific`), added host blocks of a specific name
    /// (`specific_host`), and added or lowered limits.
    Narrowing,
    /// Only removed rules, host blocks, host block lists and limits.
    Removal,
    /// Anything else: an allow or ask rule, a deny rule for every program
    /// and every address, a changed or moved rule, the default, a raised
    /// limit, the profile, the alerts, or a mix of additions and
    /// removals.
    Other,
}

/// The class of the change from `before` to `after` (check 8, second
/// half). Rules, host blocks and lists are matched by id, limits by exe;
/// hit counters and learned addresses do not count.
pub(crate) fn classify(before: &Rules, after: &Rules) -> DiffClass {
    use std::collections::{HashMap, HashSet};
    let (mut narrow, mut removed, mut other) = (false, false, false);

    // Rules: the ones in both keep their content and their order.
    let same_rule = |a: &rules::Rule, b: &rules::Rule| {
        (a.action, &a.m, &a.comment, a.temporary, a.until, &a.origin) == (b.action, &b.m, &b.comment, b.temporary, b.until, &b.origin)
    };
    let after_ids: HashSet<u32> = after.rules.iter().map(|r| r.id).collect();
    let before_by: HashMap<u32, &rules::Rule> = before.rules.iter().map(|r| (r.id, r)).collect();
    let kept_before: Vec<u32> = before.rules.iter().filter(|r| after_ids.contains(&r.id)).map(|r| r.id).collect();
    let kept_after: Vec<u32> = after.rules.iter().filter(|r| before_by.contains_key(&r.id)).map(|r| r.id).collect();
    other |= kept_before != kept_after;
    removed |= kept_before.len() < before.rules.len();
    for r in &after.rules {
        match before_by.get(&r.id) {
            Some(b) => other |= !same_rule(b, r),
            None => {
                let named = r.m.exe.is_some() || r.m.net.is_some_and(|(ip, len)| specific(&ip, len));
                if r.action == rules::Action::Deny && named {
                    narrow = true;
                } else {
                    other = true;
                }
            }
        }
    }

    other |= before.default != after.default;
    other |= before.profile != after.profile || before.alerts != after.alerts || before.profiles_dir != after.profiles_dir;

    // Host blocks: added ones narrow, removed ones are removals.
    let host = |h: &rules::HostBlock| (h.id, h.pattern.clone(), h.comment.clone());
    let hb: Vec<_> = before.hosts.iter().map(host).collect();
    let ha: Vec<_> = after.hosts.iter().map(host).collect();
    let (kept_b, kept_a): (Vec<_>, Vec<_>) = (hb.iter().filter(|h| ha.contains(h)).collect(), ha.iter().filter(|h| hb.contains(h)).collect());
    other |= kept_b != kept_a;
    removed |= kept_b.len() < hb.len();
    for h in ha.iter().filter(|h| !hb.contains(h)) {
        if specific_host(&h.1) {
            narrow = true;
        } else {
            other = true;
        }
    }

    // Host block lists: only removals; a new or reloaded list is other.
    let same_list = |a: &rules::Blocklist, b: &rules::Blocklist| {
        (a.id, &a.path, &a.comment, &a.url) == (b.id, &b.path, &b.comment, &b.url) && std::sync::Arc::ptr_eq(&a.names, &b.names)
    };
    let kept_lists: Vec<&rules::Blocklist> = before.blocklists.iter().filter(|b| after.blocklists.iter().any(|a| a.id == b.id)).collect();
    removed |= kept_lists.len() < before.blocklists.len();
    other |= after.blocklists.len() != kept_lists.len() || !kept_lists.iter().zip(&after.blocklists).all(|(b, a)| same_list(b, a));

    // Limits by exe: new or lower narrows, gone is a removal, higher or
    // one direction less is other.
    for b in &before.limits {
        match after.limits.iter().find(|a| a.exe == b.exe) {
            None => removed = true,
            Some(a) => {
                other |= a.comment != b.comment;
                for (old, new) in [(b.up_mb, a.up_mb), (b.down_mb, a.down_mb)] {
                    match (old, new) {
                        (Some(o), Some(n)) if n < o => narrow = true,
                        (Some(o), Some(n)) if n > o => other = true,
                        (Some(_), Some(_)) | (None, None) => {}
                        (None, Some(_)) => narrow = true,
                        (Some(_), None) => other = true,
                    }
                }
            }
        }
    }
    narrow |= after.limits.iter().any(|a| !before.limits.iter().any(|b| b.exe == a.exe));

    match (other, narrow, removed) {
        (true, _, _) | (false, true, true) => DiffClass::Other,
        (false, true, false) => DiffClass::Narrowing,
        (false, false, true) => DiffClass::Removal,
        (false, false, false) => DiffClass::Same,
    }
}

/// Checks 11 and 8 of a fleet write on its prepared change, `before` to
/// `after`: refused unless the write is based on the current revision,
/// the class fits the keys and the host, and a write with only the
/// request key adds at most `MAX_NARROWING_RULES` rules and leaves the
/// last `RULE_HEADROOM` slots free. A change that changes nothing is
/// checked the same way (an ack on a stale revision would be wrong).
fn gate(g: &mut WriteGate, class: DiffClass, counter: Option<u64>, before: &Rules, after: &Rules) -> Result<(), String> {
    g.prepared += 1;
    if g.prepared > 1 {
        return Err("one write makes one change".into());
    }
    match (g.base_rev, counter) {
        (Some(b), Some(c)) if b == c || g.answer => {}
        (Some(b), Some(c)) => {
            g.conflict = true;
            return Err(format!("conflict: based on revision {b}, the host is at {c}"));
        }
        (None, _) => return Err("a change of rules needs base_rev".into()),
        (Some(_), None) => return Err("the ledger is not open".into()),
    }
    let narrowing = matches!(class, DiffClass::Narrowing | DiffClass::Same);
    if !narrowing && !g.controller_key {
        return Err(format!("the change is not narrowing ({class:?}): it needs the controller key"));
    }
    if g.read_only && !matches!(class, DiffClass::Narrowing | DiffClass::Removal | DiffClass::Same) {
        return Err("this host is read-only (outdated, expired, suspended or removed): only narrowing writes and removals".into());
    }
    if !g.controller_key {
        let added = after.rules.iter().filter(|r| !before.rules.iter().any(|b| b.id == r.id)).count();
        if added > MAX_NARROWING_RULES {
            return Err(format!("{added} rules in one write: more than {} need the controller key", MAX_NARROWING_RULES));
        }
        let cap = sockowl_common::MAX_RULES as usize - RULE_HEADROOM;
        let full = |b: usize, a: usize| a > b && a > cap;
        if full(before.rules.len(), after.rules.len()) || full(before.exe_ids().len(), after.exe_ids().len()) || full(before.limits.len(), after.limits.len()) {
            return Err(format!("the last {RULE_HEADROOM} rule slots are for local changes and the controller key"));
        }
        let hosts_full = after.hosts.len() > before.hosts.len() && after.hosts.len() > rules::MAX_HOST_BLOCKS - RULE_HEADROOM;
        if hosts_full {
            return Err(format!("the last {RULE_HEADROOM} host block slots are for local changes and the controller key"));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn gate_for_test(g: &mut WriteGate, class: DiffClass, counter: Option<u64>, before: &Rules, after: &Rules) -> Result<(), String> {
    gate(g, class, counter, before, after)
}

#[cfg_attr(not(feature = "fleet"), allow(dead_code))]
impl<K: Kernel> Monitor<K> {
    /// Runs `f` with the gate of a fleet write set; after `f` the gate is
    /// gone again, whatever `f` did. The gate as `f` left it (its outcome).
    pub(crate) fn with_gate<T>(&mut self, g: WriteGate, f: impl FnOnce(&mut Self) -> T) -> (T, Option<WriteGate>) {
        let before = self.write_gate.replace(g);
        debug_assert!(before.is_none(), "a fleet write inside a fleet write");
        let r = f(self);
        (r, self.write_gate.take())
    }

    /// Carries out the request of a checked fleet write as the
    /// controller of `g`: Ok when it was done, Err when it was refused
    /// (the request's own checks, the write transaction, a capture or a
    /// device action that failed). A rule change is done when its write
    /// transaction is (`WriteGate::outcome`), never by its message. The
    /// match has no wildcard arm.
    ///
    /// Also whether it was refused as a conflict (`WriteGate::conflict`:
    /// its `base_rev` is not the revision counter).
    pub(crate) fn fleet_request(&mut self, req: Request, g: WriteGate) -> (Result<String, String>, bool) {
        let name = g.name.clone();
        let off = || "device discovery is off (sockowld --no-devices)".to_string();
        let (r, g) = self.with_gate(g, |m| match req {
            Request::ToggleBlock(_)
            | Request::RemoveRule { .. }
            | Request::SetRuleTimer { .. }
            | Request::BlockHost { .. }
            | Request::RemoveHost(_)
            | Request::ReloadBlocklists
            | Request::SetLimit { .. }
            | Request::AddRules { .. } => {
                let msg = m.request_as(req, &name);
                match m.write_gate.as_ref().and_then(|g| g.outcome) {
                    Some(true) => Ok(msg),
                    Some(false) | None => Err(msg),
                }
            }
            Request::Answer { question, exe, dest, scope, answer } => m.answer(question, &exe, dest, scope, answer, &name),
            Request::StartCapture { target, replace } => {
                m.start_capture(target, replace).map(|()| "capture started".to_string()).map_err(|e| format!("capture failed: {e:#}"))
            }
            Request::StopCapture { id } => m.stop_capture(id).map(|_| "capture stopped".to_string()),
            Request::ScanDevices => m.discovery.as_mut().ok_or_else(off)?.scan(),
            Request::WakeDevice(mac) => m.discovery.as_ref().ok_or_else(off)?.wake(mac),
            Request::CheckPorts(mac) => m.discovery.as_ref().ok_or_else(off)?.check_ports(mac),
            Request::LoadProfile(_)
            | Request::SaveRules
            | Request::DeliverManifest(_)
            | Request::ReadVerifiedHead
            | Request::RestartKeepRules
            | Request::OpenLedger
            | Request::FleetWrite(_)
            | Request::FleetBeacon(_) => Err("not a fleet write".into()),
        });
        (r, g.is_some_and(|g| g.conflict))
    }

    /// `ReplaceRules` of a fleet write (S24): `set` in place of the rules
    /// in one write transaction, checked by the gate like every rule
    /// change. Ok when it was done (or recorded while Stuck).
    pub(crate) fn fleet_replace_rules(&mut self, set: &sockowl_proto::ledger::RuleSetV2, mut g: WriteGate) -> (Result<String, String>, bool) {
        // A fleet write keeps or removes the lists of the host; a new one,
        // or one with another path or URL, must pass `check_fleet_list`.
        // An end time has the cap of `set_rule_timer`.
        let latest = rules::unix_now().saturating_add(super::ruleset::MAX_RULE_TIMER_SECS);
        if set.rules.iter().any(|r| r.until.is_some_and(|u| u > latest)) {
            return (Err(format!("an end time more than {} days ahead", super::ruleset::MAX_RULE_TIMER_SECS / 86_400)), false);
        }
        for l in &set.lists {
            let (p, u) = (crate::proto::kept(l.path.clone()), crate::proto::kept(l.url.clone()));
            if !self.rules.blocklists.iter().any(|b| b.path == p && b.url == u)
                && let Err(e) = super::ruleset::check_fleet_list(&p, &u)
            {
                return (Err(e), false);
            }
        }
        g.keep_origins = true;
        let n = set.rules.len();
        let read = super::list_reader(self.rules.blocklist_names());
        let (msg, g) = self.with_gate(g, |m| {
            m.change_rules_checked(&rules::Origin::default(), |r| r.set_ledger_set(set, read).map(|()| format!("rules replaced: {n} rules")))
        });
        let conflict = g.as_ref().is_some_and(|g| g.conflict);
        let r = match (msg, g.and_then(|g| g.outcome)) {
            (Ok(msg), Some(true)) => Ok(msg),
            (Ok(msg) | Err(msg), _) => Err(msg),
        };
        (r, conflict)
    }

    /// `AcceptBaseline` of a fleet write (S24): a `control` entry that
    /// changes no rule and raises the counter, under the rule lock. The
    /// write must be based on the revision counter, and `rev` must be the
    /// host's revision now; else a conflict (`WriteGate::conflict`).
    pub(crate) fn fleet_accept_baseline(&mut self, rev: &RevisionV1, g: &mut WriteGate) -> Result<String, String> {
        let lock = self.rule_lock.clone();
        let _held = lock.lock();
        if self.kernel_stale {
            return Err(format!("rule change refused: {STUCK}"));
        }
        let Some(l) = self.ledger.as_mut() else {
            return Err("the ledger is not open".into());
        };
        let now = l.revision();
        if g.base_rev != Some(now.counter) || *rev != now {
            g.conflict = true;
            return Err(format!("conflict: the host is at revision {} {}, not {} {}", now.counter, now.hash, rev.counter, rev.hash));
        }
        let by = rules::Origin::Controller { name: g.name.clone() };
        let after = l.accept(&by, rev)?;
        Ok(format!("baseline accepted: revision {} {}, now {}", rev.counter, rev.hash, after.counter))
    }
}

/// A rule change built and checked in memory (step 3): nothing in the
/// ledger, the kernel or the file changed. Dropping it throws it away.
pub(crate) struct Prepared {
    pub(crate) tx: Tx,
    by: rules::Origin,
    /// The rules this change starts from: a commit refuses when they
    /// changed since (`rules_seq`, and the ledger revision on a fleet host).
    base_seq: u64,
    base_rev: Option<RevisionV1>,
    rules: Rules,
    table: Table,
    /// The rules file the rules come from from now on (a profile load).
    path: Option<PathBuf>,
    msg: String,
}

impl<K: Kernel> Monitor<K> {
    /// Steps 1 to 3: `edit` on a copy of the rules, and the kernel table
    /// built from it. Err: refused, nothing changed.
    pub(crate) fn prepare(
        &mut self,
        by: &rules::Origin,
        path: Option<PathBuf>,
        edit: impl FnOnce(&mut Rules) -> Result<String, String>,
    ) -> Result<Prepared, String> {
        let mut tx = Tx(WriteState::Received);
        // A fleet write: the change is the controller's, whatever the
        // request would name.
        let fleet_by = self.write_gate.as_ref().map(|g| rules::Origin::Controller { name: g.name.clone() });
        let by = fleet_by.as_ref().unwrap_or(by);
        // Stuck: only `auto` changes (a timed rule that ends) go on, so a
        // temporary rule never outlives its end. Their commit writes the
        // whole table, which ends Stuck when it works.
        if self.kernel_stale && !matches!(by, rules::Origin::Auto { .. }) {
            tx.step(WriteEvent::Refuse);
            return Err(format!("rule change refused: {STUCK}"));
        }
        tx.step(WriteEvent::Verify);
        // Positions change below: the copy keeps the hits counted so far
        // as its base. The live rules keep theirs: their kernel counters
        // reset only when a new table is flipped in.
        self.refresh_hits();
        let mut rules = self.rules.clone();
        for r in &mut rules.rules {
            r.hits_base = r.hits;
        }
        // A failed edit can have changed some rules of the copy already (a
        // rules file that fails at its third rule): none of it counts.
        let msg = edit(&mut rules).inspect_err(|_| tx.step(WriteEvent::Refuse))?;
        if fleet_by.is_some() {
            // New rules are the controller's too (not in a `ReplaceRules`,
            // whose set names them); then checks 8 and 11.
            let keep = self.write_gate.as_ref().is_some_and(|g| g.keep_origins);
            let new: Vec<u32> = rules.rules.iter().map(|r| r.id).filter(|id| !self.rules.rules.iter().any(|o| o.id == *id)).collect();
            for id in new.into_iter().filter(|_| !keep) {
                rules.set_origin(id, by.clone());
            }
            let class = classify(&self.rules, &rules);
            let counter = self.ledger.as_ref().map(|l| l.revision().counter);
            if let Some(g) = self.write_gate.as_mut() {
                gate(g, class, counter, &self.rules, &rules).inspect_err(|_| tx.step(WriteEvent::Refuse))?;
            }
        }
        let table = Table::build(rules.entries(), rules.exe_ids(), rules.default.kernel())
            .and_then(|t| self.probe.fits(&t).map(|()| t))
            .map_err(|e| {
                tx.step(WriteEvent::Refuse);
                format!("rule update failed: {e:#}")
            })?;
        tx.step(WriteEvent::Prepare);
        let base_rev = self.ledger.as_ref().map(|l| l.revision());
        Ok(Prepared { tx, by: by.clone(), base_seq: self.rules_seq, base_rev, rules, table, path, msg })
    }

    /// Steps 4 to 7 of a prepared change. Ok (the message may end in
    /// warnings) when the new rules are in force or recorded (Stuck), Err
    /// when the old rules stay.
    pub(crate) fn commit(&mut self, p: Prepared) -> Result<String, String> {
        let Prepared { mut tx, by, base_seq, base_rev, rules, table, path, msg } = p;
        let lock = self.rule_lock.clone();
        let held = lock.lock();
        if base_seq != self.rules_seq || base_rev != self.ledger.as_ref().map(|l| l.revision()) {
            tx.step(WriteEvent::Conflict);
            return Err("rule change conflict: the rules changed since it was prepared; nothing changed".into());
        }
        // A refused entry (full disk, ledger not open yet) ends the
        // transaction here: nothing changed.
        let recorded = self.record_change(&by, &rules).map_err(|e| format!("rule change refused: {e}"))?;
        tx.step(WriteEvent::Commit);
        self.crash_hook(CrashAt::Committed)?;
        let old = std::mem::replace(&mut self.rules, rules);
        let old_path = path.map(|p| std::mem::replace(&mut self.rules_path, p));
        // The same table as the live one (a blocklist reload, a comment, an
        // end time): no kernel write and no flip, so the generation and
        // the hit counters stay. Never while Stuck: the kernel differs.
        let same = !self.kernel_stale && self.live_table.as_ref() == Some(&table);
        let written = if same { Ok(()) } else { self.probe.write_inactive(&table) };
        let flip_stage = written.is_ok() && !same;
        if flip_stage {
            self.crash_hook(CrashAt::Inactive)?;
        }
        let flipped = if same { Ok(()) } else { written.and_then(|()| self.probe.flip(&table)) };
        if flip_stage {
            // A failed flip may have made the table live or not.
            self.live_table = flipped.is_ok().then(|| table.clone());
        }
        match flipped {
            Ok(()) if same => {
                tx.step(WriteEvent::Apply);
                self.rules_seq += 1;
                // The kernel counters did not restart: the slots and their
                // bases stay as they were.
                for (n, o) in self.rules.rules.iter_mut().zip(&old.rules) {
                    n.hits_base = o.hits_base;
                }
            }
            Ok(()) => {
                tx.step(WriteEvent::Apply);
                self.rules_seq += 1;
                // A whole table from the fold is in force: no longer Stuck.
                self.kernel_stale = false;
                self.stuck_tried = None;
            }
            // Stuck: the entry is durable, so the new rules stay.
            Err(e) if recorded => {
                tx.step(WriteEvent::MapWriteFailed);
                self.rules_seq += 1;
                self.kernel_stale = true;
                self.stuck_tried = Some(Instant::now());
                return Ok(format!(
                    "{msg}; the kernel table was not written ({e:#}): it differs from the ledger until a retry works, and rule changes are refused until then"
                ));
            }
            // No ledger entry: the change is undone in memory. A failed
            // inactive half never went live; a flip that failed may have
            // made it live (`CFG_ACTIVE` written, the rest not), so the
            // retry writes the old rules again.
            Err(e) => {
                self.rules = old;
                if let Some(p) = old_path {
                    self.rules_path = p;
                }
                if flip_stage {
                    self.kernel_stale = true;
                    self.stuck_tried = Some(Instant::now());
                    return Err(format!("rule update failed: {e:#}; the kernel table is written again within 10 s"));
                }
                return Err(format!("rule update failed: {e:#}"));
            }
        }
        drop(held);
        self.crash_hook(CrashAt::Applied)?;
        let mut warn = self.after_kernel_write();
        // Host blocks and lists are in the ledger's rule set since S24: a
        // change of them is recorded and saved like a rule.
        if recorded && let Some(e) = self.save_fold() {
            warn = Some(e);
        }
        tx.step(WriteEvent::Save);
        self.crash_hook(CrashAt::Saved)?;
        tx.step(WriteEvent::Ack);
        Ok(match warn {
            Some(e) => format!("{msg}; {e}"),
            None => msg,
        })
    }

    /// Stuck: writes the rule table (the fold) to the kernel again, at most
    /// every `STUCK_RETRY`. A message when it worked.
    pub(crate) fn retry_kernel(&mut self, now: Instant) -> Option<String> {
        if !self.kernel_stale || self.stuck_tried.is_some_and(|t| now.saturating_duration_since(t) < STUCK_RETRY) {
            return None;
        }
        self.stuck_tried = Some(now);
        let mut tx = Tx(WriteState::Stuck);
        let lock = self.rule_lock.clone();
        let held = lock.lock();
        // It was built at step 3 already.
        let table = Table::build(self.rules.entries(), self.rules.exe_ids(), self.rules.default.kernel()).ok()?;
        let flipped = self.probe.write_inactive(&table).and_then(|()| self.probe.flip(&table));
        self.live_table = flipped.is_ok().then(|| table.clone());
        flipped.ok()?;
        tx.step(WriteEvent::Apply);
        self.kernel_stale = false;
        self.stuck_tried = None;
        drop(held);
        let warn = [self.after_kernel_write(), self.save_fold()].into_iter().flatten().last();
        tx.step(WriteEvent::Save);
        tx.step(WriteEvent::Ack);
        Some(match warn {
            Some(e) => format!("kernel table written again: it equals the ledger; {e}"),
            None => "kernel table written again: it equals the ledger".into(),
        })
    }

    /// Step 6 on a fleet host with an open ledger: the rules file from the
    /// fold (the rules in force equal it), first line the revision, under
    /// the file lock; a file that names a newer revision of this ledger
    /// stays. An error message if the file was not written (the start
    /// repairs it: the ledger wins over an older own file).
    pub(crate) fn save_fold(&mut self) -> Option<String> {
        let l = self.ledger.as_ref()?;
        let rev = l.revision();
        let path = &self.rules_path;
        let saved = rulefile::save_newer(path, &self.rules_text(), rev.counter, |counter, hash| l.knows(&RevisionV1 { counter, hash }));
        saved.err().map(|e| format!("rules file {} not saved ({e}): the next change or start writes it", path.display()))
    }

    #[cfg(test)]
    pub(crate) fn crash_hook(&mut self, at: CrashAt) -> Result<(), String> {
        if self.crash_at == Some(at) { Err(CRASHED.into()) } else { Ok(()) }
    }

    #[cfg(not(test))]
    #[inline(always)]
    pub(crate) fn crash_hook(&mut self, _: CrashAt) -> Result<(), String> {
        Ok(())
    }
}
