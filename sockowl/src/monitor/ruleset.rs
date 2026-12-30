//! Rules: edits, the rules file, exe marks and the lockout guard.

use std::path::Path;

use sockowl_common::{DIR_OUT, IPPROTO_TCP, MAX_GUARD};
use sockowl_proto::local as wire;

use super::*;

/// Ticks between two reads of /etc/resolv.conf for the guard.
pub(super) const GUARD_REFRESH: u64 = 5;

/// At most this many fleet entries in the guard (outbound and inbound).
pub(super) const MAX_FLEET_GUARD: usize = 4;

/// Inputs of the lockout guard.
#[derive(Clone, Default)]
pub(crate) struct Guard {
    pub(super) ssh: Option<String>,
    pub(super) ports: Vec<u16>,
    pub(super) resolv: String,
    /// Hub or aggregator addresses of the fleet: TCP, DIR_OUT only.
    pub(super) fleet_out: Vec<rules::GuardEndpoint>,
    /// Local fleet ports (7466), inbound only: `GuardKey::local_tcp`.
    pub(super) fleet_ports: Vec<u16>,
}

/// The guard as GUARD gets it: endpoints, local TCP ports, and how many
/// resolvers did not fit.
pub(super) type GuardEntries = (Vec<rules::GuardEndpoint>, Vec<u16>, usize);

impl Guard {
    /// What GUARD gets, at most MAX_GUARD keys. The SSH session,
    /// --guard-port and the fleet entries win: resolvers that do not fit
    /// are left out, the last ones in resolv.conf first. An error if the
    /// others alone do not fit.
    pub(super) fn entries(&self) -> anyhow::Result<GuardEntries> {
        let mut endpoints = guard_endpoints(self.ssh.as_deref(), "");
        endpoints.extend(&self.fleet_out);
        let ports: Vec<u16> = self.ports.iter().chain(&self.fleet_ports).copied().collect();
        let fixed = crate::probe::guard_keys(&endpoints, &ports).len();
        if fixed > MAX_GUARD as usize {
            anyhow::bail!("the guard would have {fixed} entries without the DNS resolvers, at most {MAX_GUARD}");
        }
        // Two entries per resolver (UDP and TCP), each resolver once.
        let mut seen = HashSet::new();
        let mut resolvers = guard_endpoints(None, &self.resolv);
        resolvers.retain(|e| seen.insert(*e));
        let keep = (MAX_GUARD as usize - fixed) / 2 * 2;
        let dropped = resolvers.len().saturating_sub(keep) / 2;
        endpoints.extend(resolvers.into_iter().take(keep));
        Ok((endpoints, ports, dropped))
    }

    /// The fleet entries, as the Rules tab shows them.
    pub(super) fn fleet(&self) -> Vec<wire::FleetGuard> {
        let out = self.fleet_out.iter().map(|(ep, _, _)| wire::FleetGuard::Out(*ep));
        out.chain(self.fleet_ports.iter().map(|p| wire::FleetGuard::In(*p))).collect()
    }
}

/// The message when GUARD has no room for `n` resolvers.
pub(super) fn not_guarded(n: usize) -> String {
    format!("{n} DNS resolvers from /etc/resolv.conf are not guarded: the guard holds at most {MAX_GUARD} entries")
}

pub(super) fn read_resolv() -> String {
    std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default()
}

/// The rules file did not load. sockowld then does not start: exit code
/// 78 (EX_CONFIG) tells systemd not to restart it.
#[derive(Debug)]
pub struct RulesFileError(pub String);

impl std::fmt::Display for RulesFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}; sockowld does not start, the rules of an earlier sockowld stay in force", self.0)
    }
}

impl std::error::Error for RulesFileError {}

impl<K: Kernel> Monitor<K> {
    /// Replaces the fleet entries of the guard and writes the guard to the
    /// kernel. `out` must be TCP with DIR_OUT: with direction 0 a spoofed
    /// packet from a hub address would pass every inbound rule. At most
    /// MAX_FLEET_GUARD entries. They win over DNS resolvers when GUARD is
    /// full; the message then says how many resolvers are not guarded. On
    /// an error the guard stays as it was.
    #[cfg_attr(not(any(test, feature = "fleet")), expect(dead_code, reason = "sockowld sets the fleet entries only with the cargo feature fleet"))]
    pub(crate) fn set_fleet_guard(&mut self, out: &[rules::GuardEndpoint], ports: &[u16]) -> anyhow::Result<Option<String>> {
        if out.len() + ports.len() > MAX_FLEET_GUARD {
            anyhow::bail!("{} fleet guard entries, at most {MAX_FLEET_GUARD}", out.len() + ports.len());
        }
        if let Some((ep, _, _)) = out.iter().find(|(_, proto, dir)| *proto != IPPROTO_TCP || *dir != DIR_OUT) {
            anyhow::bail!("fleet guard entry {ep} is not TCP outbound only");
        }
        if ports.contains(&0) {
            anyhow::bail!("fleet guard port 0");
        }
        let mut next = self.guard.clone();
        next.fleet_out = out.iter().map(|(ep, proto, dir)| (procmap::normalize(*ep), *proto, *dir)).collect();
        next.fleet_ports = ports.to_vec();
        self.write_guard(next)
    }

    /// Writes `next` to the kernel and keeps it. Returns a message if
    /// resolvers did not fit. On an error the guard stays as it was.
    pub(super) fn write_guard(&mut self, next: Guard) -> anyhow::Result<Option<String>> {
        let (endpoints, ports, dropped) = next.entries()?;
        self.probe.set_guard(&endpoints, &ports)?;
        self.guard = next;
        Ok((dropped > 0).then(|| not_guarded(dropped)))
    }

    /// Guards the resolvers of a new resolv.conf.
    pub(super) fn update_resolv(&mut self, resolv: String, errors: &mut Vec<String>) {
        if resolv == self.guard.resolv {
            return;
        }
        let next = Guard { resolv, ..self.guard.clone() };
        match self.write_guard(next) {
            Ok(msg) => errors.extend(msg),
            Err(e) => errors.push(format!("guard update failed: {e:#}")),
        }
    }

    /// Adds the rule, or removes it if it exists.
    /// Blocks a hostname pattern. Saved with the rules (s). Host blocks
    /// are in the ledger's rule set since S24: a local change (a fleet
    /// write makes it the controller's).
    pub(crate) fn block_host(&mut self, pattern: &str, comment: &str) -> String {
        self.change_rules(&rules::Origin::default(), |r| {
            r.add_host(pattern, comment)?;
            let p = rules::host_pattern(pattern)?;
            Ok(format!("blocked host {p} (s in the Rules or Hosts tab saves it)"))
        })
    }

    /// Reads every host block list again (SIGHUP, r in the Hosts tab). A
    /// write transaction (`auto`: the ledger keeps the lists, not their
    /// names, so it makes no entry), so it takes the rule lock like every
    /// change.
    pub(crate) fn reload_blocklists(&mut self) -> String {
        if self.rules.blocklists.is_empty() {
            return "no blocklists in the rules file".into();
        }
        let r = self.change_rules_checked(&rules::Origin::Auto { cause: "blocklist reload".into() }, |r| {
            let mut left = crate::blocklist::MAX_NAMES;
            let mut parts = Vec::new();
            for l in &mut r.blocklists {
                let names = read_blocklist(Path::new(&l.path), left);
                left -= names.as_ref().map_or(0, |(n, _)| n.len());
                l.set_names(names);
                parts.push(if l.error.is_empty() { format!("{} {}", l.path, l.count) } else { format!("{} failed: {}", l.path, l.error) });
            }
            Ok(format!("blocklists reloaded: {}", parts.join(", ")))
        });
        match r {
            Ok(m) | Err(m) => m,
        }
    }

    /// Writes the blocked server names to the kernel, which drops a TLS
    /// ClientHello that names one. Returns an error message.
    /// Builds the table only when host patterns or lists changed: up to
    /// two million names take time on the main loop.
    pub(crate) fn sync_sni(&mut self) -> Option<String> {
        let sig = self.rules.sni_signature();
        if self.sni_sig == Some(sig) {
            return None;
        }
        match self.probe.set_sni_blocks(&self.rules.sni_entries()) {
            Ok(n) => {
                self.sni_sig = Some(sig);
                (n > 0).then(|| format!("{n} blocked server names not in the kernel: map full"))
            }
            Err(e) => Some(format!("server name blocks not set: {e:#}")),
        }
    }

    pub(crate) fn remove_host(&mut self, id: u32) -> String {
        if self.rules.blocklists.iter().any(|l| l.id == id) {
            // A write transaction like every change (no ledger entry: the
            // lists are not in the ledger).
            return self.change_rules(&rules::Origin::default(), |r| {
                let path = r.remove_blocklist(id).ok_or("blocklist already removed")?;
                Ok(format!("removed blocklist {path} (s saves the rules file without it)"))
            });
        }
        let mut name = String::new();
        let msg = self.change_rules(&rules::Origin::default(), |r| {
            name = r.remove_host(id).ok_or("host block already removed")?;
            Ok(String::new())
        });
        if msg.is_empty() { format!("unblocked host {name}") } else { msg }
    }

    /// Writes the addresses of blocked hostnames to the kernel: new
    /// patterns match names learned before, removed patterns and old
    /// answers drop out. Fills the addresses and hits each pattern shows.
    pub(crate) fn sync_host_blocks(&mut self, now: Instant) -> Option<String> {
        if !self.rules.has_host_blocks() && self.blocked.is_empty() && self.kernel_blocked.is_empty() {
            return None;
        }
        // Names from trusted answers that a host pattern blocks (also names
        // learned before the pattern was added).
        let found: Vec<(std::net::IpAddr, String, Instant)> = self
            .trusted_hosts
            .iter(now)
            .filter(|(_, name, _)| self.rules.host_pattern_blocked(name))
            .map(|(ip, name, seen)| (ip, name.to_string(), seen))
            .collect();
        for (ip, name, seen) in found {
            if !self.blocked.contains_key(&ip) {
                self.block_address(ip, name, seen);
            }
        }
        let rules = &self.rules;
        self.blocked.retain(|_, (name, seen)| rules.host_pattern_blocked(name) && now.duration_since(*seen) < names::KEEP);
        let want: HashSet<std::net::IpAddr> = self.blocked.keys().copied().collect();
        let add: Vec<_> = want.difference(&self.kernel_blocked).copied().collect();
        let remove: Vec<_> = self.kernel_blocked.difference(&want).copied().collect();
        let mut error = None;
        if !add.is_empty() || !remove.is_empty() {
            let failed = self.probe.set_blocked_addrs(&add, &remove);
            if !failed.is_empty() {
                error = Some(format!("{} addresses of blocked hosts not blocked: map full", failed.len()));
            }
            self.kernel_blocked = want.into_iter().filter(|ip| !failed.contains(ip)).collect();
        }
        let hits = self.probe.blocked_hits();
        for h in &mut self.rules.hosts {
            let mut addrs: Vec<_> =
                self.blocked.iter().filter(|(_, (n, _))| h.matches(n)).map(|(ip, _)| *ip).collect();
            addrs.sort();
            h.hits = addrs.iter().filter_map(|a| hits.get(a)).sum();
            h.addrs = addrs;
        }
        for l in &mut self.rules.blocklists {
            let addrs: Vec<_> = self.blocked.iter().filter(|(_, (n, _))| l.matches(n)).map(|(ip, _)| *ip).collect();
            l.hits = addrs.iter().filter_map(|a| hits.get(a)).sum();
            l.addrs = addrs.len();
        }
        error
    }

    /// Blocks `target` for `user`, or removes its block rule.
    pub(crate) fn toggle_block(&mut self, target: BlockTarget, user: &str) -> String {
        if let Some(rule) = self.rules.find_block(&target) {
            return self.remove_rule(rule.id, user);
        }
        let msg = format!("blocked {target} (until the monitor stops; the same key again or the Rules tab undoes it)");
        self.change_rules(&rules::Origin::Local { user: user.to_string() }, |r| {
            let id = r.block(target)?;
            r.set_origin(id, rules::Origin::Local { user: user.to_string() });
            Ok(msg)
        })
    }

    /// Rule `id` ends `secs` from now, or never (None). `user` set it.
    pub(crate) fn set_rule_timer(&mut self, id: u32, secs: Option<u64>, user: &str) -> String {
        if secs.is_some_and(|s| s > MAX_RULE_TIMER_SECS) {
            return format!("an end time more than {} days ahead: nothing changed", MAX_RULE_TIMER_SECS / 86_400);
        }
        let Some(until) = secs.map_or(Some(None), |s| rules::unix_now().checked_add(s).map(Some)) else {
            return "end time out of range: nothing changed".into();
        };
        self.change_rules(&rules::Origin::Local { user: user.to_string() }, |r| {
            let Some(rule) = r.rules.iter().find(|r| r.id == id).map(|r| r.to_string()) else {
                return Err("no such rule".into());
            };
            r.set_until(id, until);
            Ok(match secs {
                Some(s) => format!("{rule} ends in {}", rules::time_left(s, 0)),
                None => format!("{rule} has no end time"),
            })
        })
    }

    /// Removes the rules whose end time passed. Returns a message for each
    /// change, empty if none ended.
    pub(crate) fn expire_rules(&mut self, now: u64) -> Option<String> {
        let ids = self.rules.expired(now);
        if ids.is_empty() {
            return None;
        }
        // `auto`: the end of a timed rule raises no revision counter.
        Some(self.change_rules(&rules::Origin::Auto { cause: "timer".into() }, |r| {
            let gone: Vec<String> = ids.iter().filter_map(|id| r.remove(*id)).map(|rule| rule.to_string()).collect();
            Ok(format!("rule ended: {}", gone.join(", ")))
        }))
    }

    /// Ok if rule `id` is the rule with hash `hash`, the one the UI
    /// showed. Else the message that refuses the request.
    pub(crate) fn check_rule_hash(&self, id: u32, hash: sockowl_proto::Hash) -> Result<(), String> {
        let Some(rule) = self.rules.rules.iter().find(|r| r.id == id) else {
            return Err("no such rule".into());
        };
        match rule.hash() {
            Ok(h) if h == hash => Ok(()),
            Ok(_) => Err(format!("rule {id} changed since the UI showed it: nothing done, check it and try again")),
            Err(e) => Err(format!("rule {id} has no hash ({e}): nothing done")),
        }
    }

    pub(crate) fn remove_rule(&mut self, id: u32, user: &str) -> String {
        self.change_rules(&rules::Origin::Local { user: user.to_string() }, |r| r.remove(id).map(|rule| format!("removed {rule}")).ok_or_else(|| "no such rule".into()))
    }

    /// Hit totals: the count before the last table rewrite plus the live
    /// table's counter. Slot = position in the list.
    pub(crate) fn refresh_hits(&mut self) {
        for (slot, r) in self.rules.rules.iter_mut().enumerate() {
            r.hits = r.hits_base + self.probe.rule_hits(slot);
        }
    }

    /// Reads the kernel's direction and verdict for every flow, while rules
    /// are in force.
    pub(crate) fn refresh_conns(&mut self) {
        // Limits and server name blocks also turn on the kernel's
        // connection state.
        let active = !self.rules.rules.is_empty()
            || self.rules.default != rules::Action::Allow
            || !self.rules.limits.is_empty()
            || self.rules.has_host_blocks();
        for f in self.collector.flows.values_mut() {
            f.conn = if active { self.probe.conn(&sockowl_common::ConnKey::from_flow(&f.key)) } else { None };
        }
    }

    /// Edits the rules and writes the new table to the kernel. On any error
    /// the old rules stay, in userspace and in the kernel. `by` made the
    /// change: on a fleet host with an open ledger the change is a ledger
    /// entry of its class, durable before the kernel table is written; a
    /// change the ledger cannot record is refused. If the kernel write
    /// fails after the entry, the new rules stay (the ledger is the truth)
    /// and the kernel is tried again (`retry_kernel`).
    pub(crate) fn change_rules(&mut self, by: &rules::Origin, edit: impl FnOnce(&mut Rules) -> Result<String, String>) -> String {
        match self.change_rules_checked(by, edit) {
            Ok(m) | Err(m) => m,
        }
    }

    /// [`Self::change_rules`] with the outcome: Ok (the message may end in
    /// warnings of the sync after the kernel write) when the new rules
    /// are in force or recorded, Err when the old rules stay. One write
    /// transaction (`write.rs`).
    pub(crate) fn change_rules_checked(&mut self, by: &rules::Origin, edit: impl FnOnce(&mut Rules) -> Result<String, String>) -> Result<String, String> {
        self.change_rules_from(by, None, edit)
    }

    /// [`Self::change_rules_checked`] with the rules file the new rules
    /// come from (a profile load): step 6 saves there.
    fn change_rules_from(&mut self, by: &rules::Origin, path: Option<std::path::PathBuf>, edit: impl FnOnce(&mut Rules) -> Result<String, String>) -> Result<String, String> {
        let r = self.prepare(by, path, edit).and_then(|p| {
            self.crash_hook(super::write::CrashAt::Prepared)?;
            self.commit(p)
        });
        // A fleet write learns its outcome from the transaction, not from
        // the message.
        if let Some(g) = self.write_gate.as_mut() {
            g.outcome = Some(r.is_ok());
        }
        r
    }

    /// After the rule table is in the kernel: the host blocks, the limits,
    /// the server names and the exe marks follow the rules. The last
    /// error, if any.
    pub(super) fn after_kernel_write(&mut self) -> Option<String> {
        let mut host_error = self.sync_host_blocks(Instant::now());
        if let Err(e) = self.probe.set_limits(&self.rules.kernel_limits()) {
            host_error = Some(format!("bandwidth limits not set: {e:#}"));
        }
        if let Some(e) = self.sync_sni() {
            host_error = Some(e);
        }
        self.sync_exe_blocks().or(host_error)
    }

    /// The rules file text of the current rules. With an open ledger it
    /// starts with the revision line: a file that equals the rules of the
    /// revision it names is `sockowld`'s own write, never drift.
    pub(crate) fn rules_text(&self) -> String {
        let text = rulefile::render(&self.rules);
        match &self.ledger {
            Some(l) => {
                let rev = l.revision();
                format!("{}{text}", rulefile::revision_line(rev.counter, &rev.hash))
            }
            None => text,
        }
    }

    /// Records `rules` as changed by `by` in the ledger, if there is one.
    /// Ok(true): an entry is on the disk.
    /// While the ledger of a fleet host is still being opened (the key is
    /// being decrypted), changes are refused, so none goes unrecorded;
    /// only `auto` changes (a timed rule that ends) pass: the open removes
    /// them from the ledger as `auto` entries too.
    pub(crate) fn record_change(&mut self, by: &rules::Origin, rules: &Rules) -> Result<bool, String> {
        match &mut self.ledger {
            Some(l) => l.record(by, rules),
            None if self.ledger_pending && !matches!(by, rules::Origin::Auto { .. }) => {
                Err("rule history not open yet: try again in a few seconds".into())
            }
            None => Ok(false),
        }
    }

    /// Loads the rules file at start: `--rules`, else the active profile
    /// (`/etc/sockowl/profile`), else the default file. Returns a status
    /// message, or None when the default file does not exist. Any error
    /// loads no rule of the file.
    pub(crate) fn load_rules_file(&mut self, args: &Args) -> Result<Option<String>, String> {
        let base = args.rules.clone().unwrap_or_else(|| rulefile::DEFAULT_PATH.into());
        self.base_rules_path = base.clone();
        self.rules.profiles_dir = base.with_file_name(PROFILES_DIR).to_string_lossy().into_owned();
        if args.rules.is_none()
            && let Some(name) = active_profile(&base)
        {
            let path = profile_path(&base, &name);
            if path.exists() {
                return self.load_rules_path(&path, true, false, &rules::Origin::File, Some(name));
            }
        }
        self.load_rules_path(&base, args.rules.is_some(), false, &rules::Origin::File, None)
    }

    /// Switches to profile `name` ("default": the rules file sockowld
    /// started with): its rules, default, host blocks and lists replace
    /// the current ones. Temporary rules stay. On any error nothing changes.
    pub(crate) fn load_profile(&mut self, name: &str, user: &str) -> String {
        if let Err(e) = check_profile_name(name) {
            return e;
        }
        let base = self.base_rules_path.clone();
        let path = if name == DEFAULT_PROFILE { base.clone() } else { profile_path(&base, name) };
        let profile = if name == DEFAULT_PROFILE { String::new() } else { name.to_string() };
        let msg = match self.load_rules_path(&path, true, true, &rules::Origin::Local { user: user.to_string() }, Some(profile)) {
            Ok(m) => m.unwrap_or_default(),
            Err(e) => return e,
        };
        self.drop_decided_asks();
        // Remembered for the next start.
        let active = base.with_file_name(ACTIVE_PROFILE_FILE);
        let saved = if name == DEFAULT_PROFILE {
            match std::fs::remove_file(&active) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            }
        } else {
            rulefile::save(&active, &format!("{name}\n"))
        };
        match saved {
            Ok(()) => format!("profile {name}: {msg}"),
            Err(e) => format!("profile {name}: {msg}; not remembered for the next start: {e}"),
        }
    }

    /// Loads the rules file at `path`. `replace`: the file's rules, hosts
    /// and lists replace the current ones (temporary rules stay), else
    /// they are added.
    /// On a fleet host: the rules file, the profile files and the
    /// active-profile file get mode 0600. Errors.
    #[cfg_attr(not(feature = "fleet"), allow(dead_code))]
    pub(crate) fn tighten_rule_files(&self) -> Vec<String> {
        let base = &self.base_rules_path;
        let mut files = vec![base.clone(), self.rules_path.clone(), base.with_file_name(ACTIVE_PROFILE_FILE)];
        if let Ok(dir) = std::fs::read_dir(base.with_file_name(PROFILES_DIR)) {
            files.extend(dir.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "toml")));
        }
        files.iter().filter_map(|f| rulefile::tighten(f).err()).collect()
    }

    /// Reads the current rules file again in place of the rules (session
    /// rules stay), as made by `by`: the host ledger's file watch.
    #[cfg_attr(not(feature = "fleet"), allow(dead_code))]
    pub(crate) fn reload_rules_file(&mut self, by: &rules::Origin) -> Result<String, String> {
        let path = self.rules_path.clone();
        match self.load_rules_path(&path, true, true, by, None) {
            Ok(Some(m)) => Ok(m),
            Ok(None) => Err(format!("rules file {} is gone", path.display())),
            Err(e) => Err(e),
        }
    }

    /// `profile`: the profile name the rules get with the change.
    fn load_rules_path(&mut self, path: &Path, required: bool, replace: bool, by: &rules::Origin, profile: Option<String>) -> Result<Option<String>, String> {
        let path = path.to_path_buf();
        let fail = |e: String| Err(format!("rules file {}: {e}; no file rules loaded", path.display()));
        let text = match rulefile::read(&path, required) {
            Ok(Some(t)) => t,
            Ok(None) => return Ok(None),
            Err(e) => return fail(e),
        };
        let parsed = match rulefile::parse(&text) {
            Ok(p) => p,
            Err(e) => return fail(e),
        };
        // Rules that ended while the monitor did not run are left out.
        let now = rules::unix_now();
        let (rules_in, ended): (Vec<_>, Vec<_>) = parsed.rules.into_iter().partition(|r| r.until.is_none_or(|u| u > now));
        let n = rules_in.len();
        let hosts = parsed.hosts;
        let default = parsed.default;
        let alerts = parsed.alerts;
        let limits = parsed.limits;
        // A list that cannot be read is no error of the rules file: it
        // stays in the Hosts tab with its error, and a reload tries again.
        let mut left = crate::blocklist::MAX_NAMES;
        let lists: Vec<_> = parsed
            .blocklists
            .into_iter()
            .map(|l| {
                let names = read_blocklist(Path::new(&l.path), left);
                left -= names.as_ref().map_or(0, |(n, _)| n.len());
                (l, names)
            })
            .collect();
        let mut failed = false;
        let (mut timed_dropped, mut session_dropped) = (0usize, 0usize);
        let msg = self.change_rules_from(by, Some(path.clone()), |rules| {
            if let Some(p) = profile {
                rules.profile = p;
            }
            if replace {
                // Session rules stay. Timed and unsaved rules go with the
                // old rules: the reply counts the timed ones.
                let ids: Vec<u32> = rules.rules.iter().filter(|r| !r.temporary).map(|r| r.id).collect();
                timed_dropped = rules.rules.iter().filter(|r| !r.temporary && r.until.is_some()).count();
                for id in ids {
                    rules.remove(id);
                }
                rules.hosts.clear();
                rules.blocklists.clear();
                rules.default = rules::Action::Allow;
                rules.alerts = rules::AlertConfig::default();
                let exes: Vec<String> = rules.limits.iter().map(|l| l.exe.clone()).collect();
                for e in exes {
                    let _ = rules.set_limit(&e, None, None, "");
                }
            }
            if let Some(d) = default {
                rules.default = d;
            }
            if let Some(a) = alerts {
                rules.alerts = a;
            }
            for r in rules_in {
                // A session rule like a file rule gives way: the table may
                // not hold the same rule twice, and `s` saves only the
                // file rule.
                if let Some(t) = rules.rules.iter().find(|x| x.temporary && x.action == r.action && x.m == r.m) {
                    let id = t.id;
                    rules.remove(id);
                    session_dropped += 1;
                }
                let id = rules.insert(usize::MAX, r.action, r.m, &r.comment).map_err(|e| {
                    failed = true;
                    format!("line {}: {e}", r.line)
                })?;
                rules.set_until(id, r.until);
                // The file's origin; `local` if it has none.
                rules.set_origin(id, r.origin);
            }
            let h = hosts.len();
            for x in hosts {
                rules.add_host(&x.pattern, &x.comment).map_err(|e| {
                    failed = true;
                    format!("line {}: {e}", x.line)
                })?;
            }
            for l in limits {
                rules.set_limit(&l.exe, l.up_mb, l.down_mb, &l.comment).map_err(|e| {
                    failed = true;
                    format!("line {}: {e}", l.line)
                })?;
            }
            for (l, names) in lists {
                let id = rules.add_blocklist(&l.path, &l.comment, names).map_err(|e| {
                    failed = true;
                    format!("line {}: {e}", l.line)
                })?;
                if let Some(b) = rules.blocklists.iter_mut().find(|b| b.id == id) {
                    b.url = l.url;
                }
            }
            let d = if rules.default == rules::Action::Allow { String::new() } else { format!(", default {}", rules.default) };
            let h = if h == 0 { String::new() } else { format!(", {h} blocked hosts") };
            let h = match rules.blocklists.len() {
                0 => h,
                n => format!("{h}, {n} blocklists ({} names)", rules.blocklist_names()),
            };
            let mut e = if ended.is_empty() { String::new() } else { format!(", {} ended rules left out", ended.len()) };
            if timed_dropped > 0 {
                e.push_str(&format!(", {timed_dropped} timed rules of before removed"));
            }
            if session_dropped > 0 {
                e.push_str(&format!(", {session_dropped} session rules like file rules removed"));
            }
            Ok(format!("{n} rules from {}{d}{h}{e}", path.display()))
        });
        let msg = match msg {
            Ok(m) if !failed => m,
            Ok(m) | Err(m) => return fail(m),
        };
        self.rules_path = path.clone();
        Ok(Some(msg))
    }

    /// Marks running processes of exes that rules name. The exec and fork
    /// tracepoints keep the marks current between refreshes; this catches
    /// processes that ran before the rule and any the tracepoints missed.
    /// Returns an error message if processes could not be marked: their
    /// exe rules then do not apply to them.
    pub(crate) fn sync_exe_blocks(&mut self) -> Option<String> {
        let exes = self.rules.exe_ids();
        if exes.is_empty() {
            return None;
        }
        let inode_error = self.probe.refresh_exe_inodes();
        let procs = procfs::process::all_processes().ok()?;
        let running = procs.flatten().filter_map(|p| Some((p.pid as u32, p.exe().ok()?.to_string_lossy().into_owned())));
        // /proc/<pid>/exe names the real file: a rule path through a
        // symlink (/usr/sbin is a link to /usr/bin on Arch) must match it.
        let exes = rules::with_real_paths(exes, |p| std::fs::canonicalize(p).ok());
        let mut lost = 0;
        for (id, pids) in rules::pids_by_exe(running, &exes) {
            lost += self.probe.mark_pids(id, &pids);
        }
        (lost > 0).then(|| format!("exe marks full: exe rules do not apply to {lost} processes")).or(inode_error)
    }
}

/// Reads new host block lists for `Rules::set_ledger_set`, with the
/// budget of names that `used` names (the lists in force) leave.
pub(crate) fn list_reader(used: usize) -> impl FnMut(&str) -> Result<(HashSet<String>, usize), String> {
    let mut left = crate::blocklist::MAX_NAMES.saturating_sub(used);
    move |p: &str| {
        let names = read_blocklist(Path::new(p), left);
        left -= names.as_ref().map_or(0, |(n, _)| n.len().min(left));
        names
    }
}

/// The error a list shows when its file cannot be read: one fixed text,
/// so the snapshot does not tell a fleet controller whether a path exists
/// or what it is. The log has the reason.
pub(crate) const LIST_UNUSABLE: &str = "list file missing or not usable";

/// Reads a host block list file with the checks of the rules file (owner
/// root, not writable by group or others), at most `max` names. See
/// `rulefile::read_list_file`; the error is [`LIST_UNUSABLE`].
pub(crate) fn read_blocklist(path: &Path, max: usize) -> Result<(HashSet<String>, usize), String> {
    rulefile::read_list_file(path, crate::blocklist::MAX_FILE_BYTES)
        .and_then(|text| crate::blocklist::parse(&text, max))
        .map_err(|e| {
            eprintln!("sockowld: block list {}: {}", sockowl_proto::rawstr::sanitize(&path.display().to_string()), sockowl_proto::rawstr::sanitize(&e));
            LIST_UNUSABLE.to_string()
        })
}

/// Where a fleet write may add a block list: one plain file name in
/// this folder.
pub(crate) const FLEET_LIST_DIR: &str = "/etc/sockowl/lists/";

/// The longest file name of a list a fleet write adds.
const MAX_LIST_NAME: usize = 128;

/// A block list that a fleet write adds (S24): its path is
/// `/etc/sockowl/lists/<name>` with one plain file name (no `/`, not
/// starting with a dot, no control characters, at most 128 bytes), and
/// its URL is empty or passes the check of the rules file.
pub(crate) fn check_fleet_list(path: &str, url: &str) -> Result<(), String> {
    let name = path.strip_prefix(FLEET_LIST_DIR).unwrap_or("");
    let ok = !name.is_empty()
        && name.len() <= MAX_LIST_NAME
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.chars().any(|c| c.is_control());
    if !ok {
        return Err(format!(
            "blocklist {:?}: a fleet write may add a list only as one plain file name in {FLEET_LIST_DIR}",
            sockowl_proto::rawstr::sanitize(path)
        ));
    }
    if !url.is_empty() {
        rulefile::check_list_url(url).map_err(|e| sockowl_proto::rawstr::sanitize(&e))?;
    }
    Ok(())
}

/// The profile that stands for the rules file sockowld started with.
/// The longest end time a rule timer may set: a year.
pub(crate) const MAX_RULE_TIMER_SECS: u64 = 365 * 86_400;

pub(crate) const DEFAULT_PROFILE: &str = "default";
/// Next to the rules file: the name of the active profile.
const ACTIVE_PROFILE_FILE: &str = "profile";
/// Next to the rules file: one rules file per profile, `<name>.toml`.
pub(crate) const PROFILES_DIR: &str = "profiles";

/// Profile names: lower-case letters, digits, `-` and `_`, 1-32 long.
pub(crate) fn check_profile_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok { Ok(()) } else { Err(format!("profile {name:?}: use a-z, 0-9, - and _ (at most 32)")) }
}

pub(crate) fn profile_path(base: &Path, name: &str) -> std::path::PathBuf {
    base.with_file_name(PROFILES_DIR).join(format!("{name}.toml"))
}

/// The active profile remembered next to the rules file, if any. The file
/// has the checks of the rules file.
fn active_profile(base: &Path) -> Option<String> {
    let text = rulefile::read(&base.with_file_name(ACTIVE_PROFILE_FILE), false).ok()??;
    let name = text.trim().to_string();
    check_profile_name(&name).ok()?;
    (name != DEFAULT_PROFILE).then_some(name)
}
