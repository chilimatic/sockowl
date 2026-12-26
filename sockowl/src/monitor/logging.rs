//! Feeds the connection log: new connections from the flow table, denied
//! outbound connections from the kernel's deny events. The same events,
//! and the closed connections with their bytes, go to the UIs.

use super::*;
use crate::connlog::Entry;

/// Deny events read per tick at most.
const DENY_BATCH: usize = 4096;

impl<K: Kernel> Monitor<K> {
    /// Writes the new connections and the denials since the last tick.
    /// Returns an error message the first time writing fails.
    pub(crate) fn log_connections(&mut self, now: Instant) -> Option<String> {
        let mut denies = Vec::new();
        self.probe.drain_denies(DENY_BATCH, |e| denies.push(*e));
        self.conn_log.as_ref()?;
        let time = crate::rulefile::utc(rules::unix_now());
        let mut entries = Vec::new();
        for ev in &denies {
            let remote = ask::remote(&ev.key);
            let (mut comm, exe) = self.process_of(ev.tgid);
            if comm.is_empty() {
                let end = ev.comm.iter().position(|b| *b == 0).unwrap_or(ev.comm.len());
                comm = text::sanitize(&String::from_utf8_lossy(&ev.comm[..end]));
            }
            entries.push((
                None,
                Entry {
                    time: time.clone(),
                    event: "denied".into(),
                    dir: "out".into(),
                    proto: rules::proto_name(ev.key.proto).into(),
                    remote,
                    port: ev.key.remote_port,
                    host: self.hosts.get(remote, now).unwrap_or_default().to_string(),
                    pid: ev.tgid,
                    comm,
                    exe,
                    ppid: 0,
                    parent: String::new(),
                    bytes: [0, 0],
                },
            ));
        }
        // A flow is logged once its owner is known, or on its second tick
        // without one.
        let mut pending = HashSet::new();
        for (k, f) in &self.collector.flows {
            if let Some(e) = self.log_done.get_mut(k) {
                e.bytes = [f.total.tx_bytes, f.total.rx_bytes];
                continue;
            }
            if !matches!(k.proto, sockowl_common::IPPROTO_TCP | sockowl_common::IPPROTO_UDP) {
                continue;
            }
            if f.owner.is_none() && !self.log_pending.contains(k) {
                pending.insert(*k);
                continue;
            }
            let (pid, comm, exe) = match &f.owner {
                Some(o) => {
                    let d = o.details.as_ref();
                    let name = d.map(|d| d.name.as_str()).filter(|n| !n.is_empty()).unwrap_or(&o.comm);
                    let comm = match &o.container {
                        Some(c) => format!("container:{c}/{name}"),
                        None => name.to_string(),
                    };
                    (o.pid, comm, d.map(|d| d.exe.clone()).unwrap_or_default())
                }
                None => (0, String::new(), String::new()),
            };
            let dir = match f.conn.map(|c| c.dir) {
                Some(sockowl_common::DIR_OUT) => "out",
                Some(sockowl_common::DIR_IN) => "in",
                _ => "",
            };
            let remote = crate::collector::addr(k.family, &k.remote_addr, k.remote_port);
            entries.push((
                Some(*k),
                Entry {
                    time: time.clone(),
                    event: "new".into(),
                    dir: dir.into(),
                    proto: rules::proto_name(k.proto).into(),
                    remote: remote.ip(),
                    port: remote.port(),
                    host: f.host.clone().unwrap_or_default(),
                    pid,
                    comm,
                    exe,
                    ppid: 0,
                    parent: String::new(),
                    bytes: [f.total.tx_bytes, f.total.rx_bytes],
                },
            ));
        }
        self.log_pending = pending;
        let log = self.conn_log.as_mut()?;
        let mut error = None;
        let mut events = Vec::new();
        for (flow, mut e) in entries {
            let r = if flow.is_none() {
                // A program that retries gets one event per destination and minute.
                if !log.deny_due(&e, now) {
                    continue;
                }
                log.write(&e)
            } else {
                // The file gets the first connection of a program to a
                // destination, the UIs every connection.
                let bytes = std::mem::take(&mut e.bytes);
                let r = log.new_conn(&e);
                e.bytes = bytes;
                r
            };
            error = error.or(r);
            events.push((flow, e));
        }
        // Parents only for the UIs: the file keeps its format.
        let mut parents = HashMap::new();
        for (flow, e) in &mut events {
            (e.ppid, e.parent) = parents.entry(e.pid).or_insert_with(|| parent_of(e.pid)).clone();
            // The flow keeps its byte counts for the closed event; the
            // opened event has none.
            if let Some(k) = flow {
                let opened = Entry { bytes: [0, 0], ..e.clone() };
                self.log_done.insert(*k, std::mem::replace(e, opened));
            }
        }
        // Flows that are gone: their last counts.
        let flows = &self.collector.flows;
        let closed: Vec<_> = self.log_done.keys().filter(|k| !flows.contains_key(*k)).copied().collect();
        for k in closed {
            if let Some(e) = self.log_done.remove(&k) {
                events.push((Some(k), Entry { time: time.clone(), event: "closed".into(), ..e }));
            }
        }
        // The UIs get one copy of a connection that crosses several
        // interfaces; the file is deduplicated per program and destination.
        let c = &self.collector;
        let shown: Vec<_> = events.into_iter().filter(|(k, _)| k.is_none_or(|k| c.logged(k.ifindex))).map(|(_, e)| e).collect();
        self.log_dropped.0 += self.queue_log(shown);
        let (dropped, said) = self.log_dropped;
        if dropped > 0 && said.is_none_or(|t| now.duration_since(t) >= crate::connlog::DROP_REPORT) {
            self.log_dropped = (0, Some(now));
            error = error.or(Some(format!(
                "connection log: {dropped} events not sent to the UIs (at most {} per tick)",
                crate::connlog::MAX_BATCH
            )));
        }
        error
    }

    /// Queues events for the UIs and keeps the newest for a new UI. Past
    /// `connlog::MAX_BATCH` per tick they are dropped; returns how many.
    pub(crate) fn queue_log(&mut self, events: impl IntoIterator<Item = Entry>) -> usize {
        let mut dropped = 0;
        for e in events {
            if self.new_log.len() >= crate::connlog::MAX_BATCH {
                dropped += 1;
                continue;
            }
            if self.log_recent.len() >= crate::connlog::MAX_ENTRIES {
                self.log_recent.pop_front();
            }
            self.log_recent.push_back(e.clone());
            self.new_log.push(e);
        }
        dropped
    }

    /// What a new UI gets first, as `Dns` does: the newest DNS answers,
    /// connection log events, and the usage of the last 30 days.
    pub(crate) fn catch_up(&self) -> Vec<crate::proto::ToClient> {
        use crate::proto::ToClient;
        let mut out = Vec::new();
        if !self.dns_log.is_empty() {
            out.push(ToClient::Dns(self.dns_log.iter().cloned().collect()));
        }
        if !self.log_recent.is_empty() {
            out.push(ToClient::Log(self.log_recent.iter().cloned().collect()));
        }
        if let Some(u) = &self.usage {
            out.push(ToClient::Usage(u.recent(&crate::usage::today())));
        }
        out
    }

    /// Process name and exe of `pid`, empty if unknown or gone.
    fn process_of(&mut self, pid: u32) -> (String, String) {
        if pid == 0 {
            return (String::new(), String::new());
        }
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).map(|c| text::sanitize(c.trim())).unwrap_or_default();
        let mut owner = Owner::new(pid, &comm);
        self.procs.fill(&mut owner, read_details);
        (comm, owner.details.map(|d| d.exe).unwrap_or_default())
    }
}

/// Pid and exe of the parent of `pid`; (0, "") if unknown or gone.
fn parent_of(pid: u32) -> (u32, String) {
    if pid == 0 {
        return (0, String::new());
    }
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return (0, String::new()) };
    // The name in parentheses can hold spaces and ')': the fields after
    // the last ')' are state, then ppid.
    let ppid = stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(1)).and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
    if ppid == 0 {
        return (0, String::new());
    }
    let exe = std::fs::read_link(format!("/proc/{ppid}/exe")).map(|p| text::sanitize(&p.to_string_lossy())).unwrap_or_default();
    (ppid, exe)
}
