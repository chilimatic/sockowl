use super::*;
use crate::{
    app::{Action, App, Tab},
    client::Client,
};

impl<K: Kernel> Monitor<K> {
    /// A request of root's UI.
    fn request(&mut self, req: Request) -> String {
        self.request_as(req, "root")
    }
}

/// One key action of a UI, as the TUI loop runs it.
fn act(m: &mut Monitor<Fake>, app: &mut App, action: Action) {
    let mut client = Client::new(m.snapshot(), app);
    ui_act(m, &mut client, app, action);
}

fn ui_act(m: &mut Monitor<Fake>, client: &mut Client, app: &mut App, action: Action) {
    if let Some(req) = client.action(app, action) {
        let msg = m.request(req.clone());
        client.add_packets(m.take_packets());
        client.apply(m.snapshot(), app);
        client.replied(app, &req, msg);
    }
}

/// The UI loop's step after the kernel delivered packets.
fn ui_drain(m: &mut Monitor<Fake>, client: &mut Client, app: &mut App) {
    m.drain_capture(DRAIN_BATCH);
    client.add_packets(m.take_packets());
    client.apply(m.snapshot(), app);
}

fn args(interval_ms: u64, expire_secs: u64) -> Args {
    Args { interval_ms, expire_secs, rules: None, ask: false, guard_ports: Vec::new() }
}

#[test]
fn expiry_uses_clamped_interval() {
    assert_eq!(args(1000, 30).expire_ticks(), 30);
    // 10 ms is clamped to 100 ms: 30 s are 300 ticks, not 3000.
    assert_eq!(args(10, 30).expire_ticks(), 300);
    assert_eq!(args(5000, 1).expire_ticks(), 1);
    assert_eq!(args(0, 30).interval(), Duration::from_millis(100));
}

use std::collections::VecDeque;

use sockowl_common::{CAPTURE_LEN, FlowStats, IPPROTO_TCP, PacketEvent, RULE_EXE, RULE_NET, RULE_PORT, RULE_PROTO, RuleEntry};

use crate::ifaces::Iface;

#[derive(Debug, PartialEq)]
enum Mode {
    Off,
    Iface(u32),
    Flows(HashSet<sockowl_common::FlowKey>),
}

/// Kernel stand-in: counters and a packet ring set by the test.
pub(crate) struct Fake {
    flows: Vec<(sockowl_common::FlowKey, FlowStats)>,
    ring: VecDeque<PacketEvent>,
    mode: Mode,
    drops: u64,
    pub(crate) table: Vec<RuleEntry>,
    pub(crate) exe_ids: std::collections::BTreeMap<String, u32>,
    pub(crate) default: u8,
    conns: HashMap<sockowl_common::ConnKey, sockowl_common::ConnState>,
    names: VecDeque<sockowl_common::NameEvent>,
    asks: VecDeque<sockowl_common::AskEvent>,
    denies: VecDeque<sockowl_common::DenyEvent>,
    verdicts: Vec<(sockowl_common::ConnKey, u8)>,
    pub(crate) fail_block: bool,
    /// The flip (`CFG_ACTIVE`) fails after the inactive half is written.
    pub(crate) fail_flip: bool,
    /// The inactive half, as `write_inactive` left it.
    pub(crate) inactive: Option<crate::probe::Table>,
    /// Flips so far.
    pub(crate) flips: usize,
    /// `set_limits` fails: a warning after the rule table is written.
    pub(crate) fail_limits: bool,
    fail_capture: bool,
    /// `capture_off` fails (the capture stays as it is).
    fail_off: bool,
    marked: Vec<(u32, u32)>,
    blocked: HashSet<std::net::IpAddr>,
    limits: Vec<(u32, u64, u64)>,
    sni: HashMap<u64, u8>,
    /// GUARD as the real kernel would hold it: full at MAX_GUARD.
    guard: HashSet<sockowl_common::GuardKey>,
    /// The keys the monitor tracks, as `Probe::guard_set`.
    guard_set: HashSet<sockowl_common::GuardKey>,
}

impl Kernel for Fake {
    fn set_sni_blocks(&mut self, names: &HashMap<u64, u8>) -> anyhow::Result<usize> {
        self.sni = names.clone();
        Ok(0)
    }
    fn set_limits(&mut self, limits: &[(u32, u64, u64)]) -> anyhow::Result<()> {
        if self.fail_limits {
            anyhow::bail!("limits map full");
        }
        self.limits = limits.to_vec();
        Ok(())
    }
    fn set_blocked_addrs(&mut self, add: &[std::net::IpAddr], remove: &[std::net::IpAddr]) -> Vec<std::net::IpAddr> {
        for ip in remove {
            self.blocked.remove(ip);
        }
        self.blocked.extend(add);
        Vec::new()
    }
    fn attach_new(&mut self, _: &[Iface]) -> Vec<String> {
        Vec::new()
    }
    fn attached_count(&self) -> usize {
        1
    }
    fn snapshot(&self) -> Vec<(sockowl_common::FlowKey, FlowStats)> {
        self.flows.clone()
    }
    fn capture_iface(&mut self, ifindex: u32) -> anyhow::Result<()> {
        self.mode = Mode::Iface(ifindex);
        Ok(())
    }
    fn capture_flows(&mut self, keys: &HashSet<sockowl_common::FlowKey>) -> anyhow::Result<()> {
        // A failed update can leave some keys in the kernel map.
        self.mode = Mode::Flows(keys.clone());
        if self.fail_capture {
            anyhow::bail!("map full");
        }
        Ok(())
    }
    fn capture_off(&mut self) -> anyhow::Result<()> {
        if self.fail_off {
            anyhow::bail!("map busy");
        }
        self.mode = Mode::Off;
        Ok(())
    }
    fn discard_packets(&mut self) {
        self.ring.clear();
    }
    fn drain_packets(&mut self, max: usize, mut f: impl FnMut(&PacketEvent)) {
        for _ in 0..max {
            let Some(ev) = self.ring.pop_front() else { break };
            f(&ev);
        }
    }
    fn capture_drops(&self) -> u64 {
        self.drops
    }
    fn forget(&mut self, keys: &[sockowl_common::FlowKey]) {
        self.flows.retain(|(k, _)| !keys.contains(k));
    }
    fn sock_owner(&self, _: u64) -> Option<sockowl_common::SockOwner> {
        None
    }
    fn listeners(&self) -> Vec<(u8, std::net::SocketAddr, sockowl_common::SockOwner)> {
        Vec::new()
    }
    fn write_inactive(&mut self, table: &crate::probe::Table) -> anyhow::Result<()> {
        self.inactive = None;
        if self.fail_block {
            anyhow::bail!("map full");
        }
        self.inactive = Some(table.clone());
        Ok(())
    }
    fn fits(&self, table: &crate::probe::Table) -> anyhow::Result<()> {
        crate::probe::exe_ids_fit(&self.exe_ids, table)
    }
    fn flip(&mut self, table: &crate::probe::Table) -> anyhow::Result<()> {
        if self.fail_flip {
            anyhow::bail!("flip failed");
        }
        let Some(t) = self.inactive.take() else { anyhow::bail!("the inactive half is not written") };
        assert_eq!(&t, table, "flip of another table than the one written");
        self.flips += 1;
        self.table = t.rules;
        self.exe_ids = t.exe_ids;
        self.default = t.default;
        Ok(())
    }
    fn conn(&self, key: &sockowl_common::ConnKey) -> Option<sockowl_common::ConnState> {
        self.conns.get(key).copied()
    }
    fn drain_asks(&mut self, max: usize, mut f: impl FnMut(&sockowl_common::AskEvent)) {
        for _ in 0..max {
            let Some(ev) = self.asks.pop_front() else { break };
            f(&ev);
        }
    }
    fn drain_denies(&mut self, max: usize, mut f: impl FnMut(&sockowl_common::DenyEvent)) {
        for _ in 0..max {
            let Some(ev) = self.denies.pop_front() else { break };
            f(&ev);
        }
    }
    fn set_verdict(&mut self, key: &sockowl_common::ConnKey, action: u8) -> anyhow::Result<()> {
        self.verdicts.push((*key, action));
        Ok(())
    }
    fn drain_names(&mut self, max: usize, mut f: impl FnMut(&sockowl_common::NameEvent)) {
        for _ in 0..max {
            let Some(ev) = self.names.pop_front() else { break };
            f(&ev);
        }
    }
    fn mark_pids(&mut self, id: u32, pids: &[u32]) -> usize {
        self.marked.extend(pids.iter().map(|p| (id, *p)));
        0
    }
    fn rule_hits(&self, slot: usize) -> u64 {
        slot as u64 + 100
    }
    fn set_guard(&mut self, endpoints: &[rules::GuardEndpoint], ports: &[u16]) -> anyhow::Result<()> {
        crate::probe::replace_guard(&mut self.guard, &mut self.guard_set, crate::probe::guard_keys(endpoints, ports))
    }
}

fn key(port: u16) -> sockowl_common::FlowKey {
    // TEST-NET-2 addresses and high ports: no real socket matches them.
    let mut k = sockowl_common::FlowKey {
        family: 4,
        proto: IPPROTO_TCP,
        local_port: port,
        remote_port: 443,
        ifindex: 2,
        ..Default::default()
    };
    k.local_addr[..4].copy_from_slice(&[198, 51, 100, 2]);
    k.remote_addr[..4].copy_from_slice(&[198, 51, 100, 9]);
    k
}

fn tx(bytes: u64) -> FlowStats {
    FlowStats { tx_bytes: bytes, ..Default::default() }
}

fn packet() -> PacketEvent {
    PacketEvent { ts_ns: 0, ifindex: 2, len: 0, cap_len: 0, ethertype: 0x0800, egress: 1, has_l2: 1, data: [0; CAPTURE_LEN] }
}

pub(crate) fn monitor() -> (Monitor<Fake>, Instant) {
    let fake = Fake {
        flows: Vec::new(),
        ring: VecDeque::new(),
        mode: Mode::Off,
        drops: 0,
        table: Vec::new(),
        exe_ids: Default::default(),
        limits: Vec::new(),
        sni: HashMap::new(),
        default: 0,
        conns: HashMap::new(),
        names: VecDeque::new(),
        asks: VecDeque::new(),
        denies: VecDeque::new(),
        verdicts: Vec::new(),
        fail_block: false,
        fail_flip: false,
        inactive: None,
        flips: 0,
        fail_limits: false,
        fail_capture: false,
        fail_off: false,
        marked: Vec::new(),
        blocked: HashSet::new(),
        guard: HashSet::new(),
        guard_set: HashSet::new(),
    };
    let (mut m, _) = Monitor::with_kernel(fake, &args(1000, 30)).unwrap_or_else(|(_, e)| panic!("{e}"));
    let t0 = Instant::now();
    m.last = t0;
    (m, t0)
}

fn secs(t0: Instant, s: u64) -> Instant {
    t0 + Duration::from_secs(s)
}

#[test]
fn a_capture_that_fails_to_start_leaves_none_running() {
    let (mut m, t0) = monitor();
    let owner = Some(curl_owner());
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    m.collector.flows.get_mut(&key(50001)).unwrap().owner = owner;
    m.start_capture(curl_target(), None).unwrap();
    let id = m.capture.as_ref().unwrap().info.id;
    m.probe.fail_capture = true;
    assert!(m.start_capture(Target::Connection { key: key(50001), label: "x".into() }, Some(id)).is_err());
    assert_eq!(m.probe.mode, Mode::Off, "a half-started capture is turned off");
    assert!(!m.capture.as_ref().unwrap().info.running, "the old capture is not running either");
    m.probe.fail_capture = false;
    m.tick_at(secs(t0, 2));
    assert_eq!(m.probe.mode, Mode::Off, "the old process capture does not come back");
    assert_eq!(m.stop_capture(id), Err("no capture running".into()));
}

/// Review N5: a stop that fails changes nothing; the capture still runs
/// and the answer is a refusal. A stop that works is Ok.
#[test]
fn a_failed_stop_leaves_the_capture_running() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    m.collector.flows.get_mut(&key(50001)).unwrap().owner = Some(curl_owner());
    m.start_capture(curl_target(), None).unwrap();
    let id = m.capture.as_ref().unwrap().info.id;
    m.probe.fail_off = true;
    assert!(m.stop_capture(id).unwrap_err().contains("stop failed"));
    assert!(m.capture.as_ref().unwrap().info.running);
    assert_ne!(m.probe.mode, Mode::Off);
    m.probe.fail_off = false;
    assert!(m.stop_capture(id).is_ok());
    assert!(!m.capture.as_ref().unwrap().info.running);
    assert_eq!(m.probe.mode, Mode::Off);
}

/// pid 4242 running /usr/bin/curl, with the exact path a process capture names.
fn curl_owner() -> Owner {
    let details = crate::procmap::ProcDetails { exe: "/usr/bin/curl".into(), path: Some("/usr/bin/curl".into()), ..Default::default() };
    Owner { details: Some(details), ..Owner::new(4242, "curl") }
}

fn curl_target() -> Target {
    Target::Process { pid: 4242, comm: "curl".into(), exe: "/usr/bin/curl".into() }
}

#[test]
fn pause_freezes_view_and_keeps_rates_right() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(0))];
    m.tick_at(secs(t0, 1));
    let mut app = App::default();
    let mut client = Client::new(m.snapshot(), &mut app);
    app.paused = true;
    m.probe.flows = vec![(key(50001), tx(1000))];
    m.tick_at(secs(t0, 2));
    client.apply(m.snapshot(), &mut app);
    assert_eq!(client.snap.collector.flows[&key(50001)].tx_rate, 0.0, "view frozen");
    assert_eq!(m.collector.flows[&key(50001)].tx_rate, 1000.0, "counting goes on");
    // 60 s paused, 1000 B/s all the time.
    for s in 3..=61 {
        m.probe.flows = vec![(key(50001), tx(1000 * (s - 1)))];
        m.tick_at(secs(t0, s));
    }
    app.paused = false;
    client.apply(m.snapshot(), &mut app);
    assert_eq!(client.snap.collector.flows[&key(50001)].tx_rate, 1000.0, "no spike after resume");
}

#[test]
fn connection_capture_start_stop_and_restart() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    m.probe.drops = 5;
    let mut app = App::default();
    let mut client = Client::new(m.snapshot(), &mut app);
    ui_act(&mut m, &mut client, &mut app, Action::StartCapture(Tab::Connections));
    assert_eq!(app.tab, Tab::Capture, "{}", app.status);
    assert_eq!(m.probe.mode, Mode::Flows(HashSet::from([key(50001)])));

    m.probe.ring.extend([packet(), packet()]);
    m.probe.drops = 7;
    ui_drain(&mut m, &mut client, &mut app);
    let cap = client.capture.as_ref().unwrap();
    assert_eq!((cap.packets.len(), cap.dropped), (2, 2), "drops count from capture start");

    // Stop keeps what is still queued in the ring.
    m.probe.ring.extend([packet(), packet(), packet()]);
    ui_act(&mut m, &mut client, &mut app, Action::StopCapture);
    let cap = client.capture.as_ref().unwrap();
    assert!(!cap.running);
    assert_eq!(cap.packets.len(), 5);
    assert_eq!(app.status, "capture stopped, 5 packets kept");
    assert_eq!(m.probe.mode, Mode::Off);

    // A stopped capture takes no more packets; a new one discards leftovers.
    m.probe.ring.push_back(packet());
    ui_drain(&mut m, &mut client, &mut app);
    assert_eq!(client.capture.as_ref().unwrap().packets.len(), 5);
    app.tab = Tab::Interfaces;
    ui_act(&mut m, &mut client, &mut app, Action::StartCapture(Tab::Interfaces));
    assert_eq!(m.probe.mode, Mode::Iface(2));
    assert!(m.probe.ring.is_empty());
    assert_eq!(client.capture.as_ref().unwrap().packets.len(), 0);
    // Restarting the same target starts a new, empty capture too.
    m.probe.ring.push_back(packet());
    ui_drain(&mut m, &mut client, &mut app);
    app.tab = Tab::Interfaces;
    ui_act(&mut m, &mut client, &mut app, Action::StartCapture(Tab::Interfaces));
    assert_eq!(client.capture.as_ref().unwrap().packets.len(), 0);
}

#[test]
fn process_capture_follows_new_flows_until_stopped() {
    let (mut m, t0) = monitor();
    let owner = Some(curl_owner());
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    m.collector.flows.get_mut(&key(50001)).unwrap().owner = owner.clone();
    m.start_capture(curl_target(), None).unwrap();
    assert_eq!(m.probe.mode, Mode::Flows(HashSet::from([key(50001)])));

    m.probe.flows.push((key(50002), tx(10)));
    m.tick_at(secs(t0, 2));
    m.collector.flows.get_mut(&key(50002)).unwrap().owner = owner;
    m.sync_process_capture().unwrap();
    assert_eq!(m.probe.mode, Mode::Flows(HashSet::from([key(50001), key(50002)])));

    let mut app = App::default();
    act(&mut m, &mut app, Action::StopCapture);
    m.tick_at(secs(t0, 3));
    assert_eq!(m.probe.mode, Mode::Off, "a stopped capture does not restart");
}

#[test]
fn capture_needs_known_owner() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    let mut app = App { tab: Tab::Processes, ..App::default() };
    act(&mut m, &mut app, Action::StartCapture(Tab::Processes));
    assert!(app.status.contains("owner unknown"), "{}", app.status);
    assert!(m.capture.is_none());
}

#[test]
fn block_toggle_and_remove_from_rules_tab() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    let mut app = App::default();
    act(&mut m, &mut app, Action::ToggleBlockRemote);
    assert_eq!(m.probe.table.len(), 1, "{}", app.status);
    assert_eq!((m.probe.table[0].fields, m.probe.table[0].prefix), (RULE_NET, 32));
    assert!(app.status.starts_with("blocked host 198.51.100.9"), "{}", app.status);
    act(&mut m, &mut app, Action::ToggleBlockPort);
    // New blocks go on top.
    let port = m.probe.table[0];
    assert_eq!((port.fields, port.port_lo, port.port_hi), (RULE_PROTO | RULE_PORT, 443, 443));
    m.tick_at(secs(t0, 2));
    // The fake reports 100 + slot hits and never resets. The host rule
    // had 100 hits before the rewrite and now sits in slot 1.
    assert_eq!((m.rules.rules[0].hits, m.rules.rules[1].hits), (100, 201), "hits read every tick");
    // b again unblocks; the port rule keeps its hits across the rewrite.
    act(&mut m, &mut app, Action::ToggleBlockRemote);
    assert_eq!(m.probe.table, vec![port]);
    assert_eq!(m.rules.rules[0].hits_base, 100);
    m.tick_at(secs(t0, 3));
    assert_eq!(m.rules.rules[0].hits, 200);
    // d in the Rules tab removes the selected rule.
    app.on_key(crate::app::Key::Char('5'));
    act(&mut m, &mut app, Action::RemoveRule);
    assert!(m.probe.table.is_empty() && m.rules.rules.is_empty(), "{}", app.status);
}

#[test]
fn connection_log_gets_new_flows_and_denials() {
    let _fs = crate::test_fs_lock();
    let (mut m, t0) = monitor();
    let dir = std::env::temp_dir().join(format!("sockowl-connlog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("connections.log");
    m.conn_log = Some(crate::connlog::ConnLog::new(&path, None));
    // A flow without an owner is logged on its second tick.
    m.probe.flows = vec![(key(40000), tx(100))];
    let mut deny = sockowl_common::DenyEvent { tgid: 4_000_000_000, ..Default::default() };
    deny.comm[..4].copy_from_slice(b"bash");
    deny.key.family = 4;
    deny.key.proto = IPPROTO_TCP;
    deny.key.remote_port = 25;
    deny.key.remote_addr[..4].copy_from_slice(&[198, 51, 100, 7]);
    m.probe.denies.push_back(deny);
    m.probe.denies.push_back(deny);
    m.tick_at(secs(t0, 1));
    let got: Vec<_> = crate::connlog::tail(&path, 10).unwrap().into_iter().map(|e| (e.event, e.remote.to_string(), e.port)).collect();
    assert_eq!(got, vec![("denied".to_string(), "198.51.100.7".to_string(), 25)], "two events, one line");
    let e = &crate::connlog::tail(&path, 1).unwrap()[0];
    assert_eq!((e.comm.as_str(), e.exe.as_str()), ("bash", ""), "name from the event: the pid is gone");
    m.probe.flows = vec![(key(40000), tx(200))];
    m.tick_at(secs(t0, 2));
    m.tick_at(secs(t0, 3));
    let got: Vec<_> = crate::connlog::tail(&path, 10).unwrap().into_iter().map(|e| (e.event, e.remote.to_string(), e.port)).collect();
    assert_eq!(got[0], ("new".to_string(), "198.51.100.9".to_string(), 443), "{got:?}");
    assert_eq!(got.len(), 2, "logged once: {got:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The UIs get every connection as it opens and closes (with its bytes)
/// and the denials, a new UI the newest events, and a tick sends at most
/// `connlog::MAX_BATCH` of them.
#[test]
fn connection_log_events_go_to_the_uis() {
    let _fs = crate::test_fs_lock();
    let (mut m, t0) = monitor();
    let dir = std::env::temp_dir().join(format!("sockowl-connlog-ui-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("connections.log");
    assert!(m.catch_up().is_empty(), "nothing yet, and no usage count");
    m.probe.flows = vec![(key(40000), tx(100))];
    m.tick_at(secs(t0, 1));
    assert!(m.new_log.is_empty(), "no log, no events");
    m.conn_log = Some(crate::connlog::ConnLog::new(&path, None));
    // Without an owner: on its second tick.
    m.tick_at(secs(t0, 2));
    assert!(m.new_log.is_empty());
    m.tick_at(secs(t0, 2));
    let opened = std::mem::take(&mut m.new_log);
    assert_eq!(opened.len(), 1);
    assert_eq!((opened[0].event.as_str(), opened[0].port, opened[0].bytes), ("new", 443, [0, 0]));
    m.probe.flows = vec![(key(40000), tx(300))];
    m.tick_at(secs(t0, 3));
    assert!(m.new_log.is_empty(), "an open flow sends nothing");
    m.probe.flows = Vec::new();
    m.tick_at(secs(t0, 4));
    let closed = std::mem::take(&mut m.new_log);
    assert_eq!(closed.len(), 1);
    assert_eq!((closed[0].event.as_str(), closed[0].bytes), ("closed", [300, 0]), "the last counts");
    let file = crate::connlog::tail(&path, 10).unwrap();
    assert_eq!(file.len(), 1, "the file has the opened flow only: {file:?}");
    assert!(!std::fs::read_to_string(&path).unwrap().contains("bytes"), "the file keeps its format");
    // A new UI gets the newest events first.
    let backlog = m.catch_up();
    assert!(matches!(backlog.as_slice(), [crate::proto::ToClient::Log(l)] if l.len() == 2 && l[1].event == "closed"));
    // A flood: the rest of a tick is dropped and counted, never queued.
    let n = crate::connlog::MAX_BATCH + 5;
    m.probe.flows = (0..n).map(|i| (key(1000 + i as u16), tx(1))).collect();
    m.tick_at(secs(t0, 5));
    let errors = m.tick_at(secs(t0, 6));
    assert_eq!(m.new_log.len(), crate::connlog::MAX_BATCH);
    assert!(errors.iter().any(|e| e.contains("5 events not sent to the UIs")), "{errors:?}");
    assert_eq!(m.log_recent.len(), (2 + crate::connlog::MAX_BATCH).min(crate::connlog::MAX_ENTRIES));
    // More drops within DROP_REPORT are counted, not reported each tick.
    m.new_log.clear();
    m.probe.flows = Vec::new();
    let errors = m.tick_at(secs(t0, 7));
    assert_eq!(m.new_log.len(), crate::connlog::MAX_BATCH, "the closed events");
    assert!(!errors.iter().any(|e| e.contains("not sent")), "{errors:?}");
    m.new_log.clear();
    let errors = m.tick_at(secs(t0, 7 + crate::connlog::DROP_REPORT.as_secs()));
    assert!(errors.iter().any(|e| e.contains("5 events not sent to the UIs")), "{errors:?}");
    let errors = m.tick_at(secs(t0, 8 + crate::connlog::DROP_REPORT.as_secs()));
    assert!(!errors.iter().any(|e| e.contains("not sent")), "reported once: {errors:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn timed_rules_end() {
    let (mut m, _) = monitor();
    let mut app = App::default();
    let mut client = Client::new(m.snapshot(), &mut app);
    m.request(Request::ToggleBlock(rules::BlockTarget::Port(sockowl_common::IPPROTO_TCP, 25)));
    let id = m.rules.rules[0].id;
    // t in the Rules tab: 1 hour.
    ui_drain(&mut m, &mut client, &mut app);
    app.on_key(crate::app::Key::Char('5'));
    ui_act(&mut m, &mut client, &mut app, Action::CycleRuleTimer);
    let now = rules::unix_now();
    let until = m.rules.rules[0].until.expect("timer set");
    assert!(until > now + 3500 && until <= now + 3600, "{until} {now}");
    assert!(m.expire_rules(now).is_none(), "not yet");
    assert_eq!(m.probe.table.len(), 1);
    // At the end time the rule goes, from the list and the kernel table.
    let msg = m.expire_rules(until).unwrap();
    assert!(msg.starts_with("rule ended: deny tcp port 25"), "{msg}");
    assert!(m.rules.rules.is_empty() && m.probe.table.is_empty());
    assert_eq!(m.request(Request::SetRuleTimer { id, hash: sockowl_proto::Hash::ZERO, secs: Some(60) }), "no such rule");
}

/// Design 1b: a removal or a timer change names the rule by id and hash.
/// With another hash (the rule changed since the UI showed it) nothing
/// happens; with the right one it acts.
#[test]
fn rule_changes_need_the_rule_hash() {
    let (mut m, _) = monitor();
    m.request(Request::ToggleBlock(rules::BlockTarget::Port(sockowl_common::IPPROTO_TCP, 25)));
    let id = m.rules.rules[0].id;
    let hash = m.rules.rules[0].hash().unwrap();
    let wrong = sockowl_proto::Hash([1; 32]);
    let refused = m.request(Request::RemoveRule { id, hash: wrong });
    assert!(refused.contains("changed since the UI showed it"), "{refused}");
    let refused = m.request(Request::SetRuleTimer { id, hash: wrong, secs: Some(60) });
    assert!(refused.contains("changed since the UI showed it"), "{refused}");
    assert_eq!((m.rules.rules.len(), m.rules.rules[0].until), (1, None), "nothing changed");
    // Hits do not change the hash: traffic between snapshot and request
    // does not refuse it.
    m.rules.rules[0].hits += 5;
    let msg = m.request(Request::SetRuleTimer { id, hash, secs: Some(60) });
    assert!(msg.contains("ends in"), "{msg}");
    // The end time is part of the rule: the old hash no longer fits.
    let refused = m.request(Request::RemoveRule { id, hash });
    assert!(refused.contains("changed since the UI showed it"), "{refused}");
    let hash = m.rules.rules[0].hash().unwrap();
    let msg = m.request(Request::RemoveRule { id, hash });
    assert!(msg.starts_with("removed"), "{msg}");
    assert!(m.rules.rules.is_empty() && m.probe.table.is_empty());
}

/// The TUI's d and t in the Rules tab send the hash of the rule in the
/// client's snapshot, as it came over the socket (JSON), and the monitor
/// takes it. A stale snapshot gets its request refused.
#[test]
fn tui_rule_keys_send_the_hash_of_the_shown_rule() {
    let (mut m, _) = monitor();
    m.request(Request::ToggleBlock(rules::BlockTarget::Port(sockowl_common::IPPROTO_TCP, 25)));
    let id = m.rules.rules[0].id;
    let mut app = App::default();
    let over_socket = |m: &Monitor<Fake>| -> Snapshot { serde_json::from_str(&serde_json::to_string(&m.snapshot()).unwrap()).unwrap() };
    let mut client = Client::new(over_socket(&m), &mut app);
    app.on_key(crate::app::Key::Char('5'));
    let Some(req) = client.action(&mut app, Action::CycleRuleTimer) else { panic!("{}", app.status) };
    let Request::SetRuleTimer { id: rid, hash, secs: Some(_) } = req.clone() else { panic!("{req:?}") };
    assert_eq!((rid, hash), (id, m.rules.rules[0].hash().unwrap()));
    assert!(m.request(req).contains("ends in"));
    // The client still shows the rule without an end time: its removal
    // is refused.
    let Some(stale) = client.action(&mut app, Action::RemoveRule) else { panic!("{}", app.status) };
    assert!(m.request(stale).contains("changed since the UI showed it"));
    assert_eq!(m.rules.rules.len(), 1);
    client.apply(over_socket(&m), &mut app);
    let Some(req) = client.action(&mut app, Action::RemoveRule) else { panic!("{}", app.status) };
    assert_eq!(req, Request::RemoveRule { id, hash: m.rules.rules[0].hash().unwrap() });
    assert!(m.request(req).starts_with("removed"));
    assert!(m.rules.rules.is_empty());
}

#[test]
fn profiles_replace_the_file_rules_and_keep_temporary_ones() {
    let _fs = crate::test_fs_lock();
    rulefile::TRUST_OWN_FILES.with(|t| t.set(true));
    let dir = std::env::temp_dir().join(format!("sockowl-profiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    let base = dir.join("rules.toml");
    std::fs::write(&base, "[[rule]]\naction = \"deny\"\nport = 25\n\n[[host]]\nname = \"ads.example\"\n").unwrap();
    std::fs::write(dir.join("profiles/home.toml"), "default = \"deny\"\n\n[[rule]]\naction = \"allow\"\nport = 443\norigin = \"ask:alice\"\n").unwrap();
    std::fs::write(dir.join("profiles/broken.toml"), "[[rule]]\naction = \"maybe\"\n").unwrap();
    let (mut m, _) = monitor();
    let a = Args { rules: Some(base.clone()), ..args(1000, 30) };
    assert!(m.load_rules_file(&a).unwrap().unwrap().starts_with("1 rules from"));
    assert_eq!(m.rules.rules[0].origin, rules::Origin::default(), "a rule without origin is local");
    m.request(Request::ToggleBlock(rules::BlockTarget::Port(IPPROTO_TCP, 9)));
    m.rules.set_temporary(m.rules.rules[0].id);
    // A session rule like a rule of the profile, and a timed rule.
    let p443 = rules::Match { ports: Some((443, 443)), ..Default::default() };
    m.request(Request::AddRules { action: rules::Action::Allow, rules: vec![(p443, String::new())], time: crate::proto::RuleTime::Session, place: crate::proto::Place::Top, source: crate::proto::RuleSource::Local });
    let p80 = rules::Match { ports: Some((80, 80)), ..Default::default() };
    m.request(Request::AddRules { action: rules::Action::Allow, rules: vec![(p80, String::new())], time: crate::proto::RuleTime::Hour, place: crate::proto::Place::Top, source: crate::proto::RuleSource::Local });
    let msg = m.request(Request::LoadProfile("home".into()));
    assert!(msg.starts_with("profile home: 1 rules from"), "{msg}");
    assert!(msg.ends_with(", 1 timed rules of before removed, 1 session rules like file rules removed"), "{msg}");
    let shown: Vec<String> = m.rules.rules.iter().map(|r| r.to_string()).collect();
    assert_eq!(shown, ["deny tcp port 9", "allow port 443"], "temporary rule stays on top");
    let origins: Vec<String> = m.rules.rules.iter().map(|r| r.origin.to_string()).collect();
    assert_eq!(origins, ["local:root", "ask:alice"], "the block key's user, the file's origin");
    assert_eq!((m.rules.default, m.rules.hosts.len(), m.rules.profile.as_str()), (rules::Action::Deny, 0, "home"));
    assert_eq!(std::fs::read_to_string(dir.join("profile")).unwrap(), "home\n");
    assert_eq!(m.rules_path, dir.join("profiles/home.toml"), "s saves into the profile");
    // A broken profile changes nothing.
    let msg = m.request(Request::LoadProfile("broken".into()));
    assert!(msg.contains("no file rules loaded") && m.rules.profile == "home", "{msg}");
    assert!(m.request(Request::LoadProfile("../etc".into())).contains("use a-z"));
    // Back to the default: the file at start, and no remembered profile.
    let msg = m.request(Request::LoadProfile("default".into()));
    assert!(msg.starts_with("profile default: 1 rules from"), "{msg}");
    assert_eq!((m.rules.default, m.rules.hosts.len(), m.rules.profile.as_str()), (rules::Action::Allow, 1, ""));
    assert!(!dir.join("profile").exists());
    assert_eq!(crate::client::list_profiles(&dir.join("profiles")), ["default", "broken", "home"]);
    rulefile::TRUST_OWN_FILES.with(|t| t.set(false));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn each_request_names_its_user_in_the_rule_origin() {
    let (mut m, _) = monitor();
    let port = |p| rules::Match { ports: Some((p, p)), ..Default::default() };
    let add = |p, place, source| Request::AddRules {
        action: rules::Action::Allow,
        rules: vec![(port(p), String::new())],
        time: crate::proto::RuleTime::Always,
        place,
        source,
    };
    use crate::proto::{Place, RuleSource};
    m.request_as(Request::ToggleBlock(BlockTarget::Port(IPPROTO_TCP, 25)), "j");
    m.request_as(add(443, Place::Top, RuleSource::Local), "1001");
    m.request_as(add(80, Place::Bottom, RuleSource::Learn), "alice");
    // Place and source are independent: learn on top, local at the end.
    m.request_as(add(8080, Place::Top, RuleSource::Learn), "bob");
    m.request_as(add(22, Place::Bottom, RuleSource::Local), "carol");
    let got: Vec<(String, String)> = m.rules.rules.iter().map(|r| (r.to_string(), r.origin.to_string())).collect();
    let want = [
        ("allow port 8080", "learn:bob"),
        ("allow port 443", "local:1001"),
        ("deny tcp port 25", "local:j"),
        ("allow port 80", "learn:alice"),
        ("allow port 22", "local:carol"),
    ];
    assert_eq!(got, want.map(|(a, b)| (a.to_string(), b.to_string())));
    // The snapshot carries it to the UIs; the rules file saves it.
    let snap = m.snapshot();
    assert_eq!(snap.rules.rules[3].origin, rules::Origin::Learn { user: "alice".into() });
    assert!(rulefile::render(&m.rules).contains("\norigin = \"learn:alice\"\n"));
}

#[test]
fn the_ui_sends_learn_for_suggestions_and_local_for_the_rule_menu() {
    let (mut m, _) = monitor();
    let mut app = App::default();
    let m80 = rules::Match { ports: Some((80, 80)), ..Default::default() };
    app.suggestions = vec![crate::learn::Suggestion { m: m80, count: 1, examples: vec!["192.0.2.1".into()], picked: true }];
    act(&mut m, &mut app, Action::AddSuggested);
    let m22 = rules::Match { ports: Some((22, 22)), ..Default::default() };
    act(&mut m, &mut app, Action::AddRules { action: rules::Action::Deny, rules: vec![(m22, String::new())], time: rules::RuleTime::Always });
    let got: Vec<String> = m.rules.rules.iter().map(|r| format!("{r} {}", r.origin)).collect();
    assert_eq!(got, ["deny port 22 local:root", "allow port 80 learn:root"]);
}

#[test]
fn rules_file_owned_by_a_user_is_refused() {
    let _fs = crate::test_fs_lock();
    let (mut m, _) = monitor();
    let dir = std::env::temp_dir().join(format!("sockowl-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rules.toml");
    std::fs::write(&path, "[[rule]]\naction = \"deny\"\nport = 25\n").unwrap();
    let a = Args { rules: Some(path.clone()), ..args(1000, 30) };
    let msg = m.load_rules_file(&a).unwrap_err();
    std::fs::remove_dir_all(&dir).unwrap();
    // Tests run as a normal user, so the file is not root's.
    assert!(msg.contains("not owned by root") && msg.contains("no file rules loaded"), "{msg}");
    assert!(m.rules.rules.is_empty());
    let missing = Args { rules: Some(dir.join("gone.toml")), ..args(1000, 30) };
    assert!(m.load_rules_file(&missing).unwrap_err().contains("no file rules loaded"), "explicit path must exist");
}

#[test]
fn kernel_verdicts_read_while_rules_are_in_force() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    let st = sockowl_common::ConnState { dir: sockowl_common::DIR_IN, action: sockowl_common::ACTION_DENY, ..Default::default() };
    m.probe.conns.insert(sockowl_common::ConnKey::from_flow(&key(50001)), st);
    m.tick_at(secs(t0, 1));
    assert_eq!(m.collector.flows[&key(50001)].conn, None, "no rules: not read");
    m.rules.default = rules::Action::Deny;
    m.tick_at(secs(t0, 2));
    assert_eq!(m.collector.flows[&key(50001)].conn, Some(st));
    let mut app = App::default();
    act(&mut m, &mut app, Action::ToggleBlockPort);
    assert_eq!(m.probe.default, sockowl_common::ACTION_DENY, "default sent with the table");
}

#[test]
fn blocked_hostnames_reach_the_kernel_and_leave_it() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    // The test answers come from 198.51.100.9 (key's remote end). Set after
    // the first tick, which reads the real resolv.conf.
    m.guard.resolv = "nameserver 198.51.100.9\n".into();
    // An answer for example.com before the block: the block finds it.
    let mut dns = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 9]);
    let mut ev = sockowl_common::NameEvent {
        key: key(53),
        len: dns.len() as u16,
        kind: sockowl_common::NAME_DNS,
        _pad: 0,
        data: [0; sockowl_common::NAME_DATA],
    };
    ev.data[..dns.len()].copy_from_slice(&dns);
    m.probe.names.push_back(ev);
    m.tick_at(secs(t0, 2));
    assert!(m.probe.blocked.is_empty());
    let ip: std::net::IpAddr = "198.51.100.9".parse().unwrap();
    let msg = m.request(Request::BlockHost { pattern: "*.Example.com".into(), comment: String::new() });
    assert!(msg.starts_with("blocked host *.example.com"), "{msg}");
    assert_eq!(m.probe.blocked, HashSet::from([ip]));
    assert_eq!(m.rules.hosts[0].addrs, vec![ip]);
    // A new answer while the block holds goes to the kernel at once,
    // without a tick.
    let mut dns2 = vec![0, 2, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    dns2.extend_from_slice(b"\x03cdn\x07example\x03com\x00\x00\x01\x00\x01");
    dns2.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 5]);
    ev.len = dns2.len() as u16;
    ev.data = [0; sockowl_common::NAME_DATA];
    ev.data[..dns2.len()].copy_from_slice(&dns2);
    m.probe.names.push_back(ev);
    assert!(m.poll_names(secs(t0, 2)));
    assert!(m.probe.blocked.contains(&"203.0.113.5".parse().unwrap()));
    let text = rulefile::render(&m.rules);
    assert!(text.contains("[[host]]\nname = \"*.example.com\""), "{text}");
    let id = m.rules.hosts[0].id;
    assert!(m.request(Request::RemoveHost(id)).starts_with("unblocked host"));
    assert!(m.probe.blocked.is_empty(), "the addresses leave the kernel");
}

#[test]
fn blocklists_block_names_below_their_entries() {
    let (mut m, t0) = monitor();
    let names: HashSet<String> = ["example.com".to_string()].into();
    m.rules.add_blocklist("/etc/sockowl/lists/test.txt", "test", Ok((names, 2))).unwrap();
    m.rules.add_blocklist("/etc/sockowl/lists/gone.txt", "", Err("No such file or directory".into())).unwrap();
    assert!(m.rules.has_host_blocks());
    m.guard.resolv = "nameserver 198.51.100.9\n".into();
    // An answer for cdn.example.com, below a listed name: a list blocks
    // server names in the kernel, not addresses.
    let mut dns = vec![0, 2, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x03cdn\x07example\x03com\x00\x00\x01\x00\x01");
    dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 5]);
    let mut ev = sockowl_common::NameEvent {
        key: key(53),
        len: dns.len() as u16,
        kind: sockowl_common::NAME_DNS,
        _pad: 0,
        data: [0; sockowl_common::NAME_DATA],
    };
    ev.data[..dns.len()].copy_from_slice(&dns);
    m.probe.names.push_back(ev);
    assert!(!m.poll_names(secs(t0, 1)));
    assert!(m.probe.blocked.is_empty());
    assert_eq!((m.rules.blocklists[0].addrs, m.rules.blocklists[1].addrs), (0, 0));
    assert!(m.rules.sni_entries().contains_key(&sockowl_common::sni_hash("example.com")), "the kernel gets the name");
    // The names never go to the UI; the counts do.
    let snap = serde_json::to_string(&m.snapshot()).unwrap();
    assert!(!snap.contains("\"example.com\"") && snap.contains("\"count\":1"), "{snap}");
    let text = rulefile::render(&m.rules);
    assert!(text.contains("[[blocklist]]\npath = \"/etc/sockowl/lists/test.txt\"\ncomment = \"test\"\n"), "{text}");
    assert_eq!(rulefile::parse(&text).unwrap().blocklists.len(), 2);
    // d removes the list, and its addresses leave the kernel.
    let id = m.rules.blocklists[0].id;
    assert!(m.request(Request::RemoveHost(id)).starts_with("removed blocklist /etc/sockowl/lists/test.txt"));
    assert!(m.probe.blocked.is_empty());
    // A reload reads the files again: here they do not exist.
    let msg = m.request(Request::ReloadBlocklists);
    assert!(msg.contains("/etc/sockowl/lists/gone.txt failed"), "{msg}");
}

#[test]
fn dns_answers_name_flows() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    // Answer for example.com: A 198.51.100.9, the flows' remote address.
    let mut dns = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 9]);
    let mut ev = sockowl_common::NameEvent {
        key: key(53),
        len: dns.len() as u16,
        kind: sockowl_common::NAME_DNS,
        _pad: 0,
        data: [0; sockowl_common::NAME_DATA],
    };
    ev.data[..dns.len()].copy_from_slice(&dns);
    m.probe.names.push_back(ev);
    m.tick_at(secs(t0, 1));
    assert_eq!(m.collector.flows[&key(50001)].host.as_deref(), Some("example.com"));
    assert_eq!(m.collector.flows[&key(50001)].host_source, "dns");
    assert_eq!(m.collector.flows[&key(50001)].trusted_host, None, "the server is no resolver of this host");
    let mut app = App::default();
    let rows = app.conn_rows(&m.collector, &m.names);
    assert_eq!(rows[0].remote, "example.com:443");
    assert_eq!(rows[0].remote_addr, "198.51.100.9:443");
    app.on_key(crate::app::Key::Char('h'));
    assert_eq!(app.conn_rows(&m.collector, &m.names)[0].remote, "198.51.100.9:443", "h shows addresses");

    // A ClientHello on this connection names it by SNI, over DNS.
    let mut hello = vec![0x16, 0x03, 0x01, 0, 0, 0x01, 0, 0, 0, 3, 3];
    hello.extend_from_slice(&[0; 32]);
    hello.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
    let sni = b"cdn.example.net";
    let ext_len = (9 + sni.len()) as u16;
    hello.extend_from_slice(&ext_len.to_be_bytes());
    hello.extend_from_slice(&[0, 0]);
    hello.extend_from_slice(&((5 + sni.len()) as u16).to_be_bytes());
    hello.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
    hello.push(0);
    hello.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    hello.extend_from_slice(sni);
    let mut ev = sockowl_common::NameEvent {
        key: key(50001),
        len: hello.len() as u16,
        kind: sockowl_common::NAME_TLS,
        _pad: 0,
        data: [0; sockowl_common::NAME_DATA],
    };
    ev.data[..hello.len()].copy_from_slice(&hello);
    m.probe.names.push_back(ev);
    m.tick_at(secs(t0, 2));
    let f = &m.collector.flows[&key(50001)];
    assert_eq!((f.host.as_deref(), f.host_source), (Some("cdn.example.net"), "tls"));
    // The same answer from a resolver of resolv.conf is trusted; the
    // server name stays only in `host`.
    m.guard.resolv = "nameserver 198.51.100.9\n".into();
    let mut ev = sockowl_common::NameEvent {
        key: key(53),
        len: dns.len() as u16,
        kind: sockowl_common::NAME_DNS,
        _pad: 0,
        data: [0; sockowl_common::NAME_DATA],
    };
    ev.data[..dns.len()].copy_from_slice(&dns);
    m.probe.names.push_back(ev);
    m.tick_at(secs(t0, 3));
    let f = &m.collector.flows[&key(50001)];
    assert_eq!((f.host.as_deref(), f.trusted_host.as_deref()), (Some("cdn.example.net"), Some("example.com")));
    // The connection expires: its name goes with it.
    m.probe.flows.clear();
    for s in 3..40 {
        m.tick_at(secs(t0, s));
    }
    assert!(m.sni.is_empty());
}

/// A program rule from an answer names the exact file of the question's
/// process, never its shown path; a process whose path no rule can name
/// gets no program rule.
#[test]
fn ask_rule_names_the_exact_file() {
    use crate::app::Answer;
    let (mut m, t0) = monitor();
    let ev = sockowl_common::AskEvent { key: sockowl_common::ConnKey::from_flow(&key(443)), tgid: std::process::id(), _pad: 0 };
    m.probe.asks.push_back(ev);
    m.poll_asks(t0);
    let real = "/usr/bin/cu\u{200b}rl";
    m.asks.pending[0].exe = "/usr/bin/cu?rl".into();
    m.asks.pending[0].path = Some(real.into());
    let mut app = App::default();
    let always = Answer::Rule { allow: true, time: crate::proto::RuleTime::Always };
    m.asks.pending[0].path = None;
    act(&mut m, &mut app, Action::Answer(always));
    assert!(app.status.starts_with("no rule can name this program file"), "{}", app.status);
    assert!(m.rules.rules.is_empty() && m.asks.pending.len() == 1);
    m.asks.pending[0].path = Some(real.into());
    act(&mut m, &mut app, Action::Answer(always));
    assert!(m.asks.pending.is_empty(), "{}", app.status);
    assert_eq!(m.rules.rules[0].m.exe.as_deref(), Some(real));
}

/// A rule added while a question waits drops the destinations it
/// decides, by the question's exact path as the kernel matches: a rule
/// for another file that shows the same decides nothing.
#[test]
fn decided_asks_match_the_exact_file() {
    let (mut m, t0) = monitor();
    let ev = sockowl_common::AskEvent { key: sockowl_common::ConnKey::from_flow(&key(443)), tgid: std::process::id(), _pad: 0 };
    m.probe.asks.push_back(ev);
    m.poll_asks(t0);
    let real = "/usr/bin/cu\u{200b}rl";
    m.asks.pending[0].exe = "/usr/bin/cu?rl".into();
    m.asks.pending[0].path = Some(real.into());
    let allow = |exe: &str| Request::AddRules {
        action: crate::rules::Action::Allow,
        rules: vec![(crate::rules::Match { exe: Some(exe.into()), ..Default::default() }, String::new())],
        time: crate::rules::RuleTime::Always,
        place: crate::rules::Place::Bottom,
        source: crate::rules::RuleSource::Local,
    };
    // An answer or a profile load runs this check.
    m.request(allow("/usr/bin/cu?rl"));
    assert_eq!(m.rules.rules.len(), 1);
    m.drop_decided_asks();
    assert_eq!(m.asks.pending.len(), 1, "a rule for the literal ? file decides nothing here");
    // No exact path: no program rule decides it.
    m.request(allow(real));
    m.asks.pending[0].path = None;
    m.drop_decided_asks();
    assert_eq!(m.asks.pending.len(), 1);
    m.asks.pending[0].path = Some(real.into());
    m.drop_decided_asks();
    assert!(m.asks.pending.is_empty(), "the rule for the exact file decides it");
}

#[test]
fn ask_answers_once_or_by_rule() {
    use crate::app::Answer;
    let (mut m, t0) = monitor();
    let me = std::process::id();
    let conn = |port, rport| sockowl_common::ConnKey {
        local_port: port,
        remote_port: rport,
        ..sockowl_common::ConnKey::from_flow(&key(443))
    };
    let ask = |k| sockowl_common::AskEvent { key: k, tgid: me, _pad: 0 };
    let (k1, k2, k3) = (conn(40000, 443), conn(40001, 443), conn(40002, 80));
    for k in [k1, k2, k3] {
        m.probe.asks.push_back(ask(k));
    }
    m.poll_asks(t0);
    assert_eq!(m.asks.pending.len(), 1, "one question per program");
    assert_eq!(m.asks.pending[0].dests.len(), 2);
    assert!(!m.asks.pending[0].exe.is_empty(), "exe of this test process");
    let mut app = App::default();

    // o: only the selected destination (port 443, two connections), once.
    act(&mut m, &mut app, Action::Answer(Answer::Once { allow: true }));
    assert_eq!(m.probe.verdicts, vec![(k1, sockowl_common::ACTION_ALLOW), (k2, sockowl_common::ACTION_ALLOW)]);
    assert_eq!(m.asks.pending[0].dests.len(), 1, "port 80 still waits");
    // A second UI answering the same destination late changes nothing.
    let q = m.asks.pending[0].id;
    let dest = crate::proto::DestId { remote: crate::ask::remote(&k1), port: 443, proto: k1.proto };
    let exe = m.asks.pending[0].exe.clone();
    let answer = |question, exe: &str, dest| Request::Answer { question, exe: exe.into(), dest, scope: ask::Scope::Program, answer: Answer::Once { allow: false } };
    assert_eq!(m.request(answer(q, &exe, dest)), "destination already answered or not in the question: nothing done");
    let gone = ask::AskId { n: q.n + 1, ..q };
    assert_eq!(m.request(answer(gone, &exe, dest)), "question already answered or timed out");
    assert_eq!(m.probe.verdicts.len(), 2);
    // Design 1b: the answer is bound to the question. The id of a question
    // of an earlier run (another boot nonce, same counter), another program
    // or a destination the question does not have: refused.
    let port80 = crate::proto::DestId { port: 80, ..dest };
    let before_restart = ask::AskId { boot: q.boot.wrapping_add(1), ..q };
    assert_eq!(m.request(answer(before_restart, &exe, port80)), "question of an earlier run of the monitor: nothing done");
    assert_eq!(m.request(answer(q, "/usr/bin/other", port80)), "answer for another program than the question: nothing done");
    let elsewhere = crate::proto::DestId { remote: "192.0.2.99".parse().unwrap(), ..port80 };
    assert_eq!(m.request(answer(q, &exe, elsewhere)), "destination already answered or not in the question: nothing done");
    assert_eq!((m.probe.verdicts.len(), m.asks.pending[0].dests.len()), (2, 1), "nothing answered");
    // The upcast id of an old snapshot (nonce 0) never matches.
    assert_ne!(q.boot, 0);
    assert!(m.request(answer(ask::AskId { boot: 0, ..q }, &exe, port80)).contains("earlier run"));

    // d with port scope: a temporary deny rule; the question is decided.
    act(&mut m, &mut app, Action::AskScope(1));
    act(&mut m, &mut app, Action::Answer(Answer::Rule { allow: false, time: crate::proto::RuleTime::Session }));
    assert!(m.asks.pending.is_empty(), "{}", app.status);
    let r = &m.rules.rules[0];
    assert_eq!((r.action, r.temporary, r.m.ports), (rules::Action::Deny, true, Some((80, 80))));
    assert_eq!(r.origin, rules::Origin::Ask { user: "root".into() }, "the user who answered");
    assert_eq!(m.probe.table.len(), 1, "rule in the kernel");
    assert!(!rulefile::render(&m.rules).contains("[[rule]]"), "temporary rules are not saved");

    // A with program scope: always; later connections of it are decided.
    m.probe.asks.push_back(ask(conn(40003, 8443)));
    m.poll_asks(t0);
    act(&mut m, &mut app, Action::Answer(Answer::Rule { allow: true, time: crate::proto::RuleTime::Always }));
    assert!(m.asks.pending.is_empty());
    // Events queued before the answer do not bring the question back.
    m.probe.asks.push_back(ask(conn(40005, 8443)));
    m.probe.asks.push_back(ask(conn(40006, 9000)));
    m.poll_asks(t0);
    assert!(m.asks.pending.is_empty(), "the program rule decides them");
    assert!(rulefile::render(&m.rules).contains("action = \"allow\""));

    // A question nobody answers is denied after the timeout.
    // Unknown process: no program rule, but port and destination work.
    let unknown = sockowl_common::AskEvent { key: conn(40004, 22), tgid: 0, _pad: 0 };
    m.probe.asks.push_back(unknown);
    m.poll_asks(t0);
    assert_eq!(m.asks.pending[0].comm, "unknown process");
    act(&mut m, &mut app, Action::AskScope(-1));
    act(&mut m, &mut app, Action::Answer(Answer::Rule { allow: true, time: crate::proto::RuleTime::Session }));
    assert!(app.status.contains("process unknown"), "{}", app.status);
    act(&mut m, &mut app, Action::AskScope(1));
    act(&mut m, &mut app, Action::Answer(Answer::Rule { allow: true, time: crate::proto::RuleTime::Session }));
    assert!(m.asks.pending.is_empty(), "{}", app.status);
    assert_eq!(m.rules.rules[0].m.to_string(), "out tcp port 22");
    let unknown = sockowl_common::AskEvent { key: conn(40007, 23), tgid: 0, _pad: 0 };
    m.probe.asks.push_back(unknown);
    m.poll_asks(t0);
    m.poll_asks(t0 + ask::ASK_TIMEOUT);
    assert_eq!(m.probe.verdicts.last(), Some(&(unknown.key, sockowl_common::ACTION_DENY)));
    assert!(m.asks.pending.is_empty());
}

/// The notifier answers with the id, program and destination of the
/// question it got in its light snapshot (as JSON), and the monitor takes
/// the answer.
#[test]
fn notifier_answers_are_bound_and_accepted() {
    let (mut m, t0) = monitor();
    let k = sockowl_common::ConnKey::from_flow(&key(443));
    m.probe.asks.push_back(sockowl_common::AskEvent { key: k, tgid: std::process::id(), _pad: 0 });
    m.poll_asks(t0);
    let light: Snapshot = serde_json::from_str(&serde_json::to_string(&m.snapshot().light()).unwrap()).unwrap();
    let q = &light.questions[0];
    let reqs = crate::notify::requests(q, "deny");
    let Some(Request::Answer { question, exe, dest, .. }) = reqs.first() else { panic!("{reqs:?}") };
    let open = &m.asks.pending[0];
    assert_eq!((*question, exe.as_str(), *dest), (open.id, open.exe.as_str(), crate::proto::DestId::from(&open.dests[0])));
    let msg = m.request(reqs[0].clone());
    assert!(msg.starts_with("deny out exe"), "{msg}");
    assert!(m.asks.pending.is_empty());
    assert_eq!(m.rules.rules[0].origin, rules::Origin::Ask { user: "root".into() });
}

#[test]
fn failed_block_leaves_no_rule() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    m.probe.fail_block = true;
    let mut app = App::default();
    act(&mut m, &mut app, Action::ToggleBlockRemote);
    assert!(app.status.contains("rule update failed"), "{}", app.status);
    assert!(m.rules.rules.is_empty());
}

#[test]
fn process_block_marks_running_pids_by_exe() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    // This test process is a running process with a known exe.
    let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
    let pid = std::process::id();
    let f = m.collector.flows.get_mut(&key(50001)).unwrap();
    f.owner = Some(crate::procmap::Owner {
        details: Some(crate::procmap::ProcDetails { exe: me.clone(), path: Some(me.clone()), ..Default::default() }),
        ..Owner::new(pid, "test")
    });
    let mut app = App { tab: Tab::Processes, ..App::default() };
    act(&mut m, &mut app, Action::ToggleBlockProcess);
    assert_eq!((m.probe.table[0].fields, m.probe.table[0].exe), (RULE_EXE, 1), "{}", app.status);
    assert_eq!(m.probe.exe_ids.get(&me), Some(&1));
    assert!(m.probe.marked.contains(&(1, pid)), "running pid marked at once");
}

#[test]
fn snapshot_and_requests_survive_json() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    let f = m.collector.flows.get_mut(&key(50001)).unwrap();
    f.owner = Some(Owner { container: Some("web".into()), ..Owner::new(7, "curl") });
    f.state = "ESTAB";
    f.host = Some("example.com".into());
    f.host_source = "tls";
    m.toggle_block(BlockTarget::Exe("/usr/bin/curl".into()), "root");
    let k = sockowl_common::ConnKey::from_flow(&key(50001));
    m.probe.asks.push_back(sockowl_common::AskEvent { key: k, tgid: std::process::id(), _pad: 0 });
    m.poll_asks(t0);
    m.start_capture(Target::Connection { key: key(50001), label: "x".into() }, None).unwrap();
    m.probe.ring.push_back(PacketEvent { cap_len: 3, data: [7; CAPTURE_LEN], ..packet() });
    m.drain_capture(DRAIN_BATCH);

    let snap = m.snapshot();
    let json = serde_json::to_string(&snap).unwrap();
    let back: Snapshot = serde_json::from_str(&json).unwrap();
    let (a, b) = (&snap.collector.flows[&key(50001)], &back.collector.flows[&key(50001)]);
    assert_eq!((&a.owner, a.state, &a.host, a.host_source), (&b.owner, b.state, &b.host, b.host_source));
    assert_eq!(back.collector.flows.len(), 1);
    assert_eq!(back.names.get(2), snap.names.get(2));
    assert_eq!(back.rules.rules, snap.rules.rules);
    assert_eq!(back.rules.exe_ids(), snap.rules.exe_ids());
    // The exact path stays in sockowld: the answer names the question.
    let same_since = |mut p: ask::Prompt| {
        p.since = t0;
        p.path = None;
        p
    };
    assert_eq!(back.questions.iter().cloned().map(same_since).collect::<Vec<_>>(), snap.questions.iter().cloned().map(same_since).collect::<Vec<_>>());
    let drift = back.questions[0].since.saturating_duration_since(snap.questions[0].since);
    assert!(drift < Duration::from_secs(1), "age kept, to the millisecond: {drift:?}");
    assert_eq!(back.capture, snap.capture);

    let packets = m.take_packets();
    let json = crate::proto::line(&crate::proto::ToClient::Packets(packets.clone()));
    assert!(json.contains("\"data\":\"BwcH\""), "bytes as base64: {json}");
    let Ok(crate::proto::ToClient::Packets(back)) = serde_json::from_str(&json) else { panic!("{json}") };
    assert_eq!(back, packets);

    let q = &snap.questions[0];
    for req in [
        Request::ToggleBlock(BlockTarget::host("192.0.2.1".parse().unwrap())),
        Request::ToggleBlock(BlockTarget::Port(6, 25)),
        Request::RemoveRule { id: 3, hash: sockowl_proto::Hash([3; 32]) },
        Request::SaveRules,
        Request::Answer {
            question: q.id,
            exe: q.exe.clone(),
            dest: (&q.dests[0]).into(),
            scope: ask::Scope::Port,
            answer: crate::app::Answer::Rule { allow: true, time: crate::proto::RuleTime::Session },
        },
        Request::StartCapture { target: Target::Process { pid: 7, comm: "curl".into(), exe: "/usr/bin/cu\u{200b}rl".into() }, replace: Some(3) },
        Request::StopCapture { id: 3 },
        Request::ToggleBlock(BlockTarget::Exe("/usr/bin/cu\u{202e}rl".into())),
    ] {
        let json = serde_json::to_string(&sockowl_proto::local::RequestV7::from(req.clone())).unwrap();
        let back: sockowl_proto::local::RequestV7 = serde_json::from_str(&json).unwrap();
        assert_eq!(Request::from(back), req, "{json}");
    }
}

#[test]
fn engine_orders_messages_and_ticks_on_time() {
    use crate::{engine::Engine, proto::ToClient};
    let (mut m, _) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    let mut e = Engine::new(m, Duration::from_secs(1));
    assert_eq!(e.mon.collector.flows.len(), 1, "first sample at start");
    let kinds = |msgs: &[ToClient]| {
        msgs.iter()
            .map(|m| match m {
                ToClient::Snapshot(_) => "snapshot",
                ToClient::Packets(_) => "packets",
                ToClient::Reply { .. } => "reply",
                ToClient::Status(_) => "status",
                _ => "other",
            })
            .collect::<Vec<_>>()
    };
    let req = Request::ToggleBlock(BlockTarget::Port(6, 25));
    let out = e.request(req.clone(), "root");
    assert_eq!(kinds(&out), ["snapshot", "reply"]);
    match &out[1] {
        ToClient::Reply { req: r, msg } => assert_eq!((r, msg.starts_with("blocked")), (&req, true), "{msg}"),
        _ => unreachable!(),
    }
    let now = Instant::now();
    assert!(e.step(now).is_empty(), "nothing due");
    assert!(e.wait() <= Duration::from_secs(1));
    assert_eq!(kinds(&e.step(now + Duration::from_secs(1))), ["snapshot"], "tick due");
    // Far behind: one tick, not a burst to catch up.
    assert_eq!(kinds(&e.step(now + Duration::from_secs(60))), ["snapshot"]);
    assert!(e.step(now + Duration::from_millis(60_500)).is_empty());
}

#[test]
fn container_tables_read_once_per_new_unowned_flow() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    assert_eq!(m.containers_asked, Some(secs(t0, 1)), "new flow without owner");
    m.probe.flows = vec![(key(50001), tx(20))];
    m.tick_at(secs(t0, 10));
    assert_eq!(m.containers_asked, Some(secs(t0, 1)), "same flow: not again");
    m.probe.flows = vec![(key(50001), tx(30)), (key(50002), tx(10))];
    m.tick_at(secs(t0, 20));
    assert_eq!(m.containers_asked, Some(secs(t0, 20)), "another new flow");
}

#[test]
fn asks_without_process_read_container_tables_once_per_connection() {
    let (mut m, t0) = monitor();
    let k = sockowl_common::ConnKey::from_flow(&key(50001));
    let ask = |key| sockowl_common::AskEvent { key, tgid: 0, _pad: 0 };
    m.probe.asks.push_back(ask(k));
    m.poll_asks(secs(t0, 1));
    assert_eq!(m.containers_asked, Some(secs(t0, 1)));
    // A retransmit of the same connection: no new read.
    m.probe.asks.push_back(ask(k));
    m.poll_asks(secs(t0, 3));
    assert_eq!(m.containers_asked, Some(secs(t0, 1)));
    m.probe.asks.push_back(ask(sockowl_common::ConnKey { local_port: 50002, ..k }));
    m.poll_asks(secs(t0, 4));
    assert_eq!(m.containers_asked, Some(secs(t0, 4)), "a new connection");
}

#[test]
fn failed_rule_edit_leaves_nothing_behind() {
    let (mut m, _) = monitor();
    let msg = m.change_rules(&rules::Origin::default(), |r| {
        r.default = rules::Action::Deny;
        r.insert(usize::MAX, rules::Action::Deny, BlockTarget::Port(6, 25).into(), "")?;
        r.insert(usize::MAX, rules::Action::Deny, BlockTarget::Port(6, 25).into(), "").map(|_| String::new())
    });
    assert!(msg.contains("already exists"), "{msg}");
    assert!(m.rules.rules.is_empty(), "the first rule of the failed edit is gone");
    assert_eq!(m.rules.default, rules::Action::Allow, "and the default too");
    assert!(m.probe.table.is_empty());
    // The next change does not carry the failed edit into the kernel.
    m.toggle_block(BlockTarget::Port(17, 53), "root");
    assert_eq!((m.rules.rules.len(), m.probe.default), (1, sockowl_common::ACTION_ALLOW));
}

#[test]
fn rule_the_kernel_could_not_match_yet_decides_without_a_question() {
    let (mut m, t0) = monitor();
    let me = std::fs::read_link("/proc/self/exe").unwrap().to_string_lossy().into_owned();
    m.change_rules(&rules::Origin::default(), |r| {
        let m = rules::Match { exe: Some(me.clone()), dir: Some(rules::Dir::Out), ..Default::default() };
        r.insert(0, rules::Action::Allow, m, "").map(|_| String::new())
    });
    let k = sockowl_common::ConnKey::from_flow(&key(50001));
    m.probe.asks.push_back(sockowl_common::AskEvent { key: k, tgid: std::process::id(), _pad: 0 });
    m.poll_asks(t0);
    assert!(m.asks.pending.is_empty(), "no question");
    assert_eq!(m.probe.verdicts, vec![(k, sockowl_common::ACTION_ALLOW)], "the rule's verdict, not a hang");
}

#[test]
fn connections_beyond_the_question_limit_are_denied_not_lost() {
    let (mut m, t0) = monitor();
    let k = sockowl_common::ConnKey::from_flow(&key(50001));
    for port in 0..=256u16 {
        let key = sockowl_common::ConnKey { local_port: 10_000 + port, ..k };
        m.probe.asks.push_back(sockowl_common::AskEvent { key, tgid: std::process::id(), _pad: 0 });
    }
    // ASK_BATCH events per poll.
    m.poll_asks(t0);
    m.poll_asks(t0);
    assert_eq!(m.asks.pending[0].conns(), 256);
    assert_eq!(m.probe.verdicts, vec![(sockowl_common::ConnKey { local_port: 10_256, ..k }, sockowl_common::ACTION_DENY)]);
}

#[test]
fn a_question_of_several_containers_gets_no_single_name() {
    use crate::procmap::{ContainerTable, RawSock};
    let (mut m, t0) = monitor();
    let k1 = sockowl_common::ConnKey::from_flow(&key(50001));
    let k2 = sockowl_common::ConnKey { local_port: 50002, ..k1 };
    for k in [k1, k2] {
        m.probe.asks.push_back(sockowl_common::AskEvent { key: k, tgid: 0, _pad: 0 });
    }
    m.poll_asks(t0);
    assert_eq!((m.asks.pending.len(), m.asks.pending[0].comm.as_str()), (1, "unknown process"));
    let sock = |port: u16, inode| RawSock {
        proto: 6,
        local: format!("172.17.0.2:{port}").parse().unwrap(),
        remote: "198.51.100.9:443".parse().unwrap(),
        state: "",
        inode,
    };
    let owners = HashMap::from([(1, Owner::new(11, "curl")), (2, Owner::new(22, "wget"))]);
    m.containers = vec![
        ContainerTable::build("web", vec![sock(50001, 1)], &owners),
        ContainerTable::build("db", vec![sock(50002, 2)], &owners),
    ];
    m.poll_asks(t0);
    assert_eq!(m.asks.pending[0].comm, SEVERAL, "not the first container's name");
    assert_eq!(m.asks.pending[0].pid, 0);
}

#[test]
fn dns_log_names_the_asking_program_and_marks_blocked_names() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(53), tx(10))];
    m.tick_at(secs(t0, 1));
    m.collector.flows.get_mut(&key(53)).unwrap().owner = Some(Owner::new(4242, "curl"));
    m.rules.add_blocklist("/etc/sockowl/lists/test.txt", "test", Ok((["example.com".to_string()].into(), 1))).unwrap();
    let mut dns = vec![0, 2, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x03cdn\x07example\x03com\x00\x00\x01\x00\x01");
    dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 5]);
    let mut ev = sockowl_common::NameEvent {
        key: key(53),
        len: dns.len() as u16,
        kind: sockowl_common::NAME_DNS,
        _pad: 0,
        data: [0; sockowl_common::NAME_DATA],
    };
    ev.data[..dns.len()].copy_from_slice(&dns);
    m.probe.names.push_back(ev);
    // Read between ticks (host blocks exist), logged at the next tick.
    m.poll_names(secs(t0, 1));
    assert!(m.dns_log.is_empty());
    m.tick_at(secs(t0, 2));
    let e = m.dns_log.back().unwrap();
    assert_eq!((e.program.as_str(), e.pid, e.name.as_str(), e.qtype.as_str()), ("curl", Some(4242), "cdn.example.com", "A"));
    assert_eq!(e.answers, vec!["203.0.113.5"]);
    assert!(e.blocked);
    assert_eq!(e.result(), "203.0.113.5");
    assert_eq!(m.new_dns.len(), 1);
}

#[test]
fn limits_reach_the_kernel_with_exe_ids_and_go_again() {
    let (mut m, _) = monitor();
    let msg = m.request(Request::SetLimit { exe: "/usr/bin/curl".into(), up_mb: Some(1.0), down_mb: Some(5.0) });
    assert_eq!(msg, "limit ↓5 ↑1 MB/s for /usr/bin/curl");
    assert_eq!(m.probe.limits, vec![(1, 1_000_000, 5_000_000)]);
    assert_eq!(m.probe.exe_ids.get("/usr/bin/curl"), Some(&1), "the exe id is in the kernel first");
    assert!(m.request(Request::SetLimit { exe: "rel".into(), up_mb: Some(1.0), down_mb: None }).contains("absolute path"));
    assert_eq!(m.probe.limits.len(), 1, "a refused limit changes nothing");
    m.request(Request::SetLimit { exe: "/usr/bin/curl".into(), up_mb: None, down_mb: None });
    assert!(m.probe.limits.is_empty() && m.probe.exe_ids.is_empty());
    assert_eq!(crate::client::next_limit(None), Some(1.0));
    assert_eq!(crate::client::next_limit(Some(20.0)), None);
    assert_eq!(crate::client::next_limit(Some(3.0)), None);
    assert_eq!(crate::client::next_limit(Some(f64::NAN)), None, "an uneven limit goes to off");
}

#[test]
fn learned_allow_rules_go_to_the_end() {
    let (mut m, _) = monitor();
    m.request(Request::ToggleBlock(BlockTarget::Exe("/usr/bin/nc".into())));
    let rule = |port: u16| {
        (crate::rules::Match { exe: Some("/usr/bin/curl".into()), ports: Some((port, port)), ..Default::default() }, format!("learned {port}"))
    };
    let learn = |list| Request::AddRules { action: rules::Action::Allow, rules: list, time: crate::proto::RuleTime::Always, place: crate::proto::Place::Bottom, source: crate::proto::RuleSource::Learn };
    let msg = m.request(learn(vec![rule(80), rule(443)]));
    assert_eq!(msg, "allow 2 rules added at the end; s in Rules saves them");
    let r = &m.rules.rules;
    assert_eq!(r.len(), 3);
    assert_eq!((r[0].action, r[2].action, r[2].comment.as_str()), (rules::Action::Deny, rules::Action::Allow, "learned 443"));
    assert_eq!(m.probe.table.len(), 3);
    // All or none: a bad rule adds nothing.
    let bad = (crate::rules::Match { exe: Some("rel".into()), ..Default::default() }, String::new());
    assert!(m.request(learn(vec![rule(8080), bad])).contains("absolute path"));
    assert_eq!(m.rules.rules.len(), 3);
    // A rule learned before is skipped, not an error for the batch.
    let msg = m.request(learn(vec![rule(80), rule(8080)]));
    assert_eq!(msg, "allow 1 rule added at the end; s in Rules saves them; 1 rule without an end kept in place");
    assert_eq!(m.rules.rules.len(), 4);
    assert_eq!(m.rules.rules[3].comment, "learned 8080", "at the end");
}

#[test]
fn menu_rules_go_on_top_replace_the_same_match_and_can_end() {
    let (mut m, _) = monitor();
    let ip: std::net::IpAddr = "140.82.121.4".parse().unwrap();
    m.request(Request::ToggleBlock(BlockTarget::host(ip)));
    m.request(Request::ToggleBlock(BlockTarget::Exe("/usr/bin/nc".into())));
    let net = |s: &str| crate::rules::Match { net: Some((s.parse().unwrap(), 32)), ..Default::default() };
    let list = vec![(net("140.82.121.4"), "github.com".to_string()), (net("140.82.121.3"), "github.com".to_string())];
    let msg = m.request(Request::AddRules { action: rules::Action::Allow, rules: list, time: crate::proto::RuleTime::Always, place: crate::proto::Place::Top, source: crate::proto::RuleSource::Local });
    assert_eq!(msg, "allow 2 rules added on top; s in Rules saves them");
    let r = &m.rules.rules;
    assert_eq!(r.len(), 3, "the block of .4 is replaced: {r:?}");
    assert_eq!((r[0].m.clone(), r[0].action, r[0].comment.as_str()), (net("140.82.121.4"), rules::Action::Allow, "github.com"));
    assert_eq!(r[1].m, net("140.82.121.3"));
    assert!(r[0].until.is_none() && !r[0].temporary);
    assert_eq!(r[2].m.exe.as_deref(), Some("/usr/bin/nc"));
    assert_eq!(m.probe.table.len(), 3);
    let exe = crate::rules::Match { exe: Some("/usr/bin/curl".into()), ..Default::default() };
    let msg = m.request(Request::AddRules {
        action: rules::Action::Deny,
        rules: vec![(exe, String::new())],
        time: crate::proto::RuleTime::Session,
        place: crate::proto::Place::Top,
        source: crate::proto::RuleSource::Local,
    });
    assert_eq!(msg, "deny 1 rule added on top, until sockowld stops");
    assert!(m.rules.rules[0].temporary && m.rules.rules[0].until.is_none());
    // A timed rule leaves the older rule with the same match below it.
    let nc = crate::rules::Match { exe: Some("/usr/bin/nc".into()), ..Default::default() };
    m.request(Request::AddRules { action: rules::Action::Allow, rules: vec![(nc.clone(), String::new())], time: crate::proto::RuleTime::Hour, place: crate::proto::Place::Top, source: crate::proto::RuleSource::Local });
    let r = &m.rules.rules;
    assert_eq!((r[0].action, r[0].m.clone()), (rules::Action::Allow, nc.clone()));
    assert!(r[0].until.is_some() && !r[0].temporary);
    assert!(r.iter().any(|x| x.action == rules::Action::Deny && x.m == nc), "the block stays: {r:?}");
    assert_eq!(m.rules.rules.len(), 5);
    // A timed rule like a timed one: the new time wins, still on top.
    let first_until = m.rules.rules[0].until.unwrap();
    let msg = m.request(Request::AddRules { action: rules::Action::Allow, rules: vec![(nc.clone(), String::new())], time: crate::proto::RuleTime::Day, place: crate::proto::Place::Top, source: crate::proto::RuleSource::Local });
    assert_eq!(msg, "allow 1 rule added on top, 1 day");
    assert_eq!(m.rules.rules.len(), 5);
    assert_eq!(m.rules.rules[0].m, nc);
    assert!(m.rules.rules[0].until.unwrap() >= first_until + 86_400 - 3600);
    // Like a rule without an end: that one stays, and the reply says so.
    let msg = m.request(Request::AddRules { action: rules::Action::Deny, rules: vec![(nc.clone(), String::new())], time: crate::proto::RuleTime::Hour, place: crate::proto::Place::Top, source: crate::proto::RuleSource::Local });
    assert_eq!(msg, "nothing added: the same deny rule is in the table without an end");
    assert_eq!(m.rules.rules.len(), 5);
    let msg = m.request(Request::AddRules {
        action: rules::Action::Deny,
        rules: vec![(nc, String::new()), (net("9.9.9.9"), String::new())],
        time: crate::proto::RuleTime::Session,
        place: crate::proto::Place::Top,
        source: crate::proto::RuleSource::Local,
    });
    assert_eq!(msg, "deny 1 rule added on top, until sockowld stops; 1 rule without an end kept in place");
    assert_eq!(m.rules.rules.len(), 6);
    // All or none.
    let bad = (crate::rules::Match { exe: Some("rel".into()), ..Default::default() }, String::new());
    let msg = m.request(Request::AddRules {
        action: rules::Action::Deny,
        rules: vec![(net("1.1.1.1"), String::new()), bad],
        time: crate::proto::RuleTime::Always,
        place: crate::proto::Place::Top,
        source: crate::proto::RuleSource::Local,
    });
    assert!(msg.contains("absolute path"), "{msg}");
    assert_eq!(m.rules.rules.len(), 6);
    // Allow for a name that a host pattern blocks says so.
    m.request(Request::BlockHost { pattern: "*.example.com".into(), comment: String::new() });
    let msg = m.request(Request::AddRules {
        action: rules::Action::Allow,
        rules: vec![(net("93.184.216.34"), "www.example.com".into())],
        time: crate::proto::RuleTime::Always,
        place: crate::proto::Place::Top,
        source: crate::proto::RuleSource::Local,
    });
    assert!(msg.ends_with("; www.example.com stays blocked in the Hosts tab"), "{msg}");
}

#[test]
fn host_blocks_reach_the_kernel_server_name_check() {
    let (mut m, _) = monitor();
    m.request(Request::BlockHost { pattern: "*.doubleclick.net".into(), comment: String::new() });
    let k = sockowl_common::sni_hash("doubleclick.net");
    assert_eq!(m.probe.sni.get(&k), Some(&(sockowl_common::SNI_SELF | sockowl_common::SNI_BELOW)));
    let id = m.rules.hosts[0].id;
    m.request(Request::RemoveHost(id));
    assert!(m.probe.sni.is_empty());
}

#[test]
fn dns_answers_over_tcp_are_logged() {
    let (mut m, t0) = monitor();
    // The TCP connection to the server is a flow, as in real traffic.
    m.probe.flows = vec![(key(53), tx(10))];
    let mut dns = vec![0, 2, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x03cdn\x07example\x03com\x00\x00\x01\x00\x01");
    dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 5]);
    let mut tcp = (dns.len() as u16).to_be_bytes().to_vec();
    tcp.extend_from_slice(&dns);
    let mut ev = sockowl_common::NameEvent {
        key: key(53),
        len: tcp.len() as u16,
        kind: sockowl_common::NAME_DNS_TCP,
        _pad: 0,
        data: [0; sockowl_common::NAME_DATA],
    };
    ev.data[..tcp.len()].copy_from_slice(&tcp);
    m.probe.names.push_back(ev);
    m.tick_at(secs(t0, 1));
    let e = m.dns_log.back().expect("logged");
    assert_eq!((e.name.as_str(), e.answers.clone()), ("cdn.example.com", vec!["203.0.113.5".to_string()]));
    assert_eq!(m.hosts.get("203.0.113.5".parse().unwrap(), secs(t0, 1)), Some("cdn.example.com"), "names flows too");
    // A later segment of the same connection is not the start of a message.
    let n = m.dns_log.len();
    m.probe.names.push_back(ev);
    m.tick_at(secs(t0, 2));
    assert_eq!(m.dns_log.len(), n, "only the first segment is parsed");
}

#[test]
fn only_trusted_answers_and_host_patterns_block_addresses() {
    let (mut m, t0) = monitor();
    m.request(Request::BlockHost { pattern: "*.example.com".into(), comment: String::new() });
    let answer = |id: u8, last: u8| {
        let mut dns = vec![0, id, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        dns.extend_from_slice(b"\x03cdn\x07example\x03com\x00\x00\x01\x00\x01");
        dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, last]);
        let mut ev = sockowl_common::NameEvent {
            key: key(53),
            len: dns.len() as u16,
            kind: sockowl_common::NAME_DNS,
            _pad: 0,
            data: [0; sockowl_common::NAME_DATA],
        };
        ev.data[..dns.len()].copy_from_slice(&dns);
        ev
    };
    // From a server that is not in resolv.conf: names the flow, blocks nothing.
    m.guard.resolv = "nameserver 100.95.0.251\n".into();
    m.probe.names.push_back(answer(1, 5));
    assert!(!m.poll_names(secs(t0, 1)));
    assert!(m.probe.blocked.is_empty());
    assert_eq!(m.hosts.get("203.0.113.5".parse().unwrap(), secs(t0, 1)), Some("cdn.example.com"));
    // From the resolver: blocked.
    m.guard.resolv = "nameserver 198.51.100.9\n".into();
    m.probe.names.push_back(answer(2, 6));
    assert!(m.poll_names(secs(t0, 2)));
    assert_eq!(m.probe.blocked, HashSet::from(["203.0.113.6".parse().unwrap()]));
    // At most MAX_ADDRS_PER_NAME addresses per name.
    for i in 0..100u8 {
        m.block_address(std::net::IpAddr::from([10, 0, 0, i]), "cdn.example.com".into(), secs(t0, 3));
    }
    assert_eq!(m.blocked.values().filter(|(n, _)| n == "cdn.example.com").count(), 64);
}

#[test]
fn blocked_addresses_survive_a_restart() {
    let _lock = crate::test_fs_lock();
    let dir = std::env::temp_dir().join(format!("sockowl-blocked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("host-addrs.json");
    let (mut m, t0) = monitor();
    m.request(Request::BlockHost { pattern: "*.example.com".into(), comment: String::new() });
    m.block_address("203.0.113.5".parse().unwrap(), "cdn.example.com".into(), t0);
    m.block_address("203.0.113.6".parse().unwrap(), "other.org".into(), t0);
    assert!(m.save_blocked(&path, None, t0).is_none());
    let (mut n, t1) = monitor();
    n.request(Request::BlockHost { pattern: "*.example.com".into(), comment: String::new() });
    n.load_blocked(&path, t1);
    assert_eq!(n.probe.blocked, HashSet::from(["203.0.113.5".parse().unwrap()]), "only names a pattern still blocks");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn suggestions_use_the_events_from_sockowld() {
    let (m, _) = monitor();
    let mut app = App::default();
    let mut client = Client::new(m.snapshot(), &mut app);
    let e = crate::connlog::Entry {
        time: "2026-11-30T10:00:00Z".into(),
        event: "new".into(),
        dir: "out".into(),
        proto: "tcp".into(),
        remote: "192.0.2.7".parse().unwrap(),
        port: 443,
        host: String::new(),
        pid: 42,
        comm: "curl".into(),
        exe: "/usr/bin/curl".into(),
        ppid: 0,
        parent: String::new(),
        bytes: [0, 0],
    };
    // With sockowld and no readable file: the events it sent are used.
    app.log_path = "/nonexistent/sockowl-test/connections.log".into();
    app.log_from_file = false;
    app.add_log(vec![e]);
    assert_eq!(client.action(&mut app, Action::SuggestRules), None);
    assert!(matches!(app.modal, Some(crate::app::Modal::Suggestions)), "{}", app.status);
    assert_eq!(app.suggestions.len(), 1);
    // Local mode reads only the file.
    app.modal = None;
    app.log_from_file = true;
    assert_eq!(client.action(&mut app, Action::SuggestRules), None);
    assert!(app.status.contains("connection log"), "{}", app.status);
}

/// The kernel's verdict with a deny-all rule: the guard lets the
/// connection pass, or it is denied. The lookup order is that of the eBPF
/// program (`sockowl_common::guard_passes`).
fn passes_deny_all(m: &Monitor<Fake>, remote: &str, local_port: u16, dir: u8) -> bool {
    let remote: std::net::SocketAddr = remote.parse().unwrap();
    let (family, remote_addr) = rules::addr_bytes(remote.ip());
    let c = sockowl_common::ConnKey { remote_addr, local_port, remote_port: remote.port(), family, proto: IPPROTO_TCP, _pad: [0; 2] };
    sockowl_common::guard_passes(|k| m.probe.guard.contains(k), &c, dir)
}

#[test]
fn fleet_guard_entries_have_a_direction() {
    use sockowl_common::{DIR_IN, DIR_OUT, GuardKey};
    use sockowl_proto::local::FleetGuard;
    let (mut m, _) = monitor();
    let hub: std::net::SocketAddr = "192.0.2.7:7466".parse().unwrap();
    m.set_fleet_guard(&[(hub, IPPROTO_TCP, DIR_OUT)], &[7466]).unwrap();
    // The outbound entry with DIR_OUT, the port with the local key.
    let (family, addr) = rules::addr_bytes(hub.ip());
    let out = GuardKey { addr, port: 7466, family, proto: IPPROTO_TCP, dir: DIR_OUT, _pad: [0; 3] };
    assert!(m.probe.guard.contains(&out));
    assert!(m.probe.guard.contains(&GuardKey::local_tcp(7466)));
    assert!(!m.probe.guard.iter().any(|k| k.family != 0 && k.dir == 0), "no remote key without a direction");
    assert_eq!(m.snapshot().rules.fleet_guard, [FleetGuard::Out(hub), FleetGuard::In(7466)]);
    assert!(m.snapshot().rules.rules.is_empty(), "fleet entries are not rules");

    // With a deny-all rule only the guard lets traffic pass.
    assert!(passes_deny_all(&m, "192.0.2.7:7466", 40000, DIR_OUT), "out to the hub passes");
    assert!(passes_deny_all(&m, "198.51.100.9:50000", 7466, DIR_IN), "in to the fleet port passes");
    assert!(!passes_deny_all(&m, "192.0.2.7:7466", 8080, DIR_IN), "a SYN from the hub port to 8080 is denied");
    assert!(!passes_deny_all(&m, "198.51.100.9:443", 7466, DIR_OUT), "a SYN out from local port 7466 is denied");
}

#[test]
fn fleet_guard_refuses_bad_entries() {
    use sockowl_common::{DIR_IN, DIR_OUT, MAX_GUARD};
    let (mut m, _) = monitor();
    let hub = |i: u8| std::net::SocketAddr::from(([192, 0, 2, i], 7466));
    for dir in [0, DIR_IN] {
        let e = m.set_fleet_guard(&[(hub(1), IPPROTO_TCP, dir)], &[]).unwrap_err();
        assert!(e.to_string().contains("not TCP outbound only"), "{e}");
    }
    assert!(m.set_fleet_guard(&[(hub(1), sockowl_common::IPPROTO_UDP, DIR_OUT)], &[]).is_err());
    assert!(m.set_fleet_guard(&[], &[0]).is_err());
    let four: Vec<_> = (1..=4).map(|i| (hub(i), IPPROTO_TCP, DIR_OUT)).collect();
    let e = m.set_fleet_guard(&four, &[7466]).unwrap_err();
    assert!(e.to_string().contains("at most 4"), "{e}");
    assert!(m.probe.guard.is_empty() && m.guard.fleet().is_empty(), "a refused set changes nothing");
    m.set_fleet_guard(&four, &[]).unwrap();
    assert_eq!(m.probe.guard.len(), 4);

    // The whole guard stays within MAX_GUARD. Fleet entries win over
    // resolvers, but not over --guard-port.
    m.guard.ports = (1..=61).collect();
    let e = m.set_fleet_guard(&four, &[]).unwrap_err();
    assert!(e.to_string().contains(&format!("at most {MAX_GUARD}")), "{e}");
    assert_eq!(m.probe.guard.len(), 4, "the guard stays as it was");
    m.guard.ports.clear();
    m.guard.resolv = (0..31).map(|i| format!("nameserver 198.51.100.{i}\n")).collect();
    let msg = m.set_fleet_guard(&four[..3], &[7466]).unwrap();
    assert_eq!(msg.as_deref(), Some(ruleset::not_guarded(1).as_str()));
    assert_eq!(m.probe.guard.len(), MAX_GUARD as usize);
    assert_eq!(m.probe.guard, m.probe.guard_set);
}

/// A new resolv.conf with more resolvers than GUARD has room for: the
/// fleet entries and --guard-port stay, the last resolvers are left out,
/// and one message says how many.
#[test]
fn a_resolv_refresh_keeps_the_guard_within_max_guard() {
    use sockowl_common::{DIR_OUT, GuardKey, MAX_GUARD};
    let (mut m, _) = monitor();
    m.guard.ports = vec![22];
    let hub = std::net::SocketAddr::from(([192, 0, 2, 7], 7466));
    assert_eq!(m.set_fleet_guard(&[(hub, IPPROTO_TCP, DIR_OUT)], &[7466]).unwrap(), None);
    let resolv: String = (0..40).map(|i| format!("nameserver 198.51.100.{i}\n")).collect();
    let mut errors = Vec::new();
    m.update_resolv(resolv.clone(), &mut errors);
    // 3 fixed entries leave room for 30 resolvers (60 entries).
    assert_eq!(errors, [ruleset::not_guarded(10)]);
    assert_eq!(m.probe.guard.len(), 63);
    assert!(m.probe.guard.contains(&GuardKey::local_tcp(22)) && m.probe.guard.contains(&GuardKey::local_tcp(7466)));
    let has = |ip: [u8; 4]| m.probe.guard.iter().any(|k| k.port == 53 && k.addr[..4] == ip);
    assert!(has([198, 51, 100, 29]) && !has([198, 51, 100, 30]), "the first resolvers stay");
    assert!(passes_deny_all(&m, "192.0.2.7:7466", 40000, DIR_OUT));
    assert!(m.probe.guard.len() <= MAX_GUARD as usize);
    // The same file again: nothing to do, no second message.
    errors.clear();
    m.update_resolv(resolv, &mut errors);
    assert!(errors.is_empty());
}

/// A failed write to a full GUARD leaves only tracked keys.
#[test]
fn a_full_guard_map_leaves_no_untracked_keys() {
    use sockowl_common::DIR_OUT;
    let (mut m, _) = monitor();
    m.probe.set_guard(&[], &[22]).unwrap();
    let many: Vec<_> = (0..70u16).map(|i| (std::net::SocketAddr::from(([192, 0, 2, 1], 1000 + i)), IPPROTO_TCP, DIR_OUT)).collect();
    assert!(m.probe.set_guard(&many, &[]).is_err());
    assert_eq!(m.probe.guard, m.probe.guard_set);
    assert_eq!(m.probe.guard, HashSet::from([sockowl_common::GuardKey::local_tcp(22)]));
}

/// Known limit (S10): when an open hub session has lost its connection
/// state (CONNS is LRU), a packet this host sends keeps DIR_OUT, passes
/// the DIR_OUT hub entry and records the state again. A packet the hub
/// sends first is checked as DIR_IN, matches no entry, and a deny-all
/// rule drops it (denied inbound packets are not recorded). So the
/// session stalls until the client sends: S16 needs a client keepalive.
#[test]
fn a_hub_session_without_state_needs_a_reconnect() {
    use sockowl_common::{DIR_IN, DIR_OUT};
    let (mut m, _) = monitor();
    let hub = std::net::SocketAddr::from(([192, 0, 2, 7], 7466));
    m.set_fleet_guard(&[(hub, IPPROTO_TCP, DIR_OUT)], &[]).unwrap();
    assert!(!passes_deny_all(&m, "192.0.2.7:7466", 40000, DIR_IN), "a hub packet without state");
    assert!(passes_deny_all(&m, "192.0.2.7:7466", 40000, DIR_OUT), "a client packet without state");
    assert!(passes_deny_all(&m, "192.0.2.7:7466", 40001, DIR_OUT), "a reconnect");
}

/// The Hosts tab of the desktop offers Block and Remove only when this
/// daemon does what the button says: Block adds the pattern the window
/// names, Remove removes the row the window shows (also with ids that two
/// entries share). See `sockowl_client::hosts`.
#[test]
fn host_state_matches_the_daemon() {
    use crate::rules::{Blocklist, HostBlock};
    use sockowl_client::hosts::{self, BlockState, Kind, Remove};
    use sockowl_proto::local::current::Request as Wire;
    type Entry = (Kind, u32, Vec<u8>);
    type Entries<'a> = &'a [(u32, &'a str)];
    // Hosts and lists as (id, pattern or path); ids may repeat.
    let cases: [(Entries, Entries); 4] = [
        (&[], &[]),
        (&[(1, "*.example.com"), (2, "ads.example.net")], &[(3, "/l/a.txt")]),
        (&[(5, "x.com"), (5, "y.com"), (3, "z.com")], &[(3, "/l/a.txt"), (3, "/l/b.txt")]),
        (&[(1, "a.com")], &[(1, "/l/a.txt")]),
    ];
    let setup = |hosts: &[(u32, &str)], lists: &[(u32, &str)]| {
        let (mut m, _) = monitor();
        for &(id, p) in hosts {
            m.rules.hosts.push(HostBlock { id, pattern: p.into(), ..HostBlock::default() });
        }
        for &(id, p) in lists {
            m.rules.blocklists.push(Blocklist { id, path: p.into(), ..Blocklist::default() });
        }
        m
    };
    let entries = |m: &Monitor<Fake>| -> Vec<Entry> {
        let w = sockowl_proto::local::Rules::from(&m.rules);
        let hosts = w.hosts.iter().map(|h| (Kind::Host, h.id, h.pattern.as_bytes().to_vec()));
        hosts.chain(w.blocklists.iter().map(|l| (Kind::List, l.id, l.path.as_bytes().to_vec()))).collect()
    };
    let typed = [
        "ads.example.org",
        "  ADS.Example.ORG. ",
        "*.example.com",
        "*.EXAMPLE.com.",
        "example.com",
        "x.com",
        "ads.exa\u{200b}mple.com",
        "ads.exa?mple.com",
        "a\u{202e}b.com",
        "a b.com",
        "*.",
        "",
    ];
    let mut claims = 0;
    for (hosts, lists) in cases {
        let m = setup(hosts, lists);
        let wire = sockowl_proto::local::Rules::from(&m.rules);
        for text in typed {
            let mut m = setup(hosts, lists);
            let req = hosts::block_request(text);
            let Wire::BlockHost { pattern, .. } = &req else { panic!() };
            // The daemon's own conversion of the wire pattern.
            let pattern = crate::proto::kept(pattern.clone());
            let msg = m.request(Request::BlockHost { pattern, comment: String::new() });
            match hosts::block_state(text, &wire) {
                BlockState::Block(p) => {
                    assert!(msg.starts_with(&format!("blocked host {p} ")), "{text:?}: {msg}");
                    assert_eq!(m.rules.hosts.last().map(|h| h.pattern.as_str()), Some(p.as_str()));
                }
                BlockState::Refused(e) => assert!(!msg.starts_with("blocked host"), "{text:?} {e}: {msg}"),
            }
            claims += 1;
        }
        for row in hosts::rows(&wire) {
            let mut m = setup(hosts, lists);
            let before = entries(&m);
            let sent = row.remove(&wire);
            m.request(Request::RemoveHost(row.id));
            let after = entries(&m);
            let gone: Vec<&Entry> = before.iter().filter(|e| !after.contains(e)).collect();
            let mine = (row.kind, row.id, row.raw.as_bytes().to_vec());
            assert_eq!(after.len() + 1, before.len());
            match row.remove {
                Remove::Yes => {
                    assert_eq!(sent, Ok(Wire::RemoveHost(row.id)));
                    assert_eq!(gone, [&mine], "{row:?}");
                }
                Remove::Unknown => {
                    assert!(sent.is_err());
                    assert_ne!(gone, [&mine], "{row:?}");
                }
            }
            claims += 1;
        }
    }
    assert!(claims > 50, "{claims}");
}

/// The desktop's "Capture packets" buttons (`sockowl_client::capture`):
/// every target the window sends is captured by this daemon as the
/// window says (also for a row of a thread with another name), and a
/// process whose pid now has flows of another exe sends nothing, because
/// the daemon would capture those too.
#[test]
fn capture_target_matches_the_daemon() {
    use sockowl_client::{capture, conns, procs};
    let (mut m, t0) = monitor();
    m.probe.flows = (50001..=50004).map(|p| (key(p), tx(10))).collect();
    m.tick_at(secs(t0, 1));
    let own = |m: &mut Monitor<Fake>, port, pid, comm: &str, exe: &str| {
        let details = crate::procmap::ProcDetails { exe: exe.into(), path: Some(exe.into()), ..Default::default() };
        let owner = Owner { details: Some(details), ..Owner::new(pid, comm) };
        m.collector.flows.get_mut(&key(port)).unwrap().owner = Some(owner);
    };
    // Two flows of curl, one opened by a thread with another name.
    own(&mut m, 50001, 4242, "curl", "/usr/bin/curl");
    own(&mut m, 50002, 4242, "curl worker", "/usr/bin/curl");
    own(&mut m, 50003, 7, "firefox", "/usr/lib/firefox/firefox");
    let wire = sockowl_proto::local::current::Snapshot::from(&m.snapshot());
    let o = conns::Options { show_virtual: true, ..conns::Options::default() };
    let keys = |ks: Vec<&sockowl_proto::local::FlowKey>| -> HashSet<_> {
        ks.into_iter().map(|k| crate::proto::from_flow_key(k.clone())).collect()
    };
    let mut started = 0;
    // Each start names the capture of the newest snapshot it replaces.
    let now = |m: &Monitor<Fake>| sockowl_proto::local::current::Snapshot::from(&m.snapshot());
    let seen = |s: &sockowl_proto::local::current::Snapshot| s.capture.as_ref().filter(|c| c.running).map(|c| c.id);
    for r in procs::proc_rows(&wire, &o) {
        let s = now(&m);
        match capture::process_target(&r, &s, seen(&s)) {
            Ok(req) => {
                let Ok(pid) = r.pid.parse::<u32>() else { panic!("{r:?}") };
                assert_eq!(m.request(Request::from(req)), "");
                let want = keys(capture::flows_of(&wire, pid, r.path.as_ref().unwrap()));
                assert_eq!(want, m.process_flows(pid, &crate::proto::kept(r.path.clone().unwrap())));
                assert_eq!(m.probe.mode, Mode::Flows(want), "{r:?}");
                started += 1;
            }
            Err(e) => assert_eq!(r.pid, "-", "{e}"),
        }
    }
    for r in procs::iface_rows(&wire, &o) {
        let s = now(&m);
        let req = capture::iface_target(&r, &s, seen(&s)).unwrap();
        assert_eq!(m.request(Request::from(req)), "");
        assert_eq!(m.probe.mode, Mode::Iface(r.index));
        started += 1;
    }
    for r in conns::rows(&wire, &o) {
        let s = now(&m);
        let req = capture::conn_target(&r, &s, seen(&s)).unwrap();
        assert_eq!(m.request(Request::from(req)), "");
        assert_eq!(m.probe.mode, Mode::Flows(keys(vec![&r.key])));
        started += 1;
    }
    assert_eq!(started, 3 + 1 + 4, "three process rows (two of curl), one interface, four flows");
    // pid 4242 is reused by another program for one flow: sockowld
    // sends no exact path for the pid, so the window sends nothing.
    let curl = procs::proc_rows(&wire, &o).into_iter().find(|r| r.pid == "4242").unwrap();
    let s = now(&m);
    let stale = capture::process_target(&curl, &s, seen(&s)).unwrap();
    own(&mut m, 50002, 4242, "curl", "/usr/bin/evil");
    let newest = sockowl_proto::local::current::Snapshot::from(&m.snapshot());
    assert_eq!(newest.exe_paths.get(&4242), None, "the pid's flows name two files");
    assert!(capture::process_target(&curl, &newest, seen(&newest)).is_err());
    // A request the window built before the reuse: sockowld refuses it,
    // and its process capture never takes the other program's flow.
    let running = m.capture.as_ref().map(|c| c.info.id);
    let msg = m.request(Request::from(stale));
    assert!(msg.starts_with("capture failed: process 4242 does not run this program"), "{msg}");
    assert_eq!(m.capture.as_ref().map(|c| c.info.id), running, "nothing changed");
    assert_eq!(m.process_flows(4242, "/usr/bin/curl"), HashSet::from([key(50001)]));
    assert_eq!(m.process_flows(4242, "/usr/bin/evil"), HashSet::from([key(50002)]));
}

/// A process capture follows its pid only while the pid runs the exe of
/// the request: after a reuse the other program's flows are dropped at
/// the next tick, and a request with only the `shown()` form of a path
/// (`?` for a zero-width space) captures nothing.
#[test]
fn a_process_capture_drops_a_reused_pid() {
    let (mut m, t0) = monitor();
    m.probe.flows = (50001..=50003).map(|p| (key(p), tx(10))).collect();
    m.tick_at(secs(t0, 1));
    let own = |m: &mut Monitor<Fake>, port, exe: &str| {
        let details = crate::procmap::ProcDetails { exe: crate::text::sanitize(exe), path: Some(exe.into()), ..Default::default() };
        m.collector.flows.get_mut(&key(port)).unwrap().owner = Some(Owner { details: Some(details), ..Owner::new(4242, "x") });
    };
    let real = "/usr/bin/cu\u{200b}rl";
    own(&mut m, 50001, real);
    own(&mut m, 50002, real);
    let target = |exe: &str| Target::Process { pid: 4242, comm: "x".into(), exe: exe.into() };
    // The shown form is another file: refused, nothing runs.
    let msg = m.request(Request::StartCapture { target: target("/usr/bin/cu?rl"), replace: None });
    assert!(msg.starts_with("capture failed: process 4242 does not run this program"), "{msg}");
    assert!(m.capture.is_none());
    assert_eq!(m.request(Request::StartCapture { target: target(real), replace: None }), "");
    assert_eq!(m.probe.mode, Mode::Flows(HashSet::from([key(50001), key(50002)])));
    // The pid now runs another program for one flow, and a new flow comes.
    own(&mut m, 50002, "/usr/bin/evil");
    own(&mut m, 50003, real);
    m.sync_process_capture().unwrap();
    assert_eq!(m.probe.mode, Mode::Flows(HashSet::from([key(50001), key(50003)])));
}

/// A pid reused after the last tick: its cached details are of the old
/// process, so a process capture is refused until the next tick reads it
/// again; and a question reads the pid again, never showing the old exe.
#[test]
fn a_pid_reused_between_ticks_is_read_again() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    m.collector.flows.get_mut(&key(50001)).unwrap().owner = Some(curl_owner());
    let raw = |start| crate::procmap::RawDetails { name: "curl".into(), exe: "/usr/bin/curl".into(), exe_utf8: true, uid: 0, cgroup: String::new(), start: Some(start) };
    m.procs.fill(&mut Owner::new(4242, "curl"), |_| Some(raw(5)));
    m.start_of = |_| Some(6);
    let msg = m.request(Request::StartCapture { target: curl_target(), replace: None });
    assert!(msg.contains("process 4242 changed since the last update"), "{msg}");
    assert!(m.capture.is_none());
    m.start_of = |_| Some(5);
    assert_eq!(m.request(Request::StartCapture { target: curl_target(), replace: None }), "");

    // A question of this process, whose cache entry is of another
    // process with the same pid: read again from /proc.
    let me = std::process::id();
    let (mut m, t0) = monitor();
    let trusted = crate::procmap::RawDetails { exe: "/usr/bin/trusted".into(), ..raw(1) };
    m.procs.fill(&mut Owner::new(me, "x"), |_| Some(trusted));
    m.start_of = crate::procmap::start_time;
    m.probe.asks.push_back(sockowl_common::AskEvent { key: sockowl_common::ConnKey::from_flow(&key(443)), tgid: me, _pad: 0 });
    m.poll_asks(t0);
    let real = std::env::current_exe().unwrap().to_string_lossy().into_owned();
    assert_eq!(m.asks.pending[0].path.as_deref(), Some(real.as_str()));
}

/// `StopCapture` and `StartCapture` name the capture they end: a click
/// based on an older snapshot never ends a capture another client
/// started since.
#[test]
fn capture_requests_name_the_running_capture() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    let eth = |index| Target::Interface { index, name: "eth0".into() };
    let id = |m: &Monitor<Fake>| m.capture.as_ref().filter(|c| c.info.running).map(|c| c.info.id);
    assert_eq!(m.request(Request::StopCapture { id: 1 }), "no capture running");
    assert_eq!(m.request(Request::StartCapture { target: eth(2), replace: Some(9) }), "");
    let a = id(&m).unwrap();
    // A start that expects no capture, or another one, changes nothing.
    for replace in [None, Some(a + 1)] {
        let msg = m.request(Request::StartCapture { target: eth(3), replace });
        assert!(msg.starts_with("capture failed: another capture runs now"), "{msg}");
        assert_eq!((id(&m), &m.probe.mode), (Some(a), &Mode::Iface(2)));
    }
    // Another client replaces capture a with b.
    assert_eq!(m.request(Request::StartCapture { target: eth(3), replace: Some(a) }), "");
    let b = id(&m).unwrap();
    assert_ne!(a, b);
    // The first client's stop of a is refused: b keeps running.
    let msg = m.request(Request::StopCapture { id: a });
    assert_eq!(msg, format!("capture {a} is not the one running: nothing stopped"));
    assert_eq!((id(&m), &m.probe.mode), (Some(b), &Mode::Iface(3)));
    assert_eq!(m.request(Request::StopCapture { id: b }), "");
    assert_eq!(id(&m), None);
    // A stopped capture is not running: a start needs no id.
    assert_eq!(m.request(Request::StartCapture { target: eth(2), replace: None }), "");
}

/// Requests name the exact exe path, and sockowld uses it as it is: a
/// path in its `shown()` form (`?` for a zero-width space) is a file of
/// its own, never mapped to a running program that shows the same.
#[test]
fn exe_requests_name_the_exact_file() {
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    let real = "/usr/bin/cu\u{200b}rl";
    let shown = "/usr/bin/cu?rl";
    let details = crate::procmap::ProcDetails { exe: shown.into(), path: Some(real.into()), ..Default::default() };
    m.collector.flows.get_mut(&key(50001)).unwrap().owner = Some(Owner { details: Some(details), ..Owner::new(4242, "curl") });
    let snap = m.snapshot();
    assert_eq!(snap.exe_paths.get(&4242).map(String::as_str), Some(real), "the snapshot names the real file");
    m.request(Request::ToggleBlock(BlockTarget::Exe(shown.into())));
    m.request(Request::SetLimit { exe: shown.into(), up_mb: Some(1.0), down_mb: Some(1.0) });
    let m1 = crate::rules::Match { exe: Some(shown.into()), ..Default::default() };
    m.request(Request::AddRules {
        action: crate::rules::Action::Allow,
        rules: vec![(m1, String::new())],
        time: crate::rules::RuleTime::Always,
        place: crate::rules::Place::Bottom,
        source: crate::rules::RuleSource::Learn,
    });
    let exes: Vec<&str> = m.rules.rules.iter().filter_map(|r| r.m.exe.as_deref()).collect();
    assert_eq!(exes, [shown, shown], "taken as they are");
    assert_eq!(m.rules.limits.iter().map(|l| l.exe.as_str()).collect::<Vec<_>>(), [shown]);
    // The real file: its own block rule, which the same request lifts.
    m.request(Request::ToggleBlock(BlockTarget::Exe(real.into())));
    assert!(m.rules.find_block(&BlockTarget::Exe(real.into())).is_some());
    assert!(m.rules.find_block(&BlockTarget::Exe(shown.into())).is_some());
    m.request(Request::ToggleBlock(BlockTarget::Exe(real.into())));
    assert!(m.rules.find_block(&BlockTarget::Exe(real.into())).is_none());
    assert!(m.rules.find_block(&BlockTarget::Exe(shown.into())).is_some(), "the other file keeps its rule");
}

/// The order the desktop relies on (`State::set_snapshot` in
/// `sockowl-client`): packets of an old capture never follow the start of
/// a new one. The reply to StartCapture carries no packet, the queued and
/// the kernel's old packets are gone, and the next step sends only new
/// ones. `serve` in `daemon.rs` sends the snapshot with the new capture id
/// after the batch of requests, before the next step.
#[test]
fn a_started_capture_sends_no_old_packets() {
    use crate::{engine::Engine, proto::ToClient};
    let (mut m, t0) = monitor();
    m.probe.flows = vec![(key(50001), tx(10))];
    m.tick_at(secs(t0, 1));
    let eth = || Target::Interface { index: 2, name: "eth0".into() };
    m.start_capture(eth(), None).unwrap();
    m.probe.ring.extend([packet(), packet()]);
    m.drain_capture(usize::MAX);
    m.probe.ring.push_back(packet());
    let mut e = Engine::new(m, Duration::from_secs(60));
    let out = e.request_quiet(Request::StartCapture { target: eth(), replace: Some(1) }, "root");
    assert!(matches!(out.as_slice(), [ToClient::Reply { msg, .. }] if msg.is_empty()), "{} messages", out.len());
    e.mon.probe.ring.push_back(packet());
    let packets: Vec<usize> = e
        .step(Instant::now())
        .iter()
        .filter_map(|m| match m {
            ToClient::Packets(p) => Some(p.len()),
            _ => None,
        })
        .collect();
    assert_eq!(packets, [1], "only the packet of the new capture");
}

/// The desktop's profile picker and suggestions (`sockowl_client::profiles`
/// and `sockowl_client::learn`) against this daemon: the window lists what
/// the terminal UI lists, Load loads exactly the picked profile, the
/// window's names check as the daemon's, and Add appends exactly the
/// picked suggestions at the end with the `learn` origin, after which the
/// log suggests nothing more.
#[test]
fn profiles_and_suggestions_match_the_daemon() {
    use sockowl_client::{learn, profiles};
    use std::time::Instant;
    let _fs = crate::test_fs_lock();
    rulefile::TRUST_OWN_FILES.with(|t| t.set(true));
    let dir = std::env::temp_dir().join(format!("sockowl-window-profiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    let base = dir.join("rules.toml");
    std::fs::write(&base, "[[rule]]\naction = \"deny\"\nport = 25\n").unwrap();
    std::fs::write(dir.join("profiles/home.toml"), "[[rule]]\naction = \"allow\"\nport = 443\n").unwrap();
    std::fs::write(dir.join("profiles/work.toml"), "default = \"deny\"\n").unwrap();
    for f in ["Bad.toml", "default.toml", "notes.txt", "a.b.toml"] {
        std::fs::write(dir.join("profiles").join(f), "").unwrap();
    }
    let (mut m, _) = monitor();
    let a = Args { rules: Some(base.clone()), ..args(1000, 30) };
    m.load_rules_file(&a).unwrap();
    let wire = sockowl_proto::local::Rules::from(&m.rules);
    let shown = profiles::dir_of(&wire);
    assert_eq!(shown, dir.join("profiles"));
    let (names, note) = profiles::list(&shown);
    assert_eq!(note, None);
    assert_eq!(names, crate::client::list_profiles(&shown));
    assert_eq!(names, ["default", "home", "work"]);
    for name in ["home", "a-b_9", "", "Home", "../etc", "a.b", "x\u{202e}", &"x".repeat(33)] {
        assert_eq!(profiles::check_name(name), crate::monitor::check_profile_name(name), "{name:?}");
    }
    let t0 = Instant::now();
    let later = t0 + sockowl_client::asks::ARM_DELAY;
    for want in ["work", "home", "default"] {
        let wire = sockowl_proto::local::Rules::from(&m.rules);
        let mut p = profiles::Picker::open(&wire, t0);
        let i = p.names().iter().position(|n| n == want).unwrap();
        p.select(i, t0);
        let req = p.request(Some(&wire), later).unwrap();
        let msg = m.request(req.into());
        assert!(msg.starts_with(&format!("profile {want}: ")), "{msg}");
        let active = if want == "default" { "" } else { want };
        assert_eq!(m.rules.profile, active);
    }
    rulefile::TRUST_OWN_FILES.with(|t| t.set(false));
    let _ = std::fs::remove_dir_all(&dir);

    // The suggestions: added at the end, as learn:alice, in the window's order.
    let c = |exe: &str, remote: &str, port| learn::conn("new", "out", "tcp", remote.parse().unwrap(), port, "", exe).unwrap();
    let log = vec![
        c("/usr/bin/curl", "1.1.1.1", 443),
        c("/usr/bin/curl", "1.1.1.1", 80),
        c("/usr/bin/git", "2.2.2.2", 22),
        c("/usr/bin/smtp", "3.3.3.3", 25),
    ];
    let wire = sockowl_proto::local::Rules::from(&m.rules);
    let before = m.rules.rules.len();
    let mut p = learn::Picker::open(log.clone(), "the log".into(), &wire, Default::default(), t0).unwrap();
    // The daemon's text of a rule's match, for comparing with its table.
    let lab = |s: &learn::Suggestion| format!("allow {}", sockowl_client::rules::match_label(&s.m));
    let want: Vec<String> = p.rows().iter().map(lab).collect();
    assert_eq!(
        want,
        ["allow out exe /usr/bin/curl tcp port 80", "allow out exe /usr/bin/curl tcp port 443", "allow out exe /usr/bin/git tcp port 22", "allow out exe /usr/bin/smtp tcp port 25"]
    );
    p.toggle(2, t0);
    let req = p.request(Some(&wire), &Default::default(), later).unwrap();
    let msg = m.request_as(req.into(), "alice");
    assert!(!msg.is_empty());
    let added: Vec<(String, String, String)> =
        m.rules.rules[before..].iter().map(|r| (format!("allow {}", r.m), r.comment.clone(), r.origin.to_string())).collect();
    let picked: Vec<(String, String, String)> =
        p.rows().iter().filter(|s| s.picked).map(|s| (lab(s), s.comment(), "learn:alice".to_string())).collect();
    assert_eq!(added, picked, "{msg}");
    // The deny of port 25 comes first: the smtp suggestion stays.
    let wire = sockowl_proto::local::Rules::from(&m.rules);
    let p = learn::Picker::open(log, "the log".into(), &wire, Default::default(), t0).unwrap();
    let left: Vec<String> = p.rows().iter().map(lab).collect();
    assert_eq!(left, ["allow out exe /usr/bin/git tcp port 22", "allow out exe /usr/bin/smtp tcp port 25"]);
}

/// S22 review: a refused edit, a conflict and an undone kernel write keep
/// the hit counts: the kernel counters reset only on a flip.
#[test]
fn a_change_that_does_not_flip_keeps_the_hit_counts() {
    let (mut m, _) = monitor();
    m.toggle_block(crate::rules::BlockTarget::Port(17, 53), "j");
    m.refresh_hits();
    let hits = m.rules.rules[0].hits;
    assert_eq!(m.remove_rule(9999, "j"), "no such rule");
    let by = crate::rules::Origin::Local { user: "j".into() };
    let a = m.prepare(&by, None, |r| {
        r.block(crate::rules::BlockTarget::Port(6, 80))?;
        Ok(String::new())
    })
    .unwrap();
    let b = m.prepare(&by, None, |_| Ok(String::new())).unwrap();
    m.commit(a).unwrap();
    assert!(m.commit(b).unwrap_err().contains("conflict"));
    m.probe.fail_block = true;
    assert!(m.toggle_block(crate::rules::BlockTarget::Port(6, 22), "j").contains("rule update failed"));
    m.refresh_hits();
    // The fake counts 100 + slot and never resets: one flip (the commit of
    // `a`) moved the base once.
    let first = m.rules.rules.iter().position(|r| r.hits_base == hits).unwrap();
    assert_eq!(m.rules.rules[first].hits, hits + 100 + first as u64);
}

/// S22 review R2-2: a change whose table equals the live one (a blocklist
/// reload, an end time) writes no half and flips nothing: the cached
/// verdicts and the hit counters stay.
#[test]
fn a_change_with_the_live_table_does_not_flip() {
    let (mut m, _) = monitor();
    m.toggle_block(crate::rules::BlockTarget::Port(17, 53), "j");
    let names = Ok((["ads.example".to_string()].into_iter().collect(), 0));
    m.rules.add_blocklist("/nonexistent/list", "", names).unwrap();
    m.refresh_hits();
    let (flips, hits, seq) = (m.probe.flips, m.rules.rules[0].hits, m.rules_seq);
    assert!(m.reload_blocklists().starts_with("blocklists reloaded"));
    let id = m.rules.rules[0].id;
    assert!(m.set_rule_timer(id, Some(60), "j").contains("ends in"));
    assert_eq!(m.probe.flips, flips, "no flip");
    assert_eq!(m.rules_seq, seq + 2, "still two transactions");
    m.refresh_hits();
    assert_eq!(m.rules.rules[0].hits, hits, "the hits are not counted twice");
    // A real change flips again.
    m.toggle_block(crate::rules::BlockTarget::Port(6, 22), "j");
    assert_eq!(m.probe.flips, flips + 1);
}

/// S22 review SEC-5: without a ledger, a flip that fails may have made
/// the new table live; the old rules stay in memory and the retry writes
/// them to the kernel again.
#[test]
fn a_failed_flip_without_a_ledger_writes_the_old_rules_again() {
    let (mut m, t0) = monitor();
    m.probe.fail_flip = true;
    let msg = m.toggle_block(crate::rules::BlockTarget::Port(17, 53), "j");
    assert!(msg.contains("written again within 10 s"), "{msg}");
    assert!(m.rules.rules.is_empty() && m.kernel_stale);
    m.probe.fail_flip = false;
    assert!(m.retry_kernel(t0 + super::write::STUCK_RETRY * 2).is_some());
    assert!(!m.kernel_stale && m.probe.table.is_empty());
}

/// S22 review SEC-2: EXE_IDS holds the old and the new ids during a
/// switch; a change that would overflow it is refused at step 3.
#[test]
fn a_change_that_overflows_the_exe_id_map_is_refused_before_the_kernel() {
    let (mut m, _) = monitor();
    m.probe.exe_ids = (0..crate::probe::EXE_ID_SLOTS as u32).map(|i| (format!("/usr/bin/x{i}"), i + 1)).collect();
    let msg = m.toggle_block(crate::rules::BlockTarget::Exe("/usr/bin/curl".into()), "j");
    assert!(msg.contains("in two steps"), "{msg}");
    assert!(m.rules.rules.is_empty() && m.probe.flips == 0);
}

/// S22 review SEC-4: removing a blocklist and reloading the lists are
/// write transactions: removal is refused while Stuck, a reload (`auto`)
/// is not; both raise the change counter.
#[test]
fn blocklist_changes_are_write_transactions() {
    let (mut m, _) = monitor();
    let names = Ok((["ads.example".to_string()].into_iter().collect(), 0));
    let id = m.rules.add_blocklist("/nonexistent/list", "", names).unwrap();
    let seq = m.rules_seq;
    assert!(m.reload_blocklists().starts_with("blocklists reloaded"));
    assert_eq!(m.rules_seq, seq + 1);
    m.kernel_stale = true;
    let msg = m.remove_host(id);
    assert!(msg.contains("rule change refused"), "{msg}");
    assert_eq!(m.rules.blocklists.len(), 1);
    m.kernel_stale = false;
    assert!(m.remove_host(id).starts_with("removed blocklist"));
    assert!(m.rules.blocklists.is_empty());
    assert_eq!(m.rules_seq, seq + 2);
}

/// A rule for the diff tests.
fn diff_rule(id: u32, action: rules::Action, m: rules::Match) -> rules::Rule {
    rules::Rule { id, action, m, comment: String::new(), hits: 0, hits_base: 0, temporary: false, until: None, origin: rules::Origin::Local { user: String::new() } }
}

fn exe(path: &str) -> rules::Match {
    rules::Match { exe: Some(path.into()), ..rules::Match::default() }
}

/// Check 8 by the resulting diff, for every kind of change: only added
/// deny rules naming a program or an address, added host blocks and
/// added or lowered limits are narrowing; removals are removals; the rest
/// (and a mix) needs the controller key.
#[test]
fn every_kind_of_rule_diff_has_its_class() {
    use write::{DiffClass as D, classify};
    use rules::Action::{Allow, Ask, Deny};
    let mut base = Rules::default();
    base.rules = vec![diff_rule(1, Deny, exe("/usr/bin/a")), diff_rule(2, Allow, exe("/usr/bin/b"))];
    base.hosts = vec![rules::HostBlock { id: 1, pattern: "ads.example.com".into(), ..Default::default() }];
    base.blocklists = vec![rules::Blocklist { id: 2, path: "/etc/sockowl/ads.txt".into(), ..Default::default() }];
    base.limits = vec![rules::BandwidthLimit { id: 1, exe: "/usr/bin/c".into(), up_mb: Some(2.0), down_mb: None, comment: String::new() }];
    let with = |f: &dyn Fn(&mut Rules)| {
        let mut r = base.clone();
        f(&mut r);
        classify(&base, &r)
    };
    let net = |ip: &str, len: u8| rules::Match { net: Some((ip.parse().unwrap(), len)), ..rules::Match::default() };

    assert_eq!(with(&|_| {}), D::Same);
    assert_eq!(with(&|r| r.rules[0].hits = 9), D::Same, "hit counters do not count");
    // Added rules.
    assert_eq!(with(&|r| r.rules.insert(0, diff_rule(3, Deny, exe("/usr/bin/x")))), D::Narrowing);
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, net("192.0.2.0", 24)))), D::Narrowing);
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, net("0.0.0.0", 0)))), D::Other, "deny every address");
    // Only a specific address is narrowing: IPv4 /24, v4-mapped /120,
    // IPv6 /48 or longer.
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, net("192.0.2.0", 23)))), D::Other);
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, net("10.0.0.0", 8)))), D::Other);
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, net("2001:db8::", 48)))), D::Narrowing);
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, net("2001:db8::", 47)))), D::Other);
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, net("::ffff:192.0.2.0", 120)))), D::Narrowing);
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, net("::ffff:0:0", 96)))), D::Other, "every v4-mapped address");
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, net("::ffff:192.0.0.0", 104)))), D::Other);
    // The four /1 rules that together deny every address, in one write.
    let halves = |r: &mut Rules| {
        for (i, (ip, len)) in [("0.0.0.0", 1), ("128.0.0.0", 1), ("::", 1), ("8000::", 1)].into_iter().enumerate() {
            r.rules.push(diff_rule(10 + i as u32, Deny, net(ip, len)));
        }
    };
    assert_eq!(with(&halves), D::Other);
    // Review N1: a host block needs a specific name (2 labels, 3 under a
    // country suffix such as co.uk).
    let block = |p: &'static str| move |r: &mut Rules| {
        r.add_host(p, "").unwrap();
    };
    for p in ["*.com", "com", "*.co.uk", "co.uk", "*.com.au"] {
        assert_eq!(with(&block(p)), D::Other, "{p}");
    }
    for p in ["*.example.com", "example.com", "*.bbc.co.uk", "bbc.co.uk", "example.de", "*.example.io"] {
        assert_eq!(with(&block(p)), D::Narrowing, "{p}");
    }
    // A program with a short prefix still names the program.
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, rules::Match { net: Some(("0.0.0.0".parse().unwrap(), 1)), exe: Some("/usr/bin/x".into()), ..rules::Match::default() }))), D::Narrowing);
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Deny, rules::Match { ports: Some((25, 25)), ..rules::Match::default() }))), D::Other, "deny for every program");
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Allow, exe("/usr/bin/x")))), D::Other);
    assert_eq!(with(&|r| r.rules.push(diff_rule(3, Ask, exe("/usr/bin/x")))), D::Other);
    // Changed, moved and removed rules.
    assert_eq!(with(&|r| r.rules[0].action = Allow), D::Other);
    assert_eq!(with(&|r| r.rules[1].action = Deny), D::Other, "even allow to deny is an edit");
    assert_eq!(with(&|r| r.rules[0].until = Some(5)), D::Other, "a timer");
    assert_eq!(with(&|r| r.rules[0].comment = "c".into()), D::Other);
    assert_eq!(with(&|r| r.rules.swap(0, 1)), D::Other, "a move");
    assert_eq!(with(&|r| { r.rules.remove(1); }), D::Removal);
    assert_eq!(with(&|r| { r.rules.remove(1); r.rules.push(diff_rule(3, Deny, exe("/usr/bin/x"))); }), D::Other, "a mix");
    // The default and the rest.
    assert_eq!(with(&|r| r.default = Deny), D::Other);
    assert_eq!(with(&|r| r.profile = "work".into()), D::Other);
    // Host blocks and lists.
    assert_eq!(with(&|r| r.hosts.push(rules::HostBlock { id: 3, pattern: "*.example.net".into(), ..Default::default() })), D::Narrowing);
    assert_eq!(with(&|r| r.hosts[0].addrs = vec!["192.0.2.1".parse().unwrap()]), D::Same, "learned addresses do not count");
    assert_eq!(with(&|r| r.hosts[0].pattern = "*.example.com".into()), D::Other);
    assert_eq!(with(&|r| r.hosts.clear()), D::Removal);
    assert_eq!(with(&|r| r.blocklists.clear()), D::Removal);
    assert_eq!(with(&|r| r.blocklists.push(rules::Blocklist { id: 4, path: "/etc/sockowl/more.txt".into(), ..Default::default() })), D::Other, "a new list");
    assert_eq!(with(&|r| r.blocklists[0].names = std::sync::Arc::new(["x.example".to_string()].into())), D::Other, "a reload");
    // Limits.
    let lim = |exe: &str, up, down| rules::BandwidthLimit { id: 2, exe: exe.into(), up_mb: up, down_mb: down, comment: String::new() };
    assert_eq!(with(&|r| r.limits.push(lim("/usr/bin/d", Some(1.0), None))), D::Narrowing);
    assert_eq!(with(&|r| r.limits[0].up_mb = Some(1.0)), D::Narrowing, "lowered");
    assert_eq!(with(&|r| r.limits[0].down_mb = Some(1.0)), D::Narrowing, "a limit in a new direction");
    assert_eq!(with(&|r| r.limits[0].up_mb = Some(3.0)), D::Other, "raised");
    assert_eq!(with(&|r| { r.limits[0].up_mb = None; r.limits[0].down_mb = Some(1.0); }), D::Other, "one direction removed");
    assert_eq!(with(&|r| r.limits.clear()), D::Removal);
}

/// Checks 11 and 8 on a prepared change, in that order, also for a
/// change that changes nothing; a write is one change; a write with
/// only the request key adds few rules and leaves free slots.
#[test]
fn the_write_gate_needs_the_revision_the_keys_and_the_host() {
    use write::{DiffClass as D, WriteGate};
    let gate = |controller_key, read_only, base_rev| WriteGate { name: "ctl".into(), controller_key, read_only, base_rev, prepared: 0, outcome: None };
    let r = Rules::default();
    let run = |mut g: WriteGate, class, counter| write::gate_for_test(&mut g, class, counter, &r, &r);
    assert_eq!(run(gate(false, false, Some(4)), D::Narrowing, Some(4)), Ok(()));
    assert!(run(gate(false, false, Some(4)), D::Removal, Some(4)).unwrap_err().contains("controller key"));
    assert!(run(gate(false, false, Some(4)), D::Other, Some(4)).unwrap_err().contains("controller key"));
    assert_eq!(run(gate(true, false, Some(4)), D::Other, Some(4)), Ok(()));
    assert_eq!(run(gate(true, true, Some(4)), D::Removal, Some(4)), Ok(()), "a read-only host takes removals");
    assert_eq!(run(gate(false, true, Some(4)), D::Narrowing, Some(4)), Ok(()));
    assert!(run(gate(true, true, Some(4)), D::Other, Some(4)).unwrap_err().contains("read-only"));
    assert!(run(gate(true, false, Some(3)), D::Other, Some(4)).unwrap_err().contains("conflict"));
    assert!(run(gate(true, false, None), D::Other, Some(4)).unwrap_err().contains("needs base_rev"));
    assert!(run(gate(true, false, Some(4)), D::Other, None).unwrap_err().contains("not open"));
    // No change: the revision is checked all the same (an ack of S24).
    assert_eq!(run(gate(false, false, Some(4)), D::Same, Some(4)), Ok(()));
    assert!(run(gate(false, false, Some(3)), D::Same, Some(4)).unwrap_err().contains("conflict"));
    assert!(run(gate(false, false, None), D::Same, Some(4)).unwrap_err().contains("needs base_rev"));
    let mut g = gate(true, false, Some(4));
    assert_eq!(write::gate_for_test(&mut g, D::Same, Some(4), &r, &r), Ok(()));
    assert!(write::gate_for_test(&mut g, D::Same, Some(4), &r, &r).unwrap_err().contains("one change"));

    // Rule count and headroom, for a write with only the request key.
    let deny = |n: u32| diff_rule(n, rules::Action::Deny, exe(&format!("/usr/bin/p{n}")));
    let mut many = Rules::default();
    many.rules = (1..=write::MAX_NARROWING_RULES as u32 + 1).map(deny).collect();
    let refused = write::gate_for_test(&mut gate(false, false, Some(4)), D::Narrowing, Some(4), &r, &many).unwrap_err();
    assert!(refused.contains("need the controller key"), "{refused}");
    assert_eq!(write::gate_for_test(&mut gate(true, false, Some(4)), D::Narrowing, Some(4), &r, &many), Ok(()));
    let cap = sockowl_common::MAX_RULES - write::RULE_HEADROOM as u32;
    let mut near = Rules::default();
    near.rules = (1..=cap).map(|n| diff_rule(n, rules::Action::Deny, rules::Match { proto: Some(6), ports: Some((n as u16, n as u16)), ..rules::Match::default() })).collect();
    let mut over = near.clone();
    over.rules.push(deny(cap + 1));
    let refused = write::gate_for_test(&mut gate(false, false, Some(4)), D::Narrowing, Some(4), &near, &over).unwrap_err();
    assert!(refused.contains("rule slots"), "{refused}");
    assert_eq!(write::gate_for_test(&mut gate(true, false, Some(4)), D::Narrowing, Some(4), &near, &over), Ok(()));

    // Review N2: the same headroom for host blocks.
    let mut near = Rules::default();
    for n in 0..rules::MAX_HOST_BLOCKS - write::RULE_HEADROOM {
        near.add_host(&format!("h{n}.example.com"), "").unwrap();
    }
    let mut over = near.clone();
    over.add_host("one-more.example.com", "").unwrap();
    let refused = write::gate_for_test(&mut gate(false, false, Some(4)), D::Narrowing, Some(4), &near, &over).unwrap_err();
    assert!(refused.contains("host block slots"), "{refused}");
    assert_eq!(write::gate_for_test(&mut gate(true, false, Some(4)), D::Narrowing, Some(4), &near, &over), Ok(()));
    assert_eq!(write::gate_for_test(&mut gate(false, false, Some(4)), D::Narrowing, Some(4), &Rules::default(), &near), Ok(()), "below the headroom");
}
