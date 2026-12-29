//! The UI side of the monitor: the latest snapshot, the capture's decoded
//! packets, and the step from a key action on the selected row to a
//! request. Needs no privileges.

use crate::{
    app::{Action, App, Tab},
    capture::{self, Capture, Captured, Target},
    collector,
    proto::{DestId, RawPacket, Request, Snapshot},
    rules::BlockTarget,
};

/// First port of Linux's default ephemeral range
/// (net.ipv4.ip_local_port_range): the ports that clients get.
const EPHEMERAL_PORTS: u16 = 32768;

pub struct Client {
    pub snap: Snapshot,
    /// The capture shown in the Capture tab, with its packets.
    pub capture: Option<Capture>,
    /// Id of `capture` at the monitor.
    capture_id: u64,
    /// Newest traffic data that arrived while paused, with its exact exe
    /// paths: the paused rows keep the paths of their own snapshot.
    live: Option<(collector::Collector, std::collections::BTreeMap<u32, String>)>,
    /// Counts the traffic data the UI shows: a new graph is built when it
    /// or the graph settings change.
    traffic_gen: u64,
    /// `traffic_gen` and the graph settings of `App::graph`.
    graph_inputs: Option<GraphInputs>,
}

/// What the graph is built from, besides the traffic.
#[derive(Clone, PartialEq)]
struct GraphInputs {
    traffic_gen: u64,
    show_virtual: bool,
    show_hosts: bool,
    level: crate::graph::Level,
    open: Vec<String>,
}

impl Client {
    pub fn new(snap: Snapshot, app: &mut App) -> Self {
        let mut c = Client { snap: snap.clone(), capture: None, capture_id: 0, live: None, traffic_gen: 0, graph_inputs: None };
        c.apply(snap, app);
        c
    }

    /// Takes a new snapshot. While paused the traffic stays as it was;
    /// rules, questions and the capture state still follow the monitor.
    pub fn apply(&mut self, mut snap: Snapshot, app: &mut App) {
        if !app.paused {
            self.traffic_gen += 1;
        }
        if app.paused {
            std::mem::swap(&mut snap.collector, &mut self.snap.collector);
            std::mem::swap(&mut snap.exe_paths, &mut self.snap.exe_paths);
            self.live = Some((
                std::mem::replace(&mut self.snap.collector, collector::Collector::new(1)),
                std::mem::take(&mut self.snap.exe_paths),
            ));
        } else {
            self.live = None;
        }
        if let Some(info) = &snap.capture {
            if info.id != self.capture_id || self.capture.is_none() {
                self.capture = Some(Capture::new(info.target.clone()));
                self.capture_id = info.id;
            }
            if let Some(cap) = self.capture.as_mut() {
                cap.running = info.running;
                cap.dropped = info.dropped;
            }
        }
        // The shown question keeps the destination and scope picked here.
        let picked = app.ask.as_ref().map(|(p, _)| (p.id, p.selected_dest().map(dest_id), p.scope));
        // A new question while the rule menu is open: the menu keeps its
        // keys, so an `a` meant for the menu does not answer the question.
        let new_question = snap.questions.first().is_some_and(|q| picked.is_none_or(|p| p.0 != q.id));
        if new_question && matches!(app.modal, Some(crate::app::Modal::RuleMenu(_))) {
            app.status = "a question waits: Esc closes the rule menu".into();
        }
        app.ask = snap.questions.first().map(|q| {
            let mut q = q.clone();
            if let Some((id, dest, scope)) = picked
                && id == q.id
            {
                q.scope = scope;
                if let Some(i) = dest.and_then(|d| q.dests.iter().position(|x| dest_id(x) == d)) {
                    q.selected = i;
                }
            }
            (q, snap.questions.len() - 1)
        });
        app.devices = snap.devices.clone();
        self.snap = snap;
    }

    /// Shows the newest traffic data after a pause.
    pub fn resume(&mut self) {
        if let Some((c, paths)) = self.live.take() {
            self.snap.collector = c;
            self.snap.exe_paths = paths;
            self.traffic_gen += 1;
        }
    }

    /// Builds the graph of the Graph tab again if the traffic or a graph
    /// setting changed since the last one.
    pub fn refresh_graph(&mut self, app: &mut App) {
        let mut open: Vec<String> = app.graph_open.iter().cloned().collect();
        open.sort();
        let inputs = GraphInputs {
            traffic_gen: self.traffic_gen,
            show_virtual: app.show_virtual,
            show_hosts: app.show_hosts,
            level: app.graph_level,
            open,
        };
        if self.graph_inputs.as_ref() == Some(&inputs) {
            return;
        }
        let s = &self.snap;
        app.set_graph(crate::graph::build(&s.collector, &s.names, app.show_virtual, app.show_hosts, app.graph_level, &app.graph_open));
        self.graph_inputs = Some(inputs);
    }

    /// Decodes packets of the current capture.
    pub fn add_packets(&mut self, packets: Vec<RawPacket>) {
        if let Some(cap) = self.capture.as_mut() {
            for p in packets {
                cap.push(Captured::from_raw(p));
            }
        }
    }

    /// Carries out what only concerns this UI. Returns the request for the
    /// monitor, if the action needs one; problems go to `app.status`.
    pub fn action(&mut self, app: &mut App, action: Action) -> Option<Request> {
        let req = match action {
            // Both name the capture this UI shows: the monitor refuses them
            // when another one runs by then.
            Action::StartCapture(tab) => {
                let replace = self.capture.as_ref().filter(|c| c.running).map(|_| self.capture_id);
                self.target_for(app, tab).map(|target| Request::StartCapture { target, replace })
            }
            Action::StopCapture => match &self.capture {
                Some(c) if c.running => Ok(Request::StopCapture { id: self.capture_id }),
                _ => Err("no capture running".into()),
            },
            Action::SavePcap => {
                app.status = match &self.capture {
                    Some(cap) if !cap.packets.is_empty() => {
                        let dir = std::env::current_dir().unwrap_or_else(|_| ".".into());
                        match capture::save(cap, &dir) {
                            Ok(path) => format!("saved {} packets to {}", cap.packets.len(), path.display()),
                            Err(e) => format!("save failed: {e}"),
                        }
                    }
                    _ => "nothing to save".into(),
                };
                return None;
            }
            Action::FollowStream => {
                let Some(cap) = self.capture.as_ref() else {
                    app.status = "no capture".into();
                    return None;
                };
                let Some(at) = cap.packets.get(cap.selected) else {
                    app.status = "no packet selected".into();
                    return None;
                };
                match crate::stream::follow(&cap.packets, at) {
                    Some(s) => app.modal = Some(crate::app::Modal::Stream(stream_view(&s))),
                    None => app.status = "follow stream: the selected packet is not TCP".into(),
                }
                return None;
            }
            Action::SetCaptureFilter(text) => {
                let Some(cap) = self.capture.as_mut() else {
                    app.status = "no capture".into();
                    return None;
                };
                if text.is_empty() {
                    cap.set_filter(None);
                    app.status = "capture filter cleared".into();
                } else {
                    match crate::pfilter::Filter::parse(&text) {
                        Ok(f) => {
                            app.status = format!("capture filter: {}", f.text());
                            cap.set_filter(Some(f));
                        }
                        Err(e) => app.status = format!("capture filter: {e}"),
                    }
                }
                return None;
            }
            Action::ClearCapture => {
                if let Some(cap) = self.capture.as_mut() {
                    cap.clear();
                }
                return None;
            }
            Action::MovePacket(d) => {
                if let Some(cap) = self.capture.as_mut() {
                    cap.select(d);
                }
                return None;
            }
            Action::JumpPacket(newest) => {
                if let Some(cap) = self.capture.as_mut() {
                    cap.select(if newest { isize::MAX / 2 } else { isize::MIN / 2 });
                }
                return None;
            }
            Action::ToggleBlockRemote => self.selected_conn(app).map(|k| {
                let remote = collector::addr(k.family, &k.remote_addr, k.remote_port);
                Request::ToggleBlock(BlockTarget::host(remote.ip()))
            }),
            Action::ToggleBlockPort => self.selected_conn(app).and_then(|k| match k.remote_port {
                0 => Err("this connection has no port".into()),
                port => Ok(Request::ToggleBlock(BlockTarget::Port(k.proto, port))),
            }),
            Action::ToggleBlockProcess | Action::ToggleQuicProcess => {
                let rows = app.proc_rows(&self.snap.collector, &self.snap.names);
                let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
                let quic = action == Action::ToggleQuicProcess;
                match app.selected_in(&ids).map(|i| &rows[i]) {
                    Some(r) if r.exe.is_empty() => Err("exe unknown for this process: block its remote address instead".into()),
                    Some(r) => match self.path_of(r.pid_num) {
                        Some(p) if quic => Ok(Request::ToggleBlock(BlockTarget::Quic(p.to_string()))),
                        Some(p) => Ok(Request::ToggleBlock(BlockTarget::Exe(p.to_string()))),
                        None => Err(NO_PATH.into()),
                    },
                    None => Err("no process selected".into()),
                }
            }
            Action::SuggestRules => match match crate::learn::read_log(&app.log_path) {
                // With sockowld the file may be out of reach (an SSH
                // forward of the socket): the events it sent instead.
                Err(_) if !app.log_from_file && !app.log.is_empty() => Ok(app.log.clone()),
                r => r,
            } {
                Err(e) => Err(format!("connection log: {e}")),
                Ok(log) => {
                    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
                    app.suggestions = crate::learn::suggest(&log, &self.snap.rules, &crate::learn::resolvers(&resolv));
                    if app.suggestions.is_empty() {
                        Err(format!("no suggestions: rules allow all {} logged connections", log.len()))
                    } else {
                        app.suggest_sel = 0;
                        app.modal = Some(crate::app::Modal::Suggestions);
                        return None;
                    }
                }
            },
            Action::AddSuggested => {
                // The log has the shown exe only: each rule gets the exact path.
                let list: Result<Vec<_>, String> = app
                    .suggestions
                    .iter()
                    .filter(|s| s.picked)
                    .map(|s| {
                        let mut m = s.m.clone();
                        if let Some(e) = &s.m.exe {
                            m.exe = Some(self.exact_of(e).ok_or_else(|| format!("{e}: {NO_PATH}; unpick it"))?);
                        }
                        Ok((m, s.comment()))
                    })
                    .collect();
                match list {
                    Ok(l) if l.is_empty() => Err("no suggestion picked".into()),
                    Ok(l) => Ok(Request::AddRules {
                        action: crate::rules::Action::Allow,
                        rules: l,
                        time: crate::rules::RuleTime::Always,
                        place: crate::rules::Place::Bottom,
                        source: crate::rules::RuleSource::Learn,
                    }),
                    Err(e) => Err(e),
                }
            }
            Action::CycleLimit => {
                let rows = app.proc_rows(&self.snap.collector, &self.snap.names);
                let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
                match app.selected_in(&ids).map(|i| &rows[i]) {
                    Some(r) if r.exe.is_empty() => Err("exe unknown for this process: no limit possible".into()),
                    Some(r) => match self.path_of(r.pid_num) {
                        Some(p) => {
                            // The limit the monitor changes: exactly this path.
                            // An uneven limit from the rules file is no step:
                            // L turns it off.
                            let now = self.snap.rules.limits.iter().find(|l| l.exe == p).and_then(|l| {
                                if l.up_mb == l.down_mb { l.down_mb } else { Some(f64::NAN) }
                            });
                            let next = next_limit(now);
                            Ok(Request::SetLimit { exe: p.to_string(), up_mb: next, down_mb: next })
                        }
                        None => Err(NO_PATH.into()),
                    },
                    None => Err("no process selected".into()),
                }
            }
            // Both carry the hash of the rule as this snapshot shows it: the
            // monitor refuses them if the rule with that id changed.
            Action::RemoveRule => {
                let rules = &self.snap.rules.rules;
                let ids: Vec<_> = rules.iter().map(|r| crate::app::RowId::Rule(r.id)).collect();
                match app.selected_in(&ids).map(|i| &rules[i]) {
                    Some(r) => rule_hash(r).map(|hash| Request::RemoveRule { id: r.id, hash }),
                    None => Err("no rule selected".into()),
                }
            }
            Action::CycleRuleTimer => {
                let rules = &self.snap.rules.rules;
                let ids: Vec<_> = rules.iter().map(|r| crate::app::RowId::Rule(r.id)).collect();
                match app.selected_in(&ids).map(|i| &rules[i]) {
                    Some(r) => rule_hash(r).map(|hash| Request::SetRuleTimer { id: r.id, hash, secs: next_timer(r.until, crate::rules::unix_now()) }),
                    None => Err("no rule selected".into()),
                }
            }
            Action::SaveRules => Ok(Request::SaveRules),
            Action::BlockHost(pattern) => Ok(Request::BlockHost { pattern, comment: String::new() }),
            Action::BlockHostOfRow => {
                let rows = app.conn_rows(&self.snap.collector, &self.snap.names);
                let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
                match app.selected_in(&ids).map(|i| &rows[i]) {
                    Some(r) => match &r.host {
                        Some(h) => Ok(Request::BlockHost { pattern: h.clone(), comment: String::new() }),
                        None => Err("no hostname known for this connection: b blocks its address".into()),
                    },
                    None => Err("no connection selected".into()),
                }
            }
            Action::OpenRuleMenu => match self.rule_menu(app) {
                Ok(m) => {
                    app.modal = Some(crate::app::Modal::RuleMenu(m));
                    return None;
                }
                Err(e) => Err(e),
            },
            Action::AddRules { action, rules, time } => Ok(Request::AddRules {
                action,
                rules,
                time,
                place: crate::rules::Place::Top,
                source: crate::rules::RuleSource::Local,
            }),
            Action::BlockGraphNode => match app.graph.nodes.get(app.graph_sel).map(|n| &n.target) {
                Some(crate::graph::Target::Exe(e)) => match self.running_of(e) {
                    Some(p) => Ok(Request::ToggleBlock(BlockTarget::Exe(p))),
                    None => Err(NO_PATH.into()),
                },
                Some(crate::graph::Target::Host(h)) => Ok(Request::BlockHost { pattern: h.clone(), comment: String::new() }),
                Some(crate::graph::Target::Addr(ip)) => Ok(Request::ToggleBlock(BlockTarget::host(*ip))),
                _ => Err("nothing to block for this node: select a process or a remote end".into()),
            },
            Action::RemoveHost => {
                let ids = crate::app::host_row_ids(&self.snap.rules);
                match app.selected_in(&ids).map(|i| &ids[i]) {
                    Some(crate::app::RowId::Host(id)) => Ok(Request::RemoveHost(*id)),
                    _ => Err("no host selected".into()),
                }
            }
            Action::ReloadBlocklists => Ok(Request::ReloadBlocklists),
            Action::ScanDevices => Ok(Request::ScanDevices),
            Action::WakeDevice | Action::CheckPorts => {
                let rows = app.device_rows();
                let ids: Vec<_> = rows.iter().map(|d| crate::app::RowId::Device(d.mac)).collect();
                match app.selected_in(&ids).map(|i| rows[i].mac) {
                    Some(mac) if action == Action::WakeDevice => Ok(Request::WakeDevice(mac)),
                    Some(mac) => Ok(Request::CheckPorts(mac)),
                    None => Err("no device selected".into()),
                }
            }
            Action::BlockDnsName => {
                let rows = app.dns_rows();
                let ids: Vec<_> = rows.iter().map(|(_, id)| id.clone()).collect();
                match app.selected_in(&ids).map(|i| rows[i].0) {
                    Some(e) => Ok(Request::BlockHost { pattern: e.name.clone(), comment: "from the DNS log".into() }),
                    None => Err("no DNS entry selected".into()),
                }
            }
            Action::BlockLogEntry(part) => {
                let rows = app.log_rows();
                let ids: Vec<_> = rows.iter().map(|(_, id)| id.clone()).collect();
                match app.selected_in(&ids).map(|i| rows[i].0) {
                    Some(e) => log_block(e, part, |exe| self.exact_of(exe)),
                    None => Err("no log line selected".into()),
                }
            }
            Action::PickProfile => {
                // The directory next to the rules file sockowld started with.
                let dir = if self.snap.rules.profiles_dir.is_empty() {
                    std::path::Path::new(crate::rulefile::DEFAULT_PATH).with_file_name(crate::monitor::PROFILES_DIR)
                } else {
                    self.snap.rules.profiles_dir.clone().into()
                };
                app.profiles = list_profiles(&dir);
                let active = if self.snap.rules.profile.is_empty() { "default" } else { &self.snap.rules.profile };
                app.profile_sel = app.profiles.iter().position(|p| p == active).unwrap_or(0);
                app.modal = Some(crate::app::Modal::Profiles);
                return None;
            }
            Action::LoadProfile(name) => Ok(Request::LoadProfile(name)),
            Action::Answer(answer) => match &app.ask {
                Some((p, _)) => {
                    let d = p.selected_dest()?;
                    Ok(Request::Answer { question: p.id, exe: p.exe.clone(), dest: dest_id(d), scope: p.scope, answer })
                }
                None => return None,
            },
            Action::AskSelect(step) => {
                if let Some((p, _)) = app.ask.as_mut() {
                    p.move_selection(step);
                }
                return None;
            }
            Action::AskScope(step) => {
                if let Some((p, _)) = app.ask.as_mut() {
                    p.scope = p.scope.step(step);
                }
                return None;
            }
        };
        req.map_err(|e| app.status = e).ok()
    }

    /// Shows the monitor's reply to `req`.
    pub fn replied(&mut self, app: &mut App, req: &Request, msg: String) {
        app.status = match req {
            Request::StartCapture { .. } if msg.is_empty() => {
                app.tab = Tab::Capture;
                msg
            }
            Request::StopCapture { .. } if msg.is_empty() => match &self.capture {
                Some(cap) => format!("capture stopped, {} packets kept", cap.packets.len()),
                None => msg,
            },
            _ => msg,
        };
    }

    /// The rule menu for the selected row or graph node.
    fn rule_menu(&self, app: &App) -> Result<crate::app::RuleMenu, String> {
        use crate::{graph::Target as G, rulemenu::Remote};
        let (c, names) = (&self.snap.collector, &self.snap.names);
        match app.tab {
            Tab::Connections => {
                let rows = app.conn_rows(c, names);
                let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
                let r = app.selected_in(&ids).map(|i| &rows[i]).ok_or("no connection selected")?;
                let k = &r.key;
                let ip = crate::procmap::normalize(collector::addr(k.family, &k.remote_addr, k.remote_port)).ip();
                let mut remote = match &r.host {
                    Some(h) => Remote::host(c, h, Some(ip)),
                    None => Remote::addr(ip),
                };
                // Inbound: the remote port is the client's, a new one each time.
                // Without kernel state (monitor only), a remote port in the
                // ephemeral range to a lower local port is a client too.
                let inbound = r.conn.is_some_and(|s| s.dir == sockowl_common::DIR_IN)
                    || (k.remote_port >= EPHEMERAL_PORTS && k.local_port < EPHEMERAL_PORTS);
                if !inbound {
                    remote.port = Some((k.proto, k.remote_port));
                }
                let path = self.path_of(r.pid.parse().ok());
                crate::rulemenu::menu(&format!("{} to {}", r.process, remote.label), &r.exe, path, Some(&remote))
            }
            Tab::Processes => {
                let rows = app.proc_rows(c, names);
                let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
                let r = app.selected_in(&ids).map(|i| &rows[i]).ok_or("no process selected")?;
                crate::rulemenu::menu(&r.process, &r.exe, self.path_of(r.pid_num), None)
            }
            Tab::Graph => {
                let sel = app.graph_sel;
                let nodes = &app.graph.nodes;
                let label = nodes.get(sel).map(|n| n.label.clone()).unwrap_or_default();
                let exe_of = |i: usize| match nodes.get(i).map(|n| &n.target) {
                    Some(G::Exe(e)) => e.clone(),
                    _ => String::new(),
                };
                match nodes.get(sel).map(|n| n.kind) {
                    Some(crate::graph::Kind::Process) if exe_of(sel).is_empty() => {
                        Err(format!("{label} is no single program: select one of its remote ends"))
                    }
                    Some(crate::graph::Kind::Process) => {
                        let exe = exe_of(sel);
                        crate::rulemenu::menu(&label, &exe, self.running_of(&exe).as_deref(), None)
                    }
                    Some(crate::graph::Kind::Remote) => {
                        let remote = match nodes.get(sel).map(|n| &n.target) {
                            Some(G::Host(h)) => Remote::host(c, h, None),
                            Some(G::Addr(ip)) => Remote::addr(*ip),
                            _ => return Err(format!("no rule possible for {label}")),
                        };
                        let parent = nodes.get(sel).and_then(|n| n.parent);
                        let exe = parent.map(exe_of).unwrap_or_default();
                        let title = match parent.and_then(|p| nodes.get(p)).map(|n| &n.label) {
                            Some(p) if exe.is_empty() => format!("{label} (a rule cannot name {p}: all programs)"),
                            Some(p) => format!("{p} to {label}"),
                            None => label,
                        };
                        crate::rulemenu::menu(&title, &exe, self.running_of(&exe).as_deref(), Some(&remote))
                    }
                    Some(crate::graph::Kind::More) => Err("Enter or e shows these remote ends, then a gives a rule".into()),
                    _ => Err("select a process or a remote end".into()),
                }
            }
            _ => Err("no rules from this tab".into()),
        }
    }

    /// The flow key of the selected row in Connections.
    fn selected_conn(&self, app: &App) -> Result<sockowl_common::FlowKey, String> {
        let rows = app.conn_rows(&self.snap.collector, &self.snap.names);
        let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
        app.selected_in(&ids).map(|i| rows[i].key).ok_or_else(|| "no connection selected".into())
    }

    /// Turns the selected row of a tab into a capture target.
    fn target_for(&self, app: &App, tab: Tab) -> Result<Target, String> {
        // Rows as the user sees them, so a paused view picks the shown row.
        let (c, names) = (&self.snap.collector, &self.snap.names);
        match tab {
            Tab::Interfaces => {
                let rows = app.iface_rows(c, names);
                let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
                let r = app.selected_in(&ids).map(|i| &rows[i]).ok_or("no interface selected")?;
                Ok(Target::Interface { index: r.index, name: r.name.clone() })
            }
            Tab::Processes => {
                let rows = app.proc_rows(c, names);
                let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
                let r = app.selected_in(&ids).map(|i| &rows[i]).ok_or("no process selected")?;
                let pid = r.pid_num.ok_or("owner unknown: capture its connections instead")?;
                // The monitor captures only flows of the pid that run this exact file.
                let exe = self.path_of(Some(pid)).ok_or("no exact program path for this process: capture its connections instead")?;
                Ok(Target::Process { pid, comm: r.process.clone(), exe: exe.to_string() })
            }
            Tab::Connections => {
                let rows = app.conn_rows(c, names);
                let ids: Vec<_> = rows.iter().map(|r| r.id()).collect();
                let r = app.selected_in(&ids).map(|i| &rows[i]).ok_or("no connection selected")?;
                Ok(Target::Connection {
                    key: r.key,
                    label: format!("{} {} → {} on {}", r.proto, r.local, r.remote, r.iface),
                })
            }
            Tab::Capture | Tab::Rules | Tab::Graph | Tab::Hosts | Tab::Log | Tab::Usage | Tab::Devices => Err("select a row in another tab".into()),
        }
    }
}

impl Client {
    /// The exact exe path of process `pid` (`Snapshot::exe_paths`): what an
    /// exe request names. None: the monitor sent none.
    fn path_of(&self, pid: Option<u32>) -> Option<&str> {
        self.snap.exe_paths.get(&pid?).map(String::as_str)
    }

    /// The exact path of a program known only by its shown exe (a log
    /// line, a graph node, a suggestion): see
    /// `sockowl_client::procs::exact_exe`.
    fn exact_of(&self, exe: &str) -> Option<String> {
        sockowl_client::procs::exact_exe(exe, self.snap.exe_paths.values().map(|p| p.as_bytes())).map(crate::proto::kept)
    }

    /// The exact path of the program a graph node of this snapshot shows
    /// as `exe`: see `sockowl_client::procs::running_exe`.
    fn running_of(&self, exe: &str) -> Option<String> {
        if exe.is_empty() {
            return None;
        }
        if !exe.contains(['?', '\u{FFFD}']) {
            return Some(exe.to_string());
        }
        let mut found: Option<&String> = None;
        for o in self.snap.collector.flows.values().filter_map(|f| f.owner.as_ref()) {
            if o.details.as_ref().is_none_or(|d| d.exe != exe) {
                continue;
            }
            let p = self.snap.exe_paths.get(&o.pid).filter(|p| crate::text::sanitize(p) == exe)?;
            match found {
                Some(f) if f != p => return None,
                _ => found = Some(p),
            }
        }
        found.cloned()
    }
}

/// Why an exe request is not sent.
const NO_PATH: &str = "the exact program path is not known (characters shown as ?, or no such program runs): nothing sent";

/// The lines of a followed stream, for the view.
pub(crate) fn stream_view(s: &crate::stream::Stream) -> crate::app::StreamView {
    use crate::stream::{Piece, looks_like_tls, text};
    let mut lines = Vec::new();
    if looks_like_tls(s) {
        lines.push((None, "TLS: the payload is encrypted; sockowl cannot show it as text.".to_string()));
    }
    for p in &s.pieces {
        match p {
            Piece::Data { client, bytes } => {
                lines.extend(text(bytes).split('\n').map(|l| (Some(*client), l.to_string())));
            }
            Piece::Missing { client, bytes } => {
                let side = if *client { "client" } else { "server" };
                lines.push((None, format!("[{bytes} bytes from the {side} missing: not captured]")));
            }
        }
    }
    crate::app::StreamView {
        title: format!(
            " tcp stream {} (client, red, {} bytes) ↔ {} (server, blue, {} bytes) ",
            s.client, s.bytes.0, s.server, s.bytes.1
        ),
        lines,
        scroll: 0,
    }
}

/// "default" and the profiles in `dir` (`<name>.toml`), sorted.
pub(crate) fn list_profiles(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let stem = name.strip_suffix(".toml")?;
            crate::monitor::check_profile_name(stem).ok()?;
            (stem != "default").then(|| stem.to_string())
        })
        .collect();
    names.sort();
    names.insert(0, "default".into());
    names
}

/// The next end time for `t` in the Rules tab: none, then 1 hour, then 1
/// day, then none again.
pub(crate) fn next_timer(until: Option<u64>, now: u64) -> Option<u64> {
    const HOUR: u64 = 3600;
    const DAY: u64 = 86_400;
    match until.map(|u| u.saturating_sub(now)) {
        None => Some(HOUR),
        Some(left) if left <= HOUR => Some(DAY),
        Some(_) => None,
    }
}

#[cfg(test)]
#[test]
fn timer_steps_hour_day_never() {
    assert_eq!(next_timer(None, 1000), Some(3600));
    assert_eq!(next_timer(Some(1000 + 3600), 1000), Some(86_400));
    assert_eq!(next_timer(Some(1000 + 86_400), 1000), None);
}

fn dest_id(d: &crate::ask::Dest) -> DestId {
    DestId::from(d)
}

/// The hash of a rule of the snapshot, for `RemoveRule` and `SetRuleTimer`.
fn rule_hash(r: &crate::rules::Rule) -> Result<sockowl_proto::Hash, String> {
    r.hash().map_err(|e| format!("rule {} has no hash: {e}", r.id))
}

/// The limit steps of `L` in MB/s, both directions: off, 1, 5, 20, off.
/// A limit from the rules file that is not a step (also an uneven one,
/// given as NaN) goes to off.
pub(crate) fn next_limit(now: Option<f64>) -> Option<f64> {
    match now {
        None => Some(1.0),
        Some(1.0) => Some(5.0),
        Some(5.0) => Some(20.0),
        Some(_) => None,
    }
}

/// The request that blocks one part of a connection log line. Address,
/// port and program toggle like in the Connections and Processes tabs: a
/// second key press removes the block rule again.
/// `exact` gives the exact path of the line's shown exe (`Client::exact_of`).
fn log_block(e: &crate::connlog::Entry, part: crate::app::LogBlock, exact: impl Fn(&str) -> Option<String>) -> Result<Request, String> {
    use crate::app::LogBlock;
    match part {
        LogBlock::Addr => Ok(Request::ToggleBlock(BlockTarget::host(e.remote))),
        LogBlock::Port => {
            let proto = match e.proto.as_str() {
                "tcp" => sockowl_common::IPPROTO_TCP,
                "udp" => sockowl_common::IPPROTO_UDP,
                _ => return Err(format!("no port block for protocol {:?}", e.proto)),
            };
            match e.port {
                0 => Err("this line has no port".into()),
                port => Ok(Request::ToggleBlock(BlockTarget::Port(proto, port))),
            }
        }
        LogBlock::Host if e.host.is_empty() => Err("no hostname known for this line: b blocks its address".into()),
        LogBlock::Host => Ok(Request::BlockHost { pattern: e.host.clone(), comment: "from the connection log".into() }),
        LogBlock::Exe if e.exe.is_empty() => Err("exe unknown for this line: b blocks its address".into()),
        LogBlock::Exe => exact(&e.exe).map(|p| Request::ToggleBlock(BlockTarget::Exe(p))).ok_or_else(|| NO_PATH.into()),
    }
}

#[cfg(test)]
#[test]
fn log_block_builds_the_request_for_each_part() {
    use crate::app::LogBlock;
    let mut e = crate::connlog::Entry {
        time: "2026-11-30T10:00:00Z".into(),
        event: "new".into(),
        dir: "out".into(),
        proto: "udp".into(),
        remote: "192.0.2.7".parse().unwrap(),
        port: 853,
        host: "dns.example.com".into(),
        pid: 42,
        comm: "curl".into(),
        exe: "/usr/bin/curl".into(),
        ppid: 0,
        parent: String::new(),
        bytes: [0, 0],
    };
    let exact = |e: &str| Some(e.to_string());
    assert_eq!(log_block(&e, LogBlock::Addr, exact), Ok(Request::ToggleBlock(BlockTarget::host(e.remote))));
    assert_eq!(
        log_block(&e, LogBlock::Port, exact),
        Ok(Request::ToggleBlock(BlockTarget::Port(sockowl_common::IPPROTO_UDP, 853)))
    );
    assert_eq!(
        log_block(&e, LogBlock::Host, exact),
        Ok(Request::BlockHost { pattern: "dns.example.com".into(), comment: "from the connection log".into() })
    );
    assert_eq!(log_block(&e, LogBlock::Exe, exact), Ok(Request::ToggleBlock(BlockTarget::Exe("/usr/bin/curl".into()))));
    e.host.clear();
    e.exe.clear();
    e.port = 0;
    assert!(log_block(&e, LogBlock::Host, exact).is_err());
    assert!(log_block(&e, LogBlock::Exe, exact).is_err());
    assert!(log_block(&e, LogBlock::Port, exact).is_err());
    e.proto = "icmp".into();
    e.port = 1;
    assert!(log_block(&e, LogBlock::Port, exact).is_err());
}

/// The desktop's limit button (`sockowl_client::procs::next_limit`) steps
/// as `L` does here.
#[cfg(test)]
#[test]
fn limit_steps_match_the_desktop() {
    let cases = [None, Some(1.0), Some(5.0), Some(20.0), Some(3.0), Some(0.5), Some(f64::NAN)];
    for now in cases {
        let (a, b) = (next_limit(now), sockowl_client::procs::next_limit(now));
        assert_eq!(a, b, "{now:?}");
    }
}

/// The desktop's Block/Unblock and limit state of a process
/// (`sockowl_client::procs`) agrees with what this daemon's
/// `Rules::find_block` and `Rules::set_limit` do for the request the
/// desktop sends: the exact path of the process (`Snapshot::exe_paths`),
/// which the daemon uses as it is. Paths that show the same (`?` for a
/// zero-width space, a literal `?`, a bidi override) are told apart, so
/// every state is known; only without an exact path is it unknown.
#[cfg(test)]
#[test]
fn exe_state_matches_the_daemon() {
    use crate::rules::{BlockTarget, Rules};
    use sockowl_client::procs::{self, Found, Toggle};
    let paths = ["/usr/bin/curl", "/usr/bin/cu\u{200b}rl", "/usr/bin/cu?rl", "/usr/bin/cu\u{202e}rl"];
    // Every set of up to two paths with rules and limits.
    let mut sets: Vec<Vec<&str>> = vec![vec![]];
    for (i, a) in paths.iter().enumerate() {
        sets.push(vec![a]);
        for b in &paths[i + 1..] {
            sets.push(vec![a, b]);
        }
    }
    let target = |exe: &str, quic: bool| if quic { BlockTarget::Quic(exe.into()) } else { BlockTarget::Exe(exe.into()) };
    let mut claims = 0;
    for set in &sets {
        for limit in [1.0, 20.0] {
            let mut rules = Rules::default();
            for p in set {
                rules.block(target(p, false)).unwrap();
                rules.block(target(p, true)).unwrap();
                rules.set_limit(p, Some(limit), Some(limit), "").unwrap();
            }
            let wire = sockowl_proto::local::Rules::from(&rules);
            for running in paths {
                // The snapshot carries the exact path; requests name it.
                let exact = sockowl_proto::RawStr::from(running);
                for quic in [false, true] {
                    let found = rules.find_block(&target(running, quic)).is_some();
                    match procs::exe_toggle(&wire, Some(&exact), quic) {
                        Toggle::Unblock => assert!(found, "{set:?} {running:?} {quic}"),
                        Toggle::Block => assert!(!found, "{set:?} {running:?} {quic}"),
                        t => panic!("{t:?} for {set:?} {running:?}: the window knows the exact path"),
                    }
                    claims += 1;
                }
                let next = match procs::limit_found(&wire, Some(&exact)) {
                    Found::Absent => procs::next_limit(None),
                    Found::Exact(l) => procs::next_limit(procs::limit_step(Some(l))),
                    Found::Unknown => panic!("{set:?} {running:?}: the window knows the exact path"),
                };
                let mut after = rules.clone();
                let msg = after.set_limit(running, next, next, "");
                assert!(msg.is_ok(), "{set:?} {running:?}: {msg:?}");
                let l = after.limits.iter().find(|l| l.exe == running);
                assert_eq!(l.map(|l| (l.up_mb, l.down_mb)), next.map(|n| (Some(n), Some(n))), "{set:?} {running:?}");
                assert!(after.limits.len() <= rules.limits.len() + 1);
                claims += 1;
            }
            // No exact path: unknown, and nothing is sent.
            assert_eq!(procs::exe_toggle(&wire, None, false), Toggle::Unknown);
            assert_eq!(procs::limit_found(&wire, None), Found::Unknown);
        }
    }
    assert_eq!(claims, sets.len() * 2 * paths.len() * 3);
}
