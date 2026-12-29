//! A stand-in for sockowld with made-up data, for screenshots and demos.
//! It speaks the real protocol, so the real UI draws it: nothing of the
//! host it runs on shows. Build with `--features demo`.
//!
//! sockowl-demo [--ask] DIR
//!   listens on DIR/demo.sock; the connection log and the usage go over
//!   the socket, as from sockowld.
//!   --ask: a question waits (ask mode).
//! Then: sockowl --socket DIR/demo.sock

use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Write},
    net::{IpAddr, Ipv4Addr},
    os::unix::net::{UnixListener, UnixStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use anyhow::Context as _;
use sockowl_common::{ACTION_ALLOW, ACTION_DENY, ConnKey, ConnState, DIR_IN, DIR_OUT, FlowKey, FlowStats, IPPROTO_TCP, IPPROTO_UDP};

use crate::{
    ask::{Dest, Prompt, Scope},
    capture::Target,
    collector::{Collector, OwnerSource},
    connlog::Entry,
    devices::Device,
    dnslog::DnsEntry,
    ifaces::{Iface, Kind, Names},
    procmap::{Owner, ProcDetails},
    proto::{self, CaptureInfo, RawPacket, Snapshot, ToClient},
    rulefile,
    rules::Rules,
    usage::{UsageFile, UsageUpdate},
};

const LO: u32 = 1;
const ETH: u32 = 2;
const WG: u32 = 3;
const DOCKER: u32 = 4;
const VETH: u32 = 5;

const HOST: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 23);

/// A made-up process.
struct Proc {
    pid: u32,
    comm: &'static str,
    exe: &'static str,
    user: &'static str,
    unit: &'static str,
}

const PROCS: &[Proc] = &[
    Proc { pid: 3120, comm: "firefox", exe: "/usr/lib/firefox/firefox", user: "alice", unit: "app-firefox.scope" },
    Proc { pid: 3388, comm: "spotify", exe: "/opt/spotify/spotify", user: "alice", unit: "app-spotify.scope" },
    Proc { pid: 2954, comm: "thunderbird", exe: "/usr/lib/thunderbird/thunderbird", user: "alice", unit: "app-thunderbird.scope" },
    Proc { pid: 4410, comm: "ssh", exe: "/usr/bin/ssh", user: "alice", unit: "vte-spawn-1.scope" },
    Proc { pid: 5021, comm: "cargo", exe: "/usr/bin/cargo", user: "alice", unit: "vte-spawn-2.scope" },
    Proc { pid: 1290, comm: "syncthing", exe: "/usr/bin/syncthing", user: "alice", unit: "syncthing.service" },
    Proc { pid: 611, comm: "systemd-resolve", exe: "/usr/lib/systemd/systemd-resolved", user: "systemd-resolve", unit: "systemd-resolved.service" },
    Proc { pid: 702, comm: "chronyd", exe: "/usr/bin/chronyd", user: "chrony", unit: "chronyd.service" },
    Proc { pid: 880, comm: "sshd", exe: "/usr/bin/sshd", user: "root", unit: "sshd.service" },
    Proc { pid: 1544, comm: "docker-proxy", exe: "/usr/bin/docker-proxy", user: "root", unit: "docker.service" },
    Proc { pid: 6120, comm: "curl", exe: "/usr/bin/curl", user: "alice", unit: "vte-spawn-3.scope" },
    Proc { pid: 2210, comm: "steam", exe: "/usr/bin/steam", user: "alice", unit: "app-steam.scope" },
];

/// A made-up connection: process (index into PROCS), interface, protocol,
/// ends, hostname, state, and bytes per second up and down on average.
struct Conn {
    proc: usize,
    iface: u32,
    proto: u8,
    local: (Ipv4Addr, u16),
    remote: (Ipv4Addr, u16),
    host: &'static str,
    state: &'static str,
    up: f64,
    down: f64,
    denied: bool,
    container: Option<&'static str>,
}

#[allow(clippy::too_many_arguments)]
const fn c(proc: usize, iface: u32, proto: u8, local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16), host: &'static str, state: &'static str, up: f64, down: f64) -> Conn {
    Conn { proc, iface, proto, local, remote, host, state, up, down, denied: false, container: None }
}

const fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

const TCP: u8 = IPPROTO_TCP;
const UDP: u8 = IPPROTO_UDP;

fn conns() -> Vec<Conn> {
    let h = HOST;
    let mut v = vec![
        c(0, ETH, TCP, (h, 41822), (ip(142, 250, 185, 78), 443), "www.youtube.com", "ESTAB", 9_800.0, 1_450_000.0),
        c(0, ETH, TCP, (h, 41830), (ip(209, 216, 230, 207), 443), "news.ycombinator.com", "ESTAB", 1_200.0, 18_000.0),
        c(0, ETH, TCP, (h, 52114), (ip(140, 82, 121, 4), 443), "github.com", "ESTAB", 2_100.0, 64_000.0),
        c(0, ETH, TCP, (h, 52120), (ip(185, 199, 108, 133), 443), "avatars.githubusercontent.com", "ESTAB", 900.0, 22_000.0),
        c(0, ETH, TCP, (h, 39004), (ip(34, 107, 243, 93), 443), "push.services.mozilla.com", "ESTAB", 60.0, 90.0),
        c(0, ETH, UDP, (h, 50412), (ip(142, 250, 185, 74), 443), "fonts.gstatic.com", "", 400.0, 31_000.0),
        c(1, ETH, TCP, (h, 47210), (ip(35, 186, 224, 25), 443), "spclient.wg.spotify.com", "ESTAB", 3_100.0, 41_000.0),
        c(1, ETH, TCP, (h, 47218), (ip(104, 199, 65, 124), 443), "audio-ak.spotifycdn.com", "ESTAB", 2_000.0, 165_000.0),
        c(2, ETH, TCP, (h, 33872), (ip(212, 227, 17, 1), 993), "imap.mail.example", "ESTAB", 150.0, 2_400.0),
        c(2, ETH, TCP, (h, 33880), (ip(212, 227, 17, 2), 465), "smtp.mail.example", "TIME-WAIT", 0.0, 0.0),
        c(3, WG, TCP, (ip(10, 8, 0, 2), 50022), (ip(10, 8, 0, 1), 22), "build.vpn", "ESTAB", 2_600.0, 7_900.0),
        c(4, ETH, TCP, (h, 44501), (ip(151, 101, 2, 137), 443), "static.crates.io", "ESTAB", 3_000.0, 820_000.0),
        c(4, ETH, TCP, (h, 44512), (ip(151, 101, 66, 137), 443), "index.crates.io", "ESTAB", 1_400.0, 120_000.0),
        c(5, ETH, TCP, (h, 22000), (ip(192, 168, 1, 10), 41200), "nas.lan", "ESTAB", 48_000.0, 6_500.0),
        c(5, ETH, UDP, (h, 21027), (ip(192, 168, 1, 255), 21027), "", "", 30.0, 0.0),
        c(6, ETH, UDP, (h, 45110), (ip(9, 9, 9, 9), 853), "dns.quad9.net", "", 220.0, 380.0),
        c(6, ETH, TCP, (h, 36920), (ip(1, 1, 1, 1), 853), "one.one.one.one", "ESTAB", 180.0, 310.0),
        c(7, ETH, UDP, (h, 123), (ip(162, 159, 200, 1), 123), "time.cloudflare.com", "", 8.0, 8.0),
        c(8, ETH, TCP, (h, 22), (ip(192, 168, 1, 42), 51544), "laptop.lan", "ESTAB", 5_200.0, 1_100.0),
        c(11, ETH, TCP, (h, 54100), (ip(155, 133, 248, 40), 443), "cache1-fra1.steamcontent.com", "ESTAB", 9_000.0, 2_100_000.0),
        c(11, ETH, TCP, (h, 54112), (ip(155, 133, 248, 34), 27017), "cm1-fra1.steamserver.net", "ESTAB", 700.0, 1_900.0),
        c(9, DOCKER, TCP, (ip(172, 17, 0, 1), 8080), (ip(172, 17, 0, 2), 80), "", "ESTAB", 3_400.0, 52_000.0),
        c(0, LO, TCP, (ip(127, 0, 0, 1), 48222), (ip(127, 0, 0, 1), 8080), "", "ESTAB", 1_100.0, 3_300.0),
        c(9, LO, TCP, (ip(127, 0, 0, 1), 8080), (ip(127, 0, 0, 1), 48222), "", "ESTAB", 3_300.0, 1_100.0),
    ];
    let mut web = c(9, VETH, TCP, (ip(172, 17, 0, 2), 80), (ip(172, 17, 0, 1), 8080), "", "container", 52_000.0, 3_400.0);
    web.container = Some("web");
    v.push(web);
    let mut denied = c(10, ETH, TCP, (h, 58810), (ip(203, 0, 113, 77), 443), "telemetry.example", "SYN-SENT", 120.0, 0.0);
    denied.denied = true;
    v.push(denied);
    v
}

const RULES: &str = r#"
default = "ask"

[[host]]
name = "*.doubleclick.net"
comment = "ads"

[[host]]
name = "*.scorecardresearch.com"
comment = "tracking"

[[host]]
name = "telemetry.example"
comment = "no telemetry"

[[rule]]
action = "allow"
direction = "out"
process = "/usr/lib/systemd/systemd-resolved"
port = 853
comment = "DNS over TLS"

[[rule]]
action = "allow"
direction = "out"
process = "/usr/bin/chronyd"
proto = "udp"
port = 123
comment = "NTP"

[[rule]]
action = "allow"
direction = "out"
process = "/usr/lib/firefox/firefox"
comment = "browser"

[[rule]]
action = "allow"
direction = "out"
process = "/opt/spotify/spotify"
proto = "tcp"
port = 443

[[rule]]
action = "allow"
direction = "out"
process = "/usr/bin/cargo"
proto = "tcp"
port = 443
comment = "crates.io"

[[rule]]
action = "allow"
direction = "out"
process = "/usr/bin/ssh"
proto = "tcp"
port = 22

[[rule]]
action = "allow"
direction = "in"
proto = "tcp"
port = 22
remote = "192.168.1.0/24"
comment = "SSH from the LAN"

[[rule]]
action = "deny"
process = "/usr/bin/curl"
comment = "only with a rule"

[[rule]]
action = "deny"
remote = "10.0.0.0/8"
port = "8000-8100"

[[rule]]
action = "allow"
direction = "out"
proto = "tcp"
port = 993
comment = "IMAP"

[[limit]]
exe = "/usr/bin/steam"
down_mb = 5
up_mb = 0.5
comment = "games"
"#;

/// Hits per rule, in file order.
const HITS: &[u64] = &[4_812, 96, 182_334, 20_481, 8_120, 311, 14, 27, 0, 2_906];

fn rules() -> anyhow::Result<Rules> {
    let file = rulefile::parse(RULES).map_err(|e| anyhow::anyhow!(e))?;
    let mut rules = Rules::default();
    if let Some(d) = file.default {
        rules.default = d;
    }
    for r in file.rules {
        let id = rules.insert(usize::MAX, r.action, r.m, &r.comment).map_err(|e| anyhow::anyhow!(e))?;
        rules.set_until(id, r.until);
    }
    for (r, h) in rules.rules.iter_mut().zip(HITS) {
        r.hits = *h;
    }
    for h in file.hosts {
        rules.add_host(&h.pattern, &h.comment).map_err(|e| anyhow::anyhow!(e))?;
    }
    for l in file.limits {
        rules.set_limit(&l.exe, l.up_mb, l.down_mb, &l.comment).map_err(|e| anyhow::anyhow!(e))?;
    }
    let names: HashSet<String> = ["ads.example.net", "tracker.example.org", "pixel.example.com"].iter().map(|s| s.to_string()).collect();
    let id = rules
        .add_blocklist("/etc/sockowl/lists/stevenblack.txt", "ads and malware", Ok((names, 0)))
        .map_err(|e| anyhow::anyhow!(e))?;
    if let Some(b) = rules.blocklists.iter_mut().find(|b| b.id == id) {
        b.url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".into();
        // As if the real list were loaded.
        (b.count, b.addrs, b.hits) = (79_412, 214, 1_873);
    }
    // Addresses learned from DNS answers, and denied connections.
    let seen: [(&[[u8; 4]], u64); 3] = [
        (&[[142, 250, 186, 34], [142, 250, 185, 98], [172, 217, 18, 2]], 412),
        (&[[18, 245, 86, 12], [18, 245, 86, 37]], 96),
        (&[[203, 0, 113, 77]], 27),
    ];
    for (h, (addrs, hits)) in rules.hosts.iter_mut().zip(seen) {
        h.addrs = addrs.iter().map(|a| IpAddr::V4(Ipv4Addr::from(*a))).collect();
        h.hits = hits;
    }
    Ok(rules)
}

fn names() -> Names {
    let mut n = Names::default();
    let i = |index, name: &str, kind| Iface { index, name: name.into(), l3_offset: 14, kind };
    n.update(&[
        i(LO, "lo", Kind::Other),
        i(ETH, "eth0", Kind::Physical),
        i(WG, "wg0", Kind::Other),
        i(DOCKER, "docker0", Kind::Bridge),
        i(VETH, "veth3f1a2c9", Kind::Peer),
    ]);
    n
}

fn key(conn: &Conn) -> FlowKey {
    let mut k = FlowKey { ifindex: conn.iface, proto: conn.proto, family: 4, local_port: conn.local.1, remote_port: conn.remote.1, ..Default::default() };
    k.local_addr[..4].copy_from_slice(&conn.local.0.octets());
    k.remote_addr[..4].copy_from_slice(&conn.remote.0.octets());
    k
}

fn owner(conn: &Conn) -> Owner {
    let p = &PROCS[conn.proc];
    let mut o = Owner::new(p.pid, p.comm);
    o.uid = Some(if p.user == "alice" { 1000 } else { 0 });
    o.details = Some(ProcDetails { name: p.comm.into(), exe: p.exe.into(), path: Some(p.exe.into()), user: p.user.into(), unit: p.unit.into(), cgroup: String::new() });
    o.container = conn.container.map(str::to_string);
    o
}

/// Small deterministic random numbers, so each run looks the same.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

struct World {
    conns: Vec<Conn>,
    totals: Vec<FlowStats>,
    collector: Collector,
    tick: u64,
    rng: Rng,
}

impl World {
    fn new() -> Self {
        let conns = conns();
        // Ten minutes of traffic before the start; a denied connection has none.
        let totals = conns
            .iter()
            .map(|c| if c.denied { FlowStats::default() } else { FlowStats { tx_bytes: (c.up * 600.0) as u64, rx_bytes: (c.down * 600.0) as u64, ..Default::default() } })
            .collect();
        let mut w = World { conns, totals, collector: Collector::new(1_000_000), tick: 0, rng: Rng(7) };
        // Two minutes of history for the graphs.
        for _ in 0..crate::collector::HISTORY {
            w.step();
        }
        w
    }

    /// One second of made-up traffic.
    fn step(&mut self) {
        self.tick += 1;
        let t = self.tick as f64;
        for (i, (c, tot)) in self.conns.iter().zip(self.totals.iter_mut()).enumerate() {
            if c.denied || c.state == "TIME-WAIT" {
                continue;
            }
            // A slow wave, noise, and now and then a burst.
            let wave = 1.0 + 0.6 * (t / 9.0 + i as f64).sin();
            let burst = if self.rng.next() < 0.06 { 4.0 } else { 1.0 };
            let noise = 0.5 + self.rng.next();
            let f = wave * burst * noise;
            tot.tx_bytes += (c.up * f) as u64;
            tot.rx_bytes += (c.down * f) as u64;
            tot.tx_pkts += 1 + (c.up * f / 1200.0) as u64;
            tot.rx_pkts += 1 + (c.down * f / 1400.0) as u64;
        }
        let snap: Vec<_> = self.conns.iter().zip(&self.totals).map(|(c, t)| (key(c), *t)).collect();
        self.collector.ingest(snap, 1.0);
        for c in &self.conns {
            if let Some(f) = self.collector.flows.get_mut(&key(c))
                && f.owner.is_none()
            {
                f.owner = Some(owner(c));
                f.owner_source = if c.container.is_some() { OwnerSource::Container } else { OwnerSource::Kernel };
                f.state = c.state;
                if !c.host.is_empty() {
                    f.host = Some(c.host.into());
                    f.host_source = if c.remote.1 == 443 { "tls" } else { "dns" };
                    f.trusted_host = Some(c.host.into());
                }
                // Like the kernel: every connection has a verdict.
                let dir = if matches!(c.local.1, 22 | 80 | 8080 | 22000) { DIR_IN } else { DIR_OUT };
                let action = if c.denied { ACTION_DENY } else { ACTION_ALLOW };
                f.conn = Some(ConnState { dir, action, exe_known: 1, tgid: PROCS[c.proc].pid, ..Default::default() });
            }
        }
    }
}

fn devices() -> Vec<Device> {
    let now = unix_now();
    let d = |mac: [u8; 6], last: u8, vendor: &str, name: &str, age_days: u64, ports: Vec<u16>| Device {
        mac,
        ip: ip(192, 168, 1, last),
        iface: "eth0".into(),
        vendor: vendor.into(),
        name: name.into(),
        first_seen: now - age_days * 86_400,
        last_seen: now - 20,
        this_host: last == 23,
        gateway: last == 1,
        ipv6: Vec::new(),
        open_ports: ports,
        ports_checked: now - 3_600,
        other_ips: Vec::new(),
    };
    vec![
        d([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x01], 1, "AVM Audiovisuelles Marketing", "fritz.box", 120, vec![53, 80, 443]),
        d([0x00, 0x11, 0x32, 0x0a, 0x0b, 0x0c], 10, "Synology Incorporated", "nas", 120, vec![22, 445, 5000, 22000]),
        d([0x3c, 0x22, 0xfb, 0x10, 0x20, 0x30], 23, "Intel Corporate", "workstation", 120, vec![22]),
        d([0xa4, 0x83, 0xe7, 0x01, 0x02, 0x03], 42, "Apple, Inc.", "laptop", 60, vec![]),
        d([0x00, 0x80, 0x77, 0x44, 0x55, 0x66], 50, "Brother Industries", "printer", 90, vec![80, 631, 9100]),
        d([0xb8, 0x27, 0xeb, 0x7a, 0x8b, 0x9c], 60, "Raspberry Pi Foundation", "pihole", 30, vec![22, 53, 80]),
        d([0x44, 0x65, 0x0d, 0xaa, 0xbb, 0xcc], 77, "Amazon Technologies Inc.", "", 2, vec![]),
    ]
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn dns() -> Vec<DnsEntry> {
    let now = unix_now();
    let e = |ago: u64, program: &str, pid, name: &str, qtype: &str, rcode: &str, answers: &[&str], blocked| DnsEntry {
        time: now - ago,
        program: program.into(),
        pid: Some(pid),
        server: IpAddr::V4(ip(127, 0, 0, 53)),
        name: name.into(),
        qtype: qtype.into(),
        rcode: rcode.into(),
        answers: answers.iter().map(|s| s.to_string()).collect(),
        blocked,
    };
    let mut v = vec![
        e(300, "/usr/lib/firefox/firefox", 3120, "news.ycombinator.com", "A", "ok", &["209.216.230.207"], false),
        e(290, "/usr/lib/firefox/firefox", 3120, "news.ycombinator.com", "HTTPS", "ok", &[], false),
        e(240, "/usr/bin/cargo", 5021, "index.crates.io", "A", "ok", &["151.101.66.137", "151.101.2.137"], false),
        e(238, "/usr/bin/cargo", 5021, "static.crates.io", "AAAA", "ok", &["2a04:4e42::649"], false),
        e(200, "/opt/spotify/spotify", 3388, "spclient.wg.spotify.com", "A", "ok", &["edge-web.dual-gslb.spotify.com", "35.186.224.25"], false),
        e(180, "/usr/lib/firefox/firefox", 3120, "www.youtube.com", "A", "ok", &["youtube-ui.l.google.com", "142.250.185.78"], false),
        e(176, "/usr/lib/firefox/firefox", 3120, "stats.g.doubleclick.net", "A", "ok", &["0.0.0.0"], true),
        e(150, "/usr/lib/firefox/firefox", 3120, "github.com", "A", "ok", &["140.82.121.4"], false),
        e(148, "/usr/lib/firefox/firefox", 3120, "avatars.githubusercontent.com", "A", "ok", &["185.199.108.133"], false),
        e(120, "/usr/bin/curl", 6120, "telemetry.example", "A", "ok", &["203.0.113.77"], true),
        e(90, "/usr/lib/thunderbird/thunderbird", 2954, "imap.mail.example", "A", "ok", &["212.227.17.1"], false),
        e(60, "/usr/bin/steam", 2210, "cache1-fra1.steamcontent.com", "A", "ok", &["155.133.248.40"], false),
        e(45, "/usr/lib/firefox/firefox", 3120, "b.scorecardresearch.com", "A", "ok", &["0.0.0.0"], true),
        e(30, "/usr/bin/ssh", 4410, "build.vpn", "A", "NXDOMAIN", &[], false),
        e(12, "/usr/lib/firefox/firefox", 3120, "push.services.mozilla.com", "A", "ok", &["34.107.243.93"], false),
    ];
    v.sort_by_key(|d| d.time);
    v
}

fn log_entries() -> Vec<Entry> {
    let now = unix_now();
    let mut v = Vec::new();
    let mut add = |ago: u64, event: &str, dir: &str, proto: &str, remote: Ipv4Addr, port: u16, host: &str, p: &Proc| {
        // Programs from a terminal have the shell as parent, the rest systemd.
        let (ppid, parent) = if p.unit.starts_with("vte-spawn") { (4400, "/usr/bin/bash") } else { (1, "/usr/lib/systemd/systemd") };
        let bytes = match event {
            "closed" => [u64::from(port) * 37 + 1_800, (now - ago) % 900_000 + 24_000],
            _ => [0, 0],
        };
        v.push(Entry {
            time: utc(now - ago),
            event: event.into(),
            dir: dir.into(),
            proto: proto.into(),
            remote: IpAddr::V4(remote),
            port,
            host: host.into(),
            pid: p.pid,
            comm: p.comm.into(),
            exe: p.exe.into(),
            ppid,
            parent: parent.into(),
            bytes,
        });
    };
    let p = |i: usize| &PROCS[i];
    add(900, "new", "out", "tcp", ip(140, 82, 121, 4), 443, "github.com", p(0));
    add(840, "new", "out", "tcp", ip(185, 199, 108, 133), 443, "avatars.githubusercontent.com", p(0));
    add(800, "new", "out", "udp", ip(162, 159, 200, 1), 123, "time.cloudflare.com", p(7));
    add(760, "new", "out", "tcp", ip(212, 227, 17, 1), 993, "imap.mail.example", p(2));
    add(700, "new", "in", "tcp", ip(192, 168, 1, 42), 22, "laptop.lan", p(8));
    add(640, "new", "out", "tcp", ip(35, 186, 224, 25), 443, "spclient.wg.spotify.com", p(1));
    add(600, "new", "out", "tcp", ip(104, 199, 65, 124), 443, "audio-ak.spotifycdn.com", p(1));
    add(560, "denied", "out", "tcp", ip(203, 0, 113, 77), 443, "telemetry.example", p(10));
    add(500, "new", "out", "tcp", ip(10, 8, 0, 1), 22, "build.vpn", p(3));
    add(450, "new", "out", "tcp", ip(151, 101, 66, 137), 443, "index.crates.io", p(4));
    add(448, "new", "out", "tcp", ip(151, 101, 2, 137), 443, "static.crates.io", p(4));
    add(430, "closed", "out", "tcp", ip(151, 101, 66, 137), 443, "index.crates.io", p(4));
    add(420, "closed", "out", "tcp", ip(151, 101, 2, 137), 443, "static.crates.io", p(4));
    add(400, "new", "out", "tcp", ip(142, 250, 185, 78), 443, "www.youtube.com", p(0));
    add(380, "denied", "out", "tcp", ip(142, 250, 186, 34), 443, "stats.g.doubleclick.net", p(0));
    add(300, "new", "out", "tcp", ip(209, 216, 230, 207), 443, "news.ycombinator.com", p(0));
    add(240, "new", "out", "tcp", ip(155, 133, 248, 40), 443, "cache1-fra1.steamcontent.com", p(11));
    add(200, "new", "out", "tcp", ip(155, 133, 248, 34), 27017, "cm1-fra1.steamserver.net", p(11));
    add(120, "denied", "out", "tcp", ip(203, 0, 113, 77), 443, "telemetry.example", p(10));
    add(90, "closed", "out", "tcp", ip(209, 216, 230, 207), 443, "news.ycombinator.com", p(0));
    add(60, "new", "out", "udp", ip(142, 250, 185, 74), 443, "fonts.gstatic.com", p(0));
    add(20, "new", "out", "tcp", ip(34, 107, 243, 93), 443, "push.services.mozilla.com", p(0));
    v
}

/// Unix seconds as UTC, like 2026-11-23T14:08:08Z.
fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil(days);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Days since 1970-01-01 to year, month, day (H. Hinnant's algorithm).
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn usage() -> UsageFile {
    let mut u = UsageFile::default();
    let mut rng = Rng(11);
    let now = unix_now();
    let programs: &[(&str, f64, f64)] = &[
        ("/usr/lib/firefox/firefox", 120e6, 2.4e9),
        ("/usr/bin/steam", 40e6, 3.1e9),
        ("/opt/spotify/spotify", 15e6, 480e6),
        ("/usr/bin/syncthing", 900e6, 160e6),
        ("/usr/bin/cargo", 6e6, 350e6),
        ("/usr/lib/thunderbird/thunderbird", 9e6, 70e6),
        ("/usr/bin/ssh", 20e6, 55e6),
        ("/usr/lib/systemd/systemd-resolved", 2e6, 4e6),
        ("container:web/nginx", 600e6, 40e6),
    ];
    let dests: &[(&str, f64, f64)] = &[
        ("googlevideo.com", 30e6, 1.9e9),
        ("steamcontent.com", 30e6, 3.0e9),
        ("spotifycdn.com", 5e6, 420e6),
        ("nas.lan", 900e6, 160e6),
        ("crates.io", 6e6, 340e6),
        ("github.com", 12e6, 210e6),
        ("ycombinator.com", 1e6, 18e6),
        ("mail.example", 9e6, 70e6),
    ];
    for back in 0..30u64 {
        let day = utc(now - back * 86_400)[..10].to_string();
        let weekend = (now / 86_400 - back + 4) % 7 >= 5;
        for (p, up, down) in programs {
            let f = rng.next() * 1.4 + if weekend { 0.8 } else { 0.3 };
            u.add(&day, p, (up * f) as u64, (down * f) as u64);
        }
        for (d, up, down) in dests {
            let f = rng.next() * 1.4 + if weekend { 0.8 } else { 0.3 };
            u.add_dest(&day, d, (up * f) as u64, (down * f) as u64);
        }
    }
    u
}

fn question() -> Prompt {
    let mut conn = ConnKey { family: 4, proto: IPPROTO_TCP, local_port: 49_210, remote_port: 443, ..Default::default() };
    conn.remote_addr[..4].copy_from_slice(&[151, 101, 0, 223]);
    let mut conn2 = conn;
    conn2.local_port = 49_212;
    let mut conn3 = ConnKey { family: 4, proto: IPPROTO_TCP, local_port: 49_230, remote_port: 443, ..Default::default() };
    conn3.remote_addr[..4].copy_from_slice(&[151, 101, 128, 223]);
    Prompt {
        id: crate::ask::AskId { boot: 1, n: 1 },
        pid: 7310,
        comm: "python3".into(),
        exe: "/usr/bin/python3.13".into(),
        path: Some("/usr/bin/python3.13".into()),
        user: "alice".into(),
        dests: vec![
            Dest { remote: IpAddr::V4(ip(151, 101, 0, 223)), port: 443, proto: IPPROTO_TCP, host: Some("pypi.org".into()), conns: vec![conn, conn2] },
            Dest { remote: IpAddr::V4(ip(151, 101, 128, 223)), port: 443, proto: IPPROTO_TCP, host: Some("files.pythonhosted.org".into()), conns: vec![conn3] },
        ],
        since: Instant::now(),
        selected: 0,
        scope: Scope::Program,
    }
}

/// Packets of a capture of firefox: DNS, a TCP handshake and a TLS
/// ClientHello to news.ycombinator.com, then data.
fn packets() -> Vec<RawPacket> {
    // The UI counts from the moment it sees the capture: just after now.
    let start = SystemTime::now() + Duration::from_millis(200);
    let hn = ip(209, 216, 230, 207);
    let dns_srv = ip(192, 168, 1, 1);
    let mut v = Vec::new();
    let mut at = 0u64;
    let mut push = |egress: bool, frame: Vec<u8>, ms: u64| {
        at += ms;
        v.push(RawPacket { time: start + Duration::from_millis(at), ifindex: ETH, egress, orig_len: frame.len() as u32, data: frame });
    };
    push(true, udp(HOST, 53_211, dns_srv, 53, &dns_query(0x1a2b, "news.ycombinator.com", false)), 0);
    push(false, udp(dns_srv, 53, HOST, 53_211, &dns_query(0x1a2b, "news.ycombinator.com", true)), 9);
    let (mut seq, mut ack) = (1_000_000u32, 7_000_000u32);
    push(true, tcp(HOST, 41_830, hn, 443, seq, 0, 0x02, &[]), 2);
    push(false, tcp(hn, 443, HOST, 41_830, ack, seq + 1, 0x12, &[]), 148);
    seq += 1;
    ack += 1;
    push(true, tcp(HOST, 41_830, hn, 443, seq, ack, 0x10, &[]), 0);
    let hello = client_hello("news.ycombinator.com");
    push(true, tcp(HOST, 41_830, hn, 443, seq, ack, 0x18, &hello), 1);
    seq += hello.len() as u32;
    for i in 0..10u32 {
        let len = if i == 9 { 612 } else { 1_448 };
        let data = vec![0x17u8; len];
        push(false, tcp(hn, 443, HOST, 41_830, ack, seq, 0x10, &data), 150 + u64::from(i % 3));
        ack += len as u32;
        if i % 2 == 1 {
            push(true, tcp(HOST, 41_830, hn, 443, seq, ack, 0x10, &[]), 0);
        }
    }
    let req = vec![0x17u8; 96];
    push(true, tcp(HOST, 41_830, hn, 443, seq, ack, 0x18, &req), 800);
    seq += 96;
    for _ in 0..3 {
        push(false, tcp(hn, 443, HOST, 41_830, ack, seq, 0x10, &[0x17; 1_448]), 140);
        ack += 1_448;
    }
    push(true, tcp(HOST, 41_830, hn, 443, seq, ack, 0x10, &[]), 0);
    v
}

fn eth(egress_src: Ipv4Addr, payload: Vec<u8>) -> Vec<u8> {
    let me = [0x3c, 0x22, 0xfb, 0x10, 0x20, 0x30];
    let gw = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x01];
    let (dst, src) = if egress_src == HOST { (gw, me) } else { (me, gw) };
    let mut f = Vec::with_capacity(14 + payload.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend(payload);
    f
}

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: Vec<u8>) -> Vec<u8> {
    let len = (20 + l4.len()) as u16;
    let mut h = vec![0x45, 0, (len >> 8) as u8, len as u8, 0x12, 0x34, 0x40, 0, 64, proto, 0, 0];
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    let sum = checksum(&h);
    h[10..12].copy_from_slice(&sum.to_be_bytes());
    h.extend(l4);
    eth(src, h)
}

fn checksum(b: &[u8]) -> u16 {
    let mut s: u32 = b.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn udp(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut u = Vec::new();
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&len.to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    ipv4(src, dst, IPPROTO_UDP, u)
}

#[allow(clippy::too_many_arguments)]
fn tcp(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&sport.to_be_bytes());
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.extend_from_slice(&[0x50, flags, 0xfa, 0xf0, 0, 0, 0, 0]);
    t.extend_from_slice(payload);
    ipv4(src, dst, IPPROTO_TCP, t)
}

fn dns_name(name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    for label in name.split('.') {
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    b
}

fn dns_query(id: u16, name: &str, answer: bool) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(if answer { &[0x81, 0x80] } else { &[0x01, 0x00] });
    b.extend_from_slice(&[0, 1, 0, u8::from(answer), 0, 0, 0, 0]);
    b.extend(dns_name(name));
    b.extend_from_slice(&[0, 1, 0, 1]);
    if answer {
        b.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4, 209, 216, 230, 207]);
    }
    b
}

/// A TLS 1.3 ClientHello record with the server name extension.
fn client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_ext = Vec::new();
    let list_len = (3 + name.len()) as u16;
    sni_ext.extend_from_slice(&[0, 0]);
    sni_ext.extend_from_slice(&(list_len + 2).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);
    // supported_versions: TLS 1.3, TLS 1.2
    let versions = [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];
    let mut body = vec![0x03, 0x03];
    body.extend((0..32u8).map(|i| i.wrapping_mul(37)));
    body.push(0);
    body.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02, 1, 0]);
    let ext_len = (sni_ext.len() + versions.len()) as u16;
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend(sni_ext);
    body.extend_from_slice(&versions);
    let mut hs = vec![0x01, 0, (body.len() >> 8) as u8, body.len() as u8];
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01, (hs.len() >> 8) as u8, hs.len() as u8];
    rec.extend(hs);
    rec
}

struct State {
    world: World,
    rules: Rules,
    names: Names,
    devices: Vec<Device>,
    ask: bool,
    question: Prompt,
}

impl State {
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            collector: self.world.collector.clone(),
            names: self.names.clone(),
            rules: self.rules.clone(),
            questions: if self.ask { vec![self.question.clone()] } else { Vec::new() },
            capture: Some(CaptureInfo {
                id: 1,
                target: Target::Process { pid: PROCS[0].pid, comm: PROCS[0].comm.into(), exe: PROCS[0].exe.into() },
                running: false,
                dropped: 0,
            }),
            devices: self.devices.clone(),
            exe_paths: proto::exe_paths(&self.world.collector),
        }
    }
}

/// The usage as sockowld sends it to a new UI: the last 30 days.
fn usage_update() -> UsageUpdate {
    UsageUpdate { today: utc(unix_now())[..10].to_string(), file: usage() }
}

/// `head`: the JSON of a verified head (`--head FILE`), the answer to
/// `ReadVerifiedHead`; without it the demo is in no fleet.
fn serve(stream: UnixStream, state: Arc<Mutex<State>>, head: Option<Arc<str>>) -> anyhow::Result<()> {
    let mut r = BufReader::new(stream.try_clone()?);
    // One line at a time: the request thread answers on the same socket.
    let writer = Arc::new(Mutex::new(stream.try_clone()?));
    let mut line = String::new();
    r.read_line(&mut line)?;
    // Requests are read and dropped: the demo changes nothing. It answers
    // only `ReadVerifiedHead`, for the relay in the harness tests.
    let answers = writer.clone();
    std::thread::spawn(move || {
        let mut l = String::new();
        while r.read_line(&mut l).unwrap_or(0) > 0 {
            let req = serde_json::from_str::<sockowl_proto::local::ToDaemonV5>(&l);
            if let Ok(sockowl_proto::local::ToDaemonV5::Request(sockowl_proto::local::RequestV5::ReadVerifiedHead)) = req {
                let answer = format!("{{\"Head\":{}}}\n", head.as_deref().unwrap_or("null"));
                if answers.lock().unwrap().write_all(answer.as_bytes()).is_err() {
                    break;
                }
            }
            l.clear();
        }
    });
    let send = |m: &ToClient| writer.lock().unwrap().write_all(proto::line(m).as_bytes());
    send(&ToClient::Hello { version: proto::VERSION, interval_ms: 1_000, warnings: Vec::new() })?;
    let snap = state.lock().unwrap().snapshot();
    send(&ToClient::Snapshot(Box::new(snap)))?;
    send(&ToClient::Packets(packets()))?;
    send(&ToClient::Dns(dns()))?;
    send(&ToClient::Log(log_entries()))?;
    send(&ToClient::Usage(usage_update()))?;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let snap = state.lock().unwrap().snapshot();
        send(&ToClient::Snapshot(Box::new(snap)))?;
    }
}

pub fn run() -> anyhow::Result<()> {
    const USAGE: &str = "usage: sockowl-demo [--ask] [--head FILE] DIR";
    let mut ask = false;
    let mut dir = None;
    let mut head: Option<Arc<str>> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--ask" => ask = true,
            "--head" => {
                let file = args.next().context(USAGE)?;
                let text = std::fs::read_to_string(&file).with_context(|| format!("read {file}"))?;
                // Only a head that decodes, written again on one line.
                let parsed: sockowl_proto::local::VerifiedHeadV1 = serde_json::from_str(&text).with_context(|| format!("{file}: not a verified head"))?;
                head = Some(serde_json::to_string(&parsed)?.into());
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => dir = Some(PathBuf::from(a)),
        }
    }
    let dir = dir.context(USAGE)?;
    std::fs::create_dir_all(&dir)?;
    let sock = dir.join("demo.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).with_context(|| format!("bind {}", sock.display()))?;
    let state = Arc::new(Mutex::new(State { world: World::new(), rules: rules()?, names: names(), devices: devices(), ask, question: question() }));
    let ticker = state.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        ticker.lock().unwrap().world.step();
    });
    println!("listening on {}\nrun: sockowl --socket {}", sock.display(), sock.display());
    for s in listener.incoming() {
        let s = s?;
        let st = state.clone();
        let head = head.clone();
        std::thread::spawn(move || {
            let _ = serve(s, st, head);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ratatui::{Terminal, backend::TestBackend};

    use super::*;
    use crate::{app::{App, Tab}, client::Client};

    fn state(ask: bool) -> State {
        State { world: World::new(), rules: rules().unwrap(), names: names(), devices: devices(), ask, question: question() }
    }

    /// Each tab of the UI, drawn from these messages as the UI gets them.
    fn screens(msgs: Vec<ToClient>) -> Vec<String> {
        let mut app = App::default();
        let mut client: Option<Client> = None;
        for m in msgs {
            match m {
                ToClient::Snapshot(s) => match client.as_mut() {
                    Some(c) => c.apply(*s, &mut app),
                    None => client = Some(Client::new(*s, &mut app)),
                },
                ToClient::Packets(p) => client.as_mut().unwrap().add_packets(p),
                ToClient::Dns(d) => app.add_dns(d),
                ToClient::Log(l) => app.add_log(l),
                ToClient::Usage(u) => app.add_usage(u),
                _ => {}
            }
        }
        let client = client.unwrap();
        Tab::ALL
            .iter()
            .map(|&tab| {
                app.tab = tab;
                let mut term = Terminal::new(TestBackend::new(160, 50)).unwrap();
                let s = &client.snap;
                term.draw(|f| crate::ui::draw(f, &mut app, &s.collector, &s.names, client.capture.as_ref(), &s.rules)).unwrap();
                let buf = term.backend().buffer();
                (0..50).map(|y| (0..160).map(|x| buf[(x, y)].symbol()).collect::<String>()).collect::<Vec<_>>().join("\n")
            })
            .collect()
    }

    fn messages(ask: bool) -> Vec<ToClient> {
        vec![
            ToClient::Snapshot(Box::new(state(ask).snapshot())),
            ToClient::Packets(packets()),
            ToClient::Dns(dns()),
            ToClient::Log(log_entries()),
            ToClient::Usage(usage_update()),
        ]
    }

    /// The UI of `sockowl --socket` reads the demo's lines: they must read
    /// back to the same messages, and every tab must draw from them.
    #[test]
    fn demo_lines_read_back() {
        for ask in [false, true] {
            let lines: Vec<String> = messages(ask).iter().map(proto::line).collect();
            let size: usize = lines.iter().map(String::len).sum();
            println!("demo ask={ask}: {size} bytes, snapshot {} bytes", lines[0].len());
            let read: Vec<ToClient> = lines.iter().map(|l| serde_json::from_str(l).unwrap()).collect();
            let again: Vec<String> = read.iter().map(proto::line).collect();
            for (a, b) in lines.iter().zip(&again) {
                // Maps come in any order, and the question's age can grow
                // by a millisecond on the way: compare the sorted bytes.
                let mask = |s: &str| {
                    let mut b: Vec<u8> = s.split("\"since\":").map(|p| p.trim_start_matches(char::is_numeric)).collect::<String>().into_bytes();
                    b.sort_unstable();
                    b
                };
                assert!(mask(a) == mask(b), "a line changed on the way: {}", &a[..a.len().min(80)]);
            }
            let screens = screens(read);
            assert!(screens[0].contains("firefox"));
            let tab = |t: Tab| &screens[Tab::ALL.iter().position(|&x| x == t).unwrap()];
            let log = tab(Tab::Log);
            assert!(log.contains("34.107.243.93:443") && log.contains("telemetry.example"), "{log}");
            assert!(log.contains("closed") && log.contains("/usr/bin/bash"), "closed events and parents: {log}");
            let usage = tab(Tab::Usage);
            assert!(usage.contains("/usr/bin/steam") && usage.contains("traffic per day"), "{usage}");
        }
    }
}
