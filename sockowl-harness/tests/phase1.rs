//! Phase 1 acceptance (S19) in the harness: a replayed message 1 is
//! refused, also after a hub restart (the hub's store keeps the
//! timestamps), and the relay's budgets (memory and CPU) with the demo
//! daemon. The criteria that need the kernel part of the real `sockowld`
//! (no listening socket, the fleet guard entries with a deny-all rule and
//! ask mode, the inbound SYN from the hub port, the keepalive with the
//! `CONNS` entry dropped) are in the manual acceptance of S19 in
//! docs/MULTIHOST-IMPLEMENTATION.md. Needs root: run with
//! `sockowl-harness/run.sh`.

mod common;

use std::time::{Duration, Instant};

use common::{Fleet, HOST, hold, n, start_fleet, wait};
use sockowl_fleet::{KeyKind, Secret, keyfile, keys};
use sockowl_harness::{Role as Node, bin_dir};

/// CPU time (user and system, in clock ticks of 10 ms) and the peak and
/// current resident memory (KiB) of the process named `comm`.
fn usage(comm: &str) -> (u64, u64, u64) {
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let p = e.path();
        if std::fs::read_to_string(p.join("comm")).is_ok_and(|c| c.trim() == comm) {
            let stat = std::fs::read_to_string(p.join("stat")).unwrap();
            // The fields after the command name in parentheses.
            let f: Vec<&str> = stat[stat.rfind(')').unwrap() + 2..].split(' ').collect();
            let ticks = f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap();
            let status = std::fs::read_to_string(p.join("status")).unwrap();
            let kib = |k: &str| {
                status
                    .lines()
                    .find_map(|l| l.strip_prefix(k))
                    .and_then(|v| v.split_whitespace().next()?.parse().ok())
                    .unwrap()
            };
            return (ticks, kib("VmHWM:"), kib("VmRSS:"));
        }
    }
    panic!("no process {comm}");
}

fn member_bytes(v: &serde_json::Value, name: &str) -> u64 {
    v["Status"]["members"]
        .as_array()
        .and_then(|m| m.iter().find(|m| m["name"] == name))
        .and_then(|m| m["bytes"].as_u64())
        .unwrap_or(0)
}

#[test]
#[ignore = "needs root, sockowl-demo, sockowl-relay, sockowl-hub and noise-probe; run sockowl-harness/run.sh"]
fn phase1_replay_and_budgets() {
    let probe_secret = Secret::random().unwrap();
    let Fleet {
        mut h,
        host_dir,
        hub_public,
        ..
    } = start_fleet(&[("h2", keys::x25519_public(&probe_secret))]);
    let probe_key = host_dir.join("probe-noise.key");
    keyfile::write_plain(&probe_key, KeyKind::Noise, &probe_secret).unwrap();
    wait(&h, "session", Duration::from_secs(20), |v| {
        n(v, "hellos") == 1 && n(v, "full") >= 1
    });

    // Budgets of the relay: 1 % of one core and 30 MB. The demo daemon
    // makes up a busy host, so its bytes per second are more than an idle
    // host sends.
    let window = Duration::from_secs(30);
    let (t0, b0) = (
        usage("sockowl-relay").0,
        member_bytes(&h.reach(Node::Hub).unwrap(), "h1"),
    );
    let start = Instant::now();
    hold(window);
    let (t1, peak_kib, rss_kib) = usage("sockowl-relay");
    let b1 = member_bytes(&h.reach(Node::Hub).unwrap(), "h1");
    let secs = start.elapsed().as_secs_f64();
    let cpu = (t1 - t0) as f64 / 100.0 / secs * 100.0;
    let rate = (b1 - b0) as f64 / secs;
    eprintln!(
        "phase1: relay CPU {cpu:.2} % of one core, memory peak {peak_kib} KiB, now {rss_kib} KiB; demo host sends {rate:.0} B/s"
    );
    assert!(cpu <= 1.0, "relay CPU {cpu:.2} %");
    assert!(peak_kib <= 30 * 1000, "relay memory {peak_kib} KiB");

    // A replayed message 1 is refused, before and after a hub restart.
    let probe = bin_dir().join("noise-probe");
    let msg = host_dir.join("msg1");
    let addr = format!("{}:{}", h.addr(Node::Hub), sockowl_fleet::host::FLEET_PORT);
    let hub_hex: String = hub_public.iter().map(|b| format!("{b:02x}")).collect();
    let (key, msg_s) = (probe_key.to_str().unwrap(), msg.to_str().unwrap());
    assert!(
        h.run_in(HOST, &probe, &["send", key, &hub_hex, &addr, msg_s])
            .unwrap(),
        "a fresh message 1 gets message 2"
    );
    let refused = |v: &serde_json::Value| -> u64 {
        v["Status"]["total"]["refused"].as_object().map_or(0, |m| {
            m.values().filter_map(serde_json::Value::as_u64).sum()
        })
    };
    let before = refused(&h.reach(Node::Hub).unwrap());
    assert!(
        h.run_in(HOST, &probe, &["replay", msg_s, &addr]).unwrap(),
        "the replay gets no message 2"
    );
    let v = h.reach(Node::Hub).unwrap();
    assert!(
        refused(&v) > before,
        "the hub counts the refused replay: {v}"
    );

    h.restart(Node::Hub).unwrap();
    wait(
        &h,
        "the relay after the hub restart",
        Duration::from_secs(90),
        |v| n(v, "sessions_open") == 1 && n(v, "full") >= 1,
    );
    assert!(
        h.run_in(HOST, &probe, &["replay", msg_s, &addr]).unwrap(),
        "the replay after the restart gets no message 2"
    );
    let v = h.reach(Node::Hub).unwrap();
    assert!(refused(&v) >= 1, "the restarted hub refused it: {v}");
    assert!(
        h.run_in(HOST, &probe, &["send", key, &hub_hex, &addr, msg_s])
            .unwrap(),
        "a new message 1 still gets in"
    );
}
