//! The relay (S17) against the minimal hub (S18): a session with the
//! hello and full snapshot, a restart of the local daemon, cuts of the
//! link shorter and longer than the keepalive time, a restart of the hub
//! (its store keeps the timestamps). The local daemon is `sockowl-demo
//! --head` (it answers `ReadVerifiedHead`); no write passes yet. Needs
//! root: run with `sockowl-harness/run.sh`.

mod common;

use std::time::Duration;

use common::{Fleet, HOST, hold, n, start_fleet, wait};
use sockowl_fleet::host::SEED_FILE;
use sockowl_harness::{Role as Node, bin_dir};

#[test]
#[ignore = "needs root, sockowl-demo, sockowl-relay and sockowl-hub; run sockowl-harness/run.sh"]
fn relay_keeps_a_session_with_the_hub() {
    let Fleet {
        mut h, hub_dir, g, ..
    } = start_fleet(&[]);

    // A session: the hello, then a full snapshot and deltas.
    let v = wait(&h, "session", Duration::from_secs(20), |v| {
        n(v, "hellos") == 1 && n(v, "full") >= 1 && n(v, "updates") >= 3
    });
    assert_eq!(n(&v, "sessions_total"), 1, "{v}");
    assert!(n(&v, "log_events") > 0, "the connection log goes too: {v}");

    // The local daemon restarts: no snapshots while it is down, then the
    // relay reads it again over the same hub session.
    h.kill(HOST).unwrap();
    hold(Duration::from_secs(3));
    let down = n(&h.reach(Node::Hub).unwrap(), "updates");
    hold(Duration::from_secs(3));
    let still = h.reach(Node::Hub).unwrap();
    assert!(
        n(&still, "updates") <= down + 1,
        "updates while the daemon is down: {still}"
    );
    h.start(HOST).unwrap();
    let v = wait(
        &h,
        "updates after the daemon restart",
        Duration::from_secs(20),
        |v| n(v, "updates") >= down + 3,
    );
    assert_eq!(n(&v, "sessions_total"), 1, "the hub session stays: {v}");

    // A cut shorter than the keepalive time keeps the session.
    h.cut(HOST).unwrap();
    hold(Duration::from_secs(4));
    h.restore(HOST).unwrap();
    let before = n(&h.reach(Node::Hub).unwrap(), "updates");
    let v = wait(
        &h,
        "updates after a short cut",
        Duration::from_secs(15),
        |v| n(v, "updates") >= before + 3,
    );
    assert_eq!(
        (n(&v, "sessions_total"), n(&v, "sessions_open")),
        (1, 1),
        "{v}"
    );

    // A cut longer than the keepalive time (10 s) ends the session on the
    // hub; the relay dials again after the link is back.
    h.cut(HOST).unwrap();
    wait(
        &h,
        "keepalive timeout on the hub",
        Duration::from_secs(20),
        |v| n(v, "sessions_open") == 0,
    );
    h.restore(HOST).unwrap();
    let v = wait(
        &h,
        "a new session after the cut",
        Duration::from_secs(90),
        |v| {
            n(v, "sessions_total") >= 2
                && n(v, "sessions_open") == 1
                && n(v, "hellos") >= 2
                && n(v, "full") >= 2
        },
    );
    let closed = v["Status"]["closed"].to_string();
    assert!(closed.contains("no message from the peer in time"), "{v}");

    // The hub restarts: a new session with the new process. Without the
    // seed file it reads the genesis from its store.
    std::fs::remove_file(hub_dir.join(SEED_FILE)).unwrap();
    h.restart(Node::Hub).unwrap();
    let v = wait(
        &h,
        "a session after the hub restart",
        Duration::from_secs(90),
        |v| n(v, "sessions_total") == 1 && n(v, "full") >= 1 && n(v, "updates") >= 2,
    );
    assert!(
        v["Status"]["problems"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "{v}"
    );

    // `sockowl fleet status` prints the hub's metrics.
    let out = std::process::Command::new(bin_dir().join("sockowl"))
        .args(["fleet", "status", "--socket"])
        .arg(hub_dir.join("admin.sock"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text} {:?}", out);
    assert!(
        text.contains(&format!("Fleet {}", g.fingerprint())),
        "{text}"
    );
    assert!(text.contains("  h1  host  1  "), "{text}");
    assert!(text.contains("Problems: 0"), "{text}");
}
