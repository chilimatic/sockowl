//! The relay (S17) against a stub hub: a session with the hello and full
//! snapshot, a restart of the local daemon, cuts of the link shorter and
//! longer than the keepalive time, a restart of the hub. The local daemon
//! is `sockowl-demo --head` (it answers `ReadVerifiedHead`); no write
//! passes yet. Needs root: run with `sockowl-harness/run.sh`.

use std::{
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt,
    path::Path,
    time::{Duration, Instant},
};

use serde_json::Value;
use sockowl_fleet::{KeyKind, Secret, host::FLEET_PORT, keyfile, keys};
use sockowl_harness::{Harness, NodeSpec, Role, bin_dir};
use sockowl_proto::{
    Hash,
    local::{Bytes, VerifiedHeadV1},
};

const STUB: &str = env!("CARGO_BIN_EXE_stub-hub");
const HOST: Role = Role::Host(1);

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn n(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or(0)
}

/// The stub hub's counters once `ok` holds; panics with the last ones
/// after `timeout`.
fn wait(h: &Harness, what: &str, timeout: Duration, ok: impl Fn(&Value) -> bool) -> Value {
    let t0 = Instant::now();
    loop {
        let v = h.reach(Role::Hub).unwrap_or(Value::Null);
        if ok(&v) {
            return v;
        }
        assert!(t0.elapsed() < timeout, "{what}: not after {timeout:?}: {v}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn hold(d: Duration) {
    std::thread::sleep(d);
}

#[test]
#[ignore = "needs root, sockowl-demo and sockowl-relay; run sockowl-harness/run.sh"]
fn relay_keeps_a_session_with_the_hub() {
    let hub_secret = Secret::random().unwrap();
    let relay_secret = Secret::random().unwrap();
    let hub_spec = NodeSpec {
        role: Role::Hub,
        bin: STUB.into(),
        args: vec![
            "{dir}/hub-noise.key".into(),
            hex(&keys::x25519_public(&relay_secret)),
            "{dir}".into(),
            "{addr}".into(),
        ],
        socket: "hub.sock".into(),
        hello: "status".into(),
        env: Vec::new(),
    };
    let mut host_spec = NodeSpec::demo(HOST);
    host_spec.args = vec!["--head".into(), "{dir}/head.json".into(), "{dir}".into()];
    let mut h = Harness::new(vec![hub_spec, host_spec]).unwrap();

    // The files of both nodes, before they start.
    let (hub_dir, host_dir) = (h.dir().join("hub"), h.dir().join("h1"));
    let private = |d: &Path| {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(d)
            .unwrap()
    };
    private(&hub_dir);
    private(&host_dir);
    keyfile::write_plain(&hub_dir.join("hub-noise.key"), KeyKind::Noise, &hub_secret).unwrap();
    let relay_key = host_dir.join(keys::RELAY_NOISE_KEY);
    keyfile::write_plain(&relay_key, KeyKind::Noise, &relay_secret).unwrap();
    let state = host_dir.join("relay-state");
    private(&state);
    let head = VerifiedHeadV1 {
        fleet: Hash([1; 32]),
        head: Hash([1; 32]),
        rev: 0,
        hub_noise: Bytes(keys::x25519_public(&hub_secret).to_vec()),
        hub_addrs: vec![h.addr(Role::Hub).into()],
        port: FLEET_PORT,
    };
    std::fs::write(
        host_dir.join("head.json"),
        serde_json::to_string(&head).unwrap(),
    )
    .unwrap();

    h.start_all().unwrap();
    let relay = bin_dir().join("sockowl-relay");
    let socket = h.socket(HOST);
    h.spawn_in(
        HOST,
        &relay,
        &[
            "--socket",
            socket.to_str().unwrap(),
            "--key",
            relay_key.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
        ],
    )
    .unwrap();

    // A session: the hello, then a full snapshot and deltas.
    let v = wait(&h, "session", Duration::from_secs(20), |v| {
        n(v, "hellos") == 1 && n(v, "full") >= 1 && n(v, "updates") >= 3
    });
    assert_eq!(n(&v, "sessions"), 1, "{v}");
    assert!(n(&v, "logs") > 0, "the connection log goes too: {v}");

    // The local daemon restarts: no snapshots while it is down, then the
    // relay reads it again over the same hub session.
    h.kill(HOST).unwrap();
    hold(Duration::from_secs(3));
    let down = n(&h.reach(Role::Hub).unwrap(), "updates");
    hold(Duration::from_secs(3));
    let still = h.reach(Role::Hub).unwrap();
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
    assert_eq!(n(&v, "sessions"), 1, "the hub session stays: {v}");

    // A cut shorter than the keepalive time keeps the session.
    h.cut(HOST).unwrap();
    hold(Duration::from_secs(4));
    h.restore(HOST).unwrap();
    let before = n(&h.reach(Role::Hub).unwrap(), "updates");
    let v = wait(
        &h,
        "updates after a short cut",
        Duration::from_secs(15),
        |v| n(v, "updates") >= before + 3,
    );
    assert_eq!((n(&v, "sessions"), n(&v, "open")), (1, 1), "{v}");

    // A cut longer than the keepalive time (10 s) ends the session on the
    // hub; the relay dials again after the link is back.
    h.cut(HOST).unwrap();
    wait(
        &h,
        "keepalive timeout on the hub",
        Duration::from_secs(20),
        |v| n(v, "open") == 0,
    );
    h.restore(HOST).unwrap();
    let v = wait(
        &h,
        "a new session after the cut",
        Duration::from_secs(90),
        |v| n(v, "sessions") >= 2 && n(v, "open") == 1 && n(v, "hellos") >= 2 && n(v, "full") >= 2,
    );
    let closed = v["closed"].to_string();
    assert!(closed.contains("no message from the peer in time"), "{v}");

    // The hub restarts: a new session with the new process.
    h.restart(Role::Hub).unwrap();
    let v = wait(
        &h,
        "a session after the hub restart",
        Duration::from_secs(90),
        |v| n(v, "sessions") == 1 && n(v, "full") >= 1 && n(v, "updates") >= 2,
    );
    assert!(v["problems"].as_array().is_some_and(Vec::is_empty), "{v}");
}
