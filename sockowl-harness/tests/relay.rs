//! The relay (S17) against the minimal hub (S18): a session with the
//! hello and full snapshot, a restart of the local daemon, cuts of the
//! link shorter and longer than the keepalive time, a restart of the hub
//! (its store keeps the timestamps). The local daemon is `sockowl-demo
//! --head` (it answers `ReadVerifiedHead`); no write passes yet. Needs
//! root: run with `sockowl-harness/run.sh`.

use std::{
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt,
    path::Path,
    time::{Duration, Instant},
};

use serde_json::Value;
use sockowl_fleet::{
    KeyKind, Secret, SecretKey,
    host::{FLEET_PORT, PIN_FILE, SEED_FILE},
    keyfile,
    keys::{self, HUB_DISK_KEY, HUB_NOISE_KEY},
    manifest::{Genesis, HubAddr, Key32, MemberKind, MemberV1, Role},
};
use sockowl_harness::{Harness, NodeSpec, Role as Node, bin_dir};
use sockowl_proto::{
    event::ActorId,
    local::{Bytes, VerifiedHeadV1},
};

const HOST: Node = Node::Host(1);

/// A counter of the hub's status.
fn n(v: &Value, k: &str) -> u64 {
    v["Status"]["total"][k].as_u64().unwrap_or(0)
}

/// The hub's status once `ok` holds; panics with the last one after
/// `timeout`.
fn wait(h: &Harness, what: &str, timeout: Duration, ok: impl Fn(&Value) -> bool) -> Value {
    let t0 = Instant::now();
    loop {
        let v = h.reach(Node::Hub).unwrap_or(Value::Null);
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

fn member(name: &str, kind: MemberKind, role: Role, noise: [u8; 32]) -> MemberV1 {
    MemberV1 {
        name: ActorId::new(name).unwrap(),
        kind,
        role,
        capture: false,
        noise: Key32(noise),
        host_key: None,
        request_key: None,
        controller_key: None,
        data_key: None,
        binding: None,
        valid_until: None,
        aggregator: None,
        forwards: Vec::new(),
        addrs: Vec::new(),
    }
}

fn ed(kind: KeyKind) -> (SecretKey, Key32) {
    let k = SecretKey::new(kind, &Secret::random().unwrap()).unwrap();
    let p = Key32(k.public().to_bytes());
    (k, p)
}

fn x() -> Key32 {
    Key32(keys::x25519_public(&Secret::random().unwrap()))
}

/// The static genesis of the test: the hub, the host `h1` with the
/// relay's key, and a controller.
fn genesis(hub: [u8; 32], relay: [u8; 32], hub_addr: std::net::Ipv4Addr) -> Genesis {
    let (ctl_key, ctl_pub) = ed(KeyKind::Controller);
    let mut ctl = member("ctl", MemberKind::User, Role::Control, x().0);
    ctl.request_key = Some(ed(KeyKind::Request).1);
    ctl.controller_key = Some(ctl_pub);
    ctl.data_key = Some(x());
    let mut hubm = member("hub", MemberKind::Hub, Role::None, hub);
    hubm.addrs = vec![HubAddr(hub_addr.into())];
    let mut h1 = member("h1", MemberKind::Host, Role::None, relay);
    h1.host_key = Some(ed(KeyKind::Host).1);
    Genesis::sign(1, ed(KeyKind::Recovery).1, vec![ctl, hubm, h1], &ctl_key).unwrap()
}

#[test]
#[ignore = "needs root, sockowl-demo, sockowl-relay and sockowl-hub; run sockowl-harness/run.sh"]
fn relay_keeps_a_session_with_the_hub() {
    let hub_secret = Secret::random().unwrap();
    let relay_secret = Secret::random().unwrap();
    let hub_spec = NodeSpec {
        role: Node::Hub,
        bin: "sockowl-hub".into(),
        args: vec![
            "--config".into(),
            "{dir}".into(),
            "--state".into(),
            "{dir}".into(),
            "--ui-socket".into(),
            "{dir}/ui.sock".into(),
            "--admin-socket".into(),
            "{dir}/admin.sock".into(),
        ],
        socket: "admin.sock".into(),
        hello: r#"{"Status":{}}"#.into(),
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
    let g = genesis(
        keys::x25519_public(&hub_secret),
        keys::x25519_public(&relay_secret),
        h.addr(Node::Hub),
    );
    keyfile::write_plain(&hub_dir.join(HUB_NOISE_KEY), KeyKind::Noise, &hub_secret).unwrap();
    let disk = Secret::random().unwrap();
    keyfile::write_plain(&hub_dir.join(HUB_DISK_KEY), KeyKind::Disk, &disk).unwrap();
    std::fs::write(hub_dir.join(PIN_FILE), format!("{}\n", g.fingerprint())).unwrap();
    std::fs::write(hub_dir.join(SEED_FILE), g.to_file().unwrap()).unwrap();
    let relay_key = host_dir.join(keys::RELAY_NOISE_KEY);
    keyfile::write_plain(&relay_key, KeyKind::Noise, &relay_secret).unwrap();
    let state = host_dir.join("relay-state");
    private(&state);
    let head = VerifiedHeadV1 {
        fleet: g.fingerprint(),
        head: g.fingerprint(),
        rev: 0,
        hub_noise: Bytes(keys::x25519_public(&hub_secret).to_vec()),
        hub_addrs: vec![h.addr(Node::Hub).into()],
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
