//! Helpers of the harness tests with the relay and the hub.
#![allow(dead_code)]

use std::{
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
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

pub const HOST: Node = Node::Host(1);

/// A counter of the hub's status.
pub fn n(v: &Value, k: &str) -> u64 {
    v["Status"]["total"][k].as_u64().unwrap_or(0)
}

/// The hub's status once `ok` holds; panics with the last one after
/// `timeout`.
pub fn wait(h: &Harness, what: &str, timeout: Duration, ok: impl Fn(&Value) -> bool) -> Value {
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

pub fn hold(d: Duration) {
    std::thread::sleep(d);
}

pub fn member(name: &str, kind: MemberKind, role: Role, noise: [u8; 32]) -> MemberV1 {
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

pub fn ed(kind: KeyKind) -> (SecretKey, Key32) {
    let k = SecretKey::new(kind, &Secret::random().unwrap()).unwrap();
    let p = Key32(k.public().to_bytes());
    (k, p)
}

pub fn x() -> Key32 {
    Key32(keys::x25519_public(&Secret::random().unwrap()))
}

/// The static genesis of a test: the hub, a controller and the hosts
/// (name, Noise key).
pub fn genesis(hub: [u8; 32], hosts: &[(&str, [u8; 32])], hub_addr: std::net::Ipv4Addr) -> Genesis {
    let (ctl_key, ctl_pub) = ed(KeyKind::Controller);
    let mut ctl = member("ctl", MemberKind::User, Role::Control, x().0);
    ctl.request_key = Some(ed(KeyKind::Request).1);
    ctl.controller_key = Some(ctl_pub);
    ctl.data_key = Some(x());
    let mut hubm = member("hub", MemberKind::Hub, Role::None, hub);
    hubm.addrs = vec![HubAddr(hub_addr.into())];
    let mut members = vec![ctl, hubm];
    for (name, noise) in hosts {
        let mut h = member(name, MemberKind::Host, Role::None, *noise);
        h.host_key = Some(ed(KeyKind::Host).1);
        members.push(h);
    }
    Genesis::sign(1, ed(KeyKind::Recovery).1, members, &ctl_key).unwrap()
}

/// The hub and host 1 (`sockowl-demo --head`) with a static genesis of
/// the hub, `h1` (the relay's key), a controller and `extra` hosts; the
/// relay of host 1 runs.
pub struct Fleet {
    pub h: Harness,
    pub hub_dir: PathBuf,
    pub host_dir: PathBuf,
    pub g: Genesis,
    pub hub_public: [u8; 32],
}

pub fn start_fleet(extra: &[(&str, [u8; 32])]) -> Fleet {
    let relay_secret = Secret::random().unwrap();
    let mut hosts = vec![("h1", keys::x25519_public(&relay_secret))];
    hosts.extend_from_slice(extra);
    let hub_secret = Secret::random().unwrap();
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
    let g = genesis(keys::x25519_public(&hub_secret), &hosts, h.addr(Node::Hub));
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

    Fleet {
        h,
        hub_dir,
        host_dir,
        g,
        hub_public: keys::x25519_public(&hub_secret),
    }
}
