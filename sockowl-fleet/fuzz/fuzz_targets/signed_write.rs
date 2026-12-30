//! The signed write reader that `sockowld` (root) runs on bytes from the
//! relay, and the hub on bytes from a UI: the signed write, its map, the
//! signer, the signatures and the checks of the host and of the hub; and
//! the signed answer of a host (ack or conflict, S24) that the hub reads
//! from a relay; the state statements (from a relay) and head beacons
//! (from a UI, and from the relay into `sockowld`) of S25. The map
//! decoders are also run alone, because a random signature never checks.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use sockowl_fleet::ack::{self, AckV1, ConflictV1, SignedReplyV1};
use sockowl_fleet::chain::Chain;
use sockowl_fleet::manifest::{Genesis, HubAddr, Key32, MemberKind, MemberV1, Role};
use sockowl_fleet::statement::{self, BeaconV1, SignedStatementV1, StateV1};
use sockowl_fleet::write::{self, HostCheck, Nonces, SignedWriteV1, WriteV1};
use sockowl_fleet::{KeyKind, Secret, SecretKey};
use sockowl_proto::cbor;
use sockowl_proto::event::ActorId;

fn ed(kind: KeyKind, seed: u8) -> Key32 {
    Key32(SecretKey::new(kind, &Secret::from_bytes([seed; 32])).unwrap().public().to_bytes())
}

fn x(seed: u8) -> Key32 {
    Key32(sockowl_fleet::keys::x25519_public(&Secret::from_bytes([seed; 32])))
}

fn member(name: &str, kind: MemberKind, role: Role, noise: Key32) -> MemberV1 {
    MemberV1 {
        name: ActorId::new(name).unwrap(),
        kind,
        role,
        capture: true,
        noise,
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

/// A fixed chain: a controller `ctl`, a hub and the host `web1`.
fn chain() -> &'static Chain {
    static C: OnceLock<Chain> = OnceLock::new();
    C.get_or_init(|| {
        let mut ctl = member("ctl", MemberKind::User, Role::Control, x(1));
        ctl.request_key = Some(ed(KeyKind::Request, 2));
        ctl.controller_key = Some(ed(KeyKind::Controller, 3));
        ctl.data_key = Some(x(4));
        let mut hub = member("hub", MemberKind::Hub, Role::None, x(5));
        hub.capture = false;
        hub.addrs = vec![HubAddr("192.0.2.10".parse().unwrap())];
        let mut host = member("web1", MemberKind::Host, Role::None, x(6));
        host.capture = false;
        host.host_key = Some(ed(KeyKind::Host, 7));
        let key = SecretKey::new(KeyKind::Controller, &Secret::from_bytes([3; 32])).unwrap();
        let g = Genesis::sign(1_798_329_600_000, ed(KeyKind::Recovery, 8), vec![ctl, hub, host], &key).unwrap();
        Chain::new(g).unwrap()
    })
}

fn yes(_: u64) -> bool {
    true
}

fuzz_target!(|data: &[u8]| {
    let _ = cbor::from_slice::<WriteV1>(data);
    let _ = cbor::from_slice::<SignedWriteV1>(data);
    let c = chain();
    let host = ActorId::new("web1").unwrap();
    let hc = HostCheck { chain: c, host: &host, floor_ms: 0, now_ms: 1_798_329_700_000, max_ahead_ms: 60_000, beacon: &yes };
    let _ = write::check(&hc, &mut Nonces::default(), data);
    let _ = write::check_at_hub(c.state(), &ActorId::new("ctl").unwrap(), data);
    let _ = cbor::from_slice::<AckV1>(data);
    let _ = cbor::from_slice::<ConflictV1>(data);
    let _ = cbor::from_slice::<SignedReplyV1>(data);
    let _ = ack::write_ref(data);
    let _ = ack::has_controller_sig(data);
    let _ = ack::reply_ref(data);
    let _ = ack::verify_reply(c.state(), Some(&host), data);
    let _ = cbor::from_slice::<StateV1>(data);
    let _ = cbor::from_slice::<BeaconV1>(data);
    let _ = cbor::from_slice::<SignedStatementV1>(data);
    let _ = statement::verify_state(c.state(), Some(&host), data);
    let _ = statement::verify_beacon(c.state(), None, data);
});
