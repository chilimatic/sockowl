//! The chain decoder that `sockowld` (root) and the hub run on bytes from
//! the relay or the store: a segment, its version events, the version
//! body, the signed change, its diff items and the checks against a fixed
//! genesis.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use sockowl_fleet::chain::{Chain, SegmentV1};
use sockowl_fleet::keys::x25519_public;
use sockowl_fleet::manifest::{Genesis, HubAddr, Key32, MemberKind, MemberV1, Role};
use sockowl_fleet::{KeyKind, Secret, SecretKey};
use sockowl_proto::event::ActorId;

fn member(name: &str, kind: MemberKind, role: Role, seed: u8) -> MemberV1 {
    MemberV1 {
        name: ActorId::new(name).unwrap(),
        kind,
        role,
        capture: false,
        noise: Key32(x25519_public(&Secret::from_bytes([seed; 32]))),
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

fn ed(kind: KeyKind, seed: u8) -> Key32 {
    let k = SecretKey::new(kind, &Secret::from_bytes([seed; 32])).unwrap();
    Key32(k.public().to_bytes())
}

/// The genesis of the golden chain in `testdata/sockowl/manifest/chain`.
fn chain() -> &'static Chain {
    static C: OnceLock<Chain> = OnceLock::new();
    C.get_or_init(|| {
        let mut ctl = member("laptop-j", MemberKind::User, Role::Control, 0x01);
        ctl.capture = true;
        ctl.request_key = Some(ed(KeyKind::Request, 0x02));
        ctl.controller_key = Some(ed(KeyKind::Controller, 0x03));
        ctl.data_key = Some(Key32(x25519_public(&Secret::from_bytes([0x04; 32]))));
        let mut hub = member("hub", MemberKind::Hub, Role::None, 0x05);
        hub.addrs = vec![
            HubAddr("192.0.2.10".parse().unwrap()),
            HubAddr("2001:db8::10".parse().unwrap()),
        ];
        let mut web1 = member("web1", MemberKind::Host, Role::None, 0x06);
        web1.host_key = Some(ed(KeyKind::Host, 0x07));
        let mut db1 = member("db1", MemberKind::Host, Role::None, 0x08);
        db1.host_key = Some(ed(KeyKind::Host, 0x09));
        let key = SecretKey::new(KeyKind::Controller, &Secret::from_bytes([0x03; 32])).unwrap();
        let g = Genesis::sign(
            1_798_329_600_000,
            ed(KeyKind::Recovery, 0x0a),
            vec![web1, ctl, hub, db1],
            &key,
        )
        .unwrap();
        Chain::new(g).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(evs) = SegmentV1::decode(data) {
        let mut c = chain().clone();
        for e in &evs {
            if c.apply(e).is_err() {
                break;
            }
        }
    }
});
