//! `fleet write` through a fake hub on this machine: the Noise handshake,
//! the hello and the write, and the signed answer of host `web1`. All
//! keys come from fixed seeds.

use super::*;
use sockowl_fleet::ack::{AckResultV1, AckV1, SignedReplyV1};
use sockowl_fleet::init;
use sockowl_fleet::manifest::Genesis;
use sockowl_fleet::keys::x25519_public;
use sockowl_fleet::sign::Context;
use sockowl_fleet::{Secret, SecretKey};
use sockowl_proto::event::ActorId;
use sockowl_proto::ledger::RevisionV1;
use sockowl_transport::{MemoryTimestampStore, Responder};

/// A key directory made by `fleet init`: controller `ctl`, a hub (Noise
/// seed 5) and host `web1` (host key seed 7).
fn fleet(d: &Path) -> (std::path::PathBuf, Genesis) {
    let hex = |b: &[u8]| sockowl_proto::cbor::hex(b);
    let host_key = SecretKey::new(KeyKind::Host, &Secret::from_bytes([7; 32])).unwrap().public().to_bytes();
    let members = format!(
        "[[member]]\nname = \"ctl\"\nkind = \"user\"\nrole = \"control\"\n\n[[member]]\nname = \"hub\"\nkind = \"hub\"\nnoise = \"{}\"\naddrs = [\"192.0.2.10\"]\n\n[[member]]\nname = \"web1\"\nkind = \"host\"\nnoise = \"{}\"\nhost_key = \"{}\"\n",
        hex(&x25519_public(&Secret::from_bytes([5; 32]))),
        hex(&x25519_public(&Secret::from_bytes([6; 32]))),
        hex(&host_key),
    );
    let dir = d.join("keys");
    let m = init::parse_members(&members).unwrap();
    let rec = init::RecoveryOut::File { path: d.join("recovery.key"), passphrase: b"recovery passphrase" };
    let out = init::init(&m, &dir, b"controller passphrase", rec, 1_798_329_600_000).unwrap();
    (dir, out.genesis)
}

/// The hub side: one session; every write gets an answer to another
/// write first (with a bad signature), then an `Applied` ack of web1.
/// Ends when the client closes, with the beacons it got.
fn fake_hub(l: std::net::TcpListener, genesis: Genesis) -> Vec<Vec<u8>> {
    let mut beacons = Vec::new();
    let (mut s, peer) = l.accept().unwrap();
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let mut buf = [0u8; 64 * 1024];
    let mut r = StreamReader::initiation(Instant::now());
    let (m1, mut spare) = loop {
        let n = s.read(&mut buf).unwrap_or(0);
        let (used, m) = r.feed(&buf[..n], Instant::now()).unwrap();
        if let Some(m) = m {
            break (m, buf[used..n].to_vec());
        }
    };
    let responder = Responder::new(StaticKey::new(Secret::from_bytes([5; 32])).unwrap());
    let mut store = MemoryTimestampStore::default();
    let inc = responder.read_initiation(&m1, peer.ip(), Instant::now(), Tai64N::now(), &store).unwrap();
    let (m2, session) = inc.accept(&mut store, Instant::now(), |_| true).unwrap();
    s.write_all(&frame::prefixed(&m2).unwrap()).unwrap();
    let mut ch = Channel::new(session, Settings::default(), Instant::now()).unwrap();
    let mut r = StreamReader::transport();
    let hk = SecretKey::new(KeyKind::Host, &Secret::from_bytes([7; 32])).unwrap();
    loop {
        for w in ch.poll_send(Instant::now()).unwrap() {
            if s.write_all(&w).is_err() {
                return beacons;
            }
        }
        match s.read(&mut buf) {
            Ok(0) => return beacons,
            Ok(n) => spare.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => return beacons,
        }
        loop {
            let (n, m) = r.feed(&spare, Instant::now()).unwrap();
            spare.drain(..n);
            let Some(m) = m else { break };
            let Some(u) = ch.receive(&m, Instant::now()).unwrap() else { continue };
            for e in net::read_update(&u).unwrap() {
                let w = match UiToHubV1::from_envelope(&e, UiToHubV1::VERSION) {
                    Ok(UiToHubV1::Write(w)) => w,
                    Ok(UiToHubV1::Beacon(b)) => {
                        beacons.push(b.0);
                        continue;
                    }
                    _ => continue,
                };
                let (by, write) = ack::write_ref(&w.0).unwrap();
                let a = AckV1 {
                    ctx: Context::Ack,
                    fleet: genesis.fingerprint(),
                    host: ActorId::new("web1").unwrap(),
                    by,
                    write,
                    controller: false,
                    result: AckResultV1::Applied,
                    rev: RevisionV1 { counter: 4, hash: sockowl_proto::Hash([4; 32]) },
                    head: genesis.fingerprint(),
                };
                let other = AckV1 { write: sockowl_proto::Hash([9; 32]), ..a.clone() };
                let signed = sockowl_fleet::sign::sign(&hk, a).unwrap();
                let other = sockowl_fleet::sign::sign(&hk, other).unwrap();
                let reply = |raw: &[u8], sig: Vec<u8>| {
                    let b = sockowl_proto::cbor::to_vec(&SignedReplyV1 { reply: sockowl_proto::cbor::Bytes(raw.to_vec()), sig: sockowl_proto::cbor::Bytes(sig) }).unwrap();
                    HubToUiV1::Ack { host: ActorId::new("web1").unwrap(), ack: sockowl_proto::cbor::Bytes(b) }.to_envelope(HubToUiV1::VERSION).unwrap()
                };
                let envs = [reply(other.raw(), vec![0; 64]), reply(signed.raw(), signed.sig().to_vec())];
                ch.queue(&net::write_update(&envs).unwrap()).unwrap();
            }
        }
    }
}

/// `fleet write` dials the hub, sends the hello and the write, and gives
/// back the host's answer to it, checked with web1's host key. An answer
/// to another write is skipped, even one that does not check.
#[test]
fn a_write_goes_to_the_hub_and_its_answer_comes_back() {
    let d = crate::fleet::tests::Dir::new("cli-send");
    let (dir, genesis) = fleet(&d.0);
    let file = d.0.join("w.signed");
    crate::fleet_cli::run_write("web1", None, false, Some(dir.clone()), (None, None), Some(&file), "\"ScanDevices\"").unwrap();
    let signed = std::fs::read(&file).unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let g = genesis.clone();
    let hub = std::thread::spawn(move || fake_hub(l, g));
    let hub_key = x25519_public(&Secret::from_bytes([5; 32]));
    // The first address does not answer; the second is the hub.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let chain = Chain::new(genesis.clone()).unwrap();
    let web1 = ActorId::new("web1").unwrap();
    let r = send_via(&dir, &chain, &[closed, addr], &hub_key, &web1, &signed).unwrap();
    let Reply::Ack(a) = r else { panic!("{r:?}") };
    assert_eq!((a.result, a.rev.counter, a.by.as_str()), (AckResultV1::Applied, 4, "ctl"));
    assert_eq!(a.write, ack::write_ref(&signed).unwrap().1);
    hub.join().unwrap();
}

/// The answer to the write must come from the host the write is for.
#[test]
fn an_answer_of_another_host_is_refused() {
    let d = crate::fleet::tests::Dir::new("cli-send-host");
    let (dir, genesis) = fleet(&d.0);
    let file = d.0.join("w.signed");
    crate::fleet_cli::run_write("web1", None, false, Some(dir.clone()), (None, None), Some(&file), "\"ScanDevices\"").unwrap();
    let signed = std::fs::read(&file).unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let g = genesis.clone();
    let hub = std::thread::spawn(move || fake_hub(l, g));
    let hub_key = x25519_public(&Secret::from_bytes([5; 32]));
    let chain = Chain::new(genesis.clone()).unwrap();
    let e = send_via(&dir, &chain, &[addr], &hub_key, &ActorId::new("hub").unwrap(), &signed).unwrap_err();
    assert!(e.to_string().starts_with("answer of hub:"), "{e}");
    hub.join().unwrap();
}

/// A head that is not the genesis needs the versions up to it.
#[test]
fn a_head_after_the_genesis_needs_the_chain() {
    let d = crate::fleet::tests::Dir::new("cli-send-head");
    let (_, genesis) = fleet(&d.0);
    let e = crate::fleet_cli::chain_at(&genesis, sockowl_proto::Hash([3; 32]), None).unwrap_err();
    assert!(e.to_string().contains("--chain"), "{e}");
    let e = crate::fleet_cli::chain_at(&genesis, sockowl_proto::Hash([3; 32]), Some(&d.0)).unwrap_err();
    assert!(e.to_string().contains("is not in the versions"), "{e}");
    assert_eq!(crate::fleet_cli::chain_at(&genesis, genesis.fingerprint(), None).unwrap().seq(), 0);
}

/// `fleet beacon`: the beacons go to the hub on one session; each is
/// signed by the controller for the head, and the counter grows and is
/// stored, also over two runs.
#[test]
fn beacons_go_to_the_hub_with_a_growing_counter() {
    let d = crate::fleet::tests::Dir::new("cli-beacon");
    let (dir, genesis) = fleet(&d.0);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let g = genesis.clone();
    let hub = std::thread::spawn(move || fake_hub(l, g));
    let hub_key = x25519_public(&Secret::from_bytes([5; 32]));
    let chain = Chain::new(genesis.clone()).unwrap();
    let rk = SecretKey::new(KeyKind::Request, &keyfile::read_plain(&dir.join(sockowl_fleet::keys::REQUEST_KEY), KeyKind::Request).unwrap()).unwrap();
    let mut n = 0;
    let next = || {
        n += 1;
        if n > 3 {
            anyhow::bail!("stop");
        }
        let counter = crate::fleet_cli::next_beacon_counter(&dir, 5).unwrap();
        let b = sockowl_fleet::statement::BeaconV1 { ctx: Context::Beacon, fleet: genesis.fingerprint(), by: ActorId::new("ctl").unwrap(), head: genesis.fingerprint(), time: 1, counter };
        Ok(sockowl_fleet::statement::sign_beacon(&rk, b).unwrap())
    };
    let e = beacons_via(&dir, &[addr], &hub_key, next, true, Duration::from_millis(50)).unwrap_err();
    assert_eq!(e.to_string(), "stop");
    let got = hub.join().unwrap();
    let counters: Vec<u64> = got.iter().map(|b| sockowl_fleet::statement::verify_beacon(chain.state(), None, b).unwrap().counter).collect();
    assert_eq!(counters, [5, 6, 7], "at least the clock, then growing");
    assert_eq!(crate::fleet_cli::next_beacon_counter(&dir, 0).unwrap(), 8, "stored");
}
