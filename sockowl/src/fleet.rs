//! `sockowld`'s part of the fleet (cargo feature `fleet`): the verified
//! manifest head, the fleet guard entries built from it, the addresses
//! the relay may reach, and the fleet requests of the local socket.
//!
//! `sockowld` opens no network socket for this. The relay (`sockowl-relay`)
//! talks to the hub and passes manifest data as bytes; `sockowl_fleet::host`
//! checks them (signature, rules, pinned fleet) before anything is stored
//! or used. See "Process layout" in docs/MULTIHOST.md.

use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc;

use sockowl_common::{DIR_OUT, IPPROTO_TCP};
use sockowl_fleet::host::{Delivered, FLEET_PORT, HostFleet, HostPaths};

use crate::{
    monitor::Monitor,
    probe::Kernel,
    proto::{Request, ToClient},
    rules::GuardEndpoint,
};

/// The systemd unit of the relay; its `IPAddressAllow` is set here.
pub(crate) const RELAY_UNIT: &str = "sockowl-relay.service";

/// Manifest deliveries carried out per round of the main loop. More wait
/// for the next round: root parses these bytes, so a busy relay cannot
/// keep the main loop from its tick. (From the S14 review: a fixed
/// number of updates per tick.)
pub(crate) const MAX_DELIVERIES_PER_ROUND: usize = 4;

/// Sets the addresses the relay unit may reach.
pub(crate) type RelayAllow = Box<dyn FnMut(&[IpAddr])>;

/// The fleet of this host as `sockowld` runs it.
pub(crate) struct DaemonFleet {
    host: HostFleet,
    /// Deliveries in this round.
    deliveries: usize,
    /// The addresses last given to `relay_allow`.
    allowed: Option<Vec<IpAddr>>,
    relay_allow: RelayAllow,
}

impl DaemonFleet {
    /// Reads the pin and the head. None without a pin file (no fleet: the
    /// host runs as before) and on a broken fleet config, which is a
    /// message: the firewall starts all the same.
    pub(crate) fn load(paths: HostPaths, relay_allow: RelayAllow) -> (Option<DaemonFleet>, Vec<String>) {
        match HostFleet::load(paths) {
            Ok(None) => (None, Vec::new()),
            Ok(Some((host, notes))) => (Some(DaemonFleet { host, deliveries: 0, allowed: None, relay_allow }), notes),
            Err(e) => (None, vec![format!("fleet off: {e}")]),
        }
    }

    /// The guard entries of the verified head: each hub address, port 7466,
    /// TCP, `DIR_OUT` only; on the hub machine also the local port 7466.
    fn guard(&self) -> (Vec<GuardEndpoint>, Vec<u16>) {
        let out = self.host.hub_addrs().into_iter().map(|ip| (SocketAddr::new(ip, FLEET_PORT), IPPROTO_TCP, DIR_OUT)).collect();
        (out, self.host.local_ports())
    }

    /// Puts the verified head in force: the guard entries, and the
    /// addresses of the relay unit when they changed (always the first
    /// time, so a restart of `sockowld` sets them again). Messages for the
    /// log and the UIs.
    pub(crate) fn apply<K: Kernel>(&mut self, mon: &mut Monitor<K>) -> Vec<String> {
        let mut msgs = Vec::new();
        let (out, ports) = self.guard();
        match mon.set_fleet_guard(&out, &ports) {
            Ok(m) => msgs.extend(m),
            Err(e) => msgs.push(format!("fleet guard entries not set: {e:#}")),
        }
        let addrs = self.host.hub_addrs();
        if !addrs.is_empty() && self.allowed.as_ref() != Some(&addrs) {
            (self.relay_allow)(&addrs);
            self.allowed = Some(addrs);
        }
        msgs
    }

    /// A new round of the main loop.
    pub(crate) fn round(&mut self) {
        self.deliveries = 0;
    }

    /// Answers a fleet request: the reply and whether the snapshot changed
    /// (new guard entries). None for any other request.
    pub(crate) fn request<K: Kernel>(&mut self, req: &Request, mon: &mut Monitor<K>) -> Option<(ToClient, bool)> {
        match req {
            Request::ReadVerifiedHead => Some((ToClient::Head(self.host.verified_head()), false)),
            Request::DeliverManifest(bytes) => {
                if self.deliveries >= MAX_DELIVERIES_PER_ROUND {
                    return Some((reply(req, "busy: too many manifests at once, send it again".into()), false));
                }
                self.deliveries += 1;
                let (msg, changed) = match self.host.deliver(bytes) {
                    Ok(Delivered::Unchanged) => ("manifest unchanged".to_string(), false),
                    Ok(Delivered::NewHead) => {
                        let mut msg = format!("manifest stored: fleet {}", self.host.pin());
                        for m in self.apply(mon) {
                            msg = format!("{msg}; {m}");
                        }
                        (msg, true)
                    }
                    Err(e) => (format!("manifest refused: {e}"), false),
                };
                eprintln!("sockowld: {msg}");
                Some((reply(req, msg), changed))
            }
            _ => None,
        }
    }
}

/// The reply to a delivery. It carries the request as every reply does.
fn reply(req: &Request, msg: String) -> ToClient {
    ToClient::Reply { req: req.clone(), msg }
}

/// The `busctl` arguments that set `IPAddressAllow` of `unit` to exactly
/// `addrs` as a runtime property, over the systemd D-Bus API
/// (`SetUnitProperties` with runtime true, the same as `systemctl
/// set-property --runtime`). The empty list first resets the list, the
/// second sets the new one; both in one call. No file is written, so no
/// `daemon-reload` and no relay restart is needed, and the property ends
/// at reboot.
pub(crate) fn allow_args(unit: &str, addrs: &[IpAddr]) -> Vec<String> {
    let mut a: Vec<String> = ["call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "SetUnitProperties", "sba(sv)", unit, "true", "2", "IPAddressAllow", "a(iayu)", "0", "IPAddressAllow", "a(iayu)"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    a.push(addrs.len().to_string());
    for ip in addrs {
        let (family, bytes, prefix) = match ip {
            IpAddr::V4(v4) => (libc::AF_INET, v4.octets().to_vec(), 32),
            IpAddr::V6(v6) => (libc::AF_INET6, v6.octets().to_vec(), 128),
        };
        a.push(family.to_string());
        a.push(bytes.len().to_string());
        a.extend(bytes.iter().map(|b| b.to_string()));
        a.push(prefix.to_string());
    }
    a
}

/// Sets `IPAddressAllow` of the relay unit with `busctl`, on its own
/// thread, so the main loop never waits for D-Bus. Only the newest list is
/// set when several wait. A failure (no relay unit, no D-Bus) is a log
/// line.
pub(crate) fn busctl_relay_allow() -> RelayAllow {
    let (tx, rx) = mpsc::channel::<Vec<IpAddr>>();
    let worker = std::thread::Builder::new().name("relay-allow".into()).spawn(move || {
        while let Ok(mut addrs) = rx.recv() {
            while let Ok(newer) = rx.try_recv() {
                addrs = newer;
            }
            let out = std::process::Command::new("busctl")
                .args(allow_args(RELAY_UNIT, &addrs))
                .stdin(std::process::Stdio::null())
                .output();
            match out {
                Ok(o) if o.status.success() => eprintln!("sockowld: {RELAY_UNIT} may reach {addrs:?}"),
                Ok(o) => eprintln!("sockowld: setting IPAddressAllow of {RELAY_UNIT} failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
                Err(e) => eprintln!("sockowld: setting IPAddressAllow of {RELAY_UNIT} failed: busctl: {e}"),
            }
        }
    });
    if let Err(e) = worker {
        eprintln!("sockowld: no thread for IPAddressAllow of {RELAY_UNIT}: {e}");
    }
    Box::new(move |addrs: &[IpAddr]| {
        let _ = tx.send(addrs.to_vec());
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sockowl_fleet::manifest::{Genesis, HubAddr, Key32, MemberKind, MemberV1, Role};
    use sockowl_fleet::{KeyKind, Secret, SecretKey};
    use sockowl_proto::event::ActorId;
    use std::{cell::RefCell, os::unix::fs::PermissionsExt, path::Path, rc::Rc};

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
            capture: false,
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

    /// A synthetic genesis from fixed seeds: a controller, a hub with
    /// `hubs` addresses, one host.
    pub(crate) fn genesis(hubs: &[&str]) -> Genesis {
        let mut ctl = member("ctl", MemberKind::User, Role::Control, x(1));
        ctl.request_key = Some(ed(KeyKind::Request, 2));
        ctl.controller_key = Some(ed(KeyKind::Controller, 3));
        ctl.data_key = Some(x(4));
        let mut hub = member("hub", MemberKind::Hub, Role::None, x(5));
        hub.addrs = hubs.iter().map(|a| HubAddr(a.parse().unwrap())).collect();
        let mut host = member("web1", MemberKind::Host, Role::None, x(6));
        host.host_key = Some(ed(KeyKind::Host, 7));
        let key = SecretKey::new(KeyKind::Controller, &Secret::from_bytes([3; 32])).unwrap();
        Genesis::sign(1_798_329_600_000, ed(KeyKind::Recovery, 8), vec![ctl, hub, host], &key).unwrap()
    }

    /// Fleet paths under `dir` with the pin of `g`.
    pub(crate) fn paths(dir: &Path, g: &Genesis) -> HostPaths {
        let p = HostPaths { config: dir.join("etc"), state: dir.join("state") };
        std::fs::create_dir_all(&p.config).unwrap();
        std::fs::set_permissions(&p.config, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(p.config.join(sockowl_fleet::host::PIN_FILE), format!("{}\n", g.fingerprint())).unwrap();
        p
    }

    /// A `RelayAllow` that records each call.
    pub(crate) fn recorder() -> (RelayAllow, Rc<RefCell<Vec<Vec<IpAddr>>>>) {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let c = calls.clone();
        (Box::new(move |a: &[IpAddr]| c.borrow_mut().push(a.to_vec())), calls)
    }

    #[test]
    fn allow_args_set_exactly_the_hub_addresses() {
        let addrs: Vec<IpAddr> = vec!["192.0.2.10".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let a = allow_args(RELAY_UNIT, &addrs);
        let head = "call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SetUnitProperties sba(sv) sockowl-relay.service true 2 IPAddressAllow a(iayu) 0 IPAddressAllow a(iayu) 2";
        let v4 = "2 4 192 0 2 10 32";
        let v6 = "10 16 32 1 13 184 0 0 0 0 0 0 0 0 0 0 0 1 128";
        assert_eq!(a.join(" "), format!("{head} {v4} {v6}"));
        assert!(allow_args(RELAY_UNIT, &[]).join(" ").ends_with("a(iayu) 0 IPAddressAllow a(iayu) 0"), "an empty list resets only");
    }

    /// A fresh directory, removed on drop.
    pub(crate) struct Dir(pub(crate) std::path::PathBuf);

    impl Dir {
        pub(crate) fn new(name: &str) -> Dir {
            let _fs = crate::test_fs_lock();
            let p = std::env::temp_dir().join(format!("sockowld-fleet-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            Dir(p)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn out(addrs: &[&str]) -> Vec<FleetGuard> {
        addrs.iter().map(|a| FleetGuard::Out(SocketAddr::new(a.parse().unwrap(), FLEET_PORT))).collect()
    }

    use sockowl_proto::local::FleetGuard;

    #[test]
    fn no_pin_starts_as_today() {
        let d = Dir::new("nopin");
        let g = genesis(&["192.0.2.10"]);
        let p = paths(&d.0, &g);
        std::fs::remove_file(p.config.join(sockowl_fleet::host::PIN_FILE)).unwrap();
        std::fs::write(p.config.join(sockowl_fleet::host::SEED_FILE), g.to_file().unwrap()).unwrap();
        let (allow, calls) = recorder();
        let (fleet, notes) = DaemonFleet::load(p.clone(), allow);
        assert!(fleet.is_none() && notes.is_empty(), "{notes:?}");
        assert!(calls.borrow().is_empty(), "no IPAddressAllow");
        assert!(!p.state.exists(), "no state directory");
        let (m, _) = crate::monitor::tests::monitor();
        assert!(m.snapshot().rules.fleet_guard.is_empty());
    }

    #[test]
    fn a_broken_pin_turns_the_fleet_off_with_a_message() {
        let d = Dir::new("badpin");
        let g = genesis(&["192.0.2.10"]);
        let p = paths(&d.0, &g);
        std::fs::write(p.config.join(sockowl_fleet::host::PIN_FILE), "nonsense").unwrap();
        let (allow, _) = recorder();
        let (fleet, notes) = DaemonFleet::load(p, allow);
        assert!(fleet.is_none());
        assert!(notes[0].starts_with("fleet off:"), "{notes:?}");
    }

    /// The seed is verified, stored and put in force: one outbound entry
    /// per hub address, and the relay may reach exactly those. A restart
    /// sets the property again.
    #[test]
    fn the_verified_head_makes_the_guard_entries_and_the_relay_addresses() {
        let d = Dir::new("seed");
        let hubs = ["192.0.2.10", "2001:db8::10", "198.51.100.1"];
        let g = genesis(&hubs);
        let p = paths(&d.0, &g);
        std::fs::write(p.config.join(sockowl_fleet::host::SEED_FILE), g.to_file().unwrap()).unwrap();
        for _restart in 0..2 {
            let (allow, calls) = recorder();
            let (fleet, notes) = DaemonFleet::load(p.clone(), allow);
            let mut fleet = fleet.unwrap();
            assert!(notes.is_empty(), "{notes:?}");
            let (mut m, _) = crate::monitor::tests::monitor();
            assert!(fleet.apply(&mut m).is_empty());
            assert_eq!(m.snapshot().rules.fleet_guard, out(&hubs));
            let want: Vec<IpAddr> = hubs.iter().map(|a| a.parse().unwrap()).collect();
            assert_eq!(*calls.borrow(), std::slice::from_ref(&want), "set at each start");
            fleet.apply(&mut m);
            assert_eq!(calls.borrow().len(), 1, "unchanged addresses are not set again");
            let Some((ToClient::Head(Some(h)), false)) = fleet.request(&Request::ReadVerifiedHead, &mut m) else { panic!() };
            assert_eq!((h.fleet, h.hub_addrs, h.port), (g.fingerprint(), want, FLEET_PORT));
        }
    }

    /// Design acceptance: a manifest with a bad signature is not stored and
    /// makes no guard entry; the real one does, once.
    #[test]
    fn a_bad_manifest_is_not_stored_and_makes_no_guard_entry() {
        let d = Dir::new("deliver");
        let g = genesis(&["192.0.2.10"]);
        let p = paths(&d.0, &g);
        let (allow, calls) = recorder();
        let (fleet, notes) = DaemonFleet::load(p.clone(), allow);
        let mut fleet = fleet.unwrap();
        assert_eq!(notes.len(), 1, "waiting for the relay: {notes:?}");
        let (mut m, _) = crate::monitor::tests::monitor();
        assert!(fleet.apply(&mut m).is_empty());
        assert!(m.snapshot().rules.fleet_guard.is_empty() && calls.borrow().is_empty());
        let file = g.to_file().unwrap();
        let mut bad = file.clone();
        *bad.last_mut().unwrap() ^= 0x40;
        let req = Request::DeliverManifest(bad);
        let Some((ToClient::Reply { req: r, msg }, false)) = fleet.request(&req, &mut m) else { panic!() };
        assert_eq!(r, req);
        assert!(msg.starts_with("manifest refused"), "{msg}");
        assert!(m.snapshot().rules.fleet_guard.is_empty(), "no guard entry");
        assert!(calls.borrow().is_empty(), "no relay address");
        assert!(!p.state.join(sockowl_fleet::host::HEAD_FILE).exists(), "not stored");
        let Some((ToClient::Head(None), _)) = fleet.request(&Request::ReadVerifiedHead, &mut m) else { panic!() };

        let good = Request::DeliverManifest(file);
        let Some((ToClient::Reply { msg, .. }, true)) = fleet.request(&good, &mut m) else { panic!() };
        assert!(msg.starts_with("manifest stored"), "{msg}");
        assert_eq!(m.snapshot().rules.fleet_guard, out(&["192.0.2.10"]));
        assert_eq!(calls.borrow().len(), 1);
        assert!(p.state.join(sockowl_fleet::host::HEAD_FILE).exists());
        let Some((ToClient::Reply { msg, .. }, false)) = fleet.request(&good, &mut m) else { panic!() };
        assert_eq!(msg, "manifest unchanged");
        assert!(fleet.request(&Request::SaveRules, &mut m).is_none(), "not a fleet request");
    }

    /// At most MAX_DELIVERIES_PER_ROUND manifests are checked per round.
    #[test]
    fn deliveries_per_round_are_limited() {
        let d = Dir::new("round");
        let g = genesis(&["192.0.2.10"]);
        let (allow, _) = recorder();
        let mut fleet = DaemonFleet::load(paths(&d.0, &g), allow).0.unwrap();
        let (mut m, _) = crate::monitor::tests::monitor();
        let junk = Request::DeliverManifest(vec![0; 8]);
        let msg = |f: &mut DaemonFleet, m: &mut Monitor<_>| match f.request(&junk, m) {
            Some((ToClient::Reply { msg, .. }, _)) => msg,
            _ => panic!(),
        };
        for _ in 0..MAX_DELIVERIES_PER_ROUND {
            assert!(msg(&mut fleet, &mut m).starts_with("manifest refused"));
        }
        assert!(msg(&mut fleet, &mut m).starts_with("busy"));
        fleet.round();
        assert!(msg(&mut fleet, &mut m).starts_with("manifest refused"));
    }
}
