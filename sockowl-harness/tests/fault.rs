//! Fault injection: netem drop, delay and reorder, a killed and restarted
//! daemon, a cut link. Needs root: run with `sockowl-harness/run.sh`.

use std::{path::Path, time::Instant};

use sockowl_harness::{Fault, Harness, NodeSpec, Role};

const ECHO: &str = env!("CARGO_BIN_EXE_udp-echo");

/// True if a UDP echo from `from` to the echo server on the hub comes back.
fn udp(h: &Harness, from: Role) -> bool {
    let to = format!("{}:7000", h.addr(Role::Hub));
    h.run_in(from, Path::new(ECHO), &["probe", &to]).unwrap()
}

#[test]
#[ignore = "needs root and sockowl-demo; run sockowl-harness/run.sh"]
fn faults() {
    let host = Role::Host(1);
    let mut h = Harness::new(vec![NodeSpec::demo(Role::Hub), NodeSpec::demo(host)]).unwrap();
    h.start_all().unwrap();
    let hub = h.addr(Role::Hub).to_string();
    h.spawn_in(
        Role::Hub,
        Path::new(ECHO),
        &["serve", &format!("{hub}:7000")],
    )
    .unwrap();
    assert!(udp(&h, host), "no echo before any fault");

    // The hub drops every packet it sends: the echo never comes back.
    h.fault(Role::Hub, Fault::Drop(100)).unwrap();
    assert!(!udp(&h, host), "echo despite 100% loss");
    h.clear(Role::Hub).unwrap();
    assert!(udp(&h, host), "no echo after the loss is cleared");

    h.fault(Role::Hub, Fault::Delay { ms: 300 }).unwrap();
    let t0 = Instant::now();
    assert!(udp(&h, host), "no echo with 300 ms delay");
    assert!(
        t0.elapsed().as_millis() >= 300,
        "echo faster than the delay"
    );
    h.fault(
        Role::Hub,
        Fault::Reorder {
            percent: 50,
            delay_ms: 20,
        },
    )
    .unwrap();
    assert!(udp(&h, host), "no echo with reorder");
    h.clear(Role::Hub).unwrap();

    // A killed daemon is not reachable; a restarted one is.
    h.kill(host).unwrap();
    assert!(h.reach(host).is_err(), "reached a killed daemon");
    h.start(host).unwrap();
    h.reach(host).unwrap();

    // A cut link stops IP traffic; the local socket still answers.
    h.cut(host).unwrap();
    assert!(!udp(&h, host), "echo over a cut link");
    h.reach(host).unwrap();
    h.restore(host).unwrap();
    assert!(udp(&h, host), "no echo after the link is restored");
    h.restart(host).unwrap();
    h.reach(host).unwrap();
}
