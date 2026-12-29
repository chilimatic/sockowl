//! The Devices tab against sample device lists. The expected cells and
//! requests are what `draw_devices` and `sockowl/src/client.rs` give for
//! the same data; `device_state_matches_the_daemon` in `sockowl` checks
//! the daemon side.

use super::*;
use crate::procs::Table;

const NOW: u64 = 1_767_000_000;

fn dev(last: u8, iface: &str, name: &str) -> Device {
    Device {
        mac: [0xe8, 0x1b, 0x69, 0x50, 0xb4, last],
        ip: Ipv4Addr::new(192, 168, 1, last),
        iface: iface.into(),
        vendor: "Sagemcom".into(),
        name: name.into(),
        first_seen: 1_764_000_000,
        last_seen: NOW,
        this_host: false,
        gateway: false,
        ipv6: Vec::new(),
        open_ports: Vec::new(),
        ports_checked: 0,
        other_ips: Vec::new(),
    }
}

#[test]
fn cells_as_the_terminal_ui() {
    let mut router = dev(1, "enp5s0", "router-box");
    router.gateway = true;
    router.ipv6 = vec!["2a02::1".parse().unwrap()];
    router.open_ports = vec![80, 443];
    router.ports_checked = NOW;
    let mut old = dev(50, "enp5s0", "");
    old.last_seen = NOW - 7200;
    let mut v6only = dev(60, "wlan0", "");
    v6only.ip = Ipv4Addr::UNSPECIFIED;
    v6only.ipv6 = vec!["fe80::6".parse().unwrap()];
    v6only.ports_checked = NOW - 120;
    let mut me = dev(70, "enp5s0", "laptop");
    me.this_host = true;
    me.gateway = true;
    let r = rows(&[router, old, v6only, me], "", NOW);
    let c: Vec<Cells> = r.iter().map(|r| r.cells()).collect();
    assert_eq!(
        c[0],
        Cells {
            ip: "192.168.1.1".into(),
            mac: "e8:1b:69:50:b4:01".into(),
            role: "router".into(),
            iface: "enp5s0".into(),
            seen: "now".into(),
            first: "2025-11-24".into(),
            ports: "80 443".into(),
            vendor: "Sagemcom".into(),
            name: "router-box".into(),
            offline: false,
        }
    );
    assert!(c[1].offline && c[1].seen == "2h" && c[1].ports.is_empty());
    assert_eq!((c[2].ip.as_str(), c[2].ports.as_str()), ("fe80::6", "none"));
    assert_eq!(c[3].role, "this host, router");
    assert_eq!(c[3].name, "laptop", "the role is never part of the name");
    assert_eq!(ago(NOW - 59, NOW), "now");
    assert_eq!(ago(NOW - 3 * 86_400, NOW), "3d");
    assert_eq!(ago(NOW + 5, NOW), "now");
}

#[test]
fn filter_as_the_terminal_ui() {
    let mut a = dev(1, "enp5s0", "Router-Box");
    a.ipv6 = vec!["2a02::1".parse().unwrap()];
    let mut b = dev(2, "wlan0", "phone");
    b.open_ports = vec![62078];
    b.ports_checked = NOW;
    let all = [a, b];
    let macs = |f: &str| -> Vec<u8> { rows(&all, f, NOW).iter().map(|r| r.mac[5]).collect() };
    assert_eq!(macs(""), [1, 2]);
    assert_eq!(macs("ROUTER"), [1], "case-insensitive name");
    assert_eq!(macs("wlan"), [2], "interface");
    assert_eq!(macs("b4:02"), [2], "MAC text");
    assert_eq!(macs("2a02::"), [1], "IPv6");
    assert_eq!(macs("62078"), [2], "open port");
    assert_eq!(macs("sagemcom"), [1, 2], "maker");
    assert_eq!(macs("192.168.1.2"), [2]);
    assert!(macs("nothing").is_empty());
}

#[test]
fn text_from_the_network_goes_through_display() {
    let mut d = dev(1, "enp\u{200b}5s0", "tv\u{202e}gnp.exe\nfake");
    d.vendor = "Ma\u{7}ker".into();
    let r = &rows(&[d.clone()], "", NOW)[0];
    let c = r.cells();
    for (cell, raw) in [
        (&c.name, &d.name),
        (&c.iface, &d.iface),
        (&c.vendor, &d.vendor),
    ] {
        assert_eq!(*cell, raw.display());
        assert!(
            !cell.contains('\u{202e}') && !cell.contains('\n') && !cell.contains('\u{7}'),
            "{cell:?}"
        );
    }
    let detail = r.detail(NOW);
    assert!(detail.contains(&d.name.display()), "{detail}");
    assert!(
        !detail.contains('\u{202e}') && !detail.contains('\u{200b}'),
        "{detail}"
    );
}

#[test]
fn requests_carry_the_mac_of_the_selected_row() {
    let all = [
        dev(1, "enp5s0", "a"),
        dev(2, "enp5s0", "b"),
        dev(3, "wlan0", "c"),
    ];
    let r = rows(&all, "", NOW);
    for row in &r {
        assert_eq!(row.wake(&all), Ok(Request::WakeDevice(row.mac)));
        assert_eq!(row.check_ports(&all), Ok(Request::CheckPorts(row.mac)));
        assert_eq!(row.wake_button(), format!("Wake {}", mac_text(&row.mac)));
        let detail = row.detail(NOW);
        assert!(
            detail.contains(&format!(
                "Wake acts on: a Wake-on-LAN packet for {} to the broadcast address of {}",
                mac_text(&row.mac),
                row.iface
            )),
            "{detail}"
        );
        assert!(
            detail.contains(&format!("Check ports acts on: 26 TCP ports of {}", row.ip)),
            "{detail}"
        );
    }
    // A filter changes neither the row nor its request.
    let f = rows(&all, "wlan", NOW);
    assert_eq!(f[0].id(), r[2].id());
    assert_eq!(f[0].wake(&all), Ok(Request::WakeDevice(all[2].mac)));
    assert_eq!(scan(), Request::ScanDevices);
}

#[test]
fn a_device_without_ipv4_wakes_but_has_no_port_check() {
    let mut d = dev(9, "enp5s0", "");
    d.ip = Ipv4Addr::UNSPECIFIED;
    d.ipv6 = vec!["2a02::9".parse().unwrap()];
    let all = [d];
    let r = &rows(&all, "", NOW)[0];
    assert_eq!(r.wake(&all), Ok(Request::WakeDevice(all[0].mac)));
    assert!(r.ports_state().is_err());
    let e = r.check_ports(&all).unwrap_err();
    assert!(
        e.contains("no IPv4 address") && e.ends_with("nothing sent"),
        "{e}"
    );
    assert!(
        r.detail(NOW)
            .contains("Check ports: off: the device has no IPv4 address")
    );
}

#[test]
fn the_click_checks_the_newest_snapshot() {
    let shown = [dev(1, "enp5s0", "a"), dev(2, "enp5s0", "b")];
    let r = rows(&shown, "", NOW);
    let refused = |row: &Row, newest: &[Device], why: &str| {
        for e in [
            row.wake(newest).unwrap_err(),
            row.check_ports(newest).unwrap_err(),
        ] {
            assert!(e.contains(why) && e.ends_with("nothing sent"), "{e}");
        }
    };
    // Gone.
    refused(&r[1], &shown[..1], "gone");
    // A new address or another interface since it was shown.
    let mut moved = shown.clone();
    moved[1].ip = Ipv4Addr::new(192, 168, 1, 99);
    refused(&r[1], &moved, "changed since it was shown");
    let mut moved = shown.clone();
    moved[1].iface = "wlan0".into();
    refused(&r[1], &moved, "changed since it was shown");
    // The same interface name with other bytes.
    let mut moved = shown.clone();
    moved[1].iface = RawStr::from_bytes(b"enp5s0\xff".to_vec());
    refused(&r[1], &moved, "changed since it was shown");
    // Listed twice now.
    let mut twice = shown.to_vec();
    twice.push(shown[1].clone());
    refused(&r[1], &twice, "listed twice");
    // A name or time change is no change of the target.
    let mut renamed = shown.clone();
    renamed[1].name = "other".into();
    renamed[1].last_seen = NOW + 30;
    assert_eq!(r[1].wake(&renamed), Ok(Request::WakeDevice(shown[1].mac)));
}

#[test]
fn rows_with_one_mac_keep_their_own_selection_and_send_nothing() {
    let mut b = dev(1, "wlan0", "twin");
    b.ip = Ipv4Addr::new(10, 0, 0, 5);
    let all = [dev(1, "enp5s0", "first"), dev(7, "enp5s0", "other"), b];
    let r = rows(&all, "", NOW);
    assert_eq!(
        r.iter().map(|r| r.id()).collect::<Vec<_>>(),
        [
            (all[0].mac, all[0].ip, all[0].iface.clone(), 0),
            (all[1].mac, all[1].ip, all[1].iface.clone(), 0),
            (all[0].mac, all[2].ip, all[2].iface.clone(), 0)
        ]
    );
    assert!(r[0].shared && r[2].shared && !r[1].shared);
    for row in [&r[0], &r[2]] {
        assert_eq!(row.wake_button(), "Wake: unknown");
        assert!(row.wake(&all).unwrap_err().ends_with("nothing sent"));
        assert!(row.check_ports(&all).unwrap_err().ends_with("nothing sent"));
        assert!(
            row.detail(NOW)
                .contains("Wake: unknown: another row has MAC")
        );
    }
    assert_eq!(r[1].wake(&all), Ok(Request::WakeDevice(all[1].mac)));
    // A click on the second twin selects it, not the first.
    let mut t: Table<Row> = Table::default();
    t.update(r.clone(), 1, |_| {});
    t.select(2);
    assert_eq!(t.selected(), Some(2));
    assert_eq!(t.selected_row().unwrap().name, "twin");
    // The first twin goes: the selection stays on the second.
    t.update(rows(&all[1..], "", NOW), 2, |_| {});
    assert_eq!(t.selected_row().map(|r| r.name.as_str()), Some("twin"));
    assert!(
        !t.selected_row().unwrap().shared,
        "alone now: requests work again"
    );
    // The first twin selected and gone: no selection, never the second.
    let mut t: Table<Row> = Table::default();
    t.update(r.clone(), 1, |_| {});
    t.select(0);
    t.update(rows(&all[1..], "", NOW), 2, |_| {});
    assert_eq!(t.selected(), None);
    // Exact duplicates are two rows; the second keeps its selection.
    let dup = [all[1].clone(), all[1].clone()];
    let r = rows(&dup, "", NOW);
    assert_eq!((r[0].copy, r[1].copy), (0, 1));
    let mut t: Table<Row> = Table::default();
    t.update(r, 1, |_| {});
    t.select(1);
    t.update(rows(&dup, "", NOW), 2, |_| {});
    assert_eq!(t.selected(), Some(1));
    assert!(t.selected_row().unwrap().wake(&dup).is_err());
}

#[test]
fn the_table_holds_still_and_never_moves_the_selection() {
    let all = vec![
        dev(1, "enp5s0", "a"),
        dev(2, "enp5s0", "b"),
        dev(3, "enp5s0", "c"),
    ];
    let mut t: Table<Row> = Table::default();
    t.update(rows(&all, "", NOW), 1, |_| {});
    t.select(1);
    t.set_hover(true);
    assert!(!t.stale(2), "held while the pointer is over the list");
    t.set_hover(false);
    assert!(t.stale(2));
    // The selected device goes: no selection, never the next device.
    t.update(rows(&[all[0].clone(), all[2].clone()], "", NOW), 2, |_| {});
    assert_eq!(t.selected(), None);
    assert!(t.selected_row().is_none());
}
