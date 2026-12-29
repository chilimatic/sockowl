//! The Devices tab on wire types: one row per device on the LANs of the
//! host, and the requests `ScanDevices`, `WakeDevice` and `CheckPorts`.
//!
//! The reference is the terminal UI: `draw_devices` in
//! `sockowl/src/ui/logs.rs`, `device_rows` in `sockowl/src/app.rs` and the
//! actions `ScanDevices`, `WakeDevice` and `CheckPorts` in
//! `sockowl/src/client.rs`. The daemon keeps one device per MAC address
//! and finds the target of `WakeDevice` and `CheckPorts` by the MAC alone
//! (`wake_target` and `port_target` in `sockowl/src/devices.rs`);
//! [`Row::wake`] and [`Row::check_ports`] send a request only when the
//! device the daemon reaches is the row the window shows, and
//! `device_state_matches_the_daemon` in `sockowl` checks that. Nothing
//! here knows Slint.

use std::net::{Ipv4Addr, Ipv6Addr};

use sockowl_proto::{
    RawStr,
    local::{Device, current::Request},
    rawstr,
};

use crate::procs::Keyed;

/// A device seen in this time is online, as `devices::ONLINE_SECS` of the
/// terminal UI. Older rows are gray.
pub const ONLINE_SECS: u64 = 15 * 60;

/// TCP ports of the daemon's port check (`devices::CHECK_PORTS`).
pub const CHECK_PORTS: usize = 26;

/// "e8:1b:69:50:b4:01", as `devices::mac_text` of the terminal UI.
pub fn mac_text(m: &[u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// "now", "5m", "3h", "2d": how long ago `unix` was, as `devices::ago` of
/// the terminal UI.
pub fn ago(unix: u64, now: u64) -> String {
    let s = now.saturating_sub(unix);
    match s {
        0..60 => "now".into(),
        60..3600 => format!("{}m", s / 60),
        3600..86_400 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86_400),
    }
}

/// One device. Text fields hold the `shown()` form: the filter uses it.
/// The screen gets [`rawstr::display`] of them ([`Row::cells`],
/// [`Row::detail`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub mac: [u8; 6],
    /// 0.0.0.0: no IPv4 address (an IPv6-only neighbor).
    pub ip: Ipv4Addr,
    pub other_ips: Vec<Ipv4Addr>,
    pub ipv6: Vec<Ipv6Addr>,
    pub iface: String,
    /// The interface as the snapshot has it, for the check at the click.
    pub iface_raw: RawStr,
    /// The maker from the OUI list, or why there is none.
    pub vendor: String,
    /// From mDNS or reverse DNS: the device chooses it.
    pub name: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub this_host: bool,
    pub gateway: bool,
    pub open_ports: Vec<u16>,
    /// When the last port check ran; 0: never.
    pub ports_checked: u64,
    /// Seen in the last [`ONLINE_SECS`].
    pub online: bool,
    /// "now", "5m": the Seen cell, at the time the rows were made.
    pub seen: String,
    /// Earlier rows with the same MAC, address and interface bytes (0 for
    /// the first): with it the identity is unique, so a selection never
    /// lands on another row, also when one of two rows with one MAC goes.
    pub copy: usize,
    /// Another row has the same MAC. The daemon keeps one device per MAC,
    /// so it cannot tell which row a request means: none is sent.
    pub shared: bool,
}

impl Keyed for Row {
    type Id = ([u8; 6], Ipv4Addr, RawStr, usize);
    /// A new address or interface is a new row: the selection does not
    /// follow it, as the target of Wake and Check ports changed.
    fn id(&self) -> Self::Id {
        (self.mac, self.ip, self.iface_raw.clone(), self.copy)
    }
}

/// The cells of a row, for the screen. What the daemon knows comes first:
/// address, MAC, role, interface, times, the open ports; the maker and
/// the name come last (a device chooses its name, so "(router)" is never
/// part of it here).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Cells {
    pub ip: String,
    pub mac: String,
    /// "this host", "router" or both; empty for other devices.
    pub role: String,
    pub iface: String,
    pub seen: String,
    /// The date only, "2025-11-24".
    pub first: String,
    pub ports: String,
    pub vendor: String,
    pub name: String,
    /// Not seen for [`ONLINE_SECS`]: gray.
    pub offline: bool,
}

impl Row {
    fn from_wire(d: &Device, now: u64) -> Row {
        Row {
            mac: d.mac,
            ip: d.ip,
            other_ips: d.other_ips.clone(),
            ipv6: d.ipv6.clone(),
            iface: d.iface.shown(),
            iface_raw: d.iface.clone(),
            vendor: d.vendor.shown(),
            name: d.name.shown(),
            first_seen: d.first_seen,
            last_seen: d.last_seen,
            this_host: d.this_host,
            gateway: d.gateway,
            open_ports: d.open_ports.clone(),
            ports_checked: d.ports_checked,
            online: now.saturating_sub(d.last_seen) <= ONLINE_SECS,
            seen: ago(d.last_seen, now),
            copy: 0,
            shared: false,
        }
    }

    /// The fields of the terminal UI's filter.
    fn matches(&self, needle: &str) -> bool {
        let v6: Vec<String> = self.ipv6.iter().map(|a| a.to_string()).collect();
        let ports: Vec<String> = self.open_ports.iter().map(|p| p.to_string()).collect();
        [
            &self.ip.to_string(),
            &mac_text(&self.mac),
            &self.vendor,
            &self.name,
            &self.iface,
            &v6.join(" "),
            &ports.join(" "),
        ]
        .iter()
        .any(|f| f.to_lowercase().contains(needle))
    }

    fn role(&self) -> String {
        let tags: Vec<&str> = [(self.this_host, "this host"), (self.gateway, "router")]
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, t)| *t)
            .collect();
        tags.join(", ")
    }

    /// The address cell: the IPv4 address, or the first IPv6 address of a
    /// device without one, as the terminal UI.
    fn address(&self) -> String {
        match (self.ip.is_unspecified(), self.ipv6.first()) {
            (true, Some(v6)) => v6.to_string(),
            _ => self.ip.to_string(),
        }
    }

    /// Every text cell through `display()`.
    pub fn cells(&self) -> Cells {
        let d = |s: &str| rawstr::display(s);
        let ports = match (self.ports_checked, self.open_ports.is_empty()) {
            (0, _) => String::new(),
            (_, true) => "none".into(),
            _ => self
                .open_ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(" "),
        };
        Cells {
            ip: self.address(),
            mac: mac_text(&self.mac),
            role: self.role(),
            iface: d(&self.iface),
            seen: self.seen.clone(),
            first: crate::logs::utc(self.first_seen)
                .get(..10)
                .unwrap_or_default()
                .to_string(),
            ports,
            vendor: d(&self.vendor),
            name: d(&self.name),
            offline: !self.online,
        }
    }

    /// The detail pane: every address, the times, the port check, and
    /// what Wake and Check ports act on. `display()` form.
    pub fn detail(&self, now: u64) -> String {
        let d = |s: &str| rawstr::display(s);
        let mac = mac_text(&self.mac);
        let mut lines = Vec::new();
        let mut v4 = if self.ip.is_unspecified() {
            "no IPv4 address".to_string()
        } else {
            self.ip.to_string()
        };
        if !self.other_ips.is_empty() {
            let o: Vec<String> = self.other_ips.iter().map(|a| a.to_string()).collect();
            v4 = format!("{v4} (also used: {})", o.join(", "));
        }
        let role = self.role();
        let role = if role.is_empty() {
            role
        } else {
            format!("   {role}")
        };
        lines.push(format!("{mac}   {v4}   on {}{role}", d(&self.iface)));
        let v6: Vec<String> = self.ipv6.iter().map(|a| a.to_string()).collect();
        lines.push(if v6.is_empty() {
            "no IPv6 address".into()
        } else {
            format!("IPv6 {}", v6.join("  "))
        });
        let name = if self.name.is_empty() {
            "no name (no mDNS or reverse DNS answer)".to_string()
        } else {
            format!("name {} (the device chooses it)", d(&self.name))
        };
        lines.push(format!("maker {}   {name}", d(&self.vendor)));
        let state = if self.online {
            String::new()
        } else {
            "   not seen for 15 min".into()
        };
        lines.push(format!(
            "first seen {}   last seen {} ({} ago){state}",
            crate::logs::utc(self.first_seen),
            crate::logs::utc(self.last_seen),
            ago(self.last_seen, now)
        ));
        lines.push(if self.ports_checked == 0 {
            "ports not checked".into()
        } else {
            let open = if self.open_ports.is_empty() {
                "none open".to_string()
            } else {
                let p: Vec<String> = self.open_ports.iter().map(|p| p.to_string()).collect();
                format!("open {}", p.join(" "))
            };
            match ago(self.ports_checked, now).as_str() {
                "now" => format!("ports checked just now: {open}"),
                t => format!("ports checked {t} ago: {open}"),
            }
        });
        lines.push(match self.wake_state() {
            Ok(()) => format!(
                "Wake acts on: a Wake-on-LAN packet for {mac} to the broadcast address of {}",
                d(&self.iface)
            ),
            Err(e) => format!("Wake: {e}"),
        });
        lines.push(match self.ports_state() {
            Ok(()) => format!(
                "Check ports acts on: {CHECK_PORTS} TCP ports of {}",
                self.ip
            ),
            Err(e) => format!("Check ports: {e}"),
        });
        lines.join("\n")
    }

    /// Whether Wake is on for this row, else why not.
    pub fn wake_state(&self) -> Result<(), String> {
        if self.shared {
            return Err(format!(
                "unknown: another row has MAC {}; sockowld keeps one device per MAC",
                mac_text(&self.mac)
            ));
        }
        Ok(())
    }

    /// Whether Check ports is on for this row, else why not.
    pub fn ports_state(&self) -> Result<(), String> {
        self.wake_state()?;
        if self.ip.is_unspecified() {
            return Err("off: the device has no IPv4 address".into());
        }
        Ok(())
    }

    /// The text of the Wake button: it names the MAC the packet is for.
    pub fn wake_button(&self) -> String {
        match self.wake_state() {
            Ok(()) => format!("Wake {}", mac_text(&self.mac)),
            Err(_) => "Wake: unknown".into(),
        }
    }

    /// The row in `newest` with the identity of this one, when the daemon
    /// reaches the same device there: one row with the MAC, same address
    /// and interface (byte for byte) as shown.
    fn check(&self, newest: &[Device], what: &str) -> Result<(), String> {
        let mac = mac_text(&self.mac);
        self.wake_state()
            .map_err(|e| format!("{what} {mac}: {e}: nothing sent"))?;
        let mut same = newest.iter().filter(|d| d.mac == self.mac);
        let (Some(d), None) = (same.next(), same.next()) else {
            return Err(format!(
                "{what} {mac}: the device is gone or listed twice in the newest snapshot: nothing sent"
            ));
        };
        if d.ip != self.ip || d.iface.as_bytes() != self.iface_raw.as_bytes() {
            return Err(format!(
                "{what} {mac}: the device changed since it was shown: nothing sent"
            ));
        }
        Ok(())
    }

    /// `WakeDevice` (the terminal UI's `w`) with the MAC of this row,
    /// checked against `newest` at the click.
    pub fn wake(&self, newest: &[Device]) -> Result<Request, String> {
        self.check(newest, "wake")?;
        Ok(Request::WakeDevice(self.mac))
    }

    /// `CheckPorts` (the terminal UI's `o`) with the MAC of this row,
    /// checked against `newest` at the click.
    pub fn check_ports(&self, newest: &[Device]) -> Result<Request, String> {
        self.check(newest, "check ports of")?;
        self.ports_state()
            .map_err(|e| format!("check ports of {}: {e}: nothing sent", mac_text(&self.mac)))?;
        Ok(Request::CheckPorts(self.mac))
    }
}

/// The devices that match `filter` (any column, case-insensitive), in the
/// daemon's order (by interface and address), as the terminal UI's
/// `device_rows`. The copy count and duplicate marks are taken over all
/// devices, so a filter does not change a row's identity.
pub fn rows(devices: &[Device], filter: &str, now: u64) -> Vec<Row> {
    let mut all: Vec<Row> = devices.iter().map(|d| Row::from_wire(d, now)).collect();
    for i in 0..all.len() {
        let (mac, ip) = (all[i].mac, all[i].ip);
        let same = |r: &Row| (r.mac, r.ip, &r.iface_raw) == (mac, ip, &all[i].iface_raw);
        let copy = all[..i].iter().filter(|r| same(r)).count();
        let shared = all.iter().filter(|r| r.mac == mac).count() > 1;
        all[i].copy = copy;
        all[i].shared = shared;
    }
    let needle = filter.to_lowercase();
    all.retain(|r| needle.is_empty() || r.matches(&needle));
    all
}

/// A sweep of the LANs now (the terminal UI's `r`). sockowld allows one a
/// minute and answers when it refuses.
pub fn scan() -> Request {
    Request::ScanDevices
}

#[cfg(test)]
mod tests;
