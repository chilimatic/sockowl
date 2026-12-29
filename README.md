<p align="center">
  <img src="docs/logo.png" width="220" alt="sockowl logo: a knitted sock puppet owl behind a burning brick firewall, in a shield">
</p>

# sockowl

[![CI](https://github.com/chilimatic/sockowl/actions/workflows/ci.yml/badge.svg)](https://github.com/chilimatic/sockowl/actions/workflows/ci.yml)

**See which program talks to whom, and decide if it may.** sockowl is an
eBPF network monitor and per-program firewall for one Linux host, with a
terminal UI that also works over SSH.

> **Built with AI.** sockowl was written with
> [Claude Code](https://claude.com/claude-code) (Anthropic's Claude), under
> human direction, review and live testing. See
> [How this was built](#how-this-was-built).

![sockowl demo: connections, a rule menu, the graph and the DNS log](docs/demo.gif)

The demo uses made-up data (see [Screenshots](#screenshots-1)).

- Every connection with its process, exe, user, interface, hostname, country
  and upload and download rate.
- Block a connection, a program, a host or a domain from the UI. Rules are
  kept in a file and match the program file (device and inode), not its name.
- Ask mode: a question (in the UI or as a desktop notification) when an
  unknown program connects out.
- Packet capture per process, connection or interface, saved as `.pcap`.
- Traffic history per program and destination, DNS log, LAN devices, and an
  animated graph of processes and hosts.
- No kernel module, no netfilter, no BTF or kernel headers needed. Linux 5.17
  or later.

sockowl has two parts:

- `sockowld`, the daemon (a background service). It runs as root, loads the
  eBPF programs into the kernel and enforces the rules.
- `sockowl`, the user interface. It runs as a normal user and connects to
  `sockowld` over a Unix socket.

eBPF is a way to run small, checked programs inside the Linux kernel. sockowl
uses eBPF to see every packet and every socket call without a kernel module.

## Quick start

Install a package:

- Debian, Ubuntu: download `sockowl_VERSION_ARCH.deb` from the
  [releases](https://github.com/chilimatic/sockowl/releases) and run
  `sudo apt install ./sockowl_*.deb`.
- Arch Linux, Manjaro: `cd packaging/arch && makepkg -si` (needs the build
  toolchain, see [Build](#build)).
- Any other distribution: download `sockowl-VERSION-ARCH-linux.tar.gz` from
  the releases and run `sudo tar -xzf sockowl-*-linux.tar.gz -C /`, then
  `sudo systemd-sysusers sockowl.conf && sudo systemctl daemon-reload`.

Then start the daemon and the UI:

```sh
sudo usermod -aG sockowl "$USER"        # then log out and log in again
sudo systemctl enable --now sockowld
sockowl
```

Without a rules file, sockowl only monitors: nothing is blocked. To try it
without installing anything, build it and run `sudo ./target/release/sockowl
--local`. See [Install](#install) for the details and [Firewall](#firewall)
for rules and ask mode.

## Compared with other tools

| Tool | What it is | Difference to sockowl |
|---|---|---|
| [OpenSnitch](https://github.com/evilsocket/opensnitch) | Interactive application firewall, Go daemon and Qt GUI | Mature and widely packaged. Decides in netfilter (NFQUEUE), uses eBPF (optional) only to find the process. Desktop GUI. sockowl decides in eBPF (TC and cgroup hooks), runs in a terminal, and also counts traffic and captures packets. |
| [Portmaster](https://github.com/safing/portmaster) | Application firewall for Windows and Linux, with GUI and DNS filtering | Polished desktop product with DNS-level privacy filters. Uses netfilter (NFQUEUE) on Linux. Some features (network history, bandwidth view, SPN) are paid. sockowl is Linux only, terminal only, and has no hosted services. |
| [picosnitch](https://github.com/elesiuta/picosnitch) | Per-program traffic monitor with eBPF and notifications | Monitors only, does not block. |
| [bandwhich](https://github.com/imsnif/bandwhich), [nethogs](https://github.com/raboof/nethogs) | Bandwidth per process in a terminal | Monitor only. Attribute traffic from `/proc` after the fact, so short connections can be missed. |
| [Sniffnet](https://github.com/GyulyVGC/sniffnet) | Cross-platform GUI traffic monitor based on pcap | Shows which programs use the network, but monitors only and does not block. |

Pick sockowl if you want monitoring, a per-program firewall, ask mode and
packet capture in one tool that you can use over SSH. Pick OpenSnitch or
Portmaster if you want a desktop GUI and a longer track record.

## Security model

- `sockowld` runs as root, with only the capabilities it needs and a strict
  systemd sandbox ([systemd unit](#systemd-unit)). The UI never runs as root:
  it parses untrusted packets and names as your user.
- Only root and members of group `sockowl` can open the socket. A member
  controls the whole firewall and can capture every packet on the host, so
  the group is for administrators ([Socket and access](#socket-and-access)).
- Rules stay in force if `sockowld` crashes or restarts, because its eBPF
  links are pinned. A clean stop removes them. A start never leaves a
  gap ([Stop and crash](#stop-and-crash)).
- A lockout guard (loopback, the SSH session and port, DNS to the system
  resolver, DHCP) is never blocked, so a wrong rule cannot lock you out of
  a remote host ([Lockout guard](#lockout-guard)).
- Packets that the parser cannot read pass (fail-open), with one exception
  for IPv6 header chains ([Decisions](#fail-open-for-errors-lockout-guard-always)).
- Exe rules control cooperating programs. They do not stop malware that
  runs as the same user: a copy of a binary, `LD_PRELOAD` or ptrace get
  around them ([Limits](#firewall-1)).

## How this was built

sockowl was written with [Claude Code](https://claude.com/claude-code),
Anthropic's AI coding assistant. Claude wrote the code, the tests and the
documentation. A human set the goals and the design, reviewed the changes,
and tested each kernel change live as root before it was committed.

- Every commit has a `Co-Authored-By: Claude` line.
- The design reviews and the fix for each finding are in `docs/REVIEW.md`,
  `docs/REVIEW2.md` and `docs/REVIEW3.md`. Those reviews were also done by
  Claude, as separate review passes.
- The build order is in `docs/ROADMAP.md`.

Treat it like any young project: read the [Security model](#security-model)
and the [Limits](#limits) before you run it on a machine that matters. Bug
reports from real kernels and setups are welcome.

Contents:

1. [Overview](#overview)
2. [Network diagram](#network-diagram)
3. [Requirements](#requirements)
4. [Install](#install)
5. [Run](#run)
6. [The user interface](#the-user-interface)
7. [Hostnames](#hostnames)
8. [Firewall](#firewall)
9. [Packet capture](#packet-capture)
10. [The daemon](#the-daemon)
11. [Decisions](#decisions)
12. [Limits](#limits)
13. [Development](#development)

## Overview

```
 ┌──────────────────────┐                ┌───────────────────────────────────┐
 │ sockowl (user)       │  JSON lines    │ sockowld (root)                   │
 │  shows the snapshot, │◄──────────────►│  engine: tick every 1 s,          │
 │  decodes packets,    │ /run/sockowl/  │  owners, rules, hostnames,        │
 │  writes .pcap files  │ sockowl.sock   │  questions, capture               │
 └──────────────────────┘                └──────┬───────────────────▲────────┘
          (more UIs can connect)                │ write rules       │ read maps
                                                │ and verdicts      │ and rings
 user space                                     │                   │
 ═══════════════════════════════════════════════╪═══════════════════╪═════════
 kernel                                         ▼                   │
        ┌──────────────────────── eBPF maps and ring buffers ──────────────────┐
        │ RULES  RULE_CFG  CONNS  GUARD  TRANSIT_IFACES       (firewall)       │
        │ EXE_IDS  EXE_INODES  TGID_EXE  TRACE_CFG            (exe rules)      │
        │ FLOWS  SOCK_OWNER  LISTENERS                        (counting)       │
        │ NAMES  ASKS  PACKETS                                (event rings)    │
        └──────▲──────────────────────────▲─────────────────────────▲──────────┘
               │                          │                         │
     cgroup socket hooks           TC programs, ingress       tracepoints
     (every process on the host)   and egress, on every       sched_process_exec
                                   interface                  task_newtask
                                                              sched_process_exit
```

The kernel programs do the work that must happen at each packet or socket
call:

- The TC programs (traffic control hooks) count bytes per connection and
  per interface, and drop packets that the rules deny.
- The cgroup socket hooks see every `connect`, `sendmsg`, `bind` and socket
  create of every process. They record which process owns which socket, and
  they refuse new connections that the rules deny.
- The tracepoints see each `exec`, each new process and each process exit.
  They keep the map of "process runs this exe" current, so that rules for
  an exe apply at once. At `exec` they compare the file of the new program
  (device and inode), not the path that started it. New threads are not
  recorded: rules look up processes, and thread ids would fill the map.

`sockowld` reads the maps once per tick (1 s by default), computes the
rates, finds the owner of each connection, and sends a snapshot to each
connected UI. The UI draws the snapshot and sends back requests, for
example "block this address".

## Screenshots

The screenshots show made-up data from `sockowl-demo` (see
[Screenshots](#screenshots-1)), drawn by the real UI. The Geo column comes
from the DB-IP Lite files.

### Connections

Every connection with its process, addresses, hostname, country and network owner, interface, state and rate.

![Connections](docs/screenshots/01-connections.png)

### Processes

Traffic per process, with the exe, the user and the bandwidth limit.

![Processes](docs/screenshots/02-processes.png)

### Interfaces

Traffic per interface, with a graph of the selected one.

![Interfaces](docs/screenshots/03-interfaces.png)

### Capture

Packets of a process, a connection or an interface, with a display filter.

![Capture](docs/screenshots/04-capture.png)

### Rules

The rule table in match order, with hits and end times.

![Rules](docs/screenshots/05-rules.png)

### Graph

Processes and the hosts they talk to, with the traffic between them.

![Graph](docs/screenshots/06-graph.png)

`Enter` on `+n more` or `e` shows all remote ends of a process:

![Graph with all remote ends of firefox](docs/screenshots/06-graph-open.png)

### Rule menu

`a` on a connection, a process or a graph node: allow or deny, for how
long, and for which programs.

![Rule menu](docs/screenshots/12-rule-menu.png)

### Hosts

Blocked hostnames and block lists.

![Hosts](docs/screenshots/07-hosts.png)

### Connection log

New connections and denied ones from the connection log.

![Connection log](docs/screenshots/08-log.png)

### DNS log

Every DNS answer with the program that asked (`d` in the Log tab).

![DNS log](docs/screenshots/08-dns-log.png)

### Usage per program

Traffic per program for today, yesterday, 7 and 30 days, with a chart per day.

![Usage per program](docs/screenshots/09-usage.png)

### Usage per destination

The same per destination (`d` in the Usage tab).

![Usage per destination](docs/screenshots/09-usage-destinations.png)

### Devices

Devices on the local network, with maker, name and open ports.

![Devices](docs/screenshots/10-devices.png)

### Ask mode

A program without a rule wants to connect: sockowl asks.

![Ask mode](docs/screenshots/11-ask.png)

## Network diagram

```
   process (curl, pid 4242)                     container "web"
        │ socket(), connect(), sendmsg()         │ its own network namespace
        ▼                                        ▼
 ┌─────────────────────────────┐            eth0 (inside the container)
 │ cgroup hooks                │                 │
 │  sock_create   record owner │                 │ veth pair
 │  connect4/6    allow, deny  │                 │
 │  sendmsg4/6    allow, deny  │            vethXXXX ── [TC ingress, egress]
 │  post_bind4/6  listeners    │                 │
 │  sock_release  forget       │            docker0 bridge ── [TC ingress, egress]
 └──────────────┬──────────────┘                 │
                ▼                                ▼
        ┌───────────────────────── host network stack ──────────────────┐
        │ routing, NAT (masquerade for containers), local delivery      │
        └───────┬──────────────────────┬────────────────────┬───────────┘
                ▼                      ▼                    ▼
           enp5s0 (physical)      wg0 / tun0 (VPN)        lo (loopback)
           [TC ingress, egress]   [TC ingress, egress]    [TC ingress, egress]
                │                      │
             network               encrypted, then sent again on enp5s0
```

Where sockowl decides about a packet:

- A new connection or UDP send from a local process meets the cgroup hook
  first. If a rule denies it, the call fails with `Operation not permitted`
  and no packet leaves.
- Every packet passes the TC program of each interface it crosses. On its
  first packet, the kernel decides the connection and stores the verdict in
  `CONNS`. Later packets, replies included, use that verdict. A denied
  packet is dropped (`TC_ACT_SHOT`). An allowed packet continues to the
  next program (`TC_ACT_UNSPEC`), so other eBPF tools still run.
- Traffic of a container or VM has no socket on the host. Only the TC
  programs see it, on the veth, on the bridge and again on the uplink.

The same packet can cross three interfaces: veth, bridge and uplink. sockowl
shows it on each, but the totals and the graph count only physical
interfaces. The section [Counting](#counting) gives the details.

## Requirements

- Linux 5.17 or later. The rule table walk uses `bpf_loop`. sockowl was
  tested by hand on 6.18 and 7.4. CI loads the programs and samples traffic
  on the kernels of the GitHub Ubuntu 22.04 and 24.04 runners (x86_64 and
  arm64).
  - On 6.6 and later, the TC programs attach with tcx and run next to other
    tc and tcx programs.
  - Before 6.6, sockowl adds a `clsact` qdisc to each interface and attaches
    with netlink. The qdisc stays after sockowl stops. If nothing else uses
    it, remove it with `tc qdisc del dev <iface> clsact`.
- cgroup v2, mounted at `/sys/fs/cgroup`.
- The BPF file system at `/sys/fs/bpf`. systemd mounts it.
- No BTF and no kernel headers. The programs read packet bytes and stable
  context fields only.

## Install

### Build

Install the toolchain once:

```sh
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
```

Build both binaries:

```sh
cargo build --release
```

The binaries are `target/release/sockowld` and `target/release/sockowl`.
The eBPF part builds with the latest nightly. If a new nightly breaks it,
use the date that CI uses (`.github/workflows/ci.yml`):
`rustup toolchain install nightly-2026-12-15 --component rust-src`, then
`SOCKOWL_EBPF_TOOLCHAIN=nightly-2026-12-15 cargo build --release`.

### Prebuilt releases

Each release on the
[releases page](https://github.com/chilimatic/sockowl/releases) has, for
x86_64 and aarch64:

- `sockowl_VERSION_ARCH.deb` for Debian and Ubuntu.
- `sockowl-desktop_VERSION_ARCH.deb`, the optional desktop window (see
  [Packages](#packages)). It needs `sockowl` of the same version.
- `sockowl-VERSION-ARCH-linux.tar.gz`, the same files for any distribution.
  It holds only `usr/` and `etc/`. Install it with
  `sudo tar -xzf sockowl-*-linux.tar.gz -C /`, then run
  `sudo systemd-sysusers sockowl.conf && sudo systemctl daemon-reload`.
  Remove it with the file list from `tar -tzf`. It has no desktop window.
- `SHA256SUMS`.

They are built on Ubuntu 22.04 (glibc 2.35) by
`.github/workflows/release.yml` when a tag `vX.Y.Z` is pushed that matches
the version in `sockowl/Cargo.toml`, after the tests and the kernel smoke
tests of CI pass. The actions are pinned to commits, and the eBPF build
uses a fixed nightly (`SOCKOWL_EBPF_TOOLCHAIN`). From 0.2.1 on, each
`.deb` and tarball has a build provenance attestation: check it with
`gh attestation verify FILE --repo chilimatic/sockowl`. `SHA256SUMS` only
shows that a download is complete.

The desktop window is made with [Slint](https://slint.dev), under the Slint
Royalty-free License; its About dialog (Help > About) shows the Slint
credit too.

<a href="https://slint.dev"><img src="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png" width="200" alt="Made with Slint"></a>

### Packages

`packaging/` builds packages that install the binaries to `/usr/bin`, the
units to `/usr/lib/systemd` and the group `sockowl` with `sysusers.d`. Both
need the toolchain above.

There are two packages. `sockowl` has the daemon, the terminal UI and the
units. `sockowl-desktop` has the optional desktop window
(`sockowl-desktop`, made with [Slint](https://slint.dev)) and depends on
`sockowl` of the same version. Only `sockowl-desktop` depends on GUI
libraries (fontconfig, xkbcommon, Wayland and X11): a server without a
desktop installs `sockowl` alone. The desktop build also needs the
fontconfig headers (`fontconfig` on Arch, `libfontconfig-dev` on Debian and
Ubuntu).

- Arch Linux and Manjaro: `cd packaging/arch && makepkg -s` builds the
  packages `sockowl-git` and `sockowl-desktop-git` from the GitHub
  repository. Install one or both with `sudo pacman -U` and the
  `.pkg.tar.zst` files (`makepkg -si` installs both). To build a local
  commit, set `SOCKOWL_GIT=file:///path/to/checkout`.
- Debian and Ubuntu: `packaging/deb/build.sh` builds
  `target/debian/sockowl_VERSION_ARCH.deb` and
  `target/debian/sockowl-desktop_VERSION_ARCH.deb` with `dpkg-deb`. Install
  them with `sudo apt install ./target/debian/sockowl_*.deb` (and
  `./target/debian/sockowl-desktop_*.deb` for the window).

The desktop window runs once per user: a second start brings the first
window to the front. Where the desktop shows StatusNotifierItem tray icons
(KDE, XFCE, Cinnamon; GNOME with the "AppIndicator and KStatusNotifierItem
Support" extension), it has a tray icon: closing the window hides it, and
Quit is in the icon's menu. The icon and its menu show counts only, and the
menu cannot allow or block anything. Other programs of your desktop session
can read the session bus, and one of them can show a fake sockowl icon; a
click on it can only open a window that has no access to the socket.

The `sockowl` package also has the fleet part of a later release, off by
default: `sockowl-relay` and `sockowl-hub` with their units (not enabled;
they start only when the fleet files are in `/etc/sockowl/fleet`), the
users `sockowl-relay` and `sockowl-hub`, the group `sockowl-ui` (local
users who may connect to the hub's `ui.sock`), the directories
`/etc/sockowl/fleet` and `/var/lib/sockowl/fleet` (root, 0700), and
`sockowl-hub-passphrase.socket`, the prompt at each start of the hub for a
disk key with a passphrase (see
`/usr/share/doc/sockowl/sockowl-hub-passphrase.conf`); no file holds the
passphrase.
The release build of `sockowld` has no fleet support yet (cargo feature
`fleet`), so the relay has nothing to read.

`packaging/check-headless.sh` checks that the `sockowl` package has no GUI
dependency; CI runs it on the `.deb` files.

`packaging/arch/.SRCINFO` is the metadata that the AUR needs. Make it new
with `makepkg --printsrcinfo > .SRCINFO` after a change of the PKGBUILD.

After the install, add your user to the group `sockowl`, log out and in
again, copy `/usr/share/doc/sockowl/rules.example.toml` to
`/etc/sockowl/rules.toml` if you want rules, and run
`sudo systemctl enable --now sockowld`. The optional timers
(`sockowl-geoip.timer`, `sockowl-blocklists.timer`) and the user unit
`sockowl-notify.service` are installed, but not enabled.

### Install as a service

With this installation, the rules are in force from boot, also when nobody
is logged in. Run the commands from the repository directory:

```sh
sudo install -o root -g root -m 0755 target/release/sockowld target/release/sockowl target/release/sockowl-notify /usr/local/bin/
sudo groupadd --system sockowl
sudo usermod -aG sockowl "$USER"
sudo install -d -o root -g root -m 0755 /etc/sockowl
sudo install -o root -g root -m 0644 docs/rules.example.toml /etc/sockowl/rules.toml
sudo install -o root -g root -m 0644 dist/sockowld.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sockowld
```

Then log out and log in again, so that your session gets the group
`sockowl`. Start the UI without sudo:

```sh
sockowl
```

The rules file is optional. `docs/rules.example.toml` sets
`default = "ask"` and allows common system services. If you do not want ask
mode, change the line to `default = "allow"` or remove it.

To give options to the daemon, run `sudo systemctl edit sockowld` and enter:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/sockowld --ask
```

After a rebuild, install the binaries again and restart the service:

```sh
sudo install -o root -g root -m 0755 target/release/sockowld target/release/sockowl target/release/sockowl-notify /usr/local/bin/
sudo systemctl restart sockowld
```

A running UI loses its connection at the restart. Start it again.

To remove sockowl:

```sh
sudo systemctl disable --now sockowld
sudo rm /etc/systemd/system/sockowld.service /usr/local/bin/sockowld /usr/local/bin/sockowl
sudo systemctl daemon-reload
```

## Run

sockowl has three ways to run:

| Command | Who | What |
|---|---|---|
| `sockowl` | member of group `sockowl` | UI connected to `sockowld` |
| `sudo sockowl --local` | root | Monitor and UI in one process, no daemon |
| `sockowl --once 3` | as above | Samples 3 s, prints the connections as a table, exits |

`sockowl` connects to `sockowld` if the socket `/run/sockowl/sockowl.sock`
exists.
Otherwise, it runs the monitor in its own process, which needs root. If you
are not root and the daemon does not run, `sockowl` tells you so.

Options of the monitor:

| Option | Default | Meaning |
|---|---|---|
| `--interval-ms N` | 1000 | Time between two samples (at least 100) |
| `--expire-secs N` | 30 | Remove a connection after N s without traffic |
| `--rules PATH` | `/etc/sockowl/rules.toml` | Rules file. A missing default file is not an error. |
| `--ask` | off | Ask mode: ask before outbound connections that no rule decides |
| `--guard-port PORT` | 22 for `sockowld`, none for `--local` | Local TCP port that no rule can block. Repeat for more, `0` for none. |

With a daemon, give these options to `sockowld`, not to `sockowl`. `sockowl`
refuses `--rules` and `--ask` when it connects to a daemon.

Options of the UI: `--socket PATH` (another socket), `--local` (no daemon),
`--log PATH` (the connection log: the Log tab in local mode, and the rule
suggestions) and `--usage PATH` (the usage file for the Usage tab, local
mode only). With a daemon, the UI gets the Log and Usage tabs from
`sockowld` over the socket. The suggestions (G) read the log file; if the
UI cannot read it (for example over an SSH forward of the socket), they
use the log events that `sockowld` sent.

Changed in protocol version 16: `sockowl --usage PATH` is refused when the
UI connects to `sockowld`. Scripts that pass it to such a UI must drop it.

Changed in protocol version 17: snapshots carry the origin of each rule,
and a request that adds rules names its source (rule menu or learning
mode). UI and `sockowld` must both be of this version. `rules.toml` files
saved by this version contain `origin` lines, and older sockowl builds
refuse those lines. Before a downgrade, or before you copy a file or
profile to a host with an older build, remove the `origin` lines, for
example with `sed -i '/^origin = /d' rules.toml`.

Changed in protocol version 18: an answer to a question names the
question by an id that `sockowld` draws new at each start, and carries the
program and the destination it answers. Removing a rule (`d`) and its end
time (`t`) carry a hash of the rule as the UI shows it. `sockowld` refuses
an answer to a question of an earlier run or for another program or
destination, and a rule change when the rule has changed since the UI
showed it (the UI then shows why; select the rule again and repeat). UI,
`sockowl-notify` and `sockowld` must all be of this version: an older UI or
notifier cannot connect, so it cannot answer questions or remove rules.

Changed in protocol version 19: snapshots carry the fleet entries of the
lockout guard, which the Rules tab shows as `guard (fleet)` rows. They
are not rules. No release sets them yet. UI, `sockowl-notify` and
`sockowld` must all be of this version.

Changed in protocol version 20: two fleet requests, `DeliverManifest`
and `ReadVerifiedHead`, for the fleet relay of a later release.
`sockowld` knows the relay (user `sockowl-relay`) and a site aggregator
(user `sockowl-aggregator`) by the user id of the socket peer: these
users may send only fleet requests. They are not in group `sockowl`:
`sockowld` gives the relay (a local system user) an ACL entry on its
socket, so it cannot read the connection log or the usage files; its unit
also hides `/etc/sockowl` and `/var/lib/sockowl`. The package removes
`sockowl-relay` from group `sockowl` if an older setup added it. The relay reads the snapshots, the connection log, alerts,
listeners and usage as they happen (no packets, no DNS log); the
aggregator gets only its answers. A member of the group cannot send
manifest data. Without the
cargo feature `fleet` and without `/etc/sockowl/fleet/fleet.pin`
nothing changes. UI, `sockowl-notify` and `sockowld` must all be of
this version.

Options of the daemon: `--socket PATH`,
`--group NAME` (the group that can connect, default `sockowl`), `--log PATH`
(the connection log, default `/var/log/sockowl/connections.log`),
`--no-log` (no connection log), `--usage PATH` (the usage file, default
`/var/lib/sockowl/usage.json`), `--no-usage` (no usage count),
`--devices PATH` (the known devices, default `/var/lib/sockowl/devices.json`)
and `--no-devices` (no ARP requests and no Devices tab).

### Many hosts (SSH)

Until the fleet UI ships, SSH is the supported way to watch and control
another host. Forward its socket and start the UI on it:

```sh
ssh -N -L /tmp/web1.sock:/run/sockowl/sockowl.sock admin@web1 &
sockowl --socket /tmp/web1.sock
```

The remote user must be in group `sockowl`. SSH gives the keys and the
encryption. It is one UI per host, with no merged view. The Log and
Usage tabs come from the remote `sockowld` over the socket. It is also the
way to reach one host when a fleet hub is down.

## The user interface

### Layout

```
 sockowl   ↑ 1.2M/s  ↓ 8.4M/s   flows 213  RULES 4  ASK   <status message>     1
 ┌────────────────────────────────────────────────────────────────────────┐
 │ ↓ download (green) above the zero line                                 │   2
 │─────────────────────────────── 120 samples ────────────────────────────│
 │ ↑ upload (magenta) below the zero line                                 │
 └────────────────────────────────────────────────────────────────────────┘
  1 Connections  2 Processes  3 Interfaces  4 Capture  5 Rules  6 Graph  7 Hosts  8 Log  9 Usage  0 Devices  3
 Process      PID   Proto Local            Remote             Iface  State ...  4
 firefox      4242  tcp   10.0.0.2:51234   example.com:443    enp5s0 ESTAB
 ...
 93.184.215.14:443 (name from tls)   exe /usr/lib/firefox/firefox   ...         5
 q quit  ←→/0-9 view  Enter capture  b/B block ip/port  r/t/n sort ...         6
```

1. Header. It shows the total upload and download rate of the physical
   interfaces, the number of connections, and the firewall state:
   `RULES n` (number of rules), `DEFAULT DENY` or `ASK` (the default
   action), `[PAUSED]`, the capture state, and the last status message.
2. Traffic graph. It shows the total rate of the last 120 samples. Each
   half has its own scale. `g` hides it. A terminal with less than 20 lines
   and the Graph tab do not show it.
3. Tabs. `←` and `→`, `Tab`, or `1` to `7` select a tab.
4. The table of the tab. `↑` and `↓` select a row. The selection stays on
   the same row when the order changes.
5. Detail line (Connections tab only). The section below explains it.
6. Key line. It shows the keys of the current tab, the sort order, the
   filter and the veth/bridge setting.

### Keys

| Key | Where | Action |
|---|---|---|
| `q`, `Ctrl-C` | everywhere | Quit |
| `←` `→` `Tab` `1`-`9` `0` | everywhere | Select a tab (`0`: Devices) |
| `↑` `↓` `PgUp` `PgDn` `Home` | tables | Select a row |
| `/` | tables | Type a filter. `Enter` keeps it, `Esc` clears it. |
| `Esc` | tables | Clear the filter (never quits). The footer shows `Esc clear` while a filter is set. |
| `r` `t` `n` | tables | Sort by rate, by total bytes, by name |
| `h` | Connections | Show hostnames or addresses in the Remote column |
| `v` | Connections, Processes | Show or hide rows of bridges and veth/vlan interfaces |
| `p`, `Space` | everywhere | Pause the view. Counting goes on. |
| `g` | everywhere | Show or hide the traffic graph |
| `Enter` | Connections, Processes, Interfaces | Capture the packets of the selected row |
| `a` | Connections, Processes, Graph | Open the rule menu of the selected row or node (see [Rule menu](#rule-menu)) |
| `b` | Connections | Block or unblock the remote address |
| `B` | Connections | Block or unblock the remote port |
| `H` | Connections | Block the hostname of the connection (see [Hosts tab](#hosts-tab)) |
| `b` | Processes | Block or unblock the exe of the process |
| `Q` | Processes | Turn QUIC (HTTP/3) off or on for the exe: a rule denies its outbound UDP port 443. Browsers then use TCP, where sockowl sees the TLS server name. |
| `G` | Rules | Suggest allow rules from the connection log (see [Learning mode](#learning-mode)) |
| `L` | Processes | Bandwidth limit of the exe, both directions: off, 1, 5, 20 MB/s, off (see [Bandwidth limits](#bandwidth-limits)) |
| `d` | Rules | Remove the selected rule |
| `t` | Rules | Set the end time of the selected rule: 1 hour, then 1 day, then none |
| `P` | Rules | Pick a rule profile (`↑↓`, `Enter` loads, `Esc` cancels) |
| `s` | Rules | Save all rules to the rules file |
| `s` `c` `x` `f` `End` | Capture | Save the shown packets as `.pcap`, clear, stop, follow new packets |
| `/` | Capture | Type a display filter, for example `tcp port 443` (see [Packet capture](#packet-capture)) |
| `Esc` | Capture | Clear the display filter |
| `S` | Capture | Show the TCP stream of the selected packet as text |
| `a` | Hosts | Type a hostname to block. `Enter` blocks it, `Esc` cancels. |
| `d` | Hosts | Remove the selected host block or list |
| `r` | Hosts | Read the host block lists again |
| `s` | Hosts | Save the rules and the host blocks to the rules file |
| `↑` `↓` | Graph | Select a node |
| `Enter` | Graph | Show the Connections tab, filtered to the selected node. On `+n more`: show all remote ends of that process. |
| `e` | Graph | Show all remote ends of the selected process, or fold them again |
| `b` | Graph | Block the selected node: its exe, hostname or address |
| `z` | Graph | Switch the level: process, container, domain |
| `s` `S` | Usage | Sort by the next column, reverse the order |
| `d` | Usage | Switch between programs and destinations |
| `r` | Devices | Send ARP requests to the LANs now |
| `o` | Devices | Check 26 common TCP ports of the selected device |
| `w` | Devices | Send a Wake-on-LAN packet to the selected device |
| `d` | Log | Switch between the connection log and the DNS log |
| `b` | Log (DNS) | Block the name of the selected DNS answer |
| `b` `B` | Log | Block the remote address or the remote port of the selected line. A second press removes the block. |
| `H` | Log | Block the hostname of the selected line |
| `P` | Log | Block the program (exe) of the selected line. A second press removes the block. |
| `a` `A` `d` `D` `o` `x` | question window | Answer a question (see [Ask mode](#ask-mode)) |
| `h` `H` | question window | Allow or deny for 1 hour |
| `Esc` | question window | Put the questions aside: the tab gets its keys back |
| `?` | everywhere | Show the questions again |

The filter finds rows whose process, PID, exe, user, unit, addresses,
hostname, interface or protocol contain the text. Upper and lower case are
the same.

### Connections tab

One row per connection and interface.

| Column | Content |
|---|---|
| Process | Process name (`comm` of the main thread), `container:<name>/<process>` for a container, or why no process is known (see below) |
| PID | Process ID, or `-` |
| Proto | `tcp`, `udp`, `icmp`, `icmp6` or `other` |
| Local | Local address and port |
| Remote | Remote hostname and port, or the address (`h` switches) |
| Geo (DB-IP) | Country, AS number and network owner of the remote address. Only with the DB-IP files (see [Country and network owner](#country-and-network-owner)). |
| Iface | Interface |
| State | TCP state from the socket table (`ESTAB`, `LISTEN`, ...), `container`, `nat` or `closed` |
| ↑ ↓ | Upload and download rate |
| Total | Bytes in both directions since sockowl saw the connection |

A red row is blocked. The kernel verdict decides the color. If the kernel
has no verdict yet, the rules decide.

The detail line under the table shows the selected connection:

```
 93.184.215.14:443 (name from tls)   exe /usr/lib/firefox/firefox   user j   unit app-firefox.scope   owner from kernel   opened out, allowed
```

- The remote address, also when the Remote column shows the hostname, and
  where the name came from (`tls` or `dns`).
- The exe path, the user and the systemd unit of the owner. These come from
  `/proc/<pid>/exe` and `/proc/<pid>/cgroup`, and the process cannot change
  them.
- Where the owner came from. The section [Owners](#owners) lists the
  sources.
- Which side opened the connection and the kernel verdict, while rules are
  in force.

A connection without a known process shows why, as far as the counters
tell:

| Process | Meaning |
|---|---|
| `(forwarded)` | Sent without a socket of this host: container or VM traffic after NAT (until sockowl reads the container's tables), or a kernel socket such as WireGuard or NFS |
| `(inbound, no socket)` | Only received, nothing sent: scans, packets to closed ports, broadcasts of other hosts |
| `(closed)` | The socket closed (TIME-WAIT and the like), or its process ended |
| `(icmp)`, `(ip)` | ICMP or another protocol without ports: no socket to map |

The kernel hooks record the name of the thread that made a socket, for
example `DNS Resolver #3` of Firefox. sockowl shows the name of the
process instead, from `/proc/<pid>/comm`.

### Processes tab

One row per process, with the sum of its connections.

| Column | Content |
|---|---|
| Process, PID, User, Exe | The owner |
| Flows | Number of connections |
| ↑ ↓ Total | Sum of the rates and bytes of its connections |

A red row is a process whose exe is blocked.

### Interfaces tab

One row per interface, with its kind and its traffic since sockowl started.
The box under the table shows the history of the selected interface.

| Kind | Meaning |
|---|---|
| `physical` | Has a device in `/sys/class/net/<name>/device`. Counted in the totals. |
| `bridge` | A bridge, for example `docker0`. Carries the traffic of its ports again. |
| `veth/vlan` | veth, vlan or macvlan. The same traffic also crosses another interface. |
| `other` | Loopback, tun, wireguard and the rest |

### Capture tab

The section [Packet capture](#packet-capture) explains it.

### Graph tab

An animated map of the connections:

```
                 93.184.1.2      93.184.1.1      93.184.1.0
                          ⠑⠤⣀        ⡇        ⣀⠤⠊
       93.184.2.0 ⠒⠤⣀           ⠉⠒ curl ⠒⠉
                      ssh ⠤⠤⠤⠤⠤ this host ⠤⠤⠤⠤ dockerd ⠤⠤ 93.184.4.4
       93.184.3.0 ⠤⠤⠤ spotify           firefox ⠤⠤⠤ 93.184.0.1
```

- This host is in the middle. The processes (and containers) are on a ring
  around it, in name order. Their remote ends are outside, in the sector
  of their process. The remote end is the hostname if known (`h`), else the
  address.
- A process shows at most 4 remote ends. The quieter ones share one
  `+n more` node. `Enter` on that node shows all of them, up to 64. `e` on the
  process, or on one of its remote ends, folds them again. One process is
  open at a time: opening another folds the first. At most 12
  processes show, the busiest ones. The line below the graph counts the
  others.
- The color of a line is the kernel's verdict: green allow, yellow ask, red
  deny, blue no rules in force, gray idle. One denied connection makes the
  line red.
- Dots move along each line: magenta outward for upload, cyan inward for
  download. More bytes per second give more and faster dots, on a log
  scale. A new rate changes the speed over about half a second, and the
  dots never jump.
- `↑` and `↓` select a node. The line below the graph shows its rates and
  its number of connections. `Enter` opens the Connections tab, filtered to
  the node.
- `b` blocks what the node stands for: a process blocks its exe, a
  hostname goes to the Hosts tab, an address gets a block rule. This host,
  `+n more`, a container and a name with several exes block nothing.
- `a` opens the [rule menu](#rule-menu) of a process or a remote end.
- `z` switches the level: processes and remote hosts, containers (the
  host's own processes are one node) and remote hosts, or processes and
  remote domains (`*.example.com`: the last two labels of the name, three
  for names like `www.example.co.uk`).
- `p` stops the animation. `v` adds the rows of bridges and veths.

The tab redraws every 100 ms while it shows. The other tabs redraw only
when data changes.

### Hosts tab

Blocked hostnames. sockowl blocks them in two ways:

1. The kernel checks the server name in each TLS ClientHello (see below).
   This applies to host patterns and to block lists.
2. For host patterns only, sockowl also blocks the addresses of the name
   (`HOST_BLOCKS`). It learns them only from the answers of a trusted
   resolver: a nameserver of `/etc/resolv.conf`, or a local resolver on
   loopback. This also blocks plain HTTP and QUIC to those addresses.

Answers of other DNS servers and server names from a ClientHello never
block an address. Any local program can ask its own DNS server or send a
ClientHello with any name, and it could then block any address for all
users.

- `ads.example.com` blocks that name only. `*.example.com` blocks
  `example.com` and every name below it.
- `a` adds a pattern, `d` removes the selected one, `s` saves the list with
  the rules. In the Connections tab, `H` blocks the hostname of the
  selected row.
- The table shows each pattern, the addresses learned for it, and its
  hits: the connections that the kernel denied.
- A host block wins over every rule and over a question, like a UI block.
  The lockout guard still wins over a host block.
- A new address makes the kernel decide the open connections again, so an
  open connection to that address is cut too. With host blocks in force,
  sockowld reads the DNS answers every 200 ms. The first packets of a
  connection that starts right after the DNS answer can pass in that time.
- An address leaves the block 1 hour after the last answer for the name,
  like the names in the UI.
- An address block also stops other sites on the same address (a shared
  CDN or front-end address). Use host patterns for names that have their
  own addresses, and block lists for the rest.
- sockowld keeps at most 64 addresses per name and 8192 in total. When the
  total is reached, the oldest address leaves the block.

The kernel also checks the server name (SNI) in each outbound TLS
ClientHello against the host blocks and block lists (`SNI_BLOCKS`). A
ClientHello that names a blocked host is dropped at once, and its
connection is marked as denied. This also blocks a program that connects
to an address without DNS (a hard-coded address, DNS over HTTPS) or to an
address that serves many names.

- Chrome and Firefox send large ClientHellos (post-quantum key shares)
  and shuffle the extensions, so the server name can be in the second TCP
  segment. If the first segment ends between two extensions, the kernel
  goes on with the walk in the next segment of the connection. If the
  border cuts an extension header or the name itself, the connection
  passes, and the address block above takes over.
- QUIC (HTTP/3) encrypts the ClientHello. `Q` in the Processes tab turns
  QUIC off for a program, so it uses TCP.
- The kernel stores a 64-bit hash of each name (FNV-1a over the name from
  its end), not the name. It checks the name and each parent domain with
  one lookup per dot.
- Block list names are blocked only by this check. Plain HTTP and QUIC to
  a listed name pass (`Q` turns QUIC off per program).
- The check stops normal programs, not one that hides the name: a name in
  the third segment, a first segment of a few bytes, a ClientHello split
  into several TLS records, or Encrypted Client Hello (ECH). The hash of
  the name is not compared with the name itself, so a list entry built to
  have the same 64-bit hash as another name would block that name too.

#### Host block lists

A host block list is a file with many names, for example the StevenBlack
hosts file or an OISD list. Each name in a list blocks that name and every
name below it, like a `*.name` pattern. sockowld does not download lists.
Download them yourself, for example with a systemd timer, then run
`systemctl reload sockowld`.

1. Download a list into `/etc/sockowl/lists/`. The file and its directory
   must belong to root and must not be writable by group or others, as the
   rules file:

   ```sh
   sudo install -d -o root -g root -m 0755 /etc/sockowl/lists
   curl -fsSL https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts | sudo tee /etc/sockowl/lists/stevenblack.txt > /dev/null
   ```

2. Add a section to `/etc/sockowl/rules.toml`:

   ```toml
   [[blocklist]]
   path = "/etc/sockowl/lists/stevenblack.txt"
   comment = "ads and trackers"
   ```

3. Restart sockowld: `sudo systemctl restart sockowld`.

- Formats, one entry per line: hosts file (`0.0.0.0 ads.example.com`),
  adblock (`||ads.example.com^`), or one name per line. `#` starts a
  comment. Lines that start with `!` or `[` are skipped.
- A list blocks server names in TLS ClientHellos (see above), not
  addresses: one listed ad name on a shared address must not stop the
  other sites there. Plain HTTP and QUIC to a listed name pass.
- The Hosts tab shows one row per list with the number of names. A list
  that cannot be read shows its error in yellow. The other rules still
  load.
- `r` in the Hosts tab and `systemctl reload sockowld` (SIGHUP) read every
  list again. The rules stay.
- `d` removes the selected list from the running rules. `s` saves the
  rules file without it. The list file stays.
- At most 32 lists, 2 000 000 names together, and 128 MB per file.
  Top-level names (`com`) and addresses in a list are ignored.

Optional: automatic updates. Give a list a `url` (https only):

```toml
[[blocklist]]
path = "/etc/sockowl/lists/stevenblack.txt"
url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
```

`sockowl-blocklist-update` downloads every list with a `url` in the rules
file and in the profiles, over https only, also after a redirect. It runs
as root, like the GeoIP update, but without capabilities, and it can
write only `/etc/sockowl/lists`. It checks each download with the list parser
and replaces the old file only if the download holds at least one name.
A systemd timer runs it every Sunday, then runs
`systemctl reload sockowld`. Install it from the repository directory:

```sh
sudo install -o root -g root -m 0755 target/release/sockowl-blocklist-update /usr/local/bin/
sudo install -o root -g root -m 0644 dist/sockowl-blocklists.service dist/sockowl-blocklists.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sockowl-blocklists.timer
```

- `sudo systemctl start sockowl-blocklists.service` updates at once.
  `journalctl -u sockowl-blocklists.service` shows the result.
- The service can write only below `/etc/sockowl`. Keep the lists there,
  for example in `/etc/sockowl/lists`.
- The same path with two different urls (for example in two profiles) is
  not updated, and the run fails with a message.
- With `default = "deny"` or `"ask"`, give the download a rule: outbound
  TCP 443 for `/usr/bin/curl` to the list host.

Limits:

- A program that uses encrypted DNS (DNS over HTTPS or TLS) gives sockowl
  no DNS answer. Its connections are blocked only from their TLS server
  name, which arrives after the TCP handshake.
- An address can serve many names (CDNs). A blocked name blocks the whole
  address, also for other names on it.
- Names that a program resolved before sockowld started are not known
  until the next lookup.

### Rules tab

One row per rule, in match order: number, action (green allow, red deny),
match, comment, origin and hits. The origin tells who made the rule:
`local:<user>` (rule menu or block key), `ask:<user>` (an answer to a
question), `learn:<user>` (learning mode), or `local` for a rule of the
rules file without an origin. The user is the user of the UI. A hit is one connection or socket call that the
rule decided. A rule from an `a` or `d` answer shows `tmp`: it ends when
the monitor stops, and `s` does not save it. A rule with an end time shows
the time left, for example `allow 59m`. At the end time the monitor
removes the rule, and the status line shows `rule ended`. With no rules,
the tab explains how to make one.

### Question window

In ask mode, a yellow window opens over the tab when a program wants to
connect. While it is open, its keys have priority: in the Capture tab `x`
denies, in the Rules tab `d` denies. `Esc` puts the questions aside, and the
header then shows `n QUESTIONS WAITING (? shows)`. `?` shows them again.
The section [Ask mode](#ask-mode) explains the answers.

### Log tab

The Log tab shows the newest 5000 events of the connection log, newest
first: time (UTC), event, direction, protocol, remote address, hostname,
PID, bytes and program. Denials are red. `/` filters the lines.

With `sockowld`, the events come over the socket as they happen: `new` for
every connection, `closed` (gray) with the bytes sent and received when it
ends or goes idle, and `denied`. The program shows its parent process after
`<`. A new UI first gets the newest 5000 events that `sockowld` keeps in
memory. `sockowld` sends at most 1000 events per tick; on a busy host it
drops the rest and says how many in the status line. With `sockowl --local`
the tab reads the file every 2 s while it is open, and shows only what the
file holds.

You can block a destination or a program from a log line. Select the
line, then push one of these keys:

- `b` blocks the remote address.
- `B` blocks the remote port for the protocol of the line.
- `H` blocks the hostname. The host block gets the comment "from the
  connection log".
- `P` blocks the program by its exe.

The keys `b`, `B` and `P` toggle like in the Connections and Processes
tabs. If the same block rule exists, the key removes it. The new rules are
temporary until you save them with `s` in the Rules or Hosts tab.

`sockowld` writes the log to `/var/log/sockowl/connections.log`, one JSON
object per line:

```json
{"time":"2026-11-23T13:37:23Z","event":"new","dir":"out","proto":"tcp","remote":"172.66.147.243","port":443,"host":"example.com","pid":72735,"comm":"curl","exe":"/usr/bin/curl"}
```

- `new`: the first connection of a program to a destination (address,
  port, protocol and direction) while `sockowld` runs. A flow is logged
  when its owner is known, or on its second tick without one.
- `denied`: an outbound connection that a rule, a host block or the
  default denied. The kernel sends one event per denied connection. A
  program that retries gets one line per destination and minute.
- Inbound denials are not logged, because a port scan would fill the log.
- `dir` is empty and `pid` is 0 when they are unknown. `exe` is empty if
  the process exited before `sockowld` read it.
- At 10 MB, the file moves to `connections.log.1`, and the old `.1` goes.
- The file belongs to root and group `sockowl`, mode 0640. It shows which
  program talks to which host, so only the group can read it.
- With `sudo sockowl --local`, no log is written.

#### DNS log

`d` in the Log tab switches between the connection log and the DNS log.
The DNS log shows every DNS answer that the host receives, newest first:
time (UTC), the program that asked and its PID, the name, the query type,
the result and the DNS server that answered.

- The result is the addresses and CNAME targets of the answer, or the
  error (`NXDOMAIN`: the name does not exist, `SERVFAIL`, `REFUSED`).
  Errors are yellow.
- A red line with `blocked:` is a name that a host block or a block list
  matches. The program got an answer, but `sockowld` blocks connections to
  its addresses.
- `b` blocks the name of the selected line (as `a` in the Hosts tab).
- `/` filters by program, name, type, result or server. Type `blocked` to
  see only the blocked names.
- With a local resolver (systemd-resolved, a VPN client, dnsmasq), the
  program asks the resolver and the resolver asks upstream. Both lines
  show: the program with the local server, the resolver with the
  upstream server.
- Encrypted DNS (DNS over HTTPS or TLS, for example in a browser) is not
  visible. Answers over TCP (port 53) are logged from their first segment:
  a very large answer shows only the records in that segment.
- `sockowld` keeps the newest 5000 answers in memory only, and sends them
  to a UI when it connects. A restart of `sockowld` clears them.

### Usage tab

The Usage tab shows the traffic of each program: today down and up, and
the sum of both for yesterday, the last 7 days and the last 30 days. The
program with the most download today comes first. `s` moves the sort to the
next column, and `S` reverses the order. An arrow in the header marks the
sort column. Programs sort from A to Z, byte counts from the largest.
`/` filters by program. With `sockowld`, a new UI gets the last 30 days
over the socket, then today's counts every 10 s while they change. The
windows count from the date of the host that `sockowld` runs on. With
`sockowl --local` the tab reads the files every 10 s while it is open.

`d` switches between programs and destinations. A destination is the
registrable domain of the connection's hostname (`whatsapp.net` for
`media-vie1-1.cdn.whatsapp.net`), else the remote address. Under the table,
a bar chart shows the traffic of the selected row per day, for the last
30 days (or as many as fit).

- `sockowld` adds the bytes of each connection to its program: the exe
  path, else the process name, `container:<name>/<process>` for a
  container, or `(unknown)`.
- It counts the interfaces that the header counts (the physical ones), so
  traffic that passes a bridge, a veth and the uplink counts once.
- Days are local dates. `sockowld` keeps 400 days, at most 2000 programs
  and 1000 destinations per day. More add up in `(other programs)` and
  `(other destinations)`.
- `sockowld` writes today to `/var/lib/sockowl/usage.json` every 60 s and
  when it stops. The older days are in `usage-history.json` next to it,
  written once a day, so the large part is not written every minute. Both
  files belong to root and group `sockowl`, mode 0640. A crash loses at
  most the last minute.
- The destinations of 400 days are readable by every member of the group
  `sockowl`, as the connection log is. Give the group only to users who
  may see the traffic of all users of the host.
- With `sudo sockowl --local`, no usage is counted.

### Devices tab

The Devices tab shows the devices on the local networks of the host: IP
address, MAC address, maker, name, interface, the time since the device
was last seen and the date it was first seen. `r` starts a scan now. `/`
filters by any column. A gray row is a device that was not seen for 15
minutes.

The monitor finds devices in three ways:

1. It sends an ARP request (the "who has this address" question of
   Ethernet) to every address of each LAN at start, every 10 minutes and
   when you press `r`. A /24 network takes about 0.5 s. For a network
   larger than 1024 addresses, it asks only the /24 of the host.
2. It records the ARP traffic of other devices that it hears.
3. It reads the kernel neighbor table (`/proc/net/arp`) every 5 s.

Only physical Ethernet and Wi-Fi interfaces with an IPv4 network count as
LANs. Bridges, veths (containers) and VPNs are not shown.

IPv6: with each sweep, the monitor also sends one ICMPv6 echo request to
all nodes of the link (`ff02::1`). Every IPv6 device answers, and the
monitor reads their addresses from the kernel neighbor table (rtnetlink).
The line under the table shows the IPv6 addresses of the selected
device. For the host itself, they come from its interface. A device that has only IPv6 shows its first IPv6 address in the
IP column.

- `o` connects to 26 common TCP ports of the selected device (remote
  access, file sharing, printers, media, smart home), 0.4 s each. The
  status line shows the open ports with their usual service, and the Open
  ports column keeps them. Only use it on devices that you own or may
  check.
- `w` sends a Wake-on-LAN magic packet for the selected device to the
  broadcast address of its LAN (UDP port 9). The device must support it,
  and it must be on in the device settings.

- The maker comes from the IEEE OUI list in `/usr/share/hwdata/oui.txt`
  (package `hwdata`). Phones and laptops often use a random MAC address
  on Wi-Fi. Their maker shows as `(random MAC)`.
- The name comes from mDNS (a query to the device on port 5353; Apple
  devices, printers and Linux with Avahi answer) or else from reverse DNS
  (the router often knows the DHCP names). Many devices answer neither.
- `(router)` marks a default gateway of the host, `(this host)` the host
  itself.
- `sockowld` keeps the known devices in `/var/lib/sockowl/devices.json`
  (root, group `sockowl`, 0640) and writes it every 60 s and when it
  stops. `new_device = true` in `[alerts]` sends an alert for each device
  that is not in the file (see [Alerts](#alerts)).
- Some managed networks report ARP sweeps as a scan. On such a network,
  start `sockowld --no-devices`. Discovery is on by default. `r` starts a
  scan at most once per minute.
- One MAC address can use several IPv4 addresses (a second address, a
  Wi-Fi extender that uses one MAC for its clients). The IP column shows
  the newest; the others are kept and are no move. A device on another
  interface of the same subnet (cable and Wi-Fi) is no move either.
- The table holds 4096 devices. When it is full, the device that was not
  seen for the longest time goes. Each tick sends at most 5 device alerts
  and counts the rest in one alert.

### Country and network owner

With the free DB-IP Lite databases, the Connections tab gets the column
`Geo (DB-IP)`, for example `DE AS3320 Deutsche Telekom AG`. The detail
line shows it too, and `/` filters by it. The UI reads the files, so
sockowld does not need them, and sockowl sends no address anywhere.

Download the two files once a month into `/var/lib/sockowl/`. Replace
`2026-11` with the current year and month:

```sh
for db in country asn; do
  curl -fsSL "https://download.db-ip.com/free/dbip-$db-lite-2026-11.mmdb.gz" | gunzip | sudo tee /var/lib/sockowl/dbip-$db-lite.mmdb > /dev/null
done
```

Then start `sockowl` again. `--geoip DIR` reads the files from another
directory.

Optional: a systemd timer does the download on the 5th of each month.
DB-IP publishes the files of a month during its first days. If the current
month is not there yet, the script takes the previous one. It checks that
both files are MaxMind DB files before it replaces the old ones. Install
it from the repository directory:

```sh
sudo install -o root -g root -m 0755 dist/sockowl-geoip-update /usr/local/bin/
sudo install -o root -g root -m 0644 dist/sockowl-geoip.service dist/sockowl-geoip.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sockowl-geoip.timer
```

- `sudo systemctl start sockowl-geoip.service` updates at once.
  `journalctl -u sockowl-geoip.service` shows the result. A `404` line for
  the current month is normal early in the month.
- A running `sockowl` keeps the old data until you start it again.
- With `default = "deny"` or `"ask"`, give the download a rule: outbound
  TCP 443 for `/usr/bin/curl` to `download.db-ip.com`.
- To remove the timer: `sudo systemctl disable --now sockowl-geoip.timer`,
  then delete the three files.

- Private, loopback, link-local, multicast and CGNAT addresses get no
  label.
- A missing file is no error: the column shows only what the other file
  knows. A file that cannot be read is named in the status line.
- The country is where DB-IP places the network. For anycast networks
  (Cloudflare, Google) it is often not where the server is.
- The databases are licensed under CC BY 4.0: IP Geolocation by DB-IP
  (https://db-ip.com).

## Hostnames

The Remote column shows a hostname where sockowl knows one, for example
`example.com:443`. sockowl gets names from two sources:

- TLS (`name from tls`). This is the server name (SNI) that the client sent
  in its TLS ClientHello on this connection. It has priority over DNS,
  because one address can serve many names and SNI tells which name this
  connection asked for. It also works when DNS is encrypted.
- DNS (`name from dns`). The kernel passes each DNS answer (UDP from port
  53, on every interface) to sockowl. With rules in force, it passes only
  answers that the rules let through and that belong to a query this host
  sent (an outbound connection to that server and port). Thus a remote
  host cannot put a trusted name on its address with an unasked answer.
  Answers on loopback come from a local resolver and always count. Each A or AAAA address gets the name
  that was asked, not the CDN name behind a CNAME. A name stays for 1 hour
  after the last answer. sockowl keeps up to 4096 names.

Limits:

- sockowl sees only DNS answers that arrive while it runs. A connection that
  opened before shows its address until the next lookup of that name.
- Encrypted DNS (DNS over TLS or HTTPS) gives no DNS names. SNI still names
  the TLS connections.
- QUIC (HTTP/3) encrypts its ClientHello, so it has no SNI name. `Q` in
  the Processes tab turns QUIC off for a program: the browser then uses
  TCP. With
  Encrypted Client Hello (ECH), the name is the outer one, for example
  `cloudflare-ech.com`.
- A browser ClientHello is about 1.8 KB and can use two TCP segments. The
  kernel copies up to 4 KiB per packet, and otherwise also copies the next
  segment of the connection. sockowl joins both.
- DNS and TLS packets come from the network. The parsers test the bounds of
  every read and stop at malformed data. Names are cleaned of control and bidi
  characters before the terminal shows them.

## Firewall

### Rules

Rules form an ordered list of up to 256 entries. The first rule that matches
decides. TCP and UDP traffic that no rule matches gets the default action:
`allow`, `deny` or `ask`. Other protocols (ICMP) pass.

A rule matches on any of these fields. A field that is not set matches
everything:

- remote network (address and prefix length)
- protocol (TCP or UDP)
- remote port or port range
- exe path of the local process
- direction: `out` (this host opened the connection) or `in` (the remote
  host opened it)

The kernel decides each TCP or UDP connection once, on its first packet. It
stores the verdict and the direction in `CONNS` (up to 65 536 connections,
the oldest are forgotten first). Later packets, replies included, use the
same verdict. Thus `default = "deny"` with an allow rule for
`direction = "out"` also allows the replies to your own connections. A rule
change makes the kernel decide every connection again. The stored state
also keeps the process that the connection was decided for, so a later
decision still knows it when the socket owner map lost the socket.

A denied inbound connection is not stored. Thus a remote host that sends
many new flows cannot push your open connections out of `CONNS`.

How a deny works:

- A new connection or UDP send fails with `Operation not permitted`. The
  cgroup `connect` and `sendmsg` hooks refuse it.
- Packets of existing connections and traffic without a local socket
  (containers, forwarded traffic) are dropped by the TC programs.
- Container and VM traffic gets its verdict where it leaves the host. On
  bridges and veth/vlan interfaces the TC programs decide only packets of
  the host: egress with a host socket, and ingress to a host address
  (`bpf_fib_lookup` says that the kernel does not forward it). A
  container's connection to the internet passes the veth and the bridge.
  The uplink egress then decides it as outbound, with the container's
  destination. A container's connection to a service on the host is
  inbound to the host.
- An exe rule follows `exec` and `fork` through the tracepoints. At
  `exec`, the kernel program compares the file that the process runs
  (device and inode), not the path that started it. Thus a relative path,
  `..`, a symlink (`python3` to `python3.13`) and `execveat` all match.
  The offsets of the kernel structs come from the kernel's BTF
  (`/sys/kernel/btf/vmlinux`). Without BTF, the kernel program compares
  the path, and the `/proc` scan finds the other cases within 10 ticks
  (10 s by default).
- A rule path can go through a symlink, for example `/usr/sbin/x` where
  `/usr/sbin` is a link to `/usr/bin`. The kernel compares the file, and
  the `/proc` scan also accepts the real path.
- After a package update the exe is a new file. sockowl reads the device
  and inode of each exe again at each `/proc` scan, every 10 ticks.

### Lockout guard

These are never blocked, whatever the rules say:

- loopback
- the SSH session that `sockowl --local` started from (`SSH_CONNECTION`):
  TCP to and from that address and port
- TCP connections that a remote host opens to a guarded local port, in
  both directions: `sockowld` guards port 22 (sshd), so that no rule can
  lock out a remote admin. Change it with `--guard-port PORT` (repeat for
  more ports, `0` for none). A connection that this host opens from a
  guarded port (for example `curl --local-port 22`, or a container whose
  source port NAT keeps as 22) goes through the rules. A TCP packet that
  sockowl sees without the opening SYN counts as inbound, so SSH sessions
  from before `sockowld` started stay open.
- outbound DNS (UDP and TCP to port 53) to the name servers in
  `/etc/resolv.conf`, and the answers. Inbound packets from a name server
  are not guarded: a host that fakes the address of the name server gets
  no free pass through the inbound rules. sockowl reads
  `/etc/resolv.conf` again every 5 ticks, so a new name server after a
  network change is guarded.
- the DHCP and DHCPv6 client (local UDP port 68 with server port 67, local
  546 with server 547): requests to the IPv4 broadcast address or an IPv6
  multicast group, and the answers. A unicast lease renewal goes through
  the rules; when it is denied, the client renews by broadcast later. A
  rule with `action = "allow"`, `proto = "udp"` and `port = 67` keeps
  unicast renewals.
- later fragments of TCP and UDP packets: they carry no ports, so both
  ports are 0

With `default = "deny"`, allow what the host needs. Examples are the DNS
upstream server of a local resolver (systemd-resolved) and NTP.

### Blocking from the UI

- In Connections, `b` blocks the remote address of the selected row. `B`
  blocks its remote port (TCP or UDP).
- In Processes, `b` blocks the exe of the selected process. This includes
  processes started later.
- The same key again removes the block.
- A new block goes to the top of the list. It stays until the monitor
  stops. `s` in the Rules tab saves it to the rules file.

### Rule menu

`a` in Connections, Processes and Graph opens a menu of rules for the
selected row or node. Each line is one choice:

- the program to this host or address,
- the program to this host or address on this port (Connections only),
- all programs to this host or address,
- the program to anywhere.

These rules have no direction: "the program to anywhere" also matches
connections that other hosts open to that program, for example to its
listening port.

`↑` `↓` select a line. `a` adds allow rules, `d` adds deny rules. `t`
switches the time: always, 1 hour, 1 day, or until sockowld stops. `Esc`
closes the menu.

- The rules go to the top of the list, so they win over older rules. An
  "always" rule replaces a rule with the same match: allow on a blocked
  address removes the block. A timed rule leaves an older rule with the
  other action below it, so that rule is in force again when the timed
  one ends. A timed or session rule with the same action and match gets
  the new time and moves on top. The same rule without an end stays where
  it is, and the status line says that nothing was added.
- Answers to questions follow the same steps. Learned rules
  ([Learning mode](#learning-mode)) go to the end of the list: a rule
  like one in the table is skipped, and a rule of the other action stays,
  because it decided first.
- A host blocked in the Hosts tab or by a block list stays blocked: allow
  rules do not change host blocks. The status line says so.
- Rules match addresses, not names. The rules for a hostname cover the
  addresses that the system resolver (`/etc/resolv.conf`, or a local stub
  resolver) gave for the name, at most 16, and the address of the selected
  connection. A name from a TLS server name or from a program's own DNS
  server does not count: any program can put a popular name on its own
  server. Each line shows the addresses (the first three and the number
  of others). The comment of these rules is the hostname. Each address is
  one rule, and the table holds 256: one hostname can take 16 of them.
- `d` on "all programs to" a hostname with the time "always" blocks the
  name, like `H` or the [Hosts tab](#hosts-tab): the block follows the
  name to its future addresses and takes no rule slots. The line says
  "d always: host block". Allow and timed deny add address rules, because
  host blocks have no end time and no allow.
- "Always" rules have no end time. `s` in the Rules tab saves them to the
  rules file; rules not saved are gone when sockowld stops. Rules "until
  sockowld stops" are never saved. Timed rules end by themselves, like `t`
  in the Rules tab.

### Rules file

At start, the monitor loads `/etc/sockowl/rules.toml` or the file given with
`--rules PATH`. Rules keep the order of the file. Rules made in the UI go on
top.

```toml
# Default action for TCP and UDP traffic that no rule matches.
default = "deny"           # "allow" (the default), "deny" or "ask"

# Blocked hostnames: one name, or a domain with every name below it.
# [[host]]
# name = "*.ads.example"
# comment = "ads"

# curl can connect to HTTPS only.
[[rule]]
action = "allow"
process = "/usr/bin/curl"
proto = "tcp"
port = 443
comment = "web"

[[rule]]
action = "deny"
process = "/usr/bin/curl"

[[rule]]
action = "deny"
remote = "10.0.0.0/8"      # or one address, IPv6 too
port = "8000-8100"         # or one number; without proto: TCP and UDP

[[rule]]
action = "allow"
direction = "out"          # connections this host opens

# Allow SSH until the given time, then the rule ends.
[[rule]]
action = "allow"
proto = "tcp"
port = 22
until = 2026-12-01T18:00:00Z   # TOML date and time; Z is UTC
```

- `action` is required. Each other field makes the match narrower. A rule
  with only `action` matches all traffic.
- `process` is an absolute exe path. Process names (`comm`) are refused,
  because each process can choose its own name.
- `remote` must not have host bits set. `10.1.0.0/8` is refused.
- A `[[host]]` section blocks a hostname, with `name` and an optional
  `comment`. The section [Hosts tab](#hosts-tab) explains how.
- For inbound connections, an exe rule uses the process that bound the
  local port.
- `origin` is optional: who made the rule, for example `"ask:j"`. sockowl
  writes it with `s`. A rule without it is `local`, so older files load
  unchanged. Values: `local`, `ask` and `learn`, each with an optional
  `:<user>`; `file`; `controller:<name>`; `auto:<cause>`.
  Older sockowl builds refuse a file with `origin` lines. Before a
  downgrade, or before you copy a file or profile to a host with an older
  build, remove them, for example with
  `sed -i '/^origin = /d' rules.toml`.
- `until` is an optional end time with a time zone offset (`Z` or
  `+02:00`). At start, the monitor leaves out the rules whose end time
  passed, and the status line counts them. `s` writes the end time in UTC.
- The file and its directory must belong to root and must not be writable
  by group or others. The monitor runs as root, so whoever can write the
  file controls the firewall.
- If the file has an error (unsafe owner or mode, bad TOML, bad field), the
  status line names the line and the reason. The monitor then starts
  without the rules of the file.
- `s` in the Rules tab writes all rules and the default action to the file,
  in match order. It writes a temporary file (mode 0644) and renames it
  over the old one. Only the `comment` and `origin` fields stay. Other `#` comments of a
  hand-written file are lost.

### Learning mode

Learning mode helps to change the default action from `allow` to `deny` or
`ask` without breaking programs. It suggests allow rules for the
connections that the programs made.

1. Run `sockowld` with the default `allow` and the connection log on for
   some days.
2. Press `G` in the Rules tab. The TUI reads the connection log
   (`connections.log` and `connections.log.1`) and lists the suggestions,
   all picked.
3. Remove the pick from suggestions you do not want: `Space` picks one,
   `a` picks all or none.
4. Press `Enter`. The picked rules go to the end of the rule table, after
   the blocks.
5. Press `s` to save the rules. Then set `default = "deny"` (or `"ask"`)
   in the rules file and restart `sockowld`.

How the suggestions are made:

- One rule per program, direction and protocol. An outbound rule names
  the remote port. With more than 3 ports, the rule has no port.
- An inbound rule has no port, because a rule can only name the remote
  port.
- Connections that a rule already allows are left out. DNS to the
  nameservers in `/etc/resolv.conf` is left out, because the lockout
  guard always allows it.
- Connections without a known exe cannot have a rule and are left out.
- An "in" line from a port below 1024, or from an address that the same
  program connected out to, is the reply of an outbound connection (the
  monitor saw its first packet inbound) and is left out. Make sure that
  the other "in" suggestions are real servers: an inbound rule without a
  port allows all inbound traffic of that protocol to the program.
- The exe paths are compared as text. A rule that names the exe by a
  symlink (`/usr/sbin/x` for `/usr/bin/x`) does not count, and the rule
  is suggested again.
- An exe whose path has a version number in it (an updater that installs
  each version in a new directory) gets a rule per version. Such a rule
  stops to match after the next update.

### Bandwidth limits

A bandwidth limit caps the traffic of every process of one exe. `L` in
the Processes tab steps the limit of the selected exe through 1, 5 and 20
MB/s (both directions) and off. The Limit column shows it, and limited
rows are yellow. For other values, use a `[[limit]]` section in the
rules file:

```toml
[[limit]]
exe = "/usr/bin/steam"
down_mb = 5        # MB/s received (10^6 bytes)
up_mb = 0.5        # MB/s sent; leave out for no limit in that direction
comment = "games"
```

- The kernel keeps a token bucket per exe and direction. A packet above
  the rate is dropped (policing). TCP and QUIC see the loss and slow down
  to the rate. Measured with curl: a 1 MB/s limit gave 0.95 MB/s, a 5 MB/s
  limit gave 4.5 MB/s.
- The bucket holds a quarter second of traffic (at least 128 KiB). A
  download therefore starts with a short burst. Under 0.5 MB/s the burst
  is longer: 0.01 MB/s lets 128 KiB pass at once (13 s of the limit).
- Received packets cross the link before the drop. The limit protects
  other programs on the host, but the link carries the dropped packets
  once.
- The limit counts all processes of the exe together. CPUs update the
  bucket without a lock, so the limit is approximate.
- Forwarded traffic (containers, VMs) and loopback traffic have no limit.
- A limit names the exe. It does not stop a user who wants to avoid it:
  a copy of the binary under another path has no limit, and neither has
  a socket that the program gives to another process. Received packets
  find their process through the kernel's connection state; a connection
  that dropped out of it (more than 65 536 connections) has no limit.
- A limit starts with a full bucket each time it changes.
- `s` in the Rules tab saves the limits with the rules.

### Rule profiles

A rule profile is a second rules file, for example one for home and one
for work. Each profile is a file `/etc/sockowl/profiles/<name>.toml` in the
format of the rules file. The name has lower-case letters, digits, `-` and
`_`. The profile `default` is the rules file that sockowld started with.

1. Write a profile, for example from the current rules file:

   ```sh
   sudo install -d -o root -g root -m 0755 /etc/sockowl/profiles
   sudo cp /etc/sockowl/rules.toml /etc/sockowl/profiles/work.toml
   ```

2. In the Rules tab, press `P`, select the profile, and press `Enter`.

- The rules, the default action, the host blocks, the lists, the
  bandwidth limits and the `[alerts]` table of the profile replace the
  current ones. A profile without `[alerts]` turns the alerts off.
  Temporary rules (`tmp`) stay.
- The profiles are in the directory `profiles` next to the rules file
  that sockowld started with (`--rules`), and `P` lists that directory.
- If the profile file has an error, nothing changes, and the status line
  names the error.
- `s` saves into the active profile. The header shows `PROFILE <name>`.
- sockowld writes the name of the active profile to `/etc/sockowl/profile`
  and loads that profile at the next start. With `--rules PATH`, sockowld
  starts with that file and ignores `/etc/sockowl/profile`. The profile
  `default` removes the file.
- Profile files have the checks of the rules file: they must belong to
  root and must not be writable by group or others.

### Ask mode

With `--ask` or `default = "ask"`, the monitor asks before an outbound TCP
or UDP connection that no rule decides. There is one question per program.
The question lists all waiting connections of the program by destination:

```
┌ sockowl asks ─────────────────────────────────────────────────────────┐
│firefox (pid 4242, user j)   exe /usr/lib/firefox/firefox              │
│wants 12 connections to 3 destinations:                                │
│> example.com (93.184.215.14)  tcp 443  ×9                             │
│  ocsp.example.net (1.2.3.4)  tcp 80  ×2                               │
│  93.184.215.15  udp 443  ×1                                           │
│                                                                       │
│scope ←→ program   rule: exe /usr/lib/firefox/firefox                  │
│a allow  A allow always  d deny  D deny always   o/x ... once  ↑↓ select│
│no answer in 27 s: deny once                                           │
└───────────────────────────────────────────────────────────────────────┘
```

| Key | Answer |
|---|---|
| `←` `→` | Select the scope: `program` (any destination), `port` (this protocol and port, any host) or `destination` (this address and port) |
| `↑` `↓` | Select the destination that the `port` and `destination` scopes and `o`/`x` use |
| `a` / `d` | Allow or deny with a temporary rule for the scope (`tmp` in the Rules tab, never saved) |
| `h` / `H` | Allow or deny with a rule for the scope that ends after 1 hour. `s` in the Rules tab saves it with its end time. |
| `A` / `D` | Allow or deny with a lasting rule. `s` in the Rules tab saves it. |
| `o` / `x` | Allow or deny only the waiting connections of the selected destination, without a rule |
| `Esc` / `?` | Put the questions aside, show them again |

- A rule from an answer is for outbound connections only (`out` in the
  rule line). It never opens inbound traffic, for example from source port
  53, or to the listening ports of the program.
- A new rule decides at once every waiting connection that it covers, in
  every question.
- The kernel drops the packets of a waiting connection. TCP sends its SYN
  again after about 1, 3, 7 and 15 s, so the connection goes through at
  its next try after the answer. UDP has no such retry. The first datagram
  is lost, and the next one of the program goes through.
- With no answer in 30 s, the waiting connections are denied once.
- An `o`/`x` answer and a timeout deny stay with their connections only
  while no rule decides them. A later rule or block that covers the
  connection wins, for example an allow rule after a timeout.
- More than 256 waiting connections to one destination: the extra ones
  are denied once.
- If a rule allows a connection but the kernel could not match it yet
  (the exe was not marked yet), the monitor writes the rule's verdict at
  once. The connection does not wait for a question.
- Traffic of several containers can share one question before their
  names are known. Then the question shows `several containers or
  processes`.
- Unmatched inbound connections are denied in ask mode. The lockout guard
  is never asked.
- Unknown process: traffic without a local socket (containers, VMs,
  bridges) has no program on the host. If the container tables know the
  process, the question names the container. A rule for it has no exe and
  applies to every process. Its question starts at `port` scope, because
  there is no `program` scope.
- All connected UIs show the same questions. The first answer counts.
- With no UI connected, each question times out and its connections are
  denied.
- `--once` cannot ask. Asked connections stay dropped.

### Desktop notifications

`sockowl-notify` shows each question as a desktop notification, also when
no UI is open. It runs as your user, connects to `sockowld` like the UI,
and needs the group `sockowl` and `notify-send` (libnotify 0.8 or later).
The notification shows the program and up to 3 destinations. It has 4
buttons:

| Button | Answer |
|---|---|
| Allow 1 h / Deny 1 h | A rule for the program that ends after 1 hour, like `h` / `H` |
| Allow always / Deny always | A lasting rule for the program, like `A` / `D`. The notifier also saves the rules file. |

- If the program is unknown, the rule covers the selected destination
  only.
- The save writes all rules, also other changes that are not saved yet.
- A short notification shows the result of each answer.
- When the question goes away (an answer in a UI, or the 30 s timeout),
  a short notification replaces it.
- If the notification server shows no buttons, answer in the UI.
- When `sockowld` restarts, the notifier connects again within 5 s.
  A click on a question from before the restart does nothing: each answer
  names the question, the program and the destination, and `sockowld`
  takes it only while that question is open.
- A program that opens a port other hosts can reach also gets a
  notification (see [New listeners](#new-listeners)). `--no-listeners`
  turns these off.

Install it as a systemd user service, from the repository directory:

```sh
sudo install -o root -g root -m 0755 target/release/sockowl-notify /usr/local/bin/
install -D -m 0644 dist/sockowl-notify.service ~/.config/systemd/user/sockowl-notify.service
systemctl --user daemon-reload
systemctl --user enable --now sockowl-notify
```

### Alerts

`sockowld` can send four kinds of alerts. All are off until the rules file
(or the active profile) has an `[alerts]` table. Put it after the
`default` line, before the first `[[rule]]`:

```toml
[alerts]
rate_mb = 50          # a program above 50 MB/s (up and down together)
rate_seconds = 10     # for this many seconds in a row (default 10)
new_country = true    # a program connects to a country it never used
new_device = true     # a device that sockowld never saw joins a LAN
device_changes = true # a known device changes its address, goes offline or comes back
```

An alert goes to the journal (`sockowld: alert: ...`), the UI status line
(`ALERT: ...`) and `sockowl-notify` (`--no-alerts` turns these off).

- Rate: the traffic of all connections of a program on the counted
  interfaces. One alert per program every 10 minutes at most.
- New country: the country comes from the DB-IP file (see
  [Country and network owner](#country-and-network-owner)). Without it,
  no country alert is possible. `sockowld` keeps the pairs of program and
  country in `/var/lib/sockowl/countries.json` (root, group `sockowl`,
  0640), so a restart does not alert again.
- Without that file, the first 10 minutes only learn. A desktop reaches
  dozens of countries in its first minutes, and every one would alert.
- At most 5 country alerts per tick. Further new pairs are remembered
  without an alert.
- Each program is the exe, or the process name if the process exited
  before `sockowld` read it. Then one program can show under two names.
- With `new_country`, sockowld reads the two DB-IP files into memory
  (about 18 MB).
- New device: a MAC address that is not in `/var/lib/sockowl/devices.json`
  (see [Devices tab](#devices-tab)). Without that file, the first 2
  minutes only learn. The host itself never alerts.
- `device_changes = true`: a known device uses a new IPv4 address, goes
  offline (not seen for 15 minutes) or comes back. While sockowld learns
  (the first 2 minutes without a devices file), these alerts wait. Phones sleep often and
  then cause many of these alerts.

### New listeners

When a program binds a port that other hosts can reach, `sockowld` writes
`new listener: python3 (pid 7, /usr/bin/python3.14) on tcp 0.0.0.0:8000`
to the journal. The UI shows the line in the status line, and
`sockowl-notify` shows a notification.

- The kernel's bind hooks record each bound socket. The bound sockets at
  start are the baseline: only binds after it are new.
- Each program, protocol and port is reported once while `sockowld` runs.
- Left out: loopback and multicast addresses, and UDP ports in the
  ephemeral range (`/proc/sys/net/ipv4/ip_local_port_range`), because
  those are client sockets.
- A bound TCP socket counts, also before `listen`.
- A bind inside a container counts too, also if no port of the container
  is published.

## Packet capture

Select a row in Connections, Processes or Interfaces and press `Enter`.
sockowl opens the Capture tab and shows:

- the packet list: number, time since start, direction (↑ out, ↓ in),
  interface, source, destination, protocol, length and a summary (TCP
  flags, sequence and acknowledgment numbers, DNS queries, ARP, ICMP)
- the decoded headers of the selected packet: Ethernet, VLAN, ARP, IPv4,
  IPv6, TCP, UDP, ICMP and DNS
- a hex and ASCII dump of the bytes

Keys: `↑` `↓` `PgUp` `PgDn` `Home` select, `End` or `f` follow new packets,
`/` filter, `S` follow the TCP stream, `s` save, `c` clear, `x` stop.

`/` sets a display filter, a subset of the tcpdump syntax. Only matching
packets show, and `s` saves only those. All packets stay in memory, so a
new filter or an empty one (`/`, `Enter`, or `Esc` outside the input) shows
them again.

| Term | Matches |
|---|---|
| `tcp` `udp` `icmp` `icmp6` | IP protocol |
| `ip` `ip6` `arp` | Ethernet type |
| `port N`, `src port N`, `dst port N` | TCP or UDP port |
| `host IP`, `src host IP`, `dst host IP`, or only the address | Source or destination address |
| `net 10.0.0.0/8` | Source or destination in the network |
| `dns` `http` `tls` `quic` | Port 53, TCP 80, TCP 443, UDP 443 |

- Terms next to each other must all match: `tcp port 443`.
- `and` and `or` join terms, and `and` binds first. `not` negates the
  next term: `dns or not tcp`. Parentheses are not supported.
- The header line shows the filter and the number of shown packets.

`S` shows the payload of the TCP connection of the selected packet as
text, over the whole screen: the client (the side that sent the SYN) in
red, the server in blue. `↑` `↓` `PgUp` `PgDn` `Home` `End` scroll, `Esc`
closes.

- sockowl puts the segments of each direction together in the order they
  arrived. A retransmitted byte shows once.
- A hole shows as `[N bytes from the client missing: not captured]`: a
  packet the capture lost, a packet from before the capture started, or
  a segment longer than the 1500 bytes that the kernel copies (GRO/TSO).
- Bytes that are not printable ASCII show as `.`. TLS is encrypted, and
  the view says so in its first line. Plain protocols (HTTP, SMTP, DNS
  over TCP, Redis) are readable.
- The stream uses all captured packets, also the ones the display filter
  hides.

- A process capture follows the process. Its new connections join within
  one tick, so the first packets of a new connection (the SYN) can be
  missing.
- The kernel copies the first 1500 bytes of each packet and records the
  original length. The UI keeps up to 20 000 packets and drops the oldest.
- `s` writes `sockowl-<unix time>.pcap` to the directory where you started
  `sockowl`. Wireshark and `tcpdump -r` read it. The file has mode 0600 and
  belongs to you. sockowl never overwrites a file and does not follow a
  symlink at that name.
- Devices without a link layer (tun, wireguard) get a dummy Ethernet header
  with zero MAC addresses. Thus all packets of a capture have one pcap link
  type.
- `ring drops` counts the packets that this capture lost because the
  kernel ring buffer (8 MiB) was full.
- `x` stops the capture and keeps the packets that the kernel already
  queued.
- One capture runs at a time. All connected UIs see it.

## The daemon

### Socket and access

`sockowld` listens on `/run/sockowl/sockowl.sock`. The socket belongs to
`root:sockowl` and has mode 0660. systemd makes the directory
(`RuntimeDirectory=sockowl`), so the unit needs no write access to the rest
of `/run`. sockowld 0.2.1 and older listened on `/run/sockowl.sock`; a UI
that finds only that socket connects there and reports the version
difference. The daemon also identifies each client with `SO_PEERCRED`
and `SO_PEERGROUPS`: only root and members of the group can connect. If the
group does not exist, only root can connect.

Membership in group `sockowl` gives full control of the firewall and of the
capture. A member can:

1. Add and remove every rule, also the rules of the rules file, and save
   them to `/etc/sockowl/rules.toml`.
2. Change the default action.
3. Answer every question.
4. Capture the packets of every interface, `lo` included, and of every
   process of every user.

Thus give the group only to users who are allowed to administer the host.

The protocol is one JSON object per line (`sockowl/src/proto.rs`):

1. The client sends `Hello` with the protocol version.
2. The daemon answers with `Hello` (version, tick interval, start
   messages), then a snapshot.
3. The daemon sends a snapshot after each tick and after each change,
   captured packets as base64 strings, and status messages.
4. The client sends requests: block, remove rule, set the end time of a
   rule, save rules, answer, start and stop a capture. Each reply goes to the client that asked.

A request line can be 64 KiB at most (2 MiB for the fleet relay and
root, which may send manifest data). A malformed line, a second `Hello` or
a wrong version ends the connection. Up to 16 clients can connect. A slow
client never stops the monitor, and its memory has a limit:

- A new snapshot replaces a snapshot that the client did not read yet.
- Other lines (packets, replies, status) queue up to 256 lines or 16 MiB.
  Over that, the daemon drops the client.
- A client that reads nothing for 10 s is dropped.
- Requests wait in a queue of 64. A client that sends faster waits. The
  requests that wait together get one snapshot.

Pause, filter, sort and the capture view belong to each UI. Rules,
questions and the capture itself are shared.

### Stop and crash

- A clean stop (`systemctl stop sockowld`, `SIGTERM`, `Ctrl-C`) removes the
  socket and all programs. No rule is in force after a clean stop.
- `SIGHUP` does not stop `sockowld`. It writes a line to the journal, and the
  rules stay.
- `systemctl restart sockowld` keeps the rules in force. The stopping
  sockowld asks systemd (`systemctl list-jobs`) whether a restart job runs.
  If so, it leaves its pinned programs attached, as after a crash. The new
  sockowld loads its programs and the rules file next to them (about 3 s)
  and only then detaches the old ones. Rules that were not saved are lost.
  A restart that `sockowld` does not run as a systemd service (or a stop
  of the service) removes the rules.
- The addresses of blocked names go to `/var/lib/sockowl/host-addrs.json`
  at each stop and come back at the start, if they are less than 1 hour
  old and a host pattern still blocks the name. A program that cached its
  DNS answer sends no new answer to learn them from.

`sockowld` pins its links under `/sys/fs/bpf/sockowl`: the TC links per
interface, the cgroup hooks and the tracepoints. A pinned link stays
attached when the process ends, and it keeps its program and maps. Thus if
`sockowld` crashes or gets `kill -9`, the last rules stay in force:

- Blocks and the default action stay. In ask mode, nobody answers, and new
  outbound connections that no rule decides are dropped.
- Rules that were not saved also stay until the next start.
- Counting and hostnames stop, because nothing reads the maps.
- An interface that comes up in this time (VPN, container veth) gets no
  programs until `sockowld` runs again, 2 s later with systemd.

systemd starts `sockowld` again 2 s after a crash (`Restart=on-failure`).
The start keeps the old rules in force until the new ones are ready:

1. `sockowld` makes sure that no other `sockowld` runs.
2. It attaches the new programs and pins them in
   `/sys/fs/bpf/sockowl-new`. The old programs stay attached. A packet then
   passes only if the old and the new programs both allow it.
3. It writes the guard, the rules file and the default action.
4. It reads the open sockets and their processes from `/proc` once. It
   writes their direction and owner to the new maps. Thus connections that
   were open before the start keep their process and their direction, and
   exe rules still apply to them.
5. It removes the old pins, and the old programs detach. Then it renames
   `sockowl-new` to `sockowl`.

If the rules file has an error, `sockowld` stops at step 3 with exit code 78.
The old pins, and with them the old rules, stay in force. systemd does not
restart `sockowld` on exit code 78 (`RestartPreventExitStatus=78`). Correct
the file, then start `sockowld`. On the first start after a reboot no old
pins exist: no rule is in force until the file is correct.

On kernels before 6.6, TC programs are netlink filters and cannot be pinned.
They stay on the interface after a crash by themselves. The next start
removes them on each interface right before it attaches the new ones.

To remove the rules of a crashed daemon without a new start:

```sh
sudo rm -r /sys/fs/bpf/sockowl
```

`sudo ls /sys/fs/bpf/sockowl` and `sudo bpftool link list` show what is
pinned. The local mode (`sockowl --local`) pins nothing. When it ends, its
rules end.

### systemd unit

`dist/sockowld.service`:

- starts before `network-pre.target`, with `Type=notify`: sockowld tells
  systemd that it started only when its programs and rules are loaded
  (about 3 s), so the rules apply before the network comes up
- needs `/sys/fs/bpf` (`RequiresMountsFor`)
- restarts 2 s after a crash, but not after exit code 78 (error in the
  rules file)
- runs as root with only the capabilities it needs (`CAP_BPF`,
  `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`,
  `CAP_SYS_RESOURCE`, `CAP_CHOWN`, `CAP_FOWNER`, and `CAP_NET_RAW` for the
  ARP requests of the Devices tab).
- runs with `ProtectSystem=strict`. Only `/run/sockowl`, `/sys/fs/bpf`,
  `/etc/sockowl` (for `s` in the Rules tab) and its log and state
  directories are writable.
- has a system call filter (`@system-service`, `bpf`, `perf_event_open`),
  `RestrictAddressFamilies`, `MemoryMax=1G`, `TasksMax=64` and the other
  `Protect*` and `Restrict*` settings in the file.

The log is in the journal: `journalctl -u sockowld`.

### Profiling

`SOCKOWL_PROFILE=1` makes `sockowld` (or `sockowl --local`) write the CPU use
and the time of each step of the monitor loop to stderr every 30 s.

## Decisions

This section lists the design decisions and their reasons. `docs/REVIEW.md`
has the review that started the firewall work. `docs/REVIEW2.md` has the
second review (architecture, correctness, security) and the step that
fixed each finding. `docs/ROADMAP.md` has the phases and the commits.

### eBPF with aya, Linux only

sockowl must see every packet and every socket call, at the moment they
happen. eBPF does this without a kernel module. aya lets the kernel
programs and the user space program share one language (Rust) and one set
of types (`sockowl-common`).

### TC programs for packets, cgroup hooks for sockets

TC programs see every packet on every interface, also forwarded and
container traffic. They do not know the process. The cgroup socket hooks
know the process and see each `connect` and `sendmsg` before a packet
exists. sockowl uses both. The hooks give the owner and refuse new
connections early. TC counts bytes and drops what has no socket. Kprobes
were not used, because they need kernel structure offsets (CO-RE) that aya
does not give in a stable way.

### Pass to the next program

An allowed packet returns `TC_ACT_UNSPEC`, not `TC_ACT_OK`. Under tcx,
`TC_ACT_OK` ends the chain, and tools attached after sockowl (Cilium,
other monitors) then never run.

### Owner identity is the exe file, not the process name

Any process can set its own name with `prctl`. A rule therefore names an
exe path. The kernel gives each exe a number (`EXE_IDS`) and marks each
process that runs it (`TGID_EXE`). The exec, new-task and exit tracepoints
keep the marks current. Exe numbers are never used again, so an old mark
can never point to another exe.

At `exec`, the kernel program reads the file of the new program
(`current->mm->exe_file`) and looks up its device and inode in
`EXE_INODES`. A relative path, `..`, a symlink or `execveat` thus match.
aya gives no stable CO-RE, so sockowl reads the struct offsets from the
kernel's BTF (`/sys/kernel/btf/vmlinux`) with its own small reader
(`btf.rs`) and passes them in `TRACE_CFG`. User space learns the kernel's
device number of a file by mapping it and reading `/proc/self/maps`:
`stat` gives another number on btrfs subvolumes.

The name shown in the UI is the process name from `/proc/<pid>/comm`.
The kernel hooks record the name of the thread that made a socket, which
can be a worker thread such as `DNS Resolver #3`.

### Owner sources, best first

The kernel hooks give the owner of most connections at their first packet.
`/proc` is the fallback for sockets that existed before sockowl started. A
weaker source never replaces a stronger one. The section [Owners](#owners)
lists them.

### One verdict per connection

The kernel decides a connection on its first packet and stores the verdict
in an LRU map. Later packets do not walk the rules again. Replies use the
same verdict. This makes "allow out, deny in" possible without connection
tracking in netfilter. A rule change makes the kernel decide each
connection again. A generation number in `RULE_CFG` marks old verdicts.

### Ordered rule table, written in two halves

The kernel walks up to 256 rules with `bpf_loop`. A plain loop over 256
rules was too large for the verifier (1 million instructions). The table has
two halves. The monitor writes the new rules into the inactive half and then
switches one number. The kernel therefore never sees a half-written table.

### Fail-open for errors, lockout guard always

A packet that the parser cannot read passes, with one exception: an IPv6
packet whose upper header the parser did not reach gets the default action
of TCP and UDP. Otherwise a long chain of extension headers would pass
every rule. The lockout guard (loopback, the SSH port and session, DNS to
the system resolver, the DHCP client) is never blocked. A wrong rule
therefore never cuts the remote session that is needed to fix it.

### Rules survive a daemon crash, a clean stop removes them

A firewall that disappears with a crash protects nothing. `sockowld` pins
its links, so the last rules stay after a crash, and systemd restarts it.
A clean stop removes them, because the administrator asked for it. The
local mode (`sudo sockowl --local`) stays fail-open: it is for a quick look,
not for protection.

A start never leaves a gap. The new programs run next to the old ones
until the guard, the rules and the owners of open sockets are in place.
Only then the old pins go. A rules file with an error stops the start
(exit code 78), and the old rules stay in force. The section
[Stop and crash](#stop-and-crash) has the steps.

### Container traffic is decided where it leaves the host

On the host side of a veth or bridge, a container's outbound packet
arrives on ingress: seen from there, its direction is reversed. sockowl
therefore decides only the host's own packets on bridges and veths
(`TRANSIT_IFACES`): egress with a host socket, and ingress to a host
address (`bpf_fib_lookup` says that the kernel delivers it locally).
Forwarded container traffic passes there and gets its verdict on the
uplink egress, as outbound, with its real destination.

### The lockout guard is narrow

The guard must keep the admin in, but it must not open the host. A name
server is guarded for outbound UDP and TCP to port 53 only, so a host
that fakes the server's address gets no free pass through the inbound
rules. The SSH session is guarded for TCP to and from its address and
port. A guarded local port holds only connections that the remote host
opened: before 0.2.1 any program that bound port 22 could connect
anywhere. DHCP passes only to broadcast or multicast addresses: a program
bound to port 68 cannot reach a unicast host. Raw sockets (root, or
`CAP_NET_RAW` in a container) can still send a packet without a SYN from
a guarded port; ICMP passes too, so raw sockets are not contained anyway. DNS names count only from answers to a query this host sent, so an
unasked answer cannot put a trusted name on an address in a question.

### Ask mode drops the first packet

The kernel cannot hold a packet while a person thinks. sockowl drops the
packets of an asked connection and relies on TCP retransmits, which come
after about 1, 3, 7 and 15 s. The first UDP datagram is lost. NFQUEUE holds
packets, but it leaves eBPF and needs netfilter. It can come later.

### One question per program

A browser opens many connections at start. One question per connection gave
about 200 questions. sockowl groups the waiting connections by program and by
destination. The answer then covers the whole program, one port, one
destination, or only the waiting connections.

### Daemon and unprivileged UI

The UI parses untrusted data (packets, DNS, process names) and draws it. It
must not run as root. `sockowld` keeps everything that needs root.
Packet decoding and pcap writing run in the UI. The UI therefore gets raw
bytes and writes files as your user.

### JSON lines over a Unix socket

JSON lines are easy to read, test and debug. Captured packets travel as
base64. A binary format can come later if capture throughput needs it. The
socket file mode and `SO_PEERCRED` give two independent access checks.

### Hostnames from the kernel, not from reverse DNS

Reverse DNS often gives a CDN name or no name. sockowl reads the DNS answers
that the host itself received and the SNI of each TLS connection. These are
the names that the programs asked for. No extra DNS traffic is sent.

### Containers from their network namespaces

A container connection has no socket on the host. sockowl finds the
container processes through `/proc/*/ns/net` and reads their socket tables
from `/proc/<pid>/net/*`. A read takes about 400 ms on a host with many
containers, so a background thread does it, and only when a new connection
has no owner, at most every 10 s (every 1 s for a question). Almost all of
the time goes to the TCP tables: each read makes the kernel walk the
host's whole TCP hash table, empty buckets included, about 14 ms per
namespace. Netlink `sock_diag` walks the same buckets, so it would not be
much faster. `SOCKOWL_PROFILE=1` shows the parts of each read.

### Count each byte once

Traffic crosses veth, bridge and uplink. The totals and the graph count
only physical interfaces. The Connections and Processes tabs hide rows of
bridges and veth or vlan interfaces until you press `v`.

### CPU use

The monitor reads `/proc` as little as possible. It reads `/proc/*/fd` only
for sockets that the kernel hooks did not name, and at most every 2 s. The
exe scan runs every 10 ticks while the tracepoints run. On a host with 3630
processes and many containers in ask mode, `sockowld` uses about 16 % of one
core. Most of this is container table reads (see above).

### Many hosts (planned, not built yet)

sockowl will be able to show and control several machines from one place.
The plan is in `docs/MULTIHOST.md`, the build steps are in
`docs/MULTIHOST-IMPLEMENTATION.md`, and the diagrams are in
`docs/MULTIHOST-DIAGRAMS.md`. A machine that does not join a fleet keeps
working as today: no new port, no new process. These decisions are taken:

- Encrypted transport: Noise IK (X25519, ChaCha20-Poly1305) between hosts,
  the hub and the UIs. Each machine has its own keys; a new machine is
  admitted only after its key fingerprint is compared and signed.
- `sockowld` stays root and gets no network socket. An unprivileged relay
  carries the traffic.
- Control is explicit: a signed, hash-chained manifest says which machines
  are controllers. A new controller needs the signatures of all
  controllers and a confirmation on every host. A write that gives more
  rights needs the controller passphrase.
- Rule changes are events in a signed ledger per host. Two controllers
  that change the same rule at the same time get one success and one
  conflict with the current rules. Changes made locally on a host are
  shown to the controllers as drift with a diff.
- The ledger on each host is encrypted, not only signed. Its key is sealed
  with `systemd-creds`: with the TPM2 if the machine has one, otherwise
  with the root-only host secret. Hosts start without a passphrase and
  without a network. Root on the running host can still read it, and on
  a host without TPM2 and without LUKS a stolen disk exposes it. On fleet
  hosts the rules, profiles, connection log and usage files become
  readable by root only; members of group `sockowl` still see the current
  rules and connections through the socket.
- The hub stores its events in fjall, with each value encrypted
  (XChaCha20-Poly1305). Hashes are BLAKE3; signed data is deterministic
  CBOR. Every message type has a version that only grows.
- Anomaly detection runs on the hub: statistics first, then a small
  local model (Isolation Forest). An optional local AI model explains
  findings. Nothing goes to a hosted service.

## Limits

### Owners

The detail line under the Connections table names the source of the owner.
The sources, best first:

1. `kernel`: the process that created the flow's own socket, or connected
   or sent on it.
2. `/proc`: the process that holds the socket with the exact addresses.
3. `kernel (bind)`: the process that bound the local address (servers, UDP
   receivers). Accepted connections have no connect hook, so they get this
   source when `/proc` is too late.
4. `container /proc`: a socket in a container namespace.
5. `/proc (port)`: a guess by local port.

Limits of the `/proc` sources:

- A socket that opens and closes between two ticks (a DNS query, a short
  `curl`) without a kernel owner shows `(closed)`.
- Container sockets: on veth and bridge interfaces the match is exact
  (state `container`). On the uplink after masquerade, the match is by
  remote end and local port (state `nat`). This fails when NAT changed the
  port. A new container connection gets its owner within about 10 s.
- Rules cannot name a container, because its packets have no socket on the
  host. Ask mode names the container, but its rules have no exe.
- Listeners and unconnected UDP sockets match by port and bound address. A
  process that binds a port gets the traffic of that port.
- A socket shared after `fork` shows the first process found that holds it.
- The process name (`comm`) is not proof of identity. Use the exe path,
  the user and the unit in the detail line.

### Counting

- Traffic that crosses several interfaces shows once per interface. The
  totals count physical interfaces only. VPN traffic counts as its
  encrypted packets on the uplink.
- Forwarded traffic (router, bridge) shows as if the host sent it: on
  egress, the source counts as local.
- sockowl follows up to 2 VLAN tags and 6 IPv6 extension headers.
  Fragments after the first count with port 0 and pass. An IPv6 packet
  with more headers counts with the last header type as its protocol and
  gets the default action of TCP and UDP.
- Interface totals count from the start of the monitor, not from boot.

### Firewall

- A connection that `CONNS` forgot while it was open (map full) is decided
  again on its next packet. It can then count as opened by the other side.
  Denied inbound flows do not fill the map, but allowed ones (for example
  many new connections to a public server port) do.
- If the map of marked processes is full (8192 processes of exes that
  rules name), the status line says so, and the exe rules do not apply to
  the processes that did not fit.
- Only TCP and UDP get the default action. ICMP and other protocols pass.
- The guard covers the name servers in `/etc/resolv.conf`. If that is a
  local DNS proxy (systemd-resolved on 127.0.0.53, or a VPN client such as
  Twingate on its tun), the proxy's own upstream queries are not guarded.
  With `default = "ask"` or `"deny"`, give the proxy a rule, for example
  `process = "/usr/bin/twingated"` with `direction = "out"`. Without it,
  name lookups hang until someone answers a question for the proxy.
- In ask mode, sockowl can block the tools you work with, also an AI
  assistant in the terminal. Give them rules before you switch to ask.
- Without kernel BTF, an exe started through a symlink or a relative path
  is marked by the `/proc` scan, so it can connect for up to 10 ticks
  before its rule applies.
- Exe rules do not stop an attacker who runs with the same user id. They
  control programs that cooperate. These get around them:
  1. A copy of the binary under another path. It is a different file.
  2. `LD_PRELOAD`, or ptrace of an allowed process: own code runs in a
     process of the allowed exe.
  3. A bind mount in a user namespace that puts another file at the path
     of an allowed exe. The path checks (the `/proc` scan, and the kernel
     program when the file does not match) take it for the exe.
- Other ways out that sockowl does not stop:
  - DNS tunnels through the guarded name servers: port 53 to them is
    always allowed, and they forward any name.
  - Loopback is never blocked: an allowed local proxy (a SOCKS server,
    `ssh -D`, a browser's helper) carries the traffic of any program.
  - Rootless containers (podman with pasta or slirp4netns) send through a
    helper process on the host: rules see the helper's exe, not the
    program in the container.
  - ICMP passes, also from unprivileged ICMP sockets: data can leave in
    echo requests.
  - A program with raw sockets (root, or `CAP_NET_RAW` in a container)
    can send TCP packets without a SYN from a guarded local port; they
    count as part of an SSH session.
  - DNS over HTTPS and encrypted ClientHello hide names: see
    [Hosts tab](#hosts-tab).

## Development

### Layout

| Path | Content |
|---|---|
| `sockowl-ebpf/` | Kernel programs (`no_std`): TC, cgroup hooks, tracepoints |
| `sockowl-common/` | Types that kernel and user space share, the packet parser, the rule match |
| `sockowl/src/monitor/mod.rs` | The monitor: state, tick, owners, requests |
| `sockowl/src/monitor/ruleset.rs` | Rule edits, the rules file, exe marks, the lockout guard |
| `sockowl/src/monitor/asks.rs` | Questions from the kernel and their answers |
| `sockowl/src/monitor/hosts.rs` | Hostnames from DNS answers and TLS SNI |
| `sockowl/src/monitor/capturing.rs` | Packet capture |
| `sockowl/src/monitor/containers.rs` | Socket tables of containers |
| `sockowl/src/engine.rs` | The monitor on its clock: ticks and polls |
| `sockowl/src/daemon.rs` | `sockowld`: socket, peer check, clients |
| `sockowl/src/tui.rs`, `client.rs`, `remote.rs` | The UI: terminal loop, snapshot view, daemon connection |
| `sockowl/src/proto.rs` | Wire types: requests, snapshots, packets |
| `sockowl/src/ui/`, `app.rs` | Drawing and UI state |
| `sockowl/src/graph.rs` | Model and layout of the Graph tab |
| `sockowl/src/collector.rs`, `procmap.rs`, `netns.rs` | Flows and rates, owners from `/proc`, container namespaces |
| `sockowl/src/rules.rs`, `rulefile.rs`, `ask.rs` | Rules, the rules file, questions |
| `sockowl/src/btf.rs` | Struct offsets from the kernel's BTF |
| `sockowl/src/probe.rs` | Loads and attaches the eBPF programs, reads the maps, pins the links |
| `sockowl/src/notify.rs` | `sockowl-notify`: questions as desktop notifications |
| `dist/sockowld.service` | systemd unit |
| `dist/sockowl-notify.service` | systemd user unit for `sockowl-notify` |
| `dist/sockowl-geoip-update`, `dist/sockowl-geoip.service`, `dist/sockowl-geoip.timer` | Optional monthly download of the DB-IP Lite files |
| `sockowl/src/listupdate.rs`, `dist/sockowl-blocklists.service`, `dist/sockowl-blocklists.timer` | Optional weekly download of host block lists with a `url` |
| `docs/ARCHITECTURE.md` | Guide for new contributors: crates, modules, data flow, rule model |
| `docs/ROADMAP.md`, `docs/REVIEW.md` to `docs/REVIEW4.md` | Phases, reviews and decisions |
| `sockowl/testdata/wire-requests.jsonl` | The requests on the wire; a change needs a new `proto::VERSION` |

### Tests

CI (`.github/workflows/ci.yml`) runs clippy and the tests, then builds the
eBPF programs and runs `sudo sockowl --local --once 3` on several runner
kernels. A warning on stderr, for example a program that the verifier
refused, fails the job.

The tests run without root and without the eBPF build:

```sh
AYA_BUILD_SKIP=1 cargo test
AYA_BUILD_SKIP=1 cargo clippy --all-targets -- -D warnings
```

A binary built with `AYA_BUILD_SKIP=1` has no eBPF object and refuses to
run. Tests of the monitor use a fake kernel (`Fake` in
`sockowl/src/monitor/tests.rs`).

The multi-node harness (`sockowl-harness`) runs real binaries in network
namespaces and needs root. Its tests are `#[ignore]` in `cargo test`.
Run them with `sockowl-harness/run.sh`, which builds as you and runs
only the test binaries with `sudo`. CI runs them in the `harness` job.

For a change to the kernel programs, run `cargo build --release` and read
the object with `llvm-objdump`. Make sure that:

- no instruction uses `r11`. A function with more than 5 arguments spills
  into it, and the verifier refuses the program.
- the stack of each program, with its subprograms, fits in 512 bytes.
- the cgroup hooks return only 0 or 1.
- no BPF function (`#[inline(never)]`) returns more than one register.
  An `Option<u32>` needs two, and the verifier refuses it with
  `R2 !read_ok`.

After a live start, read `journalctl -u sockowld`. A program that the
verifier refused shows there as a warning, for example "exec tracking
off", and sockowld runs on without it.

### Screenshots

`sockowl-demo` stands in for `sockowld`: it serves made-up connections,
rules, captured packets, logs, usage and devices over the real protocol,
so the real UI draws them. It is built only with the feature `demo`, and
the packages do not contain it. `docs/screenshots/screenshots.tape` makes
every screenshot, and `docs/demo.tape` the animated demo at the top, with
[vhs](https://github.com/charmbracelet/vhs) (needs `ttyd`):

```sh
cargo build --release
cargo build --release -p sockowl --features demo --bin sockowl-demo
vhs docs/screenshots/screenshots.tape
vhs docs/demo.tape
```

To look around in the demo yourself:

```sh
target/release/sockowl-demo /tmp/sockowl-demo &
target/release/sockowl --socket /tmp/sockowl-demo/demo.sock
```

The demo ignores every request: blocking, rules and captures change
nothing.

### Without the daemon and without sudo

The local mode can run without sudo through file capabilities. Use the
daemon instead where you can.

| Capability | Why |
|---|---|
| `cap_bpf` | load programs, create maps |
| `cap_net_admin` | attach TC programs, add `clsact` |
| `cap_perfmon` | attach tracepoints, fewer verifier limits |
| `cap_sys_ptrace` | read `/proc/<pid>/fd` links of other users' processes |
| `cap_dac_read_search` | list `/proc/<pid>/fd` of other users' processes |

Do not set these capabilities on a file in `target/` or in a directory that
your user can write. Each person who can run the binary can read every
packet on the host. A rebuild removes the capabilities, and a writable file
can be replaced. Install a root-owned copy that only one group can run:

```sh
sudo install -o root -g sockowl -m 0750 target/release/sockowl /usr/local/bin/sockowl-local
sudo setcap cap_bpf,cap_net_admin,cap_perfmon,cap_sys_ptrace,cap_dac_read_search+ep /usr/local/bin/sockowl-local
sockowl-local --local
```

This capability set comes from the kernel checks. It was not tested
without root.

## License

sockowl is licensed under either of the [MIT license](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option. The eBPF programs in
`sockowl-ebpf` declare `Dual MIT/GPL` to the kernel, because some kernel
helpers that they call are only available to GPL-compatible programs. The
DB-IP databases have their own license (see
[Country and network owner](#country-and-network-owner)).
