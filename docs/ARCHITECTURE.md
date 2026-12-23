# Architecture

A guide for new contributors. It shows where the code is and how the parts
work together. The README describes what sockowl does. This file describes
how the code does it.

## Crates

```
sockowl-common   shared types and the packet parser (no_std)
sockowl-ebpf     kernel programs (aya, no_std)
sockowl          user space: library and five binaries
```

### `sockowl-common`

Types that the kernel programs and user space share: `ConnKey`, `FlowKey`,
`RuleEntry`, the constants, and the packet header parser. The parser reads
bytes through `PacketSource`. In the kernel it uses `bpf_skb_load_bytes`. In
host tests it reads a slice. The same code runs in both places.

### `sockowl-ebpf`

The kernel programs, built with aya.

- TC ingress and egress: both call `handle`, which parses the packet, counts
  it per flow and asks `packet_denied`, which calls `decide`.
- cgroup hooks: `connect4/6`, `sendmsg4`, `sock_create`, `post_bind4/6` and
  `sock_release`. They record which process owns a socket and decide new
  outbound connections.

Main maps:

| Map | Content |
|---|---|
| `FLOWS` | Byte counters per flow and CPU |
| `CONNS` | Verdict and state per connection (`ConnKey` to `ConnState`) |
| `RULES` | The rule table, two halves |
| `RULE_CFG` | Active half, rule count per half, default action, generation |
| `GUARD` | Endpoints that are never blocked |
| `HOST_BLOCKS` | Blocked addresses of host blocks |
| `SOCK_OWNER` | Process that owns a socket |
| `ASKS`, `DENIES` | Ring buffers to user space: questions and denied connections |
| `PACKETS`, `NAMES` | Ring buffers for the capture and for DNS/SNI names |

### `sockowl`

The user-space library and these binaries:

| Binary | Role |
|---|---|
| `sockowld` | Daemon. Runs the monitor as root and serves UIs on a socket |
| `sockowl` | Terminal UI. Talks to `sockowld`, or runs the monitor itself with `--local` |
| `sockowl-notify` | Desktop notifications for ask-mode questions |
| `sockowl-demo` | Fake daemon with made-up data (feature `demo`) |
| `sockowl-blocklist-update` | Downloads host block lists |

`sockowl/build.rs` builds `sockowl-ebpf` and embeds the object.

- `SOCKOWL_EBPF_TOOLCHAIN` pins the nightly toolchain for that build.
- `AYA_BUILD_SKIP=1` writes an empty placeholder instead. Tests then run
  without `bpf-linker`. `Probe::load` refuses such a binary with a clear
  error.

## User-space modules

All paths are under `sockowl/src/`. Each file has a top doc comment.

| Module | Role |
|---|---|
| `probe.rs` | Loads the eBPF object, attaches the programs, reads and writes the maps |
| `monitor/mod.rs` | `Monitor`: probe, flows, owners, rules, names, questions. `tick` and `request` |
| `monitor/ruleset.rs` | Rule edits, the rules file, exe marks, the lockout guard |
| `monitor/asks.rs` | Questions from the kernel and their answers |
| `monitor/logging.rs` | Feeds the connection log |
| `monitor/hosts.rs` | Hostnames from DNS answers and TLS SNI |
| `monitor/capturing.rs`, `containers.rs`, `alerts.rs`, `listen.rs` | Capture, container sockets, alerts, new listeners |
| `engine.rs` | `Engine`: the monitor on its clock. Local mode and the daemon both use it |
| `daemon.rs` | `sockowld`: socket, peer check, clients |
| `remote.rs` | The UI's connection to `sockowld` |
| `proto.rs` | Wire types: `Request`, `Snapshot`, packets, `VERSION` |
| `client.rs` | `Client`: the latest snapshot, and the step from an action to a `Request` |
| `app.rs` | `App` (UI state), `Modal`, `Action`, key handling |
| `ui/` | Drawing with ratatui, one file per group of tabs |
| `graph.rs` | Model and layout of the Graph tab |
| `rules.rs` | The rule model and `Rules::upsert` |
| `rulefile.rs` | The rules file (TOML) |
| `rulemenu.rs` | The lines of the rule menu |
| `procmap.rs` | Owners of sockets from `/proc` |
| `collector.rs` | Cumulative counters to rates and history |
| `tui.rs` | Terminal loop and the `--once` table |

## Data flow

```
kernel maps -> Monitor::tick -> Snapshot -> daemon -> socket -> Client::apply -> App -> ui::draw
key -> App::on_key -> Action -> Client::action -> Request -> Monitor::request -> status reply
```

Reading the kernel:

1. `Monitor::tick` reads the maps through `Probe`, joins flows with owners
   and names, and builds a `Snapshot`.
2. `sockowld` sends the snapshot as one JSON line on
   `/run/sockowl/sockowl.sock`. The UI sends `Request` lines the same way.
3. `Client::apply` stores the snapshot. `ui::draw` renders `App` and
   `Client`.

Sending a command:

1. `App::on_key` turns a key into an `Action`, or `None`.
2. `Client::action` turns the action and the selected row into a `Request`.
3. `Monitor::request` runs it and returns a status line for the UI.

Local mode (`sockowl --local`) runs the same `Engine` in the UI process. No
socket is involved.

### The wire protocol

- `proto::VERSION` must be equal on both sides. The daemon refuses a UI with
  another version.
- A golden test pins the requests: `sockowl/testdata/wire-requests.jsonl`.
  If you change a request, raise `proto::VERSION`. Then write the file
  again with `UPDATE_WIRE=1 AYA_BUILD_SKIP=1 cargo test`.

## Rule model

- The rule table is ordered. The first match wins. The kernel walks it with
  `bpf_loop`.
- The table has two halves. User space writes the inactive half and then
  flips `CFG_ACTIVE`. A packet never sees a half-written table.
- `Monitor::change_rules` is all or none. If writing the kernel table fails,
  the old rules come back (rollback).
- `Rules::upsert` is the one path for every rule that a UI makes. It takes a
  `RuleTime` (for how long) and a `Place` (`Top` or `Bottom`).
- Toggles (block or allow a program) are rules too.
- Host blocks work on addresses. A name blocks the addresses that a trusted
  resolver answered for it. They go to `HOST_BLOCKS`.
- The lockout guard (`GUARD`) keeps you connected. It covers the local SSH
  port (inbound only), the resolver and DHCP.
- The default action is `allow`, `deny` or `ask`.
- Ask mode: a new outbound connection that no rule decides gets a question.
  The kernel drops the first packet. The UI answers. The next retransmit
  passes.

A rule change bumps a generation number in `RULE_CFG`. The kernel then
decides each connection again.

## Build and test

```sh
AYA_BUILD_SKIP=1 cargo test
AYA_BUILD_SKIP=1 cargo clippy --all-targets --features sockowl/demo -- -D warnings
cargo build --release
```

- The first two run without root and without `bpf-linker`.
- `cargo build --release` builds the eBPF object. It needs `bpf-linker` and
  a nightly toolchain with `rust-src`.
- The monitor tests use a fake kernel (`Fake` in
  `sockowl/src/monitor/tests.rs`).

CI (`.github/workflows/ci.yml`) runs clippy and the tests. Then it builds the
eBPF programs and runs `sockowl --local --once 3` as root on these runners:

| Runner | Kernel |
|---|---|
| Ubuntu 22.04 | 6.8 |
| Ubuntu 24.04 | 7.0 |
| Ubuntu 24.04 arm (aarch64) | 7.0 |

The verifier of each kernel must accept every program. It limits a program
to 1 million instructions. Kernels differ: a change before the rule walk
once failed on 7.0 only. After an eBPF change, wait for all three jobs.

## Reviews

The reviews are in `docs/`: `REVIEW.md`, `REVIEW2.md`, `REVIEW3.md` and
`REVIEW4.md`. `docs/ROADMAP.md` lists the phases.
