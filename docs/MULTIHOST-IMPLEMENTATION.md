# Implementation plan: many hosts

Status: plan only. Nothing here is built yet.

This file splits the design in [MULTIHOST.md](MULTIHOST.md) into steps.
Each step is one pull request of about 1 to 4 days of work. The design is
the source of truth: when this file and the design differ, the design
wins, and this file is fixed. Diagrams: [MULTIHOST-DIAGRAMS.md](MULTIHOST-DIAGRAMS.md).
The D1 finding: [REVIEW4.md](REVIEW4.md).

## How to work

- One step is one branch and one pull request into `main`. `main` is
  protected: a pull request is required, commits must be signed, and
  force push is not allowed. Never push to `main` directly.
- Branch names are `feature/<slug>`: lowercase, at most 24 characters,
  no dots. Each step names its branch.
- Make one signed commit (`git commit -S`) per finished task of a step.
  A task is finished when its tests pass.
- Before each commit:

  ```sh
  AYA_BUILD_SKIP=1 cargo test
  AYA_BUILD_SKIP=1 cargo clippy --all-targets --features sockowl/demo -- -D warnings
  ```

- Before each pull request, also build the release with the eBPF part:

  ```sh
  SOCKOWL_EBPF_TOOLCHAIN=nightly-2026-12-15 cargo build --release
  ```

- A step that changes kernel code, the `GUARD` map, the rule tables or
  the probe gets a live check as root on a real machine before merge.
  The step says so under "Risks". The person runs it; the pull request
  states the result.
- Single-host users must keep working after every step. A machine
  without `/etc/sockowl/fleet/` starts no relay, opens no port and
  behaves as today. Fleet code in `sockowl` is behind the cargo feature
  `fleet` (off by default) until step S28. New binaries live in new
  crates and are not installed by the existing packages until the admin
  enables them.
- New crates go into `[workspace] members` and `default-members` in the
  root `Cargo.toml`, so `cargo test` runs them. They never depend on
  `aya` or `ratatui`. Exception: `sockowl-desktop` (`docs/DESKTOP-UI.md`)
  is never in `default-members`, so `cargo test` and the release build
  need no Slint; its own CI job is a required check.
- Golden files are never changed after a release. A changed type gets a
  new version and a new golden file.
- Every state change goes through one transition function with a
  bit-mask table (step S06). A step that adds a stateful part adds its
  table and its exhaustive test.
- Open questions that come up during a step go to the pull request and
  to the "Open questions" of the design, not into silent choices.

## All steps

| Id | Title | Phase | Depends on | Size |
|---|---|---|---|---|
| S01 | `sockowl-proto` crate, versioned types, golden harness | D1 | – | M |
| S02 | Wire structs for requests and the hello | D1 | S01 | M |
| S03 | Wire structs for snapshots and replies, raw string type | D1 | S02 | L |
| S04 | Event envelope and stream primitives | D1 | S01 | M |
| S05 | `sockowl-fleet`: signing with context prefixes, key files | D1 | S04 | M |
| S06 | State machine framework | D1 | S01 | M |
| S07 | Logs and usage over the protocol | 1 (local) | S03 | M |
| S08 | Rule `origin` field | 1 (local) | S03 | S |
| S09 | Ask ids with boot nonce, content-bound answers and removals | 1 (local) | S03 | M |
| S10 | Fleet guard entries, `DIR_OUT` only | 1 (local) | – | S |
| S11 | Multi-node netns test harness | 1 | S03 | M |
| S12 | Transport: Noise IK, `mac1`, TAI64N | 1 | S01 | M |
| S13 | Transport: frames, padding, steady rate | 1 | S12 | M |
| S14 | Network message types, hello negotiation, deltas | 1 | S03, S04, S13 | L |
| S15 | Keys and the static genesis manifest (`fleet init`) | 1 | S05, S06 | M |
| S16 | `sockowld` fleet requests and the relay peer uid | 1 | S10, S15 | M |
| S17 | `sockowl-relay` | 1 | S14, S16 | M |
| S18 | Minimal `sockowl-hub` with its store | 1 | S14, S15 | L |
| S19 | Phase 1 acceptance, packaging and CI | 1 | S11, S17, S18 | M |
| S20 | Manifest chain and the version floor | 1b | S19 | M |
| S21 | Host ledger, revision and replay | 1b | S07, S08, S20 | L |
| S22 | Write transaction with the prepared half, crash tests | 1b | S21 | M |
| S23 | Signed writes: checks, classes, content binding | 1b | S09, S22 | L |
| S24 | `base_rev`, ack, conflict, new requests, `fleet write` | 1b | S23 | M |
| S25 | State statements, head beacons, head lag | 1b | S23 | M |
| S26 | Drift and baseline | 1b | S24 | M |
| S27 | Registration: invite, join, code comparison | 1b | S20 | L |
| S28 | Binding, re-registration, member states, problems | 1b | S27 | M |
| S29 | Proposals, signatures and local approvals | 1b | S28 | L |
| S30 | Liveness, dormancy, member expiry and renewal | 1b | S29 | M |
| S31 | Suspension, removal, objection, frozen removal format | 1b | S30 | L |
| S32 | Forks, equivocation and resolution | 1b | S31 | M |
| S33 | Epoch keys and ledger copies on controllers | 1b | S30, S31 | M |
| S34 | Recovery and out-of-band delivery | 1b | S32 | L |
| S35 | Model check and phase 1b acceptance | 1b | S33, S34 | M |
| S36 | Hub history as fjall projections, retention | 3 | S35 | M |
| S37 | History reads, backup and restore, hub budget | 3 | S36 | M |
| S38 | UI session to the hub, one state per host | 2 | S35 | M |
| S39 | Host column, host filter, ids with a host part | 2 | S38 | M |
| S40 | Signing in the UI, copy rule to all hosts, remote asks | 2 | S39 | L |
| S41 | Fleet graph | 2 | S39, S37 | M |
| S42 | `sockowl-notify` on the hub, phase 2 acceptance | 2 | S40, S41 | S |
| S43 | `sockowl-aggregator`: admission and channels | 3b | S35 | L |
| S44 | Aggregators in the manifest, guard, problems, graph | 3b | S43, S41 | M |
| S45 | Findings stream, Anomalies tab, signals 1 to 3 | 4 | S37 | M |
| S46 | Signals 4 to 9 | 4 | S45 | M |
| S47 | `expected` marks and the false-alarm budget | 4 | S46 | M |
| S48 | Features, `sockowl-train`, Isolation Forest | 4b | S47 | M |
| S49 | Poisoning defenses and quality harness | 4b | S48 | M |
| S50 | `sockowl-triage` unit | 5 | S47 | M |
| S51 | Triage in the UI, daily summary, questions | 5 | S50 | S |

Steps with the same dependencies can run in parallel. For example S04,
S05 and S06 after S01, and S07 to S10 after S03.

## Milestones

| After | What works for the user |
|---|---|
| S06 | Release 1 (migration step 1). Nothing visible changes. Wire types have their own crate and golden files. `proto::VERSION` goes up once: daemon, UI and notifier must be updated together. |
| S10 | Release 2 (migration step 2). Over SSH (phase 0), the Log and Usage tabs now show the remote machine. Rules show who made them (`origin`). Ask answers and rule removals are bound to their content. |
| S19 | Hosts send encrypted data to a minimal hub with a static genesis manifest. `sockowl fleet status` shows sessions and metrics. No writes yet. Opt-in only. |
| S28 | A fleet with one controller: register hosts with a code comparison, sign rule writes with `sockowl fleet write`, see conflicts, drift and diffs. The `fleet` feature is on by default from here; a machine still needs a fleet config to use it. |
| S35 | Full fleet trust: more than one controller, proposals, dormancy, suspension and removal, forks, ledger copies, recovery, out-of-band delivery. Phase 1b acceptance passes. |
| S37 | The hub keeps history over restarts, with backup and restore. |
| S42 | One TUI for many hosts: merged and single views, signing in the UI, `copy rule to all hosts`, remote ask prompts, the fleet graph, the notifier on the hub. |
| S44 | Site aggregators: hosts of one site reach the hub through one entry point that cannot read their data. |
| S47 | Anomalies tab with statistical findings, reasons and `expected` marks. |
| S49 | Isolation Forest score next to the statistics, only if it passes the quality harness. |
| S51 | Optional AI triage with a local model: explanation, severity and daily summary. |

## Phase D1 – The wire crate

Acceptance for the phase (design): wire types in their own crate, golden
files pass, no behavior change.

### S01 – `sockowl-proto` crate, versioned types, golden harness

- Goal: a new crate that holds wire types with an explicit type name and
  version, and a test harness for golden files per type and version.
- Branch: `feature/proto-crate`. Depends on: –. Size: M.
- Touches: new `sockowl-proto/Cargo.toml`, `sockowl-proto/src/lib.rs`,
  `sockowl-proto/src/version.rs`, `sockowl-proto/src/limits.rs`,
  `sockowl-proto/src/golden.rs` (test only), `sockowl-proto/testdata/`;
  root `Cargo.toml`.
- Tasks:
  - Crate with `serde` only. No `aya`, no `ratatui`, no `std::net`
    sockets.
  - Trait `Versioned { const TYPE: &str; const VERSION: u16; }`.
  - Trait `Upcast` with a pure function from version N to N+1. A helper
    chains upcasters up to the current version, in memory only.
  - Per type: one struct per version (`FooV1`, ...) and one enum for the
    current in-memory form.
  - `limits.rs`: frame size, total update size, string length, list
    length, nesting depth, as constants used by every decoder.
  - Golden harness: for each type and version a file under
    `sockowl-proto/testdata/<type>/v<N>.<ext>`. The test decodes every
    file, upcasts it to the current version and compares it with an
    expected value. A second test encodes the current version and
    compares the bytes with its golden file.
- Tests and acceptance: harness tests with one example type; a changed
  field without a new version fails the test (check with a deliberate
  change in a test-only type).
- Proto and versions: none on the wire yet.
- Risks: keep the crate small. Do not move logic into it, only types,
  limits and pure conversions.

### S02 – Wire structs for requests and the hello

- Goal: `ToDaemon`, `Request` and the hello become explicit wire structs
  in `sockowl-proto`, separate from the internal types.
- Branch: `feature/proto-requests`. Depends on: S01. Size: M.
- Touches: `sockowl-proto/src/local.rs` (new); `sockowl/src/proto.rs`,
  `sockowl/src/client.rs`, `sockowl/src/daemon.rs`,
  `sockowl/src/bin/sockowl-notify.rs`; `sockowl/Cargo.toml`;
  `sockowl/testdata/wire-requests.jsonl` moves to
  `sockowl-proto/testdata/request/v1.jsonl`.
- Tasks:
  - Wire structs for every `Request` variant (`ToggleBlock`,
    `RemoveRule`, `SetRuleTimer`, `BlockHost`, `RemoveHost`,
    `ReloadBlocklists`, `LoadProfile`, `SaveRules`, `Answer`,
    `StartCapture`, `StopCapture`, `ScanDevices`, `WakeDevice`,
    `CheckPorts`, `SetLimit`, `AddRules`), with their own copies of
    `BlockTarget`, `Scope`, `Answer`, `Match`, `Action`, `RuleTime`,
    `Place`, `Target`.
  - `From`/`TryFrom` conversions in `sockowl/src/proto.rs`. Internal
    types stop deriving the wire format where the wire struct replaces
    them.
  - Unknown fields are refused (`deny_unknown_fields`).
  - The test `wire_format_matches_the_version` moves into the golden
    harness.
- Tests and acceptance: every request in the old golden file decodes to
  the same internal value as before; the daemon tests in
  `sockowl/src/monitor/tests.rs` pass unchanged.
- Proto and versions: type `sockowl/local/request` v1, `sockowl/local/hello`
  v1. `proto::VERSION` goes from 14 to 15 in S03, once for D1.
- Risks: serde attribute drift between the old and the new struct. The
  golden file is the check.

### S03 – Wire structs for snapshots and replies, raw string type

- Goal: `ToClient`, `Snapshot` and everything inside them become wire
  structs. Remote strings get an opaque type that becomes display text
  only through one cleaning function.
- Branch: `feature/proto-snapshot`. Depends on: S02. Size: L.
- Touches: `sockowl-proto/src/local.rs`, `sockowl-proto/src/rawstr.rs`
  (new); `sockowl/src/proto.rs`, `sockowl/src/text.rs`,
  `sockowl/src/collector.rs`, `sockowl/src/ifaces.rs`,
  `sockowl/src/rules.rs`, `sockowl/src/ask.rs`, `sockowl/src/devices.rs`,
  `sockowl/src/dnslog.rs`, `sockowl/src/monitor/listen.rs`,
  `sockowl/src/remote.rs`, `sockowl/src/client.rs`.
- Tasks:
  - Wire structs for `ToClient` (`Hello`, `Error`, `Snapshot`, `Packets`,
    `Reply`, `Status`, `Listener`, `Alert`, `Dns`), `Snapshot`,
    `CaptureInfo`, `RawPacket`, and the parts of `Collector`, `Names`,
    `Rules`, `Prompt`, devices and `DnsEntry` that go on the wire.
  - `RawStr`: holds bytes, can be stored and sent back as bytes, and has
    no `Display`. The only way to text is `RawStr::shown()`, which calls
    `sanitize` (moved from `sockowl/src/text.rs` into the crate;
    `text::sanitize` re-exports it).
  - Use `RawStr` for program paths, command lines, DNS names, SNI,
    comments and interface names in the wire structs.
  - Bump `proto::VERSION` to 15.
- Tests and acceptance: golden files per type; a test lists every string
  field of the wire structs and checks that it is `RawStr` (design:
  "Untrusted data", layer 1); the M11 path back-mapping test still
  passes; the demo (`sockowl-demo`) shows the same screens.
- Proto and versions: `sockowl/local/to-client` v1, `sockowl/local/snapshot`
  v1. One `proto::VERSION` bump for D1.
- Risks: large diff. Split into two commits per area (snapshot, then
  replies). Snapshot size must not grow; measure with the demo.

### S04 – Event envelope and stream primitives

- Goal: the event envelope and the stream rules of the design, as pure
  code without network or keys.
- Branch: `feature/event-envelope`. Depends on: S01. Size: M.
- Touches: `sockowl-proto/src/event.rs`, `sockowl-proto/src/cbor.rs`,
  `sockowl-proto/src/stream.rs` (new); `sockowl-proto/Cargo.toml`
  (`ciborium`, `blake3`).
- Tasks:
  - `Envelope { type, version, stream, seq, prev, causation, issued_at,
    body, sig }`. `StreamId` for `manifest`, `ledger/<host>`,
    `alive/<controller>`, `telemetry/<host>`, `findings`,
    `audit/<member>`.
  - Deterministic CBOR with the `ciborium` crate (design "Streams and
    events"): definite lengths only, map keys sorted by their encoded
    bytes, shortest form for integers and lengths, no duplicate keys, no
    floats in signed or hashed data. The decoder refuses bytes that break
    a rule and keeps the original bytes of signed structures; they are
    never encoded again.
  - BLAKE3 (`blake3` crate, 32 bytes) for `prev`, rule-set hashes,
    content hashes, the fleet fingerprint, the manifest chain and the
    join code; record it in a golden file.
  - `StreamReader`: keeps the last `seq` per stream; a gap returns "ask
    for the missing events" and applies nothing; a duplicate
    `(stream, seq)` is dropped; a wrong `prev` stops the stream.
  - Unknown versions: in a forever stream the reader stops at that `seq`
    and keeps the event; in telemetry the event is dropped and counted.
  - `Fold` trait: state is a fold over events; a snapshot cache names
    the `seq` it includes.
- Tests and acceptance: invariant 4 (`seq = previous + 1`, correct
  `prev`) as a property test; gap, duplicate and reorder tests; unknown
  version tests for both stream kinds; golden files for the envelope; a
  non-canonical encoding (indefinite length, unsorted keys, long integer
  form) is refused.
- Proto and versions: `sockowl/event/envelope` v1.
- Risks: the CBOR rules and BLAKE3 are permanent for forever streams.
  `ciborium` does not sort map keys by itself: the encoder wrapper must
  do it, and the golden files check it.

### S05 – `sockowl-fleet`: signing with context prefixes, key files

- Goal: Ed25519 signing and checking of signed structures, bound to the
  context string and the fleet fingerprint, and safe key files.
- Branch: `feature/fleet-signing`. Depends on: S04. Size: M.
- Touches: new `sockowl-fleet/Cargo.toml`, `sockowl-fleet/src/lib.rs`,
  `sockowl-fleet/src/sign.rs`, `sockowl-fleet/src/keyfile.rs`; root
  `Cargo.toml`.
- Tasks:
  - `ed25519-dalek` and `argon2`. A `Signed<T>` keeps the signed bytes as
    received.
  - The first two CBOR keys are always `ctx` and `fleet`. A `Context`
    enum lists every context of the table "Signed structures"
    (`sockowl/manifest/v1` ... `sockowl/model/v1`). A key type is tied
    to the contexts it may sign (host key, request key, controller key,
    recovery key), so a host key cannot sign a manifest change.
  - Key files: plain secret files with a mode check (refuse if others
    can read them), and Argon2id passphrase files for the controller,
    data and recovery keys.
  - Path fields shown with every non-ASCII byte and control character
    escaped (`\u{…}`), as one function for all signing prompts.
- Tests and acceptance: a signature with the wrong context, the wrong
  fleet or the wrong key type fails; a key file with mode 0644 is
  refused; the Cyrillic `і` example shows as `\u{456}`; golden files per
  context with fixed test keys.
- Proto and versions: the context strings are the type and version pairs
  of the design.
- Risks: never log secret key bytes. Zero keys on drop.

### S06 – State machine framework

- Goal: one way to write every state machine: typestate inside Rust,
  bit-mask tables at the boundaries, forbidden masks, and exhaustive
  tests.
- Branch: `feature/state-machines`. Depends on: S01. Size: M.
- Touches: new `sockowl-proto/src/fsm.rs`, `sockowl-proto/src/fsm/tables.rs`.
- Tasks:
  - A state is one bit in a `u32`. `NEXT: [u32; N]` per machine;
    `allowed = NEXT[from.index()] & to.bit() != 0`. `const` tables, no
    loops.
  - One `u32` state word with separate fields, one bit per state (design
    "Encoding"): membership bits 0 to 8 (`INVITED`, `PENDING`, `ACTIVE`,
    `EXPIRING`, `EXPIRED`, `SUSPENDED`, `REMOVED`, `OBJECTING`,
    `DORMANT`), liveness bits 9 to 11 (`ONLINE`, `OFFLINE`, `SLEEPING`),
    flags bits 12 to 15 (`DRIFT`, `PENDING_CHANGE`, `FROZEN`,
    `RECOVERY_PENDING`), role bit 16 (`CONTROLLER`; a controller word
    takes only Controller events, any other word only Member events),
    bits 17 to 31 reserved and 0. Rule masks, for example
    `SIGN_STATES = ACTIVE | EXPIRING` and `NO_SIGN_FLAGS = FROZEN`.
  - `FORBIDDEN` masks checked after every transition (for example
    `REMOVED` with `DRIFT` or `PENDING_CHANGE`, more than one membership
    or liveness bit, a reserved bit). A hit refuses the transition.
  - One `transition(from, event) -> Result<State, Refused>` per machine.
    A reader that finds an illegal transition in a stream marks the
    stream corrupt.
  - Tables for Member, Controller, Liveness, Proposal, Recovery and the
    write transaction (Received, Verified, Prepared, Committed, Applied,
    Stuck, Saved, Acked, Refused, Conflict), from the design table.
  - Typestate helpers: `Controller<Active>` has `sign()`,
    `Controller<Dormant>` does not.
  - A macro or generic test that runs all states times all events.
- Tests and acceptance: exhaustive test per machine: every result is an
  allowed state or `Refused`, and the forbidden mask never matches; a
  compile-fail test (doc test with `compile_fail`) for `sign()` on a
  dormant controller.
- Proto and versions: the bit layout of the state word is a wire format:
  golden file `sockowl-proto/testdata/state-word/v1`.
- Risks: a new state later needs a free bit; 15 bits (17 to 31) are
  reserved. If they run out, the word gets a new layout (for example a
  `u64`) in a new version of the golden file, `state-word/v2`.

## Phase 1 – Local changes first (migration step 2)

These steps change the local protocol and the rules file. They need no
network code. They ship together as release 2.

### S07 – Logs and usage over the protocol

- Goal: the UI gets the connection log and the usage data from the
  daemon socket, not from local files.
- Branch: `feature/logs-over-proto`. Depends on: S03. Size: M.
- Touches: `sockowl-proto/src/local.rs`; `sockowl/src/connlog.rs`,
  `sockowl/src/usage.rs`, `sockowl/src/monitor/logging.rs`,
  `sockowl/src/daemon.rs`, `sockowl/src/client.rs`, `sockowl/src/tui.rs`,
  `sockowl/src/main.rs`, `sockowl/src/ui/logs.rs`, `sockowl/src/demo.rs`.
- Tasks:
  - New `ToClient` messages for connection log events (opened, closed,
    bytes, DNS answer, program and parent) as they happen, and for usage
    rows. A new client first gets the recent entries, as `Dns` does.
  - Light clients (`sockowl-notify`) do not get them.
  - The TUI reads the Log and Usage tabs from the socket. `--log` and
    `--usage` stay only for `--local`.
  - The daemon keeps writing the files as today.
- Tests and acceptance: over an SSH forward of the socket (phase 0) the
  Log and Usage tabs show the remote machine; `--local` still reads
  files; the demo shows log and usage rows.
- Proto and versions: `sockowl/local/log-event` v1, `sockowl/local/usage`
  v1; `proto::VERSION` 16. Release note: scripts that pass `--log` or
  `--usage` to the TUI break.
- Risks: the log rate on a busy host. Batch per tick and cap the batch.
- As built: a log event carries the hostname of the remote address (TLS
  server name or DNS answer); the DNS answers themselves stay in their
  own `Dns` lines with their own catch-up, so they are not sent twice.
  The two new `ToClientV1` variants (`Log`, `Usage`) are appended to the
  golden file `sockowl/local/to-client/v1.jsonl` instead of a
  `to-client` v2: no release has shipped that file yet, and
  `proto::VERSION` 16 refuses older peers. A daemon with `--no-log` or
  `--no-usage` sends no events or usage. The cap is
  `connlog::MAX_BATCH` (1000 events per tick); the rest are dropped and
  counted in a status message, at most once per `connlog::DROP_REPORT`
  (60 s). `--usage` is refused only when the UI connects to sockowld
  (checked after that choice, so a root UI without sockowld still takes
  it). `--log` stays allowed: with sockowld it names the file for the
  rule suggestions, which use the received events only when the file
  cannot be read.

### S08 – Rule `origin` field

- Goal: every rule records who made it.
- Branch: `feature/rule-origin`. Depends on: S03. Size: S.
- Touches: `sockowl/src/rules.rs` (`Rule`), `sockowl/src/rulefile.rs`,
  `sockowl/src/monitor/ruleset.rs`, `sockowl/src/monitor/asks.rs`,
  `sockowl/src/learn.rs`, `sockowl/src/rulemenu.rs`,
  `sockowl/src/ui/rules.rs`, `sockowl-proto/src/local.rs`.
- Tasks:
  - `Origin`: `Local { user }`, `Ask { user }`, `Learn { user }`,
    `File`, `Controller { name }`, `Auto { cause }`. The user comes from
    the peer uid of the request.
  - `rules.toml` without the field loads; a missing field means `local`.
  - Set it on `AddRules`, `Answer`, `ToggleBlock`, learn mode and file
    load. Show it in the rule details.
- Tests and acceptance: an old `rules.toml` loads unchanged and saves
  with `origin`; each path sets the expected origin.
- Proto and versions: new field in the rule wire struct: `sockowl/local/snapshot`
  v2 with an upcaster from v1 (origin `local`).
- Risks: none beyond the rules file format.
- As built: `rules::Origin` with the six variants. The user is the name
  of the socket peer's uid (SO_PEERCRED, looked up in `/etc/passwd` once
  per connection), or the uid as a number if it has no name; in local
  mode the effective user of the UI. `AddRules` names its source
  (`RuleSource::Local` or `Learn`, open for more such as an import); the
  daemon adds the user: `local:<user>` or `learn:<user>`. The client never
  sends a user. Place and source are independent: learning mode sends
  `Learn` at the end, the rule menu `Local` on top. `ToggleBlock` is
  `local:<user>`, `Answer` with a rule `ask:<user>`. A rule that
  `upsert` keeps keeps its origin. In `rules.toml` the field is text:
  `local`, `local:j`, `ask:j`, `learn:j`, `file`, `controller:<name>`,
  `auto:<cause>`; `s` always writes it. "File load" keeps the origin
  from the file, and a rule without one is `local` with an empty user
  (shown as `local`), as the acceptance asks. Nothing sets `File`,
  `Controller` or `Auto` yet: `file` is for the ledger's detection of an
  edit outside sockowl (the origin of that ledger entry, not of a rule
  that sockowl itself wrote or loaded), the other two for the fleet steps.
  Wire: enum `Origin` in `sockowl_proto::local`, `sockowl/local/snapshot`
  v2 and, because a `to-client` line carries the snapshot and the reply
  carries the request, `sockowl/local/to-client` v2, each with an
  upcaster from v1 (origin `Local` with an empty user). The request is
  `sockowl/local/request` v2 with `AddRules.source` (enum `RuleSource`);
  its v1 upcasts to `Local`. The line type is now `ToDaemonV2`. The v1
  files stay. `proto::VERSION` 17, one raise for all wire changes of this
  step: no build with 17 was released between them. The Rules tab shows
  an Origin column.
  Release note: `rules.toml` files saved by this version contain `origin`
  lines, and older sockowl builds (0.2.1) refuse them, because they read
  the file with `deny_unknown_fields`. Before a downgrade, or before you
  copy a file or profile to a host with an older build, remove the
  `origin` lines, for example with `sed -i '/^origin = /d' rules.toml`.

### S09 – Ask ids with boot nonce, content-bound answers and removals

- Goal: an answer can never hit the wrong question, and a removal can
  never hit the wrong rule.
- Branch: `feature/ask-ids`. Depends on: S03. Size: M.
- Touches: `sockowl/src/ask.rs` (`Prompt::id`, `next_id`),
  `sockowl/src/monitor/asks.rs`, `sockowl/src/monitor/ruleset.rs`,
  `sockowl/src/app.rs`, `sockowl/src/client.rs`,
  `sockowl/src/rulemenu.rs`, `sockowl/src/bin/sockowl-notify.rs`,
  `sockowl-proto/src/local.rs`.
- Tasks:
  - Ask id = (boot nonce, counter). The boot nonce is random at daemon
    start.
  - `Answer` also carries the program path and the destination. The
    daemon applies it only if they match the open question.
  - `RemoveRule` and `SetRuleTimer` carry the hash of the full rule. The
    daemon acts only if the rule with that id has that hash. Define the
    rule hash with the S04 CBOR and hash.
- Tests and acceptance: an answer with the id of a question from before
  a restart is refused; an answer with another program or destination
  is refused; `RemoveRule` with a wrong hash is refused (design 1b
  acceptance, local part).
- Proto and versions: `sockowl/local/request` v2 (upcaster: old requests
  without hash are refused, not upcast, because the binding is the
  point); `proto::VERSION` 17.
- Risks: the notifier answers asks too. Update and test it in the same
  step.
- As built: S08 had already used request v2 and `proto::VERSION` 17, so
  this step is `sockowl/local/request` v3 and `proto::VERSION` 18.
  - Ask id: `AskId { boot, n }` (two `u64`). `boot` is drawn at each
    start of the monitor with `getrandom` (the same crate as in
    `sockowl-fleet`), also in local mode, and is never 0; `n` counts the
    questions of the run from 1. An answer whose id has another nonce is
    refused with "question of an earlier run".
  - `Answer` carries `question: AskId`, `exe` (the program path the UI
    showed) and `dest` (address, port, protocol). The monitor answers only
    if the question is open, its program is `exe` (raw, or in the shown
    form a UI over the socket has) and `dest` is one of its destinations;
    otherwise it refuses with a message and does nothing.
  - Rule hash: `sockowl_proto::local::rule_hash`, the BLAKE3 `Hash` of the
    deterministic CBOR (S04) of `["sockowl/local/rule-hash", 1,
    RuleHashV1]`. `RuleHashV1` holds `id`, `action`, `m`, `comment`,
    `temporary`, `until` and `origin`: everything that says what the rule
    is and does. The hit counters (`hits`, `hits_base`) are left out: they
    grow with the traffic, so a hash with them would refuse almost every
    removal of a busy rule. `RemoveRule { id, hash }` and
    `SetRuleTimer { id, hash, secs }` act only if the rule with `id` has
    that hash. The UI computes it from the rule of its snapshot
    (`Rule::hash`, on the wire form), the daemon from its own rule.
    Golden: `rule-hash/v1.cborhex` (the hashed structs) and
    `rule-hash/v1.blake3` (the hashes). In JSON a `Hash` is 64 lowercase
    hex digits; in CBOR it stays a byte string.
  - Versions: `request` v3, `snapshot` v3 (questions with `AskId`) and
    `to-client` v3 (its snapshot and its reply's request). `Upcast` and
    `ToCurrent` now return `Result<_, Refused>`. The upcaster from request
    v2 (and so from v1) refuses `Answer`, `RemoveRule` and `SetRuleTimer`:
    no value can stand in for the missing binding. The other requests
    upcast as before. A `to-client` v2 reply to such a request is refused
    with it. A question of snapshot v1 or v2 upcasts with boot nonce 0,
    which no daemon uses, so an answer to it is always refused. The line
    type is now `ToDaemonV3`. The v1 and v2 golden files are unchanged.
  - The notifier sends the id, program and destination of the question
    it shows; a test feeds its answer to the monitor and checks that the
    monitor applies it.
  Release note: UI, notifier and `sockowld` must all be of protocol 18;
  an older UI or notifier cannot connect, so it cannot answer questions
  or remove rules.

### S10 – Fleet guard entries, `DIR_OUT` only

- Goal: the monitor can hold fleet guard entries with an explicit
  direction, so later steps can keep fleet traffic open.
- Branch: `feature/fleet-guard`. Depends on: –. Size: S.
- Touches: `sockowl/src/monitor/ruleset.rs` (`Guard`),
  `sockowl/src/monitor/mod.rs`, `sockowl/src/rules.rs`
  (`GuardEndpoint`, `guard_endpoints`), `sockowl/src/probe.rs`
  (`set_guard`), `sockowl/src/ui/rules.rs`, `sockowl-common/src/lib.rs`
  (only if a constant is needed).
- Tasks:
  - `Guard` gets `fleet_out: Vec<GuardEndpoint>` (always `DIR_OUT`, TCP)
    and `fleet_ports: Vec<u16>` (local inbound port 7466).
  - A function that refuses an outbound fleet entry with direction 0.
  - At most 4 fleet entries; total stays under `MAX_GUARD` (64).
  - The Rules tab shows them as `guard (fleet)`. They are not rules and
    use no slot of `MAX_RULES`.
  - No source for the entries yet: the setter is used by S16.
- Tests and acceptance: unit test with the fake kernel: entries are
  written with `DIR_OUT`; a test of the guard lookup logic: an inbound
  SYN from `hub_ip:7466` to port 8080 is denied while an outbound
  connection to `hub_ip:7466` passes with a deny-all rule.
- Proto and versions: the snapshot shows guard entries: part of
  `sockowl/local/snapshot` v2 (same release as S08).
- Risks: kernel-facing. Live root check: deny-all rule, ask mode, and a
  test connection to a fake hub port. The inbound fleet entry is
  `DIR_IN`, as in the design: a new `GuardKey::local_tcp_in(7466)`. With
  direction 0 a program could bind source port 7466 and connect out to
  any address past a deny-all rule. The eBPF lookup already tries the
  packet's direction after direction 0, so no kernel change is needed.
  Test: an outbound connection from local port 7466 to another address
  is denied by a deny-all rule.
- As built: the inbound entry is not a new `GuardKey::local_tcp_in`. It
  is the existing `GuardKey::local_tcp(7466)` with direction 0, as in
  MULTIHOST.md ("Fleet guard entries"), and no eBPF code changed.
  - eBPF finding: the claim above holds for remote keys only. `decide()`
    in `sockowl-ebpf/src/main.rs` looks up the remote end with direction
    0, then with the packet's direction. For a local port it looks up
    only `GuardKey::local_tcp(port)` (direction 0), and only for inbound
    TCP. On egress the key is used only for a TCP packet that does not
    open a connection and has no connection state; such a packet counts
    as inbound. A key with `DIR_IN` would never be looked up. The
    direction-0 local key is inbound-only at its lookup site: a program
    that binds port 7466 and connects out sends a SYN, and the rules
    decide it. This is the same as for sshd on port 22 today.
  - `sockowl_common::guard_passes(held, conn, dir)` is the guard part of
    `decide()` as a pure function, in the same order (local TCP port
    inbound, remote with direction 0, remote with the packet's
    direction). It must stay in sync with `decide()`. The eBPF program
    does not use it yet.
  - `Guard` (`monitor/ruleset.rs`) has `fleet_out: Vec<GuardEndpoint>`
    and `fleet_ports: Vec<u16>`. `Monitor::set_fleet_guard(out, ports)`
    refuses an outbound entry that is not TCP with `DIR_OUT` (direction
    0 or `DIR_IN`), port 0, and more than 4 entries (`MAX_FLEET_GUARD`).
    Nothing calls it in production; S16 will. `probe::guard_keys` builds
    the GUARD keys for the real kernel and for the fake one of the tests.
  - At most `MAX_GUARD` (64) keys: `Guard::entries` gives the SSH
    session, `--guard-port` and the fleet entries first, then as many
    whole resolvers as fit, in resolv.conf order. One message names how
    many resolvers are not guarded (at start, on a resolv.conf change,
    and from the setter). If the others alone do not fit, the change is
    refused. The resolv.conf refresh uses the same path.
  - `Probe::set_guard` (`probe::replace_guard`) removes stale keys
    first, then inserts the new ones. If an insert fails (a full map),
    it removes the keys it inserted and puts the removed ones back.
    `guard_set` is what the map holds in every case, so a failed update
    never leaves a key that nothing tracks. The fake kernel of the tests
    is full at 64 keys too.
  - Known limit: the hub entry is `DIR_OUT` only. When an open hub
    session has lost its `CONNS` entry (LRU), a packet this host sends
    keeps `DIR_OUT`, passes and records the state again. A packet the
    hub sends first is checked as `DIR_IN`, matches no entry, and a
    deny-all rule drops it; denied inbound packets are not recorded. The
    session stalls until the client sends. Making the key direction 0
    would let packets from `hub:7466` reach any local port, so it stays
    `DIR_OUT`. A test documents this; S16 adds a client keepalive.
  - Not modelled by `guard_passes`: the egress shortcut in
    `packet_denied` (sockowl-ebpf main.rs, the `guarded_local_tcp` branch
    for non-SYN egress TCP without state). It passes such packets from a
    guarded local port, now also 7466, as it does for port 22. A new
    connection from local port 7466 starts with a SYN and is denied.
  - Versions: `sockowl/local/snapshot` v4 and `sockowl/local/to-client`
    v4 (it carries the snapshot), `proto::VERSION` 19. S08 and S09 had
    already used snapshot v2 and v3. The new field is
    `fleet_guard: Vec<FleetGuard>`, with `FleetGuard::Out(SocketAddr)`
    and `FleetGuard::In(u16)`. Snapshot v3 and to-client v3 upcast with
    no fleet entries. New golden files `snapshot/v4.jsonl` and
    `to-client/v4.jsonl`; the old files are unchanged.
  - The Rules tab shows the entries as `guard (fleet)` rows ("out tcp
    192.0.2.7:7466", "in tcp port 7466") in their own table above the
    rules, so they stay in view with many rules. The selection, `d` and
    `t` act on the rules only, and `RULES n` does not count them.
  - Manual root check (the user, later). There is no CLI for fleet
    entries yet, so write the keys with `bpftool` on a test machine:
    1. Start `sockowld` with a deny-all rule and ask mode on.
    2. Run a fake hub on another host: `nc -lk 7466`.
    3. Find the GUARD map with `bpftool map show name GUARD`. Add the
       outbound key in the layout of `GuardKey` (24 bytes: address,
       port, family 4, proto 6, dir 1 = `DIR_OUT`, padding). `nc HUB 7466` must connect, with no question.
    4. Check that `nc -p 7466 OTHER 443` is denied.
    5. Run `nc -l 8080` on this host. On the hub, `nc -p 7466 HOST 8080`
       must be denied (the spoofed-source case).
    6. Add `GuardKey::local_tcp(7466)` (family 0, dir 0). `nc -l 7466`
       on this host must accept a connection from another host, and
       `nc -p 7466 OTHER 443` must still be denied.
    7. Remove the keys again.

## Phase 1 – Keys, transport, relay and a minimal hub

### S11 – Multi-node netns test harness

- Goal: a harness that runs real binaries in network namespaces on one
  machine, used by every later step.
- Branch: `feature/netns-harness`. Depends on: S03. Size: M.
- Touches: new `sockowl-harness/` (dev-only crate, not in
  `default-members`), `sockowl-harness/src/lib.rs`,
  `sockowl-harness/tests/`; `.github/workflows/ci.yml`.
- Tasks:
  - Create namespaces and veth links for: hub, 3 hosts, an aggregator,
    2 controllers (a variant with 3 controllers).
  - Each node runs the real binaries; where no kernel is available, the
    daemon is `sockowl-demo` or `sockowld` with the fake `Kernel`
    (`sockowl/src/probe.rs`).
  - Fault injection with `tc netem`: drop, delay, reorder; kill and
    restart processes; cut links.
  - Clock skew: a test-only clock offset (cargo feature `test-clock`),
    because time namespaces do not move the wall clock.
  - CI job that runs the harness with `sudo`, separate from
    `cargo test`. Tests are `#[ignore]` outside that job.
- Tests and acceptance: a smoke test starts 7 nodes and reaches each
  daemon socket; a fault test shows dropped packets.
- Proto and versions: none.
- Risks: CI runners need root for `ip netns`. Keep a local script
  `sockowl-harness/run.sh` that does the same.
- As built: every node runs `sockowl-demo` now, because the hub, relay,
  aggregator and controller binaries do not exist yet and the fake
  `Kernel` is test code. A `NodeSpec` names the binary, its arguments
  (`{dir}` and `{addr}` are filled in), the socket file and the hello
  line per node, so a later step changes the binary per role. Each node
  is a namespace `so<pid>-<run>-<role>` with `eth0` on a bridge in a
  switch namespace `so<pid>-<run>-sw`. The node at index `i` has the
  address `10.77.0.(i + 1)/24`, in the order hub, `h1` to `h3`, `agg`,
  `c1` to `cN`. A cut link sets the switch port down; netem acts on the
  outgoing packets of the node's `eth0`. `Drop` kills the processes and
  deletes the namespaces, also on panic; on panic the temporary
  directory with the logs (`<node>/out.log`) stays. The binaries come
  from `SOCKOWL_HARNESS_BIN_DIR`, else `target/debug`. The fault test
  uses a small UDP echo (`udp-echo`) of the harness crate, so it needs
  no `ping`. Run it with `sockowl-harness/run.sh`: it builds as the
  user and runs only the test binaries with `sudo`. Without sudo,
  `SOCKOWL_HARNESS_USERNS=1 sockowl-harness/run.sh` runs them in a new
  user namespace; this needs `sch_netem` loaded and unprivileged user
  namespaces allowed. The cargo feature `test-clock` of `sockowl-fleet`
  makes `clock::now()` add the offset in milliseconds from
  `SOCKOWL_TEST_CLOCK_OFFSET_MS` (read once); a value that is not a
  whole number stops the process with a panic, because a skew test
  that runs without skew proves nothing. Set it per node with
  `NodeSpec::clock_offset_ms`. No code uses `clock::now()` yet, and
  `sockowl-demo` ignores the offset. Limits: the CI job needs
  `sch_netem` on the runner kernel; the daemons are not yet connected
  to each other, so the tests only reach each local socket and send
  UDP between namespaces.

### S12 – Transport: Noise IK, `mac1`, TAI64N

- Goal: an authenticated encrypted session between two static keys,
  cheap to refuse before the peer is known.
- Branch: `feature/transport-noise`. Depends on: S01. Size: M.
- Touches: new `sockowl-transport/Cargo.toml`,
  `sockowl-transport/src/lib.rs`, `sockowl-transport/src/handshake.rs`;
  root `Cargo.toml`.
- Tasks:
  - `snow` with `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
  - `mac1` on every message 1, keyed with the responder's public key,
    checked before any DH.
  - Message 1 payload: only a TAI64N timestamp. The responder refuses a
    timestamp that is not greater than the last one of that key (store
    interface, persisted by the hub in S18). The initiator stores its
    last sent value and sends at least that value plus one.
  - No application data before message 2. Key confirmation after the
    first transport message of the initiator.
  - Limits: handshake timeout 5 s, handshakes per source address.
- Tests and acceptance: replayed message 1 is refused; a wrong `mac1`
  costs no DH (counter); a clock step back on the initiator still
  connects; fuzz target for message 1 parsing.
- Proto and versions: handshake format v1, golden bytes with fixed keys.
- Risks: crypto misuse. Ask for a review of this step by a second
  person.
- As built: the crate `sockowl-transport` uses `snow` 0.10.3 with only
  the ChaCha20-Poly1305, BLAKE2s, Curve25519 and `getrandom` parts. It
  does no I/O and starts no threads; the caller gives the bytes, the
  source address and the time (`Instant`). The format v1 is documented
  at the top of `sockowl-transport/src/handshake.rs`: message 1 is 128
  bytes (type 1, version 1, two zero bytes, the Noise message of 108
  bytes, `mac1` of 16 bytes), message 2 is 52 bytes (type 2, version 1,
  two zero bytes, the Noise message of 48 bytes). Both lengths are
  exact, so the parser reads nothing else. There is no sender index,
  because one TCP connection carries one session. The Noise prologue
  `sockowl/transport/handshake/v1` binds the version into the handshake
  hash. `mac1` is as in WireGuard: keyed BLAKE2s-128 over bytes 0 to
  111, with the key BLAKE2s-256 of `mac1----` and the responder public
  key. It is checked in constant time before any Noise state is made.
  A counting wrapper around the curve code counts every DH, key
  generation and key set; the tests show that a wrong `mac1` leaves the
  count at its old value. The TAI64N label is `2^62 + 10` plus the Unix
  seconds, and the low 24 bits of the nanoseconds are cleared, as in
  WireGuard. `Tai64N::now()` uses `sockowl_fleet::clock::now()`; the
  crate feature `test-clock` passes on to `sockowl-fleet`. One store
  interface, `TimestampStore`, keeps the last value per peer key on
  both sides (the initiator keys it by the responder key). The
  initiator stores its value before it returns message 1, so a store
  error sends nothing. The responder reads message 1 in two steps:
  `read_initiation` checks everything but stores nothing, so the caller
  can first check the initiator key against the manifest; `accept`
  checks the timestamp again, stores it and writes message 2. So a key
  that is not a member cannot fill the store. The payload of message 2
  must be empty. A responder session refuses to send until the first
  transport message of the initiator decrypted; so the initiator always
  sends first (an empty message is enough). Any read error closes the
  session. Timeout: 5 s from message 1 to message 2 (initiator) and to
  key confirmation (responder). Rate limit: a token bucket per source
  address, 8 at once, then 2 per second; IPv6 counts per `/64`, an
  IPv4-mapped address as its IPv4 address. Every message 1 counts, also
  one with a wrong `mac1`. At most 65 536 addresses have their own
  bucket; when the table is full, idle entries are removed at most once
  a second, else one arbitrary entry (hash table order, random per
  process) is removed. So a new address gets its own bucket at once even
  when an attacker fills the table; the attacker gains fresh buckets,
  but the budgets after `mac1` limit what that costs. An address that
  completed a confirmed session (the caller calls
  `Responder::confirmed(addr, member key, now)`) goes into a second
  table of at most 16 384 entries, at most 4 per member key (a member
  over it loses its own oldest entry, never one of another key), for 24
  hours: it is checked first and keeps its own bucket. After `mac1` and
  before any curve operation, a confirmed source takes from an exempt
  budget (128 per second, 256 at once; smaller, because one confirmed
  address can be a carrier NAT or a shared `/64`) and then from the
  general budgets. Every other source takes from the budget of its
  prefix (IPv4 `/24`, IPv6 `/48`; 32 per second, 64 at once, 1/16 of
  the global one; at most 16 384 prefixes, same eviction) and then from
  the global budget (512 per second, 1024 at once; error `Busy`). The
  global rate comes from a measurement on an AMD Ryzen 7 5800X (release
  build, test `bench_x25519_and_responder_handshake`, `#[ignore]`):
  X25519 about 23 000 to 25 000 per second, a full responder handshake
  about 4 400 to 4 500 per second on one core; half a core, divided by
  4 for slower hub hardware, is about 550, rounded down to 512. This is the protection
  until the cookie with `mac2` ("Later" in the design). Remaining risk:
  an attacker with valid `mac1` bytes (the hub public key is enough)
  from 16 or more prefixes, each with enough addresses, can use the
  whole global budget and so slow down every source that is not
  confirmed, for example right after a hub restart, when the confirmed
  table is empty (S18 seeds it). Confirmed sources then still have the
  exempt budget. `Responder` takes `&self` everywhere; the rate limiter has its own
  short lock, so handshakes can run on several threads. Golden bytes with
  fixed static and ephemeral keys and a fixed timestamp are in
  `sockowl-transport/testdata/sockowl/transport/handshake/v1.hex`. The
  cargo-fuzz target `sockowl-transport/fuzz` (target `message1`) is its
  own workspace and is not built in CI; a plain test feeds random,
  truncated and bit-flipped messages to the parser and the responder.
  X25519 is our own small wrapper around `curve25519-dalek` in place of
  the one in `snow`: it keeps the private key in `Zeroizing` (cleared on
  drop; the one in `snow` was a plain array and stayed in freed memory)
  and refuses a DH result of all zeros. The responder also refuses an
  initiator static key that is zero or of low order (the seven points
  of libsodium, bit 255 ignored; error `WeakKey`). A timestamp more
  than 1 hour ahead of the responder clock is refused and not stored
  (error `ClockAhead`, so the caller can show a clock note). `accept`
  takes the membership check as a closure; a key that is not a member
  gets `NotMember` and nothing is stored. The fixed ephemeral key of
  the golden test exists only in test builds. Limits: the hash and
  cipher states of `snow`, its DH output buffer and copies on the stack
  are not cleared; the hub unit sets `LimitCORE=0` (S18). `mac1` is not
  on message 2: the initiator already knows the responder key (open
  question). The initiator never refuses because of its
  clock, as the design says: it always sends `max(now, last + 1)`, so a
  clock that stepped back (also by hours) still connects. When that
  value is more than 1 hour ahead of its own clock,
  `Initiator::clock_warning()` is true and the relay shows a clock note;
  the hub decides with its own clock (`ClockAhead`). After a clock that
  was far ahead and is fixed now, the hub keeps refusing until its
  clock passes the stored value; `TimestampStore::reset` on the
  initiator ends that at once. Use it only then (an admin step), never
  routinely. The golden
  test sets its fixed ephemeral key through a guard that clears it on
  drop, also on a panic. Left for
  S13: the length prefix on the TCP stream, frames and padding of the
  transport messages. Left for S18: a `TimestampStore` on disk in the
  hub store, and the red problem "store rolled back".

### S13 – Transport: frames, padding, steady rate

- Goal: the message layer inside the session.
- Branch: `feature/transport-frames`. Depends on: S12. Size: M.
- Touches: `sockowl-transport/src/frame.rs`,
  `sockowl-transport/src/pad.rs`, `sockowl-transport/src/session.rs`
  (new).
- Tasks:
  - Length field inside the encrypted part. Split and join large
    updates (a Noise message is at most 65535 bytes).
  - Padding to size classes 1, 4, 16, 32 KB (settings), after
    compression, zeros removed after decryption.
  - Steady rate: one message per second, a padded heartbeat when idle.
  - Per-session sequence numbers and keepalive. Limits: bytes per second
    per session, sessions per member.
  - Limits that S12 left out: a timeout from the TCP accept to a full
    message 1 (a slow sender must not hold a connection open), a
    lifetime per session with a new handshake (rekey) before it ends.
  - The length prefix of each handshake and transport message on the
    TCP stream.
- Tests and acceptance: round trip of sizes around every class border;
  a frame over the limit closes the session with an error value, never
  a panic; fuzz target for the frame decoder.
- Proto and versions: frame format v1, golden bytes.
- Risks: the size classes are open questions in the design; keep them as
  settings.
- As built: three new modules in `sockowl-transport`, with no I/O, no
  threads and no `unsafe`; the caller gives the bytes and the time
  (`Instant`), as in S12. `frame.rs` has the frame format v1 and the
  stream reader, `pad.rs` the size classes, `session.rs` the `Channel`
  (one session) and `MemberSessions`.
  - TCP stream: every message (message 1, message 2 and every transport
    message) has a 2-byte big-endian length before it. A Noise message
    is at most 65535 bytes, so 2 bytes are enough. `StreamReader` reads
    one message at a time and never takes a byte of the next one, so the
    caller can change the bounds between handshake and transport. It
    refuses a length of zero or out of bounds as soon as the 2 bytes
    are in: message 1 must be exactly 128, message 2 exactly 52, a
    transport message 32 to 32 784 bytes. So the buffer never holds
    more than one allowed message.
  - Slow senders: `StreamReader::initiation(accepted)` refuses with
    `Timeout` when message 1 is not complete 3 s (`ACCEPT_TIMEOUT`) after
    the TCP accept; `check(now)` gives the same error when no byte
    comes. `StreamReader::response(sent)` waits at most the 5 s of the
    handshake for message 2. After the handshake the keepalive time
    counts from the last complete message, so a peer that drips bytes is
    closed too.
  - Frame v1 (the plaintext of one transport message): version (1),
    kind (1 heartbeat, 2 data), flags (bit 0 "more frames follow"), a
    zero byte, the sequence number (`u64`), the body length (`u32`),
    the body, then zeros up to the size class. The header is 16 bytes;
    `sockowl-proto` `limits::FRAME_LEN_PREFIX` (4) is now
    `FRAME_HEADER` (16), and `MAX_FRAME_PAYLOAD` follows it. The decoder
    checks every field, refuses a non-zero padding byte, a heartbeat with
    a body or a flag, and a data frame without a body. Golden bytes in
    `sockowl-transport/testdata/sockowl/transport/frame/v1.hex` use the
    classes 64 and 128 so the file stays small; a test checks the exact
    sizes with the default classes. Type `sockowl/transport/frame` v1.
  - Padding: the classes are a setting (`SizeClasses`): 1 to 8 classes,
    strictly increasing, each 64 bytes to 32 KiB; default 1, 4, 16 and
    32 KiB. The sender pads to the smallest class that holds the frame.
    The receiver does not check that a frame has one of its own classes
    (the two sides may differ, and padding only protects the sender); it
    checks only the 32 KiB limit and the zero padding.
  - Split and join: an update (1 byte to 4 MiB, `MAX_UPDATE`) goes as
    frames of the largest class with "more" and one padded rest. A
    heartbeat between them is refused. The joined update is checked
    against 4 MiB before each part is added.
  - Steady rate: `Channel::poll_send(now)` sends only at a tick (default
    1 s). With an empty queue it sends one heartbeat of the smallest
    class (an idle host sends 1 042 bytes per second on the wire). With
    queued updates it sends their frames, at most `bytes_per_second`
    times the tick per tick and at least one frame, so a sender never
    goes over the limit of the receiver. A missed tick is not made up.
    The initiator sends at once (this confirms the responder session); a
    responder channel sends nothing before confirmation. There is no
    "send now" for requests yet: they wait for the next tick, which the
    design allows.
  - Sequence numbers: 0 for the first frame in each direction, then plus
    1; a gap is `Sequence`. The Noise nonce already refuses a replayed or
    reordered message; the number is a second check at this layer.
  - Limits per session (all in `Settings`, checked by `Settings::check`):
    bytes per second from the peer (default 1 MiB/s, burst 9 MiB, so a
    full snapshot after a connect passes), counted on the stream bytes
    before the decryption; keepalive (default 10 s without a complete
    message); queue (default 8 MiB; `QueueFull` refuses only that update
    and keeps the channel open). Every other error closes the channel and
    drops its buffers.
  - Lifetime and rekey: `Channel::needs_rekey` is true on the initiator
    after 1 hour or 2^40 messages in one direction. The initiator then
    opens a new TCP connection with a new handshake and closes the old
    channel when the new one is confirmed. Both sides close a channel
    after 1 hour 5 minutes (`Expired`) or 2^48 messages. The responder
    never starts a handshake (in IK only the initiator can).
  - Sessions per member: `MemberSessions`, default 2 (the old and the
    new one during a rekey). The responder adds a session after key
    confirmation, so only the holder of the member key can add one. When
    a member is at its limit, its own oldest session is removed and
    returned for the caller to close; this way a member that reconnects
    while the old TCP connection is still half open is never locked out.
    A session of another member is never removed.
  - Tests: round trip of updates around every class border up to 4 MiB
    with the exact wire sizes, heartbeat per tick, pacing, oversize
    message and update, crafted frames (sequence gap, heartbeat inside an
    update, non-zero padding, short frame), deterministic random,
    truncated and bit-flipped frames and messages without a panic,
    byte rate, keepalive, handshake timeout, rekey and lifetime, slow
    sender of message 1 with injected time, sessions per member, the
    settings rules, golden bytes. The cargo-fuzz target `frame` (in
    `sockowl-transport/fuzz`) feeds the decoder and the stream reader;
    it is not run in CI.
  - Deviations: no state table of S06 for the channel; like the S12
    `Session` it has one sticky `closed` state, and every error goes
    through one function that sets it. Plaintext buffers are not
    cleared on drop (no keys are in them; the keys stay in the S12
    `Session`).
  - Left for later steps: S14 puts the CBOR envelopes into the update
    and decides when a full snapshot goes out (a 4 MiB snapshot takes
    about 4 s at the default rate). S16 and S18 run the I/O: they make a
    `StreamReader::initiation` per accepted connection, close the
    connection on every error, call `Channel::check` at
    `Channel::next_wakeup`, keep a `MemberSessions` on the hub, and do the
    rekey on the relay. S18 also limits the number of connections that
    are not past the handshake (this step limits only their time). The
    default rate and burst are first values; measure them on a busy host
    with the harness (S11), as the design says.

### S14 – Network message types, hello negotiation, deltas

- Goal: the four message types, the version negotiation and the delta
  code that the relay, the hub and the fleet UI share.
- Branch: `feature/net-messages`. Depends on: S03, S04, S13. Size: L.
- Touches: `sockowl-proto/src/net.rs`, `sockowl-proto/src/delta.rs`,
  `sockowl-proto/src/hello.rs` (new); `sockowl-proto/Cargo.toml`
  (`zstd`).
- Tasks:
  - `HostToHub` (snapshot, delta, log events, usage, problem reports,
    acks, state statements), `HubToHost` (signed requests, manifest
    data, beacons), `UiToHub`, `HubToUi`. The hub can decode only
    `HostToHub` from a host.
  - Hello: per type, the highest version it can read and write, bound
    to the Noise handshake hash. The sender writes `min(own, peer)`.
  - Deltas against the last sent snapshot; a full snapshot after a
    connect and after a sequence gap. Rules, asks, alerts and listeners
    every second, flows every 5 s (setting).
  - Compression: only the number part with `zstd`. Strings go in a
    string table, sent once and then only as additions.
  - `Problem` type (red, yellow, grey) used by all later steps.
  - Times as ages; the receiver stamps its own time.
- Tests and acceptance: delta round trip gives the same snapshot as the
  full one; a forced downgrade in the hello fails the handshake-hash
  check; golden files per message type; fuzz targets for the snapshot
  and delta decoders; no string is compressed (test with a chosen DNS
  name next to a command line).
- Proto and versions: `sockowl/net/host-to-hub` v1, `hub-to-host` v1,
  `ui-to-hub` v1, `hub-to-ui` v1, `sockowl/net/hello` v1.
  - Framing: each Noise message carries one or more length-prefixed
    CBOR envelopes (4-byte big-endian length, then the deterministic
    CBOR envelope). No JSON on the network. The local unix socket keeps
    JSON lines; the relay converts.
- From the S13 review (optional): a deadline for completing one split
  update. A heartbeat inside a split update is refused, but a peer can
  keep one open for hours with data frames of 1 byte each (4 MiB limit,
  about 1 000 padded frames per second at the default byte rate).
- Risks: the length prefix is checked against the frame limit before any
  byte is decoded.
- As built: three new modules in `sockowl-proto` (`net.rs`, `hello.rs`,
  `delta.rs`), no I/O, no threads, no `unsafe`. New dependencies of
  `sockowl-proto`: `zstd` 0.14 without default features (no legacy
  formats) and `zeroize`.
  - Framing (`net.rs`): an update of the transport holds one or more
    envelopes, each a 4-byte big-endian length and a `NetEnvelopeV1`
    (`type`, `version`, `body`) in deterministic CBOR. `read_update`
    checks each length against the rest of the update before it decodes
    a byte, refuses a length of 0, more than 65 536 envelopes, an update
    over 4 MiB, unknown fields and a body that is not deterministic CBOR.
    `write_update` returns a buffer that is cleared on drop.
  - The four types: `HostToHubV1` (update, log events, usage, alert,
    listener, problem, ack, state statement), `HubToHostV1` (request,
    manifest, beacon, `NeedSnapshot`), `UiToHubV1` (subscribe,
    unsubscribe, `NeedSnapshot`, write, proposal, signature, beacon,
    attestation), `HubToUiV1` (update per host, state statement,
    problem, proposal, ack, conflict). Signed structures are opaque
    `Bytes` here; the steps that make them (S20 to S31) decode them. Each
    type has `from_envelope(env, version)`, which refuses an envelope of
    another type (`WrongType`) or of another version than the negotiated
    one. There is no "decode any message" function, so the hub can only
    decode `HostToHub` on a host session.
  - `ProblemV1` (kind, severity red, yellow or grey, subject, age,
    detail) with one `ProblemKind` per line of the design table, plus
    `BadMessage`, `UnknownVersion`, `StoreRolledBack` and
    `HubClockBehind` (from S12 and S18). `ProblemKind::default_severity`
    gives the color of the design. A host reports a problem as a
    `HostProblem` (kind, age, detail): it has no subject and no severity.
    `HostProblem::into_problem(host)` sets the subject to the sending
    host and the default severity, and gives None for a kind outside
    `HOST_REPORTABLE` (clock skew, drift, manifest undecodable, protocol
    too old, unknown version, bad message, no head beacon, ledger rolled
    back).
  - Hello (`hello.rs`, `sockowl/net/hello` v1): the Noise handshake hash,
    per type the highest version (at most 64 types, names checked by
    `TypeName`), the manifest head and the sender's clock in ms.
    `negotiate` checks the hash (all 32 bytes compared, no early exit),
    then gives `min(own, peer)` per type. A type the session needs
    (`HOST_SESSION`, `UI_SESSION`) that the peer does not know or knows
    only below the lowest version of this build fails the session; other
    such types are left out and listed (`too_old`). `skew_ms` and
    `MAX_CLOCK_SKEW_MS` (60 s) are for the clock skew problem. The
    decoder stops reading the versions map at the 65th type. Before the
    version of a type is raised for a security fix, raise its `lowest`,
    or a peer can still negotiate the old version.
  - Deltas (`delta.rs`): the snapshot (`SnapshotV4`, unchanged) becomes
    a CBOR value tree with `ciborium`. The number part is a list of
    tokens (format v1, table in the module documentation): numbers,
    floats as their bits, the shape, and string indexes. Every string
    (values, map keys and field names) goes once into a string table of
    the session and only the additions are sent, uncompressed. Only the
    number part is compressed with zstd (level 3; the decoder sets a
    window limit of 2^22 and decompresses into a buffer of the stated
    length, at most 4 MiB). A delta is one op against the last tree:
    `keep`, a list or map patch whose items name an index of the base
    (`at i`) or carry a new value. The receiver needs no search, so its
    work is linear in what it builds. One patch names each base index
    at most once, and no map has a key twice (`Repeated`); floats must be
    finite (`BadFloat`; the sender writes a NaN or an infinity as 0). A
    full update starts a new tree and a new string table.
  - One snapshot update per transport update: `net::host_to_hub` and
    `net::hub_to_ui` (at most one per host) decode all envelopes of a
    transport update and refuse a second one (`TooManyUpdates`). This
    alone does not bound the work: a `keep` delta of one byte still
    makes the receiver copy the whole tree and decode a `SnapshotV4`,
    and a peer can send many small transport updates in one tick.
  - A time budget of snapshot updates per session: both functions take
    a `net::UpdateBudget` and the time (`Instant` from the caller, like
    the limiters of the transport), so a caller cannot skip it. Each
    transport update with a snapshot update (for `hub_to_ui`: with any
    `Host`) takes one token. The budget is 10 per second
    (`UPDATES_PER_SECOND`, one per shortest tick of 100 ms; a const
    assert in `sockowl-transport` keeps the two equal) with a burst of
    20 (`UPDATES_BURST`, two seconds at the shortest tick, for updates
    that the network holds back and gives at once). Over the budget is a
    protocol error (`UpdateRate`), not a drop: a correct sender sends at
    most one per tick and never goes over it. Tests: a burst over the
    budget is refused; senders at one per tick of 1 s and of 100 ms pass.
  - When a full snapshot goes out: on the first update of an encoder
    (connect), after `Encoder::force_full` (the receiver sent
    `NeedSnapshot` after a gap, or the relay dropped an update because of
    `QueueFull`), when the string table is full (65 536 entries or
    8 MiB), and after any encode error (nothing of the failed update is
    committed). Not on a timer. A 4 MiB full
    update takes about 4 s at 1 MiB/s; the deltas queue behind it and
    stay correct, because each is against the update before it. Advice
    for S17: make at most one update per tick, and skip a tick while
    `Channel::queued()` is not zero; the next delta then covers both.
  - The traffic part (`collector`: flows, interfaces, rates) goes out
    every 5 s (`Settings::traffic_every`, at most 60 s); between those
    updates the encoder uses the last sent traffic part, so it is a
    `keep`. Rules, questions, devices and the rest go every update. The
    design names "flows"; the interface rates change on every tick too,
    so the whole `collector` follows the slow rate.
  - Gaps: an update has `seq` (plus 1 each). A delta must be exactly one
    more than the last update; else `Gap`, the decoder drops its tree and
    later deltas get `NeedFull` until a full update comes. Both are not
    protocol errors (`is_protocol_error`); every other error is, and an
    update is applied in full or not at all. A full update is always
    taken, whatever its `seq` (not 0): a decoder that outlives its
    encoder (a host reconnects, a UI subscribes again) starts over with
    the new encoder's `seq` 1. Noise already refuses replayed messages.
    Use one `Decoder` per session and host anyway.
  - The encoder refuses, before it commits anything, what the receiver
    would refuse: a tree over the node or byte limit (`TreeTooLarge`, the
    same count as the decoder, copies included) and an update whose
    strings and number part do not fit in one transport update
    (`UpdateV1::wire_len_bound`, `TooLarge`). The string table may grow
    to 8 MiB over many updates; one update carries at most 4 MiB.
  - Limits, all in `limits.rs`: strings at most 4 KiB, table 65 536 entries and 8 MiB, tree at most 2 Mi nodes
    and 16 MiB of string bytes (copies made by `keep` count), depth 32,
    lists 65 536, varints in their shortest form. The tree must then
    decode as `SnapshotV4` (unknown fields refused).
  - Long strings: the sender cuts a text or byte string over 4096 bytes
    to 4063 bytes (text back to a char boundary) and adds `~` and 32 hex
    digits of the BLAKE3 hash of the full string. Without the hash, two
    map keys that share their first 4096 bytes (for example two long
    paths in `exe_ids`) become the same key, and the receiver refuses
    the update (`Repeated`) again after every reconnect. With it, a
    snapshot that the encoder accepts never fails on the receiver for
    this reason. The receiver sees the cut form, not the full string.
    Test: two keys of 5000 bytes with the same first 4096 bytes, as text
    and as bytes, round trip as two keys in a full update and a delta.
  - Times: `to_ages` turns `until` of rules into seconds left and
    `first_seen` and `last_seen` of devices into seconds ago;
    `from_ages` gives times of the receiver's clock. An update carries
    `age_ms`. Log events, alerts, listeners and problems carry ages
    (`NetLogEvent::from_local`, `into_local`).
  - Split update timeout (optional item of the S13 review, done in
    `sockowl-transport`): `Settings::update_timeout` (default 10 s, at
    least 2 ticks, at most the lifetime) is a stall timeout: the longest
    time between two frames of one split update, error `UpdateTimeout`,
    part of `next_wakeup`. A deadline for the whole update would never
    let a slow link (for example 64 KB/s) finish a 4 MiB update; the
    lifetime bounds how long one update can take. With the defaults it
    equals the keepalive time; set it lower to close a stall sooner.
  - Tests: delta chains equal the full snapshot; every kind of change;
    traffic cadence; gap and recovery; a chosen DNS name next to a
    command line gives the same number part whether it matches or not,
    and the number part holds no string bytes; crafted number parts
    (bad tags, ops without a base, indexes, varints, depth, counts,
    copies over the tree limit, table limits, repeated indexes and keys,
    non-finite floats); one update per transport update; a new encoder
    after a reconnect; the encoder's own limit checks; the wire length
    bound; host problems get subject and color from the hub; a hello
    over 64 types; deterministic random,
    truncated and bit-flipped number parts, zstd data and updates
    without a panic; a forced downgrade fails the hash check; golden
    files for `sockowl/net/envelope`, `hello`, `host-to-hub`,
    `hub-to-host`, `ui-to-hub`, `hub-to-ui` (all v1) and the token
    format (`host-to-hub/v1.numbers.hex`); a test that every string field
    is a `RawStr`, an `ActorId` or a `TypeName`. The golden samples of
    updates hold fixed bytes, not zstd output, so a new zstd version does
    not change them. cargo-fuzz targets `snapshot` and `delta` in
    `sockowl-proto/fuzz` (own workspace, not run in CI).
  - Deviations: one more type, `sockowl/net/envelope` v1. `ActorId` (the
    host id) now has serde (text, checked). The local `proto::VERSION`
    stays 19: no type of the local socket changed. The update format is
    part of `host-to-hub` v1 and `hub-to-ui` v1, not its own type.
  - Not cleared on drop: the value trees, the string tables and the
    decoded snapshots (as on the local socket). The token buffers and
    the bytes of `write_update` are `Zeroizing`.
  - Left for later steps and open questions: zstd is C code that reads
    data from hosts on the hub; it is widely fuzzed, but `ruzstd` (pure
    Rust) is an option if the review wants no C parser. Residual
    oracles, accepted (padding and the steady rate hide most of them): a
    chosen string that equals one in the table adds nothing, so an exact
    guess shows in the size; and the number part is not free of secrets:
    it compresses the addresses, ports and counters of all flows
    together, and an attacker can add flows with chosen addresses and
    ports, so the size can show that one equals that of another flow (a
    small CRIME-like oracle). Memory: a decoder near the tree limits
    holds about 120 to 150 MiB, with a peak of 300 to 400 MiB in `apply`
    (S19 measures and lowers the limits). A `keep` copies its subtree;
    sharing unchanged subtrees (`Arc`) would make it O(1) and is a
    follow-up if S19 shows the CPU cost. The
    hub keeps one decoder per host and one encoder per UI and host
    (S18): measure the memory with the tree limits. S17 sends the hello
    first and calls `negotiate`; S18 does the same and shows `ClockSkew`
    from `skew_ms`. S38 keeps one `Decoder` per host in the UI. The
    review items for S16 to S19 are in those steps.
  - Changed in review: the golden file of `host-to-hub` v1 (not
    released yet) because of `HostProblem`.

### S15 – Keys and the static genesis manifest (`fleet init`)

- Goal: `sockowl fleet init --members <file>` makes all keys and one
  signed genesis manifest that cannot change.
- Branch: `feature/fleet-init`. Depends on: S05, S06. Size: M.
- Touches: `sockowl-fleet/src/manifest.rs`, `sockowl-fleet/src/keys.rs`
  (new); `sockowl/src/main.rs` (subcommand `fleet`), new
  `sockowl/src/fleet_cli.rs`.
- Tasks:
  - Manifest member entry with the full schema of the design (name,
    kind, keys, role, `capture` right, binding, valid until, aggregator
    fields, hub addresses up to 3 as IP addresses, hub key, recovery
    public key). Unused fields stay empty in phase 1.
  - Genesis: one version signed with `sockowl/manifest/v1`. Its hash is
    the fleet fingerprint.
  - Key generation for every key in the key table, with the paths and
    modes of the design. The recovery key is printed or exported once.
  - `sockowl_fleet::keyfile::write_locked` refuses an empty or too short
    passphrase when it writes a controller, data or recovery key file
    (from the S05 review, PR #17).
- Tests and acceptance: golden file of a genesis with fixed keys; init
  twice refuses to overwrite keys; key modes checked.
- Proto and versions: `sockowl/manifest/v1` with the member entry v1.
- Risks: the member entry is in a forever stream. Review the field list
  against the whole of phase 1b before merge, so v1 does not need an
  upcaster right away.
- As built: three new modules in `sockowl-fleet`: `manifest.rs`,
  `keys.rs` and `init.rs` (the members file and the init steps, so that
  they are tested without the `sockowl` feature). `sockowl/src/fleet_cli.rs`
  only reads arguments and passphrases and prints. New dependencies of
  `sockowl-fleet`: `curve25519-dalek` (already in the lock file through
  `sockowl-transport`) and `toml`; `rustix` gets the `termios` feature.
  - Commands (cargo feature `fleet` of `sockowl`, off by default; `main.rs`
    sends `sockowl fleet ...` to `fleet_cli::run`):
    `sockowl fleet keygen host|hub|user` makes the keys of one machine and
    prints its `[[member]]` entry; `sockowl fleet init --members <file>`
    makes the controller keys, the recovery key and the genesis. Each
    member makes its own secret keys on its own machine; the members file
    holds only public keys. The controller entry has no keys: init makes
    them.
  - Members file: TOML, one `[[member]]` per member (`name`, `kind`,
    `role`, `capture`, `noise`, `host_key`, `request_key`, `addrs`),
    unknown fields refused, at most 1 MiB and 1 024 members. Phase 1
    refuses `forwarder` and every field it does not use (binding, valid
    until, aggregators).
  - Member entry `MemberV1` (`sockowl/manifest/member` v1): name, kind
    (`host`, `user`, `hub`), role (`none`, `view`, `control`,
    `forwarder`), `capture`, `noise`, `host_key`, `request_key`,
    `controller_key`, `data_key`, `binding` (`file` and a hash),
    `valid_until`, `aggregator`, `forwards`, `addrs` (1 to 3 IP
    addresses, for the hub only, as 4 or 16 bytes). Every key is always
    written; unused ones are null or empty. The hub key is the Noise key
    of the hub member; the recovery public key is a field of the genesis,
    not of a member.
  - Genesis `GenesisV1` (`sockowl/manifest/genesis` v1):
    `{ctx, fleet, issued_at, recovery, members}`, signed with its own
    context `sockowl/genesis/v1` (new row in the design table; the step
    said `sockowl/manifest/v1`) by the controller key of the only
    controller; the recovery key may not sign it. `fleet` is all zeros,
    because the fleet is the hash of this map: the fingerprint is BLAKE3
    of the signed map bytes (not of the signature). Signing and checking
    refuse a zero `fleet` for every other context and a non-zero one for
    the genesis, so a change can never pass as a genesis.
    Members are sorted by name, so the same input gives the same bytes.
    Rules checked when it is made and when it is read: exactly one
    controller and one hub; the keys each kind and role needs and no
    others; capture for users only; every Ed25519 key a valid point and
    not weak, every X25519 key not of low order; no key used twice in the
    whole manifest (recovery key included); hub addresses unicast, not
    IPv4-mapped, unique.
  - `Genesis` cannot change: it is made only by `Genesis::sign` (init's
    own genesis) or from bytes through `UnpinnedGenesis`, keeps the
    signed bytes and gives out its content by shared reference only. A
    `compile_fail` doc test shows this. Bytes give an `UnpinnedGenesis`
    (`verify`, `from_file`): rules and signature are checked, but it
    gives out only its fingerprint and `pin(&fleet)`, which returns the
    `Genesis` or `WrongFleet`. So no reader can skip the pinned
    fingerprint. The genesis file
    `genesis.manifest` (0644) is `GenesisFileV1 {manifest, sig}` in
    deterministic CBOR.
  - Keys and paths as in the design table: `host.key` and
    `relay-noise.key` (host), `hub-noise.key` and `hub-disk.key` (hub) in
    `/etc/sockowl/fleet`; `noise.key`, `request.key`, `controller.key`
    and `data.key` in `~/.config/sockowl/fleet`. Directories are made
    with 0700, files with 0600. The controller and data keys are
    passphrase files; one passphrase opens both (each file has its own
    salt). The hub disk key has a passphrase, or with `--disk-plain` none
    (LUKS). The recovery key is shown once as `sockowl-recovery-v1:` and
    64 hex digits on the terminal (`/dev/tty`), never on stdout, which
    may be a pipe or a file; without a terminal init refuses before it
    makes a key and points to `--recovery-file`. The terminal scrollback
    still holds it; clear it after writing the key down. With
    `--recovery-file` it is a passphrase file with a passphrase that must
    differ from the controller passphrase.
  - Never overwrite: init and keygen first refuse if any file of the set
    exists; each file is then written to a temporary file, fsynced and
    put in place with `link(2)`, which fails if the name exists (also as
    a dangling symlink). If one file of a set fails, the files of this
    run are removed again, also a file that is in place but whose
    directory sync failed (`ReplacedNotSynced`). Tests inject the sync
    failure through a test-only counter in `keyfile`.
  - Key directories: made with 0700; refused if the last part is a
    symlink or not a directory, if the group or others may write it, or
    if another user owns it. For root every parent (after symlinks are
    resolved) must be owned by root and not writable by the group or
    others, as `sshd` `StrictModes` checks. New `keyfile::write_plain_new` and
    `write_locked_new`; `KeyFileError::Exists`.
  - `write_locked` (and every passphrase file) refuses a passphrase
    shorter than 12 bytes (`MIN_PASSPHRASE`, `ShortPassphrase`).
    Passphrases are read from `/dev/tty` with echo off, never from an
    argument or a pipe. The terminal is in raw mode while it reads (no
    `ICANON`, no `ISIG`): Ctrl-C and Ctrl-D are bytes that cancel and
    restore the terminal, Backspace and Ctrl-U erase. A `SIGTERM` or
    `SIGHUP` during the prompt can still leave echo off.
  - Two new key kinds without contexts, `Noise` (code 6) and `Disk`
    (code 7), so these files carry their kind. `PublicKey::from_bytes`
    now refuses a weak or invalid point (`SignError::WeakKey`). The table
    of X25519 low-order points moved from `sockowl-transport` to
    `sockowl_fleet::keys` and is shared, so `sockowl-transport` now uses
    `sockowl-fleet` for it.
  - Hub addresses: unspecified, multicast, broadcast and IPv4-mapped IPv6
    are refused. (Changed in S16: loopback and link-local are refused too;
    see the S16 "As built".)
  - Golden files with fixed test keys: `sockowl/genesis/v1.signed.hex`
    (the per-context sample), `sockowl/manifest/genesis/v1.signed.hex`,
    `sockowl/manifest/genesis-file/v1.hex`,
    `sockowl/manifest/member/v1.cborhex` (every field set).
  - Deviations: the hub and host keys are made by `fleet keygen`, not by
    `fleet init`, because each member makes its own secret keys and the
    hub and host keys belong to root. Not made here: the host ledger key
    (S21), the aggregator Noise key (phase 3b), epoch keys (no file).
  - Follow-ups: field list review against phase 1b (Risks) is still
    open for the pull request.

### S16 – `sockowld` fleet requests and the relay peer uid

- Goal: `sockowld` verifies manifest data itself and serves the verified
  head, without any network code.
- Branch: `feature/daemon-fleet`. Depends on: S10, S15. Size: M.
- Touches: `sockowl/src/daemon.rs` (`allowed`, `peer_cred`,
  `MAX_CLIENTS`), `sockowl/src/bin/sockowld.rs`, new
  `sockowl/src/fleet.rs`, `sockowl/src/monitor/ruleset.rs`,
  `sockowl/Cargo.toml` (feature `fleet`), `sockowl-proto/src/local.rs`,
  `sockowl-desktop` (wire aliases, see `docs/DESKTOP-UI.md`).
- Tasks:
  - `allowed()` checks the peer uid `sockowl-relay` first, then
    `sockowl-aggregator`, then the group. The relay may send read
    requests, manifest data and (from S23) signed writes only. The
    aggregator may only read the verified head.
  - Requests `DeliverManifest(bytes)` and `ReadVerifiedHead`.
  - One initiator `TimestampStore` per Noise key (S12). Processes that
    share a key (the UI and `sockowl-notify` of one person) share it
    through one file under `flock`, or use separate keys. Otherwise one
    of them can send a timestamp that is not newer and gets a
    "replay" refusal. The same rule holds for every later initiator
    that shares a key.
  - Store under `/var/lib/sockowl/fleet/` (root, 0700). Root never reads
    a file the relay owns.
  - Build the S10 fleet guard entries from the verified head.
  - Losing the hub session's connection state (CONNS is LRU) is not a
    lockout: the outbound fleet entry is `DIR_OUT` only, so a packet the
    hub sends first is checked as inbound and denied until the client
    sends (see S10 "As built"). The client sends a keepalive well inside
    the hub's idle timeout, which records the state again, and
    reconnects after a reset. Test it in the netns harness (S11):
    deny-all rule, drop the CONNS entry of the hub session, the hub's
    next push arrives within one keepalive interval.
  - Set `IPAddressAllow` of `sockowl-relay.service` as a runtime
    property over the systemd D-Bus API (`SetUnitProperties` with
    runtime true), at start and when the addresses change. No file in
    `/run/systemd/system`, no `daemon-reload`, no relay restart. The
    relay unit (`dist/sockowl-relay.service`) has `IPAddressDeny=any`
    and `After=sockowld.service`. Test: the property is set again after
    a `sockowld` restart; a hub move changes it without a relay restart.
- From the S14 review: when `sockowld` or the relay receives updates,
  apply at most a fixed number of snapshot updates per tick and turn
  only the latest tree into a snapshot once per tick.
- Tests and acceptance: the relay uid cannot send `AddRules`; a manifest
  with a bad signature is not stored and makes no guard entry; a test
  checks that `sockowld` has no listening TCP or UDP socket; a machine
  without fleet config starts as today.
- Proto and versions: the next `sockowl/local/request` version and
  `proto::VERSION` + 1. S08 and S09 already used request v2 and v3, so
  on main 966bf47 this is request v4 and `VERSION` 20.
- Risks: root parses manifest bytes. Strict limits from S01 and a fuzz
  target for the manifest decoder.
- As built:
  - Versions: `sockowl/local/request` v4 (`RequestV4`: the requests of v3,
    then `DeliverManifest(Bytes)` and `ReadVerifiedHead`; v3 upcasts
    without loss), the line type `ToDaemonV4`, `sockowl/local/to-client`
    v5 (`ToClientV5`: its `Reply` carries a `RequestV4`, the old reply is
    now `ReplyV3`; new `Head(Option<VerifiedHeadV1>)`), the new type
    `sockowl/local/verified-head` v1 (`fleet`, `head`, `rev`, `hub_noise`
    (32 bytes), `hub_addrs`, `port`) and `proto::VERSION` 20. New golden
    files `request/v4`, `to-client/v5` and `verified-head/v1`, with
    synthetic bytes only; the old files are unchanged. The `current`
    aliases point to the new types; `sockowl-desktop` uses them and
    ignores `Head` (fleet requests wait for a phase 2 desktop plan).
  - Peer uid: the uid comes only from `SO_PEERCRED`. For each
    connection `sockowld` finds the user name of that uid in
    `/etc/passwd` (not once at start: a service user made, or made again
    with another uid, after the start of `sockowld` is known all the
    same). `allowed()` returns a `Peer`: uid 0 is root (whatever its
    name); then the name `sockowl-relay`, then `sockowl-aggregator`; a
    group member with any other name that starts with `sockowl-` is
    refused (a service user this build does not know never gets the
    rights of a UI); then the group. The relay may send `DeliverManifest`
    and `ReadVerifiedHead`; the aggregator only `ReadVerifiedHead`. Both
    get only their hello and their own answers (no snapshot, no backlog,
    no broadcast). A group member may send everything but
    `DeliverManifest`; root everything. A request that the peer may not
    send closes the connection, as for a light client. This check is not
    behind the cargo feature `fleet`: a `sockowl-relay` user is limited in
    every build.
  - Connection slots: the relay and the aggregator have at most 2
    connections each, counted apart from the 16 slots of root and the
    group. A relay cannot take the slots of the UIs, and 16 idle UIs
    cannot lock out the relay.
  - Limits: `limits::MAX_MANIFEST` (1 MiB) per delivery and
    `limits::MAX_RELAY_LINE` (base64 of 1 MiB plus 64 KiB) for lines of
    the relay and root; every other client keeps 64 KiB. Deliveries are
    checked at most 4 per second (a token bucket over `Instant`, burst 4;
    the S14 review item). Over the limit the first delivery gets "busy";
    the next ones get no reply until a delivery is checked again. The
    reply to a delivery never carries the bytes: its request is an empty
    `DeliverManifest`, and its message has the BLAKE3 digest of the bytes
    and the result. The log has at most one delivery line per second,
    with the number of lines left out.
  - Verification (`sockowl_fleet::host`, tested without the cargo
    feature): `HostFleet` holds the pinned fleet and the verified head.
    Bytes go through `UnpinnedGenesis::from_file` and `pin`, then the head
    is stored. In phase 1 the head is the genesis, so `rev` is 0 and
    `head` is the fleet.
  - Decision: the pin is the new file `/etc/sockowl/fleet/fleet.pin` (64
    lowercase hex digits). The plan named no place for the pin before
    `fleet join` (S27). Without this file the host is in no fleet and
    `sockowld` starts as before. A broken pin or fleet config is a start
    message ("fleet off: ..."), never a failed start of the firewall.
  - A first head comes from `/var/lib/sockowl/fleet/head.manifest` (the
    stored one) or else from `/etc/sockowl/fleet/genesis.manifest`, which
    the admin copies there from `fleet init`; or from the relay.
    `/var/lib/sockowl/fleet` is made with `keys::make_dir` (0700, owner
    and parent checks), the head with `keyfile::write_file` (0600,
    atomic). Every file is read only if it is a regular file, not a
    symlink, owned by the effective user (root), not writable by the
    group or others, in a directory with the same rules; so root never
    reads a file the relay owns.
  - Guard entries from the verified head: each hub address, port 7466,
    TCP, `DIR_OUT`. The local port 7466 only on the hub machine, which
    `sockowld` knows from the file `hub-noise.key` in
    `/etc/sockowl/fleet` (it checks only that the name exists and never
    reads the key). They are set before `READY=1` and after each new
    head.
  - `IPAddressAllow`: deviation: through `busctl call ...
    SetUnitProperties` (the systemd D-Bus API, runtime true), not a D-Bus
    library, so the root daemon gets no new dependency. One call holds an
    empty list (reset) and then the hub addresses. It runs on its own
    thread (the newest list wins), at each start and when the addresses
    change. No file and no `daemon-reload`. `dist/sockowl-relay.service`
    (`IPAddressDeny=any`, `After=sockowld.service`) is made in S17.
    `busctl` is called by its full path `/usr/bin/busctl`. The worker
    sends each result back; the main loop marks the list as set only
    after `busctl` succeeds. After a failure it keeps the old list and
    tries again after 5 s, doubling up to 10 min.
  - Hub addresses: `check_addr` (S15) now refuses loopback (127.0.0.0/8,
    `::1`) and link-local (169.254.0.0/16, `fe80::/10`). A loopback hub
    address would open the local machine in the guard entries and in
    `IPAddressAllow` on every host, not the hub. A link-local address
    needs an interface, which the manifest cannot carry, and names a
    different machine on each link. The relay on the hub machine dials
    the hub's own manifest address.
  - A verified seed is the head even when it cannot be stored (the state
    directory is unsafe or full); the store failure is a start message,
    and the next start reads the seed again.
  - `FileTimestampStore` reads its file and its lock file only if each is
    a regular file owned by the effective user and not writable by the
    group or others.
  - One file `TimestampStore` per Noise key:
    `sockowl_transport::FileTimestampStore`. It takes `flock` on
    `<file>.lock`, reads the file again in `store` and refuses a value
    that is not greater (another process of the same key sent it); the
    initiator then sends nothing and starts again. Format v1: magic
    `sowlts\0\x01`, then sorted entries of key (32 bytes) and TAI64N (12
    bytes), at most 1 024. Nothing uses it yet: the relay (S17) and the
    fleet UI will.
  - Tests: the relay uid cannot send `AddRules` or `SaveRules` (real
    `SO_PEERCRED` on a socket pair, this process as the relay); the
    aggregator gets only `ReadVerifiedHead`; a group member cannot send
    `DeliverManifest`; long lines only for the relay; a manifest with a
    bad signature or of another fleet is not stored and makes no guard
    entry; random, truncated and bit-flipped manifests never panic;
    unsafe files are not read; no pin starts as today (no file, no
    `busctl`, no guard entry); a restart sets `IPAddressAllow` again;
    `sockowld` has no listening TCP and no UDP socket (the socket server,
    a session, the main loop with the fake kernel and the fleet run in a
    child test process, which then checks `/proc/self/net` against its own
    socket inodes). After the security review: the peer kind comes from
    the name at connect time (a relay made or made again later; an unknown
    `sockowl-` user is refused); a full relay slot refuses the relay but
    not the aggregator or a UI; deliveries per second, one "busy", then
    no reply; the reply has the digest, not the bytes; a failed `busctl`
    is tried again after the wait; a seed that cannot be stored is still
    the head; loopback and link-local hub addresses are refused; a
    timestamp file open to the group or others is refused. Fuzz target
    `sockowl-fleet/fuzz` (`genesis_file`), not run in CI.
  - Follow-ups: the keepalive test in the netns harness needs the relay
    and the hub (S17, S18); the S13 channel already sends keepalives.
    "A hub move changes the property without a relay restart" cannot
    happen with a static genesis; the unit test covers "set again when
    the addresses change"; a live test comes with the manifest chain
    (phase 1b). To check live as root: that systemd resets the list on
    the empty array, and that the `sockowld` sandbox can reach the system
    bus. The no-socket test runs `bind`, `accept` and `serve`, but not the
    start path of `run()` (root, the real monitor). Phase 1 never sets an
    empty address list for the relay (a head always has a hub address);
    revisit when a head can rotate the hub away. The relay is
    `head_only` now (security review of PR #36), so S17 cannot read
    snapshots and log events on its relay connection: S17 must decide how
    the relay gets the monitor stream (see its task).
  Release note: UI, notifier and `sockowld` must all be of protocol 20.

### S17 – `sockowl-relay`

- Goal: the process that reads the local daemon and talks to the hub.
- Branch: `feature/relay`. Depends on: S14, S16. Size: M.
- Touches: new `sockowl-relay/Cargo.toml`, `sockowl-relay/src/main.rs`;
  `dist/sockowl-relay.service` (new); root `Cargo.toml`.
- Tasks:
  - Reads the verified head from `sockowld`, dials the hub addresses in
    order, keeps one long-lived session with keepalive.
  - Reads full snapshots and log events, computes deltas, sends at the
    steady rate. Since S16 the `sockowl-relay` uid gets only its hello
    and its own answers (`head_only`) and has 2 slots of its own, not one
    of the 16 `MAX_CLIENTS`: this step must add a read-only stream right
    for the relay peer (no requests beyond the fleet ones) and test it.
  - Passes received manifest data to `sockowld` as bytes. Parses only
    handshake bytes before the handshake has proved the peer.
  - Unit: own user `sockowl-relay`, `ProtectSystem=strict`, no
    capabilities, Noise key via `LoadCredential=`. Off until the host
    has a fleet config. The unit must ship with `IPAddressDeny=any`:
    without it the `IPAddressAllow` that `sockowld` sets restricts
    nothing.
- From the S14 review:
  - The hello is the first envelope of the first update, exactly once;
    a second hello closes the session.
  - Decode each transport update from the hub with its type's function;
    make at most one snapshot update per tick.
  - When `Encoder::encode` returns `TreeTooLarge` or `TooLarge`, send
    the snapshot without the traffic part (or with fewer flows) and show
    a yellow problem; do not reconnect in a loop.
- Tests and acceptance: in the harness, a relay connects to a stub
  responder; restart of `sockowld` reconnects; no write passes yet.
- Proto and versions: uses S14 types.
- Risks: memory and CPU budget (1 % of one core, 30 MB). Measure in S19.
- As built:
  - Crate `sockowl-relay` (in the default members): `src/lib.rs` holds
    the parts without I/O, `Pending` (what `sockowld` sent and the hub
    has not got) and `Link` (one hub session over a S13 `Channel`);
    `src/main.rs` has the sockets and threads. The main loop owns all
    state and gets every input as an event: one thread reads and one
    writes `sockowld`, one dials, one reads and one writes each hub
    connection. The main loop never waits for a socket (outputs go to the
    writers through bounded queues; a manifest delivery over 8 waiting is
    dropped and counted), so `sockowld` never drops the relay as a slow
    client (its write timeout is 10 s) and ticks and keepalives go on
    while a manifest delivery is written. The head read is a flag the
    writer serves first, so it is never dropped and never queued twice.
    Threads start with `std::thread::Builder`; a thread that cannot start
    (for example at `TasksMax=`) ends that connection or dial and is
    tried again later, without a panic.
  - Read-only stream right in `sockowld` (`sockowl/src/daemon.rs`): the
    per-client booleans `light` and `head_only` became `Stream` (`Full`,
    `Light`, `Relay`, `Answers`). `Stream::Relay` gets the hello and a
    full snapshot (with flows) but no backlog, then snapshots, the
    connection log, alerts, listeners and usage as they happen, and its
    own answers; no packets, no DNS log, no status lines. The aggregator
    keeps `Answers` (hello and its answers only). `Peer::may_send` is
    unchanged: the relay sends only `DeliverManifest` and
    `ReadVerifiedHead`. The local protocol did not change (no new
    `VERSION`, no golden file, `sockowl-desktop` untouched).
  - Head and dial: the relay asks `sockowld` for the head after each
    connect, every 60 s and after each manifest delivery. It dials the
    hub addresses of the head in order (TCP connect 3 s each, then the
    handshake with `FileTimestampStore` in `$STATE_DIRECTORY/timestamps`;
    an `AlreadyExists` of the store starts the handshake once more). A
    head with another hub key, address list or port ends the session and
    dials at once; no head ends nothing but no dial starts. Backoff after
    a failure: 1 s doubling to 60 s, back to 1 s once a session got the
    hub's hello. A rekey (`Channel::needs_rekey`) dials a new session
    while the old one carries the updates. The new one takes over once it
    has the hub's hello; the old one then sends what it has queued
    (`Link::drain`), so no update is lost. The old connection is shut
    down 30 s after the switch in any case (`DRAIN_TIMEOUT`), so a hub
    that reads a few bytes now and then cannot keep its two threads alive
    over many rekeys.
    `clock_warning()` is a log line.
  - Session (the S14 review items): the relay's hello is alone in its
    first update (the other versions are known only after the hub's
    hello). The hub's hello must be the first envelope of its first
    update (else `NoHello`) and comes within 10 s (`HELLO_TIMEOUT`);
    after it every envelope decodes only with
    `HubToHostV1::from_envelope` of the negotiated version, so a second
    hello is `WrongType` and closes the session. Before message 2 the
    relay reads only the bytes of message 2 (`StreamReader::response`).
  - Steady rate: after a tick, once `Channel::queued()` is 0, the relay
    makes one transport update: at most one snapshot update from the
    latest snapshot (older ones were replaced), then the usage (only the
    latest), then log events (`Log` messages of up to 1 024, as many as
    fit), alerts and listeners in order, while they fit 4 MiB minus
    64 KiB. Items that do not fit wait; one that fits no update alone is
    dropped with a log line. At most 16 384 items and 8 MiB (strings plus
    128 bytes each) wait, also with no hub session; more drop the oldest.
    Drops reach the hub as the new yellow, host-reportable problem
    `LogIncomplete` with their count, at most every 60 s. The count stays
    in `Pending` until a problem with it is in an update, so a session
    that ends first loses nothing.
    `NeedSnapshot` makes a full update, at most one per 30 s
    (`FULL_EVERY`): a hub that asks in every update cannot make the relay
    send the whole tree each second.
  - Too large: on any encode error (`TreeTooLarge`, `TooLarge`,
    `TooMany`, `TableFull`, `StringTooLong` and the rest) the relay sends
    the snapshot without `collector.flows` and `collector.total_history`
    and reports `HostProblem` `SnapshotReduced` (new `ProblemKind`,
    yellow, in `HOST_REPORTABLE`; added to `host-to-hub` v1, which is
    not released, as in the S14 review). The problem goes at the start
    and again every 60 s while it lasts; the whole snapshot is tried
    again after 60 s, so a large host does not cost a full tree
    conversion each second. The session stays open. If the snapshot
    without the traffic part fails too, nothing goes, the problem says
    so, and one log line is written while it lasts.
  - Hub messages: `Manifest` goes to `sockowld` as `DeliverManifest`
    (at most 4 per second, as `sockowld` checks them, and `MAX_MANIFEST`
    bytes each; more are dropped). `Request` and `Beacon` are dropped: no write passes yet.
    Everything a hub can cause many times (dropped manifests, writes,
    beacons, replies and errors of `sockowld`) is counted and logged only
    at the counts 1, 2, 4, ..., so a hub cannot flood the journal.
  - Unit `dist/sockowl-relay.service`: user `sockowl-relay`,
    `SupplementaryGroups=sockowl`, `LoadCredential=relay-noise.key`,
    `StateDirectory=sockowl-relay` (0700), `IPAddressDeny=any`,
    `SocketBindDeny=any`, `After=sockowld.service`, no capabilities,
    `ProtectSystem=strict`, `InaccessiblePaths=-/var/log/sockowl
    -/var/lib/sockowl -/etc/sockowl` (the group `sockowl` could read
    them; `/run/sockowl` stays), `PrivateIPC=yes`, `RemoveIPC=yes`,
    `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `LimitCORE=0`,
    `MemoryMax=128M`, `CPUQuota=10%`, `StartLimitIntervalSec=300` with
    `StartLimitBurst=5`. Off until the host has a fleet config:
    `ConditionPathExists=` the pin and the relay key, and not enabled by
    any package.
  - The key: systemd makes a `LoadCredential=` file root-owned, mode 0400
    with an ACL for the user (mode 0440 shown), which `keyfile::read_plain`
    refuses. The relay reads the key in `$CREDENTIALS_DIRECTORY` with the
    new `keyfile::read_credential` (owner root or the user, no write bits,
    nothing for others); a `--key PATH` keeps the strict checks.
  - `sockowl-demo --head FILE` answers `ReadVerifiedHead` with the head
    in FILE, so the harness needs no root daemon.
  - Tests: unit tests of `Link` against a hub side in memory (the hello
    goes first and alone; nothing before the hub's hello; a second hello
    closes; a first update without a hello closes; no hello in time
    closes; one snapshot update per tick from the latest snapshot;
    `NeedSnapshot` gives a full update; log events, alerts, listeners
    and usage follow in order with ages; more than one `Log` batch per
    update; a snapshot over 16 MiB of tree
    strings goes without flows with one yellow problem per 60 s and goes
    whole again after the retry time; a list over `MAX_LIST` goes the
    same way; the queue is bounded by count and bytes; drops reach the
    hub as `LogIncomplete`; `NeedSnapshot` in every update gives one full
    update per 30 s; the drop count survives a session that ends before
    the report). In the binary: a rekey loses no log event, the old
    session drains and is shut down at its deadline; a `sockowld` that
    reads nothing does not stop the main loop and still gets the head read
    first; at most 4 manifest deliveries per second. In `sockowl-fleet`: a credential with
    mode 0440 is read, with a write bit or access for others it is
    refused. In
    `sockowld`: the relay gets the stream without packets, DNS log,
    status or backlog, and the full snapshot; the relay cannot send rule,
    ask, profile, block list, device or limit requests (raw lines through
    a real `SO_PEERCRED` session). Harness (`tests/relay.rs`, with the new
    `stub-hub` binary, the hub side as S18 will do it): the relay gets a
    session with a full snapshot and the connection log; a restart of the
    local daemon stops the snapshots and the relay reads it again over the
    same hub session; a 4 s cut keeps the session; a cut longer than the
    keepalive time ends it on the hub (`KeepaliveTimeout`) and the relay
    dials again; a hub restart gives a new session. It ran green with
    `SOCKOWL_HARNESS_USERNS=1 sockowl-harness/run.sh relay_keeps`.
  - Deferred: the keepalive test of S16 (deny-all rule, the `CONNS` entry
    of the hub session dropped, the next push within one keepalive
    interval) needs the real `sockowld` with its kernel part; it moves to
    S19 with the other guard tests. A problem has no "gone" message:
    the hub (S18) shows `SnapshotReduced` while it comes again within
    about 2 minutes. The offer to reset the stored timestamp after
    `ClockAhead` (S18 text) is not built: the relay only logs the clock
    note. Packaging of the user `sockowl-relay` and the unit moves to S19.
    The relay does not check that `IPAddressDeny=` is in effect (it needs
    cgroup v2 with BPF; systemd only warns): S19 tests it on the
    supported systems. A group that opens only the socket of `sockowld`
    (so `InaccessiblePaths=` is not needed) is an S19 packaging task.
    The relay does not cut long `exe` and `parent` strings; the byte
    limit bounds the memory.

### S18 – Minimal `sockowl-hub` with its store

- Goal: the minimal hub of phase 1: accept sessions, check keys, keep
  the head and pass data to UIs.
- Branch: `feature/minimal-hub`. Depends on: S14, S15. Size: L.
- Touches: new `sockowl-hub/Cargo.toml`, `sockowl-hub/src/main.rs`,
  `sockowl-hub/src/store.rs`, `sockowl-hub/src/sessions.rs`,
  `sockowl-hub/src/metrics.rs`; `sockowl-fleet/src/store.rs` (new;
  `fjall`, `chacha20poly1305`); `dist/sockowl-hub.service`; root
  `Cargo.toml`; `sockowl/src/fleet_cli.rs` (`fleet status`).
- Tasks:
  - Accept relay and UI sessions on TCP 7466 and on a unix socket for
    local UIs (same Noise session on top). Check each key against the
    manifest.
  - Forward per-host deltas to subscribed UIs (`HubToUi`).
  - Event store `sockowl-fleet/src/store.rs` on `fjall` (design
    "Storage"), shared with the host ledger of S21: one partition per
    stream kind, key = stream id + big-endian `u64` `seq`, value = the
    CBOR envelope. On the hub each value is encrypted with
    XChaCha20-Poly1305 (`chacha20poly1305::XChaCha20Poly1305`, random
    192-bit nonce in front) with the subkey `sockowl hub store v1`
    derived (BLAKE3 `derive_key`) from the hub disk key (Argon2id
    passphrase or a plain file on LUKS). The model MAC key is a second
    subkey, never the store key. Writes in batches, one
    `PersistMode::SyncAll` commit per batch.
  - Run the storage benchmark again with XChaCha20-Poly1305 and record
    the numbers in the design ("Storage benchmark").
  - Hub store: manifest chain, last TAI64N per member, last state
    statement and beacon counter per member, open proposals (empty in
    phase 1). No host data.
  - A `TimestampStore` (S12) on this store, durable before `store`
    returns. An admin command resets the stored TAI64N of one member
    (for a member whose clock was far ahead).
  - Call `Responder::confirmed(addr, member key, now)` when a session
    becomes confirmed (S12). Persist the confirmed table, or seed it at
    start from the last confirmed address of each member, so a hub
    restart does not put every member behind the general budgets.
  - The hub needs a synchronized clock (NTP). When the hub refuses many
    members with `ClockAhead`, it shows the red problem "hub clock
    behind". The relay shows `clock_warning()` as a clock note and, when the
    hub refuses it, offers the reset of its stored timestamp.
  - The hub unit sets `LimitCORE=0`, so a core dump never holds the hub
    Noise key.
  - Fleet metrics of the design; `sockowl fleet status` prints them.
  - Runs as user `sockowl-hub`, no root.
- Limits from the S13 review: a cap on open connections that are not
  past the handshake, per source address and in total; a test fills
  both caps and shows that a new source still gets in after the
  accept timeout. Count it as a problem and a metric when one member
  key often evicts its own sessions in `MemberSessions`: the key is
  probably used on two machines.
- From the S14 review:
  - The hello is the first envelope, exactly once; a second hello closes
    the session.
  - Decode a host's transport update only with `net::host_to_hub` (one
    snapshot update per transport update), with one `UpdateBudget` per
    host session; close the session on `UpdateRate`. Use `hub_to_ui`
    with one budget per UI session in the same way. Apply at most a fixed number
    of updates per host and tick, and decode the latest tree into a
    snapshot once per tick.
  - Turn a host's problem into a `ProblemV1` only with
    `HostProblem::into_problem(sending host)`: the hub sets the subject
    and the severity, and drops kinds outside `HOST_REPORTABLE`.
  - One `Decoder` per host session; a reconnect starts with a full
    update.
- From S17: the relay uses `sockowl_transport::Settings::default()`
  (tick 1 s, keepalive 10 s); the hub must use the same values. The
  relay's first update holds only its hello; the hub answers with its
  own hello in its first update. `sockowl-harness/src/bin/stub-hub.rs`
  is the hub side of a host session as the tests need it; replace it
  with the real hub in `tests/relay.rs`. A host reports `SnapshotReduced`
  again every 60 s while it lasts: show it until it has not come for
  about 2 minutes. The same for `LogIncomplete` (at most every 60 s, with
  the count of items dropped since the last report).
- Tests and acceptance: proposals, heads and timestamps survive a hub
  restart; a key not in the manifest is refused; a value with a changed
  byte fails its tag and is a red problem; a stored key with a wrong
  format is refused.
- Proto and versions: uses S14 types.
- Risks: the hub decodes data from every host. Limits and fuzz targets
  from S14 apply; `cargo fuzz` runs on each PR from S19.
- As built:
  - Store `sockowl-fleet/src/store.rs`: fjall 3.1.13 (no default
    features, so no LZ4: the values are encrypted and do not compress).
    `Store::open` makes the directory with mode 0700, or refuses one that
    is a symlink, not owned by this user or open to the group or others;
    fjall's lock file refuses a second process. A key is the 32-byte
    stream id and the big-endian `u64` `seq` (40 bytes); a stored key of
    another length is the error `BadKey`. A value is deterministic CBOR
    (checked on every write and every read), at most `MAX_UPDATE`
    bytes, sealed with XChaCha20-Poly1305 (random 24-byte nonce in
    front, tag after it); the associated data is the partition name with
    its length byte, then the key. `StoreKey::derive` is BLAKE3
    `derive_key` with `HUB_STORE_CONTEXT` (`sockowl hub store v1`);
    `HUB_MODEL_MAC_CONTEXT` is a second subkey. `Batch::commit` is one
    fjall batch with `PersistMode::SyncAll`. A damaged entry (`Tag`,
    `BadKey`, `Size`, `Cbor`; `StoreError::is_damage`) is returned as
    the error of that entry, and a scan goes on after it. Two test hooks
    (`insert_raw_for_tests`, `flip_for_tests`, `#[doc(hidden)]`) write
    damaged entries.
  - The storage benchmark ran again with XChaCha20-Poly1305 (an ignored
    test, `store::tests::benchmark`); the numbers are in the design
    ("Storage benchmark").
  - Crate `sockowl-hub` (default member): `store.rs`, `sessions.rs`,
    `metrics.rs` in a library, `main.rs` with the sockets.
    - Hub store (`store.rs`), partitions `manifest` (stream: the fleet
      fingerprint, `seq` the manifest `seq`, value: the genesis file as
      received), `timestamps`, `confirmed`, `state`, `beacons` (stream:
      the member's Noise key, `seq` 0) and `proposals` (stream: the
      proposal id). The timestamps are read into memory at open;
      `TimestampStore::store` commits one batch before it returns. A
      timestamp that fails its check (a wrong tag, a sealed value too
      short, CBOR, or a TAI64N of a wrong length; `StoreError::Size` now
      carries its key) marks its member: the hub refuses
      that member's handshakes (`NotMember`) and shows the new red
      problem `StoreDamaged` (in `ProblemKind`, not host-reportable,
      added to the unreleased `hub-to-ui` v1 like `SnapshotReduced`),
      because an unknown last timestamp would allow a replay. The reset
      clears it. A stored manifest that fails is `StoreDamaged` for the
      fleet; the hub then uses the seed file and does not write over the
      stored value. The `state`, `beacons` and `proposals` partitions
      have their functions and tests, but nothing fills them yet.
    - Start: `fleet.pin`, `genesis.manifest`, `hub-noise.key` and
      `hub-disk.key` from `--config DIR` (files of this user; keys with
      the strict checks), else from `$CREDENTIALS_DIRECTORY` (keys with
      `keyfile::read_credential`), else `/etc/sockowl/fleet`. A disk key
      with a passphrase needs `--disk-passphrase-file` (new
      `keyfile::read_locked_credential` for a credential). The genesis
      comes from the store, else from the seed file (then stored), and
      must be the pinned fleet; the hub's Noise key must be the hub's key
      in it. The hub listens on the hub addresses of the manifest, port
      7466 (or `--listen`), on `ui.sock` (mode 0666, Noise on top; the
      source for the caps and rate limits is `::1`) and on `admin.sock`
      (mode 0600). The confirmed table of the responder is seeded from
      the stored address of each member; a confirmed session writes its
      address when it changed.
    - Connections (`sessions.rs`): one thread per connection
      (`std::thread::Builder`; a thread that cannot start ends its
      connection). Before key confirmation a TCP connection holds a
      pending slot: at most 256 in total and 8 per source (an IPv4
      address or an IPv6 /64). The last 64 slots are only for sources in
      the responder's confirmed table (new
      `Responder::is_confirmed_source`), and an unknown source also
      counts against 32 per IPv4 /24 or IPv6 /48; so idle connections
      from many unknown networks cannot lock the members out. The unix
      socket has its own table: 32 in total and 4 per peer uid
      (`SO_PEERCRED`, the full 32-bit uid); the last 8 are only for uids
      whose source is in the confirmed table, so a user with a subuid
      range cannot fill them all. A unix connection's source for the
      transport's rate limits and the confirmed table is
      `unix_source(uid)` = `2001:db8:<uid high 16 bits>:<uid low 16
      bits>::`, so each uid has its own /64 (the transport counts IPv6
      per /64). 2001:db8::/32 is the documentation prefix; the hub
      refuses TCP sources in it. Over a cap the
      connection is closed at once and counted. Message 1 must come
      within the accept timeout (3 s) and the confirmation within the
      handshake timeout (5 s), so full caps free themselves. Only host and user members get in. A host key
      always gets a host session, a user key a UI session. The third
      session of a key closes its oldest (`MemberSessions`); 3 such
      evictions within 10 minutes show the red problem
      `KeyInTwoSessions` ("the key is probably used on two machines")
      and count in the metric `evictions`. `ClockAhead` of 3 distinct
      member keys within 10 minutes shows `HubClockBehind` (the detail
      names the last source); one member from many addresses, or a
      replay of its message 1, counts once. `HandshakeError::ClockAhead`
      now carries the initiator's public key (message 1 decrypted with
      it), so keys that are not members do not count. A fleet with
      fewer than 3 host and user members never shows it.
    - Host sessions: the hello first and once (10 s after confirmation),
      the hub's hello back (head `seq` 0 and the fingerprint) and the
      genesis file as `HubToHost::Manifest` when the relay's head is not
      the hub's. Then `net::host_to_hub` with one `UpdateBudget` per
      session and one `Decoder` per session; at most 4 snapshot updates
      per tick (more wait in the socket, so TCP slows the relay); a gap
      sends one `NeedSnapshot` until a full update comes. A clock skew
      over 60 s in the hello is `ClockSkew` until a hello without it.
      Host problems only through `HostProblem::into_problem`; each is
      shown until it has not come for 120 s (`HOST_PROBLEM_HOLD`),
      details cut to 256 bytes. A host's report never replaces a problem
      the hub found about it (for example its own `BadMessage` or
      `ClockSkew`), so a host cannot shorten the hold. A session that ends on a bad message
      (any `NetError`, a protocol `DeltaError`, a hello error, a frame
      error other than a timeout) is the red `BadMessage` for 10
      minutes. A host that had a session and has none for 30 s is
      `Offline`. Settings: `Settings::default()`, as the relay.
    - UI sessions: `Subscribe` takes only host names of the manifest.
      At each tick, once the channel has sent what it had, the hub sends
      in one update of at most 4 MiB minus 64 KiB: the hosts deferred at
      the last tick, the active problems that are new, changed or 60 s
      old (`PROBLEM_REPEAT`), then each other subscribed host whose
      snapshot changed, encoded with one `Encoder` per host and UI (full
      first; `NeedSnapshot` forces a full one). A host that does not fit
      is deferred: it goes before the problems at the next tick, as a
      full update, so problems due at every tick cannot keep it out; the
      hosts after it still go if they fit. A host that
      does not fit even alone, or a snapshot over the update limits, is
      skipped, counted as dropped and shown as `SnapshotReduced` of that
      host.
    - Metrics (`metrics.rs`, `StatusV1`): per member sessions,
      handshakes, refused, evictions, bad messages, updates (full),
      update lag (the age of the last update), log events, alerts,
      listeners, dropped, bytes and bytes per second, head (`current`,
      `behind`, `none`), last beacon (always none); in total also
      refused handshakes by reason, rate and budget refusals, pending
      connections and refusals, open proposals, store bytes, the active
      problems and the last 16 session ends. The admin socket (root or
      the hub user, `SO_PEERCRED`) answers `{"Status":{}}` and
      `{"ResetTimestamp":{"member":"NAME"}}`, one JSON line each.
      `sockowl fleet status [--socket PATH] [--json]` prints the status
      with every string sanitized; `sockowl-hub reset-timestamp MEMBER`
      is the admin command of the reset.
  - Unit `dist/sockowl-hub.service`: user `sockowl-hub`, no
    capabilities, `LoadCredential=` of the four fleet files,
    `StateDirectory=sockowl-hub` (0700), `RuntimeDirectory=sockowl-hub`
    (0755, for `ui.sock`), `SocketBindAllow=tcp:7466` with
    `SocketBindDeny=any`, `InaccessiblePaths=` of the host's sockowl
    files, `ProtectSystem=strict`, `PrivateIPC=yes`, `LimitCORE=0`,
    `UMask=0077`, `TasksMax=4096`, `LimitNOFILE=16384`;
    `ConditionPathExists=` the four fleet files.
  - Harness: `stub-hub` is gone; `tests/relay.rs` runs the real hub
    with a static genesis of the hub, `h1` (the relay's key) and a
    controller, and reads its status on `admin.sock`. It also removes
    the seed file before the hub restart (the hub starts from its store)
    and runs `sockowl fleet status` at the end; `run.sh` builds
    `sockowl-hub` and `sockowl` with the feature `fleet`. It ran green
    with `SOCKOWL_HARNESS_USERNS=1 sockowl-harness/run.sh`.
  - Tests in `sockowl-hub`: a host session gets the hello and the
    manifest, its update and problems count, a gap gives `NeedSnapshot`;
    a second hello and a first update without a hello close the session
    (`BadMessage`); a key not in the manifest is refused and nothing is
    stored for it; timestamps and the confirmed table survive a restart
    and a replayed message 1 is refused before and after it; a changed
    byte of a stored timestamp is a red `StoreDamaged` and refuses the
    member until the reset; a stored key of a wrong format is refused;
    another disk key reads nothing; both pending caps fill and a new
    source gets in after the accept timeout; a third session evicts the
    oldest; a UI gets the subscribed host (a full update that decodes to
    the host's snapshot) and its problem; host problems hold for
    120 s and offline hosts show; the clock problem; IPv6 sources share
    their /64; the Noise key must be the hub's.
  - Deferred:
    - Signed writes, proposals, signatures, beacons, attestations, acks
      and state statements are counted as dropped and not forwarded
      (S23 to S29 add them; the store partitions for them exist).
    - Log events, alerts, listeners and usage of a host are counted but
      no `HubToUi` v1 message carries them: a new `hub-to-ui` version
      (S37 or S38).
    - The relay's offer to reset its stored timestamp after
      `ClockAhead` (S17 deferred it here) is still not built; the hub
      has its own reset. Moves to S19.
    - A prompt for the disk key passphrase at boot
      (`systemd-ask-password`) and the packaging of the user
      `sockowl-hub` and the unit: S19.
    - "Store rolled back" (a host that sees the hub accept an older
      timestamp than it last sent) needs the host side: S21.
    - The hub encodes each changed host once per subscribed UI per tick;
      with many UIs that costs CPU and one tree per host and UI. S19
      measures it with the decoder memory.
    - Head lag is only `current`, `behind` or `none` (from the hello);
      the time since the last beacon and the age of open proposals need
      S25 and S29.

### S19 – Phase 1 acceptance, packaging and CI

- Goal: the phase 1 acceptance of the design passes in the harness, and
  the new parts build and package.
- Branch: `feature/phase1-accept`. Depends on: S11, S17, S18. Size: M.
- Touches: `sockowl-harness/tests/phase1.rs`; `.github/workflows/ci.yml`,
  `.github/workflows/release.yml`; `packaging/`, `dist/`; `README.md`
  (phase 0 SSH section).
- Tasks:
  - Harness tests for every phase 1 criterion: snapshots pass between
    namespaces with the static genesis; replayed message 1 is refused,
    also after a hub restart; `sockowld` has no listening socket; fleet
    guard entries keep the session up with a deny-all rule and ask mode;
    an inbound SYN from `hub_ip:7466` to port 8080 is denied; the relay
    gets no group rights on the socket; the hub keeps its store over a
    restart.
  - Budgets: an idle host sends at most 1.5 KB/s; the relay uses at most
    1 % of one core and 30 MB.
  - CI: `cargo fuzz` targets for a short time per PR, `cargo audit`,
    arm64 build with the new crates (`snow`, `ed25519-dalek`, `argon2`,
    `zstd`).
  - Packaging: new system users, units, `/etc/sockowl/fleet/`,
    `/var/lib/sockowl/fleet`, in a separate package or optional part.
    From S17: the user `sockowl-relay` (in group `sockowl`), the binary
    and `dist/sockowl-relay.service` (not enabled by default), and
    `run.sh` already builds `sockowl-relay`. Measure the relay against
    its `MemoryMax=128M` and `CPUQuota=10%` and lower them. Give the
    socket of `sockowld` its own group (for example `sockowl-socket`)
    for the relay, so it is not in `sockowl` and the unit needs no
    `InaccessiblePaths=`. Check that `IPAddressDeny=` and
    `SocketBindDeny=` work on every supported system (cgroup v2 with
    BPF), and make the relay or the install warn where they do not.
  - From S16 and S17: the keepalive test with the real `sockowld`:
    deny-all rule, drop the `CONNS` entry of the hub session, the hub's
    next push arrives within one keepalive interval.
  - From S18: package the user `sockowl-hub` and
    `dist/sockowl-hub.service` (not enabled by default), with a prompt
    for a disk key passphrase at boot (`systemd-ask-password`) or the
    documented plain key on LUKS. Measure the hub (threads, the decoders,
    one encoder per host and UI) and set `MemoryMax=` and a lower
    `TasksMax=` in its unit. The relay offers the reset of its stored
    timestamp when the hub refuses it with `ClockAhead` (from S17, not
    built in S18). The replay test after a hub restart can use the real
    hub of `tests/relay.rs`. Bind `ui.sock` with mode 0660 and the group
    `sockowl-ui` (made by the package; local users who may run a UI are
    added to it), in place of 0666 in S18.
  - README: phase 0 (SSH) as the supported way until phase 2.
- From the S14 review: measure the memory of a decoder at the tree
  limits (about 120 to 150 MiB, peak 300 to 400 MiB in `apply`) and of
  real busy hosts, then lower `MAX_TREE_NODES` and `MAX_TREE_BYTES` with
  headroom. Set a hub-wide memory budget and `MemoryMax=` in the hub
  unit.
- Tests and acceptance: as above.
- Proto and versions: none new.
- Risks: live root check of the guard entries with deny-all and ask
  mode on a real machine.

- As built:
  - Harness `sockowl-harness/tests/phase1.rs` (with the helpers of
    `tests/relay.rs` moved to `tests/common/mod.rs`, and the new binary
    `noise-probe`): the relay of `h1` gets a session with the real hub
    and the static genesis; then the relay's CPU time and peak memory
    over 30 s and the bytes the hub got from `h1` in that time. A
    second host key `h2` sends a fresh message 1 (message 2 comes), then
    the same bytes again: no message 2, and the hub counts a refused
    handshake. After a hub restart the replay is refused again (the
    store kept the timestamp) and a new message 1 still gets in. The
    snapshots between namespaces, a restart of the local daemon, the cuts
    and the store over a hub restart stay in `tests/relay.rs`. Both ran
    green with `SOCKOWL_HARNESS_USERNS=1 sockowl-harness/run.sh`.
  - Measurements (a desktop machine; debug build in the harness, release
    build for the delta example):
    - Relay with the demo daemon (a made-up busy host, not an idle one):
      0.40 % of one core, peak 7.6 MiB, 1 553 bytes per second to the
      hub. The design budget (1 % and 30 MB) holds; an idle host sends
      less than this busy one, so the 1.5 KB/s budget of an idle host
      is close to met already in this test, but must be measured with
      the real `sockowld` (manual acceptance).
    - Delta encoder and decoder (`cargo run --release -p sockowl-proto
      --example delta_memory`, a counting allocator, the golden snapshot
      with N flows, a third of the flows changing per step):

      | Flows | Encoder full / delta | Encoder keeps | Decoder full / delta | Decoder peak | Decoder keeps |
      |---|---|---|---|---|---|
      | 100 | 0.5 / 0.9 ms | 0.6 MiB | 0.7 / 0.6 ms | 0.7 MiB | 0.6 MiB |
      | 1 000 | 4.4 / 8.0 ms | 6.1 MiB | 6.2 / 5.5 ms | 6.2 MiB | 5.7 MiB |
      | 5 000 | 23.5 / 53.4 ms | 30.3 MiB | 48.5 / 30.5 ms | 33.6 MiB | 29.9 MiB |
      | 10 145 | 51.2 / 91.7 ms | 61.5 MiB | 67.0 / 63.0 ms | 67.9 MiB | 60.5 MiB |

      10 145 flows is the largest snapshot of this shape that encodes:
      above it one update is over `MAX_UPDATE` (`TooLarge`), before the
      tree limits (`MAX_TREE_NODES`, `MAX_TREE_BYTES`) are reached. So
      the decoder peak of the S14 estimate (300 to 400 MiB in `apply`) is
      not reachable with snapshots that the relay sends whole; the relay
      sends a larger host without its traffic part (S17).
    - The hub's cost per UI: one encoder per host and UI. Per tick and
      changed host it costs the delta time of the table above (about
      8 ms for 1 000 flows) and keeps the memory of the encoder column.
      10 UIs on 50 hosts of 1 000 flows: about 3 GiB and 4 s of CPU per
      tick, too much; 2 UIs: about 600 MiB and 0.8 s per tick.
  - The relay's rights on the socket. `sockowld` gives each fleet
    service user that exists (`sockowl-relay`, `sockowl-aggregator`) an
    ACL entry (rw) on its socket after it set root:sockowl 0660
    (`grant_users`, the xattr `system.posix_acl_access`; the mode stays
    0660, the ACL mask is the group's rw). Only the relay: no package
    makes `sockowl-aggregator` yet. The uid comes from `/etc/passwd` (a
    local user, never a directory account through NSS) and must be a
    system uid (1 to `SYS_UID_MAX` of `/etc/login.defs`, default 999);
    `sockowld` keeps the uids of both service users from its start
    (`Access`), and `allowed()` gives the relay or aggregator role only
    to that name with that uid (a user made again with another uid needs
    a restart of `sockowld`). The relay is in no group: the unit lost
    `SupplementaryGroups=sockowl`; `InaccessiblePaths=` stays, because
    `rules.toml`, the block lists and `/var/lib/sockowl` are readable by
    others. The packages remove `sockowl-relay` from group `sockowl`
    (`gpasswd -d`, errors ignored). A file system without ACLs logs a
    warning (check ACL support of /run, then restart `sockowld`). The
    Arch scriptlets run `systemd-sysusers sockowl-fleet.conf` before the
    restart of `sockowld`, as the .deb postinst does, so `sockowld` starts
    with the relay's uid. No new group: an ACL entry for the uid is narrower
    than a group `sockowl-socket`, and users of the UI keep their one
    group.
  - Relay: `reset-timestamp`. When a handshake whose timestamp is more
    than an hour ahead of this clock (`clock_warning`) gets no message 2
    (the hub refuses `ClockAhead` without an answer), the error in the
    log names the cause and the exact command:
    `sudo -u sockowl-relay sockowl-relay reset-timestamp HUB_KEY`. The
    command forgets the stored timestamp of that hub key
    (`FileTimestampStore::reset`; it must run as the user that owns the
    file). The next dial uses this clock.
  - Start check of the sandbox (`sockowl_fleet::sandbox`): under systemd
    (`INVOCATION_ID`) the relay sends one UDP datagram to
    127.0.0.1:47466 (the egress filter of `IPAddressDeny=any` refuses it
    with `EPERM`; a TCP connect would only time out) and tries a bind on
    it (`SocketBindDeny=any`); the hub tries the bind. A hub address of
    127.0.0.1 lets the datagram through: the warning says so. A UDP socket that cannot
    be bound gives "could not check", never "in effect": only the send
    decides. Anything but `EPERM`
    logs a warning that the filter is not in effect (or could not be
    checked). The start goes on: the filters are a second line.
  - Hub: `ui.sock` is mode 0660 with the group `--ui-group` (default
    `sockowl-ui`), made with umask 0177 so nobody connects before the
    mode is set. Without the group, or when the group cannot be set (the
    hub is not in it, or the gid is not mapped in a user namespace), it is
    0600 and the hub logs it. Both unix sockets are bound before the store
    opens and before any thread starts (the umask is process-wide). The
    unit has `SupplementaryGroups=sockowl-ui` (to set the group).
  - Hub passphrase: no file holds it. `dist/sockowl-hub-passphrase.socket`
    (`/run/sockowl-hub-passphrase.sock`, 0600, `Accept=yes`) starts
    `sockowl-hub-passphrase@.service` per connection, which runs
    `systemd-ask-password` with `StandardOutput=socket`
    (`ReadWritePaths=/run/systemd/ask-password` under
    `ProtectSystem=strict`). The drop-in
    `dist/sockowl-hub-passphrase.conf` makes the hub require the socket
    and read `LoadCredential=hub-disk.pass:` from it, with
    `--disk-passphrase-file`. A question waits at most 10 minutes
    (`--timeout=600`, `RuntimeMaxSec=11min`), so a cancelled hub start
    does not keep the one connection of the socket. Each start of the hub
    asks once; there is
    no cache (a cached wrong passphrase would stick). Off by default.
  - Units: relay `MemoryMax=128M` and `CPUQuota=10%` stay (not lowered):
    a normal host is far below, but the largest snapshot that encodes
    needs about 62 MiB for its encoder and 90 ms per update. Hub
    `TasksMax=4096` stays (288 pending connections and 2 sessions per
    member of `MAX_MEMBERS` 1 024: about 2 400) and `MemoryMax=2G`.
  - Packaging (optional part of the `sockowl` package, no new package):
    `sockowl-relay` and `sockowl-hub` in `/usr/bin`, their units and
    `sockowl-hub-passphrase.socket` and `@.service` (none enabled; the
    packages stop and disable the fleet units on remove),
    `sysusers.d/sockowl-fleet.conf` (users `sockowl-relay`, `sockowl-hub`,
    group `sockowl-ui` with `sockowl-hub` in it), `tmpfiles.d/sockowl-fleet.conf`
    (`/etc/sockowl/fleet` and `/var/lib/sockowl/fleet`, root 0700), the
    drop-in in `/usr/share/doc/sockowl/`. The .deb postinst runs
    `systemd-sysusers` and `systemd-tmpfiles` for them; Arch runs both
    from its pacman hooks. The PKGBUILD and `.SRCINFO` did not change
    (they use `install-tree.sh`). `check-headless.sh` passes: both
    binaries are default members without GUI crates.
  - CI: a job `audit` (`cargo audit`; vulnerabilities fail, unmaintained
    and yanked crates are warnings, `cargo deny` decides on them) and a
    job `fuzz` with one entry per target (`genesis_file`, `delta`,
    `snapshot`, `frame`, `message1`), 60 s each on the pinned nightly,
    crash inputs as artifacts. The arm64 build of the new crates was
    already there: the `kernel` job builds the release (default members:
    hub, relay, `snow`, `ed25519-dalek`, `argon2`, `zstd`) on
    `ubuntu-24.04-arm`, and the release builds `ubuntu-22.04-arm`.
  - README: "Many hosts (SSH)" (phase 0 as the supported way until phase
    2), the fleet part of the package, and the relay's ACL in the note of
    protocol version 20.
- Manual acceptance (the owner; root, the kernel part and systemd).
  Build `sockowld` with `--features fleet` and eBPF; a hub machine and a
  host in one static genesis (as `tests/relay.rs` makes it):
  1. Packages: install the .deb or the Arch package. `getent passwd
     sockowl-relay sockowl-hub` and `getent group sockowl-ui` exist;
     `id sockowl-relay` shows no group `sockowl`; `/etc/sockowl/fleet`
     and `/var/lib/sockowl/fleet` are root 0700; `systemctl is-enabled
     sockowl-relay sockowl-hub sockowl-hub-passphrase.socket` says
     disabled.
  2. Socket ACL: after a restart of `sockowld`, `getfacl
     /run/sockowl/sockowl.sock` shows `user:sockowl-relay:rw-`. As the
     relay user, `sudo -u sockowl-relay cat /var/log/sockowl/connections.log`
     is refused, and the relay still gets its session.
  3. `sockowld` has no listening socket: `sudo ss -lntup | grep sockowld`
     and `sudo ss -lnwp | grep sockowld` print nothing (only the unix
     socket in `ss -lx`).
  4. Guard entries: with the host in the fleet, a rules file with one
     deny rule for every program (`[[rule]] action = "deny"`) and
     `--ask`, the relay keeps its session (`sockowl fleet status` on the
     hub: `h1` has 1 session, updates go on) for 10 minutes; the Rules
     tab shows the `guard (fleet)` rows.
  5. Direction: with the deny-all rule of item 4 and a listener on port
     8080 of the host, send SYNs from the hub with source port 7466
     (`sudo hping3 -S -s 7466 -k -p 8080 -c 3 HOST`): the listener gets
     no connection and the host's connection log shows the denials.
  6. Keepalive with the real `sockowld` (from S16 and S17): with the
     deny-all rule, delete the `CONNS` entry of the hub session (`sudo
     bpftool map delete` on the pinned map with its key); the hub's next push reaches the relay within one
     keepalive interval (10 s) and the session stays (`sessions_total`
     does not grow).
  7. Budgets on a real idle host: over 10 minutes `sockowl fleet status
     --json` shows `bytes_per_second` of the host at most 1 500, and
     `systemctl show sockowl-relay -p CPUUsageNSec -p MemoryPeak` gives
     at most 1 % of one core and 30 MB.
  8. Sandbox: `journalctl -u sockowl-relay -u sockowl-hub` has no
     "is not in effect" warning on each supported system (Debian 12 and
     13, Ubuntu 22.04 and 24.04, Arch); `systemd-analyze security
     sockowl-relay` for the record.
  9. Passphrase: a disk key with a passphrase, the drop-in installed; at
     boot the console asks; the hub starts; nothing below `/run` holds
     the passphrase. A wrong passphrase: the hub fails, and
     `systemctl restart sockowl-hub` asks again.
  10. Clock: set the host clock two hours ahead, let the relay dial,
     set it back: the hub refuses the relay, its log offers
     `reset-timestamp`; the command ends it at once.
  11. `ui.sock`: `stat /run/sockowl-hub/ui.sock` shows 0660 and the group
     `sockowl-ui`; a user outside the group cannot connect.
- Deferred:
  - The criteria of the kernel part (items 3 to 7 above) have no
    automatic test: the harness has no eBPF, and `sockowld` reads its
    fleet files from fixed paths in `/etc` and `/var/lib`. A CI job as
    root on the `kernel` runners could run them once `sockowld` takes
    its fleet paths as options.
  - The idle budget (1.5 KB/s) is measured only with the busy demo
    host; the real idle number is item 7.
  - `MAX_TREE_NODES` and `MAX_TREE_BYTES` are not lowered: the update
    limit binds first for the snapshots measured, and the numbers of
    real busy hosts (item 7 on a busy host) should decide them.
  - A hub-wide memory budget in the code (for example a cap on the
    encoders of all UIs, or one shared encoding per host for UIs at the
    same state): `MemoryMax=` is the only bound now. With many UIs the
    per-UI encoders cost the most (see the table); phase 2 (S37, S38)
    should share them.
    Known limit: the hub keeps `MemoryMax=2G` (owner decision). At the
    largest snapshot the protocol allows, one encoder per pair of UI and
    host needs about 62 MiB, so about 30 such viewers reach 2 GiB, and
    systemd then kills the hub. These numbers come only from the demo
    host and the harness, not from a real system. S37 and S38 share the
    encoders and remove this limit.
  - The relay does not reset the timestamp by itself: only the admin
    command, as the design says.
  - The harness measures a debug build; the release relay is lighter.

## Phase 1b – Fleet trust

The first steps (S20 to S28) give a fleet with one controller. It needs
none of the contest rules. S29 to S35 add more controllers and the rest.

### S20 – Manifest chain and the version floor

- Goal: the manifest becomes a hash chain that only grows.
- Branch: `feature/manifest-chain`. Depends on: S19. Size: M.
- Touches: `sockowl-fleet/src/manifest.rs`, `sockowl-fleet/src/chain.rs`
  (new); `sockowl/src/fleet.rs`; `sockowl-hub/src/store.rs`.
- Tasks:
  - Version number and parent hash; refuse a version that does not
    extend the head, and one whose signatures do not meet the rules of
    its parent.
  - Field `floor` per type; a lower floor is refused; a member below the
    floor is "outdated" and read-only for that type.
  - Member state machine (S06 table) drives member entries.
  - The hub distributes new versions; `sockowld` stores only verified
    ones and updates the guard entries.
- Tests and acceptance: rollback refused; a second chain refused; a
  lower floor refused; a gap in the stream is filled before anything is
  applied; golden files of a 3-version chain.
- Proto and versions: manifest change events under `sockowl/manifest/v1`
  (diff types: member-added, member-changed, floor-raised).
- Risks: the chain is forever. Every decoder and upcaster stays in every
  build.
- As built:
  - New module `sockowl_fleet::chain`. The genesis is version 0; its hash
    is the fleet fingerprint. Every later version is one event of the
    stream `manifest`: an `EnvelopeV1` of type `sockowl/manifest/version`
    v1, `seq` the version number, `prev` the hash of the version before
    (zero for version 1, as for every first event; version 1 is tied to
    the genesis by the `fleet` of its change), `causation` the change id,
    `sig` null. The hub builds the envelope and does not sign it; nothing
    in it is trusted. The head is the hash of the newest version
    (`VerifiedHeadV1.head`, with `rev` the `seq`).
  - Body `VersionV1 {change, sigs}`: the signed bytes of one change and
    the signatures, sorted by key. Change `ChangeV1 {ctx, fleet, id,
    expiry, pre, diff}` with the context `sockowl/manifest/v1`, as in the
    design. `pre` maps each member name the diff reads or changes to the
    hash of its entry, or null for a member that must not exist yet. The
    entry hash is BLAKE3 of `sockowl/manifest/entry` v1 `{member, state}`
    (the entry and its folded state word), so a suspension that was
    resumed cannot be replayed with old preconditions. Each `diff` item is
    `{type, version, body}`, so a type or version a build does not know is
    "cannot read manifest vN" (`ChainError::Undecodable`), never a broken
    change.
  - Checks of each version against the fold of its parent
    (`Chain::prepare`, then `commit`; nothing changes before all pass):
    it extends the head (`seq` + 1 and `prev`); a version at a `seq` the
    member has, with another hash, is refused (`Conflict`: a rollback, a
    second chain, or a fork, which S32 handles); the encoded version has
    at most `MAX_VERSION_BYTES` (1 MiB less 4 160 bytes), so each version
    fits in one segment; its time (`issued_at`) is not before the time of
    its parent (the genesis time for version 1), so the times of the chain
    only grow; the change has this fleet, was never applied (change ids
    are kept), and its expiry is not before the envelope time; exactly one valid signature of each
    controller whose state word may sign, and no other key (the recovery
    key signs nothing here, S34); the preconditions hold and name every
    member the diff changes; the result has one hub, at least one
    controller that may sign, no key used twice (keys of removed members
    stay used forever), and valid names of aggregators and forwarded
    hosts. `Chain::commit` refuses a checked version that was not checked
    on the current head.
  - Expiry and time (a conservative rule for the forever stream, see
    Owner): the expiry is compared only with the envelope time, never
    with a clock, so every member and every later replay checks a version
    the same way. The hub sets the envelope time from its clock but never
    below the time of the head. Because times only grow, a change that
    expired before the head's time can never be applied later, also by a
    hub that sets a time in the past. A host does not apply a version
    whose time is more than 1 hour ahead of its own clock
    (`chain::MAX_FUTURE_MS`; it would hold the chain to that time). It
    keeps it (and the rest of its segment), tries it again with each
    delivery and every minute (`sockowld`, `RETRY_KEPT`), and applies it
    once its clock reaches that time; the reply says "the hub clock is
    ahead, or this one is behind". Stored versions are not checked
    against the clock. The hub does not write such a time: it refuses a
    new version (red `HubClockBehind`) while the head's time is more than
    1 hour ahead of its clock, and (a `ClockSkew` problem of the fleet)
    while its clock is more than 30 minutes ahead of the median member
    clock. It estimates each member's clock from the member's last hello
    plus the time since, so a hub clock that jumps after the hellos is
    found too. Before any hello it cannot tell, and writes with its own
    clock.
  - Diff types (all `sockowl/manifest/<name>` v1, golden files in
    `sockowl-fleet/testdata/sockowl/manifest/`): `member-added` (a host
    or user; its word goes Invited, Pending, Active through the S06
    Member machine; the signatures of all controllers are the approval);
    `member-changed` (a new entry, an event, or both; only `capture`,
    `binding`, `valid_until`, `aggregator`, `forwards` and `addrs` may
    change; events `suspend`, `resume`, `remove` through the Member
    machine; never for a controller, no event for the hub);
    `floor-raised` (per type the lowest version members may still write;
    each entry must be above the current floor of its type, so a lower or
    equal floor refuses the version).
  - Floor: `ManifestState::outdated` lists the types a member writes below
    their floor. `sockowld` logs them at start and after each new head
    (against the types of `hello::SUPPORTED`; S21 adds the ledger types).
    The hub compares the floor with the versions in each member's hello
    and shows `ProtocolTooOld` for that member, with the types. A floor
    has no upper bound in the chain and cannot be lowered, so
    `Hub::append_change` refuses a floor above the highest version this
    hub build knows for the type, and a floor of a type it does not know
    (a hub rule, not a chain rule: a newer build may raise it further).
  - Delivery: the relay passes bytes as before; they are a genesis file
    or a segment `sockowl/manifest/segment` v1 (1 to 1 024 version events,
    at most 1 MiB). `sockowl_fleet::host` applies a version only after it
    checked, writes it first to
    `/var/lib/sockowl/fleet/chain/<seq, 20 digits>.version` (0600, the
    directory 0700; the state directory is synced when `chain/` is new),
    then makes it the head; so the head does not go back over a restart.
    At start the stored versions are applied in order up to the first one
    that is missing or does not check (a start message); then the head is
    that version's parent until the hub sends the rest again, and another
    version at that `seq` still needs the controllers' signatures. A
    version after a gap waits in memory (only an event of the stream
    `manifest`, of the version type and without a signature of its own;
    at most 64 versions, 4 per `seq`, and 4 MiB; for a full `seq` a new
    version whose `prev` fits neither the head nor a kept version before
    it is dropped, and one that fits replaces the first kept one that
    does not fit, else the oldest; over the bounds the highest `seq` is
    dropped first) and is applied only when the gap is filled. This
    bounds memory only: a relay or hub that sends many fakes with a
    fitting `prev` can still push the real version out, as it can
    withhold it anyway; it comes again after a reconnect.
    When its turn comes, the kept versions for that `seq` are tried in
    order; one that does not check is dropped, and the reply names the
    refusal, but the delivery that filled the gap does not fail. A
    segment is applied up to its first refused version; the reply names
    the new head and the refusal. A version this build cannot read stops
    the chain there; the message says it is not verified (its signatures
    cannot be checked before it is read). `sockowld` updates the guard
    entries and the relay's `IPAddressAllow` after each new head, so a
    version that moves the hub moves them; the relay ends its session and
    dials the new hub when it reads the new head.
  - Hub: it loads the stored versions at start (partition `manifest`:
    `seq` 0 the genesis file, from 1 the version events) and checks each
    as a member does. A stored version that does not check stops the
    chain there and is a red `StoreDamaged`; then the hub appends no new
    version, because it would write over it. `Hub::append_change` builds
    the next version of a signed change, checks it, stores it (one
    durable batch) and makes it the head. The host and user members come
    from the head, only the active ones (not invited, suspended or
    removed): a new member can connect at once, a session of a removed or
    suspended key ends, and the host list of a UI follows. A suspended
    member stays in the hub status with the membership `suspended` and a
    red `MembershipExpired` problem ("suspended by the manifest: no
    access until it is resumed"), which UIs get with the other problems;
    the hub log names it when a version suspends it. A version that
    resumes it clears both. (A problem kind of its own needs a new
    `ProblemKind`, a protocol change; see Deferred.) Each session
    checks its key once at its start, so a key that left during the
    handshake does not keep a session. Host sessions: a relay whose head
    is not in the hub's chain (or that has none) gets the genesis file;
    then the versions it lacks, at most one segment per second, and each
    new version. Only a segment (or genesis file) that went into the send
    queue counts as sent; on a full queue it goes again later. The hub
    reads and encodes a segment (or the genesis file) only when the send
    queue has room for it, so a peer that does not read costs no store
    reads. A stored
    version that can never fit in a segment is a red `StoreDamaged` and
    ends the session. A relay head that is not in the hub's chain (ahead
    of the hub, or another hash at a `seq` the hub has) is a red `Fork`
    of that member ("the hub may be rolled back"); the member's head is
    only its word, so it does not stop the hub's appends.
  - Tests (`sockowl-fleet`: 17 in `chain`, 11 new in `host`;
    `sockowl-hub`: 8 new; `sockowld`: 2 new): golden 3-version chain (a host added; the
    hub moved and a host suspended; a floor raised) that replays to the
    same head; a rollback, a replayed change, another version at a known
    `seq` and a second chain are refused; a wrong parent; a gap is kept
    and applied only after it is filled; a lower or equal floor is
    refused; outdated types; every signature rule; preconditions; the
    member state machine (resume of an active member, suspend twice,
    remove then change, a removed key used again); fields that never
    change; unknown diff types and versions; a changed stored version
    stops the chain at the next start; a partly refused segment keeps its
    good versions; random, truncated and bit-flipped segments never
    panic; the hub sends what a relay lacks and each new version, keeps
    its chain over a restart, refuses a removed key, stops at a damaged
    stored version and shows an outdated member. Review round 1 added: a
    version over `MAX_VERSION_BYTES`; times that go back; a stale or
    foreign checked version is not committed; bad kept versions do not
    hold a gap slot or fail the delivery that fills the gap; an event of
    another stream is not kept; a version far ahead of the host clock;
    the stuck message is marked not verified; a suspended member is ended
    and refused until resumed; a stored version too large for a segment;
    a relay head ahead of the hub; a floor above this build. Round 2
    added: a version ahead of the host clock is kept and applies on a
    retry once its time comes (also in `sockowld`); a full `seq` keeps
    the versions that fit; the hub refuses a new version while the head
    is far ahead of its clock or its clock is far ahead of most members.
    In `sockowld` a version
    that moves the hub moves the guard entries and the relay addresses,
    and the genesis sent again changes nothing. New fuzz target
    `chain_segment` in `sockowl-fleet/fuzz` (segment, events, body,
    change and the checks against the golden genesis), added to the CI
    fuzz job. No new dependency and no new local protocol version.
  - Deferred:
    - Nothing makes a signed change yet outside the tests: the UI sends
      proposals and signatures in S29 (`UiToHub::Proposal`, `Signature`),
      and `fleet write` comes in S24. `Hub::append_change` is the hub
      side; no admin request calls it yet.
    - Forks: two different versions on one parent are refused as
      `Conflict`. The rules for orders that are not a fork, the fork proof
      and freezing are S32.
    - A member that lost a version on the way (the relay drops a delivery
      over its queue of 8, or `sockowld` answers "busy") keeps the later
      versions and waits until the gap is filled. The hub sends again from
      the relay's hello only after a reconnect. The state statements of
      S25 carry the host's head and let the hub send again without one.
    - The read-only rule for an outdated member is shown, not enforced:
      there is no fleet write yet (S23 refuses them).
    - Expiry is checked only against the time of the envelope (see
      "Expiry and time"). A hub can still set any time between the head's
      and its expiry; binding the time to a controller signature is S29
      with the proposal flow.
    - A `MemberSuspended` problem kind: the suspended flag uses
      `MembershipExpired` with its detail, because a new `ProblemKind`
      breaks the UIs of today (they refuse an unknown kind). The next
      step that changes the hub-to-UI protocol (S29 with the proposal
      messages) adds it.
    - Review round 1, L4: one signed change can give versions with
      different hashes at the same `seq` (the hub picks the time). Today
      that is a `Conflict` like any other; S32 must tell hub equivocation
      (same change, other hash) from a real fork.
    - Review round 1, L6: a relay head ahead of the hub is shown as a red
      `Fork`, but the hub does not stop its appends (a member's head is
      unsigned; S25 state statements sign it). Refusing appends after a
      hub rollback is S32.
    - Review round 1, M2: there is no test for a full send queue; the
      transport allows no queue smaller than `MAX_UPDATE` (4 MiB), more
      than a test can fill with versions. The rule is in
      `Sess::try_queue`. The start-of-session check (L1) has no
      deterministic test either: the window is between the handshake and
      the first loop of the session thread. The room check before a
      segment (round 2, N2) has no test for the same reason.
    - Review round 2, N4: the hub accepts only Active members. S30, which
      makes members expire, must accept Expiring members too (they keep
      access in the renewal window; a `TODO(S30)` marks the filter in
      `members_of`).
    - Review round 2, N5: a suspended host gets no manifest versions (no
      access at all, owner decision). If a version moves the hub during
      the suspension, the host still points to the old hub after its
      resume and needs the new head copied by hand: `fleet apply --file`
      (S34, out-of-band delivery). S31 (suspension) decides whether a
      suspended host gets a manifest-only feed instead.
    - Controllers are not added, suspended or removed by a version (S29,
      S31), and the hub key never changes (only its addresses). The
      recovery key cannot sign a version (S34).
    - The hub listens on the hub addresses of the head at its start. A
      version that moves the hub needs a restart of the hub to listen on
      the new addresses.
    - The S16 follow-up "a hub move changes `IPAddressAllow` without a
      relay restart" is covered by the unit test above. The live check
      needs root and systemd (owner).
  - Owner: the diff types, their rules and the entry hash are in a
    forever stream. One version has at most 1 MiB less 4 160 bytes (M1).
  - Owner decisions (2026-12-29):
    - The v1 diff types and their rules are approved for now.
    - No interim or unsigned change path: every change is signed by the
      controllers and enters only through the chain. No extra CLI in S20;
      the signed paths come with S24 and S29.
    - `member-added` goes straight to Active; this is accepted until the
      registration of S27.
    - Suspended members (M3, code review item 4): no access at all. The
      hub refuses their connections (hosts and users) and ends any open
      session at once. They stay visible but flagged as suspended (hub
      status, problems and log; the UIs show the problem), so the admin
      sees why they are out.
    - The time rule of M4 is approved: growing `issued_at`, the expiry
      compared only with the envelope time, the host limit of 1 hour
      ahead of its clock. The hub clock checks of review round 2 (N1)
      add to it and do not change it.
    - The hub-side floor bound (L7) is enough until S23.
    - Suspended members reuse `MembershipExpired` until S29, on the
      condition that the behaviour is the one a kind of its own would
      give: refused, sessions ended, visible and flagged red, cleared on
      resume. A test checks each of these, and that a UI session gets
      the red problem with the member as subject and "suspended" in the
      detail.

### S21 – Host ledger, revision and replay

- Goal: every rule change on a fleet host is a signed event in
  `ledger/<host>`, and the rule set is the fold of it.
- Branch: `feature/host-ledger`. Depends on: S07, S08, S20. Size: L.
- Touches: new `sockowl/src/ledger.rs`, `sockowl/src/ledgerkey.rs`,
  `dist/sockowld-fleet.conf`; `sockowl/src/fleet_cli.rs` (drop-in and
  restart at `fleet init`); `sockowl/src/monitor/ruleset.rs`,
  `sockowl/src/rulefile.rs`, `sockowl/src/profile.rs`,
  `sockowl/src/learn.rs`, `sockowl/src/monitor/asks.rs`,
  `sockowl-proto/src/ledger.rs` (new); `sockowl-proto/src/local.rs`
  (revision in the snapshot), `sockowl-desktop` (wire aliases, see
  `docs/DESKTOP-UI.md`).
- Tasks:
  - Event types `sockowl/ledger/rule-added`, `rule-removed`,
    `rule-changed`, `default-set`, `limit-set`, `rules-replaced`,
    `baseline-accepted`, each with class (`control`, `local`, `file`,
    `auto`), origin, and the rule before and after; signed with the host
    key (`sockowl/ledger/v1`), hash chained. Stored with the S18 event
    store in a fjall directory `/var/lib/sockowl/fleet/ledger/` (root
    0700), same keys and CBOR envelopes as the hub, values signed and
    encrypted with XChaCha20-Poly1305 per value (as on the hub) with the
    subkey `sockowl host ledger v1` of the host ledger key; other host
    fleet stores use their own subkeys. One `SyncAll` commit per append,
    before the flip.
  - Host ledger key (`sockowl/src/ledgerkey.rs`, new): `sockowld` makes
    32 random bytes on a fleet host only when `ledger.cred` does not
    exist and every fleet store is empty (genesis hosts from S15 and
    joined hosts from S27 alike); an existing credential is never
    written over. TPM2
    check by `sockowld` itself: `/sys/class/tpm/tpm0/tpm_version_major`
    is `2` and `/dev/tpmrm0` exists. Seal with
    `systemd-creds encrypt --name=sockowl-ledger --with-key=host+tpm2 --tpm2-pcrs= --tpm2-public-key= --tpm2-public-key-pcrs= - /etc/sockowl/fleet/ledger.cred`
    (root 0600) on a TPM2 host, `--with-key=host` otherwise; never
    `auto`, no fallback from `host+tpm2` to `host`, and the UI shows the
    source. It never makes a new key while the ledger directory holds
    data.
  - At each start `sockowld` runs
    `systemd-creds decrypt --name=sockowl-ledger /etc/sockowl/fleet/ledger.cred -`
    and reads the key from the pipe into `mlock`ed memory that is zeroed
    on drop; a failed decrypt is retried 5 times within 30 s before
    the red problem. No `LoadCredentialEncrypted=` in the unit, so a bad
    credential never stops `sockowld`.
  - `dist/sockowld-fleet.conf`: the drop-in for `sockowld` on fleet
    hosts: `PrivateDevices=no`, `DevicePolicy=closed`,
    `DeviceAllow=/dev/tpmrm0 rw`, `Wants=`/`After=tpm2.target`,
    `SupplementaryGroups=` with the group of `/dev/tpmrm0` if it is not
    `root` (`fleet init`/`join` read it from the node),
    `ExecStartPre=-+/usr/bin/systemd-creds setup` (the `-` keeps
    `sockowld` starting when the step fails). `fleet init` (S15) and
    `fleet join` (S27)
    write it, run `systemctl daemon-reload`, restart `sockowld` with
    kept rules, and only then ask it to open the fleet stores, so the
    first key is made inside the fleet sandbox.
  - Local request `RestartKeepRules` (uid 0 only): `sockowld` exits as
    after a crash, pins and rules stay, exit code 75, and
    `Restart=on-failure` starts it again. The fleet CLI never uses a
    plain `systemctl restart`. Test: during the restart the kernel
    table stays in force (live root check).
  - A ledger that cannot be opened is a red problem; `sockowld` keeps
    running as a local firewall (kernel table, `rules.toml`, ask mode,
    UI) and refuses fleet writes. With systemd older than 252 (no
    `--tpm2-public-key` options) the fleet part does not start.
  - On a fleet host `rules.toml`, the profile files and the
    active-profile file are written with mode 0600, and so are the
    connection log, `usage.json`, `devices.json`, `host-addrs.json` and
    `countries.json` (the UI reads logs and usage over the socket since
    S07; the GeoIP files stay 0644).
  - Live checks: on a TPM2 host the first `fleet init` or `fleet join`
    gives a `host+tpm2` credential, on Arch, Debian and Fedora (TPM node
    owner and group differ); the key opens on the next boot; with the TPM hidden the key is not
    made and a red problem shows; with `systemd-creds setup` failing,
    `sockowld` still starts.
  - Revision: counter of non-`auto` entries plus the hash of
    (`rules`, `default`, `limits`) as deterministic CBOR. Profiles count:
    `LoadProfile` raises the counter. Every snapshot carries the
    revision.
  - `auto` only for the end of a timed rule and a blocklist reload.
  - A `rules.toml` edit outside sockowl is found on start, on reload and
    by a file watch, and logged as `file` with the diff.
  - On start: replay the ledger and rebuild the kernel table from it.
  - Only on hosts with a fleet config. A machine without it keeps
    `rules.toml` as its only truth.
  - `sockowl_fleet::sign::verify_event` does not tie the key to the
    actor of the stream. The ledger reader checks that the host key that
    signed an event belongs to the host in `ledger/<host>`. Every reader
    of a per-actor stream (alive, telemetry, audit) applies the same
    rule (from the S05 review, PR #17).
- From S18: the hub store of S18 (`sockowl-fleet/src/store.rs`) is the
  store of the ledger: one partition, the same keys and sealing, with a
  store key from the host ledger key. The host side of "store rolled
  back" (the hub accepts an older TAI64N than the relay last sent) fits
  here too.
- Tests and acceptance: replaying a ledger gives the host's rule-set
  hash; the end of a timed rule raises no counter; a learned rule and a
  local ask answer are `local` entries; invariant 4 on the ledger; no
  rule text, exe path or address appears in plain in the ledger files
  (grep the fjall directory in a test); a wrong key or a changed value
  is a red problem, never a panic; with a missing or broken credential
  `sockowld` starts, the UI and ask mode work, and fleet writes are
  refused; a ledger directory with data and no key never gets a new key;
  `rules.toml` on a fleet host is 0600.
- Proto and versions: the ledger event types v1, golden file per type.
  The revision in the snapshot needs the next `sockowl/local/snapshot`
  and `sockowl/local/to-client` versions (upcast from the old ones with
  no revision) and `proto::VERSION` + 1, with new golden files.
- Risks: two truths (`rules.toml` and the ledger) on a fleet host. The
  ledger wins; the file is written from the fold in step 6 (Saved) of
  the write transaction, and a file that equals the fold of the revision
  in its first line is never drift (crash between steps 5 and 6, or
  sockowld's own write seen by the file watch).
- As built:
  - Event types in `sockowl_proto::ledger` (new): `rule-added`,
    `rule-removed`, `rule-changed`, `default-set`, `limit-set`,
    `rules-replaced`, `baseline-accepted`, all v1, each a signed body
    `EntryV1 {ctx, fleet, class, origin, rev, change}` with the context
    `sockowl/ledger/v1`. `rev` is the revision after the entry, so every
    entry can be checked on its own. The rule set `RuleSetV1 {rules,
    default, limits}` uses the local wire types of a rule (action, match,
    comment, temporary, until, origin); limits are whole bytes/s
    (`(MB/s * 10^6).round()`), because deterministic CBOR has no floats,
    and sorted by exe. Revision `RevisionV1 {counter, hash}`: hash =
    BLAKE3 of the CBOR of `[type, version, set]`. `LedgerFold` checks
    each change against the state (`before` must match) and the revision
    it names; `diff` makes one entry per change (one rule added, removed
    or changed, the default, one limit; anything else is
    `rules-replaced`). Class from the origin: `controller` = control,
    `local`/`ask`/`learn` = local, `file` = file, `auto` = auto; only
    `auto` leaves the counter as it is, and an `auto` change may only
    remove timed or session rules (review F-8; the spec now lists
    "session ended" with the timer end). `baseline-accepted` raises only
    the counter (S26 makes it).
  - Store (`sockowl_fleet::ledger`, new): the S18 store in
    `/var/lib/sockowl/fleet/ledger/` (0700), one partition `ledger`, key
    = BLAKE3 of `ledger/<host>` + seq, store key = subkey
    `sockowl host ledger v1` of the host ledger key. Each value is the
    event as signed (host key, `sockowl/ledger/v1`). `append` is one
    `SyncAll` commit; the caller writes the kernel only after it
    returns. `open` reads every entry from seq 1 and refuses, as a red
    problem and never a panic: a value whose tag fails (other key,
    changed or moved value), another stream, a wrong `seq` or `prev`
    (invariant 4), a gap, an unknown type or version (stops there), a
    bad signature, another fleet, a change that does not start from the
    state or gives another revision. New
    `sign::verify_actor_event`: the event must be of the stream of the
    member whose key checks it (the S05 review item); the ledger reader
    uses it, and the readers of alive, telemetry and audit streams must
    use it too (they come with later steps).
  - Key (`sockowl/src/ledgerkey.rs`, new): 32 random bytes sealed with
    `systemd-creds encrypt --name=sockowl-ledger --with-key=host+tpm2
    --tpm2-pcrs= --tpm2-public-key= --tpm2-public-key-pcrs=` on a TPM
    2.0 host, `--with-key=host` otherwise; never `auto`, no fallback. The
    credential goes to `/etc/sockowl/fleet/ledger.cred` (0600, never
    over a file, temp file + fsync + link + directory fsync), then the
    source to `ledger.source` for the UI (after the credential: a source
    never names a key that is not there). Made only when there is no
    credential and the ledger directory is empty. A host whose sysfs
    names a TPM 2.0 while `/dev/tpmrm0` is not visible to `sockowld`
    gets no key and a red problem, never a silent `host` key (review
    F-2). The new key and the decrypted key are in an `mlock`ed buffer
    with `MADV_DONTDUMP` that is zeroed on drop; decrypt reads exactly
    32 bytes from the pipe; 5 tries (waits 0, 2, 4, 8, 14 s) in a
    thread, so the main loop never waits. `systemd-creds` runs by its
    full path with an empty environment and `PATH=/usr/bin:/bin`.
    systemd older than 252: no key, no ledger, a red problem.
  - Daemon (`sockowl/src/ledger.rs`, new, cargo feature `fleet`): the
    ledger opens when the key is there and the verified manifest names
    this host by its host key (`HostFleet::host_named`); the stream is
    `ledger/<that name>`. At the open: session rules of the last run
    and timed rules that ended leave the ledger as `auto` entries; an
    empty ledger gets the rules in force as its first entry (`file`); a
    rules file equal to the rule set of the revision in its first line
    is an older own write and the ledger's rules go in force; any other
    difference is a `file` entry with the diff. "Equal" means equal to
    the rule set of that revision without its session rules and the
    timed rules that ended since (a save never holds session rules).
    `Monitor::change_rules`
    now takes the origin of each change and asks the ledger
    (`RuleLedger`) before the kernel write: a change the ledger cannot
    record is refused, a kernel write that fails after the entry keeps
    the new rules and is tried again each tick. `SetRuleTimer` is a
    `rule-changed`, the timer end `auto` (`timer`), a learned rule and
    an ask answer `local`, a profile load `rules-replaced` (`local`, the
    counter goes up). `--ask` sets the default before the ledger opens,
    so the first time it is part of a `file` entry. Host blocks,
    blocklists, alerts and the profile name are not in the rule set, so
    a blocklist reload never makes an entry. The rules file watch reads
    the file every 5 s and on SIGHUP; a file whose rules differ from the
    ledger's (with or without the current revision line, review F-5) is
    loaded again and recorded as `file`, and then saved with the new
    revision line. A file that does not load is kept as the admin wrote
    it, the rules and the ledger stay (review F-6); the reason shows as
    the ledger problem in the UIs, the log gets each new reason once,
    and the file is tried again each round until it loads or equals the
    ledger's rules, so a reason that goes away (a full disk, a failed
    kernel write) needs no new edit (review R2-3). With an open ledger every save
    starts with `# sockowl revision <n> <hash>`. A kernel write that is
    tried again does all that a rule change does after the kernel write
    (host blocks, limits, server names, exe marks; one helper).
  - While the ledger key is being decrypted, rule changes are refused
    with "rule history not open yet" (review F-4, the default until the
    owner decides); only the end of a timed rule goes through (the open
    records it as `auto`). `OpenLedger` sets this at once, not at the
    next round (review I-R2-1). A host with no key yet, a ledger that fails
    for good (red problem) and a host the manifest does not name yet
    work as a local firewall, and their changes become one `file` entry
    at the open.
  - Rule changes of a user that is not root: 30 at once, then 2 per
    second, one budget per uid over all its connections, kept after a
    connection ends (a new connection gets no new burst, review R2-1);
    more get an error line. An ask answer counts only when it makes a
    rule, not "once" (review R2-2). Root is never limited (review F-3). On a full disk the
    ledger append fails and every rule change is refused, also for root:
    the firewall keeps the rules in force, and the admin frees space.
    The replay at the open runs in the main loop; it reads the whole
    ledger once at the start (see Deferred).
  - Fleet host files: with `/etc/sockowl/fleet/fleet.pin` at the start,
    `rules.toml`, the profile files and the active-profile file are
    written 0600 (existing ones are set to 0600 at the start), and the
    connection log, `usage.json`, `devices.json`, `host-addrs.json` and
    `countries.json` too (`rulefile::rules_mode`/`private_mode`);
    existing ones of the time before the fleet (also
    `connections.log.1` and `usage-history.json`) are set to 0600 at the
    start, never through a symlink (review F-9). The rules file write
    now also syncs the directory.
  - Local protocol: `VERSION` 22 (U13 took 21 and merged first);
    `RequestV6` (the requests of U13's `RequestV5` and `RestartKeepRules`,
    `OpenLedger`, root only: the group may not send them), `ToDaemonV6`,
    `SnapshotV6` (U13's `SnapshotV5` with its `exe_paths`, and `ledger:
    Option<LedgerStatusV1 {revision, key, problem}>`), `ToClientV7` (and
    `ReplyV5` for U13's `ToClientV6`), upcasts from the old versions with
    no ledger, golden files `request/v6`, `snapshot/v6`, `to-client/v7`;
    U13's files of version 21 are unchanged. The relay sends the hub the
    snapshot as v4 (`From<SnapshotV6> for SnapshotV4`, through
    `SnapshotV5`: no ledger, no exe paths).
  - `RestartKeepRules`: the reply goes out, `sockowld` stops as for a
    restart (pins and rules stay) and exits with 75, and
    `Restart=on-failure` starts it again. `fleet enable` checks with
    `systemctl show` that the unit has `Restart=on-failure` or
    `always` before it asks. Root may send `RestartKeepRules` and
    `OpenLedger` on a light session (the one `fleet enable` uses, so it
    gets no snapshot stream); the group may not, light or full (review
    F-1).
  - `sockowl fleet enable` (new, root): checks the pin and systemd 252,
    writes `/etc/systemd/system/sockowld.service.d/fleet.conf` from
    `dist/sockowld-fleet.conf` (new: `PrivateDevices=no`,
    `DevicePolicy=closed`, `DeviceAllow=/dev/tpmrm0 rw`,
    `Wants=`/`After=tpm2.target`, `ExecStartPre=-+/usr/bin/systemd-creds
    setup`, `LimitCORE=0`, plus `SupplementaryGroups=` with the group of
    `/dev/tpmrm0` when it is not root), runs `/usr/bin/systemctl
    daemon-reload` (full path, empty environment), sends
    `RestartKeepRules`, waits for the new `sockowld`, then sends
    `OpenLedger`, which makes the key inside the sandbox and opens the
    ledger.
  - `HostFleet::outdated` also checks the ledger types
    (`sockowl_proto::ledger::SUPPORTED`) against the floors.
  - Desktop: the Rules tab shows the ledger (revision counter and the
    start of the hash, key source, problem) read-only above the guard
    entries (`sockowl_client::rules::ledger_rows`).
  - Fuzz target `ledger_entry` (sockowl-fleet): envelope, type check,
    signature, entry body, fold, diff; in the CI fuzz matrix.
  - Deviations: `fleet init` runs as the controller user on the
    controller's machine (S15), so it cannot write a drop-in on a host;
    the drop-in, restart and `OpenLedger` are the new root command
    `sockowl fleet enable` on each host, after its pin is there. The
    ledger opens only when the verified manifest names the host, not at
    the pin alone (the stream name and the key check need the member).
- Tests: `sockowl-proto` 7 new in `ledger` (a golden file per type,
  the rule set and the revision, the known-answer hash of the rule set,
  encode/decode and refusals, diff and fold, refused folds change
  nothing, class rules, `auto` and the baseline) and the local version
  tests for the new versions; `sockowl-fleet` 6 new in `ledger` (replay
  gives the rule set and revision, nothing in plain in the fjall files
  (grep for rule text, exe path, address bytes, host name, type names),
  wrong key and changed values are damage, entries of another host key,
  another host's stream, another stream kind, a wrong `prev` or `seq`
  are refused, a gap, a fold that does not start from the state and an
  unknown version stop the ledger, only an empty directory may get a
  key) and the outdated test with a ledger floor; `sockowl` 7 in
  `ledgerkey` (one key, TPM and host source, no key for a directory
  with data, systemd 251 refused, 5 tries within 30 s, exactly 32
  bytes) and 7 in `ledger` (every change recorded, timer end without
  counter, learned rule `local`, replay after a restart gives the same
  revision, file edit as `file` entry and own save not, the ledger wins
  over an older own file, session rules end as `auto`, missing and
  broken credential: rules and UI work and fleet writes are refused,
  ledger of another key is red, kernel retry, a host the manifest does
  not name waits), the drop-in test, `rules.toml` 0600 on a fleet host;
  `sockowl-client` and `sockowl-desktop`: the ledger rows. Review
  round: `auto` may only remove ending rules (proto); a hidden TPM gives
  no key, `systemd-creds` gets a clean environment (`ledgerkey`); a
  light root session forwards both root requests and a group session
  does not, the client side of `fleet enable` (light hello, its reply),
  the rule change budget and its request path (`daemon`, `fleet_cli`);
  an edit that keeps the revision line is a `file` entry, a broken edit
  is kept and reported once, rule changes wait while the key is
  decrypted, an own save with session rules is older and warnings after
  the kernel write do not fail the open, the retry reports what failed
  after the kernel write (`ledger`); private files are tightened, never
  through a symlink (`rulefile`); the drop-in has `LimitCORE=0` and only
  `Restart=on-failure`/`always` pass. Review round 2: a new connection
  of the same uid gets no new burst, another uid has its own, an answer
  "once" does not count (`daemon`); a broken edit shows as the ledger
  problem, a failed load is tried again without a new edit and the
  problem goes when it loads, `OpenLedger` makes changes wait at once
  (`ledger`).
- Deferred:
  - S22: the write transaction (prepared half, lock, step 6 writes the
    file from the fold). S21 writes the file only at the open, on `s`
    and after a `file` entry.
  - S23: fleet writes; they must call `LedgerHost::writable` and get
    refused while the ledger has a problem.
  - S25: the revision and the ledger seq go to the hub with the state
    statements (the relay sends snapshot v4 until then). The host side
    of "store rolled back" (from S18) fits there: the hub acknowledges
    a ledger seq below the one the host has. A separate check of the
    Noise timestamp is not possible on the host: the relay always sends
    a newer one, and the hub never tells it what it stored.
  - S26: `AcceptBaseline` writes `baseline-accepted`.
  - The terminal UI does not show the ledger rows yet (U7 left the TUI
    view model in `sockowl`; S38 moves it).
  - Live checks (owner, root): the TPM2 credential on Arch, Debian and
    Fedora, the key after a reboot, a hidden TPM, a failing
    `systemd-creds setup`, the kernel table during `RestartKeepRules`.
  - The hello does not list the ledger types yet, so the hub cannot show
    `ProtocolTooOld` for them; it needs a new hello version when ledger
    events go to the hub (S25).
  - Review I-1: a rollback of the whole ledger directory to an older
    copy (with its key) is not found on the host alone; S25 finds it
    with the seq the hub acknowledged.
  - Review I-2: the TPM seal has no PCR policy (`--tpm2-pcrs=` empty):
    the key opens on this machine whatever it boots. Owner question
    below.
  - Review F-3: the replay at the open runs in the main loop and the
    ledger has no size cap. At S21 sizes (entries of one host, a few
    hundred bytes each) the read is short; a move of the open to the
    key thread and a cap with compaction fit S25, when the hub holds
    the copy.
  - Review F-7: the store key (`StoreKey`, `sockowl-fleet`, no `unsafe`
    there) and the cipher state that `chacha20poly1305` keeps are
    zeroed on drop but not `mlock`ed. `LimitCORE=0` in the drop-in keeps
    them out of core dumps; swap is the remaining case (S50
    hardening).
  - Review I-R2-2 (not done): an `auto` entry may remove a timed rule
    whose end time has not come. Binding it to the signed `issued_at`
    would make a host with a clock that disagrees refuse the end of its
    timed rules (they would stay in force), and `issued_at` is
    information only; S25 can flag such entries on the hub.
  - Review I-R2-3: `fleet enable` checks `Restart=` only. A unit with
    75 in `RestartPreventExitStatus=`, or one that hit its start limit,
    does not come back either; `fleet enable` then reports that
    `sockowld` did not come back within 60 s (see `journalctl -u
    sockowld`). The shipped unit has neither.
  - `ledgerkey::make` checks only that the ledger directory is empty;
    the spec says every fleet store must be empty. Only the ledger
    store exists on a host at S21; S27 (join) must check all.
- Owner questions (plain words):
  - Setup order on a host: today the admin puts the fleet pin on a host,
    then runs `sudo sockowl fleet enable` once. That command changes the
    sockowld service so it may use the TPM chip, restarts sockowld
    without dropping the firewall rules, and then makes and locks away
    the key that encrypts the rule history. Is a separate command fine,
    or should `fleet join` (S27) do it later as part of joining?
  - Restart with kept rules: sockowld ends with an error code (75) on
    purpose, so systemd starts it again and the rules never go away.
    The journal shows this restart as a failure. Is that acceptable?
  - On a machine without a TPM chip the key is protected only by a
    secret file of systemd on the same disk. That is weaker: someone
    with the disk can read the rule history. The UI shows "key host (no
    TPM)". Is that enough, or should such hosts be refused?
  - A profile switch to a profile with exactly the same rules makes no
    entry, so the counter does not go up. The plan says "LoadProfile
    raises the counter"; the counter counts real changes here. Fine?
  - Rule changes during the start: on a fleet host, for the few seconds
    after a start while the key is being unlocked, sockowld refuses rule
    changes with "rule history not open yet, try again in a few
    seconds", so no change is missing from the rule history. If the key
    cannot be unlocked at all, the host shows a red problem and works
    as a plain local firewall; changes made then show up later as one
    "file" entry. Is refusing for those seconds right, or should the
    changes be allowed and recorded later?
  - The TPM lock has no boot check: the key opens on this machine even
    if it boots another system (for example from a USB stick). A boot
    check (PCR policy) would stop that, but then every firmware or
    kernel update needs the key sealed again. Keep it without the boot
    check?
  - On a full disk, every rule change is refused, also for root,
    because each change must be in the rule history first. The rules
    in force stay. Is that the right side to fail on?

### S22 – Write transaction with the prepared half, crash tests

- Goal: the six-step write transaction, with the lock held only for one
  compare, one append and one `fsync`.
- Branch: `feature/write-tx`. Depends on: S21. Size: M.
- Touches: `sockowl/src/probe.rs` (`Kernel::set_rules`, the table halves
  and `CFG_ACTIVE`), `sockowl/src/monitor/ruleset.rs`,
  `sockowl/src/ledger.rs`, `sockowl/src/monitor/tests.rs`.
- Tasks:
  - Split `set_rules` into `build` (the table in memory, checked),
    `write_inactive` and `flip` (write `CFG_ACTIVE`).
  - Transaction steps driven by the S06 write-transaction table:
    Received, Verified, Prepared (table in memory only), Committed
    (lock, compare `base_rev`, append, `fsync`), Applied (write the
    inactive half, flip, unlock), Saved (`rules.toml` from the fold,
    temp file and rename, first line with revision and hash), Acked.
  - Every rule change (fleet, local UI, learn mode, timers, blocklist
    reload) takes the same lock, so no two changes write the inactive
    half one after the other.
  - A conflict at step 4 unlocks and throws the table in memory away.
  - Test hooks that stop the daemon at each step.
- Tests and acceptance: crash test: kill `sockowld` at each step; after
  restart invariant 5 holds (live kernel table equals the fold); no lock
  is held across a network call (invariant 8, by structure: the lock
  type is not `Send` across an `await` or a socket call).
- Proto and versions: none.
- Tests and acceptance (more): two writes prepared at the same time
  give one applied and one conflict, and the live kernel table equals
  the ledger fold after both.
- Risks: `probe.rs` waits a grace time (`FLIP_GRACE`, 20 ms) after a
  flip before the old half is written again. The check is made inside
  the lock, right before `write_inactive`, because another transaction
  may flip between an earlier wait and the lock; the wait is at most
  20 ms, so the window stays short. A failed map write moves the
  transaction to Stuck (retry from the fold, red problem, new writes
  refused); test it with an injected map error. Live root check of the flip under traffic.
- As built:
  - `Kernel::set_rules` is split (`sockowl/src/probe.rs`): `Table::build`
    (step 3: the table in memory, at most `MAX_RULES` rules, every exe
    path fits the exe id map), `write_inactive` (the exe ids, the flip
    grace wait, the inactive half and its count and default) and `flip`
    (`CFG_ACTIVE`, the generation, stale exe ids). `flip` refuses without
    a `write_inactive` since the last flip. Step 3 also asks
    `Kernel::fits`: EXE_IDS (256 entries) must hold the ids of the live
    table and of the new one together, because `write_inactive` adds the
    new ids before `flip` removes the old ones (review SEC-2); a bigger
    switch is refused before the entry ("make the change in two steps").
    A failed `write_inactive` takes back the ids it added, and ids staged
    for a table that never went live go at the next write, so a retry
    finds room. Once `CFG_ACTIVE` is written, `flip` brings its state in
    line with the new table whatever fails after it; a failed generation
    bump is still an error (review SEC-5): with a ledger it is Stuck, and
    without one the old rules stay in memory and the retry writes them
    again within 10 s (the retry bumps the generation, so no cached
    verdict of the wrong table stays).
  - The transaction is `sockowl/src/monitor/write.rs` (new), driven by
    `sockowl_proto::fsm::WriteFsm` (the S06 table, unchanged).
    `Monitor::prepare` (steps 1 to 3) runs the edit on a copy of the
    rules and builds the table; nothing else changes, and dropping the
    `Prepared` throws it away. `Monitor::commit` takes the rule lock,
    compares the base (a counter of committed changes, and the ledger
    revision on a fleet host; a change in between is `Conflict`), appends
    the entry (one `SyncAll`), writes the inactive half, flips, unlocks,
    runs the sync after the kernel write (host blocks, limits, server
    names, exe marks), then saves the file (step 6) and replies (step 7).
    `change_rules`/`change_rules_checked` are `prepare` + `commit`, so
    every rule change (UI, ask answers, learn mode, timers, profile loads,
    the file watch, the open's "ledger wins") takes the same lock.
    `SetRuleTimer` is a full transaction now (it also writes the kernel
    table, so its connections are decided again). Review SEC-4: removing
    a blocklist (`remove_host`), the blocklist reload (`auto`, cause
    `blocklist reload`) and the profile name of a profile load (set in
    the edit) go through the transaction too, so they take the lock,
    raise the change counter and are refused while Stuck (the reload
    is `auto` and goes on). They make no ledger entry: blocklists and
    the profile name are not in the ledger's rule set. A prepared copy
    takes the hit counts as its base; the live rules keep theirs, so a
    refused change, a conflict or an undone kernel write never counts
    the hits twice (code review).
  - Review round 2, R2-2: a commit whose table equals the live one (a
    blocklist reload, an end time, a comment) writes no half and flips
    nothing, so the generation and the hit counters stay
    (`Monitor::live_table`, the table last flipped in; unknown after a
    failed flip; never skipped while Stuck). `ReloadBlocklists` from the
    UI socket now takes the rule change budget of the uid (30, then 2 per
    second for non-root), so a member cannot force reloads in a loop.
  - The lock (`RuleLock`) is an `Arc<Mutex<()>>`; its guard is a
    `MutexGuard`, and a compile-time check fails the build if the guard
    type were `Send` (invariant 8 by structure). `sockowld` is one
    thread today, so the lock never waits; it is there for S23.
  - Stuck: a map write or flip that fails after the entry keeps the new
    rules (the live half is untouched), refuses new rule changes (and
    `LedgerHost::writable`), shows the red problem "the kernel table
    differs from the rule history" in the UIs, and writes the table again
    every 10 s (`STUCK_RETRY`); the retry also runs step 6. Only `auto`
    changes go on while Stuck (review SEC-3): a timed rule ends at its
    time through a normal transaction, so a temporary allow never
    outlives its timer in the rules and the ledger, and when that
    commit's kernel write works it ends Stuck (any flip does). Root's
    changes stay refused (owner decision below): letting them through
    would need the uid in the transaction, and a restart of `sockowld`
    (`RestartKeepRules`) already writes the fold. On a host without a
    ledger a failed kernel write undoes the change in memory, as before.
  - Step 6 (fleet host with an open ledger, after every recorded
    change): `rulefile::save_newer` checks the directory owner, takes
    `flock` with `LOCK_NB` on `.rules.lock` in the rules directory (made
    0600 by `sockowld`, opened with `O_NOFOLLOW`, must be a private
    regular file of `sockowld`'s user; 5 tries 2 ms apart, then an
    error and never a wait: review SEC-1, a lock on the world-readable
    directory let any user stop `sockowld`), reads the first line of the
    file (`O_NOFOLLOW | O_NONBLOCK`, regular files only, so a FIFO never
    blocks: review SEC-9), and skips the save when it names a
    higher revision that this ledger knows; a higher revision the ledger
    does not know (an edit) is written over. Temp file, `fsync`, rename,
    directory `fsync` as before. A profile load saves to the new
    profile's file (the path moves with the commit). A save error is a
    warning in the reply; the next change or the start repairs it.
  - Test hooks (`#[cfg(test)]`, `Monitor::crash_at`): the transaction
    stops after Prepared, after Committed, after the inactive half is
    written, after Applied and after Saved, as a kill would.
  - Proto and versions: none (no local or wire type changed).
  - Owner decisions (2026-12-29): saving the rules file after every
    change on a fleet host is fine, as long as the rules stay specific to
    that host; an end time may rewrite the kernel table; refusing all
    changes while Stuck is fine. Changed after the review: the end of a
    timed rule (`auto`) is no longer refused while Stuck (SEC-3).
  - Review notes (not changed):
    - SEC-6: `FLIP_GRACE` (20 ms) is a time, not a barrier. A program
      that read the old `CFG_ACTIVE` and is preempted longer (a
      preemptible kernel under CPU pressure) can read a half that is
      being written. Fix in the eBPF program (read `CFG_GEN` before and
      after the scan, and on a change use the safe default without
      caching): task in S26 (moved there from S50 in review round 2,
      because S50 is a phase 5 step that may be cut).
    - SEC-7: after a crash between the flip and the save, the restart
      runs the older file until the key is decrypted; if the key never
      opens, the last change stays out of force and is not shown. A red
      problem needs a revision readable without the key: S25 (with the
      revision the hub acknowledges).
    - SEC-8: a crash between a profile load's commit and the
      active-profile marker restarts on the old profile, and "ledger
      wins" writes the new rules into the old profile's file. Integrity
      of the profile file only: S26 (make the active profile part of
      the fold, or write the marker inside the commit).
    - The save lock file `.rules.lock` stays in `/etc/sockowl` (and in
      `profiles/`); packaging removes it with the directory.
- Tests: `sockowl` (cargo feature `fleet`, `ledger` tests), 6 new and 1
  changed: a crash at each of the 5 points, then a restart (new maps,
  the file loaded, the ledger replayed): invariant 5 holds, a change
  stopped before its entry is nowhere and one with its entry is in force,
  no entry is made at the restart, the file names the revision again; a
  crash while Stuck (failed flip) applies the fold at the restart; two
  writes prepared at once: one applied, one conflict, the kernel equals
  the fold, one flip; a table that does not fit is refused before the
  entry (and `Table::build` refuses too many rules and a long exe path);
  step 6 saves each change without `s`, never over a newer save of the
  ledger, but over an unknown revision line; a profile load saves to the
  profile's file. The Stuck test now checks the red problem, refused
  changes and fleet writes, the 10 s retry and the save after it. The
  fake kernel has the two halves (`inactive`, `fail_flip`, `flips`).
  Review round 1, 6 new: a timed rule ends while Stuck and a working
  flip ends Stuck, a local change is refused (`ledger`); the save lock
  never waits, a FIFO at the rules path does not block, a symlink lock
  file is refused (`ledger`); a refused edit, a conflict and an undone
  kernel write keep the hit counts; a failed flip without a ledger is
  written again; a change that overflows EXE_IDS is refused before the
  kernel; blocklist removal and reload are transactions (`monitor`).
  Review round 2, 1 new and 3 changed: a change with the live table does
  not flip and keeps the hits (`monitor`); the hit count test uses a real
  change; `ReloadBlocklists` takes the budget (`daemon`); the failed-load
  retry test fails on exe id room instead of a kernel write (a same
  table no longer writes the kernel).
- Not verified: the live root check of the flip under traffic (owner);
  a real `kill -9` of `sockowld` at each step (the tests stop the
  transaction in the process; a crash inside the fjall append itself is
  fjall's journal).
- Deferred:
  - S23: fleet writes call `prepare` after their checks (outside the
    lock) and `commit`; `base_rev` of the write goes into the compare
    (S24). The Stuck answer `committed, not applied` and the `applied`
    ack are S24.
  - S25: the hub sees Stuck (red) with the state statements.
  - Known window: after a crash between the flip and the save, the
    restart puts the rules file (one change older) into the kernel until
    the ledger key is decrypted (a few seconds), then the ledger's rules.
    Both are recorded rule sets; no unrecorded rule is ever applied.
- Owner questions: answered 2026-12-29 (see "Owner decisions" above).

### S23 – Signed writes: checks, classes, content binding

- Goal: `sockowld` accepts writes from the fleet only with a valid
  signature, in the right class, bound to content.
- Branch: `feature/signed-writes`. Depends on: S09, S22. Size: L.
- Touches: `sockowl-fleet/src/write.rs` (new), `sockowl/src/fleet.rs`,
  `sockowl/src/daemon.rs`, `sockowl-hub/src/sessions.rs`,
  `sockowl-proto/src/net.rs`.
- Tasks:
  - Write map `{ctx, fleet, host, base_rev, head, issued_at, nonce,
    expiry, request}` under `sockowl/write/v1`.
  - The 11 checks of the design, in order (signature, active controller
    and `capture` right, host id, times, nonce since start, head, beacon
    (from S25; until then a stub that refuses), class, content binding,
    rate limit, `base_rev`).
  - Class allowlist: narrowing writes need the request key only;
    everything else needs the controller key too. The class is decided
    by the variant and by the resulting rule diff.
  - `StartCapture`, `CheckPorts`, `ScanDevices` and `WakeDevice` become
    write-class.
  - A read-only host still accepts narrowing writes and every removal.
  - The hub checks the signature and role first, then forwards; the
    relay passes the write unchanged. Since S17 the relay drops
    `HubToHost::Request` (`sockowl-relay/src/main.rs`, `on_net`); pass it
    to `sockowld` here, and add the signed-write request to the relay's
    `Peer::may_send`.
- Tests and acceptance: classification test over every `Request`
  variant and every kind of resulting diff; unsigned or wrongly signed
  writes are refused; a non-narrowing write without the controller key
  is refused; a write replayed after a daemon restart is refused; the
  rate limit holds.
- Proto and versions: `sockowl/write/v1`; `sockowl/net/hub-to-host` v2
  if the write wrapper changes the message.
- Risks: the classification is the core of the security model. Ask for
  a review by a second person.
- As built:
  - `sockowl-fleet/src/write.rs` (new). `WriteV1` is the map of the task
    under `sockowl/write/v1`. It travels in `SignedWriteV1`
    (`sockowl/write/signed` v1): `by` (the signer's member name, not
    signed; the signature binds the key), `write` (the raw signed map),
    `sig` (request key) and `controller_sig` (controller key, optional).
    The controller key signs the same raw bytes with the same context
    (`sign::sign_bytes`, new). `HubToHostV1::Request` carries these bytes;
    `sockowl/net/hub-to-host` stays v1.
  - The request of a write is its own type, `WriteRequestV1`, and not the
    local `Request`: the local `SetLimit` has MB/s as `f64`, and CBOR has
    no floats here. Limits go in bytes per second. `RemoveHost` carries
    the pattern or list path the UI showed (content binding). `AddRules`
    has no source: rules of a write are always the controller's. The root
    and fleet requests (`DeliverManifest`, `ReadVerifiedHead`,
    `RestartKeepRules`, `OpenLedger`) cannot be a write at all, and since
    review round 1 neither can `LoadProfile` and `SaveRules` (owner
    decision).
  - Checks 1 to 7, in the order of the design, are `write::check`: size
    (64 KiB), the signer is a member with a request key and the request
    signature checks against the host's verified head; an active
    controller (`Role::Control`, user, state word controller and may
    sign); a bad controller signature is refused, not ignored; the
    capture right for `StartCapture` and `StopCapture`; the host id; the times
    (`issued_at` not below the floor, not more than 60 s ahead of the
    host clock, `expiry` not before `issued_at`, at most 5 minutes after
    it, not past); the nonce (kept until its write expires, at most
    4096); the head (equal; older in the chain: "stale head"; else
    "unknown head"); the beacon. The beacon check is a function on
    `DaemonFleet`; until S25 it is `write::no_beacons`, which refuses
    every write. So no fleet write is applied in a real `sockowld` yet;
    the tests set a beacon function that says yes.
  - Replay after a restart: the floor of check 4 is the start time of
    `sockowld`, or the newest accepted `issued_at` plus 1 if that is
    later. The newest accepted `issued_at` is saved in `write.floor`
    (state directory, 0600) before the write is applied. So a replay is
    refused after a restart even if the clock was behind at the start.
  - Check 8 has two halves. By kind: `Request::write_class` in
    `sockowl/src/proto.rs`, a match without a wildcard arm. Narrowing
    candidates: `ToggleBlock`, `BlockHost`, `SetLimit`, `AddRules` with
    deny, an answer that denies (once or a rule), `StopCapture`.
    Everything else that a controller may send needs the controller key
    (allow and ask rules, remove, timers, unblock, `RemoveHost`,
    `ReloadBlocklists`, allow answers, `StartCapture`, `ScanDevices`,
    `WakeDevice`, `CheckPorts`). By diff: `monitor::write::classify`
    compares the rules before and after the prepared change. Narrowing is
    only: added deny rules that name a program or a specific address
    (IPv4 /24 or longer, v4-mapped IPv6 /120 or longer, IPv6 /48 or
    longer), added host blocks, added or lowered limits. A deny rule with
    a shorter prefix and no program, or only a port or a protocol, is
    Other: four /1 rules in one write would block every address. In the
    same way (owner decision on the minimum prefix), an added host block
    is narrowing only when its name without `*.` has at least 2 labels,
    and at least 3 when the last label is a 2-letter country code and
    the label before it has at most 3 characters (`co.uk`, `com.au`,
    `co.jp`; no suffix list). So `*.com` and `*.co.uk` need the
    controller key; `*.example.com` and `*.bbc.co.uk` do not. A real
    domain such as `abc.de` then also needs the controller key. Removal is only removed rules, host blocks, lists
    and limits. Anything else, or a mix of both, needs the controller
    key: a changed or moved rule, a timer, the default, a raised limit
    or a limit that loses one direction, a new or reloaded list, the
    profile, the alerts. Hit counters and learned addresses do not
    count.
  - The diff half, check 11 and the origin run inside `Monitor::prepare`
    (the one choke point of every rule change) through a `WriteGate` that
    `Monitor::fleet_request` sets for one request only and always takes
    back (`Monitor::with_gate`): the change and the new rules get the
    origin `controller` with the signer's name (ledger class `control`).
    The order: one transaction per write; `base_rev` must equal the
    ledger revision counter (also for a change that changes nothing); the
    class must fit the keys; a read-only host takes only narrowing changes
    and removals; a write with only the request key adds at most
    `MAX_NARROWING_RULES` (16) rules, and may not use the last
    `RULE_HEADROOM` (32) slots of the kernel tables (rules, exe ids,
    limits) or of the host blocks (`MAX_HOST_BLOCKS`): only the
    controller key or a local change can use them. So
    the ledger entry is made only after all checks, and before the kernel
    write (S22).
  - Applied or refused comes from a typed result: `fleet_request` returns
    Ok or Err; a rule request is Ok only when its transaction committed
    (`WriteGate::outcome`). An unknown rule, a wrong rule hash, a
    conflict, a ledger refusal, a table that is full, a failed capture
    and a device action that fails are all refused. The text of a message
    is never parsed.
  - The order in `DaemonFleet::fleet_write`: the ledger must be open (no
    host name without it; a write that waits for it does not use its
    nonce, and a resend in its 5 minutes is the same as a late delivery,
    which the hub can do anyway); the write floor; checks 1 to 7 (the
    nonce is used here); `LedgerHost::writable` (Stuck and the ledger's
    problems), so a refused write while Stuck has used its nonce; then
    the rest. A write that does not decode is logged as "malformed
    write" only, and every log line is escaped (`rawstr::sanitize`): no
    text from a write can fake a log line.
  - Check 9: `RemoveRule` and `SetRuleTimer` use the rule hash, and an
    answer uses the exe, the destination and the `AskId` (as for the
    local UI). `RemoveHost` must name the pattern or list path that the
    id has now.
  - Check 10: 30 rule changes per minute per request key (`RateLimit`):
    an `AddRules` with only the request key counts its rules; every
    other write, and every write with the controller key, counts 1 (so a
    signed batch of 40 rules is not refused for ever). Checked before the
    write runs. Order note: the diff half of check 8 and check 11 come
    after check 10 here, because they need the prepared change.
  - Writes that change no rules (`StartCapture`, `StopCapture`,
    `ScanDevices`, `WakeDevice`, `CheckPorts`, an answer once) must have
    no `base_rev`; the others must have one. A read-only host (this build
    is outdated for a type, or the host's own manifest entry is missing,
    expired, suspended or removed) refuses the writes of this group that
    are not narrowing.
  - The write floor is read at start. When it is more than 60 s ahead of
    the clock (a write was accepted while the clock was ahead) or the
    file is damaged, every write is refused and the ledger status shows a
    red problem that says why and names the file.
  - Host blocks and lists are not in the ledger's rule set, so a change
    of them makes no ledger entry. The commit saves the rules file all
    the same when they changed, so a fleet `BlockHost` is not lost at a
    restart.
  - `set_rule_timer` (fleet and local) refuses an end time more than 365
    days ahead, and computes it with `checked_add`.
  - `stop_capture`: a stop that fails in the kernel changes nothing (the
    capture still runs) and is refused; a stop that works is Ok.
  - eBPF: `over_limit` returns early for a connection the lockout guard
    lets pass (`limit_guarded`: `guard_passes` as in `decide()`, and TCP
    sent from a guarded local port). So a narrowing `SetLimit` cannot
    throttle the hub, sshd or the resolvers.
  - `sockowld`: the new local request `FleetWrite(bytes)`; only the
    relay and root may send it (`Peer::may_send`), a group member may
    not. The reply names an empty `FleetWrite`, not the bytes. Every
    write, applied or refused, is logged with the signer's name.
  - Hub: `UiToHubV1::Write` is checked with `write::check_at_hub` (the
    signatures against the hub's head, an active controller, the
    session's own member as signer, a host of the fleet as target). A
    checked write waits in a queue of its host and goes to a session of
    that host as `HubToHostV1::Request` with the same bytes, at most 4
    per second per session (the relay's rate). A UI session sends at
    most 4 writes per second; more are dropped before the signature
    checks and shown as `WriteRateLimit` of the member. The queues: 16
    per host, 4 of one signer per host, 4 MiB of one signer for all
    hosts, 16 MiB for all hosts together (the oldest write of the signer
    with the most bytes goes first); each write waits at most 5 minutes, and expired
    writes are swept every 10 s by the sessions and the status. A failed
    check or a full queue is counted as dropped; a full queue also shows
    `WriteRateLimit` for the host. A failed signature shows a red
    `InvalidSignature` problem of the member, at most once a minute. The
    UI gets no answer (acks are S24).
  - Relay: `HubToHostV1::Request` goes to `sockowld` as `FleetWrite`, at
    most 4 per second and 64 KiB each; more wait in a queue of 16 (also
    while `sockowld` is not connected). Only a full queue or a write over
    64 KiB is dropped, counted and logged. Beacons are still dropped
    until S25.
  - Fuzz target `sockowl-fleet/fuzz/fuzz_targets/signed_write.rs` (in
    the CI matrix): decodes both maps and runs `write::check` and
    `write::check_at_hub` on any bytes.
- Proto and versions: new `sockowl/write/v1` and `sockowl/write/signed`
  v1 (golden files in `sockowl-fleet/testdata/sockowl/write/`). Local
  `VERSION` 23: `RequestV7` (`RequestV6` and `FleetWrite`),
  `ToDaemonV7`, `ToClientV8` (its reply carries a `RequestV7`; the
  reply of `ToClientV7` is now named `ReplyV6`); golden files
  `request/v7.jsonl` and `to-client/v8.jsonl`. The net types are
  unchanged.
- Tests: `sockowl-fleet` `write` (12): a good write with and without the
  controller key, golden files, every request round trip, unsigned and
  wrongly signed writes, only an active controller, the capture right,
  the check order (host, times, nonce, head, beacon), nonce use and
  expiry, replay after a restart (floor file), the rate limit and that
  it counts rules, the hub check. `sockowl`: `write_class` over every request; every kind of rule
  diff, with the address prefixes (/1 halves in one write, /8, /23,
  /24, v4-mapped /96 and /120, IPv6 /47 and /48) and the host block
  names (`*.com`, `com`, `*.co.uk`, `*.com.au` Other; `*.example.com`,
  `example.com`, `*.bbc.co.uk` narrowing); the write gate (revision
  first, also for no change, keys, read-only, one change, the rule count
  and the headroom of rules and host blocks); a failed capture stop
  leaves the capture running; the relay
  may send `FleetWrite` and a group member may not; fleet writes on a
  host with an open ledger (a narrowing write is a `control` entry of
  the controller, the rest needs the controller key by kind and by diff,
  `base_rev` rules, replay in the run and after a restart, no beacon,
  Stuck, the host block binding, bytes to MB/s); review round 1: a
  refused request is never applied (wrong rule hash, unknown rule,
  device discovery off) and a malformed write is logged as such only; a
  request-key write adds at most 16 rules and the rate limit counts
  rules, but not with the controller key (40 rules pass); a suspended
  host is read-only; a write floor ahead of the clock
  or damaged is a problem; a fleet host block is saved; a rule timer has
  a maximum (fleet and local). `sockowl-hub`: a checked write reaches
  its host with the same bytes, bad ones are dropped, a bad signature
  shows `InvalidSignature`; one signer's queue is full at 4 and shows
  `WriteRateLimit`; a UI session over 4 writes a second is dropped and
  shown; one signer's byte budget; the global byte budget drops the
  oldest write of the largest signer, and expired writes are swept; writes go to a host at the relay's rate. `sockowl-relay`:
  writes pass as `FleetWrite` at 4 per second, more wait, a full queue
  drops, beacons are dropped.
- Not verified: a write end to end over real hub, relay and `sockowld`
  processes (each hop is tested on its own); the fuzz target was only
  compiled, not run; the eBPF change of `over_limit` builds, but the
  kernel verifier and a limit on a guarded connection need a live root
  test.
- Deferred:
  - S24: the ack (`applied`, `committed, not applied`), the conflict
    answer, `fleet write` (the signing tool). A UI sees a refused or
    dropped write only in the host's snapshot until then.
  - S25: the beacon check (replace `no_beacons`).
  - Host blocks and lists are not in the ledger's rule set (S22), so a
    fleet `BlockHost` or `RemoveHost` makes no ledger entry and raises
    no revision; its `base_rev` is compared with the counter all the
    same. S24 puts them in `RuleSetV1`.
  - The nonce of a write is used at check 5 even when a later check
    refuses it; the controller signs again with a new nonce.
  - The gaps for S24 and S25 are in their task lists.
- Owner decisions (2026-12-30, the architect's recommendations):
  - Keep the floor file `write.floor` and the 60 s bound on `issued_at`
    ahead of the host clock.
  - Keep the content binding of `RemoveHost` (the pattern or list path
    the UI showed).
  - `StopCapture` is narrowing: the request key and the capture right.
  - A removal needs the controller key, on a read-only host too.
  - A deny rule that names only a port or a protocol needs the
    controller key; a deny rule with an address and no program is
    narrowing only with the minimum prefix (IPv4 /24, v4-mapped /120,
    IPv6 /48).
  - A deny answer once is narrowing.
  - `LoadProfile` and `SaveRules` are not in `WriteRequestV1`.
  - `ReloadBlocklists` keeps the controller key.
  - The hub shows a rate-limited `InvalidSignature` problem for a write
    whose signature check fails.

### S24 – `base_rev`, ack, conflict, new requests, `fleet write`

- Goal: optimistic concurrency per host, and a way for a controller to
  send writes before the multi-host UI exists.
- Branch: `feature/write-conflicts`. Depends on: S23. Size: M.
- Touches: `sockowl/src/fleet.rs`, `sockowl/src/ledger.rs`,
  `sockowl/src/fleet_cli.rs`, `sockowl/src/monitor/asks.rs`,
  `sockowl-proto/src/local.rs`, `sockowl-proto/src/net.rs`,
  `sockowl-desktop` (wire aliases, see `docs/DESKTOP-UI.md`).
- Tasks:
  - Signed `applied` ack (`sockowl/ack/v1`) with the new revision;
    signed `conflict` (`sockowl/conflict/v1`) with the full rule set and
    the ledger entries since `base_rev`.
  - New requests `ReplaceRules { base_rev, rules }` and
    `AcceptBaseline { rev }`. A timed rule in the new set keeps its end
    time.
  - Ask answers from controllers: the first valid answer wins, the
    others get `conflict` with the answer and the rule it made.
  - `sockowl fleet write --host <name> ...` signs and sends one write
    through the hub, with the passphrase prompt that shows the decoded
    content.
  - From the S23 review: put host blocks and blocklists in `RuleSetV1`,
    so a fleet `BlockHost` or `RemoveHost` makes a ledger entry and
    raises the revision (S23 saves the rules file for them, but they
    are not in the ledger).
  - From the S23 review: an `Answer` carries `base_rev`, but the ask id
    is what binds it. Decide which one wins when they disagree, and make
    a late answer to a closed ask a typed `conflict`.
  - From the S23 review: the manifest refuses a member whose
    `request_key` equals its `controller_key` (one key would then sign
    both halves of a write).
  - From the S23 review: the ack is a typed result (`applied`,
    `refused` with the reason), from the Ok or Err of
    `Monitor::fleet_request`; never from the text of a message.
  - From the S23 review (N6): a Stuck commit is reported as committed,
    not applied. `commit` returns Ok when the ledger entry is durable but
    the kernel write failed, so `fleet_request` gives Ok; the ack must
    say `committed, not applied` then.
- Tests and acceptance: two controllers on the same `base_rev` give one
  `applied` and one `conflict`; two answers to one ask: the first wins.
- Proto and versions: `sockowl/ack/v1`, `sockowl/conflict/v1`; the
  next `sockowl/local/request` version after S16 (v5 if nothing else
  bumps it first) and `proto::VERSION` + 1.
- Risks: the CLI is a stop-gap until S40. Keep it small.
- As-built (worktree `feature/fleet-s24`, not yet merged):
  - Answers to writes (`sockowl-fleet/src/ack.rs`). `sockowld` answers
    each fleet write with a signed reply (`sockowl/write/reply` v1: the
    signed map and the host key signature). The map is an `AckV1`
    (`sockowl/ack/v1`) or a `ConflictV1` (`sockowl/conflict/v1`). Both
    name the write by its signer and the BLAKE3 hash of the signed write
    map (`write_ref`), and carry the host's revision after the write and
    its manifest head. Both say in `controller` whether the controller
    key signature of the write checked: the hash covers only the map, so
    this tells the UI which envelope of it the host saw. The value comes
    from the verified write (`Verified.controller`), not from the bytes:
    a write that fails before its controller signature checked (for
    example a signer that is no controller) is answered with `false`
    (review round 2, R2-1). The ack result is
    typed: `Applied`, `CommittedNotApplied` or `Refused(reason)`. The
    reason is escaped and cut to 1 KiB. The host key may sign only the
    ack and conflict contexts through `HostLedger::sign_answer`.
    `verify_reply` checks the size (at most 1 MiB), the context, that the host is a host member
    with a host key (and, at the hub, the host of the session), and the
    signature.
  - The result comes from the `Outcome` of `DaemonFleet::fleet_write`,
    never from the text of a message. A request that is Ok is `Applied`.
    It is `CommittedNotApplied` when the host is Stuck after it (the
    ledger entry is durable, the kernel write failed; N6), but only for a
    write that changes rules. An Err is `Refused`, or a conflict when the
    write gate marked it as one. A write gets no signed answer, only the
    text reply as in S23, when the ledger is not open (no host name), the
    write floor has a problem, or the write fails before its signature
    checked (too large, bytes that are no write, an unknown signer, a bad
    signature). The answer goes to the signer, and that signer is not
    known until the signature checks.
  - Conflicts. A write with a `base_rev` that is not the revision
    counter is refused before it runs (at the place of check 11) with a
    `ConflictV1`. The write gate also marks a conflict that it finds in
    `prepare`. The conflict carries the current revision, the full rule
    set of the fold, and the signed ledger events since `base_rev`
    (`HostLedger::events_since`: from the first entry above the base, with
    the `auto` entries after it). It has at most the 64 newest events and
    `more` when older ones were left out. A conflict over 1 MiB leaves the
    events out and sets `more`. A conflict that is still too large becomes
    a refusal that says so. Only a write with the controller key gets
    this full conflict (review round 1, S24-SEC-4). A write with only the
    request key gets a short one: the revision (its hash is that of the
    rule set), the head, an empty rule set, no events and `more`. So a
    request key cannot make the host read and sign its whole ledger for
    each write. No index from counter to ledger seq was added: the short
    conflict removes the cost for request-key writes, and a controller
    write is rare.
  - Answers to questions (the owner decision of the lead). The ask id
    binds an answer: a `base_rev` that differs does not refuse a valid
    answer to an open question (`WriteGate::answer`), so the first valid
    answer wins. The monitor keeps the 256 newest answers that closed a
    destination (`ask::Closed`: id, destination, who, the answer and the
    rule it made, or none for an answer once). A later answer to a
    destination that is no longer open gets a `ConflictV1` with
    `AnswerConflictV1` (the first answer and its rule) and no ledger
    events. An answer to a question that timed out or is not in the kept
    list is refused as before ("question already answered or timed
    out").
  - New write requests (only in `WriteRequestV1`, not on the local
    socket; both need the controller key):
    - `ReplaceRules { rules }`: the given `RuleSetV2` in place of the
      rules, the default action, the limits, the host blocks and the
      blocklists, in one write transaction with the usual gate checks.
      Rules keep the origins and end times that the set names (a timed
      rule keeps its end), so a revert to an older set gives that set's
      hash again. The ledger entry is the controller's (class
      `control`). A new blocklist in the set is read from its path with
      the name budget of the monitor.
    - Block lists in `ReplaceRules` (review round 1, S24-SEC-1). The set
      may keep or remove the lists the host has. A list it adds, or one
      whose path or URL differs from the host's (that is a remove and an
      add), must be `/etc/sockowl/lists/<name>` with one plain file name
      (no `/`, not starting with a dot, no control characters, at most
      128 bytes), and its URL must be empty or pass the URL check of the
      rules file (`rulefile::check_list_url`: `https://` only, no
      whitespace or control characters; the rules file parser uses the
      same function). Else the write is refused, nothing changed.
    - An end time in `ReplaceRules` has the cap of `set_rule_timer`: at
      most a year ahead, else refused.
    - `AcceptBaseline { rev }`: a `control` entry `baseline-accepted`
      that changes no rule and raises the counter, under the rule lock.
      It needs a `base_rev` equal to the counter, and `rev` must be the
      host's revision now; else a conflict. A read-only host and a Stuck
      host refuse it.
    - `write/v1` stays version 1 with the two new variants: nothing with
      S23 is released, so no host reads the old form.
  - Host blocks and blocklists are in the ledger. `RuleSetV2`
    (`sockowl/ledger/rule-set` v2) adds `hosts` (pattern and comment,
    sorted) and `lists` (path, comment and URL, sorted). A set without
    host blocks and lists is hashed in its v1 form, so revisions from
    before S24 keep their hash. New changes `host-block-set` and
    `blocklist-set` (v1), and `rules-replaced` v2 (v1 upcasts). A diff
    with one changed part gets that part's change type, more than one
    gives `rules-replaced`. An `auto` entry may not change host blocks or
    lists. So a fleet `BlockHost` or `RemoveHost` is a ledger entry and
    raises the revision; the commit saves the rules file through the
    fold, and the S23 special save of changed host blocks is gone. After
    an upgrade, a host with host blocks records them once as a `file`
    entry at the first reconcile.
  - The manifest refuses a member whose `request_key` equals its
    `controller_key`.
  - Block list files (review round 1). `read_blocklist` uses
    `rulefile::read_list_file`: it opens the path once with `O_NOFOLLOW`
    and `O_NONBLOCK`, checks the open file (a regular file, owner and mode
    as the rules file, size at most `MAX_FILE_BYTES`) and its directory,
    and reads at most `MAX_FILE_BYTES` + 1 bytes. So a FIFO, a device, a
    link or a `/proc` file (which shows size 0) is not read. The error
    that a list shows in the snapshot is one fixed text, `list file
    missing or not usable`, so a fleet controller cannot learn whether a
    path exists or what it is; the reason goes to the log.
    `sockowl-blocklist-update` runs curl with `--proto =https` and
    `--proto-redir =https` (before: `=https,file`).
  - Accepted residual risk (review round 2, R2-2, accepted by the lead
    2026-12-30; the owner has not confirmed it yet). A controller can
    set an `https://` URL for a list, new or existing, in `/etc/sockowl/lists/`. The update timer then makes
    the host send a blind HTTPS GET to that URL: the response is only
    read as a list, and only name counts show. A controller can also
    replace the content of an existing list in `/etc/sockowl/lists/`
    this way. That changes only which names are blocked, which a
    controller can do anyway. The updater can write only to
    `/etc/sockowl/lists/`. A later step can add an allow list of hosts
    for URLs that a fleet write sets.
  - Local protocol: `VERSION` 24, `ToClientV9` adds `WriteAck(bytes)`,
    for the client that sent the `FleetWrite` only (the relay). Golden
    file `to-client/v9.jsonl`. The request version is unchanged.
    `sockowl-client` and the TUI ignore `WriteAck`; `sockowl-desktop`
    needed no change.
  - Relay: `WriteAck` goes to the hub as `HostToHubV1::Ack` with the
    same bytes, in order with log events, alerts and listeners, in the
    same bounded queue.
  - Hub: when the hub passes a write on to its host, it keeps a record
    for 5 minutes: the host, the signer, the hash of the signed map and
    the UI session that sent the write (review round 1, S24-SEC-2). A
    `HostToHubV1::Ack` is checked with `verify_reply` against the hub's
    head and the session's host, and is taken only for such a record, at
    most one per record (the record goes with it). It is kept for the UI
    session that sent the write: at most 16 per session (the oldest
    goes), 4 MiB from one host and 16 MiB for all together (a new one
    that does not fit is dropped), each for 5 minutes. The next tick of
    that session sends each as `HubToUiV1::Ack` or `Conflict`, one update
    each, before the snapshots. When the session ends its answers go.
    An answer without a record, a second answer, one that fails its
    check, or one that is dropped is counted as dropped. Per-session
    delivery is the simpler of the two choices in the review (the other
    was peek and ack): a session gets only the answers to its own
    writes, so `fleet write` takes no answer from another session of the
    member and none is lost for them.
  - `sockowl fleet write --host NAME [--base-rev N] [--controller]
    [--dir DIR] [--head HEX] [--chain DIR] [--out FILE] REQUEST_JSON`:
    reads the request as JSON, the keys and the genesis manifest of the key
    directory, finds the member with this request key, and builds a
    write (random nonce, valid for 5 minutes). The head is `--head`, or
    the genesis by default; the help text says that a host refuses a
    genesis head once the fleet has a newer manifest version. The command
    decodes what it will sign and shows the signer, the host and the
    request, with every character outside printable ASCII written as
    `\u{..}`. With `--controller` this text is in the passphrase prompt
    of the controller key. With `--out` the signed write goes into a new
    0600 file and is not sent.
  - Without `--out` the write goes through the hub
    (`sockowl/src/fleet_send.rs`, the only module that dials). It dials
    the hub addresses of the genesis on port 7466 in order, with the
    Noise key `noise.key` of the key directory (handshake timestamps in
    `hub-timestamps` there). It sends the hello and `UiToHubV1::Write`,
    and waits at most 30 s for a `HubToUiV1::Ack` or `Conflict` whose
    answer names this write (review round 1, S24-SEC-3). It first matches
    the signer and the hash (`ack::reply_ref`, not verified) and skips an
    answer to another write without an error. The answer to this write
    must come from the `--host` target and must verify with
    `verify_reply` against the manifest at the write's head, else it is
    an error. That manifest is the genesis, or with `--head` the genesis
    and the versions in `--chain DIR` up to the head (one file per
    version, `<seq, 20 digits>.version`, as in
    `/var/lib/sockowl/fleet/chain` on a host). A `--head` that is not the
    genesis without `--chain`, or one that the versions do not reach,
    fails before the write is signed. `--chain` is not needed with
    `--out`. The hub address is taken from that manifest too. It prints
    the answer (host text escaped). No answer in
    30 s is an error that says the write may still wait at the hub for up
    to 5 minutes. This module is a stop-gap: the UI client of S38
    replaces it.
  - `sockowl` depends on `sockowl-transport` (a workspace crate) only
    under the `fleet` feature (approved 2026-12-30). The default build
    does not pull it in, and `Cargo.lock` gains only that edge.
  - Fuzz target `signed_write` also decodes `AckV1`, `ConflictV1` and
    `SignedReplyV1`, and runs `write_ref`, `has_controller_sig`,
    `reply_ref` and `verify_reply`.
- Proto and versions: new `sockowl/ack/v1`, `sockowl/conflict/v1`,
  `sockowl/write/reply` v1 (golden files in
  `sockowl-fleet/testdata/sockowl/ack/` and `conflict/`);
  `sockowl/ledger/rule-set` v2, `host-block-set` v1, `blocklist-set` v1,
  `rules-replaced` v2 (golden files and the v2 hash in
  `sockowl-proto/testdata/sockowl/ledger/`); local `VERSION` 24 with
  `ToClientV9`. The net types are unchanged (`HostToHubV1::Ack` and
  `HubToUiV1::Ack`/`Conflict` were there).
- Tests: `sockowl-proto` ledger: the v2 rule set and its hash, the v1
  hash unchanged, host and list diffs, `rules-replaced` v1 upcast, an
  `auto` entry may not change host blocks. `sockowl-fleet`: ack and
  conflict verify with the host key, wrong answers are refused (another
  host, a changed map or signature, a non-host signer), a large conflict
  leaves the events out, `write_ref`, golden files; `events_since`; the
  manifest refuses a reused key. `sockowl`: the S23 fleet write tests now
  read the signed answer and check it against the manifest and the
  write; two writes on the same `base_rev` give one `applied` and one
  conflict with the rule set and the entry since the base; the first
  answer to a question wins and the second gets the first answer and its
  rule; `ReplaceRules` needs the controller key, keeps a timed rule's end
  and gives the old hash on a revert; `AcceptBaseline`; a fleet host
  block is a `control` entry and raises the revision; a Stuck commit is
  `committed, not applied`; `fleet write` signs into a new file and
  never over one, with the genesis or `--head` as head; `fleet write`
  through a fake hub on this machine (Noise handshake, the first address
  refused, the second answers) gets the host's ack back and checks it.
  `sockowl-relay`: a write answer goes in order with the
  other items. `sockowl-hub`: an answer to a forwarded write goes to the
  UI session that sent it as `Ack` or `Conflict`, and another session of
  the member gets none; a bad signature, another host's answer, an
  answer to a write the hub did not pass on, and a second answer are
  dropped; the budget of one host, the signer check and a closed session
  (`keep_answer`); kept answers and records expire.
  Review round 1: a fleet write that adds a list at a `/proc` path, with
  `..`, below a subfolder, a dot name, outside `/etc/sockowl/lists`, or
  with an `http`, `file` or whitespace URL is refused; a plain name with
  an `https` URL is added, shows the fixed error while its file is
  missing, is saved in the rules file and loads again from it, and a
  later replace keeps it; an end time over a year is refused;
  `read_list_file` refuses a link, a FIFO and `/proc/self/pagemap` and
  stops at the size bound; the updater refuses a `file://` URL; a
  request-key write gets a short conflict; a write of a member that is
  no controller with a controller signature is refused with `controller`
  false (round 2); `fleet write` skips an answer
  to another write (with a bad signature), refuses the answer when the
  target is not the host that signed it, and needs `--chain` for a head
  after the genesis; `reply_ref`, `has_controller_sig`, golden files with
  `controller`.
- Not verified: a write and its answer end to end over real hub, relay
  and `sockowld` processes (each hop is tested on its own; the CLI only
  against a fake hub in a test, not `sockowl-hub`); the CLI's passphrase
  prompt on a real terminal; the fuzz target was only compiled, not run.
- Deferred:
  - A later `applied` when a Stuck host's retry works is not sent; the
    controller sees it in the snapshot.
  - Two controllers: the manifest cannot add a second controller until
    S29, so the acceptance test runs two writes of one controller on the
    same `base_rev` (two of its UIs). The host checks only the base, not
    who wrote it.
- Open owner questions (safe defaults in place):
  - May `sockowl` depend on `sockowl-transport` (a workspace crate,
    under the `fleet` feature) so that `fleet write` sends the write
    through the hub and prints the answer? Answered 2026-12-30: yes,
    under the `fleet` feature only; built.
  - `fleet write` uses the genesis as the head. After a manifest version
    the host refuses such writes (stale head). Should it take `--head`,
    or wait for S40? Answered 2026-12-30: an optional `--head HEX`, the
    genesis stays the default; built.
  - A write answer goes to one UI session of the signer (the first that
    ticks). Should every session of the member get it? Changed in review
    round 1: the answer now goes to the session that sent the write
    (S24-SEC-2/3). Still open for the owner whether the other sessions
    of the member should also see it.
  - `ReplaceRules` keeps the origins that the set names (needed for a
    revert to give the old hash). A controller can then write a rule
    that shows another origin, for example an ask of a user; the ledger
    entry still names the controller. Is that acceptable, or should new
    rules always show the controller?
  - A write refused before its signature checked, or while the write
    floor has a problem, gets no signed answer (only the text reply to
    the relay). Is that right?
  - After a `sockowld` restart the kept answers are gone: a late answer
    to a question of the earlier run is refused as from an earlier run,
    not answered with a conflict.


### S25 – State statements, head beacons, head lag

- Goal: hosts state their revision and head; controllers prove they are
  alive and current.
- Branch: `feature/head-beacons`. Depends on: S23. Size: M.
- Touches: `sockowl/src/fleet.rs`, `sockowl-fleet/src/statement.rs`
  (new), `sockowl-hub/src/sessions.rs`, `sockowl/src/fleet_cli.rs`.
- Tasks:
  - From S22 review SEC-7: after a crash between the flip and the save,
    the file is one change behind the ledger until the key opens. Show a
    red problem at start when the file's revision is behind a revision
    readable without the key (for example the one the hub acknowledged),
    and hold fleet changes until the ledger opens.
  - State statement (`sockowl/state/v1`) about once a minute and after
    every change, with a counter that never goes down (stored).
  - Head beacon (`sockowl/beacon/v1`) once a minute from a running
    controller client; the hub forwards it to every host. The relay
    drops `HubToHost::Beacon` since S17; pass it to `sockowld` here.
  - A newer head in a beacon or a write makes the host fetch it first.
  - Check 7 of the signed writes: no beacon of an active controller for
    10 minutes refuses writes. From the S23 review: measure the
    10 minutes with a monotonic clock (`Instant`), not with the wall
    clock, so a clock step cannot open or close the window.
  - From the S23 review: check 6 refuses a write whose head is newer
    than the host's ("unknown head"). Fetch the newer head first, then
    check the write again, instead of refusing it.
  - From the S23 review: `valid_until` of a member is compared with the
    wall clock; note this, and the clock bounds, in the docs of the
    beacon window.
  - Head lag over 5 minutes is a yellow problem.
- From S18: the hub counts `HostToHub::State` and `UiToHub::Beacon` as
  dropped; store them with `HubStore::put_state` and
  `put_beacon_counter` (partitions `state` and `beacons`), and fill the
  metrics `last_beacon_s` and a head lag in time (S18 shows only
  `current`, `behind` or `none`).
- Tests and acceptance: a write with a stale head is refused; a write
  without a beacon for 10 minutes is refused; a held-back head shows
  "head lags".
- Proto and versions: `sockowl/state/v1`, `sockowl/beacon/v1`.
- Risks: time values are settings (local per process, owner decision
  2026-12-30).
- As-built (worktree `.claude/worktrees/fleet-s25`, branch
  `feature/fleet-s25`, not yet merged):
  - Statements (`sockowl-fleet/src/statement.rs`, new). `StateV1`
    (`sockowl/state/v1`: fleet, host, revision, head, time, counter) is
    signed with the host key through `HostLedger::sign_answer`, which
    now also takes the state context. `BeaconV1` (`sockowl/beacon/v1`:
    fleet, signer, head, time, counter) is signed with the request key.
    Both go in `SignedStatementV1` (`sockowl/statement/signed` v1: the
    signed map and the signature), at most 1 KiB. `verify_state` checks
    that the signer is a host member with a host key (and, at the hub,
    the host of the session). `verify_beacon` checks that the signer has
    a request key and is an active controller (`write::active_controller`,
    the same test as check 3 of a write); else `NotController`.
  - Time values are local settings of each process (owner decision
    2026-12-30), in one struct `statement::Timing` with the defaults and
    the bounds (`Timing::validate`). A value out of its bounds is refused
    at the start. They are not signed and not forced to be the same on
    every host. The values (default, bounds):
    - state interval 60 s (10 to 600 s): `state_every_s` of `sockowld`;
    - beacon interval 60 s (10 to 600 s): `sockowl fleet beacon
      --every`;
    - beacon window 10 minutes (120 to 3600 s): `beacon_window_s` of
      `sockowld`, `--beacon-window` of the hub;
    - head lag limit 5 minutes (60 to 3600 s): `--head-lag-limit` of the
      hub;
    - max beacon age 2 minutes (30 to 600 s, at most the beacon window):
      `max_beacon_age_s`, `--max-beacon-age`;
    - max ahead 60 s (5 to 120 s; the upper bound was 600 s before review
      round 2, S25-R2-2), for the beacon time and the
      `issued_at` of a write (check 4, now `HostCheck::max_ahead_ms`,
      the constant `write::MAX_AHEAD_MS` is gone): `max_ahead_s`,
      `--max-ahead`.
  - The beacon window of the hosts and the hub must be at least twice
    the beacon interval of the controllers, or hosts refuse writes
    between two beacons. Nothing checks this across processes.
  - `sockowld` reads its settings from `/etc/sockowl/fleet/fleet.toml`,
    a `[timing]` table with the four keys above. No file is the
    defaults; an unknown key or table is an error. The file is read with
    `rulefile::read`: root's, not writable by group or others, and the
    same for its directory. Any error keeps the fleet on with the default
    values (never the bad ones) and shows a red ledger-status problem
    "<path> invalid: <reason>; using defaults" (review round 2,
    S25-R2-4), so the ledger still records every change. The owner named `/etc/sockowl/fleet.toml`; the file is in
    the fleet directory instead, next to the pin and the keys: it exists
    only on a fleet host, it is root's already, and the tests can use a
    temporary `HostPaths`. The controller-managed rules file is not used.
  - Clocks. The beacon window (check 7) is measured with the monotonic
    clock: `sockowld` keeps the `Instant` at which it counted the last
    beacon of each controller, so a step of the wall clock cannot open or
    close the window. The wall clock only bounds which beacons count: a
    beacon's own time must be at most 1 minute ahead of and at most 2
    minutes behind the host clock (`beacon_time`). A host whose clock is
    off by more than that counts no beacon and refuses every write (the
    bounds are the settings max ahead and max beacon age). So a beacon
    keeps writes open for at most max beacon age + beacon window (+ max
    ahead) after it was signed: 12 minutes by default, 13 with the clock
    ahead (review round 2, S25-R2-3). Controllers have no `valid_until`:
    whether a controller is active goes by its state word
    (`write::active_controller`). Only the host's own `valid_until` is
    compared with the wall clock (its read-only test in `sockowld`).
  - Head beacons in `sockowld` (`sockowl/src/fleet/beacons.rs`). The
    relay passes `HubToHostV1::Beacon` as the new local request
    `FleetBeacon` (relay or root only). `sockowld` checks at most 4 a
    second (the delivery rate; over it, no reply), then
    `verify_beacon` on its own head, the time bounds and a counter above
    the last one checked of that controller (kept in memory, owner
    decision 2026-12-30). Only a beacon for the host's head counts. A
    beacon for a head the host does not have does not count: it makes the
    host fetch that head, and keeps its counter (review round 1,
    S25-SEC-7). The next beacon counts once the head is here. A beacon for
    a head older than the host's does not count (that controller must
    sync first). A beacon whose signer is not known (or has another key,
    or is no controller) at the host's head, and that names a head the
    host does not have, does not count, keeps nothing (its signature
    could not be checked) and makes the host fetch that head (code
    review, CR-1). Check 7 passes while a beacon of a member that is an
    active controller on the host's current head came in the beacon
    window. `write::no_beacons` stays for tests.
  - Ledger status: after the first beacon window of a run without a
    counted beacon, the ledger status shows red "fleet writes refused: no
    head beacon of a controller in the last 600 s" (the window in
    seconds; after the write floor problem, which comes first).
  - Fetching a newer head (check 6). An unknown head no longer uses the
    nonce: `write::check` returns `UnknownHead` before check 5, so the
    same write can be checked again. `sockowld` keeps such a write (its
    signature checked) and answers the relay with the text "fleet write
    waits". At most 16 writes wait, 4 per signer, each only once (by
    signer and hash of the signed map), for at most 30 s and never past
    its expiry. A write over these bounds is refused at once with a
    signed answer ("unknown head: ... too many writes wait"). To fetch,
    the host sends an early state statement: the hub sees that the head
    in it is behind its own and sends the versions after it again (no
    new net type). When a new head is in force (a delivery or a kept
    version), the waiting writes are checked again; one whose wait ends
    is refused with a signed "unknown head" answer. These later answers
    go to the relay stream (`WriteAck`) without a request.
  - A signer new in a newer head (code review, CR-1). When check 1 or 2
    fails (`UnknownSigner`, `NotController` or a bad signature) and the
    write names a head the host does not have, `write::check` returns
    `SignerAtUnknownHead` before check 5, so the nonce stays unused.
    `sockowld` asks for the head with the early state statement (at most
    one per 5 s, whatever head the write names) and drops the write
    without a signed answer: "fleet write dropped: signer not known at
    this host's head; asked the hub for the newer head" (a log line and
    a text reply only). The host keeps no unchecked write (owner
    decision 2026-12-30): the hub sends it again once the host states
    that head (below). Only checked writes (`UnknownHead`) wait: 16 in
    all, 4 per signer, once per signer and hash of the signed map, at
    most 30 s and not past their expiry. A recheck of a waiting write
    always ends in a signed answer (CR-5): the signed "unknown head"
    refusal when its wait ends, and a later refusal before the signature
    check becomes a signed one.
  - The hub sends a write again (owner decision 2026-12-30). When the
    hub passes a write on to a host that had not stated the write's
    head (or a later one), the record it keeps for the answer also
    keeps the write's bytes (all such bytes together at most 4 MiB; one
    that does not fit is not kept for this). When the host's next state
    statement shows that head or a later one, the write is queued for
    the host again, once, within the 5 minutes of its first queueing and
    the host's queue limits, and goes at the host's 4 a second like any
    write. The record stays for the answer.
  - Forged writes and beacons (owner decision 2026-12-30). A write or
    beacon whose signer is known at the host's head, that names the
    host's current head, but whose signature fails is a forgery (code
    review CR-14: one that names an older head may be signed with a key
    changed since, as a write can wait at the hub for minutes, and gets
    the usual refusal only): the hub
    checks signatures before it passes them on, so a hub or relay
    changed it, or there is a bug. `sockowld` logs a journal warning
    (`<4>` priority prefix) with the claimed signer, the kind and the
    write's hash, at most one line per 10 s (the next counts the lines
    not logged), and shows a red ledger problem "N fleet writes/beacons
    with a bad signature since <time>, last claimed signer X: the hub or
    relay may be compromised", joined with the other problems, until 24
    h after the last one (monotonic clock; kept in memory). Frames that
    cannot be checked (`SignerAtUnknownHead`, a beacon of a signer not
    known at the host's head) are no forgery: a log line only. At the
    hub, a UI's head beacon or a host's state statement that names the
    hub's head and has a bad signature is shown like a bad write (a
    beacon for another head is dropped as stale before its signature
    check, CR-14): a red `InvalidSignature`
    problem for that member and a journal warning, at most once per
    60 s per member (the next warning counts the others).
    Residual risk: the host keeps no unchecked write, so a hostile hub
    can only drop or delay writes (it can do that anyway) and raise the
    red forgery problem.
  - State statements. Each round of the main loop, `sockowld` sends a
    statement with the ledger's revision and its head: at the start,
    every state interval, and after a change of revision or head or for a
    fetch, but at most every 5 s. Its counter is the larger of the stored
    one plus 1 and the wall clock in ms (review round 1, S25-SEC-8), so a
    lost counter file does not start again at 1. It is in `state.counter`
    in the fleet state directory (0600), written before the statement is
    signed, so it never goes down, also over a restart. A damaged counter
    file stops the statements and shows a red problem. Statements need an open
    ledger (no host name and no key before). They go as
    `ToClient::State` to the relay stream only; the relay sends them to
    the hub as `HostToHubV1::State`, in order with the other items. The
    full and light client streams do not get `State` or `WriteAck`.
  - SEC-7 (from the S22 review). Each recorded revision is also written
    in plain to `rules.revision` in the fleet state directory (`<counter>
    <hash>`, 0600): at the open of the ledger, and after each ledger
    entry of `record` and `accept`, before the kernel write. At the start,
    before the ledger key opens, `sockowld` compares it with the
    revision in the first line of the rules file. When the file is
    behind, the ledger status shows red ("the rules file ... names
    revision N, the ledger recorded M: the last change may not be in
    force until the ledger opens") and all rule changes but `auto` wait
    (`ledger_pending`), also when the key fails, until the ledger opens
    and its rules win. A mark that cannot be read is red too and holds
    changes. The design named "a revision the hub acknowledged" as an
    example; a local mark needs no network and is written on the same
    path as the entry. Fleet writes are refused anyway while the ledger
    is not open. Holding all rule changes but `auto`, local ones too, is
    an owner decision of 2026-12-30.
  - The mark (review round 1, S25-SEC-9). A rules file at the mark's
    counter with another hash is red and holds rule changes like one
    behind it. A mark that cannot be written is only logged (the entry is
    durable), but shows red ("the revision mark ... cannot be written")
    until a later write of it succeeds. At the open of the ledger, a mark
    ahead of the ledger's revision, or at its counter with another hash
    (a ledger rolled back or lost), shows red and is not overwritten; the
    next recorded change writes it again and the problem goes.
  - A crash between the ledger entry and the write of the mark leaves
    the rules file and the mark equal but one revision behind the
    ledger. SEC-7 does not see that small window; the ledger wins at the
    next open (review round 2, S25-R2-7).
  - The ledger status joins all present problems with "; " (the stuck
    write, a rules file behind the mark, the ledger's own problem, the
    mark, the rules file, the write floor, `fleet.toml`, the beacons, the
    statement counter), so none hides another (S25-R2-6).
  - Hub (`sockowl-hub/src/sessions.rs`). A `HostToHubV1::State` is
    checked with `verify_state` against the hub's head and the session's
    host, at most one per 2 s of a host, with a counter above the stored
    one (read from the store once per host, then kept), stored with
    `put_state`, and sent to the UIs subscribed to that host as
    `HubToUiV1::State` (the newest only). Its head sets the member's
    `head` (`current`, `behind`, `other`); a head behind the hub's makes
    the session send the versions after it again. A new hub version
    makes every host with a known head behind until its next statement.
    A `UiToHubV1::Beacon` is checked with `verify_beacon` (the session's
    member), its time with `beacon_time` on the hub clock, at most one
    per 5 s of a member, with a counter above the stored one
    (`put_beacon_counter`, stored before it is used). A UI session gets
    one beacon checked per 5 s, counted before the decode, the signature
    check and the chain lock; the rest is dropped (review round 1,
    S25-SEC-1). The counter check and the store of a state statement are
    one step under the store lock (`Hub::store_state`), so two sessions
    of one host (a relay rekey) cannot store a lower counter
    (S25-SEC-4). A host session gets one statement checked per 2 s,
    before its decode and the chain lock (review round 2, S25-R2-5). A
    session sends the versions again for a stated head only when that
    head changed since its last resend, or 30 s after it (S25-SEC-5), and
    for any head at most every 5 s (S25-R2-5). The hub keeps the newest beacon of each controller and
    sends each new one to every host session while its own time passes
    the time bounds a host checks (`Timing::beacon_time` on the hub clock;
    an older one is not sent and does not count as passed for
    `NoHeadBeacon`, review round 2, S25-R2-1), sharing the 4 per second
    of the writes. A beacon for another head than the hub's is dropped,
    and a beacon counts as passed to a host (for `NoHeadBeacon`) only
    when it names the head of the host's last statement; a host behind
    gets it for the fetch, but it does not count (code review, CR-3).
    Beacons go first,
    and leave one of the 4 to the writes (S25-SEC-3). Problems: `HeadLag`
    (yellow) for a host behind the hub's head for the head lag limit,
    and `NoHeadBeacon` (red) for a host that has had a session for the
    beacon window without a beacon passed to it in that time; both only
    while the host has a session. `NoHeadBeacon` is red for every online
    host while no controller sends beacons (owner decision 2026-12-30).
    The hub's settings are in `Limits::timing` (flags `--head-lag-limit`,
    `--beacon-window`, `--max-beacon-age`, `--max-ahead`, checked at the
    start and again in `Hub::new`). Metrics: `last_beacon_s` (of
    a controller since the hub took its beacon, of a host since one was
    passed to it) and the new `head_lag_s` of a host. A statement or
    beacon that fails is counted as dropped.
  - Relay: `HubToHostV1::Beacon` (at most 1 KiB) shares the rate (4 a
    second) of the writes but has a queue of its own (4) that goes first,
    so a flood of writes cannot crowd it out (review round 1,
    S25-SEC-3); it goes to `sockowld` as `FleetBeacon`. `ToClient::State`
    goes to the hub as `HostToHubV1::State`. Only the newest statement is
    kept, in a slot of its own like the snapshot and the usage, and it
    goes before the queued items (S25-SEC-2; code review CR-2: after
    them it was never sent on a busy host whose items fill every
    update), at most 1 KiB: in a hub outage statements cannot push write answers out of the queue, and
    no backlog of old statements follows.
  - `sockowl fleet beacon [--dir DIR] [--head HEX] [--chain DIR]
    [--loop] [--every SECS]` (the beacon sender before the S38 client).
    It signs a
    beacon with the request key of the key directory for `--head` (the
    genesis by default; `--chain` as in `fleet write`), refuses when that
    member is not an active controller at that head, and sends it through
    the hub with `fleet_send` (same Noise key and timestamps). With
    `--loop` it sends one every `--every` seconds (default 60, 10 to 600)
    on one session until an error. Every beacon names the fixed
    `--head`, so a `--loop` must be restarted after the manifest head
    moves (the hub drops beacons for other heads; the help says so). The
    counter is the larger of the stored one plus 1 and the clock in ms,
    stored in `beacon.counter` in the key directory (0600) before the
    beacon is signed, so two machines of one member still send growing
    counters.
  - Local protocol: `VERSION` 25. `RequestV8` adds `FleetBeacon(bytes)`
    (`ToDaemonV8`); `ToClientV10` adds `State(bytes)` and its `Reply`
    carries `RequestV8` (`ReplyV7` keeps the old reply for V8 and V9).
    New golden files `request/v8.jsonl` and `to-client/v10.jsonl`.
    `sockowl-client` ignores `State`; the desktop needed no change.
  - Fuzz target `signed_write` also decodes `StateV1`, `BeaconV1` and
    `SignedStatementV1` and runs `verify_state` and `verify_beacon`.
- Proto and versions (as built): `sockowl/state/v1`,
  `sockowl/beacon/v1`, `sockowl/statement/signed` v1 (golden files in
  `sockowl-fleet/testdata/sockowl/state/`, `beacon/` and `statement/`);
  local `VERSION` 25 with `RequestV8`, `ToDaemonV8`, `ToClientV10`. The
  net types are unchanged; `MemberStatus` gains `head_lag_s` (serde
  default).
- Tests: `sockowl-fleet`: state and beacon sign and verify, only an
  active controller's beacon counts (a view user's does not), the beacon
  time bounds (also with other settings), golden files; an unknown head
  does not use the nonce; the timing defaults, each bound and the beacon
  age over the window; the `fleet.toml` text (defaults, unknown keys and
  tables, hub-only keys, bad values).
  `sockowl`: a controller's beacon lets writes in, a view user's, a
  malformed one, a replay and one over the rate do not; a beacon with an
  unknown head asks for an early statement; statements carry the
  revision and the head, verify with the host key and grow their
  counter; a write with a newer head waits, is applied once the new head
  is delivered (its signed ack goes to the relay stream), and one whose
  head never comes is refused with a signed answer when its wait ends;
  waiting writes are bounded; the counter file never goes down, and a
  lost one goes on from the clock (SEC-8); a beacon for an unknown head
  does not count and cannot be replayed, the next for the host's head
  counts (SEC-7); a beacon of a member new in a head the host does not
  have asks for that head and after it came is checked with the new
  member (CR-1); a write of such a member is dropped without a signed
  answer, is not kept, asks for the head and is no forgery, and sent
  again after the head came it is checked in full with the new key (a
  controller cannot be added before S29, so the test adds a view user
  and the answer is a refusal); a write and a beacon of a known signer
  with a bad signature get no signed answer and show the red forgery
  problem with the count and the claimed signer, and the real write
  still passes; a bad signature on an older head is no forgery
  (CR-14); a write over the waiting bound still asks for the head
  (CR-12); the forgery warning goes at most every 10 s with the
  count of the others, and the problem goes 24 h after the last one; `fleet.toml` sets the timing, a bad value, an unknown
  key or a file others may write keeps the defaults with a problem
  (R2-4); a damaged statement counter stays visible next to the beacon
  problem (R2-6); `fleet beacon
  --every` is bounded; a rules file behind the mark holds rule changes
  (also when the key fails) and shows red until the ledger opens; a mark
  at the file or no mark holds nothing; a file with another hash at the
  mark holds changes, a failed mark write is red until one succeeds, a
  mark ahead of the ledger is red at the open and kept (SEC-9).
  `sockowl-relay`: beacons pass with their size limit, in a queue of
  their own that goes before a flood of writes and is bounded (SEC-3);
  statements keep only the newest and push no write answer out (SEC-2);
  the write rate cannot fill the host's nonces (R2-2); on a busy host the
  statement goes first in the next update and no answer is pushed out
  (CR-2). `sockowl-fleet`: `SignerAtUnknownHead` only for a head the host
  does not have, the nonce unused (CR-1).
  `sockowl-hub`: a write that went to a host behind goes again, once,
  when the host states its head, and the host's answer then goes to the
  UI session; one whose host states the head only after the write hold
  does not go again; a UI beacon and a host statement with a bad
  signature show `InvalidSignature` for their member, but not for an
  older head than the hub's (CR-14);
  a beacon goes to the host session with the same bytes,
  a bad signature, a too early one and a replay (also after a restart)
  are dropped, a good beacon right after a bad one in one session is
  dropped (SEC-1), a beacon past the max beacon age is not sent and not
  passed (R2-1), `last_beacon_s`; a state statement goes to the
  subscribed UI, sets `current`/`behind`, a behind head gets the
  versions again but not a second time soon after for the same head
  (SEC-5), resends at most every 5 s for any head and one statement per
  2 s of a session before its decode (R2-5), a replay is dropped,
  `head_lag_s`; statements stored from
  many threads at once leave the highest counter (SEC-4); beacons go
  before a flood of writes and leave one of the rate to writes (SEC-3);
  a beacon for another head than the hub's is dropped, and one for a
  head the host did not state is sent but not passed (CR-3);
  `HeadLag` and `NoHeadBeacon` show only while the host has a session
  and follow the settings; a bad timing is refused by `Hub::new`; the
  time flags and their bounds. `fleet beacon` through a fake hub sends
  growing, stored counters.
- Not verified: beacons, statements and a fetch end to end over real
  hub, relay and `sockowld` processes (each hop is tested on its own);
  `fleet beacon` against `sockowl-hub` (only a fake hub in a test); the
  fuzz target was only compiled, not run.
- Owner decisions (2026-12-30):
  - The time values are local settings of each process, with today's
    values as defaults and bounds checked at the start (not fleet-wide
    signed values). Built as above.
  - `NoHeadBeacon` stays red for every online host while no controller
    UI runs.
  - `sockowld` keeps the beacon counters in memory only (S25-SEC-6).
  - SEC-7 holds all rule changes but `auto`, local ones too, while the
    rules file is behind the mark.
  - Unchecked writes: the hub resends (2026-12-30). A host drops a write
    of a signer it does not know at its head and asks for the head; the
    hub sends the write again once the host states that head.
  - Forged writes/beacons raise a red warning (2026-12-30), at the host
    and at the hub (also for beacons and state statements there).
- Security review round 1:
  - S25-SEC-1: fixed. A UI session gets one beacon checked per 5 s,
    before the decode, the signature check and the chain lock.
  - S25-SEC-2: fixed. The relay keeps only the newest state statement in
    a slot of its own; statements no longer push write answers out.
  - S25-SEC-3: fixed. The hub sends beacons before writes and leaves one
    of the 4 a second to writes; the relay has a beacon queue of its own
    that goes first.
  - S25-SEC-4: fixed. The hub checks and stores a statement's counter in
    one step under the store lock.
  - S25-SEC-5: fixed. A session sends the versions again for the same
    stated head at most every 30 s.
  - S25-SEC-6: accepted by the owner. The beacon counters of `sockowld`
    stay in memory; after a restart a beacon up to the max beacon age
    old can count again.
  - S25-SEC-7: fixed (the stricter variant). A beacon for a head the
    host does not have only makes it fetch that head; it does not count.
  - S25-SEC-8: fixed. The statement counter is the larger of the stored
    one plus 1 and the clock in ms.
  - S25-SEC-9: fixed. A failed mark write is red until one succeeds; a
    mark ahead of the ledger at its open is red and kept; equal counters
    with another hash are red and hold changes.
  - S25-SEC-10: no change.
- Security review round 2:
  - S25-R2-1: fixed. The hub sends a stored beacon to hosts only while
    its own time passes `Timing::beacon_time`, and sets `beacon_passed`
    only then.
  - S25-R2-2: fixed. The upper bound of max ahead is 120 s
    (`MAX_AHEAD_LIMIT_S`); a test asserts that 4 writes a second for 120
    s plus the 5 minute life stay below `MAX_NONCES`.
  - S25-R2-3: docs. The worst-case beacon staleness (12 minutes by
    default) is stated; the text on `valid_until` now says only the
    host's own is checked, controllers go by their state word.
  - S25-R2-4: fixed. A bad `fleet.toml` keeps the fleet on with the
    defaults and shows a red problem.
  - S25-R2-5: fixed. One statement per host session is checked per 2 s
    before its decode; resends go at most every 5 s for any head.
  - S25-R2-6: fixed. The fleet write problems and the ledger status
    join all present problems.
  - S25-R2-7: docs. The crash window between the entry and the mark is
    described.
- Code review (PR #57):
  - CR-1: fixed. A write or beacon whose signer fails at the host's head
    and that names a head the host does not have makes the host fetch
    that head (the rate-limited early statement), before the nonce
    check; nothing of the beacon is kept (the write: see CR-4).
  - CR-2: fixed. The relay sends the newest state statement before the
    queued items.
  - CR-3: fixed. The hub drops beacons for another head than its own and
    counts a beacon as passed only for the host's stated head. `fleet
    beacon --loop` keeps its fixed head; the help says to restart it
    after the head moves (the simpler option).
  - CR-4: fixed. A write with `SignerAtUnknownHead` is parked like one
    with `UnknownHead` (same bounds), not refused unsigned (that reply
    only reached the relay log, so the write was lost); it is checked in
    full once a new head is in force, and refused with a signed "unknown
    head" when its wait ends (refined by CR-6: only once its signature
    checked). Parking before the signature check is an accepted
    residual risk (see As-built).
  - CR-5: fixed. A parked write checked again while its head is still
    unknown keeps waiting until its time ends; no recheck drops a
    checked parked write without a signed answer (refined by CR-6).
  - CR-6: fixed. Parked writes are known by the hash of all their bytes
    (a forged copy cannot hide the real write) and marked checked or
    not; a write whose signature never checked never gets a host-signed
    answer, it is dropped with a log line only.
  - CR-7: fixed. Unchecked writes have their own room (4 in all) and do
    not count per signer, so forged frames cannot block a controller's
    real writes; the head is asked for also when a write gets no room.
  - CR-4, CR-6 and CR-7 are replaced by the owner decision of
    2026-12-30: the host keeps no unchecked write and the hub sends it
    again. The findings of the review of 72678ba:
  - CR-8: fixed. Two byte forms of one checked write (for example with
    the controller signature removed) could both wait and get signed
    answers that contradict each other: waiting writes are known by
    signer and hash of the signed map again, as before CR-6.
  - CR-9: closed. The order of writes parked again in a recheck
    mattered only with the unchecked path, which is gone.
  - CR-10: closed. The `verified` flag (never reset) is gone with the
    unchecked path.
  - CR-11: closed. The unchecked room without a bound per signer is
    gone with the unchecked path.
  - CR-12: fixed. A checked write that gets no room in the waiting set
    asks for the head again (`want_head` before the bound check).
  - CR-13: fixed. An `if let` match guard (newer than Rust 1.90, the
    workspace MSRV) is rewritten; the 1.90 checks pass.
  - CR-14: fixed. A bad signature counts as a forgery (host) or
    `InvalidSignature` (hub) only for a frame that names the receiver's
    current head; one for an older head gets the usual refusal or is
    dropped as stale.
- Open owner questions (safe defaults in place):
  - A beacon for a head older than the host's does not count. Is that
    right, or should any beacon of an active controller count?
  - Beacon counter of `fleet beacon`: the larger of the stored one plus
    1 and the clock in ms, so several machines of one member work. OK?
  - Head lag is computed at the hub from the statements. A UI-side
    comparison waits for S38.
  - The fetch of a newer head is an early state statement (no new net
    type). OK, or a request type of its own?
  - Waiting writes: 16 in all, 4 per signer, 30 s. OK?
  - The settings file of `sockowld` is `/etc/sockowl/fleet/fleet.toml`
    (in the fleet directory), not `/etc/sockowl/fleet.toml` as named. OK?

### S26 – Drift and baseline

- Goal: local changes on a fleet host are visible, diffable and need a
  controller to accept or revert them.
- Branch: `feature/drift`. Depends on: S24. Size: M.
- Touches: `sockowl/src/ledger.rs`, `sockowl/src/fleet.rs`,
  `sockowl/src/fleet_cli.rs` (`fleet diff`), `sockowl-hub/src/sessions.rs`;
  `sockowl-ebpf/src/main.rs` and `sockowl/src/probe.rs` (the S22 SEC-6
  task).
- Tasks:
  - From S22 review SEC-6 (and round 2 R2-1: before S28 makes `fleet` the
    default; a host without a fleet has the same window): `FLIP_GRACE`
    is a time, not a barrier. A rule scan that read the old `CFG_ACTIVE`
    and is preempted longer than 20 ms can read a half that is being
    written. The eBPF rule scan reads `CFG_GEN` before and after; on a
    change it uses the safe default (deny, or ask in ask mode) and caches
    no verdict. Test with the harness: flips in a loop under traffic, no
    verdict of a torn table. If S26 is late, this task moves to its own
    small step before S28.
  - From S22 review SEC-8: a profile load writes the active-profile
    marker after its commit; a crash between them makes "ledger wins"
    write the new rules into the old profile's file. Make the active
    profile part of the fold, or write the marker inside the commit
    before step 6.
  - Signed baseline (`sockowl/baseline/v1`); an applied controller
    write moves the baseline in the same ledger entry.
  - Drift = `local` or `file` entries after the baseline. Yellow problem
    with count, user and time.
  - `sockowl fleet diff <host>`: every change against the baseline, with
    who, when and how; `auto` changes in grey.
  - Accept on the controller's own machine over the local socket, with
    the controller key, without check 7.
  - Hardening from S24 review round 2 (R2-3), where list files are
    read: `rulefile::read_list_file` follows links in the directories
    above the file (`O_NOFOLLOW` covers only the last part, and the
    directory check is by path after the open). If root sets a local
    list path below a directory that a user can write, that user can
    make `sockowld` read another root-owned file as a list (only valid
    hostnames are used; the snapshot shows the fixed text or a count).
    Fleet paths are not affected (fixed under the root-owned
    `/etc/sockowl/lists/`). Open the parent with
    `O_DIRECTORY|O_NOFOLLOW`, check it with `fstat`, then `openat` the
    file name; or refuse a list path below a directory that is not
    root-owned.
- Tests and acceptance: a `rules.toml` edit, a local ask answer and a
  learned rule show as drift with a diff; `AcceptBaseline` raises the
  counter; a revert signed on the old state gets a conflict.
- Proto and versions: `sockowl/baseline/v1`.
- Risks: none beyond S21.

### S27 – Registration: invite, join, code comparison

- Goal: a new machine joins with a one-time token and a code that the
  controller compares.
- Branch: `feature/registration`. Depends on: S20. Size: L.
- Touches: `sockowl-fleet/src/join.rs`, `sockowl-fleet/src/words.rs`
  (new, 2048-word list); `sockowl/src/fleet_cli.rs` (`invite`, `join`);
  `sockowl/src/fleet.rs` (temporary join guard entry);
  `sockowl-hub/src/sessions.rs`.
- Tasks:
  - `fleet invite <name>`: token `fleet_fp:hub_noise_pub:secret`,
    15 minutes, one use.
  - `fleet join <hub-addr>`: token on stdin only; makes keys; pins the
    fingerprint; `sockowld` adds a temporary `DIR_OUT` guard entry for
    15 minutes.
  - Join request (`sockowl/join/v1`) after message 2, with a token proof
    bound to the handshake hash. The hub accepts an unknown initiator
    key only while an invitation is open, and only for join messages.
  - Commit-then-reveal nonces; code of 6 words (66 bits) from
    H(fleet fingerprint, the new public keys, both nonces). The
    controller computes the code from the keys it signs.
  - With one controller: the controller signs the new member; the hub
    builds the next manifest version.
- Tests and acceptance: a hub that swaps keys gives a different code;
  an expired or used token is refused; the join guard entry is removed
  after the join or after 15 minutes; adding a host takes at most 4
  actions.
- Proto and versions: `sockowl/join/v1`, manifest diff member-added v1.
- Risks: the token secret must never reach argv, logs or the shell
  history.

### S28 – Binding, re-registration, member states, problems

- Goal: changed machines must register again; every member state and
  problem is visible.
- Branch: `feature/rebinding`. Depends on: S27. Size: M.
- Touches: `sockowl-fleet/src/binding.rs` (new), `sockowl/src/fleet.rs`,
  `sockowl-hub/src/sessions.rs`, `sockowl/src/fleet_cli.rs`;
  `sockowl/Cargo.toml` (feature `fleet` on by default).
- Tasks:
  - `file` binding level and fingerprint. A changed binding or keys used
    from elsewhere: re-register or controller confirmation.
  - Suspicion counted only after key confirmation.
  - Member states and colors of the design table; "sleeping" is grey.
  - Problems are shown, never fixed in silence: a problem list in
    `fleet status`.
- Tests and acceptance: a forged message 1 never suspends a member; a
  sleeping laptop raises no alert.
- Proto and versions: problem types v1.
- Risks: the `fleet` feature on by default: check that a machine without
  fleet config starts no relay and opens no port (S19 test again).

### S29 – Proposals, signatures and local approvals

- Goal: manifest changes for more than one controller.
- Branch: `feature/proposals`. Depends on: S28. Size: L.
- Touches: `sockowl-fleet/src/proposal.rs` (new),
  `sockowl-hub/src/store.rs`, `sockowl-hub/src/sessions.rs`,
  `sockowl/src/fleet.rs`, `sockowl/src/fleet_cli.rs` (`approve`).
- Tasks:
  - Proposal `{ctx, fleet, id, expiry, pre, diff}`; Proposal state
    machine (Draft to Applied, Rebased, Expired, Refused).
  - Rebase keeps signatures only while the preconditions hold.
  - Changes that give rights need all active controllers.
  - Local person on every host (`sockowl fleet approve`, uid 0 at a TTY,
    `sockowl/approval/v1`) only for: adding a controller or a forwarder,
    a hub key move, a controller removal with 2 controllers, recovery.
  - Proposal expiry 7 days; a host without answer red after 7 days.
  - Different orders on the same parent are not a fork: apply in
    proposal id order.
- From S18: store open proposals with `HubStore::put_proposal`
  (partition `proposals`, keyed by the proposal id) and give the metric
  `oldest_proposal_s` its value; `UiToHub::Proposal` and `Signature`
  are counted as dropped until then.
- Tests and acceptance: rebase keeps signatures only while the
  preconditions hold; a proposal expires after 7 days; a host without
  answer is red after 7 days; different orders are not a fork.
- Proto and versions: proposal and approval types v1.
- Risks: the UI must refuse to sign a change that conflicts with a
  pending change of the same controller (prepares S32).

### S30 – Liveness, dormancy, member expiry and renewal

- Goal: controllers do not expire but go dormant; other members expire
  and are renewed in a weekly batch.
- Branch: `feature/dormancy`. Depends on: S29. Size: M.
- Touches: `sockowl-fleet/src/alive.rs` (new), `sockowl/src/fleet.rs`,
  `sockowl/src/fleet_cli.rs`, `sockowl-hub/src/sessions.rs`.
- Tasks:
  - Liveness attestation (`sockowl/alive/v1`) at least every 30 days;
    prompt from day 21.
  - Dormant after 30 days: hosts enforce it themselves; signatures,
    writes and votes refused; does not count.
  - Reactivation within 180 days: sync, new keys, binding check, all
    active controllers with a code comparison. After 180 days: a new
    controller.
  - Hosts and users without `control` expire after 90 days; weekly
    renewal batch with one passphrase per controller.
  - Clock problem: fail closed for time rules.
- Tests and acceptance: no attestation for 30 days gives dormant and
  refused signatures (harness clock skew); reactivation needs new keys;
  the weekly routine takes at most 1 action per controller.
- Proto and versions: `sockowl/alive/v1`, manifest diff renewal v1.
- Risks: clock skew tests depend on the S11 test clock.

### S31 – Suspension, removal, objection, frozen removal format

- Goal: controllers and members can be suspended and removed safely,
  also on hosts that cannot read a newer version.
- Branch: `feature/suspension`. Depends on: S30. Size: L.
- Touches: `sockowl-fleet/src/remove.rs`, `sockowl-fleet/src/suspend.rs`
  (new), `sockowl/src/fleet.rs`, `sockowl-hub/src/sessions.rs`.
- Tasks:
  - `drop-controller` (design "Taking the controller role away"): only
    the controller itself signs, plus a local person on every host when
    only one controller could sign afterwards; refused unless another
    controller may sign (Active, not frozen); also refused while its
    machine runs the hub, and while it is the suspender of a running
    suspension; `PENDING_CHANGE` computed again afterwards; all
    conditions are checked again when it applies; `StateWord::demote()`;
    role `view` and no `capture` afterwards; its controller, request and
    data keys go on the removed list; pending proposals that still need
    its signature are dropped; a member expiry date of 90 days, checked
    at once; never sent in `sockowl/remove/v1` (an old host freezes:
    an unknown diff type is handled like an unknown version; test it).
    New manifest diff type `controller-dropped` v1 with a golden file.
    Tests for each rule, including two drops in parallel that would
    leave one controller. The new epoch is in S33. (Added after the S06
    review, PR #18.)
  - Controller state machine: suspension (48 h by the host clock),
    objection (suspends both, only recovery settles it), removal after
    at least 24 h of suspension by all controllers except the target,
    one active suspension per controller, 7-day cool-down per target.
  - A controller can always remove itself; the last controller never.
  - Removing an ordinary member: one controller, undo for 24 h.
  - Frozen format `sockowl/remove/v1` that every build reads.
  - A host that cannot decode a version and has no frozen removal is red
    and freezes.
  - Member `Suspend` does not start from Expired. Decide whether a
    binding incident on an expired member suspends it, or blocks its
    renewal until the incident is cleared (from the S06 review, PR #18).
  - Say which path the removal of a dormant controller takes: directly
    Dormant to Removed, as in the Controller table, or the 24 h
    suspension that the removal text asks for. A dormant controller
    cannot be suspended (from the S06 review, PR #18).
- Tests and acceptance: removing the last controller is refused;
  removing before 24 h of suspension is refused; an objection suspends
  both; a suspension ends after 48 h; the cool-down holds; with 2
  controllers a removal waits for every host; a host that cannot read a
  newer version applies a removal in the frozen format.
- Proto and versions: `sockowl/remove/v1` (frozen forever).
- Risks: the frozen format can never change. Review it with S35 in mind.

### S32 – Forks, equivocation and resolution

- Goal: conflicting fully signed versions freeze members until a
  resolution.
- Branch: `feature/forks`. Depends on: S31. Size: M.
- Touches: `sockowl-fleet/src/fork.rs` (new), `sockowl-fleet/src/chain.rs`,
  `sockowl/src/fleet.rs`.
- Tasks:
  - Detect a fork: two fully signed versions on one parent whose
    preconditions conflict. Freeze with a red problem and both versions
    as proof.
  - While frozen: apply suspensions and removals of non-controllers from
    both branches; suspend instead of removing controller targets (a
    dormant target stays dormant, a no-op); accept only a resolution, a
    recovery, or a veto of a pending recovery.
  - Equivocation proof suspends the signer everywhere.
  - Decide for each of these cases whether it is a no-op, a self-edge or
    a new edge: an equivocation proof against a controller in Objecting,
    and a frozen member's removal of a controller in Invited or Pending.
    The reader must not mark the stream corrupt for them (from the S06
    review, PR #18).
  - Resolution signed by every active controller of the common parent,
    except the excluded ones.
- Tests and acceptance: conflicting versions freeze members; an
  equivocation proof suspends the signer; a frozen member suspends
  controller-removal targets instead of removing them.
- Proto and versions: resolution and equivocation proof types v1.
- Risks: complex. The S35 model check is the main proof.

### S33 – Epoch keys and ledger copies on controllers

- Goal: every controller holds a copy of the ledger that only active
  controllers of the epoch can read.
- Branch: `feature/epoch-keys`. Depends on: S30, S31. Size: M.
- Touches: `sockowl-fleet/src/epoch.rs` (new), `sockowl-hub/src/store.rs`,
  `sockowl/src/fleet_cli.rs` (`fleet sync`).
- Tasks:
  - A new epoch at each change of the set of reading controllers,
    including a `drop-controller` (S31).
  - The hub writes ledger copies encrypted with the epoch key; the epoch
    key is wrapped with HPKE for each active controller's data key.
  - `sockowl fleet sync` fetches and checks the copies (hash chain,
    signatures).
- Tests and acceptance: a removed, dropped or dormant controller cannot
  read ledger copies of a later epoch.
- Proto and versions: epoch key wrap v1, ledger copy v1.
- Risks: the HPKE crate is new; add it to the `cargo audit` list.

### S34 – Recovery and out-of-band delivery

- Goal: a way back when the controllers are lost, and a way to bring
  signed changes over SSH.
- Branch: `feature/recovery`. Depends on: S32. Size: L.
- Touches: `sockowl-fleet/src/recovery.rs` (new), `sockowl/src/fleet.rs`,
  `sockowl/src/fleet_cli.rs` (`recover`, `apply --file`,
  `approve --file`, `leave`), `sockowl-hub/src/store.rs`.
- Tasks:
  - Recovery state machine: Started, Waiting (72 h), Vetoed, Applied.
    Shown red to everyone; every active controller can veto. Hosts that
    do not confirm are left out and join again. Recovery outranks the
    fork rules.
  - A frozen controller can veto (state-word rule, PR #18). But a
    controller that the recovery names, for removal or for
    reactivation, cannot veto that same recovery. This is checked
    against the content of the recovery, not the state word (from the
    S06 review).
  - Yearly test and rotation of the recovery key.
  - `fleet apply --file` and `fleet approve --file` for a local person.
  - `fleet leave` is a local request to `sockowld` (uid 0 only). In
    one step `sockowld` closes every fleet store, zeroes the ledger key
    in memory, removes the guard entries and the relay address filter,
    and moves the whole `/var/lib/sockowl/fleet/` to
    `/var/lib/sockowl/fleet.lost-<time>/`. The CLI then removes the whole
    `/etc/sockowl/fleet/` (host key, relay Noise key, `ledger.cred`,
    fleet config), stops and disables `sockowl-relay`, removes the fleet
    drop-in, runs `systemctl daemon-reload` and restarts `sockowld` with
    kept rules and today's sandbox. `fleet join` refuses to run while
    `/etc/sockowl/fleet/` exists and always makes new keys. If `sockowld` does not run, the CLI does the store
    part itself while it holds the fjall directory lock. The next
    `fleet join` is a new membership with new host keys and empty
    stores. Tests: leave then join after a changed key opens fresh stores
    without a red problem (ledger, projections, state-statement counter,
    seen beacons); leave while `sockowld` runs leaves no open handle on
    `fleet.lost-*`; after leave the unit has no fleet drop-in.
  - Hub move by a manifest change with up to 3 hub addresses.
- Tests and acceptance: a veto stops recovery; without veto it applies
  after 72 h on confirmed hosts; unconfirmed hosts are left out;
  `fleet apply --file` delivers a hub move; a recovery ends within 72 h
  plus the deadline (invariant 6).
- Proto and versions: recovery and veto types under `sockowl/manifest/v1`.
- Risks: the accepted limit of the design (a hostile last controller can
  veto every recovery) stays; `fleet leave` is the way out.

### S35 – Model check and phase 1b acceptance

- Goal: proof that the fleet protocol keeps its invariants, and every
  phase 1b criterion passes.
- Branch: `feature/model-check`. Depends on: S33, S34. Size: M.
- Touches: new `sockowl-fleet/tests/model.rs` (`stateright` as a dev
  dependency); `sockowl-harness/tests/phase1b.rs`.
- Tasks:
  - `stateright` model of suspension, objection, forks, dormancy,
    recovery, offline hosts and a hostile hub that drops or reorders
    messages, checked against invariants 1 to 8.
  - Harness tests for the full 1b acceptance list of the design that are
    not covered yet, with fault injection and clock skew.
  - Fleet metrics complete in `fleet status`.
- Tests and acceptance: the model check finds no counter-example within
  the set bounds; the whole 1b row of the acceptance table passes.
- Proto and versions: none new.
- Risks: state space size. Keep bounds small (2 to 3 controllers, 2
  hosts) and run longer checks nightly.

## Phase 3 – The hub with history

### S36 – Hub history as fjall projections, retention

- Goal: the hub stores events with a retention time, encrypted at rest,
  and builds the history view from them.
- Branch: `feature/hub-history`. Depends on: S35. Size: M.
- Touches: `sockowl-hub/src/history.rs` (new), `sockowl-hub/src/store.rs`,
  `sockowl-fleet/src/store.rs`.
- Tasks:
  - Telemetry streams (connections, DNS answers, listeners, alerts) in
    the S18 event store, next to the ledger copies and the manifest.
    Remote strings as raw bytes. No capture data.
  - Projections as separate fjall partitions: the history view and the
    time steps of the fleet graph. Each names the `seq` per stream it
    includes and can be deleted and built again from the streams.
  - Keys only from the checked stream id and `seq`; values only as CBOR
    envelopes that the strict decoder accepted. Retention (default 30
    days) removes old telemetry keys by range; forever streams are kept.
- Tests and acceptance: history survives a hub restart; no stored value
  is readable without the disk key passphrase; a rebuilt projection
  equals the old one; a write rate of 5 000 events per second in
  batches of 1000 holds (design "Storage benchmark").
- Proto and versions: none on the wire.
- Risks: scans decrypt every value (about 75 % slower than plain).
  Read the history view from projections, not by scanning streams.

### S37 – History reads, backup and restore, hub budget

- Goal: UIs can read history; backups never roll back the manifest.
- Branch: `feature/hub-backup`. Depends on: S36. Size: M.
- Touches: `sockowl-hub/src/history.rs`, `sockowl-hub/src/main.rs`
  (`backup`, `restore`), `sockowl-proto/src/net.rs`.
- Tasks:
  - `UiToHub` read requests for history and diffs.
  - `sockowl-hub backup` and restore; on restore, the manifest head is
    taken from the members if it is newer than the backup.
- From S18: `hub-to-ui` v1 has no message for log events, alerts,
  listeners and usage; the hub counts them and drops them. Add them to
  `hub-to-ui` v2 here (or in S38 if the TUI needs them first).
- Tests and acceptance: backup and restore never roll back the manifest
  head; the hub uses at most 10 % of one core for 50 hosts (harness).
- Proto and versions: `sockowl/net/ui-to-hub` v2, `hub-to-ui` v2.
- Risks: none beyond S36.

## Phase 2 – The UI with many hosts

S38-S42 change the terminal UI only. The desktop UI stays single-host
until a phase 2 desktop plan (`docs/DESKTOP-UI.md`, "Multi-host").

### S38 – UI session to the hub, one state per host

- Goal: the TUI connects to the hub with a Noise session and keeps one
  state per host.
- Branch: `feature/ui-hub-session`. Depends on: S35. Size: M.
- Touches: `sockowl/src/remote.rs`, `sockowl/src/client.rs`,
  `sockowl/src/app.rs`, `sockowl/src/tui.rs`, `sockowl/src/main.rs`;
  `sockowl/Cargo.toml` (`sockowl-transport` for the UI only).
- Tasks:
  - `sockowl --hub <addr>` opens a session with the user Noise key.
  - One `Client` state per host; deltas applied with the S14 delta
    code. `Client::apply` for the local socket does not change.
  - A host that goes away shows `offline since 14:02`, or grey when it
    sleeps.
- Tests and acceptance: in the harness, the UI state for 3 hosts equals
  the hosts' own snapshots.
- Proto and versions: uses `hub-to-ui`.
- Risks: `sockowld` must never link the transport: a build test checks
  that the `sockowld` binary has no `snow` symbol.
- From S24 (review round 1): this step replaces
  `sockowl/src/fleet_send.rs`. The S24 CLI trusts the genesis file of
  the key directory (pinned only by its own fingerprint) and the
  versions given with `--chain`. A user who can change those files can
  make the CLI accept answers of another fleet. The UI session here, and
  the signing UI of S40, must take the head from a verified chain with a
  pin the user set once, not from a file next to the keys.
- From S24 review round 2 (R2-4): the S24 CLI stops with an error when
  an answer names its write but fails `verify_reply`. Only the hub can
  send such an answer now, so this adds no risk. The UI client here
  skips such an answer (and logs it) and goes on waiting for a valid
  one until its time is up.

### S39 – Host column, host filter, ids with a host part

- Goal: merged and single views of many hosts.
- Branch: `feature/ui-multi-host`. Depends on: S38. Size: M.
- Touches: `sockowl/src/app.rs` (`RowId`, graph keys),
  `sockowl/src/ui/tables.rs`, `sockowl/src/ui/mod.rs`,
  `sockowl/src/graph.rs`, `sockowl/src/rulemenu.rs`,
  `sockowl/src/ui/logs.rs`.
- Tasks:
  - Every row id and graph key gets a host part.
  - A `host` column when more than one host is shown; filter by host
    with `H`; total view merges, single view shows one host.
- Tests and acceptance: the UI shows 3 hosts merged and single; a row
  selection stays on the same host after an update.
- Proto and versions: none.
- Risks: the D3 rule of `REVIEW4.md`: only `Client` writes the graph,
  `ui` only reads.

### S40 – Signing in the UI, copy rule to all hosts, remote asks

- Goal: controllers change rules on any host from the TUI.
- Branch: `feature/ui-signing`. Depends on: S39. Size: L.
- Touches: `sockowl/src/app.rs` (new `Modal` for the passphrase),
  `sockowl/src/ui/overlays.rs`, `sockowl/src/client.rs`,
  `sockowl/src/rulemenu.rs`, `sockowl/src/ask.rs`.
- Tasks:
  - Passphrase dialog shows the decoded bytes to be signed (host,
    action, escaped program, address, port, scope), not hub text.
  - Rules on the host of the selected row; narrowing writes with the
    request key, others with the controller key.
  - `copy rule to all hosts`: one passphrase signs the list of write
    hashes; one write per host with its own `base_rev`; per-host result.
  - Remote rules are built from raw typed values, not shown text (M11).
  - Ask prompts from remote hosts, only for controllers, with the host
    name.
  - Compare the shown rules with the state statement hash; mismatch is
    red and blocks signing for that host.
  - Head beacon and liveness attestation prompts move from the CLI into
    the UI.
- Tests and acceptance: `copy rule to all hosts` shows per-host results;
  the M11 test covers the local and the remote path; the UI flags rules
  that do not match the state statement.
- Proto and versions: none new.
- Risks: the dialog is the only place where a person sees what is
  signed. Review it.
- From S24 (review round 1): check the host's answers against the
  manifest at the write's head from the verified chain of S38, not
  against the genesis file of the key directory as the S24 CLI does
  (see S38).

### S41 – Fleet graph

- Goal: a topology tab of your machines.
- Branch: `feature/fleet-graph`. Depends on: S39, S37. Size: M.
- Touches: new `sockowl/src/fleetgraph.rs`; `sockowl/src/graph.rs`,
  `sockowl/src/ui/charts.rs`, `sockowl/src/app.rs`, `sockowl/src/client.rs`.
- Tasks:
  - One node per machine with the color table of "Member states";
    controller marker; edges between your machines with rate; dashed hub
    links; one `+n external` node per machine that expands.
  - Enter on a machine opens its normal views.
  - Time key over the phase 3 history (last hour, last day).
- Tests and acceptance: graph colors match the color table, including
  sleeping and dormant.
- Proto and versions: none.
- Risks: reuse the layout code; no new animation code.

### S42 – `sockowl-notify` on the hub, phase 2 acceptance

- Goal: notifications for the fleet, and the phase 2 acceptance.
- Branch: `feature/notify-hub`. Depends on: S40, S41. Size: S.
- Touches: `sockowl/src/bin/sockowl-notify.rs`, `sockowl/src/notify.rs`;
  `sockowl-harness/tests/phase2.rs`.
- Tasks:
  - The notifier watches the hub with a user member key: drift, asks,
    problems.
  - Escape `<`, `>` and `&`; URLs without a scheme; no actions.
- Tests and acceptance: the phase 2 row of the acceptance table.
- Proto and versions: none new.
- Risks: notification injection; test with markup in a DNS name.

## Phase 3b – Site aggregators

### S43 – `sockowl-aggregator`: admission and channels

- Goal: an aggregator forwards hosts' encrypted sessions without reading
  them.
- Branch: `feature/aggregator`. Depends on: S35. Size: L.
- Touches: new `sockowl-aggregator/Cargo.toml`,
  `sockowl-aggregator/src/main.rs`; `sockowl-transport/src/channel.rs`
  (new); `sockowl-hub/src/sessions.rs`; `sockowl/src/daemon.rs`
  (aggregator uid); `dist/sockowl-aggregator.service`.
- Tasks:
  - Admission: a light IK session host to aggregator; the host key must
    be in the aggregator's host list from the verified head.
  - Inner host-to-hub sessions on channel numbers inside the outer
    aggregator-to-hub session. Each channel tagged with the admitted
    host key.
  - The hub accepts a channel only if the inner key equals the tag and
    the manifest lists that host for this aggregator; one channel per
    host.
  - Sequence numbers and heartbeat per inner session; delay per inner
    session measured.
- Tests and acceptance: an unlisted host is refused by the aggregator;
  a channel whose inner key differs from its tag is refused; a channel
  for a host of another aggregator is refused.
- Proto and versions: channel frame v1, admission message v1.
- Risks: the aggregator sees sizes and LAN addresses (accepted limit).

### S44 – Aggregators in the manifest, guard, problems, graph

- Goal: aggregators as fleet members with their own rules and display.
- Branch: `feature/aggregator-fleet`. Depends on: S43, S41. Size: M.
- Touches: `sockowl-fleet/src/manifest.rs`, `sockowl/src/fleet.rs`,
  `sockowl/src/monitor/ruleset.rs`, `sockowl-hub/src/sessions.rs`,
  `sockowl/src/fleetgraph.rs`.
- Tasks:
  - Role `forwarder`; per aggregator its hosts, per host its aggregator.
    Adding an aggregator or moving a host needs all active controllers
    and a local person on every host.
  - Guard entries: host `DIR_OUT` to its aggregator; aggregator
    `DIR_OUT` to the hubs and inbound port 7466.
  - Problems: one grouped problem `via aggregator-a offline`; red on
    dropped or reordered messages; yellow on delay over the limit.
  - Graph: hosts grouped around their aggregator; Enter folds the group.
- Tests and acceptance: the phase 3b row of the acceptance table, plus
  the grouped problem.
- Proto and versions: manifest member entry v2 if fields are added
  (upcaster from v1).
- Risks: live root check of the aggregator guard entries.

## Phase 4 – Anomaly detection without AI

### S45 – Findings stream, Anomalies tab, signals 1 to 3

- Goal: the first statistical findings with score, reason and rows.
- Branch: `feature/anomaly-base`. Depends on: S37. Size: M.
- Touches: new `sockowl-hub/src/anomaly/mod.rs`,
  `sockowl-hub/src/anomaly/signals.rs`; `sockowl-proto/src/finding.rs`;
  new `sockowl/src/ui/anomalies.rs`; `sockowl/src/fleetgraph.rs`.
- Tasks:
  - `findings` stream, written by the hub; finding = score, one-sentence
    reason, rows.
  - Signals: new destination (with the hub's own `geoip` lookup), new
    listener, volume (median plus a multiple of the MAD).
  - Input: connection log events, not flow samples.
  - Anomalies tab; mark on the graph node; notifier.
- Tests and acceptance: each signal has a test with recorded data and a
  reason text.
- Proto and versions: `sockowl/finding` v1.
- Risks: a host never sends ASN or country; check it in a test.

### S46 – Signals 4 to 9

- Goal: the rest of the statistical signals.
- Branch: `feature/anomaly-signals`. Depends on: S45. Size: M.
- Touches: `sockowl-hub/src/anomaly/signals.rs`.
- Tasks: beaconing, DNS entropy and failures, program change, time of
  day, fleet outlier, trust events.
- Tests and acceptance: each signal has a test with recorded data and a
  reason text.
- Proto and versions: none new.
- Risks: false alarms; measured in S47.

### S47 – `expected` marks and the false-alarm budget

- Goal: controllers can mark findings as expected, and the false-alarm
  budget is measured.
- Branch: `feature/expected-marks`. Depends on: S46. Size: M.
- Touches: `sockowl-hub/src/anomaly/mod.rs`, `sockowl-fleet/src/expected.rs`
  (new), `sockowl/src/ui/anomalies.rs`; `sockowl-harness/tests/phase4.rs`.
- Tasks:
  - `expected` mark (`sockowl/expected/v1`) with the controller key,
    scoped to one program, one signal and a time span, at most 30 days,
    logged; the baseline learns it.
  - Harness with recorded data that measures false alarms per host per
    day after the cold start.
- Tests and acceptance: an `expected` mark works only within its scope
  and ends at its expiry.
- Proto and versions: `sockowl/expected/v1`.
- Risks: the corpus for the budget must exist before S48.

## Phase 4b – A small model for anomalies

### S48 – Features, `sockowl-train`, Isolation Forest

- Goal: an Isolation Forest per host in its own sandboxed unit.
- Branch: `feature/iforest`. Depends on: S47. Size: M.
- Touches: new `sockowl-train/Cargo.toml`, `sockowl-train/src/main.rs`,
  `sockowl-train/src/iforest.rs`; `sockowl-hub/src/anomaly/features.rs`
  (new); `dist/sockowl-train.service`.
- Tasks:
  - Feature vectors per program, host and 5-minute window from log
    events; clamped ranges; NaN and infinity refused and counted; top
    K = 50 programs plus `other`; cap of windows per host per day.
  - Trainer gets a read-only feature snapshot over a unix socket; no
    network; no database access.
  - Isolation Forest in plain Rust; score as a percentile; reason from
    the features that isolate first.
  - Model files with a MAC from a key derived from the hub disk key; no
    import command. Cold start 21 days.
- Tests and acceptance: NaN windows are refused; a model with a wrong
  MAC is not loaded.
- Proto and versions: model file format v1.
- Risks: no ML crate; keep the code small and tested.

### S49 – Poisoning defenses and quality harness

- Goal: the model cannot be moved slowly, and its value is measured.
- Branch: `feature/iforest-quality`. Depends on: S48. Size: M.
- Touches: `sockowl-train/src/main.rs`, `sockowl-hub/src/anomaly/mod.rs`,
  `sockowl-fleet/src/model.rs` (new); `sockowl-harness/tests/phase4b.rs`.
- Tasks:
  - Train only on windows older than 7 days without open findings;
    held-out set and frozen reference model from the first 21 days; a
    large change waits for a controller (`sockowl/model/v1`).
  - Fleet model with robust statistics and equal shares per host.
  - Quality harness: corpus of at least 28 days, 5 hosts, 3 kinds, with
    injected cases.
- Tests and acceptance: at the shared false-alarm budget, phases 4 and
  4b together find at least as many cases as phase 4 alone and at least
  half of the combination cases; a large model change waits for a
  controller. If this fails, phase 4b does not ship.
- Proto and versions: `sockowl/model/v1`.
- Risks: the corpus needs recorded data from real hosts; plan its
  collection early (from S36 on).

## Phase 5 – AI triage

### S50 – `sockowl-triage` unit

- Goal: an optional local model explains and ranks findings.
- Branch: `feature/ai-triage`. Depends on: S47. Size: M.
- Touches: new `sockowl-triage/Cargo.toml`, `sockowl-triage/src/main.rs`;
  `sockowl-hub/src/triage.rs` (new); `dist/sockowl-triage.service`.
- Tasks:
  - Own unit and user, own sandbox; off by default; OpenAI-compatible
    HTTP endpoint, local by default; the config says that data leaves
    the machine if another endpoint is set.
  - Input: one finding with context in marked data fields, with length
    limits. No tools.
  - Output cleaned like remote strings; rate limit; cache per finding.
- Tests and acceptance: model output with escape sequences is shown
  cleaned; the triage unit cannot open the hub database.
- Proto and versions: triage request and answer over the unix socket v1.
- Risks: prompt injection through DNS names and command lines; the
  answer never triggers an action.

### S51 – Triage in the UI, daily summary, questions

- Goal: show the triage next to the statistics.
- Branch: `feature/ai-triage-ui`. Depends on: S50. Size: S.
- Touches: `sockowl/src/ui/anomalies.rs`, `sockowl-hub/src/triage.rs`,
  `sockowl/src/bin/sockowl-notify.rs`.
- Tasks: explanation, severity and next checks per finding; statistical
  score always next to the AI severity, sortable by it; daily summary;
  questions in plain words answered from the hub's data.
- Tests and acceptance: the statistical score is shown next to the AI
  severity.
- Proto and versions: none new.
- Risks: none beyond S50.

## Not in this plan

These are in "Later" of the design and come only when needed:

- A standby aggregator per site, with failover after 10 s.
- MLS (RFC 9420) instead of HPKE per controller.
- TPM support: a `tpm` binding level, sealed keys, `tss-esapi` as a
  cargo feature, the "weak binding" note for `file` members.
- FIDO2 tokens for controller keys (`sk-ssh-ed25519` envelope).
- Cookie and `mac2` under load.
- Replication of the history to other controllers.
- The autoencoder of phase 4b, only if the Isolation Forest fails.
- Verification of manifest data in a separate sandboxed helper of
  `sockowld`.
- Decoding in the hub in a separate child process with a stricter
  sandbox.
- SQLite as a read-only cache built from the fjall streams, only if SQL
  queries over the history are wanted.

## Design points to settle during the steps

All five points are decided (owner, 2026-12-26) and written into the
design ("Decisions so far"):

- S04: decided: `ciborium` with deterministic CBOR rules, BLAKE3 for all
  hashes.
- S06: decided: one bit per liveness state (3 bits); the state word is
  a `u32` with 16 bits used (widened after review round 3).
- S14: decided: length-prefixed CBOR envelopes inside Noise messages, no
  JSON on the network.
- S36: decided: fjall with per-value XChaCha20-Poly1305 from a subkey of the hub disk
  key; no SQL database.
- S21: decided: the host ledger is encrypted with a host ledger key
  sealed by `systemd-creds --name=sockowl-ledger --tpm2-pcrs=` (TPM2 if
  present, else the host secret) and decrypted by `sockowld` itself; no
  passphrase at boot, no network unlock.
