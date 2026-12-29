# Plan: many hosts, encrypted, with anomaly detection

Status: plan only. Nothing here is built yet.

Diagrams (trust, processes, crates, message sequences, data flow, member
states): [MULTIHOST-DIAGRAMS.md](MULTIHOST-DIAGRAMS.md). Review and how
each finding is resolved: [REVIEW-MULTIHOST.md](REVIEW-MULTIHOST.md).

## Glossary

| Term | Meaning |
|---|---|
| fleet | All machines and people that share one manifest chain. |
| member | One entry in the manifest. Kinds: `host`, `user`, `hub`. |
| host | A member that runs `sockowld` and `sockowl-relay` and sends its data. The hub machine and every aggregator are hosts too. |
| user | A member for a person's account that runs the UI. One machine can have a host member and a user member. |
| hub | `sockowl-hub`. It runs only on a controller's machine, accepts all sessions, keeps history and forwards signed writes. There is one hub per fleet. The manifest can list more than one address for it. |
| aggregator, forwarder | A host with role `forwarder` (phase 3b) that also runs `sockowl-aggregator`. It carries the encrypted sessions of the hosts of one site to the hub and cannot read them. |
| controller | A user member with role `control`. It may write rules and it signs manifest changes. Controllers do not expire. |
| active controller | A controller that is neither suspended nor dormant. "All controllers" in this plan always means all active controllers, with the exceptions stated for suspended controllers. |
| controller key | Ed25519 key of a controller in a file encrypted with a passphrase (FIDO2 tokens: see "Later"). It signs manifest changes, liveness attestations and every write that is not narrowing. Each use needs the passphrase (later: a touch). |
| request key | Ed25519 key of a controller that signs every write request and head beacon. It may stay unlocked while the UI runs. Alone it can only send narrowing writes. |
| narrowing write | A write that can only take rights away: add a deny rule for a program or an address, add a host block, add or lower a limit, or answer an ask with deny. It needs only the request key. Every other write needs the controller key too. |
| role | `view`: may read fleet data in a UI session. `control`: may read, write and sign manifest changes. `forwarder`: carries sessions, reads nothing. A host without a role only sends its own data. |
| local person | uid 0 at a TTY that runs `sockowl fleet approve`, `sockowl fleet apply` or `sockowl fleet leave`. Never the relay, never a member of group `sockowl`. |
| manifest | The signed list of members. Each version names its parent, so the versions form a hash chain. The newest accepted version is the head. |
| ledger | The manifest chain plus, for each host, the hash-chained log of its rule changes, signed by the host. |
| revision | Two values of one host: the counter of its non-`auto` ledger entries, and the hash of its current rule set (`rules`, `default`, `limits`). |
| state statement | A host-signed statement of its revision, its manifest head and a counter that never goes down. |
| head beacon | A statement of a running controller UI, signed with its request key: the manifest head it knows, the time and a counter. |
| liveness attestation | A statement `sockowl/alive/v1` that a controller signs with its controller key at least every 30 days. |
| dormant | A controller without a liveness attestation for 30 days. It stays in the manifest, but its signatures, writes and votes are refused and it does not count. |
| suspended | A member whose signatures and writes are refused for a time, after a signed suspension or a trust problem. |
| sleeping | A member that said it goes to sleep, or that a controller marked as expected offline. Shown grey, not red. |
| baseline | The rule set a controller last accepted on a host. |
| drift | Local or file changes on a host since its baseline. |
| epoch | The time between two changes of the set of controllers that may read (a manifest change, or a controller that becomes dormant or active). Each epoch has its own key for the ledger copies on controllers. |
| recovery | The way back when the controllers are lost: a change signed by the offline recovery key that waits 72 hours and that every active controller can veto. |

## Goal

- One UI shows every machine that runs sockowl: their connections, hosts,
  rules and alerts, side by side or merged.
- A topology graph, in the style of today's connection graph, shows your
  machines and the traffic between them.
- A hub keeps history and watches all machines all the time, also while no
  UI is open. It reports anomalies. An AI model can explain and rank them.
  It never changes rules by itself.
- Every byte between machines is encrypted and authenticated. Each member
  has secret keys and public keys. Only registered members can connect.
- Control is explicit. Only controllers named in a signed fleet manifest
  may change rules, and every write is signed by a controller and checked
  by the root daemon on the target host. Changes that give rights need the
  signatures of all active controllers. Adding a controller or a forwarder
  also needs a local person on every host.
- A machine must register before it may connect. A changed machine, or
  credentials used from somewhere else, must register again or be
  confirmed by a controller.

## What exists today

- `sockowld` runs as root and serves JSON lines on
  `/run/sockowl/sockowl.sock` (mode 0660, group `sockowl`).
- `allowed()` in `daemon.rs` accepts uid 0 and members of group `sockowl`.
  It cannot tell two such clients apart.
- The UI sends `Request` lines and gets a `Snapshot` line about once a
  second. `proto::VERSION` must be equal on both sides.
- At most 16 clients (`MAX_CLIENTS`). No network listener. No history: the
  UI sees only what happens while it is open.
- The UI reads the connection log and the usage file from local files
  (`--log`, `--usage`), not through the socket.
- The `GUARD` map in the kernel (`MAX_GUARD = 64`, `GuardKey`) lets
  traffic to and from guarded endpoints pass before host blocks and the
  rule walk. Today it holds the SSH session, the DNS resolvers and the
  guarded local ports (`guard_ports`, default 22, as
  `GuardKey::local_tcp`). The eBPF program looks up an entry first with
  direction 0 (both directions), then with the direction of the packet.
- `RemoveRule(u32)` removes a rule by its id only. The ask answer is
  `Answer { question, dest, scope, answer }` (`proto.rs`).

## Phase 0 – SSH, no new code

This works today and is the fallback for every later phase:

```sh
ssh -N -L /tmp/web1.sock:/run/sockowl/sockowl.sock admin@web1 &
sockowl --socket /tmp/web1.sock
```

The remote user must be in group `sockowl`. SSH gives keys and encryption.
Limits: one UI and one terminal per host, no merged view, and the Log and
Usage tabs show the local machine, not the remote one. Write this in the
README as the supported way until phase 2 ships. It is also the way to
reach one host when the hub is down, and the way to bring a signed change
to a host out of band (see "Out-of-band delivery").

## Topology

```
          controller machine (desk)
   +------------------------------------+
   |  sockowl UI  <-->  sockowl-hub     |  <-- listens on TCP 7466 (Noise)
   +------------------------------------+
         ^             ^          ^            ^
         | Noise       | Noise    | Noise      | Noise (UI session)
     +-------+     +-------+  +-------+   +-------------+
     | relay |     | relay |  | relay |   | UI of a     |
     |sockowld|    |sockowld| |sockowld|  | 2nd control |
     +-------+     +-------+  +-------+   +-------------+
       web1          web2       laptop        laptop2
```

- The hub runs only on a controller's machine. It accepts sessions from
  the hosts and from UIs.
- Each host runs `sockowl-relay`. The relay dials out to the hub. A host
  behind NAT or on a changing address needs no open port.
- The relay does not listen. When the hub is down, use SSH (phase 0).
- The hub machine is a host too: it runs `sockowld` and `sockowl-relay`,
  and its relay connects to the hub at the hub's manifest address. The
  manifest refuses loopback and link-local hub addresses: on every host
  they would name the local machine or a machine on the local link, not
  the hub.
- Every UI, also the one on the hub machine, opens a Noise session to the
  hub with its user member key. The hub checks the role of that member in
  the manifest for every request. A second controller reaches the hub in
  the same way over TCP. Local UIs use the hub's unix socket as transport,
  with the same Noise session on top.
- A fleet with one controller is the default and the simplest case: every
  change needs one passphrase, and no contest rules apply.

## Event model and message versions

All communication is event sourced. State is never sent as "the truth";
it is computed from events. Every message has a type and a version, and
versions only go up.

### Streams and events

- A stream is an ordered list of events with exactly one writer:

  | Stream | Writer | Kept |
  |---|---|---|
  | `manifest` | controllers (the manifest chain) | forever |
  | `ledger/<host>` | the host's `sockowld` (rule changes) | forever |
  | `alive/<controller>` | that controller (liveness attestations) | forever (in the chain) |
  | `telemetry/<host>` | the host's relay (snapshots, deltas, log lines) | retention time |
  | `findings` | the hub (phase 4, 4b) | retention time |
  | `audit/<member>` | each member (connections, write requests) | retention time |

- Every event has an envelope:

  | Field | Meaning |
  |---|---|
  | `type` | the event type, for example `sockowl/ledger/rule-added` |
  | `version` | the version of that type, an integer that only grows |
  | `stream` | the stream id |
  | `seq` | position in the stream, starts at 1, no gaps |
  | `prev` | BLAKE3 hash of the previous event in the stream |
  | `causation` | the id of the command or event that caused it |
  | `issued_at` | the writer's time (information only; order comes from `seq`) |
  | `body` | the content, encoded as deterministic CBOR |
  | `sig` | the writer's signature over the envelope (for signed streams): Ed25519 over the envelope encoded with `sig` null; `body` is then a signed structure, and its `ctx` and `fleet` are checked |

- Commands (write requests, proposals, answers) are not events. A writer
  checks a command and, if it is accepted, appends one or more events. A
  refused command appends nothing and gets an error or a `conflict`.
- State is a fold over the events: the rule set of a host is the fold of
  `ledger/<host>`, the fleet is the fold of `manifest`. A snapshot of
  state is only a cache. It names the `seq` it includes, and it can always
  be built again from the events.
- Readers keep the last `seq` per stream. A gap means "ask for the
  missing events" before anything is applied. A duplicate `(stream, seq)`
  is dropped. So every event is applied exactly once and in order.
- There is no global order across streams. Where an order across streams
  matters (a write needs a fresh manifest), the event names the `seq` of
  the other stream it depends on (for example a write carries the
  manifest head `seq`).
- Hashes and encoding: every hash in the fleet is BLAKE3 (32 bytes):
  event `prev`, rule-set hash, content hashes, the fleet fingerprint, the
  manifest chain and the join code. Every encoded structure (event
  envelope, body, signed structure) is deterministic CBOR made with the
  `ciborium` crate, with these rules from RFC 8949 section 4.2.1:
  definite lengths only, map keys sorted by their encoded bytes, the
  shortest form for every integer and length, no duplicate keys, no
  floats in signed or hashed data. A decoder refuses bytes that break a
  rule, so one value has exactly one encoding.

### Versions only go up

- Each event and command type has its own version number. It starts at 1
  and only grows. A version number is never reused, and the meaning of an
  existing version is never changed.
- A new version may add fields and may change how a field is read. A
  change that is more than that gets a new type, not a new version.
- Stored events are never rewritten. Their signed bytes stay as they
  were. To read an old event, the reader runs an upcaster: a pure
  function from version N to N+1. Upcasters are chained up to the current
  version, in memory only.
- Every build keeps the decoders and upcasters for all versions of the
  types in forever streams (`manifest`, `ledger`, `alive`). Old versions
  of telemetry types may be dropped once the retention time has passed.
- Signatures cover the type and the version, so the version cannot be
  changed without breaking the signature. The context prefixes
  (`sockowl/write/v1` and the others in "Signed structures") are these
  type and version pairs.

### Negotiation and the fleet floor

- In the hello, each side sends, per type, the highest version it can
  read and write. The sender then writes `min(own, peer)` for that type.
  The hello is bound to the Noise handshake hash, so an attacker cannot
  change it to force an old version.
- The manifest has a field `floor`: per type, the lowest version that
  members may still write. The floor only rises. Raising it is a manifest
  change signed by all active controllers. A lower floor is refused, so
  there is no downgrade.
- A member that cannot write the floor version of a type is shown
  "outdated" and becomes read-only for that type until it is updated.

### Unknown versions

- An event in a forever stream with a version the reader does not know:
  the reader stops applying that stream at that `seq`, keeps the event,
  and shows red ("ledger/web2 needs version 3 of rule-added"). It never
  skips the event, because a fold with a gap would be wrong.
- The frozen removal format `sockowl/remove/v1` stays the one exception
  that every build can read, so removals and suspensions reach a member
  that is stuck on a newer version (see "Version skew").
- An unknown version in a telemetry stream: the event is dropped and
  counted, and a yellow problem is shown.

### What this means for D1 and the tests

- The D1 crate holds, per type, one struct per version (`RuleAddedV1`,
  `RuleAddedV2`, ...), the upcasters, and one enum per type for the
  current in-memory form.
- The golden file test (today `sockowl/testdata/wire-requests.jsonl`)
  grows into one golden file per type and version. A golden file is never
  changed after release. The test decodes every golden file, upcasts it to
  the current version and compares the result.
- A test fails when a type changes without a new version (the encoded
  form of the current version must match its golden file).
- Replay test: rebuild a host's rule set from its `ledger` stream and
  compare it with the host's signed rule-set hash.

### Storage

The event streams and everything built from them are stored in fjall, a
pure Rust LSM key-value store. There is no SQL database and no own
log file format.

- One fjall partition (keyspace) per stream kind (`manifest`, `ledger`,
  `alive`, `telemetry`, `findings`, `audit`). The key is the stream id
  followed by `seq` as a big-endian `u64`, so a prefix scan reads one
  stream in order and the next `seq` is the last key plus 1.
- The value is the CBOR event envelope as it was signed and received,
  never encoded again.
- On the hub, every value is encrypted on its own with
  XChaCha20-Poly1305 (`chacha20poly1305` crate, `XChaCha20Poly1305`). A
  random 192-bit nonce is stored in front of the ciphertext. With 96-bit
  random nonces, one key would pass the safe limit of about 2^32 values
  in about 10 days at 5 000 events/s; with 192-bit nonces a collision is
  not a practical risk, so no key rotation is needed for nonce reasons.
  The extra cost is one HChaCha20 per value. The associated data of each
  value is the partition name and the fjall key (stream id and `seq`), so
  a valid ciphertext cannot be moved to another key or another store. The store key is derived from
  the hub disk key (see "Keys and who holds them"), which a passphrase
  protects at start. LUKS under the hub
  state directory is recommended in addition, because keys, sizes and
  fjall's own metadata are not encrypted.
- Writes go in batches. Each batch is one atomic fjall batch with one
  durable commit (`PersistMode::SyncAll`, an `fsync` of the journal). On
  a host, the ledger event is durable before the kernel table flip; this
  is the `fsync` of step 4 of the write transaction.
- Projections are separate fjall partitions built from the streams: the
  history view, the time steps of the fleet graph, the anomaly features
  and the findings index. They are caches: they name the `seq` per stream
  they include, and they can be deleted and built again from the streams.
- Hosts: the `ledger/<host>` stream on each host is a fjall store in a
  root-owned directory, `/var/lib/sockowl/fleet/ledger/` (root 0700), with
  the same keys and the same CBOR envelopes. Each value is signed and also
  encrypted on its own with XChaCha20-Poly1305 (random 192-bit nonce in
  front), with a store key derived from the host ledger key. Every other
  host store in `/var/lib/sockowl/fleet/` that holds rule history or ask
  answers (projections, the counter of state statements, seen beacons) is
  encrypted the same way, each with its own derived store key, and with
  the partition name and the key as associated data.
- Rollback: a person with root write access to a powered-off disk can
  put back an older copy of a whole store; associated data does not stop
  that. Counters that must never go down (the last TAI64N per member on
  the hub, the state-statement counter on a host) are also known to the
  other side: a host that sends a lower counter than the hub has, or a
  hub that accepts an older TAI64N than a member last sent, shows the red
  problem "store rolled back". Full protection (a TPM NV counter) is in
  "Later".
- The host ledger key is 32 random bytes. `sockowld` makes it on a fleet
  host only when `/etc/sockowl/fleet/ledger.cred` does not exist and
  every fleet store in `/var/lib/sockowl/fleet/` is empty, so genesis
  hosts (`fleet init`) and joined hosts (`fleet join`) get it the same
  way. If the credential exists but cannot be opened, or any store has
  data, it never makes a new key and never writes over the credential:
  that case is the red problem below, never a silent new start.
- A host starts without a person, so the key uses no passphrase. It is
  sealed with
  `systemd-creds encrypt --name=sockowl-ledger --with-key=<source> --tpm2-pcrs= --tpm2-public-key= --tpm2-public-key-pcrs=`
  into `/etc/sockowl/fleet/ledger.cred` (root 0600). `--name` is fixed, so
  the name inside the credential always matches when it is opened.
  `--tpm2-pcrs=` (empty) binds the credential to the TPM itself and to no
  PCR, so a firmware, Secure Boot `db`/`dbx` or boot loader update does
  not lock the key. `--tpm2-public-key=` and `--tpm2-public-key-pcrs=`
  (both empty) are also given, because `systemd-creds` otherwise adds a
  signed PCR 11 policy when `/etc/systemd/tpm2-pcr-public-key.pem`
  exists (hosts that boot signed UKIs). A live test on each supported
  systemd version checks that the credential has no PCR policy.
- The source is chosen explicitly, never `auto`. `sockowld` checks for a
  TPM2 itself, without a systemd verb that differs between versions:
  `/sys/class/tpm/tpm0/tpm_version_major` is `2` and `/dev/tpmrm0`
  exists. Then it uses `host+tpm2`: the credential needs both the TPM and
  the host secret `/var/lib/systemd/credential.secret`. Without a TPM2 it
  uses `host`: only the host secret (root 0600). If a TPM2 is found but
  sealing with it fails, the key is not made and the fleet part shows a
  red problem; there is no fallback to `host`. The UI shows which source
  a host uses.
- The `sockowld` sandbox allows this on fleet hosts. The fleet drop-in
  `/etc/systemd/system/sockowld.service.d/fleet.conf` sets
  `PrivateDevices=no`, `DevicePolicy=closed` and
  `DeviceAllow=/dev/tpmrm0 rw`, so only the TPM resource manager is
  reachable, `Wants=tpm2.target` and `After=tpm2.target`, so the TPM
  device exists before `sockowld` starts (still before
  `network-pre.target`), `SupplementaryGroups=` with the group of
  `/dev/tpmrm0` when it is not `root` (for example `tss` on distributions
  that give the node `tss:tss 0660`; `sockowld` has no
  `CAP_DAC_OVERRIDE`), and `ExecStartPre=-+/usr/bin/systemd-creds setup`, which
  makes the host secret outside the sandbox if it does not exist yet.
  The `-` lets `sockowld` start even when this step fails; the missing
  key is then a red problem, not a host without a firewall.
- Order at `fleet init` and `fleet join` (CLI, as root): write the
  drop-in, `systemctl daemon-reload`, restart `sockowld` with kept rules,
  and only then ask `sockowld` to open the fleet stores.
- Restart with kept rules: a plain `systemctl restart` sends SIGTERM,
  and a clean stop removes the pins and the rules. So the CLI never does
  that. It sends the local request `RestartKeepRules` (uid 0 only).
  `sockowld` then exits as after a crash: the pins and the rules stay,
  and it exits with code 75, so `Restart=on-failure` starts it again
  after `RestartSec`. The new process starts without a gap, as after a
  crash (see "Rules survive a daemon crash" in the README). Open
  questions of ask mode are lost and asked again; nothing passes that
  the rules do not allow. So the first key is always
  made inside the fleet sandbox and sees the TPM. A machine without a
  fleet has no drop-in and keeps today's sandbox.
- `sockowld` opens the key itself at start with
  `systemd-creds decrypt --name=sockowl-ledger /etc/sockowl/fleet/ledger.cred -`
  and reads it from the pipe into locked memory (`mlock`, zeroed on
  drop). A failed decrypt is tried again 5 times within 30 s before the
  red problem shows, in case the TPM answers late at boot. The unit does
  not use `LoadCredentialEncrypted=`, because
  systemd would then refuse to start the whole unit when the credential
  cannot be opened, and the host would lose its firewall UI, ask mode and
  the red problem. A failed decrypt only makes the fleet part degraded.
  A host with systemd older than 252 refuses to join a fleet: 252 is
  the first version with the `--tpm2-public-key` options used above.
- What this protects: other local users, a copied data directory, a
  backup or image without the host secret, and, with a TPM2, a stolen
  disk. What it does not protect: root on the running host (`sockowld`
  holds the key in memory), and a stolen disk of a host without TPM2 and
  without LUKS, because the host secret is on the same disk. LUKS is
  recommended on hosts without TPM2.
- Not covered by this key: the connection log in `/var/log/sockowl/`,
  `usage.json` and `devices.json` in `/var/lib/sockowl/`, and the local
  socket, which shows the current rules and connections to members of
  group `sockowl`. They show the host's network activity as today. On
  fleet hosts `sockowld` writes the connection log, `usage.json`,
  `devices.json`, `host-addrs.json` and `countries.json` with mode 0600,
  so only root reads them; the UI gets logs and usage over the socket
  since step S07. The GeoIP files stay readable, they hold only public
  data. The socket stays for group `sockowl` by design.
- The kernel tables, `rules.toml` and the rule profiles hold only the
  current rules, never the history. On a fleet host, `rules.toml`, every
  profile file and the active-profile file next to it are written with
  mode 0600 (today 0644), so other users cannot read the current rules
  either.
- A lost or unusable ledger key is a red problem "ledger cannot be
  opened". Causes: the TPM was cleared or replaced, the host secret was
  lost, the credential file is damaged, or systemd was downgraded to a
  version that cannot read a credential made by a newer one (for example
  a newer TPM binding). `sockowld` keeps running as a local firewall: it
  keeps its last kernel table and `rules.toml`, ask mode and the UI work,
  and it refuses fleet writes. The way out is to rejoin. `fleet leave`
  asks `sockowld` to close every fleet store and drop the key, then moves
  the whole fleet state directory `/var/lib/sockowl/fleet/` (ledger,
  projections, state-statement counter, seen beacons, all keyed from
  the ledger key) to `/var/lib/sockowl/fleet.lost-<time>/`, removes
  the whole `/etc/sockowl/fleet/` (host key, relay Noise key,
  `ledger.cred`, fleet config), stops and disables `sockowl-relay`,
  removes the fleet drop-in, runs `systemctl daemon-reload` and restarts
  `sockowld` with kept rules and today's sandbox. `fleet join` refuses
  to run while `/etc/sockowl/fleet/` exists and always makes new keys, so
  the next join is a new membership with a new host key: old state
  statements of the old membership cannot be replayed. It starts with
  empty stores and a new ledger key. The old history stays in the
  controllers' encrypted copies. A `fleet.lost-*` directory can be
  deleted by hand; it cannot be read without the old key.
- Before a value is used, the key format (stream id, 8-byte `seq`) and
  the CBOR envelope are checked with the strict decoder. A value whose
  tag does not verify is a red problem for that stream.

### Storage benchmark

Measured on 2026-12-26 to check that the per-value encryption is not too
slow. Ryzen 7 5800X, btrfs on LUKS, fjall 3.1.13, chacha20poly1305
0.11.0, 200 000 events of 300 bytes, median of 3 runs. The benchmark
code was a throwaway program and is not in the repository.

| Setup | Writes per second | p99 commit |
|---|---|---|
| fjall, plain, batch 1000 | 97 000 | 19 ms |
| fjall, encrypted, batch 100, `SyncAll` | 28 000 | 10 ms |
| fjall, encrypted, batch 1000, `SyncAll` | 94 000 | 22 ms |
| SQLite WAL, `synchronous=FULL`, batch 1000 (for comparison) | 36 000 | 179 ms |

- Encrypted reads: a scan reads about 500 000 events per second, a point
  get about 165 000 per second.
- Cost of the encryption: 2 to 3 % on writes with batch 1000, 22 to 32 %
  with batch 100, and about 75 % fewer events per second on scans,
  because every value is decrypted.
- The target load is under 5 000 events per second for the whole fleet,
  so there is at least 5 times headroom. The hub writes in batches of up
  to 1000 events.
- The benchmark used ChaCha20-Poly1305 with 96-bit nonces. The store now
  uses XChaCha20-Poly1305 (see "Storage"), which adds one HChaCha20 block
  per value, small next to the cost of `SyncAll`.
- S18 measured the store as built (`sockowl-fleet/src/store.rs`,
  XChaCha20-Poly1305, keys of 40 bytes, deterministic CBOR checked on
  every write and read) on 2026-12-29, same machine and file system,
  200 000 events of about 300 bytes, median of 3 runs. The test is in
  the repository: `cargo test --release -p sockowl-fleet
  store::tests::benchmark -- --ignored --nocapture`, with `TMPDIR` on the
  disk to measure (not on tmpfs).

| Setup (S18, XChaCha20-Poly1305) | Writes per second | p99 commit | Scan per second |
|---|---|---|---|
| batch 100, `SyncAll` | 37 089 | 6.7 ms | 437 364 |
| batch 1000, `SyncAll` | 106 240 | 107 ms | 450 143 |

- The p99 commit of batch 1000 is higher than in the first run (107 ms
  instead of 22 ms); the writes per second are not lower. The hub of
  phase 1 writes small batches (timestamps, addresses); S36 checks the
  commit time again with telemetry batches.

## State machines, transactions and invariants

Every stateful thing in the fleet is a small state machine with an
explicit transition table. Nothing changes state outside its one
transition function. An illegal transition is refused, never repaired.

### Encoding

- Inside Rust, states are types (typestate): for example
  `Controller<Active>` has `sign()`, `Controller<Dormant>` does not, so a
  wrong call does not compile.
- At the boundaries (wire, storage, eBPF maps) a state is one bit in a
  `u32` state word, and the allowed transitions are a table of bit masks:
  `allowed = NEXT[from.index()] & to.bit() != 0`. One table lookup and
  one AND, no loops, so it also fits the eBPF verifier.
- Independent dimensions are separate bit fields of one word, one bit
  per state, so liveness has 3 bits for its 3 states:

  | Bits | Field | Bit per state |
  |---|---|---|
  | 0 to 8 | membership (Member and Controller machines) | 0 `INVITED`, 1 `PENDING`, 2 `ACTIVE`, 3 `EXPIRING`, 4 `EXPIRED`, 5 `SUSPENDED`, 6 `REMOVED`, 7 `OBJECTING`, 8 `DORMANT` |
  | 9 to 11 | liveness | 9 `ONLINE`, 10 `OFFLINE`, 11 `SLEEPING` |
  | 12 to 15 | flags | 12 `DRIFT`, 13 `PENDING_CHANGE`, 14 `FROZEN` (fork), 15 `RECOVERY_PENDING` |
  | 16 | role | 16 `CONTROLLER`: set for a controller, clear for any other member |
  | 17 to 31 | reserved | must be 0 |

  17 bits are used. All states and flags that the UI shows (see "Status
  and problems") have a bit; with them a `u16` would have no room left,
  so the word is a `u32` with 15 reserved bits. Exactly one membership
  bit is set, except in a removed word: it holds `REMOVED` and keeps the
  bit of its state before the removal (`REMOVED_FROM`, at most one
  bit), so that a restore returns there and cannot skip an approval or
  a suspension. The rule masks below apply only to a word without
  `REMOVED`. Exactly one liveness bit is set; a reserved bit set is a
  forbidden combination. The role bit picks the machine: a word with
  `CONTROLLER` takes only Controller events, a word without it only
  Member events. A controller word with `EXPIRING` or `EXPIRED`, or a
  member word with `OBJECTING` or `DORMANT`, is forbidden, because its
  table never reaches those states. Rules are masks, with three sign
  rules:
  - Writes and manifest changes: `state & SIGN_STATES != 0`
    (`SIGN_STATES = ACTIVE | EXPIRING`) and `state & NO_SIGN_FLAGS == 0`
    (`NO_SIGN_FLAGS = FROZEN`). `RECOVERY_PENDING` does not stop
    signing.
  - What a suspended controller may still sign (its objection, its own
    removal, and the removal of another controller): a controller word
    with `state & OBJECT_OR_REMOVE_STATES != 0`
    (`OBJECT_OR_REMOVE_STATES = ACTIVE | SUSPENDED`) and
    `state & NO_SIGN_FLAGS == 0`.
  - Vetoes of a recovery: a controller word with
    `state & VETO_STATES != 0` (`VETO_STATES = ACTIVE`). `FROZEN` does
    not stop a veto: recovery outranks the fork rules, and a veto only
    stops a change. Otherwise whoever holds the recovery key could
    freeze every controller with a fork, so that nobody can veto.
- After every transition, a mask of forbidden combinations is checked
  (for example `REMOVED` together with `DRIFT` or `PENDING_CHANGE`). A
  hit refuses the transition. A move to `REMOVED` clears `DRIFT` and
  `PENDING_CHANGE` first, so removal is never blocked. `FROZEN`,
  `RECOVERY_PENDING`, the liveness bit and the old membership bit stay,
  so a removal does not hide a fork or a recovery, and a restored member
  is still frozen.
- A writer refuses an illegal transition, so no event is written. A
  reader that finds an illegal transition in a stream treats the stream
  as corrupt: red problem, the stream stops at that event.

### The machines

| Machine | States | Transitions (from: to) |
|---|---|---|
| Member | Invited, Pending, Active, Expiring, Expired, Suspended, Removed | Invited: Pending, Removed. Pending: Active, Removed. Active: Expiring, Expired (date passed), Suspended, Removed. Expiring: Active (renewal), Expired, Suspended, Removed. Expired: Active (renewal by all active controllers), Removed. Suspended: Active, Pending (registers again with new keys), Removed. Removed: Active, Expiring, Expired or Suspended (restore within 24 h, by all active controllers, to the state before the removal; a member removed while Invited or Pending joins again). Controllers never take Expiring, Expired or the restore |
| Controller (on top of Member) | Active, Suspended, Objecting, Dormant | Active: Suspended, Dormant, Objecting (as the suspender, when its target objects), Removed (by its own removal or by recovery), Member Active (by its own `drop-controller`). Suspended: Active (after 48 h, or by recovery), Suspended (a further suspension, an equivocation proof, or a frozen member instead of a removal; it stays suspended), Objecting (by its objection), Pending (registers again with new keys), Removed (by others between 24 h and 48 h, by its own removal, or by recovery). Objecting: Active or Removed only by recovery; no end by time. Dormant: Active (reactivation within 180 days, or by recovery), Pending (after 180 days, as a new controller), Removed (also by recovery). Removed: none. For a controller, these transitions replace the Member transitions from Active, Suspended and Removed |
| Liveness | Online, Offline, Sleeping | any to any; never changes membership |
| Proposal | Draft, Signed, Collecting, Ready, Applied, Rebased, Expired, Refused | Draft: Signed. Signed: Collecting. Collecting: Ready, Rebased, Expired, Refused. Rebased: Collecting, Refused. Ready: Applied, Refused. Applied, Expired, Refused: none |
| Recovery | Started, Waiting, Vetoed, Applied | Started: Waiting. Waiting: Vetoed, Applied (after 72 h). Vetoed, Applied: none |
| Write transaction | see below | see below |

A restore returns a member to its state before the removal
(`RESTORABLE = ACTIVE | EXPIRING | EXPIRED | SUSPENDED`), which the
removed state word keeps (see "Encoding"). Nothing else leaves Removed
but a restore or a recovery.
Expiry is a date, not a state. After a Resume or a restore, the caller
checks the expiry date again at once and moves the member to Expiring
or Expired if the date says so; that is why Active can go straight to
Expired. Right after a restore the caller also computes `DRIFT` and
`PENDING_CHANGE` again, because the removal cleared them. The role changes only in Active, and only by a
manifest change: `add-controller` gives a member in Active the
controller role, and taking the role away again turns a controller in
Active back into a member with `drop-controller`, which only the
controller itself can do (see "Taking the controller role away"). Flags
and liveness stay.

### Transactions: small and local

There are no transactions across machines and no locks across the
network. Each transaction runs on the single writer of one stream
(`sockowld` for `ledger/<host>`), and the only atomic step is short.

Write transaction on a host:

| Step | State | What happens | Can fail? |
|---|---|---|---|
| 1 | Received | the command arrives from the relay | – |
| 2 | Verified | signatures, role, allowlist class, content hash, head freshness, nonce, expiry | yes: Refused, nothing changed |
| 3 | Prepared | the new rule table is built and checked in memory only (size, matches, encoding) | yes: Refused, nothing changed |
| 4 | Committed | lock; compare `base_rev`; append the event and `fsync` | yes: Conflict, unlock, nothing changed |
| 5 | Applied | still under the lock: wait until the flip grace time since the last flip has passed, write the committed table into the inactive half of the kernel rule map, flip `CFG_ACTIVE` (one word); unlock | yes, rarely (a map write error): Stuck |
| 6 | Saved | after unlock, under a separate small file lock: `rules.toml` is written from the fold (temp file, `fsync`, rename), with a first line `# sockowl revision <n> <hash>`; a save whose revision is lower than the one already in the file is skipped | no: a crash before it is repaired at start |
| 7 | Acked | answer `applied` with the new revision | no |

- The transaction window is steps 4 and 5: one compare, one append, one
  `fsync`, one write of at most 256 rules into the inactive half, one
  flip. Signature checks and table building happen before it, outside
  the lock. The kernel half is written only inside the lock, so two
  writes (or a write and a local or `auto` change) can never fill the
  same inactive half one after the other: every rule change on the
  host, from the fleet, the local UI, learn mode or a timer, goes through
  this one lock. The kernel already has this double buffer: the daemon
  writes the inactive half and flips `CFG_ACTIVE`, so a packet never sees
  a half written table.
- Stuck: if a kernel map write fails after the commit, the live half
  stays as it was (the flip happens only after a complete write).
  `sockowld` keeps the lock, tries again from the fold every 10 s, shows
  the red problem "kernel table differs from the ledger", refuses new
  writes, and answers the write with `committed, not applied`. When a
  retry succeeds, it flips, unlocks and sends `applied`. Invariant 5
  holds except while this red problem is shown.
- Order: the event is durable before the flip. A crash after step 4 and
  before step 5 is repaired by replay at start: the ledger is the truth,
  the kernel table is rebuilt from it. There is no state where the kernel
  has a rule that the ledger does not.
- If `base_rev` changed between step 2 and step 4, step 4 refuses with
  `conflict`, and the prepared table in memory is thrown away.
- Manifest changes are one append to `manifest` after the proposal is
  Ready. Collecting signatures is not a transaction and holds no lock.
- `copy rule to all hosts` is N independent transactions, one per host.
  There is no two-phase commit. The UI shows each result.

### Invariants

Checked after every transition in the code, and as properties in the
model check:

1. At least one active controller exists, or recovery is running, or no
   controller can act (all are objecting or dormant): then the fleet is
   red with "only recovery can continue", and every change except
   recovery is refused.
2. A member never applies two manifest versions with the same parent.
3. A removed or dormant key never signs an accepted event. The keys
   that `drop-controller` removes count as removed.
4. Every event in a forever stream has `seq = previous + 1` and the
   correct `prev` hash.
5. The live kernel rule table equals the fold of the host's ledger, except
   while the host shows the red problem Stuck (see "Transactions").
6. A recovery ends: applied or vetoed, within 72 h plus the deadline.
7. A write is applied at most once (nonce, `seq`).
8. No lock is held across a network call or a person's confirmation.

### Proof

- Exhaustive test per machine: all states times all events through the
  table; each result is an allowed state or `Refused`, and the forbidden
  mask never matches.
- Model check of the fleet protocol (suspension, objection, forks,
  dormancy, recovery, offline hosts, a hostile hub that drops or reorders
  messages) with the `stateright` crate, against the invariants above.
  This is part of the phase 1b acceptance.
- Crash test: kill `sockowld` at each step of the write transaction; after
  restart, invariant 5 holds.

## Phase 1 – Keys, transport, relay and a minimal hub

### Process layout

The root daemon must not touch the network. `sockowl-relay` does that:

```
hub --Noise over TCP--> sockowl-relay --unix socket--> sockowld (root)
```

- `sockowl-relay` runs as its own user `sockowl-relay`. It is in no
  group: `sockowld` gives its uid (a local system user) an ACL entry on
  its socket (S19), so it cannot read the files of group `sockowl`. It has a strict systemd sandbox
  (`ProtectSystem=strict`, no capabilities, `IPAddressAllow` set to the
  hub or aggregator addresses from the manifest).
- The relay unit ships with `IPAddressDeny=any`. `sockowld` sets the
  allowed addresses itself from the verified manifest head, as a runtime
  property over the systemd D-Bus API (the same as
  `systemctl set-property --runtime sockowl-relay.service IPAddressAllow=...`).
  It writes no file, so the `ProtectSystem=strict` sandbox of `sockowld`
  stays as it is, and no `daemon-reload` or relay restart is needed:
  systemd changes the cgroup filter of the running relay at once. The
  relay unit has `After=sockowld.service`; `sockowld` sets the property
  at each start and at each change of the hub or aggregator addresses.
  Runtime properties end at reboot, so a stale address never survives.
- `sockowld` identifies the relay by the peer uid of the socket
  (`SO_PEERCRED`). `allowed()` checks this uid first, before the group
  check, because the relay is also in group `sockowl`. From that uid it
  accepts only read requests, delivery of manifest data, and write
  requests that carry a valid signature (see "Signed writes"). The relay
  can never approve a manifest change and can never use the host key.
- There is no spool directory. The relay passes received manifest
  versions, proposals, beacons and attestations to `sockowld` as bytes in
  a request on the socket. `sockowld` verifies the chain and all
  signatures itself, and only then stores a version and builds the fleet
  guard entries from it. Root never reads a file that the relay owns.
- The relay reads what it needs from the verified head (hub addresses and
  key, its aggregator) with a read request to `sockowld`, which answers
  with the verified head. It cannot read `/var/lib/sockowl/fleet/`.
- A bug in the network code therefore gives an attacker the rights of the
  relay: read the host's data and pass on writes that a controller signed.
- Before the handshake has proved the peer's key, the relay parses only
  handshake bytes.
- The relay is off by default. It starts only after the host has joined a
  fleet (see registration below).
- On an aggregator (phase 3b), `sockowl-aggregator` runs as its own user
  `sockowl-aggregator` with the same sandbox and its own Noise key. It
  gets its host list from `sockowld` with the same read request, under its
  own peer uid check. It never gets the host key.

### Keys and who holds them

Every key has one purpose. A key that signs one kind of structure never
signs another kind (see "Signed structures"). A root key that serves more
than one use (the hub disk key, the host ledger key) is never used
directly: each use gets its own subkey, derived with BLAKE3 `derive_key`
and a fixed context string, for example `sockowl hub store v1`,
`sockowl hub model-mac v1`, `sockowl host ledger v1`,
`sockowl host projections v1`.

| Key | Purpose | Owner uid | Process | Path |
|---|---|---|---|---|
| host Noise key (X25519) | transport host to hub | root file, given to `sockowl-relay` | `sockowl-relay` | `/etc/sockowl/fleet/relay-noise.key` (root 0600), passed with systemd `LoadCredential=` |
| host key (Ed25519) | ledger entries, signed acks, state statements, join request, local approvals | root | `sockowld`, `sockowl fleet approve` | `/etc/sockowl/fleet/host.key` (root 0600) |
| host ledger key (32 bytes) | root of the subkeys that encrypt the host's ledger and its other fleet stores at rest | root | `sockowld` | `/etc/sockowl/fleet/ledger.cred`, sealed with `systemd-creds --name=sockowl-ledger --tpm2-pcrs=` (TPM2 plus host secret if a TPM2 exists, else host secret); `sockowld` decrypts it itself at start |
| aggregator Noise key (X25519) | admission sessions and the outer session to the hub (phase 3b) | root file, given to `sockowl-aggregator` | `sockowl-aggregator` | `/etc/sockowl/fleet/agg-noise.key`, `LoadCredential=` |
| hub Noise key (X25519) | transport on the hub side | root file, given to `sockowl-hub` | `sockowl-hub` | `/etc/sockowl/fleet/hub-noise.key`, `LoadCredential=` |
| hub disk key | root of two derived subkeys: one encrypts the values of the hub's fjall store at rest, one is the MAC key for model files | root file, given to `sockowl-hub` | `sockowl-hub` | `/etc/sockowl/fleet/hub-disk.key`, encrypted with a passphrase (Argon2id) that a person enters when the hub starts; or a plain file on a LUKS volume |
| user Noise key (X25519) | UI session to the hub | the person | UI, `sockowl-notify` | `~/.config/sockowl/fleet/noise.key` (0600) |
| request key (Ed25519) | signs write requests and head beacons | the controller person | UI | `~/.config/sockowl/fleet/request.key` (0600); may stay unlocked while the UI runs |
| controller key (Ed25519) | manifest changes, every write that is not narrowing, liveness attestations, fork resolution, vetoes | the controller person | UI, `sockowl fleet` | `~/.config/sockowl/fleet/controller.key`, encrypted with a passphrase (Argon2id) |
| data key (X25519, HPKE) | opens the epoch keys of the ledger copies | the controller person | UI, `sockowl fleet sync` | `~/.config/sockowl/fleet/data.key`, passphrase (Argon2id). Never the Noise key |
| epoch key | encrypts ledger copies on controllers | – | hub writes, controllers read | stored only wrapped with HPKE for each active controller's data key |
| recovery key (Ed25519) | recovery only (see "Recovery") | offline | `sockowl fleet recover` | printed or exported once at `fleet init`; Argon2id passphrase if stored in a file |

- `/var/lib/sockowl/fleet/` belongs to root (0700). It holds the
  accepted manifest chain, the host's ledger, the beacons and attestations
  it has seen, and the counter of its state statements.
- Key files: `sockowld`, the relay, the aggregator and the hub check modes
  at start and refuse a secret key that others can read.
- With the disk key passphrase, the hub does not start unattended. With
  LUKS it does, and the disk is protected only while the machine is off.
- The host ledger key uses a TPM2 through `systemd-creds` when the machine
  has one, and works without one. Other TPM sealing of keys is in
  "Later". Until then, all other secret keys are files as listed here.

### Crypto

- Transport: Noise `Noise_IK_25519_ChaChaPoly_BLAKE2s` with the `snow`
  crate. This is the WireGuard design idea: static X25519 keys, no
  certificates, mutual authentication, a fresh session key per connection
  (forward secrecy), and replay protection inside a session.
- Signatures: Ed25519 (`ed25519-dalek`). Signing keys are separate from
  Noise keys.
- Encryption of stored copies: HPKE (RFC 9180) with X25519 data keys.
- The other option for the transport is mTLS with `rustls` and pinned
  certificates. It adds certificate parsing and expiry, and gives nothing
  extra here. Choose Noise.

Why ChaCha20-Poly1305: it is fast in software, also on ARM boards without
AES hardware. Each message costs 16 bytes of tag plus a 2-byte length. The
handshake is one round trip per connection. `AESGCM` is slightly faster on
x86 with AES-NI, but ChaCha is the safer default for mixed hardware.

Not chosen:

- A shared key with libsodium `secretbox`: one stolen key reads all past
  and future traffic, and there is no peer identity.
- WireGuard as the only protection: it is a good extra layer, but trust
  then depends on the WireGuard config and not on the fleet manifest.

### Signed structures

- Every signed structure is a deterministic CBOR map (RFC 8949, core
  deterministic encoding). It always contains the keys `ctx` (the
  context string) and `fleet` (the fleet fingerprint); like every key
  they are in canonical order. A reader checks both against the expected
  context and its pinned fleet before it accepts the structure. The
  signature is Ed25519 over the exact map bytes. The signed bytes are
  stored as they are and never encoded again.
- The exact maps are fixed in golden files. The two most important:
  - write: `{ctx, fleet, host, base_rev, head, issued_at, nonce, expiry,
    request}`. `host` is the target host id, `head` the signer's manifest
    head, `base_rev` the revision counter (absent for writes that change
    no rules: capture, port check, scans, wake).
  - manifest change: `{ctx, fleet, id, expiry, pre, diff}`. `id` is the
    proposal id, `pre` the preconditions (the hashes of the member entries
    that the diff reads or changes), `diff` the change. The parent is not
    signed, so a proposal can be rebased (see "Signatures and
    confirmations").
- Path fields (program paths in rules, asks and answers) are shown with
  every non-ASCII byte and every control character escaped (`\u{…}`) in
  every signing prompt and in `fleet approve`. A Cyrillic `і` in
  `/usr/b\u{456}n/curl` is then visible.

| Context | Signed by | Content |
|---|---|---|
| `sockowl/genesis/v1` | the first controller (controller key) | the genesis manifest (first version); its `fleet` is all zeros, and no other context accepts a zero fleet |
| `sockowl/manifest/v1` | controllers (or recovery key) | a manifest change: diff, suspension, objection, veto, resolution |
| `sockowl/remove/v1` | controllers | a removal in the frozen minimal format (see "Version skew") |
| `sockowl/alive/v1` | controller key | liveness attestation: member id, manifest head, time, counter |
| `sockowl/approval/v1` | host key, by a local person | approval or rejection of a change |
| `sockowl/join/v1` | new host or user key | join request: public keys, binding, handshake hash |
| `sockowl/ledger/v1` | host key | one ledger entry |
| `sockowl/conflict/v1` | host key | a conflict answer with the current rule set |
| `sockowl/baseline/v1` | host key | the baseline after `AcceptBaseline` or an applied write |
| `sockowl/state/v1` | host key | state statement: host id, revision (counter, rule-set hash), manifest head, time, statement counter |
| `sockowl/write/v1` | request key (plus controller key unless narrowing) | one write request |
| `sockowl/beacon/v1` | request key | head beacon: member id, manifest head, time, counter |
| `sockowl/ack/v1` | host key | an ack with revision and manifest head |
| `sockowl/expected/v1` | controller key | an `expected` mark for a finding (phase 4 and 4b) |
| `sockowl/model/v1` | controller key | acceptance of a new model or reference model (phase 4b) |

- Every signed structure is an event or command type with its own
  version, as in "Event model and message versions". A decoder handles an
  unknown version as described there; the frozen removal format is the
  one exception every build reads (see "Version skew").

### Handshake hardening

The hub port is open to everyone (see "Fleet guard entries"), so the hub
must be cheap to talk to before a peer is known:

- `mac1` as in WireGuard: every IK message 1 carries `mac1`, keyed with
  the hub's public key, and the hub checks it before any DH. Under load,
  the hub limits handshakes per source address. The cookie with `mac2` is
  in "Later".
- The payload of message 1 holds only a TAI64N timestamp. The hub keeps
  the last timestamp per member key on disk (in its store, so a restart
  does not forget it) and refuses a message 1 whose timestamp is not
  greater. A recorded message 1 cannot be replayed.
- The relay stores its last sent timestamp and always sends at least that
  value plus one. A host whose clock steps back is therefore not locked
  out.
- No application data is sent before message 2 is complete.
- Suspicion (see "Binding and re-registration") is counted only after key
  confirmation, that is after the first transport message of the
  initiator. A replayed or forged message 1 can never suspend a member.
- Limits: handshake timeout 5 s, sessions per member, bytes per second
  per session, handshakes per source address.

### What an observer on the network still sees

Encryption hides the content. It does not hide the metadata:

- the IP addresses and ports of the hub and the hosts
- the size of each message
- the time of each message and the amount of traffic

From this, an observer can tell which machines run sockowl and roughly how
busy they are. The size of a snapshot also shows roughly how many
connections a host has.

Steps to reduce it:

- Padding: pad every Noise message, before encryption, to a fixed size
  class: 1, 4, 16 or 32 KB (a Noise message is at most 65535 bytes). A
  large update is sent as full 32 KB messages plus one padded rest.
  Padding is filled with zeros and removed after decryption. The length
  field is inside the encrypted part. Padding is applied after
  compression.
- Compression and the compression oracle: an attacker can put chosen
  strings into a snapshot (DNS names, SNI) next to secret strings (command
  lines). If both are compressed together, the compressed size leaks the
  secrets. Choice: compress only the number part of an update (counters,
  flow tuples, times) with zstd. Strings are never compressed. They go in
  a string table that is sent once and then only as additions.
- Steady rate: send once a second, also when nothing changed (a padded
  heartbeat). Requests go out at the next tick, or in a padded message of
  the smallest class.
- One long-lived connection per host, with keepalive, instead of new
  connections.
- Optional: run the hub port over WireGuard, so the observer sees only
  WireGuard traffic and not a sockowl port.
- Limit: the number of 32 KB messages in a large update still shows its
  size.

Cost: padding raises the traffic. An idle host sends about 1 KB per
second. Measure a busy host (many flows) before the size classes are
fixed. The size classes and the steady rate are settings.

### Wire format over the network

- TCP, default port 7466. Each Noise message carries one or more
  length-prefixed CBOR envelopes: a 4-byte big-endian length, then the
  deterministic CBOR envelope (type, version, body). There is no JSON on
  the network. Signed structures travel inside as the CBOR bytes that
  were signed. A large update is split and joined again.
- The local unix socket keeps JSON lines for now. `sockowld` and the
  local UI protocol do not change for this; the relay converts between
  the two. The relay
  reads full snapshots from the daemon, as a local UI does, and computes
  the deltas against the last snapshot it sent. The hub applies the
  deltas. A full snapshot goes out after a connect and after a sequence
  gap.
- Rules, asks, alerts and listeners go out every second. Flows for the
  display go out at a lower rate (default every 5 s), because they change
  on every tick.
- Logs and usage go over the protocol, not through local files. The
  connection log goes as events (connection opened, closed, bytes, DNS
  answer, program and parent), as they happen. Phases 4 and 4b use these
  events, not the flow samples, so short connections are counted.
- Four message types, each in its own direction: `HostToHub`,
  `HubToHost`, `UiToHub` and `HubToUi`.
  - `UiToHub`: subscribe to hosts, signed writes, proposals and
    signatures, head beacons, attestations, read requests (history,
    diffs).
  - `HubToUi`: deltas per host, each tagged with the host id, the host's
    signed state statements, problems, proposals, acks and conflicts.
  - The UI keeps one state per host and applies the deltas with the same
    delta code as the hub.
- Times: hosts send ages (milliseconds since the event), as `proto.rs`
  does today. The hub stamps each message with its own receive time and
  stores that. Wall clock time on a host is used only for expiry,
  dormancy and time locks (of memberships, invitations, signed writes,
  suspensions and recovery).
- Time source: every host checks that NTP is synchronized
  (`timedatectl`). The hub compares the host's clock with its own in each
  hello. A difference over 60 s is a yellow clock skew problem. A host
  with a clock problem fails closed for time rules: see "Liveness and
  dormancy" and "Recovery".
- Versions: every message carries its type and version (see "Event
  model and message versions"). A version only grows. Each build decodes
  every version of the forever streams and upcasts it. Within one version
  the field set is fixed and unknown fields are refused.

### Fleet guard entries

sockowl must not block its own fleet traffic: not with a deny rule, not
with a blocklist entry, not in ask mode. This uses the existing `GUARD`
map, not rules. Every fleet entry has an explicit direction:

| Machine | `GUARD` entries |
|---|---|
| Host without an aggregator | `DIR_OUT`: each hub address from the manifest, port 7466, TCP (at most 3) |
| Host with an aggregator | `DIR_OUT`: aggregator address, port 7466, TCP |
| Aggregator | `DIR_OUT`: each hub address, port 7466, TCP; `DIR_IN`: `GuardKey::local_tcp(7466)` |
| Hub machine | `DIR_IN`: `GuardKey::local_tcp(7466)` |
| During `sockowl fleet join` | a temporary `DIR_OUT` entry for the hub address given to `fleet join`, port 7466, TCP; removed after the join or after 15 minutes |

- Outbound entries are never stored with direction 0. With direction 0, a
  spoofed packet from `hub_ip:7466` to any local port would pass every
  inbound deny. The reply packets of the hub session pass through the
  connection state (`CONNS`), as every reply does today.
- `sockowld` builds these entries only from a manifest version that it
  has verified itself, or from the hub address that the local person gave
  to `fleet join`. They change only with a signed manifest change.
  Leaving the fleet removes them.
- They use no rule slots (`MAX_RULES`), and the rule layout does not
  change. No `local_port` field is needed.
- The Rules tab shows them as `guard (fleet)`. A local person cannot
  remove them while the machine is in the fleet, and they are not part of
  the drift check.
- The inbound entry is a local port, like sshd on port 22 today. It does
  not depend on the addresses of the members, so roaming laptops and hosts
  behind NAT work without a manifest change. Noise authentication and
  `mac1` protect the port.
- `GUARD` has no program match: every program on a host can reach the hub
  port. That is acceptable, because the hub accepts only members.
- A machine uses at most 4 entries. If a later design needs one entry
  per host address, raise `MAX_GUARD` (64 today, shared with SSH, DNS and
  `guard_ports`).
- The manifest stores the hub and aggregator addresses as IP addresses,
  not names. With names, the relay would need DNS, and a forged answer
  could redirect it. A new hub address is a manifest change. The manifest
  may list up to 3 hub addresses; the relay tries them in order.
- Join handshakes arrive on the same port. The hub accepts an unknown
  initiator key only while an invitation is open, and that session may
  only carry the join messages (see "Registration of a new machine").

### The minimal hub

Phase 1 ships a minimal `sockowl-hub`, so that phases 1b and 2 can be
built and tested:

- accept relay and UI sessions, check keys against the manifest
- verify and forward signed writes to the target host
- distribute manifest versions, proposals, approvals, beacons and
  attestations, and keep the head
- forward per-host deltas to connected UIs (`HubToUi`)
- a small persistent store in its state directory, encrypted with the
  hub disk key: open proposals, the manifest chain, the last TAI64N
  timestamp per member, the last state statement and beacon counter per
  member. It is a fjall store as in "Storage", written in batches with one
  durable commit each. It holds no host data.

It has no database, no history and no analytics. These come in phase 3.

In phase 1 the manifest is a static genesis: `sockowl fleet init
--members <file>` writes one signed version with the hub, the first
controller and the test hosts. It cannot change. This is the allowlist of
the minimal hub. The chain, changes and registration come in phase 1b.

### Version skew

- Versions work per message type, as in "Event model and message
  versions": each side sends the highest version per type in its hello,
  the manifest floor only rises, and a member below the floor is
  read-only for that type.
- Removals must reach every host, also one that cannot decode a newer
  manifest version. So every removal and suspension is also sent in a
  frozen minimal format (`sockowl/remove/v1`: fleet fingerprint, the
  removed or suspended key ids, the proposal id, the signatures). This
  format never changes. Every build decodes it, verifies the signatures
  against the keys it knows, and applies it. A `drop-controller` is not
  a removal and is never sent in this format.
- A diff type or other variant that a host does not know counts as a
  version it cannot decode, not as a malformed change.
- A host that gets a version it cannot decode and that has no removal in
  the frozen format is red ("cannot read manifest vN") and freezes: it
  accepts no write until it is updated.
- This makes D1 from `REVIEW4.md` (separate wire structs in their own
  crate) necessary. Do D1 before phase 1.

## Phase 1b – Fleet trust: manifest, control and registration

### The fleet manifest

One signed document is the source of truth for the fleet. It has a schema
version and lists every member:

- name and kind (`host`, `user`, `hub`)
- Noise public key and Ed25519 public key (host key for hosts)
- for controllers: controller key, request key and data key
- role: none, `view`, `control` or `forwarder`, and the separate
  `capture` right (see "Who may change rules")
- binding: level and fingerprint of the machine (see below)
- valid until, for hosts and users without `control` (controllers do not
  expire, see "Liveness and dormancy")
- for aggregators: the hosts they may forward; for hosts: their
  aggregator
- the hub addresses (up to 3), the hub key and the recovery public key
- the liveness attestations of the controllers
- open suspensions and objections, with their start times
- a list of removed keys that are never accepted again

Rules for the manifest:

- Every version has a number and the hash of its parent version, so the
  versions form a hash chain. The head is the newest accepted version.
- Every member keeps the chain. A member refuses a version that does not
  extend its head, and a version whose signatures do not meet the rules
  of its parent. An attacker cannot roll back to an old version or start
  a second chain.
- The first version is made by `sockowl fleet init` on the first
  controller's machine. That machine creates the fleet: the genesis
  manifest, its own controller key, the recovery key, and the hub. The
  genesis manifest names this user as the only controller. Its hash is the
  fleet fingerprint, and every member pins it when it joins.

### Ordering and forks

- The hub orders the changes: when a proposal has all the signatures it
  needs, the hub builds the next version on the current head and sends it
  out. Members do not trust that order. Each one verifies parent,
  signatures, preconditions and rules itself.
- Every hello and every signed ack carries the sender's manifest head.
  Each host sends a signed state statement (`sockowl/state/v1`) about once
  a minute and after every change. Its counter never goes down; the host
  stores it. A controller sees the head of every host and compares it with
  its own. A host whose head lags for more than 5 minutes is a yellow
  problem, so a hub that holds back a removal is seen.
- Head beacons: each running controller UI signs a head beacon
  (`sockowl/beacon/v1`) once a minute with its request key. The hub
  forwards it to every host. A beacon or a write that names a newer head
  than the host's makes the host fetch that head first. A host that has
  not seen a beacon of an active controller for 10 minutes refuses all
  writes (see "Signed writes").
- Different orders are not a fork. The signatures on a change cover its
  preconditions, not its parent. When a member sees two versions on the
  same parent whose changes do not conflict (the preconditions of each
  still hold after the other), it applies both in proposal id order. The
  result is the same either way.
- A fork is only this: two versions on the same parent whose changes are
  each fully signed and conflict (the preconditions of one fail after the
  other). The hub's order alone can never make a fork.
- A member that sees a fork freezes and raises a red fork problem, with
  both versions as proof. While frozen:
  - it applies suspensions and removals of members that are not
    controllers from both branches (removing rights is safe);
  - it never applies a controller removal of either branch. It suspends
    the target instead, so the fleet can never reach zero controllers. If
    the target is Dormant, it stays Dormant: the transition is a no-op,
    not a refused or corrupt transition, because only a reactivation with
    new keys brings a dormant controller back;
  - it accepts nothing else, except a resolution, a recovery, or a veto
    of a pending recovery.
- Equivocation proof: two signatures by one controller key on two
  conflicting changes that are both valid on the same parent. Every member
  that sees the proof suspends that controller and excludes it from the
  resolution. The UI refuses to sign a change that conflicts with a
  pending change that the same controller signed, so an honest controller
  never makes such a proof.
- Fork resolution: a change that names the winning branch. It needs the
  signatures of every active controller of the common parent, except
  controllers with an equivocation proof and controllers that one of the
  branches removes or suspends. If no controller is left, only recovery
  resolves the fork. Members then drop the losing branch and continue.
  Changes on the losing branch must be made again.
- Recovery outranks the fork rules: a frozen member accepts a valid
  recovery and a veto of a pending recovery (see "Recovery").

### Controllers and their keys

- A controller is a user member with role `control`. It has a controller
  key, a request key and a data key (see the key table).
- A controller key is never stored in clear on disk. It lives in a file
  encrypted with a passphrase (Argon2id). Each signature needs the
  passphrase. Normal use of the UI does not unlock it. FIDO2 tokens with
  the `sk-ssh-ed25519` envelope are in "Later".
- Each member makes its own secret keys on its own machine, so a secret
  key never travels over the network. The controllers sign the member's
  public keys into the manifest.
- There is no admin key apart from the controllers. The offline recovery
  key can only do what "Recovery" lists.
- The passphrase prompt is a separate dialog of the UI. It shows the
  decoded content of the bytes that will be signed, not text from the
  hub: the change, or for a write the host, action, program (escaped),
  address, port and scope. Writes that are not narrowing get their own
  prompt with this decoded content, one per write or one list for `copy
  rule to all hosts`. Limit: malware as that user can draw a fake dialog
  and catch the passphrase. A FIDO2 touch (later) shows nothing at all, so
  this dialog stays the only place where a person sees what is signed.

### Liveness and dormancy

Controllers do not expire. A controller that is not used any more must
still not keep its power for years, so a controller that goes quiet
becomes dormant:

- Each controller signs a liveness attestation (`sockowl/alive/v1`: member
  id, current manifest head, time, counter) with its controller key at
  least every 30 days. The UI asks for it during normal use, from day 21
  on. The weekly renewal (see "Binding and re-registration") includes an
  attestation, so a controller that signs the renewal needs no extra
  action.
- Attestations are entries in the manifest chain. They need only the
  signature of that controller and change nothing else. A hub that does
  not add an attestation within 1 hour is a red problem on that
  controller's UI; the controller can then bring the attestation to the
  hosts with `sockowl fleet apply --file`.
- No attestation for 30 days: the controller is dormant. It stays in the
  manifest, but all its signatures, writes, beacons and vetoes are
  refused. It is shown grey, "dormant since <date>". It no longer counts
  toward "all controllers", so a dormant controller can never block a
  change.
- Hosts decide dormancy themselves, from the attestations in their own
  chain and their own clock. They do not trust the hub for it. A host with
  a clock problem (not synchronized, or skew over 60 s) fails closed: it
  refuses the signatures of a controller whose last attestation is older
  than 29 days, and still counts it, so changes that give rights wait on
  that host until the clock is fixed.
- When a controller becomes dormant, the hub starts a new epoch. A dormant
  controller gets no new epoch key.
- Reactivation within 180 days of becoming dormant:
  1. The controller's UI syncs to the current manifest head first. It
     never replaces the head with its own old copy.
  2. Its binding must still match.
  3. It makes new keys (controller, request, data and Noise key), because
     the old ones may have leaked. The old keys go on the removed list.
  4. All active controllers confirm, each with a code comparison against
     the reactivating UI (6 words from the fleet fingerprint, the new
     public keys and both nonces, as in registration).
- Dormant for more than 180 days: the controller is treated like a new
  controller (see "Adding a new controller"): all active controllers and
  a local person on every host.
- If all controllers are dormant, only recovery (72 h, see "Recovery") can
  bring one back.

### Who may change rules

- Only active controllers may send requests that change state: rules,
  blocks, profiles, limits, ask answers, `AcceptBaseline` and
  `ReplaceRules`.
- These requests are also write-class: `StartCapture`, `CheckPorts`,
  `ScanDevices` and `WakeDevice`. They capture payload, scan networks or
  send packets.
- Packet capture needs the separate `capture` right in the manifest. It
  is off by default for every remote member. The hub never stores capture
  data; it only forwards it to the UI that asked. The capture decoder gets
  a fuzz target.
- `view` members get snapshots and logs only.
- Each `Request` variant is marked in `proto.rs` as read, narrowing or
  controller-key write (see "Signed writes"), with a test that fails when
  a new variant has no mark.
- Every write request is logged on the host with the member name
  (`rule added by laptop-j`). The name comes from the verified signature,
  so it cannot be forged.
- Local changes on a host stay allowed; see "Local rule changes and
  drift".

### Signed writes

Every write is signed end to end. `sockowld` on the target host checks it,
not the hub and not the relay.

The UI signs each write with the controller's request key over the write
map (see "Signed structures"). The path is always UI, hub, relay,
`sockowld`. The hub checks the signature and the role first, to drop junk
early. The relay passes the write on unchanged. The only other path is a
local person with `sockowl fleet apply --file` (see "Out-of-band
delivery").

Which key a write needs is an allowlist:

| Write | Keys |
|---|---|
| add a deny rule for a named program or a named address; add a host block; add a limit or lower one; answer an ask with deny | request key only (narrowing) |
| everything else: every allow rule; edit, remove or move a rule; set or end a timer; unblock; raise or remove a limit; change the default; a deny rule for every program and every address; `ReplaceRules`; `AcceptBaseline`; an ask answer that allows (once or always); `LoadProfile`; `copy rule to all hosts`; `StartCapture`; `CheckPorts`; `ScanDevices`; `WakeDevice` | request key and controller key (passphrase) |

`sockowld` links the `sockowl-fleet` crate and checks, in this order:

1. the request key signature, against its own verified manifest head;
2. the signer is an active controller (not suspended, not dormant), and
   has the `capture` right for `StartCapture`;
3. the target host id;
4. `issued_at` is not before the start of the daemon, `expiry` is not
   past, and `expiry` is at most 5 minutes after `issued_at`;
5. the nonce was not seen since the daemon started. Together with check
   4, a write recorded before a restart cannot be replayed after it, also
   one without `base_rev`;
6. the signer's head: if it is newer than the host's head, the host
   fetches it first and checks again; if it is older, the write is refused
   with "stale head" and the UI syncs and signs again;
7. a head beacon of an active controller arrived in the last 10 minutes;
8. the class: by the request variant and by the resulting rule diff. If
   the diff contains anything but added deny rules, added host blocks and
   added or lowered limits, the controller key signature over the same
   map is required;
9. the content binding (below);
10. the rate limit: at most 30 writes per minute per request key on one
    host (a setting); more are refused and shown yellow;
11. `base_rev`, then the write is applied.

Writes are bound to content, so the hub cannot make a controller sign
something other than what it sees:

- `RemoveRule` carries the rule id and the hash of the full rule. Edits
  and timer changes carry the hash of the old rule too. `sockowld` acts
  only if the rule with that id has that hash.
- An ask answer carries the program path and the destination of the
  question. `sockowld` applies it only if they match the open question.
- The host signs its state statement with the hash of its current rule
  set. The UI hashes the rules that the hub shows and compares. A mismatch
  is a red problem ("rules shown for web2 do not match its statement"),
  and the UI signs no write for that host until they match.

Other rules:

- For `copy rule to all hosts`, one passphrase signs the list of the
  write hashes for all hosts, and each host gets its write with that list.
- Limit: a controller's request key is unlocked while its UI runs. Malware
  as that user, or root on that machine, can send narrowing writes in the
  controller's name: deny rules, host blocks and limits, at most 30 per
  minute per host. A deny-all rule and a change of the default need the
  controller key. Every such write is logged with the name, the fleet
  guard entries keep the fleet open, and a controller can revert the
  writes and remove the key.
- A read-only host (expired, or below the manifest floor) still accepts
  narrowing writes and every removal, so an emergency deny always
  reaches it.

### Signatures and confirmations

A manifest change carries a proposal id, an expiry (default 7 days),
preconditions and a diff. Who must sign:

| Change | Signatures | Local person on every host |
|---|---|---|
| Add a host or user member without `control` or `forwarder` | all active controllers | no |
| Renew members (one weekly batch) | all active controllers, one passphrase each | no |
| Change the binding of a host or user | all active controllers | no |
| Change the binding of a controller | all active controllers except the target, and the target's key | no |
| Give or change a role or the `capture` right, except `control` and `forwarder` | all active controllers | no |
| Add or change a hub address | all active controllers | no |
| Add a controller (or give `control`) | all active controllers and the new controller's key | yes |
| Reactivate a controller dormant for at most 180 days | all active controllers, with code comparison, and its new controller key | no |
| Reactivate a controller dormant for more than 180 days | as adding a controller | yes |
| Add a forwarder, or move a host to another forwarder | all active controllers | yes |
| Move the hub to a new key | all active controllers | yes |
| Liveness attestation | the controller itself | no |
| Remove a member that is not a controller | one active controller | no |
| Restore a member removed less than 24 h ago | all active controllers | no |
| Suspend a controller | one active controller | no |
| Objection to a suspension | the suspended controller | no |
| Remove a controller | all controllers except the target, suspended ones included; the target must be suspended for at least 24 h | only with 2 controllers |
| Remove the controller whose machine runs the hub | as above; the same change moves the hub | yes (hub move) |
| A controller removes itself | itself | no |
| A controller drops its own `control` role (`drop-controller`) | itself. Refused unless another controller may sign (Active, not frozen). Also refused while its machine runs the hub, and while it is the suspender of a running suspension | only when afterwards one controller may sign |
| Rotate the recovery key | all active controllers | no |
| Fork resolution | see "Ordering and forks" | no |
| Recovery | recovery key, 72 h time lock, no veto | yes; hosts that do not confirm are left out |

- The last controller can never be removed, also not by itself.
- A local person confirms with `sockowl fleet approve`, as uid 0 at a TTY.
  `approve` verifies the change locally against the host's own chain and
  shows the cleaned, decoded diff, the controllers that signed it and the
  fleet fingerprint. It asks yes or no. Yes signs an approval, no signs a
  rejection (`sockowl/approval/v1`), and both go back to the hub. A
  rejection is a red problem; the change waits until the host is removed
  or the proposal is dropped. There is no `--yes` option.
- Limit of the TTY check: root can drive `approve` with `expect` or
  `script`. The check keeps the relay, the local UI and members of group
  `sockowl` out; it does not stop root on that host, who owns the host
  key anyway.
- Deadline: a host that has not answered a confirmation within 7 days is
  listed red. It blocks only the changes that need a local person. A
  controller can remove it by hand (`sockowl fleet remove <name>`, one
  signature, logged and shown). sockowl never removes it by itself.
- A change that removes rights is active on each host as soon as its
  signatures arrive, with the exceptions for controllers in "Suspending
  and removing a controller". Every removal and suspension is shown as a
  red problem and logged, so a controller that removes others without
  reason is seen.
- Removal of a member that is not a controller ends its access at once.
  For 24 hours the removal can be undone with a restore signed by all
  active controllers, with the same keys and no new registration. After
  24 hours, its keys go on the list of removed keys for good.
- Pending proposals: when another version becomes the head first, the hub
  rebases every pending proposal onto the new head. The signatures stay
  valid if the preconditions still hold on the new head. If the new head
  changed a member entry that the change reads or changes, the proposal
  must be signed again. A signature of a removed, dropped or dormant
  signer no longer counts. The chain records each proposal id, so a signed change is
  applied only once. A proposal past its expiry is dropped.

### Suspending and removing a controller

- One active controller can suspend another. The suspension is a signed
  manifest change and lasts 48 hours. The suspended controller is shown
  red. During the suspension, its signatures and writes are refused,
  except:
  - its removal of itself,
  - an objection to the suspension,
  - its signature on the removal of another controller. Suspended
    controllers still count as signers for controller removals. They
    cannot remove a member that is not a controller.
- A controller can be the target of only one suspension at a time, and
  can have only one active suspension that it started. After a suspension
  ends, the same target cannot be suspended again for 7 days. A suspended
  controller cannot suspend others.
- Each host ends a suspension by its own clock, with the clock skew rules
  (a host with a clock problem keeps the suspension until the clock is
  fixed).
- Objection: during the suspension, the target may sign an objection with
  its controller key. An objection suspends both controllers, the
  suspender and the target, without an end. Only the recovery path (see
  "Recovery") settles it.
- Removal of a controller needs all controllers except the target, the
  suspended ones included and the dormant ones not. It is possible only
  after the target has been suspended for at least 24 hours, and not after
  an objection.
- With 2 controllers, a removal of one also needs a local person on every
  host. So one controller can never take sole control alone.
- A change that gives rights and is pending during a suspension still
  waits for the suspended controller. It is not completed without it.
- When the target runs the hub, the removal also moves the hub to another
  controller's machine in the same change, because the hub machine holds
  all data. The hub move needs a local person on every host; until then
  the suspension already stops the target's signatures and writes.
- After 48 hours without a removal, the suspension ends. It is logged.
- The order in the chain decides: once A has suspended B, B cannot
  suspend A; B can only object.

### Adding a new controller

No one can add a controller without every active controller and every host
confirming it:

1. The new person registers a user member like every member (token and
   code comparison) and makes its own controller key, request key and data
   key.
2. An existing controller proposes `add-controller <name>` with the new
   public keys.
3. The new controller signs the proposal with its new controller key. This
   proves that it has the key.
4. Every active controller signs.
5. A local person on every host confirms with `sockowl fleet approve`.
6. Only then is the new controller active. From then on, it must also
   sign every change that gives rights.

What an attacker cannot do with this design:

- With a stolen request key: only narrowing writes, in the controller's
  name, rate limited and logged. Not widen access, not add a member, not
  change the manifest. Fix: remove the controller's key (suspend, then
  remove, or the controller replaces its keys).
- With a stolen controller key file: nothing without the passphrase. With
  both: everything that one controller can do. It can suspend one
  controller (the target can object), remove ordinary members (restorable
  for 24 h), send all writes, and drop its own controller role, which
  cancels the pending proposals that wait for its signature (they can be
  proposed again). All other active controllers must still sign changes
  that give rights.
- With one taken-over controller: it cannot add a controller, a member or
  a forwarder alone. It cannot remove a controller alone, also not with 2
  controllers. A suspension is shown at once and can be met with an
  objection.
- With one taken-over host: it cannot sign for other machines, it cannot
  give itself `control`, and it can only delay additions of controllers
  and forwarders until a controller removes it.
- With the taken-over hub machine: see "Who can read the data".

### Taking the controller role away

A controller can step back to a plain user member with
`drop-controller`. Only the controller itself can do this; it is the
opposite of `add-controller`. To take the role from a controller that
does not agree, remove it (see "Suspending and removing a controller");
it can then register again as a member.

- Who signs: the controller itself, with its controller key, while it
  may sign (Active and not frozen). No other controller signs. No local
  person is needed, except when afterwards only one controller may sign:
  then a local person on every host confirms, the same as a controller
  removal with 2 controllers, so a stolen key cannot leave one
  controller in sole control without a person seeing it.
- Refused unless at least one other controller may sign (Active and not
  frozen; dormant, suspended and objecting controllers do not count).
  These conditions, and whether a local person is needed, are checked
  when the drop is signed and again when it applies, on the head it
  applies to. If a local person is now needed, the drop waits for the
  confirmations; if a condition fails, the drop is refused. Refused while the controller's machine runs the hub
  (move the hub first), and while it is the suspender of a suspension
  that is still running (the target's objection must still be able to
  move it to Objecting).
- What changes: the member entry loses `control` and gets the role
  `view`; the `capture` right is removed. Any later role or right is a
  normal change. Its state word turns from a controller word in Active
  into a member word in Active (`demote`). Flags and liveness stay;
  `PENDING_CHANGE` is computed again, because the drop also drops
  proposals (see below).
- Keys: its controller key, request key and data key go on the list of
  removed keys at once and for good. The member's own registration keys
  stay.
- Pending proposals: its signatures no longer count, and every pending
  proposal that still needs its signature is dropped and must be
  proposed again. So stepping down never lets a proposal through that
  was waiting for this controller.
- A new epoch starts, as for a controller removal, so it cannot read
  later ledger copies.
- Expiry: the new member gets the expiry date of a member without
  `control` (90 days from the change) and is checked against it at once.
- Version skew: a drop is not sent in the frozen minimal format. A host
  that cannot decode it follows the normal rule: it is red and frozen and
  accepts no write until it is updated. So an old host never applies a
  drop half way and never skips the local confirmation.
- A drop is not the tool for a lost or stolen key: use a removal, a
  self-removal or recovery.

### Manual actions

A person does these steps (C active controllers, H hosts):

| Task | Actions |
|---|---|
| Add a host | 4: invite, join with the token on the host, compare the code, sign; plus 1 signature for each other active controller |
| Add a controller | invite, join, compare and sign (3), propose (1), new controller signs (1), each other active controller signs (C−1), local approval on each host (H). With C = 2 and H = 5: 11 |
| Reactivate a dormant controller (≤ 180 days) | 1 for the reactivating person (new keys, passphrase), 1 code comparison and signature per active controller |
| Every week | 1 passphrase per controller for the renewal batch, which also counts as its liveness attestation |
| Drift on a controller's own machine | 1: accept locally |
| A laptop or the hub desk goes to sleep | none |
| Recovery | 1 recovery passphrase, 1 local approval per host, then wait 72 h |

### The ledger and concurrent changes

The fleet keeps a ledger: the manifest chain, and for each host the
hash-chained change log of its rules. Every controller holds a copy and can
check it (see "Who can read the data").

Each host is the only writer of its own rules, so the host decides the
order of changes. Changes use optimistic concurrency, as in MVCC:

- The revision of a host has two parts: the counter of its non-`auto`
  ledger entries, and the hash of its current rule set (`rules`,
  `default` and `limits` as deterministic CBOR). Profiles count as state
  under the revision: `LoadProfile` changes the rules and raises the
  counter. Every snapshot and every state statement carries the revision.
- Every write request carries `base_rev` (the counter) and the target
  host id.
- The host applies the request only if `base_rev` equals its current
  counter. Then it writes a ledger entry, raises the counter and answers
  `applied` with the new revision, signed (`sockowl/ack/v1`).
- Otherwise it applies nothing and answers `conflict`, with the current
  revision, the full current rule set and the ledger entries since
  `base_rev`, signed by the host (`sockowl/conflict/v1`).
- The second controller sees "did not work", checks the signatures and the
  hash chain, sees what the other controller (or a local user) changed, and
  decides again. It sends a new request on the new revision. Nothing is
  merged automatically.
- Ledger entries have a class:
  - `control`: a signed write from a controller, also its ask answers and
    `AcceptBaseline`;
  - `local`: a change in the local UI or on the socket, a local ask
    answer, and a rule that learn mode adds;
  - `file`: an edit of `rules.toml`;
  - `auto`: only the end of a timed rule, the end of the session rules
    of the last run (the ledger opens after a restart), and a blocklist
    reload. An `auto` entry may only remove timed or session rules; the
    fold refuses any other `auto` change.
- `auto` entries are in the hash chain and are logged. They do not raise
  the counter and do not count as drift. The end of a timed rule changes
  the rule-set hash; the next state statement shows the new hash. So the
  daemon's own changes cause no conflicts, and the hash still shows the
  real rules.
- `local`, `file` and `control` entries raise the counter. A controller
  that works on an old state gets a conflict and sees the drift.
- `AcceptBaseline` changes no rule, but it is a `control` entry and raises
  the counter. So a revert that was signed on the old state gets a
  conflict.
- `ReplaceRules` sets the full rule set. A timed rule in the new set keeps
  its end time. A timed rule or a learned rule on the host that is not in
  the new set is removed. The UI shows the full diff, also of timed and
  learned rules, in the passphrase dialog.
- `copy rule to all hosts` is one request per host, each with its own
  `base_rev`. The UI shows the result per host: applied or conflict.
  There is no transaction across hosts.
- Ask answers from controllers use the same check, with the ask id
  instead of the revision. Ask ids are (boot nonce, counter), so an
  answer to a question from before a daemon restart can never hit a new
  question. The first valid answer wins. Every other controller gets
  `conflict` with the answer and the rule that it made.
- Manifest proposals carry preconditions; see "Ordering and forks" and the
  rebase rule above.

### Who can read the data

The hub is a trusted reader. It runs only on a controller's machine. It
decrypts all host data, stores it, runs the analytics and serves the UIs.

- In transit: every connection is a Noise session with fresh ephemeral
  keys (forward secrecy). A recorded session cannot be decrypted later,
  even with the static key of a controller or host. Limit: the payload of
  message 1 (only the timestamp) and the initiator's identity are readable
  if the hub's static key leaks later.
- New connections: the hub and every host accept only keys that are in
  the active manifest. A removed member is refused at the handshake.
- The values in the hub's fjall store are encrypted at rest with a key from
  the hub disk key.
  The disk key is encrypted with a passphrase that a person enters when
  the hub starts, or it is on a LUKS volume. A stolen disk without the
  passphrase is not readable. Root on the running hub machine can read
  everything.
- Ledger copies on controllers (phase 1b): the hub sends each active
  controller a copy of the ledger, encrypted with the epoch key.
  - Each change of the set of controllers that may read starts a new
    epoch: a controller is added, removed or dropped, becomes dormant or
    is reactivated. The hub makes a new random epoch key.
  - The epoch key is encrypted with HPKE for each active controller's
    data key and stored with the copy. The data key is a separate X25519
    key, never the Noise key.
  - A removed, dropped or dormant controller never gets the key of a
    later epoch.
    Even with old copies, it cannot read anything written after it left.
    An old controller that comes back after it was compromised gets new
    keys first (see "Liveness and dormancy").
- History copies on other controllers are in "Later".
- Re-entry: a key that was removed is put on the list of removed keys in
  the manifest and is never accepted again. A machine that comes back must
  register with new keys and all the signatures of a new member.
- Threat: a compromised hub machine is a compromised controller. Root
  there holds that controller's unlocked request key while its UI runs,
  and can catch its passphrase. It can read all current data and the
  history, send narrowing writes, and with the passphrase do all that one
  controller can do. It cannot do what needs the other controllers'
  signatures, it cannot change the manifest alone (members verify every
  version), and it cannot make a write look like another one (content
  binding). It can drop, delay or hold back messages; the head statements,
  beacons and sequence numbers show that.
- Limit: a controller can keep what it could read while it was a
  controller. No design can take that back.

### Registration of a new machine

1. A controller runs `sockowl fleet invite web3`. This prints a token
   string `fleet_fp:hub_noise_pub:secret` (secret: 128 random bits). It
   expires after 15 minutes and works once.
2. On the new machine a local person runs `sockowl fleet join <hub-addr>`
   and pastes the token on stdin. The token is never an argument, so it
   is not in the shell history or the process list. The machine makes its
   key pairs and pins the fleet fingerprint. `sockowld` adds the temporary
   join guard entry for `<hub-addr>`.
3. It does the IK handshake with the hub key from the token. Only after
   message 2 does it send the join request: its public keys, its binding
   and a proof of the token secret bound to the handshake hash. The new
   key signs the join request (`sockowl/join/v1`).
4. Both sides run a commit-then-reveal exchange (as in ZRTP): the hub
   sends a hash of its nonce, the new machine sends its nonce, then the
   hub reveals its nonce.
5. The code is 6 words from a 2048-word list (66 bits), made from
   H(fleet fingerprint, the new member's public keys, both nonces). The
   new machine computes it from its own keys. The controller's UI computes
   it itself from the public keys in the proposal that it is about to
   sign, not from text that the hub sends. A hub that puts in other keys
   gets another code; to find keys with the same code, it would have to
   try about 2^66 key pairs.
6. The controller compares the code in its UI with the code on the new
   machine and confirms.
7. All active controllers sign the new member (see the table above). No
   host needs to confirm a new member.

### Binding and re-registration

There is one binding level now: `file`. A `tpm` level is in "Later". The
manifest stores the level of each member, and the UI shows it in the
member details.

- `file`: the secret keys are in files (root, mode 0600). The binding is
  a fingerprint of `/etc/machine-id`, `/sys/class/dmi/id/product_uuid`
  (where readable) and the root file system UUID. It finds a reinstall or
  a cloned disk on other hardware. It does not stop theft: an attacker who
  copies the key file can also copy these values.
- No TPM is needed, also not for controllers. A controller keeps its
  controller key in a passphrase file.
- A cloned VM has the same machine-id. When the clone connects with its
  copied key at the same time as the original, the hub sees one key in
  two sessions with two bindings (suspicion, below). A clone that makes
  new keys must register as a new member.
- At each connection, the member proves its keys and sends its binding. A
  changed binding (new disk, reinstall, keys on another machine) suspends
  the member. A binding change of a host or user needs all active
  controllers; a binding change of a controller needs all active
  controllers except the target, plus the target's key, so a suspended
  controller can fix its own binding. No host confirms. A member with new
  keys registers again (steps 1 to 7).
- Membership of hosts and users without `control` expires after 90 days.
  Once a week the UI of each controller proposes one renewal batch: every
  member that expires within the next 30 days. Each active controller
  signs it once. An expired host stays read-only until it is renewed; it
  still accepts narrowing writes and removals. Its own signature is not
  needed.
- Two confirmed sessions with the same key and two different bindings at
  the same time (a sign of a copied key) suspend the member until a
  controller confirms it. This is counted per binding, not per source
  address: the UI and `sockowl-notify` of one person share a key and may
  connect over IPv4 and IPv6 at once. Only signals that a replayed
  handshake cannot cause may suspend, so this is counted only after key
  confirmation (see "Handshake hardening").
- A connection from a new network (other ASN or country) is only a yellow
  note, never a suspension. Laptops roam.
- Many failed handshakes from one address are rate limited and shown,
  but do not suspend a member: they prove nothing about the member.
- `sockowl fleet remove <name>` removes a member that is not a controller
  at once (one controller signature, see above).

### Member states

A member has two independent states, plus flags:

- Liveness: `online`; `sleeping` (the relay said "going to sleep" from a
  systemd sleep hook, or a controller marked the member as expected
  offline for a time); `offline` (no data for 10 s and not sleeping). A
  sleeping member that is away for more than 7 days, or past the end of
  its expected offline time, is shown with a yellow note or as offline.
- Membership: `invited`, `pending` (signatures missing), `active`,
  `expiring` (less than 14 days left), `expired`, `suspended`, `dormant`
  (controllers only), `removed` (restorable for 24 h, then final).
- Flags: `drift` (local changes since the baseline), `pending change`
  (a manifest change waits for this member), `frozen` (fork) and
  `recovery pending`.

Colors, the same in the UI, the fleet graph and the diagrams:

| State or flag | Color |
|---|---|
| online, active | green |
| pending, expiring, drift, pending change, clock skew, new network, old version, head lags, sleeping for more than 7 days, write rate limit hit | yellow |
| offline, expired, suspended, objection, deadline passed, rejected, fork or frozen, invalid signature, ledger rolled back, rules do not match statement, no head beacon, recovery pending, cannot read manifest | red |
| invited, sleeping, dormant | grey |
| removed | not in the graph; in the audit log only |

A node shows the worst color of its states and flags, in this order: red,
yellow, grey, green.

### Problems are shown, never fixed in silence

Nothing in the fleet changes by itself. sockowl never removes a member,
never renews a membership and never accepts a changed binding without a
person. Dormancy and the end of a suspension follow from signed data and
the clock, and both are shown. Every problem stays visible until its
cause is gone:

| Problem | Shown as |
|---|---|
| Host offline | red, `offline since 14:02` |
| Host sleeping | grey, `sleeping since 14:02`; yellow after 7 days |
| Membership expires in less than 14 days | yellow, with the date |
| Membership expired | red; the host is read-only until it is renewed |
| Invalid signature on a manifest, approval or write | red; the item is refused |
| Binding changed | red, member suspended until the controllers sign the new binding |
| Same key in two confirmed sessions with two bindings | red, member suspended until a controller confirms |
| Connection from a new network | yellow note |
| Controller suspended | red, with who suspended it and when it ends |
| Objection | red, both controllers suspended until recovery |
| Controller dormant | grey, `dormant since <date>` |
| Attestation not in the chain after 1 h | red on that controller's UI |
| Manifest change pending | yellow, with the members that have not signed |
| Confirmation deadline passed, or a rejection | red, with the host; blocks only changes that need a local person |
| Fork: two conflicting versions on the same parent | red, member frozen, both versions shown |
| Host head lags the controller's head for more than 5 minutes | yellow |
| No head beacon on a host for 10 minutes | red; the host refuses writes |
| Rules shown do not match the host's statement | red; the UI signs no write for that host |
| Write rate limit hit | yellow, with the key |
| Ledger of a host rolled back (lower counter or broken chain) | red |
| Recovery pending | red on every member, with the time left and the veto action |
| Protocol version too old | yellow; the host is read-only |
| Manifest version cannot be decoded | red; the host freezes |
| Clock skew over 60 s | yellow |
| Drift (local changes since the baseline) | yellow, with who and when, and a diff view |
| Snapshot of a host over the update limits | yellow; the relay sends it without flows |
| Log of a host incomplete (the relay's queue was full) | yellow, with the count of dropped events |
| A value in the hub store fails its check (tag or format) | red, with the member or the fleet; a member with a damaged timestamp is refused until `sockowl-hub reset-timestamp` |

- The problems are shown in three places: on the node in the fleet graph,
  in a Problems list (one line per problem, newest first), and as an alert
  through `sockowl-notify`. Grey states raise no alert.
- A problem disappears only when its cause is gone. Example: the host is
  back online, or a new membership is signed.
- An offline host stays in the fleet and stays red. Removing it is a
  manual action, signed by one controller, shown in the Problems list and
  the audit log. sockowl never removes a host after a timeout.

### Local rule changes and drift

A person on a host may still change its rules locally: in the local UI,
with `sockowl` on the local socket, by answering a local ask prompt, with
learn mode, or by editing `rules.toml`. The fleet must see this, and a
controller must be able to diff it.

- Drift covers only `rules`, `default` and `limits`, the same scope as
  the revision. `auto` entries (end of a timed rule, blocklist reload)
  are not drift.
- Baseline: each host keeps the rule set that a controller last accepted.
  The host signs it (`sockowl/baseline/v1`) with the revision and the
  controller's name.
- When a controller's write is applied, the host moves the baseline by
  the same change, in the same ledger entry. Local changes that were
  already there stay drift.
- Every rule change on a host gets a ledger entry: time, class, origin
  (`local:<user>`, `ask:<user>`, `learn:<user>`, `file`, the controller's
  name, or the cause of an `auto` change), and the rule before and after.
  The entries form a hash chain, and each one is signed with the host key.
- The host sends new entries to the hub at once. The hub stores them. An
  entry that the hub already has cannot be changed later on the host
  without the hub seeing a broken chain.
- An edit of `rules.toml` outside sockowl is found when the daemon loads
  the file (on start, on reload, and by a file watch). It is logged as
  `origin: file` with the diff, because the user is not known. The file
  is not drift when its rules equal the fold at the revision named in its
  first line: then it is either the current file or one that a crash left
  behind between steps 5 and 6 of the write transaction, and `sockowld`
  writes it again from the current fold. So its own writes and a crash
  never show as drift.
- A host has drift when it has `local` or `file` entries after its
  baseline:
  - a yellow problem: `web2: 3 local rule changes by j since 14:02`
  - a yellow mark on the node in the fleet graph
  - an alert through `sockowl-notify` on the controllers' machines
- Diff view: a key on a drifted host in the fleet view, or
  `sockowl fleet diff web2`. It shows every rule added, removed or changed
  against the baseline, each with who, when and how (UI, socket, ask,
  learn, file). `auto` changes are listed in grey.
- A controller then decides:
  - accept: `AcceptBaseline { rev }`. The rules at that revision become
    the new baseline. If the revision has moved, the answer is
    `conflict`.
  - revert: `ReplaceRules { base_rev, rules }` with the baseline rules.
    It is a normal signed write, checked and logged like every write.
- Both need the controller key (passphrase).
- A controller may accept drift on its own machine locally: in the local
  UI on the machine where its user member and a host member are the same
  machine. This is the same signed `AcceptBaseline` with the controller
  key, sent on the local socket without the hub. `sockowld` checks it like
  every write, except the head beacon (check 7).
- Nothing is accepted or reverted automatically. The problem stays until a
  controller acts.

Limit: a person with root on the host can change the daemon itself and
send false reports. The hash chain and the copies on the hub show changes
to entries that were already sent, but not a host that lies from the
start. This is the same limit as for every host-based monitor.

### Fleet files on a host

`sockowld` reads two files that the admin puts in `/etc/sockowl/fleet`,
and keeps one file in `/var/lib/sockowl/fleet`:

- `fleet.pin`: the fleet fingerprint (BLAKE3 of the genesis, 64
  lowercase hex digits). This file is the trust root of the host: only a
  manifest of this fleet passes. Without it the host is in no fleet. The
  admin writes it from a trusted source (the output of `fleet init` on a
  controller, compared out of band); `fleet join` (S27) will write it.
- `genesis.manifest`: the signed genesis file from `fleet init`. It is
  only a seed for the first head: it is trusted only after its signature,
  its rules and the pin are checked, exactly as data from the relay.
- `head.manifest` in `/var/lib/sockowl/fleet`: the verified head that
  `sockowld` stored. It is checked again at each start.

Each file is read only if it is a regular file, not a symlink, owned by
root and not writable by the group or others, in a directory with the
same rules. So the relay user, which writes nothing there, cannot change
what root trusts.

### Out-of-band delivery

Some changes must reach a host when the hub cannot deliver them: the hub
is gone, has moved, or holds them back.

- `sockowl fleet apply --file <signed change>`: a local person (uid 0 at
  a TTY) imports manifest versions, a removal, an attestation, a veto, a
  recovery change or a hub move from a file, for example copied over SSH.
  `sockowld` verifies it against its own chain exactly as if it came from
  the relay. A hub key or address move delivered this way rewrites the
  guard entries and the relay address filter.
- `sockowl fleet approve --file <proposal>`: the same for a proposal that
  needs a local person. It writes the signed approval or rejection to a
  file, which the person brings back to a controller.
- `sockowl fleet export --head` on a controller writes the current chain
  for this purpose.

### Recovery

- Lost controller passphrase, with other controllers left: another
  controller suspends the lost one, and after 24 hours all others remove
  it (with 2 controllers, also a local person on every host). The person
  registers again with new keys and is added as a new controller, with the
  local confirmations.
- Dead controller disk: as above. The copies on that disk are lost; the
  hub still has the history.
- All controllers lost, all dormant, or a contest that only recovery can
  settle (an objection, a fork with no signer left): `fleet init` created
  an offline recovery key. It is printed or exported once and kept offline
  (in a file only with an Argon2id passphrase).
  - With `sockowl fleet recover` it signs one recovery change. The change
    adds a new controller, and removes or reactivates the controllers that
    it names. It may also name new hub addresses and a new hub key. The
    recovery key can do nothing else.
  - Time lock: the recovery change waits 72 hours. It is shown red on
    every member and in every UI, with the time left.
  - During the 72 hours, any active controller (not dormant, not
    suspended) can veto it with its controller key. A veto ends the
    recovery. A frozen controller can veto too: recovery outranks the
    fork rules and a veto only stops a change, so whoever holds the
    recovery key cannot block every veto by freezing the controllers
    with a fork.
  - A local person on every host confirms with `sockowl fleet approve`,
    also with `--file` over SSH when the hub is gone.
  - Each host counts the 72 hours on its own clock, from the time it first
    stored the change. A host with a clock problem waits until the clock
    is fixed. A host applies the recovery only when it has confirmed it,
    the 72 hours have passed and it has seen no veto.
  - Hosts that have not confirmed by the end are left out. They do not
    apply the recovery; the new controller removes them, and a local
    person on each one runs `sockowl fleet leave` and joins again.
  - Recovery outranks the fork rules: a frozen member applies it, and it
    ends the fork.
  - After a recovery, the new controller replaces the recovery key with a
    new one.
  - Limit: if the only active controller is the attacker, it can veto
    every recovery. Then a local person on each host runs `fleet leave`
    and starts a new fleet.
- Test: once a year, the UI asks to test the recovery key. `sockowl fleet
  recover --test` signs a test statement that the controllers check
  against the recovery public key; nothing changes. The UI then proposes
  to rotate the recovery key (all active controllers sign).
- Dead hub disk: `sockowl-hub backup` writes the fjall store
  (encrypted with the hub disk key) to a file. Keep the hub disk key with
  its passphrase and the hub Noise key in a separate offline backup.
  Restore both on the same or a new controller machine.
  - A restore never rolls back the manifest chain. Members refuse a head
    that is older than their own, so the restored hub fetches the newer
    versions from the members and verifies them before it serves anything.
  - Without the key backup, the hub gets new keys. Moving the hub to a new
    key needs all active controllers and a local person on every host;
    the change reaches the hosts with `fleet apply --file` or through a
    second hub address. History is lost; the ledger is rebuilt from the
    controllers' copies.
- A host whose `/var/lib/sockowl/fleet` is restored from an old backup
  gets the newer manifest versions from the hub at its next connect. Its
  ledger counter goes back, which the hub shows as a red "ledger rolled
  back" problem.
- Last resort on a host: a local person runs `sockowl fleet leave`. It
  removes the fleet config, the guard entries and the relay, and the host
  works alone as today. The host can then join another fleet, or the
  person runs `sockowl fleet init` to start a new fleet. The old fleet
  shows the host as offline until a controller removes it.

## Phase 2 – The UI with many hosts

- The UI connects to the hub with a Noise session (`UiToHub`,
  `HubToUi`), or to the local socket for one machine. A host that goes
  away is shown as `offline since 14:02`, or grey when it is sleeping.
- Every table gets a `host` column when more than one host is shown.
  Filter by host with a key, for example `H`. Total view merges all hosts;
  single view shows one host.
- Rules are made on the host of the selected row, only by a controller,
  and every write is signed (see "Signed writes"). A new action
  `copy rule to all hosts` sends the same rule to each host and shows the
  result per host.
- Ask prompts from remote hosts appear only for controllers, with the
  host name in the prompt.
- `sockowl-notify` can watch the hub too, with a user member key.

### Fleet graph

A new tab in the style of today's connection graph, with the same layout
code and animation:

- One node per machine. Colors as in the color table under "Member
  states". A controller's machine has a marker.
- An edge between two of your machines when they talk to each other. The
  edge shows the rate and moves like today's edges. Both programs are
  named in the details.
- The hub links (which machine is connected to the hub) are thin dashed
  lines.
- Each machine has one `+n external` node for its traffic to the outside.
  Enter on it expands it into the destinations, as the graph does today.
- Enter on a machine opens the normal views for that machine.
- With phase 3, a time key steps back through history (last hour, last
  day), so you can see how the topology changed.

## Phase 3 – The hub with history

- `sockowl-hub` runs on a controller's machine as its own user
  `sockowl-hub`, without root.
- It stores connections, DNS answers, listeners, alerts, ledger entries
  and manifest events in fjall (see "Storage"), each value encrypted with
  a key from the hub disk key, with a retention time (for example 30
  days) for the telemetry streams. The history view is a projection. Capture data is never
  stored.
- Remote strings are stored as raw bytes. They are cleaned when they are
  shown (see "Untrusted data from hosts").
- The ledger copies on controllers start in phase 1b. Copies of the
  history are in "Later".
- `sockowl-hub backup` and restore: see "Recovery".

## Phase 3b – Site aggregators: one point of entry

Machines in one network (a site: an office, a rack, a home network) do not
each connect to the hub. They connect to one aggregator in their own
network. The aggregator keeps one connection to the hub. Below about 5
hosts per site, direct connections are simpler.

```
 site-a (LAN)                         controller machine
 web1 --+
 web2 --+--> aggregator-a  ==one Noise connection==>  sockowl-hub
 db1  --+
```

### The aggregator forwards, it does not read

There are two ways to build an aggregator:

- A: it decrypts the host data, merges it and encrypts it again. Then it
  can read and fake everything, so it must be fully trusted and becomes a
  prime target.
- B: it forwards the hosts' encrypted sessions without the keys. It cannot
  read or change anything. It can only drop or delay messages, and the hub
  sees that.

Choose B. The aggregator gives one point of entry, but no new trust.

How B works:

- The aggregator is a host: it runs `sockowld` and `sockowl-relay` for its
  own data, and `sockowl-aggregator` for the forwarding (see "Process
  layout").
- Admission: each host first opens a light Noise session to the
  aggregator (IK, with the aggregator key from the manifest). It carries
  no data, only the admission. The aggregator checks the host key against
  its host list in the verified manifest that `sockowld` gives it. An
  unlisted key is refused, so the LAN hop is authenticated.
- Each host then has its own Noise session with the hub, as in phase 1.
  The session runs inside the aggregator's connection on its own channel
  number. The aggregator sees only the channel number and the padded size
  of each message.
- The aggregator tags each channel with the host key from the admission.
  The hub accepts the channel only if the inner initiator key equals that
  tag and the manifest lists that host for this aggregator. So an admitted
  host cannot take another host's channel. One channel per host; the hub
  refuses channels beyond the manifest hosts of the aggregator.
- Outer layer: aggregator to hub, Noise, authenticated with the
  aggregator's key. Inner layer: host to hub, Noise, authenticated with
  the host's key. The overhead is about 20 bytes per message.
- Signed writes go from the hub to the host inside the host's own session.
  The aggregator cannot add or change requests.
- Each inner session has sequence numbers and a heartbeat every second.
  When the aggregator drops, holds back or reorders messages, the hub
  creates a red problem for that host. The hub also measures the delay per
  inner session; a delay over a set limit is a yellow problem, so an
  aggregator that delays just below the offline time is seen.
- Limit: the aggregator learns the hosts' LAN addresses and when they are
  busy.

### The aggregator in the manifest

- Role `forwarder`. The manifest lists for each aggregator the hosts it
  may forward, and for each host the aggregator it uses.
- A host connects only to the aggregator the manifest names for it.
- Adding an aggregator or moving a host to another one needs the
  signatures of all active controllers and a local person on every host.
- A `forwarder` has no `view` or `control` rights. It gets no host data
  and sends no requests.
- An aggregator registers like a host (token, code comparison, binding)
  and verifies the manifest itself with `sockowl-fleet`.

### Network rules this allows

- Hosts need no internet access. They can be limited to their local
  network, with one allowed address: the aggregator.
- The fleet guard entries (see "Fleet guard entries") keep the aggregator
  and hub ports open, so sockowl never blocks its own traffic.
- The hub unit may set `IPAddressAllow` to fixed site addresses where
  they are known. This is an optional setting, because roaming members
  have no fixed address.

### When an aggregator fails

- Aggregator offline: all its hosts show red with the cause
  `via aggregator-a offline`. The Problems list shows one grouped problem,
  not one problem per host.
- One entry point per site is also one point of failure per site. A
  standby aggregator is in "Later". Until then, SSH (phase 0) still
  reaches each host.

### In the fleet graph

- An aggregator is a node. Its hosts are grouped around it.
- The aggregator's link to the hub is one thick line. The host links to
  the aggregator are thin lines.
- Enter on the aggregator collapses or expands its group.

## Phase 4 – Anomaly detection without AI

Plain statistics first. They are cheap, explainable and run offline. Each
finding has a score, a reason in one sentence, and the rows it is based on.
The input is the connection log events of the hosts (see "Wire format over
the network").

Signals, per host and per program:

1. New destination: an address, name, ASN or country that this program
   did not use in the last N days. The hub looks up ASN and country
   itself, with the existing `geoip` feature and its own local database
   files. A host never sends an ASN or a country.
2. New listener, or a known listener on a new port or address.
3. Volume: bytes per program per hour far over its own baseline (median
   plus a multiple of the MAD).
4. Beaconing: connections to the same place at a very regular interval.
   This is a common sign of malware.
5. DNS: names with high entropy, or many failed lookups (DGA-like).
6. Program change: a new hash for the binary at a known path, or a program
   that runs from `/tmp`, `/dev/shm` or a deleted file.
7. Time: traffic at hours when this host is normally quiet.
8. Fleet: one host does what no other host does, for example a new
   country.
9. Trust events: re-registrations, suspended members, failed handshakes,
   new networks.

Findings go to a new Anomalies tab, to the fleet graph (the node gets a
mark) and to `sockowl-notify`. A controller can mark a finding as
`expected`, signed with its controller key (`sockowl/expected/v1`) and
logged. The mark is scoped to one program, one signal and a time span,
and expires (at most 30 days). The baseline learns it.

False-alarm budget: phases 4 and 4b together give at most one false alarm
per host per day after the cold start.

## Phase 4b – A small model for anomalies

An extra signal next to the statistics of phase 4. It does not replace
them, and it never blocks anything.

### Model

- An Isolation Forest, trained without labels. It learns what normal
  traffic looks like on your own machines. A window that it isolates with
  few splits gets a high score. It is a small amount of plain Rust code in
  the trainer, with no ML crate.
- A small autoencoder (about 30 inputs, layers 30 → 16 → 8 → 16 → 30) is
  in "Later". It is added only if the Isolation Forest fails the test
  harness below.

### Input

One vector per program, per host, per window (5 minutes), built from the
connection log events, not from the 5-second flow samples:

- bytes in and out (log scale), number of connections, distinct
  destinations and ports
- new destination, new ASN, new country (0 or 1); ASN and country come
  from the hub's own `geoip` lookup
- entropy of the DNS names, share of failed lookups
- mean and variance of the gaps between connections (beaconing)
- hour of the day as sine and cosine, number of listeners, parent
  process changed (0 or 1), program runs from `/tmp`, `/dev/shm` or a
  deleted file (0 or 1)

Rules for the input:

- The features are numbers computed by the hub from decoded and checked
  data. No raw string from a host goes into the model.
- Every feature is clamped to a fixed range. A window with NaN or
  infinity is refused and counted.
- Per host, the K programs with the most traffic (K = 50) get their own
  windows. All other programs share one window named `other`, so a host
  with 100,000 programs cannot exhaust the trainer.
- Each host has a cap on the windows it adds per day.

### Score and reason

- Score: the isolation score of the window, compared with the scores of
  normal windows of the same program (percentile).
- Reason: the features that isolate the window first, as text. For
  example `bytes_out 40x the learned level, new ASN`. The finding has the
  same form as a phase 4 finding: score, reason, rows.
- The Anomalies tab shows the model score next to the statistical score.

### Training

- It runs in its own systemd unit `sockowl-train`, as its own user,
  without network access, with the hub's sandbox. The hub gives it a
  read-only snapshot of the features over a unix socket; it never opens
  the hub database. No data leaves your machines.
- One model per host. A fleet model is used only for the signal "this
  host differs from the others". It uses robust statistics (median, not
  mean), each host has at most an equal share in it, and hosts with an
  open finding are left out. So a hacked host cannot spoil the models of
  other hosts.
- Cold start: the model needs at least 21 days of data. Until then, only
  the statistics run, and the tab says so.
- Retraining once a week. Windows that a controller marked `expected`
  are added to the training data within the scope of the mark.
- Model files are written by the trainer through the hub and carry a MAC
  made with a key derived from the hub disk key. The hub checks the MAC
  before it loads a model. There is no command to import a model file.

### Poisoning and drift

An attacker can try to shift "normal" slowly until the attack looks
normal. Countermeasures:

- Train only on windows older than 7 days that have no open finding.
- A fixed held-out set of windows from the first 21 days is kept aside.
  After each retraining, the trainer scores it with the old and the new
  model. If the median or the 99th percentile score moves more than the
  limit, this is a yellow problem, and the old model stays active until a
  controller accepts the new one (`sockowl/model/v1`).
- A frozen reference model is trained on the first 21 days. A window that
  the current model accepts but the reference model rejects is reported.
  The reference model and the held-out set are replaced only when a
  controller signs off (for example after a large update).
- Updates and new programs cause false alarms at first. A controller can
  mark a finding `expected` for that program, feature and time span.

### Measuring quality

There are no labels, so quality is measured in the test harness:

- Corpus: recorded connection logs of at least 28 days from at least 5
  hosts of at least 3 kinds (desktop, server, small board).
- Injected cases, added to the corpus:
  - the phase 4 signals: beaconing, a large upload, a new listener, a
    DGA-like DNS pattern, a program run from `/tmp`;
  - feature combinations that the statistics miss: each feature stays
    under its phase 4 limit, but together they are unusual (for example a
    medium upload at a quiet hour to a new ASN).
- Both phases are compared at the same fixed false-alarm budget (see
  phase 4).
- Acceptance: at that budget, phases 4 and 4b together find at least as
  many cases as phase 4 alone, and at least half of the combination
  cases. If the Isolation Forest fails, try the autoencoder. If both fail,
  phase 4b does not ship.

### Not in scope

- No blocking and no rule changes from the model.
- No sequence models (LSTM and similar). Beaconing is found better and
  more simply by looking at the timing of connections directly.

## Phase 5 – AI triage

An AI model explains and ranks findings. It does not detect them in real
time.

- Input: one finding with context: program, parent, destinations, DNS
  names, baseline numbers, and the same events on other hosts.
- Output: a short explanation, a severity (low, medium or high), and what
  to check next.
- Also: a daily summary for the fleet, and questions in plain words
  ("what changed on web2 since yesterday?") answered from the hub's data.

Rules for the AI part:

- Off by default. The model calls run in their own systemd unit
  `sockowl-triage`, as its own user, with its own sandbox, never in the
  root daemon and never in the hub process. The hub talks to it over a
  unix socket and gives it read-only snapshots of the data for one
  finding. A bug in the parser of the model's HTTP answer stays in that
  unit.
- The default backend is a local model behind an OpenAI-compatible HTTP
  endpoint (for example Ollama or llama.cpp server). The data is your
  network metadata. It must not leave your machines unless you configure
  another endpoint on purpose. The config says this next to the setting.
- The model gets no tools and cannot change rules. A suggested rule is
  shown as text. A person applies it with the normal keys.
- DNS names, SNI, process names and command lines can be chosen by an
  attacker to inject instructions into the prompt. Put them in marked
  data fields, limit their length, and never let the answer trigger an
  action.
- The model's output is untrusted text. It goes through the same cleaning
  as remote strings before it is shown or sent as a notification.
- A hostile host can try to steer the ranking. The UI always shows the
  statistical score of phase 4 next to the AI severity, and the list can
  be sorted by the statistical score.
- Rate limit the calls, and cache the answer per finding.

## Untrusted data from hosts

A host only sends data to the hub. A host that is taken over can still
send crafted data. Its goal would be to run code on the hub or on the
machine with the UI. The defense has several layers, so one bug is not
enough.

### 1. Data only, one direction

- Separate message types per direction: `HostToHub` (snapshot, log lines,
  usage, problem reports, acknowledgements, state statements) and
  `HubToHost` (signed requests, manifest changes, beacons). The hub can
  only decode `HostToHub` from a host. A host has no message that asks
  the hub or the UI to do something.
- No field from a host is ever used as a command, a program argument, a
  file path, a URL to open, a template, a storage key or a rule. It is only
  shown, counted or stored.
- Remote strings are held in an opaque wire type (the D1 crate). It can be
  stored and sent back as raw bytes, but it becomes display text only
  through one function that cleans it. A test lists every string field and
  checks that it goes through that type.
- A rule that the user copies from a remote host is built again from the
  typed fields (action, program, address, port), shown in full, and signed
  by the user. The remote text is never copied into a rule as text.

### 2. Strict parsing

- Rust with no `unsafe` code in the decoder.
- Unknown fields are refused. An unknown version is handled as in
  "Event model and message versions": a forever stream stops at that
  event and shows red, telemetry drops it and shows yellow.
- Limits before and during parsing: frame size, total update size,
  string length, list length, and nesting depth. Numbers are checked for
  range (ports, PIDs, byte counts, ages).
- A message that breaks a rule closes the connection and creates a red
  problem for that host. The decoder never panics; a bad message is an
  error value.
- `cargo fuzz` targets for the frame decoder, the snapshot and delta
  decoder, the manifest and CBOR decoder, the frozen removal format, and
  the capture decoder. CI runs them for a short time on each PR.
- `cargo audit` in CI, so a known bug in `serde_json` or `snow` (as the
  stack overflow fixed in RUSTSEC-2026-0650) fails the build.

### 3. Terminal and notification injection

Text from a host ends up in a terminal and in desktop notifications. Both
can be attacked with text alone:

- Terminal: escape sequences can change the window title, write to the
  clipboard (OSC 52), fake lines or, in some terminals, run commands.
  The hub stores raw bytes, so the evidence is kept. Every remote string
  must go through `text::display` when it is shown. Today
  `sockowl-notify` and the status line of the terminal UI do; the rest
  of the terminal UI still uses `text::sanitize` and switches to `display` in its own change, before phase 2 shows
  remote strings. `display` first calls
  `text::sanitize`, which replaces control characters, bidi and zero-width
  characters with `?`. Then `display` replaces U+2028 and U+2029 with `?`,
  cuts long runs of combining characters and cuts a long string in the
  middle, so its start and its end (the file name of a path, the domain of
  a host name) stay visible. Requests carry the `sanitize` form, never the `display` form.
- Signing prompts go further: path fields are shown with every non-ASCII
  byte escaped (see "Signed structures").
- Notifications: the notification server reads markup in the body. Escape
  `<`, `>` and `&` in every remote string before `sockowl-notify` sends
  it. Write URLs without a scheme so the server does not make them links.
  Notifications have no actions that run commands.
- Logs: newlines are removed before a remote string goes to the journal,
  so a host cannot fake a log line. A storage key is built only from the
  checked stream id and `seq`, never from remote text, and every stored
  value is a CBOR envelope that the strict decoder accepted.

### 4. The AI part

- Remote strings go to the model in marked data fields, cut to a length.
- The model has no tools. Its answer is cleaned, shown as text and never
  parsed into an action.

### 5. Containment if all of the above fails

- The hub runs as its own user without root, with a systemd sandbox:
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `MemoryDenyWriteExecute`, `RestrictAddressFamilies=AF_UNIX AF_INET
  AF_INET6`, `SystemCallFilter=@system-service`, and
  `SystemCallFilter=~execve execveat` (one `~` for the whole list; a
  second `~` would name an unknown syscall that systemd skips) so the hub
  can never start a program. A test checks that `execveat` is blocked in
  the hub unit. It may write only to its state directory.
- AI triage and the 4b trainer are separate units (`sockowl-triage`,
  `sockowl-train`) that systemd starts, not the hub. Each has its own user
  and sandbox, gets read-only snapshots over a unix socket, and cannot
  open the hub database. The trainer has no network; triage may reach
  only the configured model endpoint.
- Memory and CPU limits per host in the hub, and `MemoryMax=` for each
  unit, so a host cannot exhaust the machine.
- The UI talks only to the hub, through a Noise session. The UI applies
  the same cleaning again, so a bug in the hub does not reach the terminal
  unfiltered.

## Security review points

- Threat model: stolen user key, stolen request key (narrowing writes
  only), stolen host key, stolen controller key file, one taken-over
  controller, a hostile host in the fleet, a network attacker, and a
  compromised hub machine (a compromised controller: reads everything,
  acts as that controller; cannot act for the other controllers or change
  the manifest alone; can drop and delay, which is shown).
- The hub and the UI treat snapshots from hosts as untrusted input: size
  limits, cleaning at display, no panics.
- Fuzz tests for every decoder listed above.
- Signed structures: context prefix, deterministic CBOR maps, stored as
  signed, writes bound to content.
- Key files: check modes at start and refuse a secret key that others can
  read.
- Audit log in the journal: every connection, handshake failure, write
  request, manifest change, suspension, objection, veto, attestation,
  dormancy and removal, with the member name.
- An external review of phase 1 and 1b before a release.

## Tests, acceptance and metrics

### Test strategy

- Multi-node harness: network namespaces (or containers) on one CI
  machine with a hub, 3 hosts, an aggregator and 2 controllers (a variant
  with 3 controllers for the contest rules). Each node runs the real
  binaries; the eBPF part is replaced by a fake monitor where a kernel is
  not available.
- Fault injection: drop, delay, reorder and replay messages; kill the hub,
  the relay and the aggregator; restart `sockowld`; cut the network
  between nodes.
- Clock skew: move a node's clock by minutes and days, and check expiry,
  dormancy, suspension end, the recovery time lock, the skew problem and
  the TAI64N check.
- Classification test: every `Request` variant, and for rule writes every
  kind of resulting diff, is checked against the allowlist in "Signed
  writes".
- Fuzzing: the targets in "Strict parsing".
- Golden files for the wire format and for every signed structure.

### Acceptance criteria per phase

| Phase | Done when |
|---|---|
| D1 | wire types in their own crate; golden files pass; no behavior change |
| 1 | relay and minimal hub pass snapshots between namespaces with the static genesis manifest; replayed message 1 is refused, also after a hub restart; `sockowld` has no listening socket; fleet guard entries keep the session up with a deny-all rule and ask mode; outbound fleet entries are `DIR_OUT` only: an inbound SYN from `hub_ip:7466` to port 8080 is denied; the relay gets no group rights on the socket; the minimal hub keeps proposals, heads and timestamps over a restart; budgets: an idle host sends at most 1.5 KB/s, the relay uses at most 1 % of one core and 30 MB of memory |
| 1b | unsigned or wrongly signed writes are refused; a write that is not narrowing is refused without the controller key; `RemoveRule` with a wrong hash and an ask answer with another program or destination are refused; a write with a stale head, without a beacon for 10 min, or replayed after a daemon restart is refused; the rate limit holds; two controllers on the same `base_rev` give one `applied` and one `conflict`; two answers to one ask: the first wins; a `rules.toml` edit, a local ask answer and a learned rule show as drift with a diff; the end of a timed rule raises no counter; `AcceptBaseline` raises the counter; the UI flags rules that do not match the state statement; removing the last controller is refused; removing a controller before 24 h of suspension is refused; an objection suspends both; a suspension ends after 48 h by the host clock; the cool-down holds; with 2 controllers a removal waits for every host; a controller without attestation for 30 days is dormant and its signatures are refused; reactivation needs new keys; rebase keeps signatures only while the preconditions hold; a proposal expires after 7 days; a host without answer is red after 7 days; different orders are not a fork; conflicting versions freeze members; an equivocation proof suspends the signer; a frozen member suspends controller-removal targets instead of removing them; recovery: a veto stops it, without veto it applies after 72 h on confirmed hosts, unconfirmed hosts are left out; `fleet apply --file` delivers a hub move; a host that cannot read a newer version applies a removal in the frozen format; replaying a ledger stream gives the host's signed rule-set hash; every golden file of every type and version decodes and upcasts; a lower floor is refused; a gap in a stream is filled before anything is applied; a removed or dormant controller cannot read ledger copies of a later epoch; a hub that swaps keys at registration gives a different code; usability: adding a host takes at most 4 actions plus one signature per other controller, the weekly routine at most 1 action per controller, and a sleeping laptop raises no alert |
| 2 | UI shows 3 hosts merged and single from per-host `HubToUi` deltas; `copy rule to all hosts` shows per-host results; fleet graph colors match the color table, including sleeping and dormant |
| 3 | history survives a hub restart; backup and restore never roll back the manifest head; no stored value is readable without the disk key passphrase; deleting the projections and building them again from the streams gives the same history; budget: the hub uses at most 10 % of one core for 50 hosts |
| 3b | an unlisted host is refused by the aggregator; a channel whose inner key differs from its admission tag is refused; a channel for a host of another aggregator is refused |
| 4 | each signal has a test with recorded data and a reason text; an `expected` mark works only within its scope and ends at its expiry |
| 4b | at the shared false-alarm budget: phases 4 and 4b together find at least as many cases as phase 4 alone and at least half of the combination cases; NaN windows are refused; a model with a wrong MAC is not loaded; a large model change waits for a controller |
| 5 | model output with escape sequences is shown cleaned; statistical score is shown next to the AI severity; the triage unit cannot open the hub database |

### Fleet metrics

The hub exposes, per member and in total: open sessions, handshakes and
refused handshakes, update lag (receive time minus age), pending proposals
and their age, head lag per host, time since the last beacon per host,
dropped or refused messages, refused writes by reason, bytes per second
per host, and the size of the database. `sockowl fleet status` prints
them.

## Compatibility with the current system

All of this is opt-in. A machine that never joins a fleet keeps working
as today. These parts do not change: the eBPF programs, the rule engine on
one machine, the rule layout in the kernel, `--local` mode, and the rule
that the root daemon never listens on the network.

### What breaks

1. Protocol. D1, the four network message types, the hello message and
   the new requests raise `proto::VERSION` and rewrite the golden file
   `sockowl/testdata/wire-requests.jsonl`. An old UI or `sockowl-notify`
   against a new daemon is refused, as with every version change today.
   Daemon, UI and notifier must be updated together.
2. Log and Usage tabs. The UI reads `--log` and `--usage` from local
   files today. These move into the protocol. The flags stay only for
   `--local`. Scripts that pass them to the TUI break.
3. Ids. `RemoveRule(u32)`, the row ids and the graph keys are unique on
   one machine only. Every request and every key gets a host part.
   `RemoveRule` and rule edits also carry the hash of the rule. `Answer`
   also carries the program path and the destination. Ask ids become
   (boot nonce, counter). This touches `Client`, `App`, the graph
   selection, the rule menu and `ask.rs`.
4. Rule origin. `Rule` has `comment` but no field for who made it. Add an
   `origin` field (local user, ask, learn, file, or controller name) for
   the ledger and for "copy rule to all hosts". `rules.toml` without the
   field must still load; a missing field means `local`.
5. Packaging. New system users `sockowl-relay`, `sockowl-aggregator`,
   `sockowl-hub`, `sockowl-train` and `sockowl-triage`, new units, key
   files in `/etc/sockowl/fleet/`, state in `/var/lib/sockowl/fleet`. New
   dependencies: `snow`, `ed25519-dalek`, an HPKE crate, `ciborium`
   (CBOR), `blake3`, `fjall` (storage), `chacha20poly1305` (values at
   rest), `argon2` and `zstd`. No C database library. Phase 4b adds no
   crate. The arm64 CI build, the .deb and the PKGBUILD must handle them.
6. `sockowld` links `sockowl-fleet` (CBOR, BLAKE3, Ed25519) to verify the
   manifest and signed writes, and `fjall` for its ledger. The root daemon gets more code, but no network code.

### What changes in behavior

7. Local control on a fleet host. Today every member of group `sockowl`
   can change rules through the local socket. This stays. Each local
   change, local ask answer and learned rule is logged and reported, and
   the host shows as drifted with a diff until a controller accepts or
   reverts it (see "Local rule changes and drift").
8. The relay on the socket. `allowed()` gets a third case, checked before
   the group check: the peer uid `sockowl-relay` may send read requests,
   manifest data and writes with a valid signature only. The peer uid
   `sockowl-aggregator` may only read the verified head.
9. Requests. New `ReplaceRules { base_rev, rules }`,
   `AcceptBaseline { rev }`, a request that delivers manifest data and a
   read request for the verified head. `StartCapture`, `CheckPorts`,
   `ScanDevices` and `WakeDevice` become write-class. Every write from the
   fleet carries the target host id and a signature.
10. Ask mode. Prompts can come from remote hosts, and more than one
    controller can answer. The first valid answer wins, by the check in
    "The ledger and concurrent changes". The ask timeout runs on the host,
    so a host never waits for the network: no answer in time means the
    default action, as today. A local answer is now a `local` ledger
    entry and shows as drift.
11. Learn mode. Rules that learn mode adds are `local` ledger entries and
    show as drift.
12. Fleet guard entries. The relay, the aggregator and the hub get entries
    in the existing `GUARD` map, built from the verified manifest, with an
    explicit direction. They use no rule slots and need no change to the
    rule layout. The Rules tab shows them as `guard (fleet)`. A
    `local_port` field in `Match` is not needed.
13. Snapshots. The relay is one of the 16 clients (`MAX_CLIENTS`). It
    reads full snapshots like any client; deltas exist only between relay,
    hub and the fleet UI. `Client::apply` for the local socket does not
    change; the fleet UI keeps one state per host.
14. Time. Hosts keep sending ages. The hub stamps receive times. Wall
    clock is used only for expiry, dormancy and time locks, and needs NTP
    (the clock skew problem).

### What must stay the same, with a test

- M11: the daemon maps a shown (sanitized) program path back to the real
  path. This stays for the local UI. For remote rules, the hub keeps the
  raw bytes, and the UI builds the rule from the raw value, not from the
  shown text. The daemon on that host then gets the real path, and the
  back-mapping is not needed. A test covers both paths.
- The root daemon never opens a network socket. A test checks that
  `sockowld` has no listening TCP or UDP socket.
- A machine without a fleet config starts no relay and opens no port.

### Migration order

1. Release with D1 and the new wire types, still without network code.
   The protocol version goes up once.
2. Logs and usage over the protocol; `origin` field in rules; ask ids;
   new requests.
3. Relay, hub and fleet as new packages or a new cargo feature. Existing
   installs get them only when the admin enables them.

## Order and size

| Step | Depends on | Size |
|---|---|---|
| 0 SSH docs | – | small |
| D1 wire crate | – | medium |
| 1 relay, Noise, wire format, guard entries, minimal hub with its store, static genesis manifest | D1 | large |
| 1b manifest chain, signed writes, control, contests, dormancy, registration, recovery, out-of-band delivery, ledger copies with epoch keys | 1 | large |
| 2 multi-host UI (`HubToUi`) and fleet graph | 1b | large |
| 3 hub history (fjall projections), backup | 1b | medium |
| 3b site aggregators | 1b | medium |
| 4 statistical anomalies | 3 | medium |
| 4b Isolation Forest for anomalies | 4 | small to medium |
| 5 AI triage | 4 | small to medium |

The minimal hub of phase 1 is enough for phases 1b, 2 and 3b. Only
history, the time key in the fleet graph, and the analytics need phase 3.
Phase 1b is the largest step; a fleet with one controller can be shipped
and tested first, because it needs none of the contest rules.

## Later

These are out of scope now. Each one comes only when it is needed:

- A standby aggregator per site (phase 3b), with failover after 10 s.
- MLS (RFC 9420) instead of HPKE per controller, for many controllers.
- TPM support: a `tpm` binding level, keys sealed to the TPM, the
  `tss-esapi` dependency as a cargo feature, and the grey "weak binding"
  note for `file` members. Until then: `file` binding and passphrases.
- FIDO2 tokens for controller keys (`sk-ssh-ed25519` envelope). Until
  then: controller keys in passphrase-protected files.
- Cookie and `mac2` under load, as in WireGuard. Until then: `mac1` and
  rate limits.
- Replication of the history to other controllers. The ledger copies stay
  in phase 1b.
- The autoencoder of phase 4b, only if the Isolation Forest fails the
  harness.
- Verification of manifest data in a separate sandboxed helper of
  `sockowld`.
- Decoding in the hub in a separate child process with an even stricter
  sandbox (seccomp with only read, write and exit), like OpenSSH does.
- SQL queries over the history: SQLite can be added as a read-only cache
  built from the fjall streams, like any other projection. The streams
  stay the truth.

## Decisions so far

- Both the hub and the multi-host UI are wanted (2026-12-26).
- Control is set explicitly per member in the signed manifest. Every
  write is signed by a controller's request key and checked by `sockowld`
  on the target host (2026-12-26).
- Changes that give rights need the signatures of all active controllers.
  A local person on every host confirms only the addition of a controller
  or a forwarder, a hub key move, a controller removal with 2 controllers,
  and a recovery. A host that does not answer within the deadline is red
  and can be removed by hand (2026-12-26).
- A controller is removed only after a suspension that is at least 24 h
  old, by all controllers except the target, suspended ones included. The
  target may object; an objection suspends both and only recovery settles
  it. With 2 controllers, a removal also needs a local person on every
  host. One active suspension per controller, and a 7-day cool-down per
  target. A controller can always remove itself; the last controller can
  never be removed. Removing an ordinary member needs one controller and
  can be undone for 24 h (2026-12-26).
- Controllers never expire. A controller without a liveness attestation
  for 30 days is dormant: it stays in the manifest, but cannot sign, write
  or vote, and does not count. Reactivation within 180 days needs a sync,
  new keys, the binding check and all active controllers with a code
  comparison; after 180 days it is a new controller. Hosts enforce
  dormancy themselves (2026-12-26).
- Hosts and users without `control` expire after 90 days and are renewed
  in one weekly batch with one passphrase per controller (2026-12-26).
- Recovery is time-locked for 72 h, shown red to everyone, and every
  active controller can veto it. Hosts that do not confirm are left out
  and join again. `fleet apply --file` and `fleet approve --file` bring
  signed changes to a host over SSH. Recovery outranks the fork rules. The
  recovery key is tested and rotated once a year. The manifest may list
  several hub addresses (2026-12-26).
- The hub is a trusted reader. It runs only on a controller's machine,
  encrypts its data with a disk key behind a passphrase (or LUKS), and a
  compromised hub machine is a compromised controller. Epoch keys protect
  only the ledger copies on other controllers (2026-12-26).
- Every machine registers with a one-time token and a code comparison over
  the keys that the controllers sign, and must register again when its
  keys change.
- Not every machine has a TPM. The TPM is never required, also not for
  controllers. Now there is only the `file` binding; TPM support is in
  "Later" (2026-12-26).
- A request key alone may only narrow access (allowlist). Every other
  write needs the controller key. Writes are bound to content (rule hash,
  program and destination of an answer) (2026-12-26).
- Sites get aggregators that forward the hosts' encrypted sessions
  without reading them, with an authenticated admission session
  (phase 3b). Padding stays; only numbers are compressed (2026-12-26).
- Fleet traffic is kept open with `GUARD` entries, not rules. Outbound
  entries are `DIR_OUT` only (2026-12-26).
- An offline host is shown red and stays in the fleet. Removing it is a
  manual action signed by a controller. The same holds for every other
  trust problem: it is shown until a person acts, and nothing is fixed
  automatically. A sleeping host is grey, not red (2026-12-26).
- Local rule changes on a fleet host stay allowed, also local ask answers
  and learn mode. They are logged in a signed hash chain, flagged as drift
  for the controllers, and can be diffed, accepted or reverted
  (2026-12-26).
- Concurrent changes: optimistic concurrency per host with `base_rev`. The
  second controller gets a conflict with the current signed rule set and
  decides again. The first valid ask answer wins. Only the end of a timed
  rule and a blocklist reload are `auto` and do not raise the counter
  (2026-12-26).
- Scope: standby aggregator, MLS, TPM, FIDO2, cookie and `mac2`, and
  history replication are in "Later". Phase 4b starts with an Isolation
  Forest only (2026-12-26).
- All communication is event sourced, with a version per message type
  that only grows, a manifest floor that only rises, and upcasters for
  old events (2026-12-26).
- Every stateful part is a state machine with a bit-mask transition
  table and typestate in Rust; transactions are local to one stream
  writer, and the atomic window is one compare, one append and one
  fsync before the kernel table flip (2026-12-26).
- Accepted limits (2026-12-26): if an attacker is the only active
  controller left, it can veto every recovery; the way out is
  `sockowl fleet leave` on each host and a new fleet. A compromised
  controller that also runs the hub can keep one host's manifest head
  behind; that host shows "head lags" after 5 minutes.
- Hashing and encoding (2026-12-26): BLAKE3 for every hash (event `prev`,
  rule-set hash, fleet fingerprint, manifest chain, join code), and
  deterministic CBOR with the `ciborium` crate (definite lengths, sorted
  map keys, shortest integer form).
- State word (2026-12-26, widened after review round 3): one bit per
  state also for liveness (3 bits). Membership bits 0 to 8 (with
  `EXPIRING` and `EXPIRED`), liveness bits 9 to 11, flags bits 12 to 15
  (`DRIFT`, `PENDING_CHANGE`, `FROZEN`, `RECOVERY_PENDING`), role bit
  16 (`CONTROLLER`); a `u32` with 15 reserved bits.
- Network encoding (2026-12-26): length-prefixed CBOR envelopes inside
  Noise messages, no JSON on the network. The local unix socket keeps
  JSON lines for now.
- Storage (2026-12-26): fjall for the event streams and the projections,
  on the hub and for the ledger on hosts; per-value XChaCha20-Poly1305
  (192-bit random nonce) on the hub with a subkey of the hub disk key;
  batches with one `SyncAll`
  commit. No SQL database; an SQL read-only cache is in "Later". See
  "Storage benchmark".
- Host ledger encryption (2026-12-26): the ledger on each host is
  encrypted, not only signed, so no one can read the rule history from
  the disk. The key is sealed with `systemd-creds` (TPM2 if present, else
  the root-only host secret, no PCR binding), so hosts start unattended
  and offline. `sockowld` decrypts it itself, so a broken key leaves a
  working local firewall. No passphrase at boot and no network unlock.
  On fleet hosts `rules.toml`
  becomes 0600. Accepted limit: root on the running host can read it, and
  without TPM2 and LUKS a stolen disk exposes it.

## Open questions

Only tuning values are open. Each one is a setting with the default named
in this plan, to be checked in the harness and on a busy host:

- padding size classes and the flow send rate
- confirmation deadline (7 days), proposal expiry (7 days) and the head
  lag limit (5 minutes)
- write expiry (at most 5 minutes), the write rate limit (30 per minute
  per request key) and the aggregator delay limit
- beacon interval (1 minute) and the beacon window (10 minutes)
- suspension length (48 hours)
- the traffic and CPU budgets in the acceptance table
- phase 4b: K (50 programs), the window cap per host, the feature ranges,
  the model change limit, and the corpus size (28 days, 5 hosts)
