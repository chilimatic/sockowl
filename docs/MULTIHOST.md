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
| host | A member that runs `sockowld` and `sockowl-relay` and sends its data. |
| user | A member for a person's account that runs the UI. One machine can have a host member and a user member. |
| hub | `sockowl-hub`. It runs only on a controller's machine, accepts all sessions, keeps history and forwards signed writes. There is one hub per fleet. |
| aggregator, forwarder | A machine with role `forwarder` (phase 3b). It carries the encrypted sessions of the hosts of one site to the hub and cannot read them. |
| controller | A user member with role `control`. It may write rules and it signs manifest changes. |
| controller key | Ed25519 key of a controller on a FIDO2 token or in a passphrase file. It signs manifest changes and writes that widen access. Each use needs a touch or the passphrase. |
| request key | Ed25519 key of a controller that signs every write request. It may stay unlocked while the UI runs. |
| role | `view`: may read fleet data in a UI session. `control`: may read, write and sign manifest changes. `forwarder`: carries sessions, reads nothing. A host without a role only sends its own data. |
| local person | uid 0 at a TTY that runs `sockowl fleet approve` or `sockowl fleet leave`. Never the relay, never a member of group `sockowl`. |
| manifest | The signed list of members. Each version names its parent, so the versions form a hash chain. The newest accepted version is the head. |
| ledger | The manifest chain plus, for each host, the hash-chained log of its rule changes, signed by the host. |
| revision | Counter and hash of the last ledger entry of one host. It covers `rules`, `default` and `limits`. |
| baseline | The rule set a controller last accepted on a host. |
| drift | Local or file changes on a host since its baseline. |
| epoch | The time between two manifest versions that change the set of controllers. Each epoch has its own key for the copies of data that are replicated to controllers. |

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
  signatures of all controllers. Adding a controller or a forwarder also
  needs a local person on every host.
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
  `GuardKey::local_tcp`).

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
reach one host when the hub is down.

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
- Every UI, also the one on the hub machine, opens a Noise session to the
  hub with its user member key. The hub checks the role of that member in
  the manifest for every request. A second controller reaches the hub in
  the same way over TCP. Local UIs use the hub's unix socket as transport,
  with the same Noise session on top.

## Phase 1 – Keys, transport, relay and a minimal hub

### Process layout

The root daemon must not touch the network. `sockowl-relay` does that:

```
hub --Noise over TCP--> sockowl-relay --unix socket--> sockowld (root)
```

- `sockowl-relay` runs as its own user `sockowl-relay`. It is in group
  `sockowl` only to open the socket. It has a strict systemd sandbox
  (`ProtectSystem=strict`, no capabilities, `IPAddressAllow` set to the
  hub or aggregator address from the manifest).
- `sockowld` identifies the relay by the peer uid of the socket
  (`SO_PEERCRED`). From that uid it accepts only read requests and write
  requests that carry a valid controller signature (see "Signed writes").
  The relay can never approve a manifest change and can never use the
  host key.
- A bug in the network code therefore gives an attacker the rights of the
  relay: read the host's data and pass on writes that a controller signed.
- Before the handshake has proved the peer's key, the relay parses only
  handshake bytes.
- The relay is off by default. It starts only after the host has joined a
  fleet (see registration below).

### Keys and who holds them

Every key has one purpose. A key that signs one kind of structure never
signs another kind (see "Signed structures").

| Key | Purpose | Owner uid | Process | Path |
|---|---|---|---|---|
| host Noise key (X25519) | transport host to hub | root file, given to `sockowl-relay` | `sockowl-relay` | `/etc/sockowl/fleet/relay-noise.key` (root 0600), passed with systemd `LoadCredential=` |
| host key (Ed25519) | ledger entries, signed acks, revision and head statements, local approvals | root | `sockowld`, `sockowl fleet approve` | `/etc/sockowl/fleet/host.key` (root 0600, sealed to the TPM where present) |
| hub Noise key (X25519) | transport on the hub side | root file, given to `sockowl-hub` | `sockowl-hub` | `/etc/sockowl/fleet/hub-noise.key`, `LoadCredential=` |
| hub disk key | encrypts the hub database at rest | root file, given to `sockowl-hub` | `sockowl-hub` | `/etc/sockowl/fleet/hub-disk.key`, `LoadCredential=`, sealed to the TPM where present |
| user Noise key (X25519) | UI session to the hub | the person | UI, `sockowl-notify` | `~/.config/sockowl/fleet/noise.key` (0600) |
| request key (Ed25519) | signs write requests | the controller person | UI | `~/.config/sockowl/fleet/request.key` (0600); may stay unlocked while the UI runs |
| controller key (Ed25519) | manifest changes, writes that widen access, fork resolution | the controller person | UI, `sockowl fleet` | FIDO2 token (`sk-ssh-ed25519`), or `~/.config/sockowl/fleet/controller.key` encrypted with a passphrase (Argon2id) |
| data key (X25519, HPKE) | opens the epoch keys of replicated copies | the controller person | UI, `sockowl fleet sync` | `~/.config/sockowl/fleet/data.key`, passphrase (Argon2id). Never the Noise key, never on FIDO2 |
| epoch key | encrypts ledger and history copies on other controllers | – | hub writes, controllers read | stored only wrapped with HPKE for each controller's data key |
| recovery key (Ed25519) | recovery only (see "Recovery") | offline | `sockowl fleet recover` | printed or exported once at `fleet init`; Argon2id passphrase if stored in a file |

- `/var/lib/sockowl/fleet/` belongs to root (0700). It holds the
  accepted manifest chain and the host's ledger.
- The relay writes received manifest versions and proposals only into a
  spool directory `/var/lib/sockowl/fleet-spool/` (owner
  `sockowl-relay`). `sockowld` reads the spool, verifies the chain and all
  signatures itself, and only then stores a version and builds the fleet
  guard entries from it.
- Key files: `sockowld`, the relay and the hub check modes at start and
  refuse a secret key that others can read.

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

- Every signed structure is encoded as deterministic CBOR (RFC 8949,
  core deterministic encoding). The signed bytes are stored as they are
  and never encoded again.
- Every signature covers a context prefix first, then the fleet
  fingerprint, then the structure:

| Context | Signed by | Content |
|---|---|---|
| `sockowl/manifest/v1` | controllers (or recovery key) | a manifest version or a change diff |
| `sockowl/approval/v1` | host key, by a local person | approval of a change diff |
| `sockowl/ledger/v1` | host key | one ledger entry |
| `sockowl/conflict/v1` | host key | a conflict answer with the current rule set |
| `sockowl/baseline/v1` | host key | the baseline after `AcceptBaseline` or an applied write |
| `sockowl/write/v1` | request key (plus controller key for widening writes) | one write request |
| `sockowl/ack/v1` | host key | an ack with revision and manifest head |

- The manifest and the wire messages have a schema version. A decoder
  refuses a schema major it does not know.

### Handshake hardening

The hub port is open to everyone (see "Fleet guard entries"), so the hub
must be cheap to talk to before a peer is known:

- `mac1` and cookie as in WireGuard: every IK message 1 carries `mac1`,
  keyed with the hub's public key, and the hub checks it before any DH.
  Under load, the hub answers with a cookie bound to the source address,
  and accepts message 1 only with a valid `mac2`.
- The payload of message 1 holds only a TAI64N timestamp. The hub keeps
  the last timestamp per member key and refuses a message 1 whose
  timestamp is not greater. A recorded message 1 cannot be replayed.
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

- TCP, default port 7466. Each Noise message carries chunks of JSON lines
  as on the unix socket. Signed structures travel inside as CBOR bytes. A
  large update is split and joined again.
- `sockowld` and the local UI protocol do not change for this. The relay
  reads full snapshots from the daemon, as a local UI does, and computes
  the deltas against the last snapshot it sent. The hub applies the
  deltas. A full snapshot goes out after a connect and after a sequence
  gap.
- Rules, asks, alerts and listeners go out every second. Flows go out at a
  lower rate (default every 5 s), because they change on every tick.
- Logs and usage go over the protocol, not through local files.
- Times: hosts send ages (milliseconds since the event), as `proto.rs`
  does today. The hub stamps each message with its own receive time and
  stores that. Wall clock time on a host is used only for expiry (of
  memberships, invitations and signed writes).
- Time source: every host checks that NTP is synchronized
  (`timedatectl`). The hub compares the host's clock with its own in each
  hello. A difference over 60 s is a yellow clock skew problem.
- Versions: `HostToHub` and `HubToHost` carry a major and a minor
  version. Within one major, a newer minor may add fields, and a decoder
  ignores fields it does not know (no `deny_unknown_fields` across
  minors). A new major is a new set of types. The hub decodes the current
  major and the one before it.

### Fleet guard entries

sockowl must not block its own fleet traffic: not with a deny rule, not
with a blocklist entry, not in ask mode. This uses the existing `GUARD`
map, not rules:

| Machine | `GUARD` entries |
|---|---|
| Host without an aggregator | outbound: hub address, port 7466, TCP |
| Host with an aggregator | outbound: aggregator address, port 7466, TCP; one more for a standby aggregator |
| Aggregator | outbound: hub address, port 7466, TCP; inbound: `GuardKey::local_tcp(7466)` |
| Hub machine | inbound: `GuardKey::local_tcp(7466)` |

- `sockowld` builds these entries only from a manifest version that it
  has verified itself. They change only with a signed manifest change.
  Leaving the fleet removes them.
- They use no rule slots (`MAX_RULES`), and the rule layout does not
  change. No `local_port` field is needed.
- The Rules tab shows them as `guard (fleet)`. A local person cannot
  remove them while the machine is in the fleet, and they are not part of
  the drift check.
- The inbound entry is a local port, like sshd on port 22 today. It does
  not depend on the addresses of the members, so roaming laptops and hosts
  behind NAT work without a manifest change. Noise authentication, `mac1`
  and the cookie protect the port.
- `GUARD` has no program match: every program on a host can reach the hub
  port. That is acceptable, because the hub accepts only members.
- A machine uses only 1 to 3 entries. If a later design needs one entry
  per host address, raise `MAX_GUARD` (64 today, shared with SSH, DNS and
  `guard_ports`).
- The manifest stores the hub and aggregator addresses as IP addresses,
  not names. With names, the relay would need DNS, and a forged answer
  could redirect it. A new hub address is a manifest change.
- Join handshakes arrive on the same port. The hub accepts an unknown
  initiator key only while an invitation is open, and that session may
  only carry the join messages (see "Registration of a new machine").

### The minimal hub

Phase 1 ships a minimal `sockowl-hub`, so that phases 1b and 2 can be
built and tested:

- accept relay and UI sessions, check keys against the manifest
- verify and forward signed writes to the target host
- distribute manifest versions, proposals and approvals, and keep the
  head
- forward snapshots to connected UIs

It has no database, no history and no analytics. These come in phase 3.

### Version skew

- Each side sends its version (major, minor) and a feature list in a hello
  message.
- A host on the previous major is shown read-only, with a note. An older
  major is refused.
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
- valid until
- for aggregators: the hosts they may forward; for hosts: their
  aggregator and standby
- the hub's address and the recovery public key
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
  signatures and rules itself.
- Every hello and every signed ack (`sockowl/ack/v1`) carries the
  sender's manifest head. Each host sends a signed statement of its
  revision and head about once a minute in its snapshot. A controller
  sees the head of every host and compares it with its own. A host whose
  head lags for more than 5 minutes is a yellow problem, so a hub that
  holds back a removal is seen.
- A member that sees two signed versions with the same parent freezes and
  raises a red fork problem, with both versions as proof. While frozen it
  applies the removals of both branches (removing rights is always safe)
  and accepts nothing else.
- Fork recovery: the controllers sign a resolution that names the winning
  branch. It needs the signatures of every controller of the common
  parent, except a controller that one of the branches removes. Members
  then drop the losing branch and continue. Changes on the losing branch
  must be made again.

### Controllers and their keys

- A controller is a user member with role `control`. It has a controller
  key, a request key and a data key (see the key table).
- A controller key is never stored in clear on disk. It lives on a FIDO2
  token or in a file encrypted with a passphrase (Argon2id). Each
  signature needs a fresh touch or the passphrase. Normal use of the UI
  does not unlock it.
- FIDO2 tokens sign `authData || clientDataHash`, not the raw message.
  sockowl uses the `sk-ssh-ed25519` envelope: the signed structure goes
  into the client data, and the verifier checks the whole envelope.
- Each member makes its own secret keys on its own machine, so a secret
  key never travels over the network. The controllers sign the member's
  public keys into the manifest.
- There is no admin key apart from the controllers. The offline recovery
  key can only do what "Recovery" lists.

### Who may change rules

- Only controllers may send requests that change state: rules, blocks,
  profiles, limits, ask answers, `AcceptBaseline` and `ReplaceRules`.
- These requests are also write-class: `StartCapture`, `CheckPorts`,
  `ScanDevices` and `WakeDevice`. They capture payload, scan networks or
  send packets.
- Packet capture needs the separate `capture` right in the manifest. It
  is off by default for every remote member. The hub never stores capture
  data; it only forwards it to the UI that asked. The capture decoder gets
  a fuzz target.
- `view` members get snapshots and logs only.
- Each `Request` variant is marked as read or write in `proto.rs`, with a
  test that fails when a new variant has no mark.
- Every write request is logged on the host with the member name
  (`rule added by laptop-j`). The name comes from the verified signature,
  so it cannot be forged.
- Local changes on a host stay allowed; see "Local rule changes and
  drift".

### Signed writes

Every write is signed end to end. `sockowld` on the target host checks it,
not the hub and not the relay:

- The UI signs each write with the controller's request key over:
  `"sockowl/write/v1" || fleet_fp || target_host_id || base_rev || nonce
  || expiry || request`.
- The path is always UI, hub, relay, `sockowld`. The hub checks the
  signature and the role first, to drop junk early. The relay passes the
  write on unchanged.
- `sockowld` links the `sockowl-fleet` crate. It checks the signature
  against the request key in its own verified manifest head, the role,
  the target host id, the expiry (default 5 minutes) and that the nonce
  was not seen before the expiry. Only then does it check `base_rev` and
  apply the write.
- Writes that widen access also need a touch on the controller key: an
  allow rule without a program or for any address, a default of allow,
  `LoadProfile`, `copy rule to all hosts`, and `StartCapture`. The
  controller key signs the same bytes. For `copy rule to all hosts`, one
  touch signs the list of the request hashes for all hosts, and each host
  gets its request with that list.
- Limit: a controller's request key is unlocked while its UI runs. Malware
  as that user, or root on that machine, can send narrowing writes in the
  controller's name. Every such write is logged with the name, and the
  key can be removed at once.

### Signatures and confirmations

A manifest change names its parent and carries a diff. Who must sign:

| Change | Signatures | Local person on every host |
|---|---|---|
| Add a host or user member without `control` or `forwarder` | all controllers | no |
| Renew a member | all controllers | no |
| Change a binding (re-register on new hardware) | all controllers | no |
| Give or change a role or the `capture` right, except `control` and `forwarder` | all controllers | no |
| Change the hub address | all controllers | no |
| Add a controller (or give `control`) | all controllers and the new controller's key | yes |
| Add a forwarder, or move a host to another forwarder | all controllers | yes |
| Move the hub to a new key | all controllers | yes |
| Remove a member that is not a controller | one controller | no |
| Suspend a controller for 24 h | one controller | no |
| Remove a controller | all controllers except the target | no |
| A controller removes itself | itself | no |
| Fork resolution | see "Ordering and forks" | no |
| Recovery | recovery key | yes |

- The last controller can never be removed, also not by itself.
- A local person confirms with `sockowl fleet approve`, as uid 0 at a TTY.
  It shows the diff, the controllers that signed it and the fleet
  fingerprint. There is no `--yes` option. The host signs the approval
  with its host key (`sockowl/approval/v1`). The local UI cannot approve,
  and the relay cannot approve.
- Deadline: a host that has not answered a confirmation within 7 days is
  listed red. It blocks only the addition of a controller or a forwarder.
  A controller can remove it by hand (`sockowl fleet remove <name>`, one
  signature, logged and shown). sockowl never removes it by itself.
- A change that removes rights is active on each host as soon as its
  signatures arrive. Removing rights never waits, so a stolen key can be
  shut out at once. Every removal and suspension is shown as a red problem
  and logged, so a controller that removes others without reason is seen.
- Pending proposals: when another version becomes the head first, the hub
  rebases every pending proposal onto the new head. The signatures on the
  diff stay valid only if the diff is unchanged on the new head. If the
  new head changed something that the diff touches, or removed a member
  that the diff names, the proposal must be signed again. A signature of a
  removed signer no longer counts. Each proposal has an id and an expiry,
  and the chain records the id, so a signed diff is applied only once.

### Suspending and removing a controller

- One controller can suspend another for 24 hours. The suspended
  controller is shown red. During the suspension, its signatures and its
  writes are refused, except its own removal of itself.
- A change that gives rights and is pending during the suspension still
  waits for the suspended controller. It is not completed without it.
- Removing a controller needs all controllers except the target. With two
  controllers, that is the other one alone. The suspension makes this
  visible for 24 hours before the removal.
- After 24 hours without a removal, the suspension ends. A new suspension
  is a new signed change and is logged again.
- The order in the chain decides: once A has suspended B, B cannot
  suspend A until its suspension ends.

### Adding a new controller

No one can add a controller without every controller and every host
confirming it:

1. The new person registers a user member like every member (token and
   code comparison) and makes its own controller key, request key and data
   key.
2. An existing controller proposes `add-controller <name>` with the new
   public keys.
3. The new controller signs the proposal with its new controller key. This
   proves that it has the key.
4. Every existing controller signs.
5. A local person on every host confirms with `sockowl fleet approve`.
6. Only then is the new controller active. From then on, it must also
   sign every change that gives rights.

What an attacker cannot do with this design:

- With a stolen request key: send writes that do not widen access, in the
  controller's name and logged. Not add a member, not widen access. Remove
  the controller or its key.
- With a stolen controller key file: nothing without the passphrase or
  the token. With both: propose, remove ordinary members, suspend one
  controller. All other controllers must still sign changes that give
  rights.
- With one taken-over controller: it cannot add a controller, a member or
  a forwarder alone. It can suspend others for 24 hours and remove
  ordinary members, and both are shown at once.
- With one taken-over host: it cannot sign for other machines, it cannot
  give itself `control`, and it can only delay additions of controllers
  and forwarders until a controller removes it.
- With the taken-over hub machine: see "Who can read the data".

### The ledger and concurrent changes

The fleet keeps a ledger: the manifest chain, and for each host the
hash-chained change log of its rules. Every controller holds a copy and can
check it.

Each host is the only writer of its own rules, so the host decides the
order of changes. Changes use optimistic concurrency, as in MVCC:

- The revision of a host covers `rules`, `default` and `limits`. Profiles
  count as state under the revision: `LoadProfile` changes the rules and
  raises the revision. The revision is a counter and the hash of the last
  ledger entry. Every snapshot carries it.
- Every write request carries `base_rev` and the target host id.
- The host applies the request only if `base_rev` equals its current
  revision. Then it writes a ledger entry, raises the revision and answers
  `applied` with the new revision, signed (`sockowl/ack/v1`).
- Otherwise it applies nothing and answers `conflict`, with the current
  revision, the full current rule set and the ledger entries since
  `base_rev`, signed by the host (`sockowl/conflict/v1`).
- The second controller sees "did not work", checks the signatures and the
  hash chain, sees what the other controller (or a local user) changed, and
  decides again. It sends a new request on the new revision. Nothing is
  merged automatically.
- Ledger entries have a class: `control` (a signed write), `local` (local
  UI or socket), `file` (an edit of `rules.toml`) and `auto`. Class `auto`
  covers timed and temporary rules that expire, learn mode, ask answers
  given on the host itself, and blocklist reloads. `auto` entries are
  logged, but they do not raise the revision and do not count as drift.
  So the daemon's own changes cause no conflicts.
- `local` and `file` entries raise the revision, so a controller that
  works on an old state gets a conflict and sees the drift.
- `copy rule to all hosts` is one request per host, each with its own
  `base_rev`. The UI shows the result per host: applied or conflict.
  There is no transaction across hosts.
- Ask answers from controllers use the same check, with the ask id
  instead of the revision. Ask ids are (boot nonce, counter), so an
  answer to a question from before a daemon restart can never hit a new
  question. The first valid answer wins. Every other controller gets
  `conflict` with the answer and the rule that it made.
- Manifest proposals name their parent; see "Ordering and forks" and the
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
- The hub database is encrypted at rest with the hub disk key. A stolen
  disk without the key is not readable.
- Epoch keys protect only the copies of the ledger and the history that
  are replicated to the other controllers:
  - Each manifest version that adds or removes a controller starts a new
    epoch. The hub makes a new random epoch key.
  - The epoch key is encrypted with HPKE for each current controller's
    data key and stored with the copy. The data key is a separate X25519
    key, never the Noise key and never on a FIDO2 token.
  - A removed controller never gets the key of a later epoch. Even with
    old copies, it cannot read anything written after its removal.
  - For a few controllers this per-controller encryption is enough. With
    many controllers, MLS (RFC 9420) does the same job with less work per
    change.
- Re-entry: a key that was removed is put on the list of removed keys in
  the manifest and is never accepted again. A machine that comes back must
  register with new keys and all the signatures of a new member.
- Threat: a compromised hub machine can read all current data and the
  history. It cannot write rules (writes need a controller's request key
  and are checked by `sockowld`) and cannot change the manifest (members
  verify every version). It can drop, delay or hold back messages, and the
  head statements and sequence numbers show that.
- Limit: a controller can keep what it could read while it was a
  controller. No design can take that back.

### Registration of a new machine

1. A controller runs `sockowl fleet invite web3`. This prints a token
   string `fleet_fp:hub_noise_pub:secret` (secret: 128 random bits). It
   expires after 15 minutes and works once.
2. On the new machine a local person runs `sockowl fleet join <hub-addr>`
   and pastes the token on stdin. The token is never an argument, so it
   is not in the shell history or the process list. The machine makes its
   key pairs (sealed to the TPM where one exists) and pins the fleet
   fingerprint.
3. It does the IK handshake with the hub key from the token. Only after
   message 2 does it send the join request: its public keys, its binding
   and a proof of the token secret bound to the handshake hash.
4. Both sides run a commit-then-reveal exchange (as in ZRTP): the hub
   sends a hash of its nonce, the new machine sends its nonce, then the
   hub reveals its nonce. A short code of 6 words from a 2048-word list
   (66 bits) is made from the handshake hash and both nonces. A
   man-in-the-middle cannot try many keys to make the codes match, because
   it must commit before it sees the other nonce.
5. The controller compares the code in its UI with the code on the new
   machine and confirms.
6. All controllers sign the new member (see the table above). No host
   needs to confirm a new member.

### Binding and re-registration

Not every machine has a TPM, so there are two binding levels. The manifest
stores the level of each member, and the UI shows it.

- `tpm`: the secret keys are sealed to the TPM. They are unsealed into RAM
  when the process starts. This protects against a copied key file, not
  against root on the running machine. TPM 2.0 has no Ed25519 or X25519,
  so the keys are not used inside the TPM. The binding records the TPM's
  endorsement key, which is a fingerprint, not a proof.
- `file`: the secret keys are in files (root, mode 0600). The binding is
  a fingerprint of `/etc/machine-id`, `/sys/class/dmi/id/product_uuid`
  (where readable) and the root file system UUID. It finds a reinstall or
  a cloned disk on other hardware. It does not stop theft: an attacker who
  copies the key file can also copy these values. The fleet graph shows a
  `file` member with a "weak binding" note.
- The TPM is always optional, also for controllers. A controller without
  a TPM keeps its controller key on a FIDO2 token or in a passphrase file.
- A cloned VM has the same machine-id. When the clone connects with its
  copied key at the same time as the original, the hub sees one key in
  two sessions (suspicion, below). A clone that makes new keys must
  register as a new member.
- At each connection, the member proves its keys and sends its binding. A
  changed binding (new disk, reinstall, keys on another machine) suspends
  the member. A binding change is a controllers-only change: all
  controllers sign the new binding, no host confirms. A member with new
  keys registers again (steps 1 to 6).
- Membership expires: 90 days for hosts and 30 days for users. Renewal
  needs the signatures of all controllers only. An expired host stays
  read-only until it is renewed; its own signature is not needed.
- Two confirmed sessions with the same key from two addresses at the same
  time (a sign of a copied key) suspend the member until a controller
  confirms it. Only signals that a replayed handshake cannot cause may
  suspend, so this is counted only after key confirmation (see
  "Handshake hardening").
- A connection from a new network (other ASN or country) is only a yellow
  note, never a suspension. Laptops roam.
- Many failed handshakes from one address are rate limited and shown,
  but do not suspend a member: they prove nothing about the member.
- `sockowl fleet remove <name>` removes a member that is not a controller
  at once (one controller signature, see above).

### Member states

A member has two independent states, plus flags:

- Liveness: `online`, or `offline` when no data came for 10 s.
- Membership: `invited`, `pending` (signatures missing), `active`,
  `expiring` (less than 14 days left), `expired`, `suspended`, `removed`.
- Flags: `drift` (local changes since the baseline) and `pending change`
  (a manifest change waits for this member).

Colors, the same in the UI, the fleet graph and the diagrams:

| State or flag | Color |
|---|---|
| online, active | green |
| pending, expiring, drift, pending change, clock skew, new network, old version, head lags | yellow |
| offline, expired, suspended, deadline passed, fork, invalid signature, ledger rolled back | red |
| invited, weak binding | grey |
| removed | not in the graph; in the audit log only |

A node shows the worst color of its states and flags.

### Problems are shown, never fixed in silence

Nothing in the fleet changes by itself. sockowl never removes a member,
never renews a membership and never accepts a changed binding without a
person. Every problem stays visible until its cause is gone:

| Problem | Shown as |
|---|---|
| Host offline | red, `offline since 14:02` |
| Membership expires in less than 14 days | yellow, with the date |
| Membership expired | red; the host is read-only until it is renewed |
| Invalid signature on a manifest, approval or write | red; the item is refused |
| Binding changed | red, member suspended until all controllers sign the new binding |
| Same key in two confirmed sessions at the same time | red, member suspended until a controller confirms |
| Connection from a new network | yellow note |
| Controller suspended | red, with who suspended it and when it ends |
| Manifest change pending | yellow, with the members that have not signed |
| Confirmation deadline passed | red, with the host; blocks only controller and forwarder additions |
| Fork: two versions on the same parent | red, member frozen, both versions shown |
| Host head lags the controller's head for more than 5 minutes | yellow |
| Ledger of a host rolled back (lower counter or broken chain) | red |
| Protocol version too old | yellow; the host is read-only |
| Clock skew over 60 s | yellow |
| Drift (local changes since the baseline) | yellow, with who and when, and a diff view |
| `file` binding | grey "weak binding" note |

- The problems are shown in three places: on the node in the fleet graph,
  in a Problems list (one line per problem, newest first), and as an alert
  through `sockowl-notify`.
- A problem disappears only when its cause is gone. Example: the host is
  back online, or a new membership is signed.
- An offline host stays in the fleet and stays red. Removing it is a
  manual action, signed by one controller, shown in the Problems list and
  the audit log. sockowl never removes a host after a timeout.

### Local rule changes and drift

A person on a host may still change its rules locally: in the local UI,
with `sockowl` on the local socket, or by editing `rules.toml`. The fleet
must see this, and a controller must be able to diff it.

- Drift covers only `rules`, `default` and `limits`, the same scope as
  the revision. `auto` entries are not drift.
- Baseline: each host keeps the rule set that a controller last accepted.
  The host signs it (`sockowl/baseline/v1`) with the revision and the
  controller's name.
- When a controller's write is applied, the host moves the baseline by
  the same change, in the same ledger entry. Local changes that were
  already there stay drift.
- Every rule change on a host gets a ledger entry: time, class, origin
  (`local:<user>`, `file`, the controller's name, or the cause of an
  `auto` change), and the rule before and after. The entries form a hash
  chain, and each one is signed with the host key.
- The host sends new entries to the hub at once. The hub stores them. An
  entry that the hub already has cannot be changed later on the host
  without the hub seeing a broken chain.
- An edit of `rules.toml` outside sockowl is found when the daemon loads
  the file (on start, on reload, and by a file watch). It is logged as
  `origin: file` with the diff, because the user is not known.
- A host has drift when it has `local` or `file` entries after its
  baseline:
  - a yellow problem: `web2: 3 local rule changes by j since 14:02`
  - a yellow mark on the node in the fleet graph
  - an alert through `sockowl-notify` on the controllers' machines
- Diff view: a key on a drifted host in the fleet view, or
  `sockowl fleet diff web2`. It shows every rule added, removed or changed
  against the baseline, each with who, when and how (UI, socket, file).
  `auto` changes are listed in grey.
- A controller then decides:
  - accept: `AcceptBaseline { rev }`. The rules at that revision become
    the new baseline. If the revision has moved, the answer is
    `conflict`.
  - revert: `ReplaceRules { base_rev, rules }` with the baseline rules.
    It is a normal signed write, checked and logged like every write.
- Nothing is accepted or reverted automatically. The problem stays until a
  controller acts.

Limit: a person with root on the host can change the daemon itself and
send false reports. The hash chain and the copies on the hub show changes
to entries that were already sent, but not a host that lies from the
start. This is the same limit as for every host-based monitor.

### Recovery

- Lost controller token or passphrase, with other controllers left: the
  other controllers remove the lost controller (all except the target).
  The person registers again with new keys and is added as a new
  controller, with the local confirmations.
- Dead controller disk: as above. The copies on that disk are lost; the
  hub still has the history.
- All controllers lost, or none reachable: `fleet init` created an offline
  recovery key. It is printed or exported once and kept offline (in a file
  only with an Argon2id passphrase). With `sockowl fleet recover` it signs
  one change that adds a new controller. The same change removes the
  controllers that it names as lost, because they would otherwise still
  be needed for every change that gives rights. A local person on every
  host must confirm it. The recovery key can do nothing else. After a
  recovery, the new controller replaces the recovery key with a new one;
  that change counts like adding a controller.
- Dead hub disk: `sockowl-hub backup` writes the database (encrypted with
  the hub disk key) to a file. Keep the hub disk key and the hub Noise key
  in a separate offline backup. Restore both on the same or a new
  controller machine.
  - A restore never rolls back the manifest chain. Members refuse a head
    that is older than their own, so the restored hub fetches the newer
    versions from the members and verifies them before it serves anything.
  - Without the key backup, the hub gets new keys. Moving the hub to a new
    key needs all controllers and a local person on every host. History
    is then rebuilt from the controllers' copies, as far as they go.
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

- The UI connects to the hub with a Noise session, or to the local socket
  for one machine. A host that goes away is shown as
  `offline since 14:02`.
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
  and manifest events in SQLite, encrypted at rest with the hub disk key,
  with a retention time (for example 30 days). Capture data is never
  stored.
- Remote strings are stored as raw bytes. They are cleaned when they are
  shown (see "Untrusted data from hosts").
- It replicates the ledger and, if set, the history to the other
  controllers, encrypted with the epoch key (see "Who can read the data").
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

- Admission: each host first opens a light Noise session to the
  aggregator (IK, with the aggregator key from the manifest). It carries
  no data, only the admission. The aggregator checks the host key against
  its host list in its own verified manifest. An unlisted key is refused,
  so the LAN hop is authenticated.
- Each host then has its own Noise session with the hub, as in phase 1.
  The session runs inside the aggregator's connection on its own channel
  number. The aggregator sees only the channel number and the padded size
  of each message.
- Outer layer: aggregator to hub, Noise, authenticated with the
  aggregator's key. Inner layer: host to hub, Noise, authenticated with
  the host's key. The overhead is about 20 bytes per message.
- The hub binds the identity to the inner handshake, not to the channel
  number: it takes the host from the inner initiator key, and accepts it
  only if the manifest lists that host for this aggregator. One channel per
  host; the hub refuses channels beyond the manifest hosts of the
  aggregator.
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
  may forward, and for each host the aggregator and the standby it uses.
- A host connects only to the aggregators the manifest names for it.
- Adding an aggregator or moving a host to another one needs the
  signatures of all controllers and a local person on every host.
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
- One entry point per site is also one point of failure per site. A site
  can have a standby aggregator. The manifest lists both, in order. A host
  switches to the standby when the first does not answer for 10 s, and
  the switch is shown as a yellow problem.
- A host on the standby stays there until a person moves it back, or until
  the standby fails. It does not move back and forth.

### In the fleet graph

- An aggregator is a node. Its hosts are grouped around it.
- The aggregator's link to the hub is one thick line. The host links to
  the aggregator are thin lines.
- Enter on the aggregator collapses or expands its group.

## Phase 4 – Anomaly detection without AI

Plain statistics first. They are cheap, explainable and run offline. Each
finding has a score, a reason in one sentence, and the rows it is based on.

Signals, per host and per program:

1. New destination: an address, name, ASN or country that this program
   did not use in the last N days.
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
mark) and to `sockowl-notify`. A user can mark a finding as `expected`, and
the baseline learns it.

## Phase 4b – A small neural network for anomalies

An extra signal next to the statistics of phase 4. It does not replace
them, and it never blocks anything.

### Model

- An autoencoder, trained without labels. It learns what normal traffic
  looks like on your own machines. A window that it cannot rebuild well
  gets a high score.
- Size: about 30 inputs, layers 30 → 16 → 8 → 16 → 30, a few thousand
  weights. Training takes seconds on a CPU. Crates: `candle` or `burn`
  for training, `tract` for running the model.
- An Isolation Forest is tried next to it. It is not a neural network,
  but it often does as well on table data and is simpler. The test
  harness decides which one stays, by the numbers below.

### Input

One vector per program, per host, per window (5 minutes):

- bytes in and out (log scale), number of connections, distinct
  destinations and ports
- new destination, new ASN, new country (0 or 1)
- entropy of the DNS names, share of failed lookups
- mean and variance of the gaps between connections (beaconing)
- hour of the day as sine and cosine, number of listeners, parent
  process changed (0 or 1)

The features are numbers computed by the hub from decoded and checked
data. No raw string from a host goes into the model.

### Score and reason

- Score: the rebuild error of the window, compared with the error the
  model has on normal windows of the same program (percentile).
- Reason: the features with the largest share of the error, as text. For
  example `bytes_out 40x the learned level, new ASN`. The finding has the
  same form as a phase 4 finding: score, reason, rows.
- The Anomalies tab shows the model score next to the statistical score.

### Training

- It runs in the hub, in its own unprivileged process without network
  access, like the AI triage. No data leaves your machines.
- One model per host. A fleet model is used only for the signal "this
  host differs from the others", so a hacked host cannot spoil the
  models of other hosts.
- Cold start: the model needs 1 to 2 weeks of data. Until then, only the
  statistics run, and the tab says so.
- Retraining once a week. Windows that a person marked `expected` are
  added to the training data.

### Poisoning and drift

An attacker can try to shift "normal" slowly until the attack looks
normal. Countermeasures:

- Train only on windows older than 7 days that have no open finding.
- Limit how much the model may change in one retraining. A larger change
  is a yellow problem, and the old model stays active until a person
  accepts the new one.
- Keep a frozen reference model from the first stable weeks. A window
  that the current model accepts but the reference model rejects is
  reported.
- Updates and new programs cause false alarms at first. A finding
  marked `expected` stops this for that program.

### Measuring quality

There are no labels, so quality is measured in the test harness:

- Inject made-up anomalies into recorded normal traffic: beaconing, a
  large upload, a new listener, a DGA-like DNS pattern, a program run
  from `/tmp`.
- Measure the share found and the false alarms per host per day.
- Acceptance: at least the statistics' hit rate on these cases, and at
  most one false alarm per host per day after the cold start.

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

- Off by default. The model calls run in a separate process of the hub,
  with its own sandbox, never in the root daemon. A bug in the parser of
  the model's HTTP answer stays in that process.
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

- Two separate message types: `HostToHub` (snapshot, log lines, usage,
  problem reports, acknowledgements) and `HubToHost` (signed requests,
  manifest changes). The hub can only decode `HostToHub` from a host. A
  host has no message that asks the hub or the UI to do something.
- No field from a host is ever used as a command, a program argument, a
  file path, a URL to open, a template, SQL text or a rule. It is only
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
- Unknown fields of a newer minor version are ignored (see "Wire format
  over the network"). An unknown major is refused.
- Limits before and during parsing: frame size, total update size,
  string length, list length, and nesting depth. Numbers are checked for
  range (ports, PIDs, byte counts, ages).
- A message that breaks a rule closes the connection and creates a red
  problem for that host. The decoder never panics; a bad message is an
  error value.
- `cargo fuzz` targets for the frame decoder, the snapshot and delta
  decoder, the manifest and CBOR decoder, and the capture decoder. CI runs
  them for a short time on each PR.
- `cargo audit` in CI, so a known bug in `serde_json` or `snow` (as the
  stack overflow fixed in RUSTSEC-2026-0650) fails the build.

### 3. Terminal and notification injection

Text from a host ends up in a terminal and in desktop notifications. Both
can be attacked with text alone:

- Terminal: escape sequences can change the window title, write to the
  clipboard (OSC 52), fake lines or, in some terminals, run commands.
  The hub stores raw bytes, so the evidence is kept. Every remote string
  goes through `text::sanitize` when it is shown. `sanitize` replaces
  control characters, bidi and zero-width characters, and also U+2028 and
  U+2029, with `?`, and cuts the string to a maximum length. Long runs of
  combining characters are cut as well.
- Notifications: the notification server reads markup in the body. Escape
  `<`, `>` and `&` in every remote string before `sockowl-notify` sends
  it. Write URLs without a scheme so the server does not make them links.
  Notifications have no actions that run commands.
- Logs: newlines are removed before a remote string goes to the journal,
  so a host cannot fake a log line. SQLite only gets values through
  parameters.

### 4. The AI part

- Remote strings go to the model in marked data fields, cut to a length.
- The model has no tools. Its answer is cleaned, shown as text and never
  parsed into an action.

### 5. Containment if all of the above fails

- The hub runs as its own user without root, with a systemd sandbox:
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `MemoryDenyWriteExecute`, `RestrictAddressFamilies=AF_UNIX AF_INET
  AF_INET6`, `SystemCallFilter=@system-service`, and
  `SystemCallFilter=~execve ~execveat` so the hub can never start a
  program. It may write only to its state directory.
- Memory and CPU limits per host in the hub, and `MemoryMax=` for the
  unit, so a host cannot exhaust the machine.
- The UI talks only to the hub, through a Noise session. The UI applies
  the same cleaning again, so a bug in the hub does not reach the terminal
  unfiltered.
- Later, if wanted: decode in a separate child process with an even
  stricter sandbox (seccomp with only read, write and exit), like OpenSSH
  does.

## Security review points

- Threat model: stolen user key, stolen request key, stolen host key,
  stolen controller key file, one taken-over controller, a hostile host
  in the fleet, a network attacker, and a compromised hub machine (reads
  everything; cannot write rules or change the manifest; can drop and
  delay, which is shown).
- The hub and the UI treat snapshots from hosts as untrusted input: size
  limits, cleaning at display, no panics.
- Fuzz tests for every decoder listed above.
- Signed structures: context prefix, deterministic CBOR, stored as signed.
- Key files: check modes at start and refuse a secret key that others can
  read.
- Audit log in the journal: every connection, handshake failure, write
  request, manifest change, suspension and removal, with the member name.
- An external review of phase 1 and 1b before a release.

## Tests, acceptance and metrics

### Test strategy

- Multi-node harness: network namespaces (or containers) on one CI
  machine with a hub, 3 hosts, an aggregator and 2 controllers. Each node
  runs the real binaries; the eBPF part is replaced by a fake monitor where
  a kernel is not available.
- Fault injection: drop, delay, reorder and replay messages; kill the hub,
  the relay and the aggregator; cut the network between nodes.
- Clock skew: move a node's clock by minutes and days, and check expiry,
  the skew problem and the TAI64N check.
- Fuzzing: the targets in "Strict parsing".
- Golden files for the wire format and for every signed structure.

### Acceptance criteria per phase

| Phase | Done when |
|---|---|
| D1 | wire types in their own crate; golden files pass; no behavior change |
| 1 | relay and minimal hub pass snapshots between namespaces; replayed message 1 is refused; `sockowld` has no listening socket; fleet guard entries keep the session up with a deny-all rule and ask mode |
| 1b | an unsigned or wrongly signed write is refused by `sockowld`; the relay uid cannot send unsigned writes or approve; two controllers on the same `base_rev` give one `applied` and one `conflict`; a fork freezes members; add-controller needs every host; recovery works in the harness |
| 2 | UI shows 3 hosts merged and single; `copy rule to all hosts` shows per-host results; fleet graph colors match the color table |
| 3 | history survives a hub restart; backup and restore never roll back the manifest head; the database is not readable without the disk key |
| 3b | an unlisted host is refused by the aggregator; a channel for a host of another aggregator is refused by the hub; failover in 10 s |
| 4 | each signal has a test with recorded data and a reason text |
| 4b | injected anomalies in the harness: hit rate at least that of the statistics, at most one false alarm per host per day after the cold start; a large model change waits for a person |
| 5 | model output with escape sequences is shown cleaned; statistical score is shown next to the AI severity |

### Fleet metrics

The hub exposes, per member and in total: open sessions, handshakes and
refused handshakes, update lag (receive time minus age), pending proposals
and their age, head lag per host, dropped or refused messages, and the
size of the database. `sockowl fleet status` prints them.

## Compatibility with the current system

All of this is opt-in. A machine that never joins a fleet keeps working
as today. These parts do not change: the eBPF programs, the rule engine on
one machine, the rule layout in the kernel, `--local` mode, and the rule
that the root daemon never listens on the network.

### What breaks

1. Protocol. D1, `HostToHub` and `HubToHost`, the hello message and the
   new requests raise `proto::VERSION` and rewrite the golden file
   `sockowl/testdata/wire-requests.jsonl`. An old UI or `sockowl-notify`
   against a new daemon is refused, as with every version change today.
   Daemon, UI and notifier must be updated together.
2. Log and Usage tabs. The UI reads `--log` and `--usage` from local
   files today. These move into the protocol. The flags stay only for
   `--local`. Scripts that pass them to the TUI break.
3. Ids. `RemoveRule(u32)`, the row ids and the graph keys are unique on
   one machine only. Every request and every key gets a host part. Ask ids
   become (boot nonce, counter). This touches `Client`, `App`, the graph
   selection, the rule menu and `ask.rs`.
4. Rule origin. `Rule` has `comment` but no field for who made it. Add an
   `origin` field (local user, file, or controller name) for the ledger
   and for "copy rule to all hosts". `rules.toml` without the field must
   still load; a missing field means `local`.
5. Packaging. New system users `sockowl-relay` and `sockowl-hub`, new
   units, key files in `/etc/sockowl/fleet/`, state in
   `/var/lib/sockowl/fleet` and the spool directory. New dependencies:
   `snow`, `ed25519-dalek`, an HPKE crate, a CBOR crate, `argon2`, `zstd`,
   `rusqlite` (bundled C SQLite) and, for the TPM, `tss-esapi` (C library
   `libtss2`). The arm64 CI build, the .deb and the PKGBUILD must handle
   them. Make the TPM support a cargo feature, so a build without
   `libtss2` is possible.
6. `sockowld` links `sockowl-fleet` (CBOR, Ed25519) to verify the manifest
   and signed writes. The root daemon gets more code, but no network code.

### What changes in behavior

7. Local control on a fleet host. Today every member of group `sockowl`
   can change rules through the local socket. This stays. Each local
   change is logged and reported, and the host shows as drifted with a
   diff until a controller accepts or reverts it (see "Local rule
   changes and drift").
8. The relay on the socket. `allowed()` gets a third case: the peer uid
   `sockowl-relay` may send read requests and writes with a valid
   signature only.
9. Requests. New `ReplaceRules { base_rev, rules }` and
   `AcceptBaseline { rev }`. `StartCapture`, `CheckPorts`, `ScanDevices`
   and `WakeDevice` become write-class. Every write from the fleet carries
   the target host id and a signature.
10. Ask mode. Prompts can come from remote hosts, and more than one
    controller can answer. The first valid answer wins, by the check in
    "The ledger and concurrent changes". The ask timeout runs on the host,
    so a host never waits for the network: no answer in time means the
    default action, as today.
11. Fleet guard entries. The relay, the aggregator and the hub get entries
    in the existing `GUARD` map, built from the verified manifest. They
    use no rule slots and need no change to the rule layout. The Rules tab
    shows them as `guard (fleet)`. A `local_port` field in `Match` is not
    needed.
12. Snapshots. The relay is one of the 16 clients (`MAX_CLIENTS`). It
    reads full snapshots like any client; deltas exist only between relay
    and hub. `Client::apply` in the local UI does not change.
13. Time. Hosts keep sending ages. The hub stamps receive times. Wall
    clock is used only for expiry and needs NTP (the clock skew problem).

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
| 1 relay, Noise, wire format, guard entries, minimal hub | D1 | large |
| 1b manifest, signed writes, control, registration, recovery | 1 | large |
| 2 multi-host UI and fleet graph | 1b | large |
| 3 hub history (SQLite), backup, replication | 1b | medium |
| 3b site aggregators | 1b | medium |
| 4 statistical anomalies | 3 | medium |
| 4b neural network for anomalies | 4 | medium |
| 5 AI triage | 4 | small to medium |

The minimal hub of phase 1 is enough for phases 1b, 2 and 3b. Only
history, the time key in the fleet graph, and the analytics need phase 3.

## Decisions so far

- Both the hub and the multi-host UI are wanted (2026-12-26).
- Control is set explicitly per member in the signed manifest. Every
  write is signed by a controller's request key and checked by `sockowld`
  on the target host (2026-12-26).
- Changes that give rights need the signatures of all controllers. A
  local person on every host confirms only the addition of a controller
  or a forwarder. A host that does not answer within the deadline is red
  and can be removed by hand (2026-12-26).
- One controller can only suspend another (24 h). Removing a controller
  needs all controllers except the target. A controller can always remove
  itself; the last controller can never be removed. Removing an ordinary
  member needs one controller (2026-12-26).
- `fleet init` creates an offline recovery key that can only add a new
  controller, with local confirmation on every host (2026-12-26).
- The hub is a trusted reader. It runs only on a controller's machine and
  encrypts its database with a disk key. Epoch keys protect only the
  copies on other controllers (2026-12-26).
- Every machine registers with a one-time token and a code comparison,
  and must register again when its keys change.
- Not every machine has a TPM. Both binding levels (`tpm` and `file`)
  are supported, and the level is shown per member. The TPM is never
  required, also not for controllers (2026-12-26).
- Sites get aggregators that forward the hosts' encrypted sessions
  without reading them, with an authenticated admission session
  (phase 3b). Padding stays; only numbers are compressed (2026-12-26).
- Fleet traffic is kept open with `GUARD` entries, not rules.
- An offline host is shown red and stays in the fleet. Removing it is a
  manual action signed by a controller. The same holds for every other
  trust problem: it is shown until a person acts, and nothing is fixed
  automatically.
- Local rule changes on a fleet host stay allowed. They are logged in a
  signed hash chain, flagged as drift for the controllers, and can be
  diffed, accepted or reverted (2026-12-26).
- Concurrent changes: optimistic concurrency per host with `base_rev`. The
  second controller gets a conflict with the current signed rule set and
  decides again. The first valid ask answer wins. Automatic changes do
  not raise the revision.

## Open questions

Only tuning values are open. Each one is a setting with the default named
in this plan, to be checked in the harness and on a busy host:

- padding size classes and the flow send rate
- confirmation deadline (7 days) and the head lag limit (5 minutes)
- write expiry (5 minutes) and the aggregator delay limit
