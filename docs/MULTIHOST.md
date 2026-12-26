# Plan: many hosts, encrypted, with anomaly detection

Status: plan only. Nothing here is built yet.

Diagrams (trust, processes, crates, message sequences, data flow, member
states): [MULTIHOST-DIAGRAMS.md](MULTIHOST-DIAGRAMS.md).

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
- Control is explicit. Only machines named in a signed fleet manifest may
  change rules. A change of control, or a new member, must be confirmed and
  signed by every controller and by every machine in the fleet.
- A machine must register before it may connect. A changed machine, or
  credentials used from somewhere else, must register again.

## What exists today

- `sockowld` runs as root and serves JSON lines on
  `/run/sockowl/sockowl.sock` (mode 0660, group `sockowl`).
- The UI sends `Request` lines and gets a `Snapshot` line about once a
  second. `proto::VERSION` must be equal on both sides.
- At most 16 clients. No network listener. No history: the UI sees only
  what happens while it is open.
- The UI reads the connection log and the usage file from local files
  (`--log`, `--usage`), not through the socket.

## Phase 0 – SSH, no new code

This works today and is the fallback for every later phase:

```sh
ssh -N -L /tmp/web1.sock:/run/sockowl/sockowl.sock admin@web1 &
sockowl --socket /tmp/web1.sock
```

The remote user must be in group `sockowl`. SSH gives keys and encryption.
Limits: one UI and one terminal per host, no merged view, and the Log and
Usage tabs show the local machine, not the remote one. Write this in the
README as the supported way until phase 2 ships.

## Topology

```
              your machine
   +----------------------------------+
   |  sockowl UI  <-->  sockowl-hub   |  <-- listens on TCP (Noise)
   +----------------------------------+
         ^             ^          ^
         | Noise       | Noise    | Noise (hosts dial out, so NAT is fine)
     +-------+     +-------+  +-------+
     | relay |     | relay |  | relay |
     |sockowld|    |sockowld| |sockowld|
     +-------+     +-------+  +-------+
       web1          web2       laptop
```

- Your machine runs `sockowl-hub`. It accepts connections from the hosts
  of the fleet.
- Each host runs `sockowl-relay`. The relay dials out to the hub. A host
  behind NAT needs no open port.
- A relay may also listen, so a UI can connect to one host directly when
  the hub is down. This is off by default.
- The UI connects to the hub (local unix socket on your machine) and sees
  every host through it.

## Phase 1 – Keys, transport and the relay

### Process layout

The root daemon must not touch the network. `sockowl-relay` does that:

```
hub --Noise over TCP--> sockowl-relay --unix socket--> sockowld (root)
```

- `sockowl-relay` runs as its own user in group `sockowl`, with a strict
  systemd sandbox (`ProtectSystem=strict`, no capabilities,
  `IPAddressAllow` set from the config).
- A bug in the network code gives an attacker the rights of a `sockowl`
  group member, not root.
- Before the handshake has proved the peer's key, the relay parses only
  handshake bytes.
- The relay is off by default. It starts only after the host has joined a
  fleet (see registration below).

### Crypto

- Transport: Noise `Noise_IK_25519_ChaChaPoly_BLAKE2s` with the `snow`
  crate. This is the WireGuard design idea: static X25519 keys, no
  certificates, mutual authentication, a fresh session key per connection
  (forward secrecy), and replay protection.
- Signatures: Ed25519 (`ed25519-dalek`) for the fleet manifest and for
  approvals. A signing key is separate from the Noise key.
- The other option for the transport is mTLS with `rustls` and pinned
  certificates. It adds certificate parsing and expiry, and gives nothing
  extra here. Choose Noise unless a reviewer finds a reason against it.

Why ChaCha20-Poly1305: it is fast in software, also on ARM boards without
AES hardware. Each message costs 16 bytes of tag plus a 2-byte length. The
handshake is one round trip per connection. `AESGCM` is slightly faster on
x86 with AES-NI, but ChaCha is the safer default for mixed hardware.

Not chosen:

- A shared key with libsodium `secretbox`: one stolen key reads all past
  and future traffic, and there is no peer identity.
- WireGuard as the only protection: it is a good extra layer, but trust
  then depends on the WireGuard config and not on the fleet manifest.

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
  large snapshot is sent as full 32 KB messages plus one padded rest.
  Padding is filled with zeros and removed after decryption. The length
  field is inside the encrypted part.
- Steady rate: send once a second, also when nothing changed (a padded
  heartbeat). Requests from the UI go out at the next tick, or in a padded
  message of the smallest class.
- One long-lived connection per host, with keepalive, instead of new
  connections.
- Optional: run the hub port over WireGuard, so the observer sees only
  WireGuard traffic and not a sockowl port.

Cost: padding raises the traffic. With delta snapshots most messages fit
in the 1 KB class, so a host sends about 1 KB per second when idle. Make
the size classes and the steady rate settings, with these values as the
default.

### Wire format over the network

- TCP, default port 7466. Each Noise message (at most 65535 bytes)
  carries chunks of the same JSON lines as the unix socket. A large
  snapshot is split and joined again.
- Snapshots are compressed with zstd before encryption. Later, only
  changes are sent after the first full snapshot.
- Logs and usage go over the protocol, not through local files.
- Limits: handshake timeout 5 s, sessions per member, bytes per second
  per session, failed handshakes per source address.
- sockowl must not block its own relay or hub traffic. Add an implicit
  rule for it, shown in the Rules tab.

### Version skew

- Each side sends its `proto::VERSION` and a feature list in a hello
  message.
- The UI shows a host with an older version as read-only, with a note.
- This makes D1 from `REVIEW4.md` (separate wire structs in their own
  crate) necessary. Do D1 before phase 1.

## Phase 1b – Fleet trust: manifest, control and registration

### The fleet manifest

One signed document is the source of truth for the fleet. It lists every
member:

- name and kind (`host`, `hub`, `user`)
- Noise public key and Ed25519 public key
- role: `view`, `control` or `forwarder` (an aggregator, phase 3b)
- binding: a fingerprint of the machine (see below)
- valid until

Rules for the manifest:

- Every version has a number and the hash of the version before it, so the
  versions form a hash chain.
- Every member keeps the chain in `/var/lib/sockowl/fleet/`. A member
  refuses a version that does not extend the chain it has. An attacker
  cannot roll back to an old version or start a second chain.
- The first version is made by `sockowl fleet init` on the first control
  machine. That machine creates the fleet: the genesis manifest, its own
  controller key, and the invitations for all other members. The genesis
  manifest names this machine as the only controller. Its hash is the
  fleet fingerprint, and every member pins it when it joins.

### Controllers and their keys

- A controller is a machine with role `control`. Each controller has an
  Ed25519 controller key. Only controller keys may sign manifest changes.
- A controller key is never stored in clear on disk. It lives on a
  hardware token (FIDO2 or TPM) or in a file encrypted with a passphrase.
  Each signature needs a fresh confirmation: a touch on the token or the
  passphrase. Normal use of the UI does not unlock it.
- The first control machine creates the fleet and the invitations. Each
  member still makes its own secret keys on its own machine, so a secret
  key never travels over the network. The control machine signs the
  member's public key into the manifest.
- There is no admin key apart from the controllers. With more than one
  controller, all controllers sign every change that gives rights (N of
  N), not a majority.

### Who may change rules

- Only members with role `control` in the active manifest may send
  requests that change state: rules, blocks, profiles, limits and ask
  answers. `view` members get snapshots and logs only.
- The relay checks the role before it forwards a request. Each `Request`
  variant is marked as read or write in `proto.rs`, with a test that fails
  when a new variant has no mark.
- Every write request is logged on the host with the member name
  (`rule added by laptop-j`).
- Local changes on a host stay allowed; see "Local rule changes and
  drift".

### How a change is confirmed and signed

A change is a new manifest version. Examples: add a member, add a
controller, renew a member, change a binding, remove a member.

1. A controller makes the proposal: for example
   `sockowl fleet propose add-controller laptop2`. The UI shows the change
   as a diff.
2. The proposing controller signs it with its controller key (touch or
   passphrase).
3. The hub sends the signed proposal to every member.
4. Every other controller confirms and signs with its controller key.
5. On each host, a local person confirms: `sockowl fleet approve`, or a
   prompt in the local UI. It shows the diff, the controllers that signed
   it and the fleet fingerprint. The host then signs with its own key. A
   host can only sign for itself.
6. A change that gives rights (new member, new controller, renewal)
   becomes active only when all controllers and all members have signed
   it. Until then the UI shows it as pending, with the list of machines
   that have not signed.
7. A change that only removes rights (revoke a member, remove a
   controller) is active on each host as soon as one controller signature
   arrives. Removing rights never waits, so a stolen key can be shut out
   at once. The removal is shown as a red problem and logged, so a
   controller that removes others without reason is seen.

### Adding a new controller

No one can add a controller without every machine confirming it:

1. The new machine registers like every member (token and code
   comparison) and makes its own controller key on its own token or with
   its own passphrase.
2. An existing controller proposes `add-controller <name>` with the new
   machine's public keys.
3. The new machine signs the proposal with its new controller key. This
   proves that it has the key.
4. Every existing controller signs.
5. Every other member confirms locally and signs.
6. Only then is the new controller active. From then on, it must also
   sign every change that gives rights.

What an attacker cannot do with this design:

- With a stolen `control` session key: change rules, but not add a
  member or a controller, and not hide that the key was used. Revoke it.
- With a stolen controller key file: nothing without the passphrase or
  the token. With both: only propose. All other controllers and every
  host must still confirm.
- With one taken-over controller: it cannot add a controller or a member
  alone. It can remove others, and that is shown at once.
- With one taken-over host: it cannot sign for other machines, and it
  cannot give itself `control`.

Cost of this strictness: a new member or a new controller needs a
confirmation on every controller and every host. That is intended. A
machine that is offline holds the change in the pending state until it
comes back, or until a controller removes it by hand.

### The ledger and concurrent changes

The fleet keeps a ledger: the manifest chain, and for each host the
hash-chained change log of its rules. Every controller holds a copy and can
check it.

Each host is the only writer of its own rules, so the host decides the
order of changes. Changes use optimistic concurrency, as in MVCC:

- Each host's rule set has a revision: a counter and the hash of the last
  ledger entry. Every snapshot carries the current revision.
- Every write request from a controller carries `base_rev`: the revision
  the controller saw when it made the change.
- The host applies the request only if `base_rev` equals its current
  revision. Then it writes a ledger entry, raises the revision and answers
  `applied` with the new revision.
- Otherwise it applies nothing and answers `conflict`, with the current
  revision, the full current rule set and the ledger entries since
  `base_rev`, each signed by the host.
- The second controller sees "did not work", checks the signatures and the
  hash chain, sees what the other controller (or a local user) changed, and
  decides again. It sends a new request on the new revision. Nothing is
  merged automatically.
- Local changes also raise the revision, so a controller that works on an
  old state always gets a conflict and sees the drift.
- `copy rule to all hosts` is one request per host, each with its own
  `base_rev`. The UI shows the result per host: applied or conflict.
  There is no transaction across hosts.
- Ask answers use the same check, with the ask id instead of the revision.
  The first valid answer wins. Every other controller gets `conflict`
  with the answer and the rule that it made.
- Manifest proposals work the same way: each proposal names its parent
  version. When another proposal on the same parent becomes active first,
  the second one is refused and must be made again on the new version.

### Who can read the data

All current controllers can read the data of all hosts. A removed
controller cannot read anything new, and an old key cannot read old
traffic.

- In transit: every connection is a Noise session with fresh ephemeral
  keys (forward secrecy). A recorded session cannot be decrypted later,
  even with the static key of a controller or host.
- New connections: the hub and every host accept only keys that are in
  the active manifest. A removed controller is refused at the handshake.
- Stored data (the hub's history, and the ledger copies on each
  controller) is encrypted with an epoch key:
  - Each manifest version that adds or removes a controller starts a new
    epoch with a new random epoch key.
  - The epoch key is encrypted for each current controller's public key
    (HPKE, RFC 9180) and stored with the manifest version.
  - A removed controller never gets the key of a later epoch. Even with a
    copy of the stored data, it cannot read anything written after its
    removal.
  - For a small number of controllers this per-controller encryption is
    enough. With many controllers, MLS (RFC 9420) does the same job with
    less work per change.
- Re-entry: a key that was removed is put on a list in the manifest and
  is never accepted again. A machine that comes back must register with a
  new key, with all the confirmations of a new controller.
- Limit: a controller can keep what it could read while it was a
  controller. No design can take that back.

### Registration of a new machine

1. On your machine: `sockowl fleet invite web3 --role view`. This prints a
   one-time token (128 random bits). It expires after 15 minutes and works
   once.
2. On the new machine: `sockowl fleet join <hub-addr> <token>`. It makes
   its key pairs, in the TPM where one exists, and pins the fleet
   fingerprint.
3. Both screens show the same short code (6 words), made from the Noise
   handshake hash. The controller compares the two codes. This stops a
   man-in-the-middle and a stolen token: the attacker cannot make the same
   code.
4. The controller confirms and signs. The change goes through the steps of the
   section above, so every host confirms the new member.

### Binding and re-registration

- Not every machine has a TPM, so there are two binding levels. The
  manifest stores the level of each member, and the UI shows it.
  - `tpm`: the secret keys are sealed to the TPM. A copied key file does
    not work on another machine. The binding includes the TPM endorsement
    key.
  - `file`: the secret keys are in files (root, mode 0600). The binding is
    a fingerprint of `/etc/machine-id`, `/sys/class/dmi/id/product_uuid`
    (where readable) and the root file system UUID. A copied key file
    works on another machine only if the attacker also fakes these values,
    so the level is weaker. The fleet graph shows a `file` member with a
    "weak binding" note.
- The TPM is always optional, also for controllers. A machine uses it
  when it has one. A controller without a TPM keeps its controller key on
  a FIDO2 token or in a file encrypted with a passphrase.
- At each connection, the member proves its keys and its binding. A
  changed binding (new disk, reinstall, keys on another machine) suspends
  the member. It must register again (steps 1 to 4).
- Membership expires: 90 days for hosts and 30 days for users. Renewal is
  a manifest change and needs the same confirmations.
- These events suspend a member until a controller confirms it again:
  - a connection from a new network (other ASN or country) than before
  - two sessions with the same key from two addresses at the same time
    (a sign of a copied key)
  - many failed handshakes for that member
- `sockowl fleet revoke <name>` removes a member at once (one controller
  signature, see above).

### Problems are shown, never fixed in silence

Nothing in the fleet changes by itself. sockowl never removes a member,
never renews a membership and never accepts a changed binding without a
person. Every problem stays visible until a person acts:

| Problem | Shown as |
|---|---|
| Host offline | red node in the fleet graph, `offline since 14:02` |
| Membership expires in less than 14 days | yellow, with the date |
| Membership expired | red; the host is read-only until it is renewed |
| Invalid signature on a manifest or approval | red; the change is refused |
| Binding changed | red, member suspended until it registers again |
| Suspicious use (new network, same key twice, failed handshakes) | red, member suspended until a controller confirms |
| Manifest change still pending | yellow, with the hosts that have not signed |
| Protocol version too old | yellow; the host is read-only |
| Clock skew over 60 s (expiry checks need a correct clock) | yellow |
| Rules differ from the baseline (local change) | yellow, with who and when, and a diff view |
| `file` binding | grey "weak binding" note |

- The problems are shown in three places: on the node in the fleet graph,
  in a Problems list (one line per problem, newest first), and as an alert
  through `sockowl-notify`.
- A problem disappears only when its cause is gone. Example: the host is
  back online, or a new membership is signed.
- An offline host stays in the fleet and stays red. It blocks pending
  changes that give rights. To continue without it, a controller removes it
  with `sockowl fleet remove <name>`. This is a manual action, signed by a
  controller, and the removal is shown in the Problems list and the audit log.
  sockowl never removes a host after a timeout.

### Local rule changes and drift

A person on a host may still change its rules locally: in the local UI,
with `sockowl` on the local socket, or by editing `rules.toml`. The fleet
must see this, and a `control` member must be able to diff it.

- Baseline: each host keeps the rule set that a `control` member last
  confirmed. It is stored with its hash, the member name and the time,
  signed by that member.
- Every rule change on a host gets an entry in a local change log: time,
  origin (`local:<user>` or the fleet member), and the rule before and
  after. The entries form a hash chain, and each one is signed with the
  host key.
- The host sends new log entries to the hub at once. The hub stores them.
  An entry that the hub already has cannot be changed later on the host
  without the hub noticing a broken chain.
- An edit of `rules.toml` outside sockowl is found when the daemon loads
  the file (on start, on reload, and by a file watch). It is logged as
  `origin: file` with the diff, because the user is not known.
- When the current rules differ from the baseline, the host is drifted:
  - a yellow problem: `web2: 3 local rule changes by j since 14:02`
  - a yellow mark on the node in the fleet graph
  - an alert through `sockowl-notify` on the `control` machines
- Diff view: a key on a drifted host in the fleet view, or
  `sockowl fleet diff web2`. It shows every rule added, removed or changed
  against the baseline, each with who, when and how (UI, socket, file).
- A `control` member then decides per change or for all:
  - accept: the current rules become the new baseline, signed by the
    member.
  - revert: the host gets the baseline back. The revert is a normal write
    request and is logged.
- Nothing is accepted or reverted automatically. The problem stays until a
  `control` member acts.
- Built-in fleet rules are not part of the drift check. A local person
  cannot remove them (see below).

Limit: a person with root on the host can change the daemon itself and
send false reports. The hash chain and the copies on the hub show changes
to entries that were already sent, but not a host that lies from the
start. This is the same limit as for every host-based monitor.

### Built-in fleet rules

sockowl adds allow rules for its own fleet traffic, so that a deny rule,
a blocklist entry or ask mode never cuts off the fleet. They come from the
manifest, are as narrow as `Match` allows (program, address, protocol,
direction), and change only with a signed manifest change.

| Machine | Rules |
|---|---|
| Host with an aggregator | allow `exe=/usr/bin/sockowl-relay`, `net=<aggregator IP>/32`, `proto=tcp`, `ports=7466`, `dir=out`; one more for a standby aggregator |
| Host without an aggregator | the same with `net=<hub IP>/32` |
| Aggregator | out: `exe=<aggregator binary>`, `net=<hub IP>/32`, `tcp`, `ports=7466`, `dir=out`; in: one rule per listed host, `net=<host IP>/32`, `tcp`, `dir=in` |
| Hub | in: one rule per aggregator and per directly connected host, `net=<IP>/32`, `tcp`, `dir=in` |

- They come before all other rules. The Rules tab shows them as
  `built-in (fleet)`. They cannot be removed while the machine is in the
  fleet. Leaving the fleet removes them.
- Each one uses one of the 256 kernel slots (`MAX_RULES`).
- The manifest stores IP addresses, not names. With names, the relay
  would need a DNS rule, and a forged DNS answer could redirect it.
- Gap: `Match.ports` is the remote port. For inbound connections that is
  the client's random port, so an inbound rule cannot be limited to the
  local port 7466. It allows TCP from that address and program. Fix: a
  `local_port` field in `Match` and in the eBPF rule (see Compatibility).

## Phase 2 – The UI with many hosts

- The UI connects to the hub, or to the local socket for one machine.
  A host that goes away is shown as `offline since 14:02`.
- Every table gets a `host` column when more than one host is shown.
  Filter by host with a key, for example `H`. Total view merges all hosts;
  single view shows one host.
- Rules are made on the host of the selected row, only from a `control`
  machine. A new action `copy rule to all hosts` sends the same `AddRules`
  to each host and shows the result per host.
- Ask prompts from remote hosts appear only on `control` machines, with
  the host name in the prompt.
- `sockowl-notify` can watch the hub too.

### Fleet graph

A new tab in the style of today's connection graph, with the same layout
code and animation:

- One node per machine. Colors: online, offline, pending (manifest change
  not signed yet), suspended. A `control` machine has a marker.
- An edge between two of your machines when they talk to each other. The
  edge shows the rate and moves like today's edges. Both programs are
  named in the details.
- The hub links (which machine is connected to the hub) are thin dashed
  lines.
- Each machine has one `+n external` node for its traffic to the outside.
  Enter on it expands it into the destinations, as the graph does today.
- Enter on a machine opens the normal views for that machine.
- With the hub, a time key steps back through history (last hour, last
  day), so you can see how the topology changed.

## Phase 3 – The hub with history

- `sockowl-hub` runs on your machine without root. It accepts the relays,
  checks them against the manifest, and serves the UI on a local unix
  socket.
- It stores connections, DNS answers, listeners, alerts and manifest
  events in SQLite, with a retention time (for example 30 days).
- It forwards write requests from a `control` member to the target host.
  The host checks the role again; it does not trust the hub for that.

## Phase 3b – Site aggregators: one point of entry

Machines in one network (a site: an office, a rack, a home network) do not
each connect to the hub. They connect to one aggregator in their own
network. The aggregator keeps one connection to the hub.

```
 site-a (LAN)                         your machine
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

- Each host has its own Noise session with the hub, as in phase 1. The
  session runs inside the aggregator's connection on its own channel
  number. The aggregator sees only the channel number and the padded size
  of each message.
- Outer layer: aggregator to hub, Noise, authenticated with the
  aggregator's key. Inner layer: host to hub, Noise, authenticated with
  the host's key. The overhead is about 20 bytes per message.
- Rule changes from a `control` member go from the hub to the host inside
  the host's own session. The aggregator cannot add or change requests.
- Each inner session has sequence numbers and a heartbeat every second.
  When the aggregator drops, holds back or reorders messages, the hub
  creates a red problem for that host.

### The aggregator in the manifest

- New role `forwarder`. The manifest lists for each aggregator the hosts
  it may forward, and for each host the aggregator it uses.
- A host connects only to the aggregator the manifest names for it. The
  hub accepts an inner session only on the aggregator the manifest names
  for that host.
- Adding an aggregator or moving a host to another one is a manifest
  change that gives rights, so it needs the signatures of all controllers and the
  confirmation of every member.
- A `forwarder` has no `view` or `control` rights. It gets no data and
  sends no requests.
- An aggregator registers like a host (token, code comparison, binding).

### Network rules this allows

- Hosts need no internet access. They can be limited to their local
  network, with one allowed address: the aggregator.
- The hub accepts connections only from the aggregators' addresses
  (`IPAddressAllow` in the hub unit) and from hosts that have no
  aggregator.
- sockowl adds implicit rules for these connections, shown in the Rules
  tab, so it never blocks its own traffic.

### When an aggregator fails

- Aggregator offline: all its hosts show red with the cause
  `via aggregator-a offline`. The Problems list shows one grouped problem,
  not one problem per host.
- One entry point per site is also one point of failure per site. A site
  can have a second aggregator. The manifest lists both, in order. A host
  switches to the second one when the first does not answer for 10 s, and
  the switch is shown as a yellow problem.
- A host on the second aggregator stays there until a person moves it
  back, or until the second one fails. It does not move back and forth.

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
9. Trust events: re-registrations, suspended members, failed handshakes.

Findings go to a new Anomalies tab, to the fleet graph (the node gets a
mark) and to `sockowl-notify`. A user can mark a finding as `expected`, and
the baseline learns it.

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

- Off by default. It runs in the hub, never in the root daemon.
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
- Rate limit the calls, and cache the answer per finding.

## Untrusted data from hosts

A `view` host only sends data to us. A host that is taken over can still
send crafted data. Its goal would be to run code on the hub or on the
machine with the UI. The defense has several layers, so one bug is not
enough.

### 1. Data only, one direction

- Two separate message types: `HostToHub` (snapshot, log lines, usage,
  problem reports, acknowledgements) and `HubToHost` (requests, manifest
  changes). The hub can only decode `HostToHub` from a host. A host has no
  message that asks the hub or the UI to do something.
- No field from a host is ever used as a command, a program argument, a
  file path, a URL to open, a template, SQL text or a rule. It is only
  shown, counted or stored.
- Remote data is held in its own wire types (the D1 crate). It becomes a
  display type only through one function that checks and cleans it. Code
  outside that function cannot read the raw strings. A test lists every
  string field and checks that it goes through the cleaning.
- A rule that the user copies from a remote host is built again from the
  typed fields (action, program, address, port), shown in full, and signed
  by the user. The remote text is never copied into a rule.

### 2. Strict parsing

- Rust with no `unsafe` code in the decoder. `serde` with
  `deny_unknown_fields`.
- Limits before and during parsing: frame size, total snapshot size,
  string length, list length, and JSON nesting depth. Numbers are checked
  for range (ports, PIDs, byte counts, times).
- A message that breaks a rule closes the connection and creates a red
  problem for that host. The decoder never panics; a bad message is an
  error value.
- `cargo fuzz` targets for the frame decoder, the snapshot decoder and the
  manifest decoder. CI runs them for a short time on each PR.
- `cargo audit` in CI, so a known bug in `serde_json` or `snow` (as the
  stack overflow fixed in RUSTSEC-2026-0650) fails the build.

### 3. Terminal and notification injection

Text from a host ends up in a terminal and in desktop notifications. Both
can be attacked with text alone:

- Terminal: escape sequences can change the window title, write to the
  clipboard (OSC 52), fake lines or, in some terminals, run commands.
  Every remote string goes through `text::sanitize` at the decode step,
  not at the draw step. It already replaces control characters and bidi
  and zero-width characters with `?`. Strings are also cut to a maximum
  length.
- Notifications: the notification server reads markup in the body. Escape
  `<`, `>` and `&` in every remote string before `sockowl-notify` sends
  it. Notifications have no actions that run commands.
- Logs: newlines are removed before a remote string goes to the journal,
  so a host cannot fake a log line. SQLite only gets values through
  parameters.

### 4. The AI part

- Remote strings go to the model in marked data fields, cut to a length.
- The model has no tools. Its answer is shown as text and never parsed
  into an action.

### 5. Containment if all of the above fails

- The hub runs as its own user without root, with a systemd sandbox:
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `MemoryDenyWriteExecute`, `RestrictAddressFamilies=AF_UNIX AF_INET
  AF_INET6`, `SystemCallFilter=@system-service`, and `~execve` so the hub
  can never start a program. It may write only to its state directory.
- Memory and CPU limits per host in the hub, and `MemoryMax=` for the
  unit, so a host cannot exhaust the machine.
- The UI on your machine talks only to the hub, through a local socket.
  The UI applies the same cleaning again, so a bug in the hub does not
  reach the terminal unfiltered.
- Later, if wanted: decode in a separate child process with an even
  stricter sandbox (seccomp with only read, write and exit), like OpenSSH
  does.

## Security review points

- Threat model: stolen user key, stolen host key, stolen controller key file, a
  hostile host in the fleet, a network attacker, and a hostile hub.
- The hub and the UI treat snapshots from hosts as untrusted input: size
  limits, the same name sanitizing as today, no panics.
- Fuzz tests for the frame decoder, the snapshot parser and the manifest
  parser.
- The manifest is signed in a canonical form. The signed bytes are stored
  as they are and never encoded again.
- Key files: check modes at start and refuse a secret key that others can
  read.
- Audit log in the journal: every connection, handshake failure, write
  request and manifest change, with the member name.
- An external review of phase 1 and 1b before a release.

## Compatibility with the current system

All of this is opt-in. A machine that never joins a fleet keeps working
as today. These parts do not change: the eBPF programs, the rule engine on
one machine, `--local` mode, and the rule that the root daemon never
listens on the network.

### What breaks

1. Protocol. D1, `HostToHub` and `HubToHost`, the hello message and
   deltas raise `proto::VERSION` and rewrite the golden file
   `sockowl/testdata/wire-requests.jsonl`. An old UI or `sockowl-notify`
   against a new daemon is refused, as with every version change today.
   Daemon, UI and notifier must be updated together.
2. Log and Usage tabs. The UI reads `--log` and `--usage` from local
   files today. These move into the protocol. The flags stay only for
   `--local`. Scripts that pass them to the TUI break.
3. Ids. `RemoveRule(u32)`, the row ids and the graph keys are unique on
   one machine only. Every request and every key gets a host part. This
   touches `Client`, `App`, the graph selection and the rule menu.
4. Rule origin. `Rule` has `comment` but no field for who made it. Add an
   `origin` field (local user, or fleet member name) for the audit log
   and for "copy rule to all hosts". `rules.toml` without the field must
   still load; a missing field means `local`.
5. Packaging. New system users `sockowl-relay` and `sockowl-hub`, new
   units, key files in `/etc/sockowl/`, state in `/var/lib/sockowl/fleet`.
   New dependencies: `snow`, `ed25519-dalek`, `zstd`, `rusqlite` (bundled
   C SQLite) and, for the TPM, `tss-esapi` (C library `libtss2`). The
   arm64 CI build, the .deb and the PKGBUILD must handle them. Make the
   TPM support a cargo feature, so a build without `libtss2` is possible.

### What changes in behavior

6. Local control on a fleet host. Today every member of group `sockowl`
   can change rules through the local socket. This stays. Each local
   change is logged and reported, and the host shows as drifted with a
   diff until a `control` member accepts or reverts it (see "Local rule
   changes and drift").
7. Ask mode. Prompts can come from remote hosts, and more than one
   controller can answer. The first valid answer wins, by the revision
   check in "The ledger and concurrent changes". The ask timeout runs on
   the host, so a host never waits for the network: no answer in time
   means the default action, as today.
8. Built-in rules. The relay, the aggregator and the hub need allow rules
   that always come first. Otherwise ask mode or a deny rule cuts off the
   fleet connection. Each one uses a kernel slot of the 256
   (`MAX_RULES`). They are shown in the Rules tab as built-in and cannot
   be removed while the member is in a fleet.
9. Snapshots. The relay is one of the 16 clients (`MAX_CLIENTS`).
   With deltas, `Client::apply` merges changes instead of replacing the
   whole snapshot. A full snapshot is sent after a connect and after a
   sequence gap.
10. Inbound rules cannot match the local port. Add `local_port` to
    `Match` and to the eBPF rule, for the built-in fleet rules. This
    changes the kernel rule layout and needs a verifier check on all CI
    kernels.
11. Time. Snapshot and usage times must be UTC wall clock, so the hub can
    compare hosts and keep history. Expiry checks need correct clocks
    (the clock skew problem above).

### What must stay the same, with a test

- M11: the daemon maps a shown (sanitized) program path back to the real
  path. A rule made on a remote UI sends the shown path, and the daemon
  on that host maps it back. Moving `sanitize` to the decode step in the
  hub must keep this working.
- The root daemon never opens a network socket. A test checks that
  `sockowld` has no listening TCP or UDP socket.
- A machine without a fleet config starts no relay and opens no port.

### Migration order

1. Release with D1 and the new wire types, still without network code.
   The protocol version goes up once.
2. Logs and usage over the protocol; `origin` field in rules.
3. Relay, hub and fleet as new packages or a new cargo feature. Existing
   installs get them only when the admin enables them.

## Order and size

| Step | Depends on | Size |
|---|---|---|
| 0 SSH docs | – | small |
| D1 wire crate | – | medium |
| 1 relay, Noise, wire format | D1 | large |
| 1b manifest, control, registration | 1 | large |
| 3 hub with SQLite | 1b | medium |
| 2 multi-host UI and fleet graph | 3 | large |
| 3b site aggregators | 3 | medium |
| 4 statistical anomalies | 3 | medium |
| 5 AI triage | 4 | small to medium |

The hub comes before the multi-host UI, because the UI connects through
the hub.

## Decisions so far

- Both the hub and the multi-host UI are wanted (2026-12-26).
- Control is set explicitly per machine in the signed manifest. Every
  change that gives rights is signed by every controller and confirmed
  on every host. The first control machine creates the fleet; a new
  controller must be signed by itself, all controllers and all members
  (2026-12-26).
- Your machine accepts connections (the hub). Every machine registers
  with a one-time token and a code comparison, and must register again
  when its binding changes or its credentials are used in a suspicious
  way.
- Not every machine has a TPM. Both binding levels (`tpm` and `file`)
  are supported, and the level is shown per member. The TPM is never
  required, also not for controllers (2026-12-26).
- Sites get aggregators that forward the hosts' encrypted sessions
  without reading them, so each site has one point of entry (phase 3b).
- An offline host is shown red and stays in the fleet. Removing it is a
  manual action signed by a controller. The same holds for every other trust
  problem (expired membership, invalid signature, changed binding): it is
  shown until a person acts, and nothing is fixed automatically.
- Local rule changes on a fleet host stay allowed. They are logged in a
  signed hash chain, flagged as drift on the `control` machines, and can
  be diffed, accepted or reverted there (2026-12-26).
- Concurrent changes: optimistic concurrency per host with `base_rev`. The
  second controller gets a conflict with the current signed rule set and
  decides again. The first valid ask answer wins.
- All current controllers can read all host data. Removed controllers
  cannot read new data (epoch keys) and nobody can read recorded traffic
  (forward secrecy). A removed key is never accepted again.

## Open questions

None at the moment.
