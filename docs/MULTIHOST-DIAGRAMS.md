# Diagrams for the many-hosts plan

Diagrams for [MULTIHOST.md](MULTIHOST.md), including the site aggregators
of phase 3b. Status: plan only. GitHub renders the Mermaid blocks; other
viewers show the source. Terms are as in the glossary of the plan.
"Controllers" always means active controllers (not suspended, not
dormant), with the exceptions stated for suspended ones.

## Hierarchy

### Trust hierarchy

Who may sign what. An arrow means "signs" or "gives rights to".

```mermaid
flowchart TD
    F["First controller<br/>sockowl fleet init<br/>creates the fleet, the hub and the recovery key"]
    RK["Recovery key<br/>offline, 72 h time lock,<br/>any active controller can veto"]
    G["Genesis manifest v1<br/>hash = fleet fingerprint"]
    M["Manifest vN<br/>hash chain to vN-1"]
    CK["Controller keys<br/>one per controller<br/>passphrase file"]
    RQ["Request keys<br/>one per controller<br/>alone: narrowing writes only"]
    AT["Liveness attestation<br/>every 30 days, else dormant"]
    LP["Local person on every host<br/>uid 0 at a TTY, fleet approve"]
    D["sockowld on each host<br/>verifies manifest, writes,<br/>dormancy and time locks itself"]
    C["Role: control<br/>writes rules, signs changes"]
    V["Role: view<br/>reads fleet data"]
    FW["Role: forwarder<br/>aggregator, no data"]

    F -->|signs| G
    G -->|chain| M
    CK -->|all active controllers: changes that give rights| M
    CK -->|one controller: remove a member, suspend a controller| M
    CK -->|all except target, after 24 h suspension: remove a controller| M
    CK -->|signs| AT
    AT -->|chain entry| M
    LP -->|confirms: add controller, forwarder, hub key move,<br/>removal with 2 controllers, recovery| M
    RK -->|recovery, with local confirmation| M
    M -->|names| C
    M -->|names| V
    M -->|names| FW
    C -->|holds| CK
    C -->|holds| RQ
    RQ -->|signed write, plus controller key unless narrowing| D
    M -->|verified head| D
```

### Site topology with aggregators

One point of entry per site. Thick lines: one outer Noise connection per
aggregator. Inside it, each host keeps its own inner session with the hub.
Each host first proves its key to the aggregator in an admission session.
A standby aggregator is in "Later".

```mermaid
flowchart LR
    subgraph SA["site-a (LAN, no internet for hosts)"]
        W1["web1"] -->|admission + inner session| AA["aggregator-a<br/>role forwarder<br/>checks host list, tags channels"]
        W2["web2"] --> AA
        DB1["db1"] --> AA
    end
    subgraph SB["site-b (home)"]
        NAS["nas"] --> AG["aggregator-b"]
        PI["pi"] --> AG
    end
    subgraph YOU["controller machine (desk)"]
        HUB["sockowl-hub<br/>guarded local port 7466 (DIR_IN)<br/>Noise auth for every peer"]
        UI["sockowl UI<br/>Noise session"]
        UI --> HUB
    end
    LAP["laptop<br/>no aggregator, roams"] --> HUB
    UI2["UI of a 2nd controller"] -->|Noise UI session| HUB
    AA ==> HUB
    AG ==> HUB
```

### Process and privilege hierarchy on one host

```mermaid
flowchart TD
    K["Kernel: eBPF programs and maps<br/>GUARD: fleet entries DIR_OUT only"]
    D["sockowld<br/>root, no network listener<br/>verifies manifest and signed writes<br/>host key: /etc/sockowl/fleet/host.key"]
    S["/run/sockowl/sockowl.sock<br/>0660 root:sockowl"]
    R["sockowl-relay<br/>uid sockowl-relay, sandboxed<br/>only Noise key via LoadCredential"]
    DI["relay address filter<br/>IPAddressAllow runtime property<br/>from verified head"]
    FD["/var/lib/sockowl/fleet<br/>root 0700, verified chain, ledger (fjall, encrypted,<br/>key sealed with systemd-creds)"]
    L["local sockowl UI<br/>user in group sockowl"]
    AP["sockowl fleet approve / apply --file<br/>uid 0 at a TTY"]
    N(("network<br/>Noise over TCP"))

    K --- D
    D --- S
    S ---|"uid check before group check:<br/>reads, manifest data, signed writes only"| R
    S --- L
    R -->|"manifest data as bytes on the socket"| D
    D -->|"verified head (read request)"| R
    D --> FD
    D -->|writes, restarts relay| DI
    AP -->|"host key signs approval,<br/>imports signed changes"| FD
    R --- N
```

### Process hierarchy on the hub machine

```mermaid
flowchart TD
    N(("network<br/>Noise over TCP 7466"))
    HUB["sockowl-hub<br/>own user, no root<br/>no execve or execveat, writes only its state dir"]
    PW["disk key passphrase<br/>entered at start, or LUKS"]
    DB[("fjall event store and projections<br/>values encrypted, key from the hub disk key<br/>history, findings, ledger")]
    AN["anomaly detection<br/>statistics, in the hub"]
    TR["sockowl-train unit<br/>own user, no network<br/>Isolation Forest"]
    AI["sockowl-triage unit, optional<br/>own user, local model, no tools"]
    HS["hub unix socket<br/>Noise UI sessions"]
    UI["sockowl UI"]
    NO["sockowl-notify"]
    REP["ledger copies for controllers<br/>encrypted with the epoch key"]

    N --> HUB
    PW --> HUB
    HUB --> DB
    DB --> AN
    HUB -->|"unix socket, read-only snapshot"| TR
    TR -->|"model with MAC"| HUB
    HUB -->|"unix socket, read-only snapshot"| AI
    HUB --> HS
    HS --> UI
    HS --> NO
    HUB --> REP
    REP --> N
```

### Crate hierarchy

```mermaid
flowchart TD
    P["sockowl-proto (D1)<br/>wire types, HostToHub, HubToHost,<br/>UiToHub, HubToUi, versions, limits, raw string type"]
    F["sockowl-fleet<br/>manifest, CBOR, signatures,<br/>binding, write checks, dormancy"]
    T["sockowl-transport<br/>Noise, mac1, frames, padding"]
    C["sockowl-common<br/>no_std kernel types, GuardKey"]
    E["sockowl-ebpf"]
    D["sockowl: sockowld, UI, notify"]
    R["sockowl-relay"]
    A["sockowl-aggregator"]
    H["sockowl-hub"]

    C --> E
    C --> D
    P --> D
    P --> R
    P --> A
    P --> H
    F --> R
    F --> A
    F --> H
    F --> D
    T --> R
    T --> A
    T --> H
    T --> D
```

`sockowl-relay`, `sockowl-aggregator` and `sockowl-hub` do not depend on
aya or ratatui. In `sockowl`, the transport is used only by the UI and
`sockowl-notify`, never by `sockowld`.

## Communication

### Registration of a new host

```mermaid
sequenceDiagram
    actor Ctl as controller (person)
    participant Hub as sockowl-hub
    participant New as new host (web3)
    participant C2 as other controllers

    Ctl->>Hub: sockowl fleet invite web3
    Hub-->>Ctl: token fleet_fp:hub_noise_pub:secret (15 min, single use)
    Ctl->>New: sockowl fleet join hub:7466, token on stdin
    New->>New: make keys, measure binding, temporary DIR_OUT guard entry
    New->>Hub: IK message 1 (mac1, timestamp only)
    Hub->>Hub: open invitation? accept unknown key for join only
    Hub->>New: IK message 2
    New->>Hub: join request: keys, binding, token proof, signed by the new key
    Hub->>New: commit: hash of hub nonce
    New->>Hub: new host nonce
    Hub->>New: reveal hub nonce
    New->>New: code = 6 words from H(fleet_fp, own public keys, nonces)
    Hub-->>Ctl: proposal with the public keys and both nonces
    Ctl->>Ctl: UI computes the code itself from the keys it will sign
    Ctl->>Ctl: compare with the code on web3's screen
    Ctl->>Hub: confirm, sign new member with controller key
    Hub->>C2: proposal
    C2->>Hub: signatures (each UI checks the keys too)
    Hub->>Hub: all active controllers signed: build manifest vN+1
    Hub->>New: manifest vN+1
    Note over Hub,New: no host confirms a new member, only all active controllers
```

### Connection and data stream

```mermaid
sequenceDiagram
    participant D as sockowld (host)
    participant Relay as sockowl-relay (host)
    participant Hub as sockowl-hub
    participant UI as sockowl UI

    Relay->>D: read request: verified head (hub addresses and key)
    D-->>Relay: verified head
    Relay->>Hub: IK message 1 (mac1, TAI64N timestamp, at least last sent + 1)
    Hub->>Hub: mac1 ok? timestamp newer than the stored one?
    Hub->>Hub: key in manifest? not suspended or removed?
    Hub->>Relay: IK message 2
    Relay->>Hub: hello (version major.minor, features, manifest head)
    Hub->>Relay: hello (manifest head)
    opt heads differ
        Hub->>Relay: missing manifest versions
        Relay->>D: manifest data as bytes on the socket
        D->>D: verify chain and signatures, update guard entries and relay address filter
        D-->>Relay: signed ack with new head
        Relay->>Hub: signed ack
    end
    loop every second
        D-->>Relay: full snapshot (unchanged local protocol)
        Relay->>Relay: delta, compress numbers only, pad
        Relay->>Hub: delta, connection log events, signed state statement
        Hub->>Hub: decode, limit, stamp receive time, store raw
        Hub->>UI: HubToUi delta for this host, cleaned at display
    end
    Hub->>Relay: head beacons of the controllers (every minute)
    Relay->>D: beacons on the socket
    Note over Relay,Hub: no data for 10 s: red offline, unless the host said it goes to sleep (grey)
```

### Nested sessions through an aggregator

The aggregator carries the inner sessions without their keys.

```mermaid
sequenceDiagram
    participant H as host web1
    participant A as aggregator-a (forwarder)
    participant Hub as sockowl-hub

    A->>Hub: outer Noise handshake (aggregator key)
    Hub->>Hub: aggregator in manifest with role forwarder?
    H->>A: admission session, light Noise IK (host key)
    A->>A: web1 in my host list of the verified manifest?
    A->>Hub: open channel 7, tagged with web1's key
    H->>Hub: inner Noise handshake on channel 7 (host key)
    Hub->>Hub: inner key = channel tag? identity from inner key
    Hub->>Hub: manifest lists web1 for aggregator-a? channels within list?
    loop every second
        H->>Hub: update, encrypted end to end, sequence n
        Note over A: sees channel 7 and padded size only
    end
    Hub->>H: signed write, inside the inner session
    alt aggregator drops, holds back or delays messages
        Hub->>Hub: sequence gap, missing heartbeat or delay over limit
        Note over Hub: problem for web1, cause via aggregator-a
    end
```

### A rule change from a controller

```mermaid
sequenceDiagram
    actor User
    participant UI as UI of a controller
    participant Hub as sockowl-hub
    participant Relay as sockowl-relay (web2)
    participant D as sockowld (web2)

    User->>UI: block curl to example.org on web2
    UI->>UI: rules shown match web2's signed state statement?
    UI->>UI: sign write map with request key: host, base_rev, head, issued_at, nonce, expiry
    opt write is not narrowing
        UI->>UI: separate dialog with decoded content, passphrase: controller key signs the same map
    end
    UI->>Hub: signed write for web2 (Noise UI session)
    Hub->>Hub: member has control? signature ok? (drop junk early)
    Hub->>Relay: signed write (encrypted)
    Relay->>D: signed write on the unix socket
    D->>D: peer uid sockowl-relay: only reads and signed writes
    D->>D: signature, active controller, host id, issued_at, expiry, nonce
    D->>D: signer head not older? beacon within 10 min?
    D->>D: class by variant and diff, content hash, rate limit
    D->>D: base_rev = counter? apply, ledger entry, log "rule added by laptop-j"
    D-->>Relay: signed ack: applied, new rev, manifest head
    Relay-->>Hub: signed ack
    Hub-->>UI: status per host
```

### Local rule change and drift

All writes from a remote controller, also accept and revert, take the
path UI, hub, relay, `sockowld`, and `sockowld` checks the signature. A
controller may accept drift on its own machine over the local socket.

```mermaid
sequenceDiagram
    actor Local as local user on web2
    participant D as sockowld (web2)
    participant Relay as sockowl-relay (web2)
    participant Hub as sockowl-hub
    actor Ctl as controller (UI)

    Local->>D: add rule (local UI, socket, ask answer, learn mode or rules.toml)
    D->>D: ledger entry class local or file, origin local:j, counter +1, host signature
    D->>Relay: new ledger entry
    Relay->>Hub: new ledger entry
    Hub->>Hub: store copy, local entries since baseline
    Hub-->>Ctl: yellow problem: web2 drifted, 1 local change by j
    Ctl->>Hub: open diff for web2
    Hub-->>Ctl: rules added, removed, changed, with who, when, how
    alt accept
        Ctl->>Hub: AcceptBaseline rev, request key and controller key
        Hub->>Relay: signed write
        Relay->>D: signed write
        D->>D: verify, rev still current? sign new baseline, counter +1
    else revert
        Ctl->>Hub: ReplaceRules base_rev + baseline rules, request key and controller key
        Hub->>Relay: signed write
        Relay->>D: signed write
        D->>D: verify, base_rev current? apply, ledger entry
    end
    D-->>Relay: signed ack or conflict
    Relay-->>Hub: signed ack or conflict
    Hub-->>Ctl: result
    Note over Hub: problem stays until accept or revert
```

### Two controllers change the same host

Short form: every request and answer here goes through the hub and the
relay as in the diagram above. Revisions are shown as the counter.

```mermaid
sequenceDiagram
    participant C1 as controller laptop
    participant C2 as controller desk
    participant H as sockowld web2 (only writer of its rules)

    H-->>C1: snapshot, rules rev 41
    H-->>C2: snapshot, rules rev 41
    C1->>H: add rule X, base_rev 41, signed
    H->>H: signature ok, 41 = 41: apply, ledger entry, rev 42
    H-->>C1: applied, rev 42, signed ack
    C2->>H: add rule Y, base_rev 41, signed
    H->>H: signature ok, 41 is not 42: apply nothing
    H-->>C2: conflict: rev 42, current rule set, entries 41 to 42, signed
    C2->>C2: check signatures and hash chain, show what changed
    C2->>H: add rule Y again, base_rev 42 (after a person decides)
    H-->>C2: applied, rev 43
    Note over H: only the end of a timed rule and a blocklist reload are auto: counter unchanged, rule-set hash updated
```

### Out-of-band delivery

When the hub cannot deliver a signed change, a local person brings it.

```mermaid
sequenceDiagram
    actor Ctl as controller
    actor LP as local person on web1
    participant D as sockowld (web1)

    Ctl->>Ctl: sockowl fleet export --head (signed chain, hub move or recovery)
    Ctl->>LP: file over SSH
    LP->>D: sockowl fleet apply --file change.cbor (uid 0 at a TTY)
    D->>D: verify against own chain, as if from the relay
    D->>D: new hub key or address: rewrite guard entries and relay address filter
    opt change needs a local person
        LP->>D: sockowl fleet approve --file proposal.cbor
        D-->>LP: approval or rejection, signed with the host key, as a file
        LP->>Ctl: file back over SSH
    end
```

### Epoch keys for ledger copies on controllers

The hub is a trusted reader and keeps its own database under the hub disk
key. Epoch keys protect only the ledger copies on the controllers. A new
epoch starts when a controller is added, removed, becomes dormant or is
reactivated.

```mermaid
flowchart LR
    V5["manifest v5<br/>controllers A, B"] --> E1["epoch 1 key<br/>HPKE to data keys of A and B"]
    V6["manifest v6<br/>B removed"] --> E2["epoch 2 key<br/>HPKE to data key of A"]
    V7["manifest v7<br/>C added"] --> E3["epoch 3 key<br/>HPKE to data keys of A and C"]
    DM["C dormant<br/>(no attestation 30 days)"] --> E4["epoch 4 key<br/>HPKE to data key of A"]
    E1 --> D1[("copies written<br/>in epoch 1")]
    E2 --> D2[("copies written<br/>in epoch 2")]
    E3 --> D3[("copies written<br/>in epoch 3")]
    E4 --> D4[("copies written<br/>in epoch 4")]
    B["removed B"] -. "can read" .-> D1
    B -. "cannot read" .-x D2
    B -. "cannot read" .-x D3
    CD["dormant C, old keys"] -. "cannot read" .-x D4
```

### Adding a new controller

```mermaid
sequenceDiagram
    participant C1 as controller laptop (first)
    participant C2 as controller desk
    participant N as new controller laptop2
    participant Hub as sockowl-hub
    participant H1 as host web1
    participant H2 as host web2 (offline)

    N->>Hub: registered as user member (token and code comparison)
    N->>N: make controller, request and data keys
    C1->>Hub: propose add-controller laptop2 (id, expiry, preconditions), signed by C1
    Hub->>N: proposal
    N->>Hub: signature with new controller key (proves the key)
    Hub->>C2: proposal
    C2->>C2: person confirms (passphrase dialog with decoded change)
    C2->>Hub: signature
    Hub->>H1: proposal
    H1->>H1: local person: uid 0 at a TTY, sockowl fleet approve (yes or no)
    H1->>Hub: approval signed with host key
    Hub--xH2: not reachable
    Note over Hub: pending, laptop2 not a controller yet
    alt web2 comes back before the deadline
        Hub->>H2: proposal
        H2->>Hub: approval after local confirmation
        Hub->>Hub: all signatures: build vN+1
        Note over Hub: vN+1 active, laptop2 is a controller
    else deadline (7 days) passed
        Note over Hub: web2 red: deadline passed
        C1->>Hub: fleet remove web2, signed by C1 (logged, shown)
        Hub->>Hub: vN+1 = web2 removed, proposal rebased onto vN+1
        Hub->>Hub: preconditions still hold: signatures kept, web2 no longer needed
        Note over Hub: vN+2 active, laptop2 is a controller
    end
```

### Suspending and removing a controller

```mermaid
sequenceDiagram
    participant A as controller A
    participant B as controller B (suspect)
    participant C as controller C
    participant Hub as sockowl-hub
    participant H as hosts

    A->>Hub: suspend B (48 h), signed by A
    Hub->>H: manifest vN+1
    H->>H: refuse B's signatures and writes, except removals and an objection, show B red
    Note over H: changes that give rights still wait for B
    alt B objects
        B->>Hub: objection, signed with B's controller key
        Hub->>H: manifest vN+2
        H->>H: A and B both suspended, red, until recovery
    else removal after at least 24 h
        A->>Hub: remove B, signed by A
        C->>Hub: remove B, signed by C
        Hub->>H: manifest vN+2: all controllers except B signed
        H->>H: suspension at least 24 h old? B removed, key on the removed list
        Note over H: with only 2 controllers: also a local person on every host
    else 48 h pass without a removal
        H->>H: suspension ends by the host clock, B active again, logged
        Note over H: B cannot be suspended again for 7 days
    end
    Note over A,C: a controller can always remove itself alone, never the last controller
```

### Fork detection

Different orders of changes that do not conflict are not a fork. This
shows two conflicting changes, each fully signed, on the same parent.

```mermaid
sequenceDiagram
    participant H1 as host web1
    participant H2 as host web2
    participant Hub as sockowl-hub
    participant C as controllers

    Hub->>H1: version X on parent vN
    Hub->>H2: version Y on parent vN (conflicts with X)
    H1-->>C: signed state statement: head X
    H2-->>C: signed state statement: head Y
    C->>C: two conflicting signed versions on vN: red fork problem
    C->>Hub: fork proof (X and Y) for every member
    Hub->>H1: fork proof
    Hub->>H2: fork proof
    H1->>H1: freeze, apply member removals and suspensions of both branches
    H2->>H2: freeze, controller removals: suspend the targets instead
    opt one key signed both X and Y
        C->>C: equivocation proof: signer suspended, excluded
    end
    alt resolution signers left
        C->>Hub: resolution: X wins, signed by active controllers of vN except excluded ones
        Hub->>H1: resolution
        Hub->>H2: resolution
        H2->>H2: drop Y, take X, unfreeze
        H1->>H1: unfreeze
    else no signer left
        Note over C,H2: only recovery resolves, recovery outranks the fork rules
    end
```

### Recovery

```mermaid
sequenceDiagram
    actor RK as holder of the recovery key
    participant Hub as sockowl-hub (or files over SSH)
    participant AC as active controllers
    participant H1 as host web1
    participant H2 as host web2

    RK->>Hub: recovery change: add controller N, remove or reactivate named controllers, hub addresses
    Hub->>AC: recovery pending, red, 72 h left
    Hub->>H1: recovery change
    Hub->>H2: recovery change
    H1->>H1: store, start 72 h on own clock, red
    H1->>H1: local person confirms (fleet approve or approve --file)
    H2->>H2: no local person confirms
    alt an active controller vetoes
        AC->>Hub: veto, signed with controller key
        Hub->>H1: veto
        H1->>H1: recovery ended, logged
    else 72 h pass without a veto
        H1->>H1: confirmed, 72 h passed, no veto: apply, unfreeze if frozen
        H2->>H2: not confirmed: does not apply, left out
        Note over H2: N removes web2, a local person runs fleet leave and joins again
    end
```

## Flow

### Data flow from kernel to screen

```mermaid
flowchart LR
    K["kernel maps"] --> T["Monitor::tick"]
    T --> S["Snapshot"]
    S --> D["sockowld"]
    D --> US["unix socket"]
    US --> R["sockowl-relay<br/>delta from full snapshots"]
    R --> Z["compress numbers only,<br/>pad, Noise encrypt"]
    Z --> NET(("TCP"))
    NET --> HUB["sockowl-hub"]
    HUB --> DEC["decode, limit,<br/>stamp receive time"]
    DEC --> DB[("fjall, CBOR envelopes,<br/>raw bytes, disk key")]
    DEC --> MV["HubToUi deltas per host"]
    MV --> SAN["sanitize at display"]
    SAN --> UI["UI and fleet graph"]
    DB --> AN["anomaly detection"]
    AN --> PR["Problems and findings"]
    PR --> SAN
    PR --> NO["sockowl-notify<br/>escaped, no links"]
```

### Untrusted data pipeline in the hub

```mermaid
flowchart TD
    IN["encrypted frame"] --> DEC1{"Noise decrypt ok?"}
    DEC1 -- no --> DROP["close connection,<br/>red problem for host"]
    DEC1 -- yes --> SZ{"within size limits?"}
    SZ -- no --> DROP
    SZ -- yes --> PARSE{"parse HostToHub<br/>known major, ignore unknown fields of a newer minor,<br/>depth and length limits"}
    PARSE -- no --> DROP
    PARSE -- yes --> RANGE{"numbers in range?"}
    RANGE -- no --> DROP
    RANGE -- yes --> RAW["opaque raw strings,<br/>stored as bytes"]
    RAW --> SAN["text::sanitize at display:<br/>controls, bidi, U+2028/2029, cut length"]
    SAN --> SHOW["show, count, store<br/>never execute"]
```

### Member states

A member has two independent states. Drift, pending change, frozen and
recovery pending are flags, not states.

Liveness:

```mermaid
stateDiagram-v2
    [*] --> Offline
    Offline --> Online: session up, data arrives
    Online --> Offline: no data for 10 s
    Online --> Sleeping: going to sleep, or marked expected offline
    Offline --> Sleeping: marked expected offline
    Sleeping --> Online: session up, data arrives
    Sleeping --> Offline: expected offline time ended
```

Membership, for members and controllers in one diagram. Edges marked
"(controller)" exist only for controllers, edges marked "(not
controllers)" only for other members. A controller never takes
Expiring, Expired or the restore.

```mermaid
stateDiagram-v2
    [*] --> Invited: fleet invite
    Invited --> Pending: join, code compared, controller signed
    Invited --> Removed: fleet remove (manual)
    Pending --> Active: all active controllers signed
    Pending --> Removed: fleet remove (manual)
    Active --> Expiring: less than 14 days left (not controllers)
    Expiring --> Active: weekly renewal batch signed
    Expiring --> Expired: date passed
    Active --> Expired: date passed, checked again after a resume or restore (not controllers)
    Expiring --> Suspended: binding changed, or same key with two bindings
    Expired --> Active: renewal signed by all active controllers
    Active --> Suspended: binding changed, same key with two bindings, or controller suspended
    Suspended --> Active: controller confirms, new binding signed, or 48 h passed; controller: 48 h passed or by recovery
    Suspended --> Pending: registers again with new keys
    Active --> Objecting: (controller) as the suspender, when its target objects
    Suspended --> Objecting: (controller) by its objection
    Objecting --> Active: (controller) only by recovery
    Objecting --> Removed: (controller) only by recovery
    Active --> Dormant: (controller) without attestation for 30 days
    Dormant --> Active: (controller) within 180 days: sync, new keys, all active controllers confirm; or by recovery
    Dormant --> Pending: (controller) after 180 days: as a new controller
    Dormant --> Suspended: (controller) a frozen member instead of a removal
    Suspended --> Suspended: (controller) equivocation proof, or a frozen member instead of a removal
    Active --> Removed: fleet remove (manual); controller: its own removal or recovery
    Expiring --> Removed: fleet remove (manual)
    Suspended --> Removed: fleet remove (manual, controller after 24 h, or recovery)
    Expired --> Removed: fleet remove (manual)
    Dormant --> Removed: (controller) fleet remove (manual), or by recovery
    Removed --> Active: restore within 24 h to the state before (not controllers)
    Removed --> Expiring: restore within 24 h to the state before (not controllers)
    Removed --> Expired: restore within 24 h to the state before (not controllers)
    Removed --> Suspended: restore within 24 h to the state before (not controllers)
    Removed --> [*]
```

Colors, the same as in the plan ("Member states"):

| State or flag | Color |
|---|---|
| online, active | green |
| pending, expiring, drift, pending change, clock skew, new network, old version, head lags, sleeping for more than 7 days, write rate limit hit | yellow |
| offline, expired, suspended, objection, deadline passed, rejected, fork or frozen, invalid signature, ledger rolled back, rules do not match statement, no head beacon, recovery pending, cannot read manifest | red |
| invited, sleeping, dormant | grey |
| removed | not in the graph; in the audit log only |

A node shows the worst color of its states and flags, in this order: red,
yellow, grey, green. Nothing moves to Removed without a person.

### Isolation Forest for anomalies (phase 4b)

```mermaid
flowchart LR
    LOG[("hub history<br/>connection log events")] --> GEO["ASN and country<br/>hub's own geoip lookup"]
    GEO --> FE["features per program (top 50 + other),<br/>host and 5 min window<br/>clamped, NaN refused"]
    FE --> SEL{"older than 7 days<br/>and no open finding?"}
    SEL -- yes --> TR["weekly training<br/>sockowl-train unit, no network"]
    EXP["expected marks<br/>controller-signed, scoped, expiring"] --> TR
    TR --> CHK{"score shift on the<br/>held-out set over the limit?"}
    CHK -- no --> MAC["model file with MAC<br/>from the hub disk key"]
    MAC --> M["active model per host"]
    CHK -- yes --> WAIT["yellow problem:<br/>old model stays until<br/>a controller accepts"]
    REF["frozen reference model<br/>first 21 days, refresh only<br/>with controller sign-off"]
    FE --> M
    FE --> REF
    M --> SC["score and reason<br/>(top features)"]
    REF --> SC
    SC --> AN["Anomalies tab,<br/>next to statistical score"]
```

### Event streams and versions

```mermaid
flowchart LR
    CMD["command<br/>signed write, proposal, answer"] --> W{"single writer<br/>of the stream checks it"}
    W -- refused --> ERR["error or conflict,<br/>no event"]
    W -- accepted --> EV["event appended<br/>type, version, stream, seq, prev, sig"]
    EV --> ST[("stream<br/>manifest, ledger/host, alive,<br/>telemetry, findings, audit")]
    ST --> RD{"reader:<br/>next seq?"}
    RD -- gap --> ASK["ask for missing events"]
    RD -- duplicate --> DROP["drop"]
    RD -- next --> VER{"version known?"}
    VER -- no, forever stream --> STOP["stop the stream here,<br/>red problem"]
    VER -- no, telemetry --> CNT["drop and count,<br/>yellow problem"]
    VER -- yes --> UP["upcast V1 to V2 ... to current<br/>(in memory, stored bytes unchanged)"]
    UP --> FOLD["fold into state<br/>(snapshot is only a cache)"]
```

### Write transaction on a host

```mermaid
stateDiagram-v2
    [*] --> Received
    Received --> Verified: signatures, role, class, hash, head, nonce ok
    Received --> Refused: any check fails
    Verified --> Prepared: new table built and checked in memory
    Verified --> Refused: table invalid
    Prepared --> Committed: lock, base_rev equal, append event, fsync
    Prepared --> Conflict: base_rev changed, unlock
    Committed --> Applied: write inactive half, flip CFG_ACTIVE, unlock
    Committed --> Stuck: kernel map write fails
    Stuck --> Applied: retry from the fold succeeds
    Applied --> Saved: rules.toml from the fold, temp file and rename
    Saved --> Acked: answer applied, new revision
    Refused --> [*]
    Conflict --> [*]
    Acked --> [*]
    note right of Committed
        the only atomic window
        crash after commit: replay rebuilds the table
    end note
```

