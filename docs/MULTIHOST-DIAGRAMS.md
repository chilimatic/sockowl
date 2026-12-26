# Diagrams for the many-hosts plan

Diagrams for [MULTIHOST.md](MULTIHOST.md), including the site aggregators
of phase 3b. Status: plan only. GitHub renders the Mermaid blocks; other
viewers show the source. Terms are as in the glossary of the plan.

## Hierarchy

### Trust hierarchy

Who may sign what. An arrow means "signs" or "gives rights to".

```mermaid
flowchart TD
    F["First controller<br/>sockowl fleet init<br/>creates the fleet, the hub and the recovery key"]
    RK["Recovery key<br/>offline, only adds a new controller"]
    G["Genesis manifest v1<br/>hash = fleet fingerprint"]
    M["Manifest vN<br/>hash chain to vN-1"]
    CK["Controller keys<br/>one per controller<br/>FIDO2 token or passphrase"]
    RQ["Request keys<br/>one per controller<br/>sign every write"]
    LP["Local person on every host<br/>uid 0 at a TTY, fleet approve"]
    D["sockowld on each host<br/>verifies manifest and writes itself"]
    C["Role: control<br/>writes rules, signs changes"]
    V["Role: view<br/>reads fleet data"]
    FW["Role: forwarder<br/>aggregator, no data"]

    F -->|signs| G
    G -->|chain| M
    CK -->|all controllers: changes that give rights| M
    CK -->|one controller: remove a member, suspend a controller 24 h| M
    CK -->|all except target: remove a controller| M
    LP -->|confirms only: add controller, add or move forwarder| M
    RK -->|recovery, with local confirmation| M
    M -->|names| C
    M -->|names| V
    M -->|names| FW
    C -->|holds| CK
    C -->|holds| RQ
    RQ -->|signed write| D
    M -->|verified head| D
```

### Site topology with aggregators

One point of entry per site. Thick lines: one outer Noise connection per
aggregator. Inside it, each host keeps its own inner session with the hub.
Each host first proves its key to the aggregator in an admission session.

```mermaid
flowchart LR
    subgraph SA["site-a (LAN, no internet for hosts)"]
        W1["web1"] -->|admission + inner session| AA["aggregator-a<br/>role forwarder<br/>checks host list"]
        W2["web2"] --> AA
        DB1["db1"] --> AA
        AB["aggregator-a2<br/>standby"]
        W1 -.->|failover| AB
    end
    subgraph SB["site-b (home)"]
        NAS["nas"] --> AG["aggregator-b"]
        PI["pi"] --> AG
    end
    subgraph YOU["controller machine (desk)"]
        HUB["sockowl-hub<br/>guarded local port 7466<br/>Noise auth for every peer"]
        UI["sockowl UI<br/>Noise session"]
        UI --> HUB
    end
    LAP["laptop<br/>no aggregator, roams"] --> HUB
    UI2["UI of a 2nd controller"] -->|Noise UI session| HUB
    AA ==> HUB
    AB -.-> HUB
    AG ==> HUB
```

### Process and privilege hierarchy on one host

```mermaid
flowchart TD
    K["Kernel: eBPF programs and maps<br/>GUARD keeps fleet port open"]
    D["sockowld<br/>root, no network listener<br/>verifies manifest and signed writes<br/>host key: /etc/sockowl/fleet/host.key"]
    S["/run/sockowl/sockowl.sock<br/>0660 root:sockowl"]
    R["sockowl-relay<br/>uid sockowl-relay, sandboxed<br/>only Noise key via LoadCredential"]
    SP["/var/lib/sockowl/fleet-spool<br/>received manifest versions"]
    FD["/var/lib/sockowl/fleet<br/>root 0700, verified chain, ledger"]
    L["local sockowl UI<br/>user in group sockowl"]
    AP["sockowl fleet approve<br/>uid 0 at a TTY"]
    N(("network<br/>Noise over TCP"))

    K --- D
    D --- S
    S ---|"peer uid check: reads + signed writes only"| R
    S --- L
    R -->|writes| SP
    SP -->|"read, verify"| D
    D --> FD
    AP -->|host key signs approval| FD
    R --- N
```

### Process hierarchy on the hub machine

```mermaid
flowchart TD
    N(("network<br/>Noise over TCP 7466"))
    HUB["sockowl-hub<br/>own user, no root<br/>no execve or execveat, writes only its state dir"]
    DB[("SQLite<br/>encrypted with the hub disk key<br/>history, findings, ledger")]
    AN["anomaly detection<br/>statistics"]
    AI["AI triage, optional<br/>separate process, local model, no tools"]
    HS["hub unix socket<br/>Noise UI sessions"]
    UI["sockowl UI"]
    NO["sockowl-notify"]
    REP["copies for other controllers<br/>encrypted with the epoch key"]

    N --> HUB
    HUB --> DB
    DB --> AN
    AN --> AI
    HUB --> HS
    HS --> UI
    HS --> NO
    HUB --> REP
    REP --> N
```

### Crate hierarchy

```mermaid
flowchart TD
    P["sockowl-proto (D1)<br/>wire types, HostToHub, HubToHost,<br/>versions, limits, raw string type"]
    F["sockowl-fleet<br/>manifest, CBOR, signatures,<br/>binding, write checks"]
    T["sockowl-transport<br/>Noise, cookie, frames, padding"]
    C["sockowl-common<br/>no_std kernel types, GuardKey"]
    E["sockowl-ebpf"]
    D["sockowl: sockowld, UI, notify"]
    R["sockowl-relay"]
    H["sockowl-hub"]

    C --> E
    C --> D
    P --> D
    P --> R
    P --> H
    F --> R
    F --> H
    F --> D
    T --> R
    T --> H
    T --> D
```

`sockowl-relay` and `sockowl-hub` do not depend on aya or ratatui. In
`sockowl`, the transport is used only by the UI and `sockowl-notify`,
never by `sockowld`.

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
    New->>New: make keys (sealed to TPM if present), measure binding
    New->>Hub: IK message 1 (mac1, timestamp only)
    Hub->>Hub: open invitation? accept unknown key for join only
    Hub->>New: IK message 2
    New->>Hub: join request: keys, binding, token proof bound to handshake hash
    Hub->>New: commit: hash of hub nonce
    New->>Hub: new host nonce
    Hub->>New: reveal hub nonce
    Hub-->>Ctl: 6 words from handshake hash and both nonces
    New-->>Ctl: same 6 words on its screen
    Ctl->>Ctl: compare both codes
    Ctl->>Hub: confirm, sign new member with controller key
    Hub->>C2: proposal
    C2->>Hub: signatures
    Hub->>Hub: all controllers signed: build manifest vN+1
    Hub->>New: manifest vN+1
    Note over Hub,New: no host confirms a new member, only all controllers
```

### Connection and data stream

```mermaid
sequenceDiagram
    participant D as sockowld (host)
    participant Relay as sockowl-relay (host)
    participant Hub as sockowl-hub
    participant UI as sockowl UI

    Relay->>Hub: IK message 1 (mac1, TAI64N timestamp only)
    Hub->>Hub: mac1 ok? timestamp newer? (cookie under load)
    Hub->>Hub: key in manifest? not suspended or removed?
    Hub->>Relay: IK message 2
    Relay->>Hub: hello (version major.minor, features, manifest head)
    Hub->>Relay: hello (manifest head)
    opt heads differ
        Hub->>Relay: missing manifest versions
        Relay->>D: drop versions into the spool dir
        D->>D: verify chain and signatures, update guard entries
        D-->>Relay: signed ack with new head
        Relay->>Hub: signed ack
    end
    loop every second
        D-->>Relay: full snapshot (unchanged local protocol)
        Relay->>Relay: delta, compress numbers only, pad
        Relay->>Hub: delta (ages, flows every 5 s, encrypted)
        Hub->>Hub: decode, limit, stamp receive time, store raw
        Hub->>UI: merged view, cleaned at display
    end
    Note over Relay,Hub: no data for 10 s: host shown red, offline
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
    A->>Hub: open channel 7
    H->>Hub: inner Noise handshake on channel 7 (host key)
    Hub->>Hub: identity from inner key, not from channel 7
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
    UI->>UI: sign with request key: ctx, fleet_fp, web2, base_rev, nonce, expiry
    opt write widens access
        UI->>UI: touch: controller key signs the same bytes
    end
    UI->>Hub: signed write for web2 (Noise UI session)
    Hub->>Hub: member has control? signature ok? (drop junk early)
    Hub->>Relay: signed write (encrypted)
    Relay->>D: signed write on the unix socket
    D->>D: peer uid sockowl-relay: only reads and signed writes
    D->>D: verify signature against own manifest head, host id, expiry, nonce
    D->>D: base_rev = current? apply, ledger entry, log "rule added by laptop-j"
    D-->>Relay: signed ack: applied, new rev, manifest head
    Relay-->>Hub: signed ack
    Hub-->>UI: status per host
```

### Local rule change and drift

All writes, also accept and revert, take the path UI, hub, relay,
`sockowld`, and `sockowld` checks the signature.

```mermaid
sequenceDiagram
    actor Local as local user on web2
    participant D as sockowld (web2)
    participant Relay as sockowl-relay (web2)
    participant Hub as sockowl-hub
    actor Ctl as controller (UI)

    Local->>D: add rule (local UI, socket or rules.toml)
    D->>D: ledger entry class local, origin local:j, hash chain, host signature
    D->>Relay: new ledger entry
    Relay->>Hub: new ledger entry
    Hub->>Hub: store copy, local entries since baseline
    Hub-->>Ctl: yellow problem: web2 drifted, 1 local change by j
    Ctl->>Hub: open diff for web2
    Hub-->>Ctl: rules added, removed, changed, with who, when, how
    alt accept
        Ctl->>Hub: AcceptBaseline rev, signed with request key
        Hub->>Relay: signed write
        Relay->>D: signed write
        D->>D: verify, rev still current? sign new baseline
    else revert
        Ctl->>Hub: ReplaceRules base_rev + baseline rules, signed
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
relay as in the diagram above.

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
    Note over H: timer expiry, learn mode, local ask answers: class auto, no new rev
```

### Epoch keys for copies on controllers

The hub is a trusted reader and keeps its own database under the hub disk
key. Epoch keys protect only the copies that are replicated to the other
controllers.

```mermaid
flowchart LR
    V5["manifest v5<br/>controllers A, B"] --> E1["epoch 1 key<br/>HPKE to data keys of A and B"]
    V6["manifest v6<br/>B removed"] --> E2["epoch 2 key<br/>HPKE to data key of A"]
    V7["manifest v7<br/>C added"] --> E3["epoch 3 key<br/>HPKE to data keys of A and C"]
    E1 --> D1[("copies written<br/>in epoch 1")]
    E2 --> D2[("copies written<br/>in epoch 2")]
    E3 --> D3[("copies written<br/>in epoch 3")]
    B["removed B"] -. "can read" .-> D1
    B -. "cannot read" .-x D2
    B -. "cannot read" .-x D3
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
    C1->>Hub: propose add-controller laptop2 on parent vN, signed by C1
    Hub->>N: proposal
    N->>Hub: signature with new controller key (proves the key)
    Hub->>C2: proposal
    C2->>C2: person confirms (touch or passphrase)
    C2->>Hub: signature
    Hub->>H1: proposal
    H1->>H1: local person: uid 0 at a TTY, sockowl fleet approve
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
        Hub->>Hub: diff unchanged: signatures kept, web2 no longer needed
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

    A->>Hub: suspend B for 24 h, signed by A
    Hub->>H: manifest vN+1
    H->>H: refuse B's signatures and writes, show B red
    Note over H: changes that give rights still wait for B
    alt removal
        A->>Hub: remove B, signed by A
        C->>Hub: remove B, signed by C
        Hub->>H: manifest vN+2: all controllers except B signed
        H->>H: B removed, key on the removed list
    else 24 h pass without a removal
        H->>H: suspension ends, B active again, logged
    end
    Note over A,C: a controller can always remove itself alone, never the last controller
```

### Fork detection

```mermaid
sequenceDiagram
    participant H1 as host web1
    participant H2 as host web2
    participant Hub as sockowl-hub
    participant C as controllers

    Hub->>H1: version X on parent vN
    Hub->>H2: version Y on parent vN
    H1-->>C: signed head statement: X
    H2-->>C: signed head statement: Y
    C->>C: two signed versions on parent vN: red fork problem
    C->>Hub: fork proof (X and Y) for every member
    Hub->>H1: fork proof
    Hub->>H2: fork proof
    H1->>H1: freeze, apply removals of both branches
    H2->>H2: freeze, apply removals of both branches
    C->>Hub: resolution: X wins, signed by every controller of vN except a removal target
    Hub->>H1: resolution
    Hub->>H2: resolution
    H2->>H2: drop Y, take X, unfreeze
    H1->>H1: unfreeze
    Note over C,H2: a hub that holds back the proof stays visible: the head statements differ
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
    DEC --> DB[("SQLite, raw bytes,<br/>disk key")]
    DEC --> MV["merged view"]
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

A member has two independent states. Drift and pending change are flags,
not states.

Liveness:

```mermaid
stateDiagram-v2
    [*] --> Offline
    Offline --> Online: session up, data arrives
    Online --> Offline: no data for 10 s
```

Membership:

```mermaid
stateDiagram-v2
    [*] --> Invited: fleet invite
    Invited --> Pending: join, code compared, controller signed
    Pending --> Active: all controllers signed
    Active --> Expiring: less than 14 days left
    Expiring --> Active: renewal signed by all controllers
    Expiring --> Expired: date passed
    Expired --> Active: renewal signed by all controllers
    Active --> Suspended: binding changed, same key twice, or controller suspended 24 h
    Suspended --> Active: controller confirms, new binding signed, or 24 h passed
    Suspended --> Pending: registers again with new keys
    Active --> Removed: fleet remove (manual)
    Expiring --> Removed: fleet remove (manual)
    Suspended --> Removed: fleet remove (manual)
    Expired --> Removed: fleet remove (manual)
    Removed --> [*]
```

Colors, the same as in the plan ("Member states"):

| State or flag | Color |
|---|---|
| online, active | green |
| pending, expiring, drift, pending change, clock skew, new network, old version, head lags | yellow |
| offline, expired, suspended, deadline passed, fork, invalid signature, ledger rolled back | red |
| invited, weak binding | grey |
| removed | not in the graph; in the audit log only |

A node shows the worst color of its states and flags. Nothing moves to
Removed without a person.

### Neural network for anomalies (phase 4b)

```mermaid
flowchart LR
    DB[("hub history<br/>checked data")] --> FE["features per program,<br/>host and 5 min window<br/>(numbers only)"]
    FE --> SEL{"older than 7 days<br/>and no open finding?"}
    SEL -- yes --> TR["weekly training<br/>own process, no network"]
    EXP["windows marked expected"] --> TR
    TR --> CHK{"change larger<br/>than the limit?"}
    CHK -- no --> M["active model per host"]
    CHK -- yes --> WAIT["yellow problem:<br/>old model stays until<br/>a person accepts"]
    REF["frozen reference model"]
    FE --> M
    FE --> REF
    M --> SC["score and reason<br/>(top features)"]
    REF --> SC
    SC --> AN["Anomalies tab,<br/>next to statistical score"]
```

