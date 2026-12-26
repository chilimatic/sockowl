# Diagrams for the many-hosts plan

Diagrams for [MULTIHOST.md](MULTIHOST.md), including the site aggregators
of phase 3b. Status: plan only. GitHub renders
the Mermaid blocks; other viewers show the source.

## Hierarchy

### Trust hierarchy

Who may sign what. An arrow means "signs" or "gives rights to".

```mermaid
flowchart TD
    A["Admin keys<br/>hardware token or passphrase<br/>(optional M of N)"]
    G["Genesis manifest v1<br/>hash = fleet fingerprint"]
    M["Manifest vN<br/>hash chain to vN-1"]
    H["Host members<br/>sign approvals for themselves only"]
    C["Role: control<br/>may change rules"]
    V["Role: view<br/>data only"]
    B1["Binding: tpm"]
    B2["Binding: file<br/>(weak)"]

    A -->|signs| G
    G -->|chain| M
    A -->|signs every change| M
    H -->|countersign changes that give rights| M
    M -->|names| C
    M -->|names| V
    M -->|records| B1
    M -->|records| B2
```

### Site topology with aggregators

One point of entry per site. Thick lines: one outer Noise connection per
aggregator. Inside it, each host keeps its own inner session with the hub.

```mermaid
flowchart LR
    subgraph SA["site-a (LAN, no internet for hosts)"]
        W1["web1"] --> AA["aggregator-a<br/>role forwarder"]
        W2["web2"] --> AA
        DB1["db1"] --> AA
        AB["aggregator-a2<br/>standby"]
        W1 -.->|failover| AB
    end
    subgraph SB["site-b (home)"]
        NAS["nas"] --> AG["aggregator-b"]
        PI["pi"] --> AG
    end
    subgraph YOU["your machine"]
        HUB["sockowl-hub<br/>accepts aggregator addresses only"]
        UI["sockowl UI"]
        HUB --> UI
    end
    LAP["laptop<br/>no aggregator"] --> HUB
    AA ==> HUB
    AB -.-> HUB
    AG ==> HUB
```

### Process and privilege hierarchy on one host

```mermaid
flowchart TD
    K["Kernel: eBPF programs and maps"]
    D["sockowld<br/>root, no network listener"]
    S["/run/sockowl/sockowl.sock<br/>0660 root:sockowl"]
    R["sockowl-relay<br/>own user, group sockowl, sandboxed"]
    L["local sockowl UI<br/>user in group sockowl"]
    N(("network<br/>Noise over TCP"))

    K --- D
    D --- S
    S --- R
    S --- L
    R --- N
```

### Process hierarchy on your machine (the hub)

```mermaid
flowchart TD
    N(("network<br/>Noise over TCP"))
    HUB["sockowl-hub<br/>own user, no root<br/>no execve, writes only its state dir"]
    DB[("SQLite<br/>history, findings, audit")]
    AN["anomaly detection<br/>statistics"]
    AI["AI triage, optional<br/>local model, no tools"]
    HS["hub unix socket"]
    UI["sockowl UI"]
    NO["sockowl-notify"]

    N --> HUB
    HUB --> DB
    DB --> AN
    AN --> AI
    HUB --> HS
    HS --> UI
    HS --> NO
```

### Crate hierarchy

```mermaid
flowchart TD
    P["sockowl-proto (D1)<br/>wire types, HostToHub, HubToHost,<br/>decode and sanitize, limits"]
    F["sockowl-fleet<br/>manifest, signatures, binding"]
    T["sockowl-transport<br/>Noise, frames, padding"]
    C["sockowl-common<br/>no_std kernel types"]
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
```

`sockowl-relay` and `sockowl-hub` do not depend on aya or ratatui.

## Communication

### Registration of a new host

```mermaid
sequenceDiagram
    actor Admin
    participant Hub as sockowl-hub (your machine)
    participant New as new host (web3)
    participant Others as other hosts

    Admin->>Hub: sockowl fleet invite web3 --role view
    Hub-->>Admin: one-time token (15 min, single use)
    Admin->>New: sockowl fleet join hub:7466 token
    New->>New: make keys (TPM if present), measure binding
    New->>Hub: Noise handshake + join request (keys, binding, token)
    Hub-->>Admin: 6-word code from handshake hash
    New-->>Admin: same 6-word code on its screen
    Admin->>Admin: compare both codes
    Admin->>Hub: confirm, sign manifest vN+1 (touch or passphrase)
    Hub->>Others: proposal vN+1
    Others->>Others: local person runs sockowl fleet approve
    Others->>Hub: host signatures
    Hub->>New: manifest vN+1 with all signatures
    Note over Hub,New: web3 is active only when every member signed
```

### Connection and data stream

```mermaid
sequenceDiagram
    participant Relay as sockowl-relay (host)
    participant Hub as sockowl-hub
    participant UI as sockowl UI

    Relay->>Hub: Noise IK message 1 (host static key, encrypted)
    Hub->>Hub: key in manifest? role? binding? not suspended?
    Hub->>Relay: Noise IK message 2
    Relay->>Hub: hello (proto version, features, manifest version)
    Hub->>Relay: hello (manifest version)
    opt manifest versions differ
        Hub->>Relay: missing manifest versions
        Relay->>Relay: verify chain and signatures
    end
    loop every second
        Relay->>Hub: snapshot or delta (zstd, padded, encrypted)
        Hub->>Hub: decode, limit, sanitize, store
        Hub->>UI: merged view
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
    H->>A: connect (LAN only)
    A->>A: web1 listed for this aggregator?
    A->>Hub: open channel 7 for web1
    H->>Hub: inner Noise handshake on channel 7 (host key)
    Hub->>Hub: web1 uses aggregator-a in manifest?
    loop every second
        H->>Hub: snapshot, encrypted end to end, sequence n
        Note over A: sees channel 7 and padded size only
    end
    Hub->>H: signed rule change, inside the inner session
    alt aggregator drops or holds back messages
        Hub->>Hub: sequence gap or missing heartbeat
        Note over Hub: red problem for web1, cause via aggregator-a
    end
```

### A rule change from a control machine

```mermaid
sequenceDiagram
    actor User
    participant UI as UI on a control machine
    participant Hub as sockowl-hub
    participant Relay as sockowl-relay (web2)
    participant D as sockowld (web2)

    User->>UI: block curl to example.org on web2
    UI->>Hub: HubToHost::Request for web2, signed by the member key
    Hub->>Hub: member has control in manifest?
    Hub->>Relay: request (encrypted)
    Relay->>Relay: check role again, request type is write
    Relay->>D: request on the unix socket, with member name
    D->>D: apply rule, log "rule added by laptop-j"
    D-->>Relay: status
    Relay-->>Hub: status
    Hub-->>UI: status per host
```

### Local rule change and drift

```mermaid
sequenceDiagram
    actor Local as local user on web2
    participant D as sockowld (web2)
    participant Hub as sockowl-hub
    actor Ctl as control member

    Local->>D: add rule (local UI, socket or rules.toml)
    D->>D: change log entry, origin local:j, hash chain, host signature
    D->>Hub: new log entry (through the relay)
    Hub->>Hub: store copy, compare with baseline
    Hub-->>Ctl: yellow problem: web2 drifted, 1 local change by j
    Ctl->>Hub: open diff for web2
    Hub-->>Ctl: rules added, removed, changed, with who, when, how
    alt accept
        Ctl->>Hub: accept, signed by the member
        Hub->>D: new baseline
    else revert
        Ctl->>D: write request: set baseline rules (logged)
    end
    Note over Hub: problem stays until accept or revert
```

### Granting control

```mermaid
sequenceDiagram
    actor Admin
    participant Hub as sockowl-hub
    participant H1 as host web1
    participant H2 as host web2 (offline)

    Admin->>Hub: sockowl fleet propose grant-control laptop
    Hub-->>Admin: diff of manifest vN to vN+1
    Admin->>Hub: sign (touch or passphrase)
    Hub->>H1: proposal
    H1->>H1: local person confirms
    H1->>Hub: signature
    Hub--xH2: not reachable
    Note over Hub: pending, web2 red: change not active
    alt web2 comes back
        Hub->>H2: proposal
        H2->>Hub: signature after local confirmation
        Hub->>H1: manifest vN+1 active
    else admin removes web2 by hand
        Admin->>Hub: sockowl fleet remove web2 (signed)
        Note over Hub: removal logged and shown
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
    US --> R["sockowl-relay"]
    R --> Z["zstd, pad, Noise encrypt"]
    Z --> NET(("TCP"))
    NET --> HUB["sockowl-hub"]
    HUB --> DEC["decode and sanitize"]
    DEC --> DB[("SQLite")]
    DEC --> MV["merged view"]
    MV --> UI["UI and fleet graph"]
    DB --> AN["anomaly detection"]
    AN --> PR["Problems and findings"]
    PR --> UI
    PR --> NO["sockowl-notify"]
```

### Untrusted data pipeline in the hub

```mermaid
flowchart TD
    IN["encrypted frame"] --> DEC1{"Noise decrypt ok?"}
    DEC1 -- no --> DROP["close connection,<br/>red problem for host"]
    DEC1 -- yes --> SZ{"within size limits?"}
    SZ -- no --> DROP
    SZ -- yes --> PARSE{"parse HostToHub<br/>deny unknown fields,<br/>depth and length limits"}
    PARSE -- no --> DROP
    PARSE -- yes --> RANGE{"numbers in range?"}
    RANGE -- no --> DROP
    RANGE -- yes --> SAN["text::sanitize every string,<br/>cut to max length"]
    SAN --> TYPED["display types only"]
    TYPED --> SHOW["show, count, store<br/>never execute"]
```

### Member states

```mermaid
stateDiagram-v2
    [*] --> Invited: fleet invite
    Invited --> Pending: join + code compared + admin signed
    Pending --> Active: every member signed
    Active --> Offline: no data for 10 s
    Offline --> Active: back online
    Active --> Expiring: less than 14 days left
    Expiring --> Active: renewal signed by all
    Expiring --> Expired: date passed
    Expired --> Active: renewal signed by all
    Active --> Suspended: binding changed or suspicious use
    Suspended --> Pending: registers again
    Active --> Removed: fleet revoke or fleet remove (manual)
    Offline --> Removed: fleet remove (manual)
    Suspended --> Removed: fleet revoke (manual)
    Expired --> Removed: fleet remove (manual)
    Removed --> [*]
```

Colors in the fleet graph: Active green, Expiring and Pending yellow,
Offline, Expired and Suspended red. Nothing moves to Removed without a
person.
