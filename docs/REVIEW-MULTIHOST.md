# Review of the many-hosts plan

Reviewed: `docs/MULTIHOST.md` and `docs/MULTIHOST-DIAGRAMS.md` at commit
431f31f (branch `feature/multihost-plan`). Three independent read-only
reviews: architect, critic and security. Claims about the current code
were checked again: `allowed()` in `daemon.rs` checks only uid 0 or group
`sockowl`; ask ids restart at 0 (`ask.rs:171`, `ask.rs:202`); the `GUARD`
map exists with `MAX_GUARD = 64` and `GuardKey::local_tcp`;
`StartCapture`, `ScanDevices`, `WakeDevice` and `CheckPorts` are requests
in `proto.rs`.

Verdict of all three: revise before implementation. The layering is sound
(root daemon off the network, unprivileged relay and hub, untrusted data
pipeline). The trust core has gaps, and the governance is too heavy for a
small fleet.

## Merged findings

Ids in brackets point to the reviewer lists below (A architect, C critic,
S security).

| # | Severity | Topic | Sources |
|---|---|---|---|
| R1 | critical | Write requests are not signed end to end. The host trusts the hub and the relay; `sockowld` cannot tell the relay from any group member. A hostile hub or malware as the UI user can rewrite every host's firewall. | S1, A1, C1, C10 |
| R2 | critical | One controller can remove all others at once (one signature, immediate, keys never return). Two removals on the same parent can fork the chain; nothing orders manifest versions; the last controller can be removed. | S2, S5, C3, C7 |
| R3 | high | The hub is a trusted reader (it decrypts, stores, analyzes), but the plan says stored data is readable only by controllers and lists a hostile hub. FIDO2 cannot do HPKE. | A3, C2, S12 |
| R4 | high | Confirmation burden: N of N plus a person on every host for every add and every renewal (90 d hosts, 30 d users). About 150 confirmations a year for 5 hosts and 2 controllers; one offline or hostile host blocks everything; people will script `approve --yes`. | C5, A4, S7 |
| R5 | high | No recovery: lost last controller token or passphrase, dead controller disk, dead hub disk. | C6, A4, S2 |
| R6 | high | Built-in fleet rules: inbound rules without program or local port open every service on the hub or aggregator to that address; `/32` rules break with NAT and roaming laptops. The existing `GUARD` map already does this job without rule slots. | A6, A7, C4, S6 |
| R7 | high | Relay rights and keys: as a `sockowl` group member it can change rules and maybe approve manifests; key files "root 0600" do not work for a non-root relay; the daemon must verify the manifest itself before it builds built-in rules. | C1, S3, C9, A2 |
| R8 | high | Handshake and join: IK message 1 can be replayed to trigger suspensions; no DoS cookie; the join token lacks the hub key; the 6-word code is undefined and can be ground by a MITM; token on the command line. | S4, S10, S12 |
| R9 | high | Revision scope: timed rule expiry, learning, profiles, local ask answers and blocklist reloads change rules without a controller, which means constant conflicts and drift. `accept` and `revert` have no request. Ask ids restart at 0. | C8, A8, S14, S18 |
| R10 | medium | Phase order is circular: 1b needs the hub of phase 3. How a second controller reaches the hub is not defined. | C12, A10, A5 |
| R11 | medium | No signing domain separation and no canonical encoding or schema version. | S8, C16 |
| R12 | medium | Capture, port check, device scan and wake are not read requests. | S11 |
| R13 | medium | Binding, TPM and FIDO2 claims are stronger than real (sealed blobs, no Ed25519 in TPM 2.0, FIDO2 signature format). Suspend on "new network" locks out a roaming controller. Cloned VMs share machine-id. | S9, A13, C14, C15 |
| R14 | medium | Snapshot size and deltas (up to 65 536 flows), multi-version decoding vs `deny_unknown_fields`, UTC vs age-based times, compression before padding. | A9, A11, A14, S16 |
| R15 | medium | Aggregator cannot enforce its host list (it cannot see the inner key); the LAN hop is unauthenticated; probably not needed below about 5 hosts per site. | A12, S17, C17 |
| R16 | medium | Terms are mixed (controller, control member, control key); member states mix liveness and membership; colors differ between docs; no acceptance criteria, test harness, fleet metrics or time source. | C11, C13, C16, C18 |
| R17 | low | AI output not sanitized; triage can be steered by a hostile host. `sanitize` misses U+2028/2029 and does not cut length. Missing `~execveat`, passphrase KDF. | S13, S15, S18 |

## Resolution

All findings are resolved in `docs/MULTIHOST.md` and
`docs/MULTIHOST-DIAGRAMS.md`. Section names refer to the plan.

- R1: request key per controller signs every write over
  `sockowl/write/v1 || fleet_fp || target_host_id || base_rev || nonce ||
  expiry || request`; `sockowld` verifies it with `sockowl-fleet`; relay
  identified by `SO_PEERCRED`; widening writes need a controller key touch;
  all diagram write paths go UI, hub, relay, `sockowld`. "Signed writes",
  "Process layout", "Who may change rules"; diagrams "A rule change",
  "Local rule change and drift".
- R2: hub proposes the order, members verify; head in every hello and
  signed ack; fork freeze and signed resolution; pending proposals rebased,
  signatures kept only for an unchanged diff; suspend 24 h, removal of a
  controller by all except the target, never the last controller.
  "Ordering and forks", "Signatures and confirmations", "Suspending and
  removing a controller"; diagrams "Adding a new controller", "Fork
  detection", "Suspending and removing a controller".
- R3: hub is a trusted reader on a controller machine, database under the
  hub disk key; epoch keys only for copies on other controllers, HPKE to
  a separate X25519 data key; threat is a compromised hub machine. "Who
  can read the data", "Keys and who holds them", "Security review points".
- R4: local person (uid 0 at a TTY, `fleet approve`, no `--yes`) confirms
  only controller and forwarder additions; members, renewals and bindings
  need all controllers only; 7-day deadline, red, manual removal.
  "Signatures and confirmations", "Binding and re-registration".
- R5: offline recovery key; lost token, dead controller disk, dead hub
  disk with backup and no chain rollback, `fleet leave`. "Recovery".
- R6: `GUARD` entries instead of rules; no `local_port`, no rule slots;
  roaming does not depend on member addresses; new network is a yellow
  note; join only for the token flow. "Fleet guard entries",
  "Compatibility" item 11.
- R7: key table; relay gets only its Noise key via `LoadCredential=`;
  host key root-only; spool dir; daemon verifies the chain. "Keys and who
  holds them", "Process layout".
- R8: TAI64N timestamp, mac1 and cookie, empty message 1 payload,
  suspicion after key confirmation; token `fleet_fp:hub_noise_pub:secret`
  on stdin; join request after message 2; commit-then-reveal 6-word code
  (66 bits). "Handshake hardening", "Registration of a new machine".
- R9: revision and drift cover `rules`, `default`, `limits`; class `auto`
  for expiry, learn mode, local ask answers, blocklist reload; baseline
  moves with a controller write; `ReplaceRules` and `AcceptBaseline`; ask
  ids (boot nonce, counter); target host id in every write. "The ledger
  and concurrent changes", "Local rule changes and drift".
- R10: minimal hub in phase 1, history in phase 3; relay direct listen
  dropped; Noise UI-to-hub session with role checks; new order table.
  "Topology", "The minimal hub", "Order and size".
- R11: context prefix per signed structure, deterministic CBOR, schema
  versions. "Signed structures".
- R12: capture, port check, device scan and wake are write-class; separate
  `capture` right, off by default; captures never stored; decoder fuzzed.
  "Who may change rules", "Strict parsing".
- R13: "sealed to the TPM" with its limits; `file` binding finds reinstall,
  not theft; `sk-ssh-ed25519` envelope; cloned VM found by key use;
  binding change by controllers only; new network never suspends.
  "Binding and re-registration", "Controllers and their keys".
- R14: deltas in the relay, daemon and local UI unchanged; flows at a lower
  rate; measure before fixing sizes; major/minor versions, unknown fields
  of a newer minor ignored; ages and hub receive time; NTP check. "Wire
  format over the network", "Version skew".
- R15: authenticated admission session; hub binds identity to the inner
  handshake; channels limited to manifest hosts; delay limit; note on small
  sites. "Phase 3b". S16 (compression oracle): only numbers are
  compressed, strings never, then padded. "What an observer on the network
  still sees".
- R16: glossary; liveness and membership as separate states plus flags;
  one color table in both docs; acceptance criteria, test harness, fleet
  metrics, time source. "Glossary", "Member states", "Tests, acceptance
  and metrics", "Wire format over the network".
- R17: model output cleaned, statistical score next to AI severity, model
  calls in a separate process; `sanitize` adds U+2028/2029 and length cut,
  raw bytes stored and cleaned at display, M11 uses raw values;
  `~execve ~execveat`; Argon2id. "Phase 5 – AI triage", "Untrusted data
  from hosts", "What must stay the same, with a test".
- C18 (open questions): only tuning values remain. "Open questions".

## Proposed changes to the plan

Changes that follow directly from the findings (no new decision needed):

1. R1: every write is signed by the controller's request key over a
   context string, fleet fingerprint, target host, `base_rev`, nonce and
   expiry. `sockowld` verifies it against the manifest. The relay is
   identified by `SO_PEERCRED` uid and may only pass signed writes.
2. R2 (part): a controller cannot remove the last controller. Every hello
   carries the manifest head; two signed versions on the same parent
   freeze the member and raise a fork problem.
3. R6: fleet endpoints go into the `GUARD` map (outbound hub or aggregator
   address and port; inbound `local_tcp(7466)` on hub and aggregator). No
   `local_port` change, no rule slots.
4. R7: the relay gets only its Noise key (`LoadCredential=`). Approval and
   ledger keys stay with root. The daemon verifies the manifest chain
   itself.
5. R8: WireGuard-style timestamp and cookie in IK message 1; suspicion
   counts only after key confirmation; token string carries fleet
   fingerprint and hub key and is read from stdin; commit-then-reveal code.
6. R9: revision covers `rules`, `default` and `limits`; expiry is logged,
   not drift; new `ReplaceRules { base_rev, rules }`; ask id = boot nonce
   plus counter.
7. R10: a minimal hub (accept, verify, forward) moves into phase 1.
8. R11, R12, R14, R16, R17: context prefixes and deterministic CBOR;
   capture and scans need `control`; deltas in the relay; glossary, one
   state table, acceptance criteria per phase, a netns test harness.

## Decisions taken

1. R3: the hub is a trusted reader. It runs only on a controller machine
   and encrypts its history with a hub disk key. Epoch keys (HPKE, a
   separate X25519 data key per controller, never the Noise key, never on
   FIDO2) stay only for ledger and history copies on other controllers.
   The threat is a compromised hub machine; hosts never trust the hub for
   writes or for the manifest.
2. R4: a local person (uid 0 at a TTY, `sockowl fleet approve`) on every
   host confirms only adding a controller and adding or moving a
   forwarder. New members, renewals and binding changes need all
   controllers only. A host that does not answer by the deadline is red,
   blocks only controller and forwarder additions, and can be removed by
   hand.
3. R5: `fleet init` creates an offline recovery key. It can only add a new
   controller when no controller is reachable or all are lost, with local
   confirmation on every host. The plan has a "Recovery" section.
4. R2: one controller can only suspend another (24 h). Removing a
   controller needs all controllers except the target. A controller can
   always remove itself; the last controller can never be removed.
   Removing an ordinary member needs one controller.
5. R15 and scope: aggregators (phase 3b) and padding stay, with fixes: an
   authenticated admission session, identity from the inner handshake,
   channels limited to manifest hosts, and compression of numbers only
   (strings never compressed) before padding.

## Architect findings

```text
ARCHITECT, checked at 431f31f:
A1 high daemon checks only root/group sockowl (daemon.rs:532-541 allowed()); can't tell relay from local member; "rule added by laptop-j" forgeable; role re-check is in relay not daemon; relay compromise gives StartCapture + AddRules. Fix: controllers sign each write (member key, base_rev, host id, nonce) end to end; sockowld verifies against manifest via sockowl-fleet; identify relay by SO_PEERCRED uid; only signed writes from that uid; capture its own right, off for remote.
A2 high built-in rules from manifest, unremovable: if daemon takes manifest from relay unchecked, compromised relay installs permanent allow rules. Fix: daemon verifies chain+signatures itself; /var/lib/sockowl/fleet root-owned; relay only drops versions into a spool dir.
A3 high hub decrypts everything + does anomaly/drift/AI, yet storage "epoch key wrapped for controllers"; contradictory; also "hostile hub" in threat model. Fix: declare hub trusted reader, disk key for SQLite, drop HPKE epoch for hub storage (or analytics on a controller); epoch keys only for off-hub ledger copies.
A4 high N-of-N + local person on every host incl 90/30-day renewals; expired host renewal needs its signature while read-only; lost only controller token unrecoverable. Fix: local host confirm only for add-controller and change-forwarder; members/renewals need controllers only; renewal not "gives rights" or no host expiry with pinned binding; recovery key at fleet init or re-init.
A5 med single hub with local unix socket UI: how does 2nd controller reach hub/hosts? Fix: Noise UI-to-hub channel with role checks, or "controllers are SSH users of hub machine".
A6 high /32 rules + suspend on new network vs roaming laptop / dynamic NAT IP (in plan's own topology). Fix: hub inbound via Noise auth + guarded_local_tcp(7466); per-IP only outbound; "new network" yellow note for `roaming` members.
A7 med plan ignores existing GUARD map (lib.rs:56,600-614; ebpf main.rs:412-429): allows endpoint before host blocks and rule walk, keyed (addr,port,proto,dir), has GuardKey::local_tcp(port). Use GUARD for fleet endpoints => no local_port RuleEntry change, no MAX_RULES slots. Trade-off: no exe match; raise MAX_GUARD 64 for big aggregators.
A8 med revision scope undefined: daemon itself changes rules (timed/temporary expiry rules.rs:291-294, learning, LoadProfile), blocklist reload (SIGHUP) changes hosts/blocklists. "set baseline"/"accept" have no Request variant. Fix: rev+drift cover rules+default+limits only; log expiry not drift; profiles under rev; add ReplaceRules{base_rev, rules}.
A9 med Collector.flows up to 65536 flows changing each tick; "1 KB class" only idle; where are deltas computed. Fix: deltas in relay from full daemon snapshots (daemon+local UI unchanged); flows at lower rate than rules/asks; measure busy host snapshot before size classes.
A10 med phase 1b needs hub (proposal distribution, drift log); phase 1 untestable without hub endpoint; relay direct-listen needs Noise in UI but crate diagram gives transport only to relay/hub. Fix: minimal hub (accept, verify, forward) in phase 1, history in 3; drop relay direct listen (SSH covers it).
A11 med "older host read-only" needs multi-version decoding; D1 is only separate structs; deny_unknown_fields makes any new field breaking. Fix: version HostToHub per major; allow unknown fields within minor; or same major required.
A12 med aggregator can't see inner IK initiator static key so can't enforce its host list; host-to-aggregator hop unauthenticated (LAN DoS). Fix: light Noise session host->aggregator for admission, or only hub enforces; postpone 3b until a site has >5 hosts.
A13 low TPM2 has no X25519/Ed25519; FIDO2 signs authData||clientDataHash not raw bytes. Fix: say "sealed to TPM"; define controller signature envelope holding FIDO2 assertions (sk-ed25519).
A14 low Instant sent as age ms (proto.rs:218-231) is skew-free; UTC adds clock dependency. Fix: hub stamps receive time, keeps ages; wall clock only for expiry.
Verdict: layering sound, authority ends at relay (A1,A2); hub role contradictory (A3); governance sized for enterprise; settle A1,A3,A5,A8 and reuse GUARD before phase 1.
```

## Critic findings

```text
CRITIC (verdict REVISE), checked at 431f31f:
C1 high relay in group sockowl => network bug gives local rule writes + local `fleet approve` (last line of N-of-N). Fix: separate relay socket / peer-uid check; only reads + controller-signed writes; approve only uid 0 on TTY.
C2 high epoch keys: hub needs plaintext for anomaly/AI/UI; FIDO2 can't do X25519 HPKE; per-read touch unworkable. Fix: decide hub trusted reader (wrap for hub); separate X25519 data key per controller; state what epoch keys protect given hub plaintext.
C3 high single-controller removals applied in different orders on different hosts -> chain fork; can reach zero controllers; no serializer (hub hostile in threat model). Fix: define who orders manifest versions; forbid removing last controller; fork detection + recovery.
C4 high built-in /32 rules vs NAT and roaming laptops: every IP change = N-of-N manifest change; hub on DHCP. Ignores existing guard_ports (daemon.rs:72-73). Fix: hub inbound on local port (needs local_port); relay outbound exe+port; build on guard_ports.
C5 high usability: add 1 host to 5 hosts+2 controllers = 7+ manual actions; renewals (90d hosts/30d users) give rights => ~150 confirmations/yr; offline host blocks. Fix: hosts countersign only controller-set changes; member add/renew needs controllers only; batch renewals or drop host expiry; define "local person".
C6 high no recovery: lost last controller token/passphrase, controller disk, hub disk. N-of-N with no admin key bricks fleet. Fix: recovery section: offline recovery key or key backup, hub DB backup/restore, host-side leave fleet + re-init.
C7 high removal of offline host makes new manifest version -> pending proposal stale and refused; diagram says it still needs remaining members. Fix: define rebase of pending proposals keeping signatures, or admit loss.
C8 high automatic rule changes (timed rule expiry, learn mode learn.rs, local ask answers asks.rs:151 upsert "asked") bump revision -> constant conflicts + permanent drift; undefined whether controller write moves baseline. Fix: automatic class not counted as drift / no rev bump; controller write updates baseline atomically.
C9 med key ownership: key files root 0600 but relay non-root needs Noise key; ledger signed by host key in sockowld; which process holds which key? Fix: key table (key, uid, process, path).
C10 med request signing: diagram says request signed by member key, plan has no per-request signature ("stolen control session key"); revert diagram goes Ctl->>D directly bypassing hub/relay. Fix: decide signing of write requests, which key, touch per request; align diagrams.
C11 med terms mixed (controller, role control, control member/machine, controller key, control session key); every rule-writer must sign every manifest change; kind user unexplained; hub role missing. Fix: glossary; separate "may write rules" from "signs manifests".
C12 med phase order circular: 1b (join hub-addr, proposals, drift log) needs hub (phase 3 depends on 1b); phase 0 says until phase 2. Fix: minimal hub in 1b or renumber.
C13 med member states mix liveness and membership (Offline vs Expiring at once impossible); colour lists differ; drift/pending not states; 10 s offline only in diagrams. Fix: separate dimensions, one colour table.
C14 med suspend on new network suspends roaming controller laptop; who confirms suspended last controller; GeoIP on hub. Fix: alert without suspend, or controller exempt.
C15 med binding: cloned VM same machine-id; reinstall = full re-registration. Fix: lighter binding change needing controllers only.
C16 med missing: acceptance criteria per phase, multi-node test harness (netns/containers, faults, clock skew), protocol/manifest schema upgrade (canonical form + schema version), fleet-layer metrics, whose clock decides expiry, time source.
C17 low scope: 3b aggregators+standby, nested Noise, epoch keys/MLS, padding+steady rate over-engineered for few machines; defer.
C18 low "Open questions: none" false (C2, C3, C6, C10 open).
```

## Security findings

```text
SECURITY (risk HIGH; 2 critical, 5 high, 7 medium, 4 low), checked at 431f31f:
S1 critical writes not signed end to end: host authenticates only the hub; "host checks role again" has nothing to check; hostile hub or malware as UI user on hub machine can rewrite every host's firewall. Fix: per-member Ed25519 request key in manifest; sign ctx "sockowl/write/v1" || fleet_fp || target_host_id || base_rev || nonce || expiry || request; sockowld verifies; token touch for writes that widen access.
S2 critical one compromised controller removes all others (1 signature, immediate, keys never return): N-of-N becomes 1-of-1, no recovery. Fix: one signature only suspends (e.g. 24 h); removing a controller needs k-of-n or all-but-target; self-revoke alone; offline recovery key in genesis.
S3 high relay holds host secrets: "root 0600" cannot work for non-root relay; if relay reads host Ed25519 key, a relay bug signs approvals with no person; group sockowl already has full rule control (daemon.rs allowed()). Fix: relay gets only Noise key via LoadCredential=; approval/ledger key stays root; separate narrow request path for relay uid; daemon checks S1 signatures.
S4 high IK msg1 replay triggers suspensions (new network / same key twice / failed handshakes) => anyone on path locks out members; msg1 costs hub 2 DH pre-auth. Fix: count suspicion only after key confirmation; TAI64N timestamp in msg1 (WireGuard); mac1/cookie before DH; empty msg1 payload.
S5 high hub can equivocate: fork shown to different groups; withhold revocations; builds Problems/drift views; ledger copies only what hub sends. Fix: manifest head in every hello and signed acks; controllers compare heads directly; two signed versions on same parent => freeze + fork proof; fresh hub-signed manifest-head beacon, hosts refuse writes when too old; host-signed revision in snapshots.
S6 high built-in inbound rules (no exe, no local_port, before denies) open every service on hub/aggregator to that IP; ARP/DHCP spoof walks in; /32 breaks roaming/NAT and new joiners. Fix: local_port first, inbound exe+local_port=7466; separate join port.
S7 high confirmation burden O(members^2) => scripted approve --yes; one broken/hostile host blocks renewals, fleet goes read-only. Fix: renewal of unchanged member needs controllers only; host confirm only new controllers/forwarders; non-answering host listed but not blocking after deadline.
S8 med no signing domain separation; host key auto-signs hub-influenced bytes and also approvals. Fix: context prefixes (manifest/approval/ledger/conflict/baseline/write v1), deterministic CBOR, or separate keys.
S9 med binding weaker than claimed: file binding detects reinstall not theft; TPM2 lacks Ed25519/X25519 (sealed blob in RAM); EK pub is not proof; FIDO2 signs authData||clientDataHash. Fix: state limits, TPM P-256/attestation, define FIDO2 format (sk-ssh-ed25519).
S10 med join: IK needs hub static key (not in `join <addr> <token>`); 6-word SAS undefined, MITM can grind; join request in replayable msg1; token on cmdline/history. Fix: token = fleet_fp:hub_noise_pub:secret via stdin; commit-then-reveal SAS (ZRTP), 2048-word list x6; join request after msg2.
S11 med StartCapture/CheckPorts/ScanDevices/WakeDevice are not read-only (proto.rs:134-141): payload capture to hub, active scans. Fix: control or separate capture right; no storing captures; fuzz decoder.
S12 med read-access claims wrong: hub holds plaintext + epoch keys; msg1 payload/initiator identity under es/ss readable if hub static key leaks later; HPKE recipient key undefined. Fix: say hub sees all; separate HPKE key per controller.
S13 med AI: output not sanitized (escape echo); attacker host can push findings down ranking; model HTTP response new parser. Fix: sanitize output, show statistical severity next to AI severity, model calls in separate process.
S14 med ask ids restart at 0 each daemon start (ask.rs:171,202): late answer can hit a new question. Fix: id = (boot nonce, counter); host id in every write.
S15 low sanitize misses U+2028/2029, confusables, combining floods, no length cut; sanitize at decode loses raw evidence; M11 back-mapping ambiguity.
S16 low zstd before padding = compression oracle with attacker DNS names; large message size leaks to 32 KB; notification servers linkify URLs.
S17 low aggregator delays below alarm to force failover; learns host IPs/activity; bind identity to inner handshake not channel; limit channels to manifest hosts.
S18 low ~execveat also; passphrase KDF undefined (Argon2id); restoring fleet dir from backup rolls chain back; constant local changes keep controllers in conflict loop.
Delivers: root daemon off network; unprivileged relay/hub; FS + mutual auth transport (not msg1 payload); key separation; keys never leave machine; ban list; host orders its changes, no auto-merge; untrusted-data pipeline; problems visible (if hub honest).
```



# Round 2

Reviewed: `docs/MULTIHOST.md` and `docs/MULTIHOST-DIAGRAMS.md` at commit
9722a65, after the round-1 fixes and phase 4b. Same three reviewers.
Verdict of all three: revise again. The transport, layering, `GUARD`
reuse, key separation and handshake hold. The governance has liveness and
takeover gaps, the request-key write rules have holes, and phase 4b is not
yet testable as written.

## Round 2 merged findings

| # | Severity | Topic | Sources |
|---|---|---|---|
| Q1 | critical | Request key without touch can widen access: the touch list is a denylist with holes (remove a deny rule, end a deny timer, `ReplaceRules`, allow-forever answer, an allow for one program and address, unblock, remove a limit, `AcceptBaseline`, scans). Use an allowlist: only adding a deny or host block and lowering a limit need no touch. | C2-1, A2-2, S2-1 |
| Q2 | high | Confused deputy through the hub: snapshots are not host-signed, so a hub can make a controller sign `RemoveRule(5)` or "allow forever" for something else. Bind writes to content (rule hash, exe and destination) and have the host sign a rule-set hash. | S2-2, A2-5 |
| Q3 | high | Controller contests: with 2 controllers one removes the other; repeated suspensions mute others; a suspended controller cannot fix its binding; controller expiry undefined. | A2-1, C2-6, C2-7, C2-8, S2-3, S2-9 |
| Q4 | high | Forks: a frozen member applies both branches' removals and can reach zero controllers; one equivocating signer freezes the fleet for good. | A2-6, C2-4, S2-4 |
| Q5 | high | Recovery and hub moves can deadlock (every host must confirm, a dead host cannot be removed, the new hub key travels through the old hub). Recovery use is not limited. | A2-3, C2-5, S2-8 |
| Q6 | high | `auto` class: local ask answers and learn mode add permanent rules without drift; the revision definition contradicts itself. | A2-4, C2-2, C2-3 |
| Q7 | high | Outbound `GUARD` entry direction not stated; with `dir 0` a spoofed packet from `hub_ip:7466` passes every inbound deny. | A2-9, S2-5 |
| Q8 | medium | Freshness and replay: no manifest-head freshness for writes; nonce set lost on restart; timestamps and head statements not persisted. | S2-6, S2-7, A2-15, S2-16 |
| Q9 | medium | Phase 1 needs a manifest that arrives in 1b; the minimal hub has no persistence; ledger replication timing; no hub-to-UI protocol. | A2-7, C2-13, A2-13 |
| Q10 | medium | Relay and aggregator boundaries: root reads a relay-owned spool; relay cannot read the verified head; who updates `IPAddressAllow`; aggregator missing from layout and key table; relay uid check must come before the group check. | A2-8, S2-10, S3 |
| Q11 | medium | Hub sandbox forbids `execve`, but AI and training are "processes of the hub". | A2-11, C2-9 |
| Q12 | medium | Hub machine statements too strong: root there is a compromised controller; disk key without TPM sits on the same disk; a removed hub controller keeps reading. | A2-5, S2-11 |
| Q13 | medium | A compromised hub can enroll its own key during registration. | S2-12 |
| Q14 | medium | Phase 4b: feature source (5 s samples lose short connections), GeoIP source, real cold start, biased acceptance, undefined change limit and reference refresh, `expected` too broad and not role-checked, NaN and flooding, model file integrity, three ML crates. | A2-12, C2-14, C2-15, C2-16, S2-13 |
| Q15 | medium | Usability and scope: about 13 actions to add a controller, renewals every 30 days, red on every laptop sleep; scope heavy for a few hosts. | C2-10, A2-14 |
| Q16 | low | Schema skew blocks removals; signed bytes not fully defined (CBOR, rebase); missing acceptance criteria; undefined terms; TTY and touch limits; confusable characters in paths; aggregator channel slots. | A2-10, S2-14, C2-11, C2-12, S2-15, S2-17, S2-18 |

## Round 2 Architect findings

```text
ARCHITECT round 2 (9722a65). Round-1 status: resolved A2, A3/R3, A5, A6/R6, A7, A11, A12/R15, A13/R13, A14, R8, R11, R12, R16, R17; partly A1/R1, A4/R4, A8/R9, A9/R14, A10/R10, R2, R5, R7.
A2-1 high suspension loop + takeover: A re-suspends B every 24 h (hub on A wins races); removing A needs B whose signature is refused while suspended; renewals wait for B -> fleet expires. With 2 controllers removing B needs only A, immediately -> sole control. Fix: controller removal effective after 24 h; no re-suspend same controller within 7 days; suspended controller still counts for removing its suspender; with 2 controllers removal needs recovery key or local approval on every host.
A2-2 high "widening" list incomplete: allow exe to ip, RemoveRule on deny, RemoveHost, ToggleBlock unblocking, SetRuleTimer on deny, allow Answer, SetLimit removal need no touch -> unlocked request key = exfiltration tool; deny-all on all hosts = outage. Fix: classify by effect in sockowl-fleet; anything that allows or removes a deny needs controller key; per-key host write rate limit.
A2-3 high recovery needs local person on every host; removing a dead host needs a controller signature that doesn't exist -> recovery blocked forever. New hub key/address must be delivered via old hub; hosts refuse new hub. Fix: `sockowl fleet apply <file>` out of band (SSH); recovery may remove listed hosts; several hub addresses in manifest.
A2-4 high auto class: local ask answers and learn add permanent allows without rev raise or drift -> invisible local widening; auto in chain still changes hash (contradiction); if not in chain AcceptBaseline/conflict sets mismatch. Fix: auto only expiry + blocklist reload; ask/learn are local; revision = counter of non-auto entries + hash of actual rule set.
A2-5 high hub on a controller machine: suspended/removed controller still reads everything until hub moves; "compromised hub cannot write rules" false (root has unlocked request key). Fix: removing hub's controller includes hub move; say compromised hub machine = compromised controller.
A2-6 med frozen member applies removals of both fork branches -> zero controllers; empty resolution quorum; two suspensions freeze 24 h. Fix: never apply branch controller removal while frozen; quorum never empty, fall back to recovery key.
A2-7 med phase 1 hub checks manifest that arrives in 1b; minimal hub has no persistence for proposals/heads; ledger copies claimed in 1b but replication in 3. Fix: phase 1 static genesis manifest; small persistent store; move replication to 1b or drop claim.
A2-8 med relay can't read root 0700 fleet dir but needs hub address/aggregator list/key; who rewrites IPAddressAllow; aggregator process/keys missing from layout and key table. Fix: daemon read request returning verified head; sockowld writes systemd drop-in + restarts relay; add aggregator rows.
A2-9 low guard direction unstated; dir=0 lets spoofed hub:7466 packets past inbound rules (lib.rs:596-597 warns); CONNS already passes replies. Fix: DIR_OUT; temporary join entry from token.
A2-10 med host refusing new manifest schema major never applies removals -> stolen key valid there. Fix: frozen minimal removal format decodable in every major, or red + freeze.
A2-11 med hub has ~execve but training and AI are "separate processes of the hub"; diagram lacks 4b process. Fix: own systemd units over unix socket, read-only DB snapshots.
A2-12 med features from 5 s flow samples lose short connections (counts, beacon gaps); parent-changed and ASN/country source on hub undefined; first model ~3 weeks not 1-2. Fix: features from connection log over protocol; define GeoIP/ASN source; say >=21 days.
A2-13 med hub-to-UI protocol undefined (only HostToHub/HubToHost; Client::apply unchanged). Fix: HubToUi/UiToHub with per-host deltas.
A2-14 med scope too heavy for 3-5 hosts (10 key kinds, nested Noise, HPKE/MLS, forks, standby aggregators, steady padding, 3 models + IF). Fix: single-controller default path; 3b, padding, epoch replication opt-in later; 4b keep IF unless AE wins.
A2-15 low writes without base_rev (capture/scan/wake/AcceptBaseline) replayable within 5 min after daemon restart (nonce cache lost). Fix: persist nonce cache or bind to boot nonce.
Verdict: transport/layering/GUARD hold (64 slots fit; state direction). Governance liveness broken; auto class drift hole. Fix A2-1..5, A2-7 before 1b; cut scope before 3b/4b.
```

## Round 2 Critic findings

```text
CRITIC round 2 (9722a65), verdict REVISE. Round-1: resolved C1, C2, C4, C7, C9, C10, C15; partly C3, C5, C6, C8, C11, C12, C13, C14, C16, C18; not C17.
C2-1 CRITICAL stolen request key can widen: RemoveRule of deny, allow for one program+address, ReplaceRules any set, AcceptBaseline of local allow-all, ask Answer::Rule{allow:true, Always} (proto.rs:133, daemon.rs:578) need no touch. Fix: request key alone may only add deny / tighten; everything else controller key; sockowld checks variant and resulting diff.
C2-2 MAJOR revision = counter + hash of last ledger entry, yet auto entries "do not raise revision" (hash changes); ReplaceRules wipes auto-learned rules without conflict. Fix: revision = (counter, hash of last non-auto entry) or two chains; define ReplaceRules vs auto rules.
C2-3 MAJOR local ask "always" answers and learn are auto -> permanent rules without drift/diff, breaks owner requirement. Fix: auto adding a permanent rule = local; only expiry + blocklist reload auto.
C2-4 MAJOR frozen member applies removals of both fork branches -> zero controllers, no resolution signer. Fix: frozen member suspends targets instead; recovery key resolves when no signer left.
C2-5 MAJOR recovery deadlock: needs every host, dead host not removable without controller; hub key move needs host approvals delivered via old hub; "no controller reachable" uncheckable by host. Fix: `sockowl fleet approve --file` offline import over SSH; recovery may drop hosts past deadline; drop reachability precondition.
C2-6 MAJOR suspended controller can't unblock: binding change needs all controllers incl. target; single controller needs recovery key; "same key twice" triggers with UI + notify sharing key over v4/v6. Fix: controller binding change needs all except target; count same-key-twice per binding not source address.
C2-7 MAJOR 2 controllers: A alone removes B after 24 h suspension, then rules alone; contradicts plan claim. Fix: controller removal with n<=2 needs every host's local confirmation or recovery key; state limit.
C2-8 MAJOR controller renewal undefined; sole controller away >30 days expires and can't renew itself. Fix: controllers self-renew with touch, or controller membership doesn't expire.
C2-9 MAJOR hub SystemCallFilter=~execve ~execveat vs AI/training as separate hub processes. Fix: separate systemd units with unix-socket IPC; show in diagram.
C2-10 MAJOR usability: add host = 4 actions OK; add third controller ~13 actions incl. 5 root TTY approvals (expect-scriptable, so no --yes is theatre) + renewal every 30 days; weekly ~1.7 renewal touches, own laptop drift, weekly 4b acceptance, red+notify whenever hub desk/laptop sleeps (10 s). Fix: weekly batched renewal one touch per controller; users 90 days; sleeping/expected-offline grey state; controller may accept drift on its own machine locally.
C2-11 MAJOR missing acceptance: 1b (widening needs touch, last-controller removal refused, suspension expiry, rebase, 7-day deadline, rules.toml edit drift, auto no-rev, ask race); 3 (removed controller can't read epoch 2); no bandwidth/CPU budget; no usability ceiling; proposal expiry value missing.
C2-12 MINOR undefined: read-only host receives removals?; AcceptBaseline raises rev?; no explicit reject in fleet approve; aggregator runs sockowld?; hub machine runs relay?; suspension end by host clock; 4b crates missing from compat dependency list.
C2-13 MINOR phase 1 minimal hub needs stub allowlist (manifest in 1b).
C2-14 MAJOR 4b acceptance biased/unmeetable: injected cases = phase 4 signals; /tmp has no feature; ~8,600 windows/host/day so 1 FP/day = 99.99th pct from ~12 tail samples. Fix: hit rate at fixed shared false-alarm budget; add feature-combination cases; define corpus (N days, M hosts); AE vs IF tie-break.
C2-15 MAJOR 4b poisoning weaker: change limit metric undefined; reference "first stable weeks" undefined, may be poisoned from install, stale after updates, no refresh; open-finding exclusion doesn't stop sub-threshold drift; expected silences program forever; fleet model trains on hacked host; cold start really 2-3 weeks. Fix: limit = score-distribution shift on fixed held-out set; reference refresh only with sign-off; expected scoped to feature set with expiry; robust median fleet baseline.
C2-16 MINOR 3 ML crates for ~1k weights: start IF only, AE only if IF fails.
Scope cuts keeping owner requirements: defer standby aggregator, cookie/mac2 (keep mac1), MLS, history replication (keep ledger), TPM, FIDO2 envelope (passphrase first); fork resolution = freeze + recovery.
```

## Round 2 Security findings

```text
SECURITY round 2 (9722a65): risk HIGH, 0 critical, 5 high, 8 medium, 5 low. Round-1: resolved S4, S7, S9, S10, S11, S12, S13, S14, S16, S17, S18; partly S1, S2, S3, S5, S6, S8, S15.
S2-1 high touch list is a denylist with holes: RemoveRule/SetRuleTimer on deny, ReplaceRules, allow-forever Answer, single exe+address allow (C2 channel), unblock, limit removal, AcceptBaseline, scans need no touch. Fix: allowlist; only add deny/host block/lower limit without touch; test classifying every Request variant.
S2-2 high confused deputy via hub: snapshots unsigned; hub shows rule 5 as harmless allow while id 5 is the malware deny -> controller signs RemoveRule(5); fake ask prompt -> signed allow-forever. Fix: bind writes to content (rule hash / full rule, exe+dest in Answer), sockowld checks; host-signed revision statement includes rule-set hash.
S2-3 high controller contest: removal without prior suspension (2 controllers: instant); first suspender wins; A suspends everyone every 24 h; if suspended don't count, A removes all. Fix: removal only after >=24 h old suspension; target may sign objection (suspends both, recovery settles); one active suspension per controller + cool-down; suspended still counted for removals.
S2-4 high one signer freezes fleet forever: equivocating controller or hub ordering -> all freeze; resolution needs attacker's signature. Fix: two signatures by one key on one parent = equivocation proof, signer suspended and excluded; fork only on conflicting controller-signed bytes; recovery outranks fork rules.
S2-5 high GUARD dir 0 for hub_ip:7466 lets spoofed inbound from that source to any port past denies (NAT keeping port, local user while hub down, on-path). Fix: DIR_OUT only, replies via conn state; test inbound SYN from hub_ip:7466 to 8080 denied.
S2-6 med no head freshness: hub withholds removal from one host -> stolen key keeps writing there. Fix: writes carry signer head; host refuses if own head older; controller-signed head beacon, refuse writes after ~10 min without.
S2-7 med nonce set not persisted: replay after daemon restart within 5 min for writes without base_rev; NTP shift widens. Fix: issued_at, refuse writes issued before daemon start or persist nonces; max expiry.
S2-8 med recovery blockable (needs every host) and unlimited (reachability uncheckable). Fix: time-locked recovery (72 h), red, veto by any active controller; non-approving hosts left out and rejoin; recovery outranks forks; yearly test + rotation.
S2-9 med liveness: one controller removes every member (keys never return); controllers expire at 30 d, one absent blocks renewals; expired hosts read-only so emergency denies can't reach. Fix: single-controller removal = reversible suspension, final needs delay or 2nd signature; controllers don't expire or self-renew; expired hosts accept narrowing writes.
S2-10 med root reads relay-owned spool: symlink/hardlink/huge file. Fix: openat O_NOFOLLOW, fstat regular+owner+1 link+size cap; better send over socket; verify in sandboxed helper.
S2-11 med hub-machine claims too strong: root there = compromised controller (request key, passphrase); disk key on same disk without TPM; removed hub controller keeps reading. Fix: correct statements; seal disk key (passphrase/TPM/LUKS); removing hub controller includes hub move.
S2-12 med compromised hub enrolls own key: relays real code, proposes attacker key. Fix: code = H(fleet_fp, member pubkeys, nonces); join request signed by new host key; UI computes code from keys it signs.
S2-13 med 4b: any member can mark expected / accept model; NaN/extreme/many windows poison fleet model; 100k programs exhaust trainer; tract parses hub-writable model file. Fix: controllers only, signed + logged, expected scoped (program, feature, time); clamp features, refuse NaN, per-host weight cap, exclude hosts with open findings; top-K programs + other; MAC model files with hub disk key, never import.
S2-14 low signed bytes: write preimage as concatenation vs CBOR; diff signatures can't cover parent and survive rebase. Fix: define CBOR maps; sign proposal id, expiry, preconditions not parent.
S2-15 low TTY check beaten by expect/script; FIDO2 touch is blind. Fix: approve verifies locally and shows cleaned diff; widening writes decoded in separate TTY prompt; document limits.
S2-16 low hub must persist last TAI64N per member; clock-back host locked out; head statements need counter.
S2-17 low confusables in signed paths (Cyrillic i). Fix: escape non-ASCII in path fields at signing.
S2-18 low admitted host takes another host's channel slot. Fix: tag channel with admission identity; hub requires inner key = that identity.
Delivers: no network in root daemon; relay Noise key only, cannot approve; daemon verifies manifest/signatures; key separation + context prefixes; msg1 replay closed, mac1/cookie; inbound guard DIR_IN; signed writes (except S2-1/S2-2); optimistic concurrency; capture separate right; raw store, display sanitize; numbers-only compression; stdin token, commit-then-reveal; honest binding limits.
```


## Round 2 resolution

All round-2 findings are resolved in `docs/MULTIHOST.md` and
`docs/MULTIHOST-DIAGRAMS.md`. Section names refer to the plan.

- Q1: allowlist: the request key alone may only add a deny rule for a
  named program or address, add a host block, add or lower a limit, or
  deny an ask; everything else needs the controller key. `sockowld`
  classifies by variant and resulting diff; a test classifies every
  variant; 30 writes per minute per request key per host. "Signed
  writes", "Who may change rules", "Tests"; diagram "A rule change".
- Q2: `RemoveRule` and edits carry the rule hash, `Answer` carries program
  and destination; host-signed state statement with the rule-set hash,
  checked by the UI; "a compromised hub machine is a compromised
  controller". "Signed writes", "Who can read the data", "Security review
  points".
- Q3: suspension 48 h, removal only after 24 h of suspension, objection
  suspends both and goes to recovery, one suspension per controller,
  7-day cool-down, suspended controllers count for removals, 2-controller
  removal needs every host; controllers never expire, dormancy instead;
  controller binding change by all except the target. "Suspending and
  removing a controller", "Liveness and dormancy", "Signatures and
  confirmations", "Binding and re-registration"; diagrams "Suspending and
  removing a controller", "Member states".
- Q4: fork only on conflicting, fully signed changes; different orders
  are merged by proposal id; equivocation proof suspends and excludes the
  signer; a frozen member suspends controller-removal targets; empty
  resolution quorum falls back to recovery. "Ordering and forks"; diagram
  "Fork detection".
- Q5: 72 h time-locked recovery, red, vetoable by active controllers,
  unconfirmed hosts left out; `fleet apply --file`, `fleet approve
  --file`, `fleet export --head`; up to 3 hub addresses; yearly test and
  rotation. "Recovery", "Out-of-band delivery", "Fleet guard entries";
  diagrams "Recovery", "Out-of-band delivery".
- Q6: `auto` = end of a timed rule and blocklist reload only; ask answers
  and learn mode are `local`; revision = (counter of non-`auto` entries,
  rule-set hash); `ReplaceRules` and `AcceptBaseline` defined. "The ledger
  and concurrent changes", "Local rule changes and drift".
- Q7: outbound entries `DIR_OUT` only, replies via `CONNS`, inbound
  `DIR_IN local_tcp(7466)` on hub and aggregator, temporary join entry,
  SYN test to port 8080. "Fleet guard entries", acceptance phase 1.
- Q8: write map with signer head and `issued_at`; stale head refused or
  fetched; 10-minute beacon rule; writes issued before daemon start
  refused; expiry at most 5 min; hub stores last TAI64N; relay sends at
  least last + 1; state statements with a stored counter. "Signed
  writes", "Ordering and forks", "Handshake hardening", "The minimal hub".
- Q9: phase 1 static genesis manifest; minimal hub store; ledger copies
  in 1b; `UiToHub` / `HubToUi` with per-host deltas. "The minimal hub",
  "Wire format over the network", "Who can read the data", "Order and
  size".
- Q10: no spool; manifest data over the socket; relay uid checked before
  the group check; verified-head read request; `sockowld` writes the relay
  drop-in and restarts it; `sockowl-aggregator` process, user and Noise
  key; sandboxed verify helper in "Later". "Process layout", "Keys and who
  holds them", "Compatibility" item 8; diagram "Process and privilege
  hierarchy on one host".
- Q11: `sockowl-triage` and `sockowl-train` are separate units over unix
  sockets with read-only snapshots. "Phase 5", "Phase 4b", "Containment";
  diagram "Process hierarchy on the hub machine".
- Q12: disk key behind a passphrase at start or LUKS; claims corrected;
  removing the hub's controller moves the hub in the same change. "Keys
  and who holds them", "Who can read the data", "Suspending and removing
  a controller".
- Q13: code = H(fleet_fp, member public keys, nonces); join request
  signed by the new key; controller UI computes the code from the keys it
  signs. "Registration of a new machine"; diagram "Registration".
- Q14: Isolation Forest only, plain Rust; connection log events; hub
  `geoip`; cold start 21 days; shared false-alarm budget; combination
  cases; corpus 28 days, 5 hosts; held-out score shift; reference refresh
  by sign-off; scoped, expiring, controller-signed `expected`; clamping,
  NaN, top 50 + `other`, per-host caps, robust fleet model; MAC'd model
  files, no import. "Phase 4", "Phase 4b"; diagram "Isolation Forest".
- Q15: `sleeping` grey state; local accept of drift on a controller's
  own machine; weekly renewal batch (also the attestation); action counts.
  "Member states", "Local rule changes and drift", "Manual actions",
  "Binding and re-registration".
- Q16: frozen removal format `sockowl/remove/v1`; CBOR maps for write and
  change; change signatures cover id, expiry, preconditions, not parent;
  full acceptance list with budgets; terms defined; TTY and dialog limits;
  separate decoded prompt; non-ASCII escaping; channel tag = inner key;
  same key counted per binding. "Version skew", "Signed structures",
  "Signatures and confirmations", "Controllers and their keys", "Phase
  3b", "Binding and re-registration", "Acceptance criteria per phase".

### Raw finding to plan section

| Id | Resolution | Plan section |
|---|---|---|
| A2-1 | removal only after 24 h of suspension, 7-day cool-down, suspended controllers count for removals, 2 controllers need every host; renewals no longer wait for controllers (dormancy) | Suspending and removing a controller; Liveness and dormancy |
| A2-2 | allowlist by effect (variant and diff); deny-all and default change need controller key; rate limit | Signed writes |
| A2-3 | `fleet apply --file`, `approve --file`; recovery leaves out unconfirmed hosts; up to 3 hub addresses | Out-of-band delivery; Recovery; Fleet guard entries |
| A2-4 | `auto` = timer end and blocklist reload; ask and learn are `local`; revision = (counter, rule-set hash) | The ledger and concurrent changes |
| A2-5 | hub machine = compromised controller; removing the hub's controller moves the hub | Who can read the data; Suspending and removing a controller |
| A2-6 | frozen member never applies controller removals, suspends targets; quorum never empty, else recovery | Ordering and forks |
| A2-7 | static genesis manifest in phase 1; small hub store; ledger copies in 1b | The minimal hub; Who can read the data |
| A2-8 | verified-head read request; `sockowld` writes relay drop-in; aggregator process and key | Process layout; Keys and who holds them |
| A2-9 | `DIR_OUT` only; temporary join entry | Fleet guard entries |
| A2-10 | frozen removal format decodable by every major, else red + freeze | Version skew |
| A2-11 | separate units over unix sockets, read-only snapshots; diagram updated | Phase 4b Training; Phase 5; Containment |
| A2-12 | connection log events; hub `geoip`; cold start at least 21 days | Wire format; Phase 4b Input and Training |
| A2-13 | `UiToHub` / `HubToUi` with per-host deltas | Wire format over the network |
| A2-14 | single-controller path first; scope cuts to "Later"; 4b keeps only IF. Padding stays by the round-1 decision (a setting) | Topology; Order and size; Later |
| A2-15 | writes issued before daemon start refused; nonce set per daemon run | Signed writes check 4–5 |
| C2-1 | allowlist; variant and diff check; allow answers need controller key | Signed writes |
| C2-2 | revision = (counter, rule-set hash); `ReplaceRules` with timed and learned rules defined | The ledger and concurrent changes |
| C2-3 | local ask answers and learn mode are `local`, show as drift | The ledger and concurrent changes; Local rule changes and drift |
| C2-4 | frozen member suspends removal targets; recovery when no signer is left | Ordering and forks |
| C2-5 | out-of-band import; recovery drops unconfirmed hosts; no reachability precondition | Out-of-band delivery; Recovery |
| C2-6 | controller binding change: all except the target plus its key; same key counted per binding | Binding and re-registration; Signatures and confirmations |
| C2-7 | 2-controller removal needs a local person on every host | Suspending and removing a controller |
| C2-8 | controllers never expire; dormancy after 30 days without attestation | Liveness and dormancy |
| C2-9 | separate systemd units, unix-socket IPC, in diagram | Containment; diagram hub processes |
| C2-10 | weekly batch with one passphrase; users 90 days; sleeping grey; local accept on own machine; action counts | Manual actions; Member states; Binding and re-registration |
| C2-11 | every listed 1b criterion, epoch criterion (now 1b), traffic and CPU budgets, usability ceiling, proposal expiry 7 days | Acceptance criteria per phase; Signatures and confirmations |
| C2-12 | read-only hosts get removals and narrowing writes; `AcceptBaseline` raises the counter; `approve` yes/no with signed rejection; aggregator and hub machine run `sockowld` and relay; suspension end by host clock; 4b adds no crate | Signed writes; The ledger; Signatures and confirmations; Topology; Phase 3b; Suspending; Compatibility item 5 |
| C2-13 | static genesis manifest is the allowlist of the minimal hub | The minimal hub |
| C2-14 | shared false-alarm budget; combination cases; corpus 28 days, 5 hosts; `/tmp` feature added; IF only, so no tie-break | Phase 4b Measuring quality and Input |
| C2-15 | held-out score shift; reference refresh by sign-off; scoped, expiring `expected`; robust median fleet model with weight cap; 21 days | Phase 4b Training and Poisoning |
| C2-16 | IF only, no ML crate; autoencoder in "Later" | Phase 4b Model; Later |
| C2 scope cuts | standby aggregator, cookie/`mac2`, MLS, history replication, TPM, FIDO2 to "Later"; forks: freeze, signed resolution, recovery as fallback | Later; Ordering and forks |
| S2-1 | allowlist; classification test for every variant | Signed writes; Test strategy |
| S2-2 | content binding; host-signed rule-set hash checked by the UI | Signed writes |
| S2-3 | removal after 24 h suspension; objection; one suspension per controller; cool-down; suspended count for removals | Suspending and removing a controller |
| S2-4 | equivocation proof; fork only on conflicting signed changes; recovery outranks forks | Ordering and forks; Recovery |
| S2-5 | `DIR_OUT` only; SYN test to 8080 | Fleet guard entries; acceptance phase 1 |
| S2-6 | signer head in every write; 10-minute beacon rule | Signed writes; Ordering and forks |
| S2-7 | `issued_at` before daemon start refused; expiry at most 5 min | Signed writes |
| S2-8 | 72 h time lock, red, veto, unconfirmed hosts rejoin, yearly test and rotation | Recovery |
| S2-9 | ordinary member removal restorable for 24 h; dormancy instead of expiry; expired hosts accept narrowing writes and removals | Signatures and confirmations; Liveness and dormancy; Binding |
| S2-10 | spool removed; data over the socket; sandboxed helper in "Later" | Process layout; Later |
| S2-11 | statements corrected; disk key passphrase or LUKS; hub move with removal | Who can read the data; Keys |
| S2-12 | code over the keys; join request signed by the new key; UI computes the code | Registration of a new machine |
| S2-13 | `expected` and model acceptance by controllers, signed, scoped; clamp, NaN, caps, top 50 + `other`, open-finding exclusion; MAC'd models, no import | Phase 4; Phase 4b |
| S2-14 | CBOR maps defined; change signature covers id, expiry, preconditions, not parent | Signed structures; Signatures and confirmations |
| S2-15 | `approve` verifies locally and shows the decoded diff; separate decoded prompt for widening writes; TTY and dialog limits stated | Signatures and confirmations; Controllers and their keys |
| S2-16 | hub stores last TAI64N; relay sends at least last + 1; state statement counter stored | Handshake hardening; Ordering and forks |
| S2-17 | non-ASCII escaped in path fields in every signing prompt | Signed structures |
| S2-18 | aggregator tags channels with the admission key; hub requires inner key = tag | Phase 3b |

## Round 2 decisions taken

1. Controller removal: only after a suspension that is at least 24 h old.
   During the suspension the target may sign an objection; an objection
   suspends both and is settled only by recovery. With 2 controllers,
   removing one also needs a local person on every host. Suspended
   controllers still count as signers for removals. One active suspension
   per controller, and a 7-day cool-down before the same target can be
   suspended again.
2. Controllers never expire. Each signs a liveness attestation
   (`sockowl/alive/v1`) at least every 30 days. Without one, a controller
   is dormant: in the manifest, grey, but its signatures, writes and
   votes are refused and it does not count. Reactivation within 180 days:
   sync to the current head, binding check, new keys, all active
   controllers with a code comparison. After 180 days: as a new
   controller. All dormant: only recovery. Hosts enforce dormancy
   themselves. Hosts and users without `control` expire after 90 days and
   are renewed in one weekly batch, one passphrase per controller.
3. Recovery: 72 h time lock, red to everyone, veto by any active
   controller; hosts that do not confirm are left out and join again.
   `sockowl fleet apply --file` and `fleet approve --file` for out-of-band
   delivery, also of hub moves. Recovery outranks fork rules. Yearly
   recovery key test and rotation. Several hub addresses in the manifest.
4. Local ask answers and learn mode are class `local`. Only the end of a
   timed rule and a blocklist reload are `auto`. Revision = (counter of
   non-`auto` entries, hash of the current rule set). `ReplaceRules` sets
   the full set, timed rules keep their end time, learned rules stay only
   if listed. `AcceptBaseline` raises the counter.
5. Scope: standby aggregator, MLS, TPM support, FIDO2, cookie/`mac2` and
   history replication are in "Later". Now: `file` binding, passphrases,
   `mac1`, ledger replication. Phase 4b starts with an Isolation Forest
   only; the autoencoder comes only if it fails the harness; no ML crate.

## Round 3: code review of PR #11

The `code-review` skill (medium) ran 5 times on PR #11 on 2026-12-26.
Rounds 3a to 3d found 6, 4, 6 and 8 points; each was fixed in the
design and the implementation plan before the next run (commits
3ddebc3, 7f917c0, 3a09cef, b01b0c1). They covered the encrypted host
ledger (key made by `sockowld`, explicit seal source, no PCR binding,
`fleet leave`), XChaCha20-Poly1305 and derived subkeys, the write lock
and the relay address filter, restarts that keep the rules, and
`rules.toml` in the write transaction.

Round 3e found 11 points. The owner decided to fix them and merge the
plan without a further run; later code PRs are reviewed per step.

| # | Finding | Fix | Where |
|---|---|---|---|
| 3e-1 | `--tpm2-public-key` options need systemd 252, the floor was 250 | floor 252 | Storage; S21 |
| 3e-2 | TPM node may not exist yet at boot | `Wants=`/`After=tpm2.target`, decrypt retried 5 times in 30 s | Storage; S21 |
| 3e-3 | invariant 1 broken by an objection or by all controllers dormant | "only recovery can continue" state, red, only recovery allowed | Invariants |
| 3e-4 | transition tables miss restore, expiry, dormant after 180 days, re-registration, removal by recovery | tables aligned with the membership diagram | The machines |
| 3e-5 | state word has no bits for `EXPIRING`, `EXPIRED`, `FROZEN`, `RECOVERY_PENDING` | `u32` state word, 16 bits used | Encoding; S06 |
| 3e-6 | ciphertexts not bound to their key; store rollback | partition and key as associated data; counters checked by the other side; TPM NV counter in "Later" | Storage |
| 3e-7 | `/dev/tpmrm0` may be `tss:tss 0660`, no `CAP_DAC_OVERRIDE` | `SupplementaryGroups=` from the node's group; live checks on 3 distributions | Storage; S21 |
| 3e-8 | `~execve ~execveat` does not block `execveat` | `~execve execveat`, test | Hub sandbox |
| 3e-9 | S10 kept direction 0 for port 7466 | `DIR_IN` with `GuardKey::local_tcp_in` | S10 |
| 3e-10 | kernel write after the commit can fail | state Stuck: retry from the fold, red, new writes refused, `committed, not applied` | Transactions; S22 |
| 3e-11 | flip grace waited outside the lock; `rules.toml` saves unordered | grace checked inside the lock; file lock and revision check for saves | Transactions; S22 |
