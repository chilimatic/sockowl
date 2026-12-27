# Review of the desktop UI plan

Reviews of `docs/DESKTOP-UI.md` (PR #25, at commit 368d043) by four
separate reviewers: code review (4 rounds), architect, security and
critic. Each reviewer read the note and the code; none saw the others'
findings. The findings below are merged and numbered; the same problem
found by more than one reviewer is listed once with all sources.

Sources: CR = code review, A = architect, S = security, C = critic.

## Owner decisions (fixed)

- Slint is the toolkit. Royalty-free license; credit in the About
  dialog, more visible if the design has a place for it.
- The desktop UI is optional. The user chooses the terminal UI or the
  desktop UI.
- Notifications stay in `sockowl-notify`.
- Tray icon optional (U6), `ksni`.
- Full parity with the terminal UI, in stages: every tab and every
  request gets a step. Core first, the rest after.
- The desktop track runs in parallel with the multi-host track.

## Already fixed in the note before this review

Code review rounds 1-3: same-version release with `sockowld`; U0 for
the shared constants; second release build command (no `-p` on the
existing one); own package; `install-tree.sh` install lines; bounded
reader with one wake-up; rule per message; tray host loss.

## Findings

### High

1. **Version drift between the tracks** (A3, C3). The desktop crate is
   not in `default-members`, so CI never compiles it. A multi-host step
   that adds `ToClientV5` leaves the desktop on `ToClientV4`; the hello
   passes (shared `VERSION`) and decoding fails at run time
   (`deny_unknown_fields`). Fix: U0 adds current-version aliases in
   `sockowl-proto` (`ToClient`, `Snapshot`, `ToDaemon`, `Request`); the
   desktop uses only those; `cargo check -p sockowl-desktop` is a
   required CI check on every PR; every S-step that bumps a local wire
   type lists `sockowl-desktop` under "Touches".
   Status: fixed in the note: "How it fits", "Crate" (required CI job), "Multi-host"; aliases moved to step U0; `sockowl-desktop` added to "Touches" of S16 and S24 in `MULTIHOST-IMPLEMENTATION.md` (S50 does not touch the local socket protocol).
2. **Shared logic cannot be copied** (A1, C8). The terminal UI logic
   works on internal types (`Snapshot`, `Collector`, `Rules`, `Prompt`;
   `client.rs`, `graph.rs`, `learn.rs`, `app.rs`) built by the
   conversions in `sockowl/src/proto.rs`. The desktop sees only wire
   types. Fix: re-implement on wire types. `sockowl-client` becomes a
   view model over wire types, extracted at a fixed point (around S38,
   which rewrites `client.rs`/`app.rs` for many hosts), not "when a
   second copy appears".
   Status: fixed in the note: "Shared client logic"; moved to step U7 (before S38 and before U11).
3. **Overlap with multi-host phase 2** (A2, C9). S38-S42 rewrite the UI
   for many hosts and add `sockowl-transport` (user Noise key). Fix:
   the desktop stays single-host until a phase 2 desktop plan; the
   dependency rule grows to `sockowl-proto` + `sockowl-transport` then.
   Order: U0 merges before S16 (both touch `proto.rs` and `VERSION`).
   Status: fixed in the note: "Multi-host"; note on S38-S42 in `MULTIHOST-IMPLEMENTATION.md`.
4. **Inputs from processes that cannot open the socket** (S1). X11
   clients can read the window and inject input (XTEST); AT-SPI
   (AccessKit) can press buttons, on Wayland too; SNI menu events; a
   future URL/MIME handler or single-instance IPC. Fix: rule "nothing
   that cannot open the socket may cause a request"; no URL scheme, no
   MIME type, no `%u`/`%f`; no CLI option that sends a request;
   single-instance IPC may only raise the window; X11 documented as
   unsafe for ask answers, Wayland recommended; answers and rule
   changes need a real pointer press and release if Slint can tell it
   from an accessibility action (check; if not, say so).
   Status: fixed in the note: "Trust boundary"; pointer check moved to step U3, single instance to step U6.
5. **Ask dialog race** (S2). A program times its question to land under
   the pointer or focus. Fix for U3: a new question never raises the
   window, takes focus or moves rows under the pointer (new rows at the
   end); Allow is disabled for about 1 s after the question appears or
   its layout changes; Enter and the default button are never Allow;
   the full exe path is the main label, `comm` secondary; the scope is
   in the button text.
   Status: fixed in the note: "Ask mode rules"; moved to step U3.
6. **No acceptance tests or out-of-scope per step** (C1, A7). Fix: each
   step gets "Tests" and "Out of scope". Reader/state code in a module
   without `slint`, unit-tested with a fake daemon socket (as
   `remote.rs` tests do); Slint testing backend for models and
   bindings (pin, confirm API); a CI smoke test against
   `sockowl-demo --ask` from U1, headless, software renderer.
   Status: fixed in the note: "Steps" (Tests and Out of scope per step), "Reader and state" (module without `slint`); smoke test moved to step U1a.
7. **Parity** (C2). The Goal says "same data, same requests", the steps
   do not cover Processes, Interfaces, Capture, Hosts, Devices,
   `LoadProfile`, `SaveRules`, `SetLimit`, the DNS log, the throughput
   chart, the rule suggestions. Fix (owner decision: full parity,
   staged): a parity table, one row per tab and per request, each
   mapped to a step.
   Status: fixed in the note: "Parity" (10 tabs, 16 `Request` variants; there is no `SuggestRules` request).

### Medium

8. **Reconnect and upgrade lifecycle** (CR4-3, A4, C7). The daemon drops
   slow clients (`CLIENT_QUEUE`, `CLIENT_BYTES`) and restarts on
   upgrade (`postinst` `try-restart`). Fix: detect the loss, show
   "reconnecting", reconnect with backoff, rebuild state from Hello and
   Snapshot. A version error after a reconnect means the running binary
   is old: show "restart sockowl-desktop", not "update the package".
   Status: fixed in the note: "How it fits" (reconnect lifecycle, version error wording); moved to step U1a.
9. **First line can be `Error`** (CR4-1, A6). The daemon sends only
   `Error` on a version mismatch, "not allowed" or "too many clients".
   Connect errors differ: permission denied means "add your user to
   group sockowl", connection refused means a stale socket. Fix: name
   `sockowl/src/remote.rs` as the reference and list these cases.
   Status: fixed in the note: "How it fits" (handshake table); moved to step U1a.
10. **Untrusted text** (S3, A10, C12). `RawStr::sanitize`
    (`rawstr.rs`) does not handle U+2028/U+2029, has no length cut and
    no limit on combining characters, although `MULTIHOST.md` says
    `text::sanitize` does. `Error` is a `RawStr` too. Fix: U0 fixes
    `sanitize`; all text through `RawStr::shown()`; plain `Text` only
    (no styled text, no links); elide by width with a sanitized
    tooltip; punycode next to non-ASCII host names.
    Status: fixed in the note: "Text"; display rules in step U0 as `RawStr::display()`, not in `sanitize` (see 26).
11. **Slint features and run-time libraries** (CR4-2, C5). Default
    features include the Qt backend; femtovg needs libGL/libEGL. Fix:
    U1 fixes the feature list (`default-features = false`, winit
    backend, software renderer; femtovg only with libEGL in the
    package dependencies) and the apt packages of the CI job.
    Status: fixed in the note: "Crate"; moved to step U1a.
12. **Tray exposes data on the session bus** (S4). Fix for U6: tooltip
    and menu show counts only; the menu never gets a state-changing
    item; a spoofed icon can only open a window without socket access
    (residual risk, stated).
    Status: fixed in the note: "Tray icon"; moved to step U6.
13. **Supply chain** (S5, C14). Fix: the desktop CI job runs
    `cargo deny check advisories bans sources`; minimal features; each
    step's PR states the added crate count; state the CI time cost and
    the cache plan.
    Status: fixed in the note: "Crate" (CI job with `cargo deny`, cost); moved to step U1a.
14. **Snapshot to Slint model** (A8). Replacing a `VecModel` per
    snapshot loses selection and scroll. Fix: rows keyed by identity
    (flow key, rule id, `AskId`), diffed on the UI thread, no diff while
    hidden.
    Status: fixed in the note: "Reader and state"; moved to step U1b.
15. **`default-members` and packaging details** (A9, C4, C13). Fix:
    "never in `default-members`", recorded as an exception to the rule
    in `MULTIHOST-IMPLEMENTATION.md`; PKGBUILD is `sockowl-git`, so the
    split is `pkgname=(sockowl-git sockowl-desktop-git)` with
    `depends=("sockowl-git=$pkgver-$pkgrel")`; the PKGBUILD builds with
    `--locked --frozen`; `cargo fetch` downloads the Slint tree for the
    headless package too; `release.yml` asserts exactly 4 files; decide
    whether the tarball includes the desktop; apt build libraries on the
    22.04 x86_64 and arm runners.
    Status: fixed in the note: "Crate", "Packaging"; moved to step U5; exception recorded in `MULTIHOST-IMPLEMENTATION.md` ("How to work").
16. **U0 scope** (A5, C10). `sockowl-proto` promises pure conversions;
    `client_socket()` does file-system I/O and `OLD_SOCKET` exists only
    for a 0.2.1 daemon. Fix: move only `VERSION`, `DEFAULT_SOCKET`,
    `MAX_REQUEST_LINE` (and add `MAX_REPLY_LINE`, S8); keep
    `client_socket()` in `sockowl`; move or re-point the version-table
    test; tell the multi-host steps where `VERSION` is bumped now.
    Status: moved to step U0 (`MAX_REQUEST_LINE` merges with the existing `limits::MAX_LOCAL_LINE`).
17. **Step sizes** (C6). U1 and U4 are L. `graph.rs` is built on
    `Collector`, must be rewritten; Slint has no chart widget. Fix:
    split U1 (skeleton, reader, CI / connections table) and U4 (log and
    usage / graph and throughput chart); name the drawing approach
    (`Path` or `SharedPixelBuffer`).
    Status: fixed in the note: "Steps" (U1a/U1b, U4a/U4b; `Path` or `SharedPixelBuffer`, chosen in U4b).
18. **Single instance** (C7). A second launch while hidden in the tray
    starts a second process. Fix: a lock in `$XDG_RUNTIME_DIR` or a
    D-Bus name; a second launch raises the window (see 4: raise only).
    Status: fixed in the note: "Tray icon" (single instance); moved to step U6.

### Low

19. **Trust boundary not stated** (S6). Any process of a user in group
    `sockowl` can send `AddRules Allow` itself; every member sees every
    user's questions. Fix: one paragraph, so nobody expects the GUI to
    add protection.
    Status: fixed in the note: "Trust boundary".
20. **Running as root** (S7). Fix: refuse euid 0; no setuid, no
    capabilities, no polkit, no eBPF, no rules file, no `--rules`.
    Status: fixed in the note: "Trust boundary"; moved to step U1a.
21. **Reader limits** (S8). Fix: cap line length (`MAX_REPLY_LINE`) and
    list sizes.
    Status: fixed in the note: "Reader and state"; `MAX_REPLY_LINE` moved to step U0.
22. **U3 details** (C11). An answer that loses a race gets an error
    `Reply`: show "already answered". On Wayland, raising the window may
    need xdg-activation.
    Status: fixed in the note: "Ask mode rules"; moved to step U3 (xdg-activation: step U6, where the window is raised).
23. **ksni threading** (A11, C open). Newer `ksni` may be async. Pin and
    check in U6.
    Status: fixed in the note: "Tray icon"; moved to step U6.
24. **No user value before packaging** (A12). Say that U1-U4 reach users
    only with U5; U0 has no Slint and can merge now.
    Status: fixed in the note: "Steps" (intro).
25. **Phase 2 security preconditions** (S). The controller key is never
    in a GUI-readable file; every signed write shows a confirmation;
    finding 4 is a precondition for phase 2.
    Status: fixed in the note: "Multi-host" (preconditions).

## Not verified

- Slint feature names, the testing backend API, MSRV against
  `rust-version = "1.90"`: check against the pinned version in U1.
- Slint license: whether a "Made with Slint" badge on the download page
  is an accepted alternative to `AboutSlint`. Check before U5.
- `ksni` threading model and the `watcher_offline` name. Check in U6.
- Whether Slint can tell a pointer click from an AT-SPI action.

## Final code review (round 5, at 0e7524e)

26. **The `sanitize` fix would change requests** (CR5-1). The terminal
    UI and `sockowl-notify` build requests from `shown()`, and the
    daemon matches answers and rules against `shown()`. A length cut in
    `sanitize` would send cut paths without a `VERSION` bump. Status:
    fixed in the note: `shown()` stays unchanged; U0 adds a display-only
    `RawStr::display()`; requests carry `shown()`.
27. **An oversized snapshot loops the reconnect** (CR5-2). The daemon
    does not bound the snapshot, so a too-small `MAX_REPLY_LINE` gives an
    endless reconnect. Status: fixed in the note: the value comes from
    the `MAX_LIST` worst case; a line over it is fatal with a "Retry"
    button, no automatic reconnect; a daemon-side bound is an open
    question. Changed in round 6 (see 28).

## Final code review (round 6, at 88e1566)

28. **The worst-case cap is unusable** (CR6-1). Several lists, strings up
    to `MAX_LOCAL_LINE`: the true worst case is gigabytes. Status: fixed
    in the note: `MAX_REPLY_LINE` is a fixed 64 MiB memory guard.
29. **Two rules for what requests carry** (CR6-2). Status: fixed in the
    note: one rule (text fields carry `shown()`, ids and hashes as
    received); the `asks.rs` check is described correctly (raw or
    `shown()`).
30. **More steps change the local wire** (CR6-3). S21 adds the revision
    to the snapshot. `AcceptBaseline` comes from S24 (already listed),
    not S26. Status: S21 now touches `sockowl-proto/src/local.rs` and
    `sockowl-desktop`; the parity table has a row for the fleet requests
    and fields.

## Final code review (round 7, at 32d7e41)

31. **S21 has no version bump** (CR7-1). Status: S21 "Proto and
    versions" now asks for new snapshot and to-client versions and
    `VERSION` + 1.
32. **U9 test against the request rule** (CR7-2). Status: the U9 test
    now checks the `shown()` form.
33. **Wrong reason for the request rule** (CR7-3). The wire `Request`
    has `RawStr` fields. Status: fixed in "Text": the desktop builds each
    request `RawStr` from the `shown()` string.
34. **Lists over `MAX_LIST`** (CR7-4). Status: fixed in "Reader and
    state": keep the first `MAX_LIST` rows, count the rest, stay
    connected.
35. **PKGBUILD globals in a split package** (CR7-5). Status: fixed in
    "Packaging": `provides`, `conflicts`, `replaces` and `install` move
    into `package_sockowl-git()`; the desktop package gets its own.

After round 7 the plan is merged. Remaining edge cases found later go
into the step that implements them, not into this note.
