# Desktop UI (design note)

Status: proposal, not started. Toolkit decided: [Slint](https://slint.dev).
Reviewed in `docs/REVIEW-DESKTOP-UI.md`; this version resolves its
findings.

## Goal

An optional desktop window for sockowl. The user chooses the terminal UI
or the desktop UI. Nothing needs the desktop UI, and the terminal UI
stays complete.

The goal is full parity with the terminal UI, in stages: every tab and
every request gets a step (see "Parity"). The core comes first
(connections, rules, ask mode, log, usage, graph), the rest after.

Why a desktop UI: it scales cleanly on HiDPI screens (Slint follows the
screen's scale factor), and tables and the graph use the full pixel
resolution instead of character cells.

## Trust boundary

The desktop UI adds no protection. It is a client like the terminal UI:

- `sockowld` lets root and members of group `sockowl` connect
  (`allowed()` in `sockowl/src/daemon.rs`). Any process of such a user
  can send any request itself, `AddRules` with `Allow` included. Every
  member sees every user's flows and questions.
- The daemon records the user of each client from SO_PEERCRED, so the
  `origin` of a rule (`local:<user>`, `ask:<user>`) works as it does for
  the terminal UI.

`sockowl-desktop` refuses to start with euid 0. It has no setuid bit,
no file capabilities, no polkit action. It never loads eBPF programs,
never reads or writes the rules file, and has no `--rules` option. Its
only option that names a resource is `--socket PATH` (default
`/run/sockowl/sockowl.sock`).

Rule: nothing that cannot open the socket may cause a request. Other
processes can reach a GUI without the socket:

- X11 clients can read the window and inject input (XTEST). On X11 the
  ask answers are not safe; the README and the About dialog say so and
  recommend Wayland.
- AT-SPI (accessibility, AccessKit in Slint) can press buttons, on
  Wayland too. Answers and rule changes need a real pointer press and
  release, if Slint can tell it from an accessibility action. Checked in
  U3: it can (see "U3", "As built"), so accessibility is on since U3.
  What AT-SPI gives a process of the session: it reads the whole window
  (flows, rules, questions; a member of group `sockowl` can read them
  from the socket anyway), switches tabs, opens and closes the About
  popup, toggles the check boxes and edits the filter. It never sends a
  request. A tab switch or a popup re-arms the Allow delay (U3). A stalled
  or hostile AT-SPI bus could at most block the window's UI (not
  verified).
- No URL scheme, no MIME type, no `%u` or `%f` in the `.desktop` file.
  No command-line option sends a request.
- Single-instance IPC (U6) may only raise the window.
- The tray menu (U6) never gets an item that changes state.

## Notifications

Notifications stay outside both UIs, in `sockowl-notify`, as today:

- Ask-mode questions show as desktop notifications whether the terminal
  UI, the desktop UI or no UI is open.
- The desktop UI also shows open questions inside its window (U3), like
  the terminal UI does.
- A question answered in one place goes away everywhere: the daemon
  sends the new state to every client, and `sockowl-notify` replaces the
  notification of a question that was answered or timed out
  (`close()` in `sockowl/src/notify.rs`).
- The desktop UI never sends its own desktop notifications.

## How it fits

`sockowld` serves every UI over a Unix socket (`/run/sockowl/sockowl.sock`,
`root:sockowl` 0660), one JSON object per line. The terminal UI and
`sockowl-notify` are clients of that socket. The desktop UI is one more
client (not a light one: it needs the flows):

```
sockowld (root) ──unix socket── sockowl        (terminal UI)
                             ├─ sockowl-notify (notifications)
                             └─ sockowl-desktop (new, Slint)
```

- No change to the daemon, the eBPF programs or the rules.
- The desktop depends on `sockowl-proto` only, never on `sockowl` (which
  pulls in `aya` and `ratatui`). It uses only the current-version
  aliases of U0 (`local::current::ToClient` and so on), never a `V<n>`
  name. It never keeps its own copy of the version number.
- One release: `sockowl-desktop` is built from the same workspace and
  released with `sockowld`, with the same version.

Connect and handshake. `sockowl/src/remote.rs` (`Remote::connect_as`) is
the reference; the desktop handles the same cases:

| Case | What the user sees |
|------|--------------------|
| `connect` fails: permission denied | "add your user to group sockowl, then log in again" |
| `connect` fails: connection refused | "sockowld does not run (socket left from an earlier run)" and how to start it |
| `connect` fails: socket missing | "sockowld does not run" and how to start it |
| First line is `Error` | The text as it is (shown through `RawStr::shown`). The daemon sends `Error` before any hello for "not allowed: root or group sockowl only" and "too many clients" (`MAX_CLIENTS` = 16), and after the client's hello for "protocol N not supported, sockowld speaks M" |
| First line is `Hello` with another version | Same as a version error |
| No hello or no snapshot within 5 s | "sockowld does not answer" |

Version error wording. On the first connect of this process, a version
error means the packages differ: "install matching versions of sockowl
and sockowl-desktop". After a reconnect, it means the daemon was
upgraded and this process is old: "restart sockowl-desktop".

`client_socket()` (the fallback to the socket path of 0.2.1) stays in
`sockowl`. The desktop does not use it: it is never released with
0.2.1.

Reconnect lifecycle. The daemon drops a client that falls behind
(`CLIENT_QUEUE`, `CLIENT_BYTES`, `WRITE_TIMEOUT` in `daemon.rs`) and
restarts on a package upgrade (`systemctl try-restart` in the
`postinst` of `packaging/deb/build.sh` and in `sockowl.install`). So:

- The reader detects the end of the stream or a read error.
- The window shows "reconnecting" and keeps the last data greyed out.
- It reconnects with backoff (1 s, doubling, at most 30 s).
- It rebuilds all state from the new Hello and Snapshot. The log, DNS
  and usage rings are cleared first: the daemon sends its backlog again
  on join (`catch_up()` in `sockowl/src/monitor/logging.rs`). A running
  capture view ends; packets are not sent again.

## Crate

- New crate `sockowl-desktop/`, binary `sockowl-desktop`.
- In `[workspace] members`, never in `default-members`, so `cargo test`
  and the release build of the other binaries never need Slint. This
  exception to the rule in `docs/MULTIHOST-IMPLEMENTATION.md` ("How to
  work") is recorded there.
- `.slint` files in `sockowl-desktop/ui/`, compiled by `slint-build` in
  `build.rs`.
- Slint features are decided in U1a: `default-features = false`, the
  winit backend, the software renderer. The default features include
  the Qt backend, so they are not used. femtovg only if libEGL/libGL go
  into the package dependencies. Exact feature names, the testing
  backend and the MSRV against `rust-version = "1.90"`: check in U1a
  against the pinned version.
- CI: a new job `desktop` in `.github/workflows/ci.yml`. It installs the
  apt build libraries (the list is fixed in U1a), then runs
  `cargo clippy -p sockowl-desktop --all-targets`,
  `cargo test -p sockowl-desktop` and
  `cargo deny check advisories bans sources` (new `deny.toml`). The
  owner makes the job a required check, so every pull request, the
  multi-host steps included, compiles the desktop.
- Cost: the Slint tree is large. U1a states the added crate count and
  the measured CI time, and uses `Swatinem/rust-cache` like the other
  jobs. Each later step states the crates it adds.

## Reader and state

All socket and state code lives in a module without `slint` (for
example `sockowl-desktop/src/state/`, since U7 `sockowl-client/src/state/`).
The Slint part only reads it.
This keeps the logic testable without a display.

- One background thread reads the socket and decodes lines. Requests go
  over a channel to a writer thread. The UI thread never blocks on the
  socket.
- Lines are capped at `MAX_REPLY_LINE` (U0), a fixed 64 MiB. It is a
  memory guard with a set value, not a worst case: the daemon does not
  bound its snapshot, and a true worst case (several lists of up to
  `limits::MAX_LIST` rows, strings up to `MAX_LOCAL_LINE`) would be
  gigabytes, which guards nothing. A longer line is a fatal error, not a reason to reconnect: the daemon
  would send the same snapshot again and the client would loop. The
  window shows the error with the line size and a "Retry" button; there
  is no automatic reconnect after it.
- The daemon does not bound its snapshot lists, so a busy host can send
  more than `limits::MAX_LIST` (65,536) rows. A longer list is neither
  refused nor fatal: the reader keeps the first `MAX_LIST` rows, counts
  the rest, and the table shows "N more rows not shown". The connection
  stays up.
- The reader does not queue one closure per message: the queue of
  `slint::invoke_from_event_loop` has no limit, and a slow UI thread
  would let it grow without end. The reader writes into a shared state,
  with one rule per message of `ToClient`:

  | Message | Rule |
  |---------|------|
  | `Hello` | Read once by the reader before anything else; checks the version |
  | `Error` | Never dropped; the connection ends after it |
  | `Snapshot` | The newest replaces the old one. Open questions come from here (`questions`); there is no separate question message |
  | `Reply` | Never dropped. It answers one of this client's own requests, so there are at most as many as the user sent |
  | `Usage` | Merged by day: each day in it replaces the same day, as the terminal UI does |
  | `Packets`, `Log`, `Dns` | Bounded rings (5,000 for `Log` and `Dns`, as `connlog::MAX_ENTRIES` and `dnslog::MAX_ENTRIES`); the oldest are dropped and counted, and the window shows the count |
  | `Status`, `Alert`, `Listener` | A bounded list; the oldest are dropped and counted |

  The reader posts one wake-up to the event loop only when none is
  pending. The UI thread takes everything new in one go.
- Snapshot to Slint model: the UI thread does not replace a model per
  snapshot (that loses selection and scroll). Rows are keyed by
  identity: `FlowKey` for flows, rule `id` for rules, `AskId` for
  questions, MAC for devices, host id for host blocks. The UI thread
  diffs old and new rows and updates, inserts or removes single rows
  (check the `VecModel` API in U1b). No diff runs while the window is
  hidden; the newest snapshot waits.

## Text

Every string from the daemon is a `RawStr` (`Error` too). Rules:

- Text is shown only through `RawStr::display()` (new in U0): the
  `shown()` form plus the display rules (U+2028/U+2029 replaced, long
  runs of combining characters cut, a length cut). `display()` is for
  the screen only.
- One rule for requests: text fields (host patterns, comments) carry
  the `shown()` form, never the `display()` form; an exe path that a
  request names (`ToggleBlock` Exe/Quic, `SetLimit`, the exe of
  `AddRules` matches, `Target::Process`) is the exact path the snapshot
  sent in `exe_paths` (U13), never its `shown()` form; ids and hashes (rule `id`,
  `local::rule_hash`, `AskId`) are sent as received. In the wire
  `Request` most text fields are `RawStr` (`BlockHost.pattern`,
  `comment`, `Answer.exe`, `SetLimit.exe`, `LoadProfile`, the `AddRules`
  comments), so raw bytes could be sent. The desktop never copies a
  received `RawStr` into a request: it builds each request `RawStr` from
  the `shown()` string, as the terminal UI does. The daemon accepts an `Answer` whose `exe` equals either
  the raw path or its `shown()` form (`monitor/asks.rs`), so the
  `shown()` form always matches. A cut or changed value would make a
  rule that matches nothing.
- Plain `Text` elements only: no styled or rich text, no links. Check in
  U1b which Slint elements parse markup, and use none of them.
- Long text is elided by width, with the full sanitized text in a
  tooltip or a detail pane (check what the pinned Slint version has).
- A host name with non-ASCII characters also shows its punycode form
  next to it. A name that is already ASCII (`xn--...`) is shown as it
  is. The crate for this is checked with `cargo deny` in U1b.

## Ask mode rules

A program can time its question to land under the pointer or the
focus. So in U3:

- A new question never raises the window, never takes focus and never
  moves rows under the pointer. New rows go at the end.
- Allow is disabled for about 1 s after a question appears or its
  layout changes.
- Enter and the default button are never Allow.
- The full exe path is the main label; `comm` is secondary.
- The scope is in the button text ("Allow this destination always", not
  "Allow").
- An answer that loses a race (answered in the terminal UI or in a
  notification, or timed out) gets a `Reply` with "question already
  answered or timed out" (`monitor/asks.rs`). The window shows "already
  answered".

## Tray icon

Optional, step U6. The desktop UI must work the same without it.

- Linux desktops show tray icons through StatusNotifierItem (SNI) over
  D-Bus. Use the `ksni` crate: pure Rust, no GTK or Qt, so it fits the
  Slint build. Not `tray-icon`: on Linux it needs libappindicator and a
  GTK event loop next to Slint's.
- Threading: `ksni` ran on its own thread; newer versions may be async.
  Pin and check in U6. A menu click goes to the window with
  `slint::invoke_from_event_loop`; the reader updates the icon through
  the tray handle.
- With the tray on, closing the window hides it (`window.hide()`) and
  the program keeps running; the event loop runs with
  `slint::run_event_loop_until_quit()`. Quit is in the tray menu.
  Without the tray, closing the window ends the program.
- Icon states: normal; a question is open (with the count); daemon not
  running.
- Menu: "Open sockowl"; "N open questions" (opens the window at the
  first question); "Quit". The menu never gets an item that changes
  state (no allow, no block).
- The tooltip and the menu show counts only, no program names or
  addresses: other processes of the session can read the session bus.
- Residual risk, stated in the README: a process on the session bus can
  show a fake icon. It can only open a window without socket access.
- The tray host can go away while the window is hidden (plasmashell
  restarts, the GNOME extension is turned off). `ksni` reports this
  (`watcher_offline` in the versions we know; check it in U6); then the
  window is shown again, so the user is never left with a running
  program that has no window and no icon. When the tray host comes
  back, the icon comes back too.
- The tray never shows notifications; that stays in `sockowl-notify`.
- KDE, XFCE and Cinnamon show SNI icons. Plain GNOME needs the
  "AppIndicator and KStatusNotifierItem Support" extension (Ubuntu ships
  it). Without a tray host the desktop UI runs as a normal window.
- Single instance: a lock file in `$XDG_RUNTIME_DIR` (mode 0600). A
  second launch tells the first one to raise its window, then exits. The
  only message is "raise". On Wayland, raising may need xdg-activation;
  check in U6.

## Packaging

From U5 on:

- Own package `sockowl-desktop` with the same version as `sockowl` and
  an exact dependency on it. Its run-time libraries (fontconfig,
  libxkbcommon, Wayland and X11 client libraries; the final list follows
  the features of U1a) are dependencies of that package only. A headless
  server that installs `sockowl` gets no GUI libraries.
- Arch: `packaging/arch/PKGBUILD` builds `sockowl-git`. It becomes a
  split package: `pkgname=(sockowl-git sockowl-desktop-git)`, with
  `package_sockowl-git()` and `package_sockowl-desktop-git()`. The
  globals `provides=('sockowl')`, `conflicts=('sockowl' 'netmon-git')`,
  `replaces=('netmon-git')` and `install=sockowl.install` move into
  `package_sockowl-git()`: as globals they would apply to the desktop
  package too, which would then conflict with `sockowl-git` and, on
  removal, run `pre_remove` (`systemctl disable --now sockowld`).
  `package_sockowl-desktop-git()` gets its own `pkgdesc`, the GUI
  libraries as `depends`, `depends+=("sockowl-git=$pkgver-$pkgrel")`,
  `provides=('sockowl-desktop')`, `conflicts=('sockowl-desktop')` and no
  install script. The GUI build libraries go into `makedepends`.
  `prepare()` runs `cargo fetch --locked`, which downloads the Slint
  tree too (it fetches the whole lock file); `build()` runs with
  `--locked --frozen`, so the fetch must stay. `build()` gets the second
  command `cargo build --release --locked --frozen -p sockowl-desktop`;
  `check()` adds `cargo test --locked --frozen -p sockowl-desktop`.
- Debian: `packaging/deb/build.sh` builds a second `.deb` with
  `Depends: sockowl (= $version), ...`. Without `--no-build` it runs the
  second build command too.
- The release builds (`ci.yml`, `release.yml`, the PKGBUILD,
  `build.sh`) build only the default members. U5 adds
  `cargo build --release --locked -p sockowl-desktop` next to the
  existing command, never `-p` on it: `-p` replaces the default members,
  and `sockowld`, `sockowl` and `sockowl-notify` would not be built.
- `packaging/install-tree.sh` stays as it is. A new
  `packaging/install-desktop.sh` installs the binary, the `.desktop`
  file and the icon (both new in `dist/`). Only the desktop package uses
  it.
- `release.yml` builds on `ubuntu-22.04` and `ubuntu-22.04-arm`. Both
  need the apt build libraries. The "Collect files" step asserts exactly
  4 files today; with the two desktop `.deb` files it asserts 6.
- The tarball does not include the desktop: it has no dependency list
  that could name the GUI libraries.

## Shared client logic

The logic of the terminal UI works on internal types (`Snapshot`,
`Collector`, `Rules`, `Prompt`) built by the conversions in
`sockowl/src/proto.rs`. `client.rs`, `app.rs`, `graph.rs`, `learn.rs`
and `rulemenu.rs` use them. The desktop sees only wire types. So the
desktop does not copy that code; it re-implements what it needs on wire
types, in its module without `slint`. `local::rule_hash` already works
on wire types.

`sockowl-client` (no aya, no ratatui, no slint) is extracted at a fixed
point, step U7: before S38 starts (S38 rewrites `client.rs` and
`app.rs` for many hosts) and before U11 (Capture). It holds the view
model over wire types (filters, sorting, row ids, rule suggestions) and
the packet code that is already pure: `decode.rs`, `pfilter.rs`,
`stream.rs`. Both UIs use it from then on. The desktop never copies the
packet decoder.

## Multi-host

The desktop stays single-host until a phase 2 desktop plan. Phase 2 of
`docs/MULTIHOST.md` (S38-S42) rewrites the terminal UI for many hosts
and adds `sockowl-transport` with the user's Noise key. When the
desktop follows, its dependency rule grows to `sockowl-proto` and
`sockowl-transport`.

Order with the multi-host track:

- U0 merges before S16. Both touch the local protocol and `VERSION`.
  After U0, `VERSION` lives in `sockowl-proto`; `sockowl::proto::VERSION`
  re-exports it, so the text `proto::VERSION` in the multi-host plan
  stays correct.
- Every S-step that changes a local wire type (S16, S21, S24) lists
  `sockowl-desktop` under "Touches". S21 adds the revision to every
  snapshot; S16 and S24 add requests (`AcceptBaseline`,
  `ReplaceRules` and the fleet requests). The required CI job fails if the
  desktop no longer compiles against the new aliases.

Preconditions for a phase 2 desktop:

- The controller key is never in a file the GUI can read.
- Every signed write shows a confirmation with the decoded content.
- The "Trust boundary" rules hold, on X11 and Wayland.

## Parity

Every tab of the terminal UI (`Tab` in `sockowl/src/app.rs`), every
variant of `enum Request` (`sockowl/src/proto.rs`, 16 variants) and the
other views. There is no `SuggestRules` request: learning is a UI
action that ends in `AddRules`.

| Item | In the terminal UI | Step |
|------|-------------------|------|
| Fleet requests and fields of S16, S21, S24 (revision, `AcceptBaseline`, `ReplaceRules`, fleet requests) | added by those steps | not in U0-U12: since S21 the desktop shows the ledger revision, key source and problem read-only above the guard entries of the Rules tab (`sockowl_client::rules::ledger_rows`); the requests wait for a phase 2 desktop plan |
| Connections tab | table, filter, sort | U1b |
| Processes tab | table, block exe, QUIC off, limit | U8 |
| Interfaces tab | table | U8 |
| Capture tab | packets, filter, TCP stream, `.pcap` save | U11 |
| Rules tab | list with origin, fleet guard entries | U2 |
| Graph tab | connection graph | U4b |
| Hosts tab | host blocks and block lists | U9 |
| Log tab, connection log | `Log` events, block from a line | U4a |
| Log tab, DNS log | `Dns` entries, block a name | U4a |
| Usage tab | per program and destination, sort | U4a |
| Devices tab | devices on the LANs | U10 |
| Throughput chart | `total_history` above the tabs | U4b |
| Rule menu | `a` on a row | U2 |
| Profiles | `P`: lists the profiles directory | U12 |
| Learn suggestions | `G`: `learn.rs` over the connection log | U12 |
| Status, alerts, listeners | footer and status line | U1a |
| `ToggleBlock` | Connections `b`/`B` (U1b); Processes `b`/`Q` (U8); Log (U4a); Graph (U4b) | U1b |
| `RemoveRule` | Rules `d` | U2 |
| `SetRuleTimer` | Rules `t` | U2 |
| `SaveRules` | Rules and Hosts `s` | U2 |
| `AddRules` (`Local`, `Top`) | rule menu | U2 |
| `Answer` | ask window | U3 |
| `BlockHost` | Connections `H` (U2); Log, DNS log (U4a); Graph (U4b); Hosts `a` (U9) | U2 |
| `RemoveHost` | Hosts `d` | U9 |
| `ReloadBlocklists` | Hosts `r` | U9 |
| `SetLimit` | Processes `L` | U8 |
| `ScanDevices` | Devices `r` | U10 |
| `WakeDevice` | Devices `w` | U10 |
| `CheckPorts` | Devices `o` | U10 |
| `StartCapture` | Enter on a row | U11 |
| `StopCapture` | Capture `x` | U11 |
| `LoadProfile` | profile picker | U12 |
| `AddRules` (`Learn`, `Bottom`) | suggestions | U12 |

A request in more than one tab gets its step where it first appears;
each later step adds it to its own tab.

## Steps

Each step is one `feature/<slug>` branch and one pull request, with the
same review flow as the multi-host steps. Screenshots come only from
`sockowl-demo`, never from a real machine.

Users get nothing before U5: U1-U4 are not packaged. U0 has no Slint
and can merge now.

Tests in every step: the module without `slint` is unit-tested against
a fake daemon socket, as the tests in `sockowl/src/remote.rs` do. Models
and bindings use Slint's testing backend (check the API in U1a). From
U1a on, CI runs a headless smoke test with the software renderer
against `sockowl-demo --ask`.

### U0 – Shared constants and sanitize (S)

- Content:
  - Move `VERSION`, `DEFAULT_SOCKET` and `MAX_REQUEST_LINE` into
    `sockowl-proto` (`local.rs`); `sockowl::proto` re-exports them.
    `limits::MAX_LOCAL_LINE` already has the value of
    `MAX_REQUEST_LINE` (64 KiB): keep one constant, not two.
  - Add `limits::MAX_REPLY_LINE` = 64 MiB, a fixed memory guard (see
    "Reader and state"). `remote.rs` reads without a limit today
    and stays so in U0.
  - Add `local::current` with aliases `ToDaemon`, `Request`, `ToClient`,
    `Snapshot`, `Hello`, `LogEvent`, `Usage`, and a test that each alias
    is the `Current` of its chain.
  - Move the test `version_follows_the_wire_types` from
    `sockowl/src/proto.rs` to `sockowl-proto`.
  - `rawstr::sanitize` and `RawStr::shown()` do not change: their
    output is what requests carry and what the daemon matches against.
    Changing them would change requests without a `VERSION` bump.
  - Add `RawStr::display()` (and `text::display`) for the screen only:
    the `shown()` form, then U+2028 and U+2029 become `?`, runs of
    combining characters (general categories Mn and Me) are cut, and
    the text is cut to a maximum length with `…`. The limits go in the
    doc comment.
  - The terminal UI and `sockowl-notify` use `display()` where they draw
    text, and keep `shown()` where they build requests. Correct
    `MULTIHOST.md` ("`text::sanitize`") so it names `display()` for the
    display rules.
  - `OLD_SOCKET` and `client_socket()` stay in `sockowl`: file-system
    access does not belong in `sockowl-proto`.
- Tests: the moved version test; `display()` cases for each rule;
  `shown()` output is unchanged for the existing cases; a request built
  from a long exe path carries the full `shown()` path; existing tests
  pass unchanged.
- Out of scope: any Slint code; any wire change (`VERSION` stays 19).

### U1a – Skeleton, reader, CI (M)

- Content: the crate with its pinned Slint features; `--socket`; refuse
  euid 0; the reader and state module; the handshake cases; reconnect;
  status line with `Status`, `Alert`, `Listener`; the About dialog with
  the Slint credit; the `desktop` CI job with `cargo deny` and the smoke
  test.
- Tests: each handshake case and each message rule against a fake
  daemon; a line over `MAX_REPLY_LINE` stops with an error and does not
  reconnect; reconnect after the fake daemon closes; smoke test in
  CI.
- Out of scope: tables, requests.
- As built:
  - Slint `=1.16.1` (and `slint-build` `=1.16.1`), features `std`,
    `compat-1-2`, `backend-winit` (X11 and Wayland), `renderer-software`;
    no default features, so no Qt, no femtovg, no AccessKit. 1.16 is the
    newest Slint whose `rust-version` (1.88) fits the workspace's 1.90:
    1.17 and 1.18 need 1.92, 1.19 needs 1.95. A newer Slint means raising
    `rust-version` first.
  - Without the `accessibility` feature the window has no AT-SPI
    interface: no screen reader, and no other process can press its
    buttons that way. U3 decides whether to turn it on (see "Trust
    boundary").
  - Testing backend: `i-slint-backend-testing` `=1.16.1` as a
    dev-dependency (`init_no_event_loop()`); one test builds the window
    and checks its properties.
  - Build libraries: only `libfontconfig-dev` (apt). The X11, Wayland and
    xkbcommon client libraries are loaded at run time (dlopen); the
    binary links only `libfontconfig.so.1`. U5 puts them into the package
    dependencies.
  - Crates: `cargo tree -p sockowl-desktop --prefix none | sort -u | wc -l`
    prints 497 lines (385 distinct packages, build and dev dependencies
    included); the lock file gains 453 packages and changes none.
  - Code: `src/conn.rs` (connect, hello, lines capped at
    `MAX_REPLY_LINE`) and `src/state.rs` (rules per message, reconnect,
    one pending wake-up) form the library target without Slint;
    `src/main.rs` and `ui/main.slint` are the window.
  - `--check`: connects, reads the hello and the first snapshot, prints
    one summary line and exits. It opens no window and sends no request.
    `sockowl-desktop/smoke.sh` runs it against `sockowl-demo --ask`; the
    `desktop` CI job runs the script.
  - Errors that only the user's Retry repeats: permission denied, an
    `Error` line during the handshake (`not allowed`, `too many clients`,
    a version error), a line over the limit, a line that does not decode.
    Retried with backoff: no socket, connection refused, no answer within
    5 s, a lost connection, an `Error` line after the handshake.
  - `deny.toml`: vulnerabilities fail; unmaintained crates fail only as
    direct dependencies of a workspace crate; several versions of one
    crate are a warning (the Slint tree has many); crates.io only.
    Workspace path dependencies count as wildcards for cargo-deny (the
    crates have no `publish = false`), so `wildcards = "allow"`.
    Ignored: RUSTSEC-2026-0724 (zbus 5 stops reading a connection at an
    unknown header field; fixed only in zbus 6). Slint 1.16's winit
    backend needs zbus 5 to read the color scheme from the desktop portal
    on the session bus; a peer on that bus can at most stop the window
    from following a dark/light switch. Remove the entry when Slint moves
    to zbus 6. Removed in U6: zbus 5.19.1 fixes it (see "U6", "As
    built").
  - CI time of the `desktop` job: not measured yet (first run on the pull
    request).

### U1b – Connections table (M)

- Content: the connections table with filter and sort; model diffing by
  `FlowKey`; the text rules; `ToggleBlock` of address and port.
- Tests: diffing keeps the selection across snapshots; elided text has
  a tooltip in the `display()` form; a request carries the `shown()`
  form of a long value, not the cut one.
- Out of scope: the rule menu, host blocks.
- As built:
  - `src/conns.rs` (no Slint): rows, filter and sort on wire types, as
    `App::conn_rows` of the terminal UI: the same columns (no Geo: the
    desktop has no GeoIP database), the same filter fields, the sorts
    rate, total and process, names (`h`) and virtual interfaces (`v`) as
    check boxes. Filter and sort use the `shown()` form; cells and the
    detail pane use `display()`. A row is red when the kernel denied the
    flow (`ConnState`); the terminal UI's guess from the rules for flows
    without a kernel verdict waits for U2.
  - Diffing: `Table::update` keeps the rows by `FlowKey`. It removes the
    rows that are gone (`VecModel::remove`), rewrites the slots whose row
    changed (`set_row_data`) and appends new rows (`push`), so the scroll
    position stays. A re-sort rewrites the moved slots in place rather
    than moving rows: the row-by-row move would cost O(n²) on 65,536
    rows. New options (filter, sort, check boxes) or more than 64 rows
    gone in one snapshot replace the rows in one go (`set_vec`); the
    scroll position may reset then.
  - Selection: the selected `FlowKey`, never moved to another flow. When
    the flow expires or a filter hides it, there is no selection: the
    detail pane is empty and both block buttons are disabled until the
    user clicks a row. This differs from the terminal UI, whose anchor
    falls back to the row now at the same index: a block button would
    then act on a flow the user did not pick. A click sends for the
    selected `FlowKey` only while that flow is shown.
  - Hidden window: no diff while `Window::is_visible()` is false or the
    window is minimized. Slint 1.16 has no event for "shown again", so a
    1 s timer calls the refresh, which diffs only when a newer snapshot or
    new options wait.
  - Text: Slint 1.16.1 has no tooltip element. Cells are `Text` with
    `overflow: elide`; the detail pane under the table shows the selected
    row in full (`display()` form): process, remote address, hostname
    with source, exe, user, unit, owner source, the kernel's verdict. The
    only markup element in 1.16 is `StyledText`; the window does not use
    it. A non-ASCII hostname also shows its punycode form (`idna` 1.1.0,
    already in the lock file and checked by `cargo deny`).
  - Requests: a writer thread takes requests from a channel and writes
    each as one line on the current connection (5 s write timeout). With
    no connection, or on a write error, it puts a reply "not sent: ..."
    into the state; nothing is queued for later. A failed write may have
    sent part of a line, which would corrupt the next request: the writer
    shuts the connection down, and the reader reconnects. The window shows the
    newest reply (`display()`). `ToggleBlock` of the address (`Net`, /32
    or /128, IPv4-mapped addresses as IPv4) and of the port (`Port`) are
    built from the row's `FlowKey`, never from shown text; they carry no
    text field, so the `shown()` rule has nothing to apply to in U1b.
  - Only a pointer click sends a request: the two buttons are a
    `TouchArea` without focus (`PointerButton`), not the std `Button`,
    which Space and Enter press. No key is bound to a request.
  - Not in U1b: keyboard navigation of the table (selection by pointer
    only).

### U2 – Rules (M)

- Content: the Rules tab with origin and fleet guard entries;
  `RemoveRule`, `SetRuleTimer`, `SaveRules`; the rule menu
  (`AddRules` `Local`/`Top`); `BlockHost` from a connection.
- Tests: requests carry the rule hash of the shown snapshot; a refused
  request shows the `Reply` text.
- Out of scope: profiles, learning, host blocks list.
- As built:
  - The window has two tabs, Connections and Rules (`TabWidget`). The
    newest reply shows under the tabs, so a refusal is seen on both.
  - `src/rules.rs` (no Slint): one row per rule with the columns of the
    terminal UI (#, action with `tmp` and the time left, match, comment,
    origin, hits; deny red, the rest green). Match and origin follow the
    `Display` of `Match` and `Origin` in `sockowl/src/rules.rs`, with the
    `shown()` form of the exe and the user; cells and the detail pane use
    `display()`. The fleet guard entries are a separate list above the
    rules (`guard (fleet)  out tcp ADDR`, `guard (fleet)  in tcp port N`):
    not rules, never selected, so no request names them.
  - `src/diff.rs`: the diff of U1b, now generic over the row type; the
    Connections table and the Rules table use it, the rules keyed by
    rule `id`. The selection rule of U1b holds: a rule that goes away
    leaves no selection, and Remove and the end time are disabled.
  - Each row keeps the wire `Rule` of the snapshot the table shows.
    `RemoveRule` and `SetRuleTimer` carry its id and
    `local::rule_hash` of it, so a rule that changed since is refused by
    the daemon ("changed since the UI showed it"), and the reply shows.
    The end time steps none, 1 hour, 1 day, none (`next_timer`).
    `SaveRules` has its own button. None of the three asks for a
    confirmation: the terminal UI asks none, and this note sets none.
  - `src/rulemenu.rs` (no Slint): the rule menu of a connection,
    `sockowl/src/rulemenu.rs` on wire types: the same lines, the
    addresses from trusted names only, at most 16, the selected address
    first; no port line for an inbound connection. A connection is
    inbound by the kernel's direction when the flow has one; only
    without kernel state does a remote port of 32768 or more to a lower
    local port count as a client. Follow-up for the terminal UI:
    `rule_menu` in `sockowl/src/client.rs` ORs the two, so an outbound
    flow from a low local port to a high remote port (an NTP client on
    port 123) loses its port line there. Allow and Deny send
    `AddRules` (`Top`, `Local`) with the chosen time; Deny always on
    "all programs to" a name sends `BlockHost`. The menu is built once
    when it opens, as in the terminal UI; the label says "Deny always"
    where the terminal UI says "d always". Exe paths, comments and host
    patterns are built from the `shown()` strings.
  - Rules match the exe by its `shown()` form (invalid UTF-8 as U+FFFD,
    control and format characters as `?`), as in the terminal UI: the
    daemon's flows carry `d.exe.shown()` (`collector.rs`). So a rule for
    `/tmp/a<U+200B>b` is stored as `/tmp/a?b` and also matches a file
    really named `/tmp/a?b`. This is the existing design, not new in U2.
    Follow-up, an owner decision: match the exe by its raw bytes (or an
    exe id) in a later protocol change. Done in U13: the snapshot carries
    the exact path per pid and requests name it.
  - `BlockHost` of a connection (terminal UI `H`): the `shown()` form of
    its hostname, no comment.
  - Every new button is a `PointerButton`; no key sends a request.
  - Not in U2: red rows for flows without a kernel verdict. The terminal
    UI guesses from the rules (`Rules::denies`, the kernel's match logic
    with exe ids); the desktop still colours only flows the kernel
    denied. The guess belongs with the shared view model of U7.

### U3 – Ask mode (M)

- Content: open questions in the window with the "Ask mode rules";
  `Answer`; "already answered".
- Tests: Allow stays disabled for the delay; a new question does not
  move the selected row; Enter never sends Allow; a lost race shows
  "already answered". Check pointer press against an accessibility
  action and write the result into this note.
- Out of scope: notifications (stay in `sockowl-notify`).
- As built:
  - A third tab, Questions, the last one: its title shows the count
    ("Questions (2)") and moves no other tab. A new question never raises
    the window, never takes focus and never selects itself.
  - `src/asks.rs` (no Slint): the questions keyed by `AskId` through the
    diff of `src/diff.rs`. A question still open keeps its place; a new
    one goes at the end, also when the daemon lists it first. The rows
    leave out the question's age, and the daemon's destination and scope
    (they follow other clients' answers), so a snapshot rewrites no row
    that did not change.
  - The pick: the question, one of its destinations, the scope and the
    time, kept by `AskId` and destination, never by index. Nothing is
    picked until the user clicks a question; the pick starts with its
    first destination, the program scope (the destination scope, the
    narrowest, when the exe is unknown: such a rule covers every process)
    and "until sockowld stops".
    When the picked question or destination goes away, nothing is picked
    and every answer button is off; nothing moves to another question.
  - Allow (rule and once) waits `ARM_DELAY` (1 s) after:
    - the pick;
    - a change of the picked question in a snapshot: its exe, pid, `comm`
      or user, or its set of destinations or their names. Not a new
      connection to a known destination: a program that retries adds one
      with each try, and Allow would never work;
    - a change of destination, scope or time;
    - a tab switch (`changed current-index`; AT-SPI can switch tabs), and
      the About popup or the rule menu opening or closing. Both popups now
      close only by their buttons (`no-auto-close`): Slint 1.16 has no
      "popup closed" event, so a click outside would close one unseen;
    - the window shown again after it was hidden or minimized: seen by the
      1 s poll and by the click handler itself, which refuses every answer
      while the window is hidden or minimized;
    - winit's `Focused(true)` and `Occluded(false)` (feature
      `unstable-winit-030`, `on_winit_window_event`; no new crate): the
      window gets the focus back or is no longer covered. The testing
      backend has no winit window, so this path is not tested.

    Not triggers: losing the focus, a workspace switch that does not
    change the focus or the occlusion, a window partly covered. X11
    input injection (XTEST) is out of scope ("Trust boundary"). A
    single-shot timer turns Allow on when the delay ends. The click
    handler checks the delay itself, so a disabled button is not the
    only guard. Deny works at once.
  - Buttons: "Scope: …" and "Time: …" step the pick; "Deny/Allow this
    program to any destination until sockowld stops" (the scope and the
    time are in the text: "to tcp port 443, any host", "to the selected
    destination"; "any process" without an exe); "Deny once / Allow once
    (selected destination)". No daemon text is in a button. The buttons
    sit at a fixed place above the detail pane: a longer detail or a new
    question does not move them. The detail pane shows the exe in full,
    pid, user and `comm`, the picked destination and the rule an answer
    adds (`rules::match_label`), all `display()`.
  - A cell that is too wide is cut at its end, so what the program cannot
    choose comes first. Question row: the exe's file name, then its
    directory ("curl   in /usr/bin"); then "pid 101, user j: curl" with
    `comm` last. Destination row: "1.1.1.1  tcp 443  ×2  example.com",
    the name (from DNS) last.
  - `Answer` carries the `AskId` of the selected question as received,
    the `shown()` form of its exe (the daemon accepts it,
    `monitor/asks.rs`), the picked destination, the scope, and `Once` or
    `Rule` with the time. Every answer button is a `PointerButton`: no
    focus, no default button, no key answers.
  - A reply "question already answered or timed out" or "destination
    already answered ..." to an `Answer` shows as "already answered
    (elsewhere or timed out): nothing done"; any other reply as sent
    (`display()`).
  - Pointer against accessibility, checked in the Slint 1.16.1 source and
    in a test: AT-SPI reaches an element only through its
    `accessible-action-*` handlers (`accessibility_action` of the
    generated item tree). `PointerButton` and the question and
    destination rows are a `TouchArea` without an accessible role or
    action, so AT-SPI can read them but not press them. `TouchArea`
    fires `clicked` only on a left-button press and release inside it
    (`input_items.rs`), and ignores a press while disabled. The std
    widgets that have actions (Retry, About, Close, the tab bar, the
    check boxes, the filter) send no request. So the `accessibility`
    feature is on since U3 (screen readers work): 22 more crates
    (AccessKit, `atspi`, `zbus_xml` and the Windows crates of
    `accesskit_windows`), no changed version; `cargo audit` finds no new
    advisory. They also use zbus 5, so the reason of the
    RUSTSEC-2026-0724 entry in `deny.toml` now names the accessibility
    bus too. Not covered: X11 input injection (XTEST) is a real pointer
    event to Slint; see "Trust boundary".
  - `build.rs` builds the window with Slint's debug info in debug builds
    only: the testing backend's `ElementHandle` needs it to find elements.
  - Tests: the module against sample questions (new rows at the end, the
    delay and every re-arm, the answer naming the shown question after the
    list changed, a question or destination that goes away, labels,
    unknown exe, `display()` and `shown()`, the lost race); an `Answer`
    round trip against the fake daemon with the "already answered" reply;
    a window test under the testing backend: nothing selected by default,
    Allow refused during the delay, the answer after the list changed,
    Tab/Enter/Space and every accessibility action in each tab send
    nothing, a pointer click on Allow sends, a question that goes away
    turns every button off; Allow refused after a tab switch away and
    back, the About popup opening and closing, and the window hidden and
    shown (seen by the click and by the poll); a retrying program
    (growing connection list) keeps Allow armed, a new destination or
    name re-arms; row order; destination scope for an unknown exe.
  - Not in U3: keyboard navigation of the questions; a countdown to the
    daemon's timeout (30 s, `ASK_TIMEOUT` in `sockowl`, not on the wire).

### U4a – Log and usage (M)

- Content: the Log tab (connection log and DNS log, with the drop
  counts) and blocking from a line; the Usage tab with sort.
- Tests: rings stay bounded; usage merges by day; the backlog after a
  reconnect makes no duplicates.
- Out of scope: learning (U12).
- As built:
  - Two more tabs between Rules and Questions: Log and Usage (the
    terminal UI's order; Questions stays last). Both go through
    `changed current-index`, so a switch to or from them makes Allow wait
    again like any tab switch.
  - `src/logs.rs` (no Slint): the connection log and the DNS log on wire
    types, newest first, with the terminal UI's columns (`draw_log`,
    `draw_dns`), filter fields and requests. A "DNS log" check box
    switches the view (the terminal UI's `d`); the switch leaves no line
    selected in either view. One filter field serves both views.
  - Identity: a log entry has no id, and two entries can be equal. Each
    `Ring` now counts every entry it ever took (`pushed`, not reset by
    `clear`), and a line is keyed by its number in the ring
    (`Ring::numbered`). A new connection clears the rings before the
    daemon's backlog comes again, so the backlog gets new numbers: the
    lines of the old connection go, none shows twice, and no selection
    carries over.
  - Cost: an update costs what changed, not the 5,000 lines. A row is
    built once per ring entry (`Ring::since`); new lines go on top of the
    model (`VecModel::insert` at 0, or one `set_vec` for more than 64);
    lines that left the ring go from the end. Only the shown view (log or
    DNS) is updated, and nothing while the Log tab is not open; it catches
    up when the tab or the view opens.
  - Held list (also the "pause" of the terminal UI's `p`, for this tab):
    while the pointer is over the list (`has-hover` of a `TouchArea`
    around it) or a line is selected, no new line goes on top, so no row
    moves to another index under the pointer. Lines that leave the ring
    still go from the end, which moves no row. A button "N new lines,
    click to show" (a `PointerButton` in a row of fixed height) puts them
    on top in one go; it does nothing while the pointer is over the list.
    The selection stays on its line. A selected line that leaves the ring
    leaves no selection and frees the list.
  - The block buttons act on the selected line's own values. The detail
    pane names each target: "buttons act on: address 192.0.2.7/32; port
    tcp port 443; hostname example.com; program /usr/bin/curl", and in the
    DNS log "Block name acts on: NAME".
  - The drop count of the shown ring is under the table ("N older lines
    dropped (the window keeps 5000)").
  - Blocking from a line, with the fields of `log_block` and
    `BlockDnsName` in `sockowl/src/client.rs`: address (`ToggleBlock`
    `Net`, /32 or /128, IPv4-mapped as IPv4), port (`Port`, TCP and UDP
    only), hostname (`BlockHost`, comment "from the connection log"),
    program (`ToggleBlock` `Exe`); in the DNS log the name (`BlockHost`,
    comment "from the DNS log"). Host, exe and name carry the `shown()`
    form of the whole value. Every button is a `PointerButton` and is off
    while no line is selected; a line that leaves the ring leaves no
    selection.
  - Cells put what the program cannot choose first: the Program cell of
    the connection log reads "exe (comm) < parent" (the terminal UI:
    "comm (exe) < parent"), the DNS Program cell "pid 7: firefox" (the
    terminal UI: "firefox (7)"). Column titles are the terminal UI's.
    Denied lines have a red Event cell, closed lines are dimmed; DNS
    results are red when blocked and yellow when not "ok".
  - `src/usage.rs` (no Slint): `rows_of` and `App::usage_rows` on wire
    types: the windows today, yesterday, 7 and 30 days counted back from
    the daemon's date (`today` of the newest `Usage`), programs or
    destinations ("Destinations" check box, the terminal UI's `d`), the
    same sort keys and ties. A click on a column title sorts by it (`s`);
    a second click flips the order (`S`); the title carries ▼ or ▲. Rows
    are keyed by name; the switch to destinations leaves no selection.
    The tab sends no request. `State::usage_updates` counts the changes,
    so the table diffs only after a new `Usage` or a reconnect.
  - Not in U4a: the per-day bar chart under the Usage table (the chart
    drawing is chosen in U4b); a pause key (the held list above covers
    the case that matters, a click on a moving list).
  - Tests: labels, sort and filter against sample entries as the terminal
    UI shows them; `display()` for every cell and detail; selection kept
    across new lines, cleared when its line or name goes; no duplicates
    after a reconnect (module and fake daemon); the DNS ring bounded; each
    block request with the terminal UI's fields, a `BlockHost` round trip
    against the fake daemon; a window test under the testing backend (no
    selection sends nothing, a pointer click sends, an accessibility
    action does not, the Log and Usage tabs re-arm Allow); one new line on
    a full ring builds one row and makes two model changes (one removal
    from the end, one row on top); a held list keeps every row at its
    index, the button acts on the selected line, and the waiting lines
    come in one go.

### U4b – Graph and throughput chart (M)

- Content: the connection graph, rewritten on wire types (`graph.rs` is
  built on `Collector` and cannot be reused); the throughput chart from
  `total_history`. Slint has no chart widget: draw with `Path` or into a
  `SharedPixelBuffer`; choose in this step.
- Tests: node positions stay put between snapshots; block from a node.
- Out of scope: the fleet graph (phase 2).
- As built:
  - Drawing: Slint `Path` with a `commands` string (SVG path syntax), not
    a `SharedPixelBuffer`. The software renderer draws paths with `zeno`,
    which the `std` feature already pulls in: no new crate, no new
    feature. A path string holds only numbers built here, never daemon
    text. The edges are six paths (one per colour: spokes, idle, no rule
    state, allowed, asking, denied) in a fixed view box 0..1000 with
    `fit: fill`; the nodes are elements at fractions of the canvas, so a
    resize needs no new layout.
  - A fourth tab, Graph, between Rules and Log (the terminal UI's order).
    It goes through `changed current-index` like every tab, so a switch
    to or from it makes Allow wait again.
  - `src/graph.rs` (no Slint): `sockowl/src/graph.rs` on wire types. The
    same groups (process label as `owner_cols`, remote end by hostname
    with "Names", else by address; veth and bridge flows only with the
    Connections tab's check box), the same layout (the busiest 12
    processes in name order on the inner ring, 4 remote ends each plus
    "+n more", the open process up to 64), the same levels (process,
    container, domain: the button "By …", the terminal UI's `z`), the same
    block targets (`Exe` of one exe per label, `BlockHost` of the
    hostname or `*.domain` with no comment, `Net` /32 or /128 of the
    address). At most `MAX_NODES` (133) nodes for any snapshot. Rates
    from the wire that are not finite or below 0 count as 0.
  - Diffing: node rows are keyed by (process label, kind, label), "+n
    more" without its count. A remote end is an address node or a
    name node (kind `Remote` or `Name`), and its block target is keyed by
    kind and label: a name shaped like an address ("9.9.9.9" from DNS or
    SNI, which a program can choose) is its own node, shown as "name
    9.9.9.9", and never takes the address's target. Follow-up for the
    terminal UI: `groups` in `sockowl/src/graph.rs` keys `Targets::outer`
    by label only, so there such a name and the address share one node
    and its target depends on the flow order. A row holds the label and the position, not
    the rates, so a snapshot that changes only rates rewrites no row; the
    edge paths and the detail follow the rates. The selection is kept by
    node id and never moves: a node that goes leaves no selection (the
    terminal UI falls back to the same index). "Show all remote ends"
    (the terminal UI's `e`) opens the selected node's process; it leaves
    the selection where it is, so a selected "+n more" that goes away
    leaves none.
  - Cost: the graph is built at most once per snapshot (or after new
    options), and only while the Graph tab is open and the window shown;
    it catches up when the tab opens. The chart is built at most once
    per snapshot from the newest 120 samples (a longer list from the wire
    is cut), and not at all while the "Chart" check box is off.
  - A click on a node only selects it and fills the detail pane. The
    only request is the block button, a `PointerButton`, off while no
    node with a target is selected; its text is fixed ("Block" or
    "Unblock"), never daemon text. `ToggleBlock` lifts a deny rule whose
    match is exactly the target (`find_block` in `sockowl/src/rules.rs`),
    so the window reads the snapshot's rules: with such a rule (exe
    compared by its `shown()` form, address as /32 or /128) the button
    says "Unblock" and the pane "Unblock acts on: …". `BlockHost` only
    adds (the daemon refuses a pattern it has): with a host block for the
    pattern the button is off and the pane says "already blocked"; the
    desktop lifts host blocks in U9. At the click the state is checked
    again against the newest snapshot's rules; if it changed since the
    window showed the node, nothing is sent and the reply says so. The detail pane
    puts what the program cannot choose first: "process   ↑ 1.0K/s  ↓
    0B/s   2 connections, allowed:  curl", then "Block acts on: program
    /usr/bin/curl". Labels are `display()` cut to 24 characters with `…`
    and elided by width; the detail has the whole `display()` label.
  - The throughput chart sits above the tabs, as in the terminal UI:
    mirrored bars, download above the line, upload below, each half
    with its own scale; the newest sample on the right; now and peak as
    text. The "Chart" check box (the terminal UI's `g`) hides it; turning it on
    or off moves every button below it, so it makes Allow wait again.
  - Not in U4b: the moving dots on the edges (the terminal UI animates
    them between snapshots; the window redraws only per snapshot);
    Enter on a node to filter the Connections tab; keyboard selection of
    nodes; the per-day bar chart under the Usage table (U4a left it for
    "the drawing chosen in U4b"; U4b's content does not list it, so it
    stays open, and the `Path` approach fits it).
  - Tests: the layout of the terminal UI (ring positions, no overlap,
    grouping, open process), positions kept when rates change (no row
    op) and when another process's sector grows, a 40,000-flow snapshot
    gives a bounded, deterministic layout, the worst verdict colours the
    edge, labels and detail through `display()` and cut, every block
    target and its request, one label with two exes blocks nothing,
    levels and veth flows, the chart's bars, cut and non-finite rates;
    a window test under the testing backend (no graph work while the tab
    is closed, catch-up when it opens, the chart off does no work, a
    node click sends nothing, a pointer click on Block sends the node's
    block, "Unblock" when the block exists and nothing sent when the
    state changed before the click, a node that goes leaves no
    selection, the level button); unit tests for Block, Unblock, an
    existing host block and both click-time refusals, and for a name
    shaped like an address in either flow order; the Graph tab in the
    accessibility and tab-switch checks of U3, and the Chart check box
    re-arms Allow.
  - Not verified: how the paths look on a real screen (the testing
    backend does not render).

### U5 – Packaging (M)

- Content: everything in "Packaging"; screenshots from `sockowl-demo`.
  Confirm the Slint license terms before the release.
- Tests: CI builds both packages; the headless package has no GUI
  dependency; the release asserts 6 files.
- Out of scope: the tarball.
- As built:
  - Run-time libraries, read from the Slint 1.16.1 build:
    `readelf -d` shows only `libfontconfig.so.1` (and libc, libm,
    libgcc_s); the dlopen names in the binary are `libX11.so.6`,
    `libX11-xcb.so.1`, `libxcb.so.1`, `libXcursor.so.1`, `libXi.so.6`,
    `libxkbcommon.so.0`, `libxkbcommon-x11.so.0` and
    `libwayland-client.so.0`. Debian: `libc6, libfontconfig1,
    libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libx11-6,
    libx11-xcb1, libxcb1, libxcursor1, libxi6` after
    `sockowl (= $version)`. Arch (checked with `pacman -Qo`): `glibc
    gcc-libs fontconfig libxkbcommon libxkbcommon-x11 wayland libx11
    libxcb libxcursor libxi` and `sockowl-git=$pkgver-$pkgrel`. AccessKit
    talks to AT-SPI through zbus (Rust), so there is no libdbus. A new
    Slint feature can add a library: read the binary again when Slint
    changes.
  - Arch: `pkgbase=sockowl-git`, `pkgname=(sockowl-git
    sockowl-desktop-git)`; `depends` moved into both package functions
    too, so the desktop package does not need `systemd` of its own.
    `makedepends` gains `fontconfig` (the headers are in it on Arch).
    `sockowl-git` gets the optdepend `sockowl-desktop-git`.
  - Debian: `build.sh` stops when the two crate versions differ. Both
    package trees are built before `dpkg-deb` runs. The desktop `.deb`
    has no maintainer scripts: dpkg triggers update the menu and the
    icon cache.
  - `dist/sockowl-desktop.desktop` (`desktop-file-validate` is clean)
    and `dist/sockowl-desktop.png` (256 x 256, made from `docs/logo.png`).
    The icon name and the application id are `sockowl-desktop`:
    `main.rs` calls `slint::set_xdg_app_id("sockowl-desktop")` before the
    window is shown, so Wayland and X11 desktops match the window to the
    `.desktop` file. `install-desktop.sh` also installs the two license
    files to `/usr/share/licenses/sockowl-desktop/`.
  - `packaging/check-headless.sh`: the crate versions are equal; the
    default members (`cargo tree -e normal,build`) use no GUI crate
    (Slint, winit, softbuffer, AccessKit, wayland, x11, xkbcommon,
    fontconfig, zbus); in `.SRCINFO` only `sockowl-desktop-git` depends
    on GUI libraries, and with `makepkg` installed `.SRCINFO` matches the
    PKGBUILD; for each `.deb` (or package tree) given, `sockowl` names no
    GUI library in `Depends`, has no `sockowl-desktop`, and its binaries
    neither link nor contain the name of a GUI library;
    `sockowl-desktop` depends on `sockowl (= $version)` and has no
    maintainer scripts. Tested by hand against broken copies of the
    trees and of `.SRCINFO`: each fault is reported.
  - CI: a new `packages` job (Ubuntu 22.04, as the release, eBPF
    included) runs `build.sh` (both builds), the check on both `.deb`
    files, and `apt-get install --dry-run` of `sockowl` alone and of both.
    The release build job installs `libfontconfig-dev`, adds the desktop
    build command and runs the same check. "Collect files" asserts 6
    files and each name (`sockowl` and `sockowl-desktop` `.deb` for
    amd64 and arm64, the two tarballs).
  - Screenshots: `sockowl-desktop/screenshots.sh` starts its own Xvfb
    (`-displayfd`, no TCP), unsets `WAYLAND_DISPLAY` and `XAUTHORITY`,
    runs `sockowl-demo --ask` and the window, and saves one PNG per tab
    with ImageMagick `import`. It changes tabs with the keyboard (Tab
    `TAB_PRESSES` times, default 3: the Chart check box, where Space
    turns the chart off, then About, then the tab bar; then Right and
    Return per tab). The `desktop` CI job runs it and uploads the
    artifact `desktop-screenshots`. The job installs the run-time
    libraries of the `.deb` (`libxkbcommon0`, `libxkbcommon-x11-0`,
    `libwayland-client0`, `libx11-6`, `libx11-xcb1`, `libxcb1`,
    `libxcursor1`, `libxi6`): the first CI run panicked without
    `libxkbcommon-x11`. The script stops at once when the window process
    exits, before the window appears or before any picture, and prints
    its exit status and the last 30 lines of its output (stdout and
    stderr go to a log file).
  - The walk check (review fix): whole pictures always differ, because
    the demo's rates change every second, so comparing them proves
    nothing. The script takes two pictures of Connections 2 s apart
    (`00-calibration.png`, `01-connections.png`); rows that differ there
    are noise. All Tab presses come before them, so the focus ring
    already sits on the tab bar. The tab bar band is the first run of
    rows (at most 32, the height of a Fluent tab, so no tab content) from
    the top that is quiet and changes at every step of the walk (01 to
    02, 02 to 03, ...); no row above it may be noise (else the chart is
    still on). Each tab picture must differ from every earlier one in
    that band, and from 02 on no quiet row above the band may change (the
    About popup covers the status bar). Any fault stops the script.
    `screenshots.sh --check DIR` runs only this check.
  - Second CI run (6f27472): Connections to Rules passed, then
    `03-graph.png` showed the tab bar of `02-rules.png`. The pictures
    were not uploaded (the upload step ran only on success). The same
    key walk in Slint's testing backend (Tab, Space, Tab, Tab, then Right
    and Return five times) reaches every tab, so the focus chain and the
    keys are right; the test `keyboard_walk_of_the_screenshot_script`
    keeps it so. Likely cause, not proven: the debug build under
    Xvfb drew the Graph tab later than the fixed 1 s wait. Fix: after
    the keys the script takes a picture every 0.5 s until a quiet row
    differs from the previous picture (15 s at most), then waits 0.5 s
    more; the check itself is unchanged. The upload step now runs also
    after a failure (`!cancelled()`) and includes the window's log
    (`app.log`, written on a failure).
  - Third CI run (8bad298): the walk was right (the uploaded pictures
    show Rules, Graph, ... selected, chart off), but the check was wrong.
    The calibration pictures were taken with the focus ring on the Chart
    check box; the ring moved away before 02, so the status row changed
    from 01 to 02 and was taken as the tab bar (rows 56 to 87), where
    Rules and Graph look the same. Fix: the band must change at every
    step, not only the first; the rows above it are compared from 02 on;
    the Tab presses come before the calibration (the moving ring also
    ended the wait for a new tab too early). On the CI pictures the
    check finds rows 104 to 135 (the tab bar) and passes. Broken copies
    of those pictures each fail: 03 equal to 02, 05 equal to 03, 06
    equal to 05, every picture equal to 01, every picture 01 with a
    popup, a popup drawn on 04 to 06.
  - Slint license, checked against `LICENSES/` of the `slint` 1.16.1
    crate (the same files are in `i-slint-core`): the crate is
    `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR
    LicenseRef-Slint-Software-3.0`. The royalty-free license 2.0 allows
    distribution as part of a desktop application. Its condition
    (section 2) is one of: (a) the `AboutSlint` widget in an About
    screen or dialog "accessible from the top level menu of the
    Application", or (b) the "Made with Slint" badge on a public web
    page, preferably the download page. It does not allow distributing
    Slint alone, use in embedded systems, or an application that
    exposes Slint's API; none applies. The license does not ask for its
    text in the package; the license notices in the source must stay.
  - Both conditions are met (owner's decision, 2026-12-29). The badge
    (b) alone meets the license, whatever the place of the About dialog:
    - (a) The window has a menu bar with Help > "About sockowl-desktop".
      It opens the same About popup as the status bar button, with
      `AboutSlint`. Like the button it calls `layout-changed`, so Allow
      waits again. The menu bar items have no accessible action and no
      Tab stop, so AT-SPI cannot open the menu and `TAB_PRESSES` of the
      screenshot script stays 3. Test
      `help_menu_opens_about_with_the_slint_credit`: no `AboutSlint`
      before; a click on Help, then Down and Return in the menu (in the
      testing backend a pointer click does not reach the menu's popup
      window), opens the popup with `AboutSlint` and Close.
    - (b) The README ("Prebuilt releases", next to the download links)
      shows the "Made with Slint" badge, linked to slint.dev. The image
      is loaded from the Slint repository
      (`logo/MadeWithSlint-logo-whitebg.png` on `master`, the file the
      license names), not copied into this repository.
- Not verified:
  - The screenshots: this machine has no Xvfb, so the script never ran
    against the window (the check ran on made-up pictures).
    `TAB_PRESSES=3` and Space on the Chart check box follow the focus
    chain of the Slint source, not a test. The first CI run shows
    whether it works; a wrong walk fails the job.
    No pictures are committed; the README has no desktop screenshots
    yet.
  - `makepkg` of the split package: it builds from the committed tree
    and needs `bpf-linker`, so it can run only after the commit. Checked
    here: `bash -n`, `makepkg --printsrcinfo` and the package contents
    through the Debian trees (both use `install-desktop.sh`).
  - `dpkg-deb`: not on this machine. `build.sh --no-build` built both
    package trees (without eBPF, `AYA_BUILD_SKIP=1`), and
    `check-headless.sh` passed on them.
  - The `.desktop` file and the icon on a real desktop (menu entry,
    task bar icon from the application id).
- Deferred:
  - Desktop screenshots in the README, from the CI artifact, after the
    owner looks at them.
  - The badge in the release notes of the releases page (`gh release
    create --generate-notes` writes them); the README badge covers (b).
  - A window icon (the window itself sets none; the desktop takes it
    from the `.desktop` file): with the tray icon in U6. Done in U6.

### U6 – Tray icon and single instance (S)

- Content: "Tray icon" with `ksni`; the single-instance lock.
- Tests: menu items change no state; a second launch raises the first
  window and exits; the window comes back when the tray host goes away.
- Out of scope: notifications from the tray.
- As built:
  - `ksni = "=0.4.0"` (Unlicense) with `default-features = false` and
    the features `blocking` and `zruntime`: no Tokio. It brings zbus 6
    (MIT), next to Slint's zbus 5. `Cargo.lock` holds zbus at 6.9.0:
    6.10 uses zruntime 0.3 and ksni 0.4.0 zruntime 0.2, so there would be
    two runtimes. ksni and zbus 6 need Rust 1.89, below the MSRV 1.90.
    RUSTSEC-2026-0724 does not apply to zbus 6.9.0 (fixed from 6.9.0).
    It is fixed in the 5 series too, from 5.19.1: `Cargo.lock` now has
    zbus 5.19.1 and zbus_macros 5.19.2 for Slint (MIT, Rust 1.87; Slint
    1.16.1 needs ^5), and the ignore entry in `deny.toml` is gone.
    `cargo deny check advisories bans sources` passes;
    `packaging/check-headless.sh` counts `ksni` as a GUI crate (`zbus.*`
    was one already).
  - Threading (the open question): `ksni::blocking` connects to the
    session bus in `spawn` and then runs the service on a thread of its
    own; `tray::start` calls `spawn` on one more thread, `tray`, so the
    window never waits for D-Bus. A click (menu, icon) only passes a
    `tray::Action` (Open, Questions, Quit, Online) to the window with
    `slint::invoke_from_event_loop`. `refresh` sends a `tray::Model`
    (question count, not connected) through a channel when it changed,
    also while the window is hidden; the `tray` thread takes the newest
    and calls `Handle::update`.
  - ksni 0.4 has no `watcher_offline`: `Tray::tray_unavailable` (the
    watcher went away) and `Tray::tray_available` (it came back). The
    service stays and registers the icon again. While the tray is
    unavailable, closing the window ends the program, and a hidden window
    shows at once.
  - One order for `Online` (review fix): the host callbacks (a `ksni`
    thread) and the start and end of the service (the `tray` thread) post
    under one lock (`tray::Online`). `Online(true)` comes after `spawn`
    returned, unless the host went away in the meantime; then `false`.
    When the `tray` thread ends for any reason (`spawn` failed, the
    service ended and `Handle::update` returns None, the window ended),
    `Online(false)` comes last, and later host callbacks post nothing.
  - Raises are spaced (review fix): a tray click or a second start less
    than 300 ms (`tray::RAISE_GAP`) after the last raise is dropped. A
    lost tray host always shows the window. A raise re-arms Allow only if
    the window was hidden or minimized; a shown window re-arms through
    its focus event. The Questions item re-arms only through a new tab or
    a new selection. So raises in a loop cannot keep Allow off.
  - No watcher or no session bus: `spawn` fails, one line on stderr
    ("no tray icon (...); closing the window quits"), and the window works
    as before (closing ends it).
  - Icon: pixmaps (ARGB32), 32 and 64 px, made from the window icon:
    normal; with an amber dot as attention icon, and status
    `NeedsAttention`, while a question is open; grey while not connected.
    Title and tooltip: "sockowl", "sockowl: N open questions", "sockowl:
    not connected to sockowld". The window icon is new too (the U5
    deferred item): `icon` of `MainWindow` is `dist/sockowl-desktop.png`,
    built into the binary.
  - Menu: "Open sockowl", "N open questions" (only with questions; opens
    the Questions tab at the first question), "Quit". A left click on the
    icon opens the window. Opening un-minimizes and shows the window,
    asks for the focus, refreshes it and re-arms Allow. The Questions
    item selects the first question; nothing in the tray answers.
  - With the tray on, a close request hides the window; the event loop
    runs with `run_event_loop_until_quit`. Quit ends it.
  - Single instance (`instance.rs`): the lock file
    `$XDG_RUNTIME_DIR/sockowl-desktop.lock` (mode 0600, opened with
    `O_NOFOLLOW`, `flock` through `File::try_lock`) and the socket
    `$XDG_RUNTIME_DIR/sockowl-desktop.sock` (mode 0600). The directory
    must belong to the user and must not be writable by the group or
    others. Both ends check that the peer is the same user
    (`SO_PEERCRED`). The message is `raise`, the answer `ok`, sent only
    when the window's event loop took the raise; anything else is
    dropped; the first instance waits at most 1 s for a message.
    A second start waits at most 3 s for the first one to listen, then
    exits ("already running; raised its window"). The lock goes with the
    process, also after a crash; a stale socket is replaced. Without a
    usable `$XDG_RUNTIME_DIR` or with a lock holder that does not answer:
    one line on stderr, and the window runs without the lock. `--check`
    takes no lock.
  - Not an abstract socket: abstract names are shared by all users of
    the network namespace, so another user could take the name first
    and block the window.
  - Tests: `tray::menu_items_change_no_state` (each menu item and the
    icon click only pass on Open, Questions or Quit, and the tray's state
    stays); `tray::availability_has_one_order`; `tray::raises_are_spaced`;
    `tray::counts_only`; `tray::icon_states`; `tray::pixmaps`;
    `instance::a_second_start_raises_the_first` (twice; no `ok` when the
    window did not take it; mode 0600; anything but `raise` reaches
    nothing);
    `instance::a_stale_socket_does_not_block`;
    `instance::a_lock_holder_that_does_not_answer`;
    `instance::the_directory_must_be_private` (also a symlinked lock
    file); in `main.rs` `tray_and_second_start_only_show_the_window` (the
    tray gets the count while hidden, once; Questions, Open and a lost
    tray host show the window, Allow waits; a raise right after a raise is
    dropped; Open and Questions of a shown window leave Allow armed;
    nothing is sent; the window icon decodes).
  - Checked by hand with a fake StatusNotifierWatcher (Python, in
    `dbus-run-session`): the icon registers; title "sockowl: 2 open
    questions", status `NeedsAttention` and two pixmaps read over D-Bus;
    the watcher goes away (`Online(false)`) and comes back (the icon
    registers again, `Online(true)`); the window's sender is dropped
    (`Online(false)` last, nothing after it). Without a watcher and without a
    session bus: the one stderr line, no action.
- Not verified:
  - A real tray host (KDE, XFCE, Cinnamon, GNOME with the extension),
    the menu through a real host (dbusmenu), and how the icons look.
  - Raising on a real desktop. On X11 winit asks for the focus. On
    Wayland winit 0.30 `focus_window` does nothing, and Slint destroys a
    hidden window and makes a new one on show; whether the compositor
    puts it in front is up to the compositor.
- Deferred:
  - Wayland activation: pass an XDG activation token (from the tray
    click, which ksni hands over; from `XDG_ACTIVATION_TOKEN` of a second
    start) to the window. winit 0.30 takes a token only when it creates a
    window, and Slint passes none. The second start would send the token
    with `raise`; still only a raise.
  - An option to turn the tray off, if users ask for one.
  - The count drawn on the icon itself; now it is in the title, the
    tooltip and the menu.

### U7 – `sockowl-client` (M)

- Content: see "Shared client logic"; before S38 and before U11.
- Tests: terminal UI tests pass unchanged; moved code keeps its tests.
- Out of scope: many hosts.
- As built:
  - A pure move: no behaviour change in either UI. The new crate
    `sockowl-client` is a workspace member and a default member, so
    `cargo test --locked` runs its tests and `packaging/check-headless.sh`
    (which checks the default members) checks that it uses no GUI crate.
    Its dependencies: `sockowl-proto`, `sockowl-common` without features
    (no aya), `serde_json`, `idna`; `rustix` for the tests only.
  - From `sockowl/src` (the packet code): `decode.rs`, `pfilter.rs`,
    `stream.rs`. New `sockowl-client/src/packet.rs` holds what
    `stream::follow` needs: `Captured` and `raw_packet` (from
    `capture.rs`) and `RawPacket` (from `proto.rs`). `sockowl` uses them
    through re-exports at the old paths (`capture::Captured`,
    `proto::RawPacket`, `crate::pfilter`, `crate::decode`,
    `crate::stream`), so no call site in `sockowl` changed. The daemon
    builds its packets with `raw_packet`, so it is in the client crate
    too. `decode` cleans DNS names with `sockowl_proto::rawstr::sanitize`
    directly (it was `crate::text::sanitize`, a re-export of the same
    function).
  - From `sockowl-desktop/src` (the view model over wire types):
    `asks.rs`, `conn.rs`, `conns.rs`, `diff.rs`, `graph.rs`, `logs.rs`,
    `rulemenu.rs`, `rules.rs`, `state.rs`, `usage.rs`, each with its
    `tests.rs`. The desktop keeps `instance.rs` and `tray.rs` (`ksni` is
    a GUI crate) and `main.rs`, which now imports the moved modules from
    `sockowl_client`. The desktop no longer depends on `idna` and
    `serde_json` directly.
  - Test helpers that `sockowl` tests use (`tcp_syn`, and the TCP
    `frame` of the stream tests, now `tcp_frame`) are in
    `sockowl-client/src/testdata.rs`, compiled for the crate's own tests
    and with the feature `test-util`. `sockowl` enables the feature only
    as a dev-dependency, so release builds do not have it.
    `Captured::from_event` is under the same condition (it was
    `cfg(test)`). Thin files `sockowl/src/decode.rs` and
    `sockowl/src/stream.rs` keep the old test paths
    (`crate::decode::tests::tcp_syn`) and the two stream tests that test
    the terminal UI's `client::stream_view`
    (`view_lines_split_text_and_name_holes`, `real_capture_when_present`).
    No assertion changed; in the moved tests only the `use` lines for
    the helpers changed.
  - Tests, by name before and after (`cargo test -- --list`):
    `sockowl --features fleet,demo` 292 before, 275 after;
    `sockowl-desktop` 107 before (97 lib, 10 `main.rs`), 20 after
    (10 lib: `instance` and `tray`; 10 `main.rs`); `sockowl-client` 104
    (17 from `sockowl`: 10 `decode`, 3 `pfilter`, 4 `stream`; 87 from
    the desktop). The moved names are exactly the names that left the
    two crates: 399 before and after.
  - Formatted with `cargo fmt -p sockowl-client`, so the code moved from
    `sockowl` now has the default rustfmt layout; the code that stays in
    `sockowl` was not formatted.
- Not shared yet (both UIs still have their own):
  - The terminal UI works on its internal types (`Snapshot`,
    `Collector`, `Rules`, `Prompt`), the desktop on wire types. The
    terminal UI's view model (`client.rs`, `app.rs`, `graph.rs`,
    `learn.rs`, `rulemenu.rs`) and its connection (`remote.rs`) stay in
    `sockowl`; moving them onto the wire-type view model is a behaviour
    change, and S38 rewrites `client.rs`, `app.rs` and the connection
    for many hosts. The two connections differ: `remote.rs` does not cap
    line length (it trusts the daemon), `conn.rs` caps lines at
    `MAX_REPLY_LINE` and sorts failures into kinds for the reconnect.
  - `Capture` (the packet ring, the display filter, the selection) and
    the `.pcap` writer stay in `sockowl/src/capture.rs`; U11 moves what
    the desktop needs.
- Known terminal UI bugs, not fixed here (a pure move; each fix changes
  behaviour and needs its own test):
  - `rule_menu` in `sockowl/src/client.rs` treats a connection as
    inbound when the kernel says so OR when the remote port is 32768 or
    more and the local port lower. So an outbound flow from a low local
    port to a high remote port (an NTP client on port 123) loses the port
    line of its rule menu. The desktop (`sockowl-client/src/rulemenu.rs`)
    uses the guess only without kernel state (see "U2").
  - `groups` in `sockowl/src/graph.rs` keys `Targets::outer` by label
    only: a name shaped like an address ("9.9.9.9" from DNS or SNI,
    which a program can choose) and that address share one node, and
    the node's block target depends on the flow order. The desktop keys
    by kind and label (see "U4b").
  - When the selected flow (or graph node) goes away, the terminal UI
    selects the row now at the same index, so a block key can act on a
    flow the user did not pick. The desktop keeps no selection then
    (see "U1b" and "U4b").
- Deferred:
  - Red rows for flows without a kernel verdict (the terminal UI's
    `Rules::denies` guess, see "U2"): a new view-model function, not a
    move.
  - A wire `RawPacket` to `Captured` conversion for the desktop: U11.

### U8 – Processes, Interfaces (M)

- Content: both tabs; `ToggleBlock` of exe and QUIC; `SetLimit`.
- Tests: limit steps match `next_limit`.
- Out of scope: many hosts.
- As built:
  - Two more tabs after Connections, in the terminal UI's order:
    Connections, Processes, Interfaces, Rules, Graph, Log, Usage,
    Questions. Both go through `changed current-index`, so a switch to or
    from them makes Allow wait again like any tab switch.
  - `sockowl-client/src/procs.rs` (no Slint): `App::proc_rows` and
    `App::iface_rows` on wire types. A process row is the flows of one
    (process, pid), with the same process label and reason without owner
    as the Connections table (`conns::row`, now `pub(crate)`); veth and
    bridge flows only with "Virtual interfaces"; the filter looks at
    process, pid, user and exe, case-insensitive; the sorts rate, total
    and name. Groups are built in a `BTreeMap` and sorted stably, so rows
    with equal keys keep one order (the terminal UI's `HashMap` order
    changes from run to run). Interfaces: name (`shown()`), kind
    (physical, bridge, veth/vlan, other), rates, total; an index without
    a name shows as "ifN"; the filter looks at the name only.
  - Options: the Processes and Interfaces tabs share the filter, the sort
    and "Virtual interfaces" with Connections, as the terminal UI's `/`,
    `s` and `v` are one setting for all tables. Each tab has its own
    filter field and column titles bound to the same values.
  - Identity: processes by (process, pid), interfaces by index, through
    the diff of `src/diff.rs` in a generic `procs::Table`. The selection
    never moves: a process or interface that goes leaves no selection and
    turns the buttons off.
  - Held list: while the pointer is over a list (`has-hover` of a
    `TouchArea` around it), a new snapshot changes no row of it, so no
    row moves under the pointer; rates wait too. The user's own change
    (filter, sort, check box) still applies. When the pointer leaves, the
    list catches up at once.
  - Cost: rows are built at most once per snapshot (or after new
    options), and only while their tab is open and the window shown; a
    tab catches up when it opens.
  - Cells put what the program cannot choose first: PID, User, Exe,
    Process (`comm`), Limit, Flows, ↑, ↓, Total (the terminal UI: Process
    first). Red: a deny rule names the exe and no address, port or
    protocol (`Rules::denies_exe`); yellow: the exe has a limit; the Limit
    cell is `BandwidthLimit::label` ("↓5 ↑1 MB/s"). Exe and the limit
    compare by the `shown()` form, as the flows carry it.
  - Requests, each a `PointerButton` off while no process with a known
    exe is selected; no key sends one:
    - "Block program" / "Unblock program": `ToggleBlock` `Exe`;
    - "Block QUIC" / "Unblock QUIC": `ToggleBlock` `Quic` (outbound UDP
      443 of the exe);
    - "Limit to 1 MB/s", "Limit to 5 MB/s", "Limit to 20 MB/s", "Limit
      off": `SetLimit` of the next step, both directions (`next_limit`:
      off, 1, 5, 20, off; an uneven limit or one that is not a step goes
      to off).
    The exe is the `shown()` form of the selected row. The button texts
    are fixed. At the click each
    request is checked against the newest snapshot's rules, as in U4b: a
    block state or a limit that changed since the window showed the row
    sends nothing, and the reply says so. None has the Allow delay: like
    the other block buttons (U1b, U4a, U4b), they take effect at once.
  - Which rule the daemon changes (review fix): the window has only the
    `shown()` form S of the exe. `sockowld` turns S back into the path R
    of a running process (`ProcMap::raw_exe`, only when R has characters
    that S shows as `?`) and then needs an exact match: `Rules::find_block`
    (`r.m == m`) for `ToggleBlock`, `l.exe == exe` in `Rules::set_limit`.
    Comparing by `shown()` was wrong: with a rule for `/usr/bin/cu<U+200B>rl`
    and a running `/usr/bin/cu?rl`, the window said Unblock and the daemon
    added a second rule; a limit under the real path made the next step a
    new limit and "Limit off" failed with "no limit for ...". Now
    (`procs::exact`, `procs::Found`):
    - no rule (or limit) whose exe shows as S: Block, and the first limit
      step; the daemon finds nothing either;
    - S has no `?`: the daemon looks for S itself, so a rule or limit whose
      exe is exactly S decides Unblock or the next step;
    - else (S has `?`, or the entry's bytes differ, for example invalid
      UTF-8): unknown. The button reads "program: unknown", "QUIC:
      unknown" or "Limit: unknown", is off, and a click sends nothing; the
      detail says why and points to the Rules tab (it removes a rule by
      id) or to `rules.toml` for the limit. The red row and the Limit cell
      still follow the `shown()` form, as in the terminal UI.
    The Graph tab's exe block (`graph::BlockState::of`, U4b) has the same
    fix: a new state `Unknown`, Block off, "Block: unknown for ...".
  - The detail pane names what each button acts on: "Block program acts
    on: /usr/bin/curl", "Block QUIC acts on: outbound udp port 443 of
    /usr/bin/curl", "limit now none; the limit button sets ↓1 ↑1 MB/s";
    with an unknown exe "nothing to block or limit".
  - Interfaces: no request. The selected interface shows its detail and
    its history as bars (`Path`, numbers only, the newest 120 samples,
    scaled to the peak), as the terminal UI's sparkline.
  - Screenshots: `screenshots.sh` walks 8 tabs (`01-connections.png` to
    `08-questions.png`); the check is unchanged and counts from the tab
    list. `TAB_PRESSES` stays 3: the new tabs put no focus stop before
    the tab bar (`keyboard_walk_of_the_screenshot_script` now walks 7
    steps).
  - Tests: `sockowl-client` `procs::tests` (7): grouping, filter, sort,
    virtual flows, no owner; cells and detail through `display()`, exe
    first; each request with the `shown()` exe and the unknown exe;
    Block/Unblock and red rows by the rules, exe with a zero-width
    character; the limit steps against the terminal UI's values, a full
    cycle through the rules, uneven limits, the click-time refusal; the
    held table and the selection; interfaces, the history path and its
    cut; `exe_states_the_window_cannot_tell_send_nothing` (a rule or
    limit for the real path or a literal `?` path, invalid bytes, a clean
    path); in `graph::tests` `exe_block_state_uses_the_daemons_exact_match`.
    In `sockowl` `client::limit_steps_match_the_desktop` compares
    `next_limit` with `sockowl_client::procs::next_limit` directly, and
    `client::exe_state_matches_the_daemon` cross-checks the window's state
    against this daemon's `Rules`: for every set of up to two of
    `/usr/bin/curl`, `/usr/bin/cu<U+200B>rl`, `/usr/bin/cu?rl` and
    `/usr/bin/cu<U+202E>rl` with exe blocks, QUIC blocks and limits (1 and
    20 MB/s), and each of them as the running path, Block means
    `find_block` finds nothing for the path the daemon uses, Unblock means
    it finds the rule, and the limit step is the one `set_limit` makes
    (also off). With the old `shown()` comparison this test fails. In
    `main.rs` `processes_and_interfaces_tabs`: no rows while the tab is
    closed, catch-up when it opens, a row click sends nothing, the held
    list keeps every row while hovered and catches up after, a pointer
    click on each button sends its request, the limit button names the
    next step, a changed limit sends nothing, Space, Enter and every
    accessibility action send nothing, a process that goes leaves no
    selection, the Interfaces tab rows and history.
  - Counts (`cargo test --locked`): `sockowl-client` 113 (104 before
    U8); `sockowl` lib 269 (267 before); `sockowl-desktop` 21 (10 lib, 11
    `main.rs`; 20 before).
- Not verified:
  - How the tabs and the history bars look on a real screen (the testing
    backend does not render) and the screenshot walk over 8 tabs (no Xvfb
    on this machine; the CI job runs it).
  - The requests against a real `sockowld`: the tests check the request
    each click hands to the writer (a client without a daemon answers
    "not sent"), not the daemon's reply.
- Deferred:
  - Owner question, a daemon change (proposal): let a request name the
    exe so that the daemon's match is certain, for example one of
    - the snapshot carries an exe id (or the raw bytes) per flow, and
      `ToggleBlock`/`SetLimit` name that id: the window would know the
      exact path and could also lift a rule for `/usr/bin/cu<U+200B>rl`;
    - or the daemon matches a target whose exe holds `?` by `shown()`
      form, as `same_exe` does for flows, and refuses when two entries
      show the same.
    Either needs a protocol or matching change; until then the window
    leaves these cases to the Rules tab and `rules.toml`. The open owner
    question of U2 (match the exe by raw bytes or an exe id) is the same.
    The terminal UI's `b`, `Q` and `L` send the same requests; it shows
    no toggle state, but its limit step reads `limit_of` (`same_exe`), so
    `L` has the same gap. Closed in U13 (the first way, with the raw
    bytes): see "U13".
  - Capture from a process or interface (the terminal UI's Enter): U11.
  - The rule menu of a process (the terminal UI's `a` in Processes).
  - Keyboard selection of rows.

### U9 – Hosts (S)

- Content: `BlockHost`, `RemoveHost`, `ReloadBlocklists` (the row in
  "U9-U12 – The rest").
- Tests: a pattern from untrusted text carries the `shown()` form, not
  the `display()` form or raw bytes.
- Out of scope: editing block list files.
- As built:
  - A Hosts tab after Graph, in the terminal UI's order: Connections,
    Processes, Interfaces, Rules, Graph, Hosts, Log, Usage, Questions. It
    goes through `changed current-index` like every tab.
  - `sockowl-client/src/hosts.rs` (no Slint): `hosts::rows` on the wire
    `Rules`, the host blocks and then the lists, as `host_row_ids` and
    `draw_hosts` of the terminal UI: the first 4 addresses and "+N more"
    or "none seen yet"; a list shows "N names, M lines skipped" or "not
    read: why". Red rows, yellow for a list that was not read.
  - Cells put what the daemon makes first: Kind, Addrs, Hits, then the
    pattern or path, the addresses and the comment (the terminal UI: Host
    first). Every text cell and the detail go through `display()`.
  - Identity: (kind, id, pattern or path bytes, copy), where copy counts
    earlier entries with the same three; so two entries that share an id
    (even exact duplicates) are two rows, and a click on the second never
    selects the first (review fix). The diff and the held list are the generic `procs::Table` of
    U8: the selection never moves, an entry that goes leaves no
    selection, and while the pointer is over the list a snapshot changes
    no row. Rows are built only while the tab is open and the window
    shown.
  - Requests, each a `PointerButton`; no key sends one:
    - "Block host": `BlockHost` of the text typed in the field above the
      list (the terminal UI's `a`), comment empty as there. The pattern
      is the `shown()` form of the text (it may be pasted from anywhere),
      never its `display()` form or its raw bytes
      (`hosts::block_request`).
    - "Remove": `RemoveHost` of the selected row (`d`).
    - "Reload block lists": `ReloadBlocklists` (`r`); always on, as in the
      terminal UI (sockowld answers when there are no lists).
    `SaveRules` (`s`) stays in the Rules tab (U2).
  - Which entry the daemon changes: the window mirrors sockowld and
    offers a button only when sockowld does what it says:
    - Block: `rules::host_pattern` normalizes the pattern (trim, final dot
      off, ASCII lower case) and refuses anything but `[a-z0-9_-]` labels,
      optionally `*.` in front; `Rules::add_host` then refuses a pattern
      that equals a stored one byte for byte, then a full table (256).
      `hosts::block_state` does the same on the `shown()` form, so a
      pasted name with a zero-width space (`ads.exa?mple.com`) is refused
      in the window too. Block is off then and the line under the field
      says why; else it says what Block acts on ("ads.example.net and
      every name below it" for `*.`).
    - Remove: `remove_host` in `sockowl/src/monitor/ruleset.rs` finds the
      id among the lists first, then the hosts, the first of each. A row
      that another entry shadows (only a hand-edited or broken rules file
      can give two entries one id) shows "Remove: unknown", off, and the
      detail says why.
    - At the click both are checked against the newest snapshot: Block
      runs `block_state` again; Remove needs the entry that `RemoveHost`
      reaches in the newest snapshot to be the shown row: the row with
      the same identity in the newest snapshot must not be shadowed, and
      the shown row must not have been either. The request carries only the id and a new
      profile reuses ids, so a changed entry sends nothing and the reply
      says so.
  - Tests: `sockowl-client` `hosts::tests` (7): rows and cells against the
    terminal UI's; `display()` in cells and detail;
    `a_pattern_carries_the_shown_form` (a text with a zero-width space,
    combining marks and more than `MAX_DISPLAY_CHARS` characters: the
    pattern equals `shown()`, differs from `display()` and the raw bytes,
    and Block is off); `block_state` against `add_host` (normal form,
    already blocked, bad patterns, the limit); Remove with gone, changed
    and shared ids; the table's selection and held list;
    `rows_with_one_id_keep_their_own_selection` (two and three entries
    with one id: the second stays selected, its Remove is unknown and
    sends nothing). In `sockowl`
    `monitor::tests::host_state_matches_the_daemon` cross-checks against a
    real `Monitor`: for 4 sets of hosts and lists (with shared ids) and 12
    typed texts, Block means `m.request(BlockHost)` (with the daemon's own
    `kept` of the wire pattern) adds exactly the named pattern, refused
    means it adds nothing; for every row, "Remove" means
    `m.request(RemoveHost(id))` removes exactly that row, "unknown" means
    it removes another one. With the shadowing check taken out the test
    fails. In `main.rs` `hosts_tab`: no rows while the tab is closed,
    buttons off without a selection or text, a row click sends nothing,
    Remove sends the id, the held list keeps its rows and a Remove of an
    entry gone in the newest snapshot sends nothing, the selection goes
    with its row, Block off for an existing pattern and a pasted
    zero-width space, Block sends the typed text, Reload; two host blocks
    with one id: a click on the second selects it, Remove reads "Remove:
    unknown", is off and sends nothing.
  - Screenshots: `screenshots.sh` walks 9 tabs (`01-connections.png` to
    `09-questions.png`, `06-hosts.png`); the check is unchanged.
    `keyboard_walk_of_the_screenshot_script` walks 8 steps.
  - Counts (`cargo test --locked`): `sockowl-client` 120 (113 before);
    `sockowl` lib 270 (269), with `--features fleet,demo` 279 (278);
    `sockowl-desktop` 22 (10 lib, 12 `main.rs`; 21 before).
- Not verified:
  - How the tab looks on a real screen and the screenshot walk over 9
    tabs (no Xvfb on this machine; the CI job runs it). `sockowl-demo`
    has host blocks and a list (`sockowl/src/demo.rs`), so
    `06-hosts.png` should show rows.
  - The requests against a real `sockowld`: the tests hand each request
    to a client without a daemon; the daemon side is the `Monitor` test.
  - The race between the click-time check and the daemon: `RemoveHost`
    carries no hash, so a profile switch after the check can still make
    the id name another entry.
- Deferred:
  - A hash (or the pattern) in `RemoveHost`, as `RemoveRule` has: a
    protocol change.
  - The terminal UI's empty-tab help text (what `a`, `H`, `r`, `s` do).
  - Keyboard selection of rows; Enter in the field does not send Block.

### U10 – Devices (S)

- Content: the Devices tab; `ScanDevices`, `WakeDevice`, `CheckPorts`
  (the row in "U9-U12 – The rest").
- Tests: requests carry the MAC of the selected row.
- Out of scope: many hosts.
- As built:
  - A Devices tab after Usage, in the terminal UI's order: Connections,
    Processes, Interfaces, Rules, Graph, Hosts, Log, Usage, Devices,
    Questions (Questions stays last: its title grows with the count). It
    goes through `changed current-index` like every tab.
  - `sockowl-client/src/devices.rs` (no Slint): `devices::rows` on the
    wire `Device` list, in the daemon's order (by interface and address),
    as `device_rows` and `draw_devices` of the terminal UI: the filter
    looks at the same fields (address, MAC text, maker, name, interface,
    IPv6 addresses, open ports), case-insensitive; the address cell is
    the first IPv6 address of a device without IPv4; "Open ports" is
    empty before a check, "none" after one that found none; rows not
    seen for 15 min (`ONLINE_SECS`) are gray. The tab has its own filter
    field, as Log and Usage.
  - Cells: IP, MAC, Role, Iface, Seen, First seen, Open ports, Maker,
    Name. The terminal UI writes "(router)" and "(this host)" after the
    name; a device chooses its own name (mDNS, reverse DNS), so a device
    named "printer (router)" would look like the gateway. Here the role
    is its own column from the daemon's flags, never part of the name,
    and the name comes last. Every text cell and the detail go through
    `display()`.
  - Identity: (MAC, IPv4 address, interface bytes, copy), where copy
    counts earlier rows with the same three. The daemon keeps one device
    per MAC, so a snapshot has no two rows with one MAC; when one does
    (a broken or forged snapshot), each is its own row and a click on the
    second never selects the first, also after the first goes. A new
    address or interface is a new row: the selection does not follow it,
    as the target of Wake and Check ports changed. The diff and the held
    list are the generic `procs::Table` of U8. Rows are built only while
    the tab is open and the window shown.
  - The detail pane: MAC, IPv4 address and the other addresses of the
    MAC, interface, role, IPv6 addresses, maker, name ("the device
    chooses it"), first and last seen (UTC), the last port check, and
    what each button acts on: "Wake acts on: a Wake-on-LAN packet for
    02:00:00:00:00:02 to the broadcast address of eth0", "Check ports
    acts on: 26 TCP ports of 192.0.2.2".
  - Requests, each a `PointerButton`; no key and no accessibility action
    sends one:
    - "Scan now": `ScanDevices` (`r`); always on, as in the terminal UI.
      sockowld allows one a minute and answers why when it refuses.
    - "Wake 02:00:00:00:00:02": `WakeDevice` with the MAC of the selected
      row (`w`). Wake sends a packet onto the LAN, so the button names
      the MAC it is for; it is off without a selection, and the selection
      never moves to another device.
    - "Check ports": `CheckPorts` with the MAC of the selected row (`o`);
      off for a device without an IPv4 address (sockowld refuses it).
  - Which device the daemon reaches: sockowld finds the device by the MAC
    alone and wakes through the LAN of its interface, or checks its
    IPv4 address (`wake_target` and `port_target` in
    `sockowl/src/devices.rs`, split out of `wake` and `check_ports`
    without a change in behaviour, so that a test can call them). At the
    click, `Row::wake` and `Row::check_ports` check the newest snapshot:
    exactly one device with the MAC, with the address and the interface
    (byte for byte) the row showed. A device that is gone, listed twice,
    or moved since the row was shown sends nothing, and the reply says
    why. A new name or a new time is no new target. Rows that share a MAC
    show "Wake: unknown", both buttons off, and the detail says why.
  - Tests: `sockowl-client` `devices::tests` (8): cells against the
    terminal UI's (router, gray old row, IPv6-only, this host and router);
    the filter on each field; `display()` of name, interface and maker in
    cells and detail; `requests_carry_the_mac_of_the_selected_row` (each
    row, also through a filter); a device without IPv4 (Wake yes, Check
    ports no); the click against a newest snapshot where the device is
    gone, moved address, moved interface, other interface bytes, listed
    twice, and only renamed (sent); rows with one MAC (own selection,
    nothing sent, the selection stays when the twin goes and never jumps
    to it, exact duplicates); the held table. In `sockowl`
    `devices::tests::device_state_matches_the_daemon` builds the daemon's
    `State` (two LANs, an IPv6-only device, a device on an interface that
    is not up, a name with U+202E), makes the wire snapshot as `take` and
    the protocol do, and checks for every window row: the request carries
    the row's MAC, `wake_target` uses the LAN of the interface the window
    names, `port_target` refuses exactly where the window does and
    otherwise checks the row's address, the gray rows match the daemon's
    online test; `CHECK_PORTS`, `ONLINE_SECS`, `ago` and `mac_text` equal
    the daemon's; after two devices move, the old rows send nothing and
    the new rows reach the daemon's devices. With the interface check
    taken out of `Row::check` the test fails. In `main.rs` `devices_tab`:
    no rows while the tab is closed, the role column and a sanitized
    name, buttons off without a selection, a row click sends nothing,
    Wake and Check ports send the selected MAC, Space, Enter and every
    accessibility action send nothing, Check ports off without IPv4, the
    held list keeps its rows and a Wake of a device that moved in the
    newest snapshot sends nothing, the selection goes with its row, the
    tab's own filter keeps the selection, Scan now, two rows with one MAC
    ("Wake: unknown", nothing sent).
  - Screenshots: `screenshots.sh` walks 10 tabs (`01-connections.png` to
    `10-questions.png`, `09-devices.png`); the check is unchanged.
    `keyboard_walk_of_the_screenshot_script` walks 9 steps.
  - Counts (`cargo test --locked`): `sockowl-client` 128 (120 before);
    `sockowl` lib 273 (272), with `--features fleet,demo` 282 (281);
    `sockowl-desktop` 23 (10 lib, 13 `main.rs`; 22 before).
- Not verified:
  - How the tab looks on a real screen and the screenshot walk over 10
    tabs (no Xvfb on this machine; the CI job runs it). `sockowl-demo`
    has devices (`sockowl/src/demo.rs`), so `09-devices.png` should show
    rows.
  - The requests against a real `sockowld`, and no Wake-on-LAN packet
    was sent: the tests hand each request to a client without a daemon;
    the daemon side is the `State` test, which never calls `wake` or
    `check_ports` (they send packets and open TCP connections).
  - Which interfaces are up is not in the snapshot: Wake of a device on
    an interface that is down is sent, and sockowld answers "eth9 is not
    up". The same for a port check that already runs.
  - The race between the click-time check and the daemon: the request
    carries only the MAC, so a device that moves after the check is
    woken through its new interface, or checked at its new address.
- Deferred:
  - The terminal UI's port names in the result ("80 http") come as the
    daemon's reply; the detail pane shows numbers only.
  - A confirmation step before Wake: the button names the MAC and needs
    a pointer click on a selected row; say if a second step is wanted.
  - Keyboard selection of rows.

### U11 – Capture (L)

- Content: the Capture tab on `sockowl-client`; `StartCapture`,
  `StopCapture`, the display filter, the TCP stream, the `.pcap` save
  (the row in "U9-U12 – The rest"). One pull request.
- Tests: the packet ring is bounded; decoded text is sanitized.
- Out of scope: capture on other hosts.
- As built:
  - A Capture tab after Interfaces, in the terminal UI's order:
    Connections, Processes, Interfaces, Capture, Rules, Graph, Hosts, Log,
    Usage, Devices, Questions. It goes through `changed current-index`
    like every tab. The tab indexes after it moved by one.
  - Moved from `sockowl/src/capture.rs` to `sockowl-client/src/packet.rs`
    (no behaviour change in the terminal UI): `write_pcap`, and the file
    rule of `save` as `create_pcap` (a new file `sockowl-<unix
    time>.pcap`, `create_new`, `O_NOFOLLOW`, mode 0600, `-1` to `-99`
    when the name is taken). `capture::save` of the terminal UI uses
    both and still hands the file to the sudo user. New:
    `Captured::from_wire`, the conversion of a wire `RawPacket` that U7
    deferred; it cuts the data to `MAX_FRAME` (`CAPTURE_LEN` + 14 bytes).
    The reader cuts each packet to `MAX_FRAME` before it goes into the
    ring (`State::apply`, review fix), so a broken or forged daemon
    cannot make the window keep more per packet; `orig_len` stays.
    `sockowl-client` now depends on `libc` (for `O_NOFOLLOW`;
    already in the lock file).
  - `sockowl-client/src/capture.rs` (no Slint): `PacketRow` is a
    `logs::Line` over the reader's packet ring (`State::packets`, at
    most `state::PACKETS` = 20 000, as `capture::MAX_PACKETS`). So the
    table is the Log tab's `logs::Table`: newest first, a row is built
    (decoded) once per packet, the identity is the packet's number in
    the ring, and the selection never moves to another packet. While the
    pointer is over the list or a packet is selected, no row moves; new
    packets wait, and "N new packets, click to show" puts them on top. A
    selected packet that leaves the ring leaves no selection. `Line` has
    a new associated type `Filter` (the logs keep their lower-case text;
    the capture has a compiled `pfilter::Filter`).
  - A new capture: `State` empties the packet ring when a snapshot
    carries another capture id. sockowld empties its own queue when a
    capture starts and sends that snapshot before any packet of the new
    capture, so packets of the old capture never show under the new one.
    `monitor::tests::a_started_capture_sends_no_old_packets` pins the
    daemon's part (the reply to a start carries no packet, the old queue
    and kernel ring are gone, the next step sends only new packets). That
    `serve` sends the snapshot after each batch of requests, before the
    next step, is not tested: if that order changes, the first packets
    of a capture are dropped (lost, never mixed).
    The terminal UI pushes such packets into the old capture, which it
    then drops; the result is the same.
  - Cells: No. (counted from the capture's first packet), Time (UTC,
    milliseconds), direction (↑ magenta, ↓ green), Iface, Source,
    Destination, Proto, Len, Info. The detail: the decoded headers as the
    terminal UI's pane, and the hex dump in a monospace font, both
    scrollable. Every text from a packet goes through `display()`, line
    by line; the hex dump shows printable ASCII only.
  - The header above the list: the target, capturing or stopped, kept,
    received, the kernel's ring drops, and the packets the window
    dropped. Without a capture it says how to start one.
  - Display filter: the terminal UI's syntax (`pfilter`). It applies on
    each edit when it parses; a text that does not parse leaves the last
    filter in use and the line under the field says why.
  - Follow TCP stream: a button for a selected TCP packet. The stream is
    built from every packet in the ring (also the hidden ones), as the
    terminal UI's `S`, and shows in place of the detail: client lines
    red, server lines blue, notes for missing bytes and TLS. At most
    `STREAM_CHARS` (64 Ki) characters and `STREAM_LINES` (2 000) lines;
    a note says when it was cut. Tabs become spaces. A line longer than
    `MAX_DISPLAY_CHARS` (1 024) goes on in more rows (review fix), so
    `display()` never cuts out the middle of a line. A new capture
    closes the stream.
  - Save .pcap: the packets of the ring that the filter shows (also the
    ones that wait), as the terminal UI's `s`. The file rule: a new file
    in the home directory (`$HOME`, must be an absolute directory), by
    `create_pcap`: it never overwrites a file and never follows a
    symlink in its place, mode 0600. The reply names the full path. No
    file dialog: Slint has none, and a portal dialog would need a new
    dependency. The window writes as its own user, so no `fchown`. Known
    limit: another user who can write to `$HOME` can take the 100 names
    of the current second, and Save fails with "no free file name"; the
    content and other files stay safe. `$HOME` is normally private.
  - Clear: empties the window's packets (the terminal UI's `c`); the
    daemon keeps capturing.
  - Requests, each a `PointerButton`; no key and no accessibility action
    sends one:
    - "Capture packets" in Connections, Processes and Interfaces:
      `StartCapture` of the selected row (the terminal UI's Enter). At
      the click, against the newest snapshot (`capture::conn_target`,
      `process_target`, `iface_target`):
      - connection: the flow key must still be there. The label names
        the address, never the hostname (DNS or SNI chooses that);
      - process: sockowld captures every flow whose owner has the pid,
        and new ones as they come (`process_flows`). A pid can be reused,
        so the newest snapshot must have flows of the pid, and each one
        whose details are known must have the row's exe (`shown()` form,
        from `/proc/<pid>/exe`); else nothing is sent. Review fix: the
        first version compared the process label, but the kernel records
        the name of the thread that opened a socket, so one program has
        flows with many labels ("firefox", "DNS Resolver #3") and every
        normal multi-threaded program was refused. Flows without details
        yet are skipped; a row without an exe is sent only while no flow
        of the pid has one. A row without an owner says "owner unknown",
        as the terminal UI;
      - interface: the index must still be there with the same name.
    - "Stop capture": `StopCapture` (the terminal UI's `x`), only while
      the newest snapshot's capture is the one the tab showed (same id)
      and still runs. A capture that another client started since is not
      stopped by this click.
    The window does not switch to the Capture tab after a start (a
    switch would put other buttons under the pointer); the reply says
    "capture started: see the Capture tab" (sockowld answers a start
    and a stop with an empty text; `asks::reply_text`).
  - Cost: rows are built only while the tab is open and the window
    shown; the tab catches up when it opens. A new filter decodes the
    ring again (at most 20 000 packets). Save and Follow copy the ring
    under the lock (at most 20 000 x `MAX_FRAME` bytes), then decode it
    and write the file on the UI thread without the lock (review fix),
    so the reader goes on and sockowld does not drop the window as too
    slow.
  - Screenshots: `screenshots.sh` walks 11 tabs (`01-connections.png` to
    `11-questions.png`, `04-capture.png`). `sockowl-demo` has a capture
    of firefox with packets. `keyboard_walk_of_the_screenshot_script`
    walks 10 steps.
  - Tests: `sockowl-client` `capture::tests` (10): rows, cells and the
    display filter against the terminal UI's; `decoded_text_is_sanitized`
    (a DNS name with an escape sequence, U+202E and U+200B in cells,
    detail and hex dump, and an interface name with U+202E);
    `packet_ring_and_frames_are_bounded` (the ring keeps 20 000 and
    counts the rest, a 70 000-byte wire frame is cut to `MAX_FRAME`, the
    No. column after drops); the selection stays on its packet, waits,
    and goes with it; Stop only for the shown capture; the start targets
    against a newer snapshot (pid reused by another exe, another exe
    with the same label, pid gone, no owner, interface renamed or gone,
    connection closed); `a_process_with_thread_labels_can_be_captured`
    (one program with three thread labels and a flow without details:
    every row starts; a row without an exe; a reused pid); the stream:
    sides, escapes and tabs, a non-TCP packet, the cut by lines and
    characters, one long line in two rows with nothing hidden; Save writes only what the filter shows to a new 0600 file,
    never twice to one name, and never follows a planted symlink. In
    `state::tests` `a_new_capture_drops_the_old_packets` and
    `the_ring_stores_frames_cut_to_max_frame` (what the ring stores, not
    only the decoded copy). In `sockowl`
    `monitor::tests::capture_target_matches_the_daemon` cross-checks
    against a real `Monitor`: for every process, interface and
    connection row of the wire snapshot (a program with two thread
    labels gives two rows), the request the window sends makes the
    daemon capture exactly the flows the window names (`flows_of` equals
    `process_flows`), the interface, or the one flow; and a pid that now
    owns a flow of another exe sends nothing, while the daemon's
    `process_flows` would include that flow. With the exe check taken
    out of `process_target` the test fails; with the old label check it
    fails too (the thread row is refused).
    `monitor::tests::a_started_capture_sends_no_old_packets`: see "A new
    capture" above. In
    `main.rs` `capture_tab`: no rows while the tab is closed, newest
    first, a row click sends nothing, the detail and hex dump, the held
    list and "1 new packets, click to show", the selection stays on its
    packet, the stream opens and closes, the filter and a bad filter,
    keys and accessibility actions send nothing, Stop sends
    `StopCapture` and nothing for another client's capture, Clear, each
    "Capture packets" sends its target, also with a flow of a thread
    with another name, and nothing for a pid with another exe, the reply
    after a start.
  - Counts (`cargo test --locked`): `sockowl-client` 140 (128 before);
    `sockowl` lib 275 (273), with `--features fleet,demo` 284 (282);
    `sockowl-desktop` 24 (10 lib, 14 `main.rs`; 23 before).
- Not verified:
  - How the tab looks on a real screen, the scroll views of the detail
    and the stream, and the screenshot walk over 11 tabs (no Xvfb on
    this machine; the CI job runs it).
  - The requests against a real `sockowld` and a real capture: the tests
    hand each request to a client without a daemon; the daemon side is
    the `Monitor` test with the fake kernel.
  - The Save button in the window (the test would write into the real
    home directory); `capture::save` is tested on a temp directory.
  - The time Save, Follow and a new filter take with 20 000 packets.
- Known gaps (security review, need a local protocol change, so not in
  this step):
  - `StopCapture` carries no capture id, and sockowld stops whatever
    runs. The window's check (same id, still running) uses its newest
    snapshot: a capture that another client started within about one
    snapshot interval before the click is stopped. The other way round,
    "Capture packets" ends a running capture of another client without
    a warning (`start_capture` ends the old one first; the terminal UI
    does the same). Fix: `StopCapture { id }`, and sockowld refuses an
    id that does not run; optionally `StartCapture` refuses while
    another client's capture runs.
  - A process capture names only the pid, and sockowld follows the pid
    for the whole capture. A pid that is reused after the click (also
    after the check) is captured with its new program. The window
    compares the `shown()` form of the exe, so two exe paths that show
    the same pass. Fix: `Target::Process` carries an exe id (or the raw
    exe bytes, or the start time), and sockowld drops flows whose owner
    no longer matches. This is the open owner question of U2 and U8
    (match the exe by raw bytes or an exe id).
  Both are one local-protocol step (a new `VERSION`, touches
  `sockowl-desktop` and the terminal UI): proposed together with the
  exe-id change of that owner question, after U12 and before the phase 2
  desktop plan. Closed in U13 (owner approved 2026-12-29): see "U13".
- Deferred:
  - Owner question: the save directory. `$HOME` now; the XDG download
    directory (`xdg-user-dir DOWNLOAD`) or a file dialog through the
    desktop portal are options.
  - Keyboard selection of packets and the terminal UI's Home/End/follow
    keys; the list here is newest first and holds while a packet is
    selected.
  - Capture from the Graph tab (the terminal UI has none either).

### U12 – Profiles, learning (M)

- Content: the profile picker (`profiles_dir` of the snapshot),
  `LoadProfile`; suggestions from the connection log, `AddRules` with
  source `Learn` at the end (`Bottom`) (the row in "U9-U12 – The rest").
- Tests: the suggestions equal the terminal UI's for the same log.
- Out of scope: editing profile files.
- As built:
  - No new tab. The Rules tab gets two buttons after "Save rules":
    "Profile: home…" (the active profile of the newest snapshot,
    `display()` form) opens the profile picker, "Suggest rules…" opens the
    suggestions (the terminal UI's `P` and `G`). Each is a popup as the
    rule menu, closed only by its buttons. Both are made when they open,
    from the newest snapshot; nothing is listed or read while they are
    closed.
  - `sockowl-client/src/profiles.rs` (no Slint): `list` gives "default"
    and then the sorted names of the `<name>.toml` entries with a valid
    name, as `list_profiles` of the terminal UI. Only directory entries
    are read, never a file, so a symbolic link among them is listed by
    name and never followed. The directory is the snapshot's
    `profiles_dir` (`/etc/sockowl/profiles` when empty); it must be an
    absolute path whose last component is not a symbolic link, else only
    "default" shows and the dialog says why (the terminal UI follows the
    link). Links in the components above it are followed, as the daemon
    follows them when it loads a profile (review fix: the claim was
    narrowed to the last component, which is what the code checks). At most 4096
    entries are looked at and 256 names listed (`MAX_ENTRIES`,
    `MAX_NAMES`); the dialog says when not all are listed.
    `check_name` is the daemon's `check_profile_name`, with its text.
  - `sockowl-client/src/learn.rs` (no Slint): `suggest` is now the one
    grouping of both UIs. The terminal UI's `learn::suggest` turns its log
    lines into `Conn`s (`learn::conn`) and calls it with its own rule
    match (`Rules::first_match`); its `Suggestion`, `read_log` and the
    terminal UI's behaviour did not change, and its test passes
    unchanged. `resolvers` moved too (re-exported at the old path). The
    window matches with `Matcher` on the wire `Rules`: the kernel's
    `rule_matches` from `sockowl-common`, the exe id per path from
    `exe_ids`, IPv4-mapped addresses as IPv4, and a path that shows `?`
    by the first rule path that shows the same (`same_exe`), as
    `first_match`.
  - The log: `read_log` reads the file the terminal UI reads by default
    (`/var/log/sockowl/connections.log` and its `.1`), into a struct with
    the fields and types of `connlog::Entry`, so the same lines parse
    (`sockowl-client` now depends on `serde` with `derive`, already in the
    lock file). Each file is opened with `O_NOFOLLOW` and read up to
    16 MiB (`MAX_LOG_BYTES`; sockowld moves the log at 10 MiB). When the
    file cannot be read (no group `sockowl`, or the socket comes over
    SSH), the new connections among the events sockowld sent (the ring of
    5000) are used, with their `shown()` text, as the terminal UI's
    fallback; the dialog names the source. `/etc/resolv.conf` is read
    (up to 64 KiB of a regular file) when the dialog opens; a symbolic
    link there is followed, as the terminal UI and the daemon's lockout
    guard read it (review fix: with `O_NOFOLLOW` a linked resolv.conf, the
    default with systemd-resolved, NetworkManager or resolvconf, gave no
    nameservers, and DNS to them became "allow out udp port 53" rules for
    any address). The read runs on the UI thread
    at the click, as in the terminal UI.
  - The profile picker: the active profile is selected, as in the
    terminal UI. "Load profile home" names exactly what it loads
    ("Load profile default (the rules file sockowld started with)" for
    default); the dialog says what a load replaces. For the active
    profile the button reads "Load profile work again: unsaved rule
    changes are lost", as a reload drops rules not saved since (learned
    rules too).
  - The suggestions: one row per suggestion, "[x] allow out tcp port 443
    to any address: exe /usr/bin/curl   2 dest: example.com, 1.1.1.1",
    all picked at the start. The scope comes before the path, so a cut
    row still shows it, and a rule without a limit says "any": "allow out
    udp any port to any address: exe ...", "allow in tcp any port from
    any address: exe ..." (review fix; the terminal UI's text, "out exe
    /usr/bin/curl tcp port 443", put the port after the path, and a long
    path cut it off). A click on the `[x]` box picks or unpicks a row
    (Space in the terminal UI); a click elsewhere on the row only selects
    it and shows it in full with its comment under the list, so reading
    a row does not change the pick. "All / none" is `a`. "Add 2 allow rules at the end" names the count. Every text goes
    through `display()`; the request carries the `shown()` form, as the
    terminal UI's.
  - Load and Add change the firewall, so they work as Allow of a
    question: `PointerButton`s only (no key, no accessibility action),
    off for 1 s (`asks::ARM_DELAY`) after the dialog opened, the pick
    changed or the window showed again, and refused (not only off) at
    the click while the delay runs or the window is hidden. At the click
    each request is checked against the newest snapshot, and nothing is
    sent when unsure, with the reason in the reply:
    - Load: the newest snapshot must name the same profiles directory
      as the one the list came from.
    - Add: the suggestions are made again from the same log against the
      newest rules, and each picked row must come out unchanged (same
      match, count and examples); a rule added since that covers part of
      a row sends nothing ("the rules changed since the suggestions were
      made").
    After a sent request the dialog closes; after a refused one it stays
    open.
  - Tests: `sockowl-client` `learn::tests` (8, with the two of the
    review fixes below): the terminal UI's sample
    log gives its suggestions; `Matcher` against the kernel's logic (rule
    order, net, mapped IPv4, port range, direction, a `?` path); the file
    and its `.1`, a broken line, a "denied" line, a symbolic link not
    followed, the size limit; the events fallback with `shown()` text;
    the picker's delay, re-check, `AddRules` fields and "no suggestion
    picked"; `display()` of exe and hosts. `profiles::tests` (3): names
    as the daemon; the list (invalid names, `default.toml`, a link entry
    listed by name, a linked directory refused, a relative or missing
    directory, the 256 limit); the picker's delay, a pick, another
    directory in the newest snapshot. In `sockowl`
    `learn::tests::window_suggestions_equal_the_terminal_ui`: a log of
    about 1000 lines (5 exes, with a zero-width space and its `?` form,
    6 addresses, IPv4-mapped, loopback, a resolver, 8 ports, both
    directions, no direction, a protocol other than TCP and UDP) against
    4 rule sets: `Matcher` equals `first_match` line by line, and the
    window's suggestions (label and comment) equal the terminal UI's;
    the window's `read_log` keeps the same lines as the terminal UI's
    (also with broken lines and a port out of range). With the `?` match
    or the IPv4 unmapping taken out of `Matcher` the test fails.
    `monitor::tests::profiles_and_suggestions_match_the_daemon` against a
    real `Monitor`: the window's list equals `list_profiles`,
    `check_name` equals `check_profile_name`, Load of each listed name
    makes exactly that profile active, Add appends exactly the picked
    suggestions at the end with origin `learn:alice` in the window's
    order, and a suggestion behind a deny rule stays. In `main.rs`
    `profiles_and_suggestions`: no dialog without a snapshot, the active
    profile on the button, the names, Load refused during the delay and
    after a new pick, Load sends `LoadProfile` of the pick and closes,
    another directory in the newest snapshot and a hidden window send
    nothing, the suggestions' rows and texts, Add refused during the
    delay and after a toggle, Add sends `AddRules` `Allow`/`Bottom`/
    `Learn` with the picked rows, a rule added since sends nothing, All /
    none, the events fallback with `shown()` text.
    `questions_tab_answers_only_by_pointer_and_only_the_shown_question`
    now counts 5 `PointerButton`s in the Rules tab (3 before).
  - Review fixes, PR #50 round 1 (security report U12-S1 to S7 and the
    code review):
    - S1: resolv.conf follows a link (above); `read_resolvers_at` takes
      the path, and `learn::tests::resolvers_follow_a_link_and_stay_bounded`
      reads a plain file, a link to it, a file over 64 KiB, a directory
      and a missing file, and shows that DNS to the resolver is no
      suggestion with it and is one without.
    - S2: the comment of a learned rule stays within the daemon's
      `MAX_COMMENT` (256 bytes; a longer one made sockowld refuse the
      whole `AddRules`). `learn::comment`, shared by both UIs (the
      terminal UI's `Suggestion::comment` calls it), keeps only the
      examples that fit, whole, and always the count ("learned: 3
      destinations" when no example fits). An example is never cut, so
      the comment stays valid UTF-8 on a character boundary. Tests: `comments_fit_the_daemon_limit`
      in `sockowl-client` (three 253-byte names, one that fits, exactly
      256 bytes) and in `sockowl` (`MAX_COMMENT` equals
      `rules::MAX_COMMENT`, `check_comment` accepts the result).
    - S3, S5: the row text puts the scope first and says "any" (above).
    - S4: the `?` form of an exe path (a path with zero-width or bidi
      characters) is the open owner question of U2, U8 and U11 (match the
      exe by raw bytes or an exe id). `Matcher` uses it as `same_exe` does,
      and only to leave a suggestion out; the daemon maps the `shown()`
      form of an added rule back to the last path it saw for it, as for
      the terminal UI's suggestions. Changed in U13: the daemon maps
      nothing; Add names the exact path from the snapshot's `exe_paths`
      (`procs::exact_exe`) and sends nothing when it is not known.
    - S6: Add does not pin the profile: rows unchanged against a profile
      loaded since are added to it, exactly as shown. The reload warning
      on Load is above.
    - S7: `window_suggestions_equal_the_terminal_ui` compared the shared
      grouping with itself. It now also compares the terminal UI's
      suggestions with `old_suggest`, a frozen copy of the grouping
      before U12 (count, examples and match of each), and the new
      `learn::tests::edge_cases_give_fixed_suggestions` checks fixed
      expected suggestions for synthetic lines: an IPv4-mapped address
      under an IPv4 net rule, a `?` path under its rule, no direction,
      another protocol, DNS to a resolver and to another server, inbound
      from a port below 1024 and from a server the program connected
      to, three and four ports. Each of these changes to the shared
      grouping makes it fail: `MAX_PORTS` 2, the client-port bound 100,
      the outbound-reply check taken out.
    - Code review: the doc of `profiles::list` and the module now claim
      only what the code checks (above).
    - In `main.rs` `profiles_and_suggestions`: a click on a row shows its
      text and comment and keeps the pick and the Add count; the box
      unpicks; the Load text for the active profile.
  - Counts (`cargo test --locked`): `sockowl-client` 151 (140 before
    U12); `sockowl` lib 279 (275), with `--features fleet,demo` 288
    (284); `sockowl-desktop` 25 (10 lib, 15 `main.rs`; 24 before).
- Not verified:
  - How the dialogs look on a real screen (no Xvfb on this machine); the
    screenshot walk is unchanged (no new tab), so CI takes no picture of
    them.
  - The requests against a real `sockowld`: the tests hand each request
    to a client without a daemon; the daemon side is the `Monitor` test.
  - Reading the real `/var/log/sockowl/connections.log` as a member of
    group `sockowl`, and the time a 10 MiB log takes on the UI thread.
  - The race between the click-time check and the daemon: a profile
    loaded or a rule added after the check still changes what the
    request does.
- Deferred:
  - With the socket forwarded over SSH, the profiles directory is listed
    on this host, not on the daemon's (the terminal UI does the same). A
    list from the daemon is a protocol change.
  - A `--log PATH` option as the terminal UI's.
  - Reading the log on a thread of its own, if the click on a full log
    is too slow.

U0-U12 are complete: every tab, view and request of the "Parity" table
is in the window, except the fleet requests and fields (phase 2). The
gaps that are left, each listed under "Deferred" of its step:

- Fleet requests and fields of S16, S21, S24: a phase 2 desktop plan.
- Owner question (U2, U8, U11, U12-S4): match the exe by raw bytes or an
  exe id. Closed by U13 (raw bytes); what is left is in "U13", "Known
  limits".
- Keyboard selection of rows in the tables (U8, U9, U10, U11); request
  buttons stay pointer-only by design.
- The rule menu of a process (the terminal UI's `a` in Processes, U8).
- Red rows for flows without a kernel verdict (`Rules::denies`, U7).
- The terminal UI's empty-tab help texts (U9), and port names in the
  port check result (U10).
- Owner question (U11): the `.pcap` save directory.
- The profile list over an SSH forward and `--log` (U12, above).

### U13 – Exact exe and capture ids (M)

Owner approved 2026-12-29. A local protocol change that closes the exe
gaps of U2, U8, U11 and U12-S4 and the capture gaps of U11.

- Plan:
  - Exe identity: the snapshot carries the exact exe path of each pid
    that owns a flow; the requests that name an exe carry that path, and
    `sockowld` uses it as it is. No more mapping from the `shown()` form
    back to a running path (`ProcCache::raw_exe` and `Monitor::real_exe`
    go). The window knows the exact path, so it can tell Block from
    Unblock and the limit step for every path, also for
    `/usr/bin/cu<U+200B>rl` against a file really named `/usr/bin/cu?rl`.
  - Process capture: `Target::Process` carries the exe path. `sockowld`
    refuses the start unless every flow of the pid with known details
    runs that file (and at least one does), and during the capture it
    follows only flows of the pid that run it: flows of a reused pid
    drop out at the next tick.
  - Capture ids: `StopCapture { id }`, refused when `id` is not the
    running capture. `StartCapture { target, replace }`: `replace` is
    the id of the capture the client saw running (None: none ran);
    sockowld refuses the start when a capture runs whose id is not
    `replace`.
  - `VERSION` 21, new `RequestV5`, `ToDaemonV5`, `SnapshotV5`,
    `ToClientV6`; the terminal UI, `sockowl-client` and the window use
    the new fields. Old clients follow the existing version check.
- As built:
  - Choice: raw bytes, not an exe id. The snapshot has
    `exe_paths: BTreeMap<pid, RawStr>` (`SnapshotV5`); the requests carry
    the path as a `RawStr`. Reasons: `RawStr` carries bytes already;
    rules, limits and the kernel's exe ids are keyed by the path, so a
    request with the path needs no table to look up; an id table would
    need a lifetime, pruning and a check that an id of an earlier daemon
    run is not reused; and the path is what the rule stores anyway.
  - Which paths: only paths a rule can name (`ProcDetails::path`,
    `procmap.rs`): valid UTF-8, absolute, under `MAX_EXE_PATH` (256)
    bytes, no control character (the rules file, the rule check and the
    kernel's exe ids hold strings; `Match::check` refuses the rest).
    Format characters (zero-width, bidi) are allowed: their shown form
    has `?`, the exact path does not. A pid whose flows with details
    name different files (a pid reused while flows of the old process
    are still listed) gets no entry (`proto::exe_paths`). A pid without
    an entry has unknown block and limit states, and nothing is sent
    ("sockowld sent no exact path for this program ...").
  - `sockowld`: `ToggleBlock`, `SetLimit`, `AddRules` use the request's
    path as it is (`exe_requests_name_the_exact_file`: a `?` path is a
    file of its own). The ask answer's program rule names the
    question's exact path (`ask::Prompt::path`, kept in sockowld, not on
    the wire); a process whose path no rule can name gets "no rule can
    name this program file ...: answer once". Two questions merge only
    for the same exe and the same path. A rule change drops waiting
    destinations by the question's exact path (`drop_decided_asks`,
    `Rules::first_match_exact`): a rule for a file that only shows the
    same decides nothing; without a path no program rule does.
  - An exe in a V5 request that is not valid UTF-8 (`ToggleBlock`,
    `SetLimit`, an `AddRules` match, `Target::Process`) closes the
    connection (`proto::check_exact_exes` in `read_request`): the lossy
    conversion would name the U+FFFD file. Honest clients never send it,
    `exe_paths` holds only UTF-8.
  - The process cache (`ProcCache`) keys a process by pid and start time
    (field 22 of `/proc/<pid>/stat`, read before the exe): each tick it
    drops an entry whose pid now has another start time, so a reused
    pid is read again and never keeps the old exe. Between ticks, a
    question (`prompt_for`, `ProcCache::fill_fresh`) and the process
    capture start check (`ProcCache::is_stale`, refused with "process
    ... changed since the last update") check the start time of the
    cached entry too. `read_details` reads the start time again after
    its last read and gives no details when it changed, so one entry
    never mixes two processes.
  - Limit replies name the exe in its `sanitize()` form, and the
    terminal UI draws its status line (replies, alerts, listener lines)
    through `display()`: no bidi, invisible or control character reaches
    the terminal.
  - Upcast of an old request (`RequestV4` to `RequestV5`): a process
    capture is refused (`UNBOUND_PROCESS_CAPTURE`), `StopCapture` is
    refused (`UNBOUND_STOP`), and an exe with `?`, U+FFFD or invalid
    UTF-8 in `ToggleBlock`, `SetLimit` or an `AddRules` match is refused
    (`SHOWN_EXE`): such a path is a `shown()` form, not the exact path.
    Other starts get `replace: None`, so they start only when no capture
    runs. Fail closed: no old request changes a rule of another file.
  - Paths known only by their shown form from a source that may be old
    (a log line, a learn suggestion): `procs::exact_exe` gives the shown
    text itself when `shown()` changed nothing in it (no `?`, no
    U+FFFD). Else the text may be the shown form of another file or a
    file really named so (`/usr/bin/cu?rl`), running or exited: the text
    itself is one candidate, each running path that shows like it
    another. It is sent only when a running path is the text itself and
    no other running path shows like it; else nothing is sent. So a
    zero-width program from the log is never named: the Processes tab
    names it. Used by the log tab's Block program (`logs::block`), learn
    Add (`learn::Picker::request`), and the terminal UI's `b` in the log
    and suggestions (`Client::exact_of`).
  - A graph node is of the current snapshot: `procs::running_exe` takes
    the one exact path of the pids whose flows show the node's exe, and
    none when a pid has no path or two files show the same
    (`graph::Table::block`, `BlockState::of`; the terminal UI's
    `Client::running_of` for its graph block and rule menu).
  - The rule menu names a path only when it shows as the drawn row's
    exe (`rulemenu::menu` in both crates): the label is from the drawn
    row, the path may be from a newer snapshot with the pid reused.
  - Capture: `capture::process_target` sends the row's exact path and
    checks the newest snapshot still gives the pid that path;
    `capture::flows_of(s, pid, exe)` equals `Monitor::process_flows(pid,
    exe)`. Every start names `replace`: the running capture of the
    snapshot of the window's last refresh (`View::capture_seen`), and
    nothing is sent when the newest snapshot has another one running
    (`capture::replaces`); Stop sends the shown id. The terminal UI does
    the same with the capture it shows. Decision on `replace`: a client
    that saw a capture running may still replace it (the terminal UI's
    and the window's "start a new capture" keep working); what is closed
    is the race, a capture that another client started after the
    snapshot is never ended.
  - Fleet: the net protocol is unchanged. The relay turns `SnapshotV5`
    into `SnapshotV4` (`From<SnapshotV5> for SnapshotV4`): the exe paths
    stay on the host.
  - The red row and the Limit cell still go by the `shown()` form, as in
    the terminal UI (they show, they send nothing).
  - Tests: proto golden files `request/v5.jsonl`, `snapshot/v5.jsonl`,
    `to-client/v6.jsonl` (zero-width, literal `?`, bidi and BOM paths,
    `u64::MAX` ids), `upcast_v4`, `old_captures_and_shown_exes_are_refused`,
    `a_fleet_snapshot_has_no_exe_paths`. `sockowl`:
    `capture_requests_name_the_running_capture` (stop of a wrong id, a
    start without or with a wrong `replace`, a replace by another
    client, then the first client's stop refused),
    `a_process_capture_drops_a_reused_pid`, `exe_requests_name_the_exact_file`,
    `ask_rule_names_the_exact_file`, `procmap` `hidden_characters_keep_the_real_exe_for_rules`
    (shown and exact path for zero-width, literal `?`, a control
    character, invalid UTF-8, empty), and the cross-checks
    `client::exe_state_matches_the_daemon` (now every state is known when
    the path is; every claim checked, no skips) and
    `capture_target_matches_the_daemon` (also a request built before a
    pid reuse is refused and takes no flow of the other program).
    `sockowl-client`: `exe_states_follow_the_exact_path`,
    `exact_exe_resolves_only_unique_paths`,
    `a_process_capture_names_the_exact_path`, `replace` of each start,
    the log, graph, rule menu and learn requests with the exact path and
    nothing without it. `sockowl-desktop`: the Processes clicks send the
    exact path, "Limit: unknown" without it, each start names the
    running capture, Stop its id.
  - Review round 1 (code review 1-4, security U13-S1 to S6) tests:
    `exact_exe_resolves_only_unique_paths`,
    `running_exe_takes_the_path_of_the_flows`, `add_names_the_exact_path`,
    the log tab's exe block, the rule menu with a path that does not
    show as the row (both crates), each start with a capture the window
    did not show (`sockowl-client` and the window's `capture_tab`),
    `decided_asks_match_the_exact_file`,
    `a_reused_pid_never_keeps_the_old_exe`,
    `start_time_is_field_22_after_the_name`,
    `requests_with_an_exe_that_is_not_utf8_are_refused`,
    `limit_replies_show_the_sanitized_exe`, `status_line_is_sanitized`,
    and long and relative paths in `hidden_characters_keep_the_real_exe_for_rules`.
  - Review round 2 (security R2-1, R2-2) tests:
    `a_fresh_fill_reads_a_reused_pid_again`, `read_details_of_this_process`,
    `a_pid_reused_between_ticks_is_read_again` (capture start refused
    with a cached entry of another start time; a question reads the pid
    again and never shows the cached exe).
  - Counts (`cargo test --locked`): `sockowl-proto` 167; `sockowl-client`
    155 (151 before U13); `sockowl` lib 292 (279), with
    `--features fleet,demo` 303 (288); `sockowl-desktop` 25 (10 lib, 15
    `main.rs`, unchanged).
- Not verified:
  - Against a real `sockowld` with a real process whose path has a
    zero-width character (the tests use the fake kernel and synthetic
    paths); the demo daemon (`smoke.sh`) connects with protocol 21.
- Known limits:
  - A path that is not UTF-8 or has a control character cannot be named
    by a rule (as before): no Block, limit, program rule or process
    capture for it; capture its connections, block its address.
  - A socket whose owner pid was reused before its first fill gets the
    new process's details: the kernel's owner record has no start time
    to compare with. Closing it needs the start time recorded at socket
    creation (a kernel-side change). The window is the time from the
    socket's creation to the next tick or question.
  - A flow keeps the details of its first fill for its life (the owner
    changes only with the socket cookie): correct for the process that
    owns the socket, since a reused pid gets new sockets.
  - The rule menu cannot tell two files apart that show the same
    (security R2-3): if the drawn row's pid is reused by a program whose
    exact path shows the same (a literal `?` against a zero-width
    character), the menu names the new file. The rule names a real
    running file the user cannot tell from the shown one. Accepted.
  - Each tick's prune reads `/proc/<pid>/stat` once per cached pid
    (security R2-4), not only a check that the directory exists. The
    cache holds only pids seen as owners; watch the "process details"
    profile line on a busy host (S19 budget).
  - Capture ids restart at 1 with each daemon run (security U13-S5):
    a client that holds an id of an earlier run could stop or replace a
    new capture with the same number. The window is about one snapshot:
    `sockowl-client` and the terminal UI take the capture id from the
    first snapshot after a connect. The impact is a stopped capture, and
    members of group `sockowl` are equal (any may stop any capture it
    sees). A boot nonce in the id, as `AskId` has, would close it; not
    done.
  - A learn suggestion whose shown path has `?` is added only while the
    program runs (its exact path is in the snapshot); else Add names it
    and sends nothing, and the user unpicks it.
  - Step S21 of the fleet track also took local `VERSION` 21 and the
    names `RequestV5`/`SnapshotV5`/`ToClientV6`/`ToDaemonV5`. U13 merged
    first; S21 renumbered to `VERSION` 22 (`RequestV6`, `ToDaemonV6`,
    `SnapshotV6` with `exe_paths` and the ledger status, `ToClientV7`)
    and left the U13 types and golden files as they are.
  - Step S23 took local `VERSION` 23 (`RequestV7` with `FleetWrite`,
    `ToDaemonV7`, `ToClientV8`). The desktop and `sockowl-client` needed
    no change: they use the current names (`local::current`), and they
    never send `FleetWrite`.
  - Step S25 took local `VERSION` 25 (`RequestV8` with `FleetBeacon`,
    `ToDaemonV8`, `ToClientV10` with `State`). `sockowl-client` ignores
    `State` and `WriteAck` (relay-only lines); the desktop needed no
    change.

### U9-U12 – The rest

| Step | Content | Size | Tests | Out of scope |
|------|---------|------|-------|--------------|
| U9 Hosts | `BlockHost`, `RemoveHost`, `ReloadBlocklists` | S | a pattern from untrusted text carries the `shown()` form, not the `display()` form or raw bytes | editing block list files |
| U10 Devices | `ScanDevices`, `WakeDevice`, `CheckPorts` | S | requests carry the MAC of the selected row | many hosts |
| U11 Capture | on `sockowl-client`; `StartCapture`, `StopCapture`, filter, TCP stream, `.pcap` save; two pull requests if too large | L | packet ring bounded; decoded text sanitized | capture on other hosts |
| U12 Profiles, learning | profile picker (`profiles_dir` of the snapshot), `LoadProfile`; suggestions from the connection log, `AddRules` `Learn`/`Bottom` | M | suggestions equal the terminal UI's for the same log | editing profile files |

## Open questions

- Slint feature names, the testing backend API, the MSRV against
  `rust-version = "1.90"`: check against the pinned version in U1a.
- Slint license. sockowl is MIT OR Apache-2.0. Slint is offered under
  GPLv3, a royalty-free license for desktop apps (with an attribution
  requirement), or a paid license. Decided: the royalty-free license.
  The About dialog shows the Slint credit (the `AboutSlint` widget). The
  owner is open to a more visible credit, for example in the status bar
  or on the start screen. Check before U5 whether a "Made with Slint"
  badge on the download page is an accepted alternative. Answered in U5
  (see "U5", "As built"): yes, the license text (section 2 (b)) names
  the badge as an alternative to the About widget. Both are done: Help >
  About in a menu bar, and the badge in the README.
- `ksni` threading model and the `watcher_offline` name: check in U6.
  Answered in U6 (see "U6", "As built"): blocking API on threads of its
  own; `tray_unavailable` and `tray_available` instead of
  `watcher_offline`.
- Whether Slint can tell a pointer click from an AT-SPI action: yes,
  answered in U3 (see "U3", "As built").
- Should `sockowld` bound its snapshot size, so `MAX_REPLY_LINE` can be
  smaller than the worst case? A daemon change, outside this plan.
