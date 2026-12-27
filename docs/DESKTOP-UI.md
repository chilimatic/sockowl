# Desktop UI (design note)

Status: proposal, not started. Toolkit decided: [Slint](https://slint.dev).

## Goal

An optional desktop window for sockowl. The user chooses the terminal UI
or the desktop UI; both show the same data and send the same requests.
Nothing needs the desktop UI, and the terminal UI stays complete.

The desktop UI is for people who want a normal window: it scales
cleanly on HiDPI screens (Slint follows the screen's scale factor), and
tables and the graph can use the full pixel resolution instead of
character cells.

## Notifications

Notifications stay outside both UIs, in `sockowl-notify`, as today:

- Ask-mode questions show as desktop notifications whether the terminal
  UI, the desktop UI or no UI is open.
- The desktop UI also shows open questions inside its window (U3), like
  the terminal UI does.
- A question answered in one place goes away everywhere: the daemon
  sends the new state to every client, and `sockowl-notify` already
  replaces the notification of a question that was answered in a UI or
  timed out.
- The desktop UI never sends its own desktop notifications, so a
  question is not shown twice.

## How it fits

`sockowld` already serves every UI over a Unix socket
(`/run/sockowl/sockowl.sock`, `root:sockowl` 0660), one JSON object per
line. The terminal UI and `sockowl-notify` are clients of that socket.
The desktop UI is one more client:

```
sockowld (root) ──unix socket── sockowl        (terminal UI)
                             ├─ sockowl-notify (notifications)
                             └─ sockowl-desktop (new, Slint)
```

- No change to the daemon, the eBPF programs or the rules.
- The daemon knows the user of each client from SO_PEERCRED, so the
  `origin` of a rule (`local:<user>`, `ask:<user>`) works as it does for
  the terminal UI.
- The wire types are already in `sockowl-proto` (`RequestV3`,
  `ToClientV4`, `SnapshotV4`, `LogEventV1`, `UsageV1`). The new crate
  depends on `sockowl-proto` only. It never depends on `sockowl`, which
  pulls in `aya` and `ratatui`.
- The daemon accepts only its own protocol version: a hello with any
  other `version` gets `protocol N not supported, sockowld speaks M` and
  the connection ends. So `sockowl-desktop` is built from the same
  workspace and released together with `sockowld`, in the same package
  set and with the same version. The desktop UI shows that error text to
  the user as it is, with a hint to update the package.
- Without `sockowld` the desktop UI shows "daemon not running" and how to
  start it. It never loads eBPF programs itself.

## Crate

- New crate `sockowl-desktop/`, binary `sockowl-desktop`.
- In `[workspace] members`, not in `default-members` at first, so
  `cargo test` and the release build do not need the Slint toolchain. A
  CI job builds and tests it separately.
- `.slint` files in `sockowl-desktop/ui/`, compiled by `slint-build` in
  `build.rs`.
- Backend: winit with the femtovg or software renderer. No GTK or Qt
  needed at run time.
- One background thread reads the socket and decodes lines. It hands
  each message to the UI thread with `slint::invoke_from_event_loop`.
  Requests go back over a channel to a writer thread. The UI thread
  never blocks on the socket.

## Shared client logic

Some logic of the terminal UI is not tied to ratatui: filters, sorting,
the rule suggestions (`learn.rs`), and the reply handling in `client.rs`.
At first the desktop UI copies only what it needs. When a second copy
appears, that code moves into a small crate `sockowl-client` (no aya, no
ratatui) that both UIs use. That move is its own pull request.

## Steps

| Step | Content | Size |
|------|---------|------|
| U1 | Crate skeleton, connect, hello, version check, status line; connections table from the snapshot | M |
| U2 | Rules view: list with origin, add, remove, timer; block and unblock a program | M |
| U3 | Ask mode: open questions in the window with scope and answer; `sockowl-notify` stays the notification path | M |
| U4 | Log and usage views; the graph | M |
| U5 | Packaging: desktop file, icon, install next to `sockowl-notify` and released with `sockowld` (same version); screenshots from `sockowl-demo` | S |
| U6 | Optional tray icon (see "Tray icon") | S |

Each step is one `feature/<slug>` branch and one pull request, with the
same review flow as the multi-host steps. Screenshots come only from
`sockowl-demo`, never from a real machine.

## Tray icon

Optional, step U6. The desktop UI must work the same without it.

- Linux desktops show tray icons through StatusNotifierItem (SNI) over
  D-Bus. Use the `ksni` crate: pure Rust, no GTK or Qt, so it fits the
  Slint build. Not `tray-icon`: on Linux it needs libappindicator and a
  GTK event loop next to Slint's.
- `ksni` runs on its own thread. A menu click goes to the window with
  `slint::invoke_from_event_loop`; the socket reader updates the icon
  through the tray handle.
- With the tray on, closing the window hides it (`window.hide()`) and
  the program keeps running; the event loop runs with
  `slint::run_event_loop_until_quit()`. Quit is in the tray menu.
  Without the tray, closing the window ends the program.
- Icon states: normal; a question is open (with the count); daemon not
  running.
- Menu: "Open sockowl"; "N open questions" (opens the window at the
  first question); "Quit".
- The tray never shows notifications; that stays in `sockowl-notify`.
- KDE, XFCE, Cinnamon and most other desktops show SNI icons. Plain
  GNOME needs the "AppIndicator and KStatusNotifierItem Support"
  extension (Ubuntu ships it). If no tray host is on the bus, the
  desktop UI runs as a normal window.

## Multi-host

Phase 2 of `docs/MULTIHOST.md` ("The UI with many hosts") applies to
both UIs. When it starts, the host picker and the per-host views are
planned for the desktop UI too.

## Open questions

- Slint license. sockowl is MIT OR Apache-2.0. Slint is offered under
  GPLv3, a royalty-free license for desktop apps (with an attribution
  requirement), or a paid license. Decided: the royalty-free license.
  The About dialog shows the Slint credit (the `AboutSlint` widget). The
  owner is open to a more visible credit, for example in the status bar
  or on the start screen, if the design has a good place for it. Confirm
  the exact license terms before the first release that ships
  `sockowl-desktop`.
