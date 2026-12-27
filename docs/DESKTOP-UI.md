# Desktop UI (design note)

Status: proposal, not started. Toolkit decided: [Slint](https://slint.dev).

## Goal

A desktop window for sockowl, next to the terminal UI. It shows the same
data and sends the same requests. It does not replace the terminal UI.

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
| U3 | Ask mode: a dialog per question with scope and answer; works next to `sockowl-notify` | M |
| U4 | Log and usage views; the graph | M |
| U5 | Packaging: desktop file, icon, install next to `sockowl-notify`; screenshots from `sockowl-demo` | S |

Each step is one `feature/<slug>` branch and one pull request, with the
same review flow as the multi-host steps. Screenshots come only from
`sockowl-demo`, never from a real machine.

## Multi-host

Phase 2 of `docs/MULTIHOST.md` ("The UI with many hosts") applies to
both UIs. When it starts, the host picker and the per-host views are
planned for the desktop UI too.

## Open questions

- Slint license. sockowl is MIT OR Apache-2.0. Slint is offered under
  GPLv3, a royalty-free license for desktop apps (with an attribution
  requirement), or a paid license. The plan is the royalty-free license
  with the attribution it asks for (for example the `AboutSlint` widget
  in an About dialog). Confirm the exact terms before the first release
  that ships `sockowl-desktop`.
- Tray icon: Slint has none built in. Options are a small tray crate or
  no tray at first. Decide in U3.
- Should the desktop UI also show ask-mode notifications, so a user can
  run it instead of `sockowl-notify`? Decide in U3.
