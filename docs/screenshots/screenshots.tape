# Screenshots of the UI with made-up data (sockowl-demo), for the README.
# Needs vhs and ttyd. From the repository root:
#   cargo build --release && cargo build --release -p sockowl --features demo --bin sockowl-demo
#   vhs docs/screenshots/screenshots.tape
# The Geo column shows only if the DB-IP files are in /var/lib/sockowl.

Output "/tmp/sockowl-screenshots.gif"

Set Shell bash
Set FontFamily "DejaVu Sans Mono"
Set FontSize 14
Set Width 1456
Set Height 852
Set Padding 6
Set Margin 0
Set Theme { "name": "sockowl", "black": "#1a1b20", "red": "#e05561", "green": "#8cc265", "yellow": "#d18f52", "blue": "#4aa5f0", "magenta": "#c162de", "cyan": "#42b3c2", "white": "#d7dae0", "brightBlack": "#5c6370", "brightRed": "#ff616e", "brightGreen": "#a5e075", "brightYellow": "#f0a45d", "brightBlue": "#4dc4ff", "brightMagenta": "#de73ff", "brightCyan": "#4cd1e0", "brightWhite": "#e6e6e6", "background": "#16171d", "foreground": "#d7dae0", "selection": "#3e4451", "cursor": "#d7dae0" }

Hide
Type "export PATH=$PWD/target/release:$PATH D=/tmp/sockowl-demo; rm -rf $D; sockowl-demo $D >/dev/null & sleep 1; clear"
Enter
Type "sockowl --socket $D/demo.sock --log $D/connections.log --usage $D/usage.json"
Enter
Sleep 4s
Show

# 1 Connections
Sleep 1s
Screenshot "docs/screenshots/01-connections.png"

# The rule menu of the second row.
Down
Type "a"
Sleep 1s
Screenshot "docs/screenshots/12-rule-menu.png"
Escape
Up
Sleep 500ms

Type "2"
Sleep 1500ms
Screenshot "docs/screenshots/02-processes.png"

Type "3"
Sleep 1500ms
Screenshot "docs/screenshots/03-interfaces.png"

Type "4"
Sleep 1500ms
# Select the TLS ClientHello (packet 6): the detail shows its server name.
# The selection starts on the last of 26 packets.
Up 20
Sleep 500ms
Screenshot "docs/screenshots/04-capture.png"

Type "5"
Sleep 1500ms
Screenshot "docs/screenshots/05-rules.png"

Type "6"
Sleep 3s
Screenshot "docs/screenshots/06-graph.png"
# All remote ends of firefox (node 12), then fold them again.
Down 12
Type "e"
Sleep 2s
Screenshot "docs/screenshots/06-graph-open.png"
Type "e"

Type "7"
Sleep 1500ms
Screenshot "docs/screenshots/07-hosts.png"

Type "8"
Sleep 1500ms
Screenshot "docs/screenshots/08-log.png"

Type "d"
Sleep 1500ms
Screenshot "docs/screenshots/08-dns-log.png"

Type "9"
Sleep 1500ms
Screenshot "docs/screenshots/09-usage.png"

Type "d"
Sleep 1500ms
Screenshot "docs/screenshots/09-usage-destinations.png"

Type "0"
Sleep 2500ms
Screenshot "docs/screenshots/10-devices.png"

# Ask mode: a second demo with a waiting question.
Type "q"
Hide
Type "kill %1; rm -rf $D; sockowl-demo --ask $D >/dev/null & sleep 1; clear"
Enter
Type "sockowl --socket $D/demo.sock --log $D/connections.log --usage $D/usage.json"
Enter
Sleep 4s
Show
Sleep 1s
Screenshot "docs/screenshots/11-ask.png"

Type "q"
Hide
Type "kill %1; rm -rf $D"
Enter
