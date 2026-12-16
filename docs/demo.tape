# The animated demo at the top of the README, with made-up data
# (sockowl-demo). Needs vhs and ttyd. From the repository root:
#   cargo build --release && cargo build --release -p sockowl --features demo --bin sockowl-demo
#   vhs docs/demo.tape

Output "docs/demo.gif"

Set Shell bash
Set FontFamily "DejaVu Sans Mono"
Set FontSize 13
Set Width 1280
Set Height 760
Set Padding 6
Set Margin 0
Set Framerate 12
Set Theme { "name": "sockowl", "black": "#1a1b20", "red": "#e05561", "green": "#8cc265", "yellow": "#d18f52", "blue": "#4aa5f0", "magenta": "#c162de", "cyan": "#42b3c2", "white": "#d7dae0", "brightBlack": "#5c6370", "brightRed": "#ff616e", "brightGreen": "#a5e075", "brightYellow": "#f0a45d", "brightBlue": "#4dc4ff", "brightMagenta": "#de73ff", "brightCyan": "#4cd1e0", "brightWhite": "#e6e6e6", "background": "#16171d", "foreground": "#d7dae0", "selection": "#3e4451", "cursor": "#d7dae0" }
Set TypingSpeed 300ms

Hide
Type "export PATH=$PWD/target/release:$PATH D=/tmp/sockowl-demo; rm -rf $D; sockowl-demo $D >/dev/null & sleep 1; clear"
Enter
Type "sockowl --socket $D/demo.sock --log $D/connections.log --usage $D/usage.json"
Enter
Sleep 4s
Show

# Connections, then the rule menu of the second row.
Sleep 2500ms
Down
Sleep 700ms
Type "a"
Sleep 1500ms
Down 2
Sleep 800ms
Type "t"
Sleep 1500ms
Escape
Sleep 800ms

# The graph: all remote ends of firefox, then folded again.
Type "6"
Sleep 3s
Down@80ms 12
Sleep 800ms
Type "e"
Sleep 3s
Type "e"
Sleep 1500ms

# Processes and the DNS log.
Type "2"
Sleep 2s
Type "8"
Sleep 1s
Type "d"
Sleep 2500ms

Type "q"
Hide
Type "kill %1; rm -rf $D"
Enter
