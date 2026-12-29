#!/usr/bin/env bash
# Screenshots of the desktop window with made-up data: sockowl-desktop
# against sockowl-demo --ask, in its own virtual X server (Xvfb). Nothing
# comes from the real machine: the window connects only to the demo socket,
# and the script never uses the display or the Wayland session it was
# started from.
#
# Needs: Xvfb, xdotool, ImageMagick (import, compare).
# Usage: sockowl-desktop/screenshots.sh [OUT_DIR]   (from the workspace root)
#   OUT_DIR defaults to target/desktop-screenshots.
# Output: one PNG per tab, 01-connections.png to 06-questions.png.
set -euo pipefail

out=${1:-target/desktop-screenshots}
target=${CARGO_TARGET_DIR:-target}
# Tab presses from the start until the tab bar has the focus: the Chart
# check box, the About button, then the tab bar (Slint puts the tab bar
# before the tab contents in the focus chain).
tab_presses=${TAB_PRESSES:-3}
tabs=(connections rules graph log usage questions)

for tool in Xvfb xdotool import compare; do
    command -v "$tool" >/dev/null || { echo "screenshots.sh: $tool not found" >&2; exit 1; }
done

cargo build --locked -p sockowl --features demo --bin sockowl-demo
cargo build --locked -p sockowl-desktop
mkdir -p "$out"

dir=$(mktemp -d)
pids=()
cleanup() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    rm -rf "$dir"
}
trap cleanup EXIT

# Xvfb picks a free display number and writes it to fd 3.
exec 3> "$dir/display"
Xvfb -displayfd 3 -nolisten tcp -screen 0 1280x800x24 &
pids+=($!)
exec 3>&-
for _ in $(seq 1 100); do
    [ -s "$dir/display" ] && break
    sleep 0.1
done
[ -s "$dir/display" ] || { echo "screenshots.sh: Xvfb did not start" >&2; exit 1; }
export DISPLAY=":$(cat "$dir/display")"
# Never the session's own display or compositor.
unset WAYLAND_DISPLAY XAUTHORITY
export WINIT_UNIX_BACKEND=x11

"$target/debug/sockowl-demo" --ask "$dir" &
pids+=($!)
for _ in $(seq 1 100); do
    [ -S "$dir/demo.sock" ] && break
    sleep 0.1
done

"$target/debug/sockowl-desktop" --socket "$dir/demo.sock" &
pids+=($!)
win=$(timeout 30 xdotool search --sync --onlyvisible --name '^sockowl$' | head -n1)
[ -n "$win" ] || { echo "screenshots.sh: no window within 30 s" >&2; exit 1; }
xdotool windowmove "$win" 0 0 windowsize "$win" 1280 800 windowfocus --sync "$win"
# The first snapshot and the chart need a moment.
sleep 3

shot() {
    import -window "$win" "$out/$1"
    echo "$out/$1"
}

shot "01-${tabs[0]}.png"
for _ in $(seq 1 "$tab_presses"); do
    xdotool key Tab
done
for i in $(seq 1 $((${#tabs[@]} - 1))); do
    xdotool key Right Return
    sleep 1
    name=$(printf '%02d-%s.png' $((i + 1)) "${tabs[$i]}")
    shot "$name"
    prev=$(printf '%02d-%s.png' "$i" "${tabs[$((i - 1))]}")
    # compare exits 1 when the images differ: that is the expected case.
    if compare -metric AE "$out/$prev" "$out/$name" null: 2>/dev/null; then
        echo "screenshots.sh: $name equals $prev: the tab did not change (TAB_PRESSES=$tab_presses)" >&2
        exit 1
    fi
done
