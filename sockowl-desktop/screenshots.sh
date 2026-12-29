#!/usr/bin/env bash
# Screenshots of the desktop window with made-up data: sockowl-desktop
# against sockowl-demo --ask, in its own virtual X server (Xvfb). Nothing
# comes from the real machine: the window connects only to the demo socket,
# and the script never uses the display or the Wayland session it was
# started from.
#
# Needs: Xvfb, xdotool, ImageMagick 6 or 7 (import, compare, identify,
# convert or magick).
# Usage: sockowl-desktop/screenshots.sh [OUT_DIR]   (from the workspace root)
#          OUT_DIR defaults to target/desktop-screenshots.
#        sockowl-desktop/screenshots.sh --check DIR
#          only the walk check (below) on the pictures in DIR.
# Output: one PNG per tab, 01-connections.png to 11-questions.png, and
# 00-calibration.png for the check.
#
# The check: the demo's rates change every second, so whole pictures
# always differ. 00-calibration.png and 01-connections.png show the same
# tab 2 s apart: rows that differ there are noise (rates, sort order).
# The tab bar is the first band of rows from the top that is still in both
# and changes at every step of the walk (01 to 02, 02 to 03, ...); no row
# above it may be noise. Each tab picture must differ from every earlier
# one in that band, and from 02 on the rows above it (menu bar, status
# bar) must not change. An open About popup (it covers the status bar), a
# key that did not reach the tab bar, a step that changed nothing, or a
# tab that came back fails.
set -euo pipefail

tabs=(connections processes interfaces capture rules graph hosts log usage devices questions)
# Rows of the tab bar band at most: a Fluent tab is 32 px high
# (TabImpl min-height in Slint 1.16), so the band holds no tab content.
band_max=32

work=$(mktemp -d)
pids=()
cleanup() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    rm -rf "$work"
}
trap cleanup EXIT

fail() {
    echo "screenshots.sh: $*" >&2
    # The window's output next to the pictures, for the CI artifact.
    if [ -n "${out:-}" ] && [ -f "$work/app.log" ]; then
        cp "$work/app.log" "$out/app.log"
    fi
    exit 1
}

# One line per row of two pictures of the same size: 1 if a pixel of the
# row differs, else 0.
rows_changed() {
    local d="$work/diff.png" h
    rm -f "$d"
    # compare exits 1 when the pictures differ: the normal case.
    compare -fuzz 0 -metric AE "$1" "$2" -compose src \
        -highlight-color white -lowlight-color black "$d" 2>/dev/null || true
    [ -s "$d" ] || fail "cannot compare $1 and $2 (not the same size?)"
    h=$(identify -format '%h' "$d")
    # The mean of each row, 16 bit: one white pixel in 1280 is still > 0.
    "$convert" "$d" -colorspace gray -scale "1x$h!" -depth 16 gray:- \
        | od -An -v -tu2 -w2 | awk '{ print ($1 > 0) ? 1 : 0 }'
}

check_walk() {
    local dir=$1 y y0=-1 y1 i j k name prev hit
    local -a noisy changed names
    local -A steady
    for i in "${!tabs[@]}"; do
        names[i]=$(printf '%s/%02d-%s.png' "$dir" $((i + 1)) "${tabs[$i]}")
        [ -f "${names[$i]}" ] || fail "missing ${names[$i]}"
    done
    mapfile -t noisy < <(rows_changed "$dir/00-calibration.png" "${names[0]}")
    # The tab bar changes at every step of the walk. Other rows change at
    # one step only (the focus ring leaving the Chart check box at the
    # first step) or by themselves (noise).
    for y in "${!noisy[@]}"; do
        steady[$y]=1
    done
    for k in $(seq 1 $((${#tabs[@]} - 1))); do
        mapfile -t changed < <(rows_changed "${names[$((k - 1))]}" "${names[$k]}")
        for y in "${!noisy[@]}"; do
            [ "${changed[$y]}" = 1 ] || steady[$y]=0
        done
    done
    for y in "${!noisy[@]}"; do
        if [ "${noisy[$y]}" = 0 ] && [ "${steady[$y]}" = 1 ]; then
            y0=$y
            break
        fi
    done
    [ "$y0" -ge 0 ] || fail "no tab bar found: no quiet row changes at every step of the walk (TAB_PRESSES?)"
    # Noise belongs below the tab bar (the table). Noise above it: the
    # chart is still on.
    for y in $(seq 0 "$y0"); do
        [ "${noisy[$y]}" = 0 ] || fail "row $y above the tab bar (row $y0) changes by itself: is the chart still on?"
    done
    y1=$y0
    while [ $((y1 + 1)) -lt "${#noisy[@]}" ] && [ $((y1 + 1 - y0)) -lt "$band_max" ] \
        && [ "${noisy[$((y1 + 1))]}" = 0 ]; do
        y1=$((y1 + 1))
    done
    echo "screenshots.sh: tab bar band: rows $y0 to $y1"
    for i in $(seq 1 $((${#tabs[@]} - 1))); do
        name=${names[$i]}
        for j in $(seq 0 $((i - 1))); do
            prev=${names[$j]}
            mapfile -t changed < <(rows_changed "$prev" "$name")
            hit=0
            for y in $(seq "$y0" "$y1"); do
                [ "${changed[$y]}" = 1 ] && { hit=1; break; }
            done
            [ "$hit" = 1 ] || fail "$name shows the tab bar of $prev: the tab walk is wrong (TAB_PRESSES?)"
            # Above the band nothing may change after the first step (the
            # About popup covers the status bar). 01 may differ: the focus
            # ring was on the Chart check box in older runs.
            if [ "$j" = 1 ]; then
                for y in $(seq 0 $((y0 - 1))); do
                    if [ "${noisy[$y]}" = 0 ] && [ "${changed[$y]}" = 1 ]; then
                        fail "$name: row $y above the tab bar differs from $prev (a popup open?)"
                    fi
                done
            fi
        done
    done
    echo "screenshots.sh: tab walk ok (${#tabs[@]} tabs)"
}

for tool in compare identify od; do
    command -v "$tool" >/dev/null || fail "$tool not found"
done
# ImageMagick 7 warns on convert; Ubuntu's ImageMagick 6 has no magick.
convert=convert
command -v magick >/dev/null && convert=magick

if [ "${1:-}" = --check ]; then
    [ -n "${2:-}" ] || fail "--check needs a directory"
    check_walk "$2"
    exit 0
fi

out=${1:-target/desktop-screenshots}
target=${CARGO_TARGET_DIR:-target}
# Tab presses from the start: the first reaches the Chart check box (Space
# turns the chart off, so it adds no noise above the tab bar), then the
# About button, then the tab bar (Slint puts the tab bar before the tab
# contents in the focus chain; the menu bar has no Tab stop).
tab_presses=${TAB_PRESSES:-3}

for tool in Xvfb xdotool import; do
    command -v "$tool" >/dev/null || fail "$tool not found"
done

cargo build --locked -p sockowl --features demo --bin sockowl-demo
cargo build --locked -p sockowl-desktop
mkdir -p "$out"

# Xvfb picks a free display number and writes it to fd 3.
exec 3> "$work/display"
Xvfb -displayfd 3 -nolisten tcp -screen 0 1280x800x24 &
pids+=($!)
exec 3>&-
for _ in $(seq 1 100); do
    [ -s "$work/display" ] && break
    sleep 0.1
done
[ -s "$work/display" ] || fail "Xvfb did not start"
export DISPLAY=":$(cat "$work/display")"
# Never the session's own display or compositor.
unset WAYLAND_DISPLAY XAUTHORITY
export WINIT_UNIX_BACKEND=x11

"$target/debug/sockowl-demo" --ask "$work" &
pids+=($!)
for _ in $(seq 1 100); do
    [ -S "$work/demo.sock" ] && break
    sleep 0.1
done

"$target/debug/sockowl-desktop" --socket "$work/demo.sock" > "$work/app.log" 2>&1 &
app=$!
pids+=("$app")
# Stops at once when the window process died (a missing library, a
# panic), not after the 30 s: with its exit status and the end of its log.
alive() {
    kill -0 "$app" 2>/dev/null && return 0
    local status=0
    wait "$app" || status=$?
    echo "screenshots.sh: sockowl-desktop exited with status $status; the end of its output:" >&2
    tail -n 30 "$work/app.log" >&2
    cp "$work/app.log" "$out/app.log"
    exit 1
}
win=
for _ in $(seq 1 300); do
    alive
    win=$(xdotool search --onlyvisible --name '^sockowl$' 2>/dev/null | head -n1 || true)
    [ -n "$win" ] && break
    sleep 0.1
done
[ -n "$win" ] || fail "no window within 30 s"
xdotool windowmove "$win" 0 0 windowsize "$win" 1280 800 windowfocus --sync "$win"
# The first snapshot needs a moment.
sleep 3

shot() {
    alive
    import -window "$win" "$out/$1"
    echo "$out/$1"
}

# All Tab presses come before the calibration: the focus ring then stays
# on the tab bar, and only the walk changes the pictures (else the ring
# leaving the Chart check box ends the wait below too early).
xdotool key Tab space
for _ in $(seq 2 "$tab_presses"); do
    xdotool key Tab
done
sleep 1
shot 00-calibration.png
sleep 2
shot "01-${tabs[0]}.png"
mapfile -t quiet_noise < <(rows_changed "$out/00-calibration.png" "$out/01-${tabs[0]}.png")
# After the keys, wait until a quiet row (no noise in the calibration)
# differs from the previous picture: the debug build under Xvfb can take
# more than a second to draw a tab. At most 15 s; then the picture is
# taken as it is and the check below decides.
settled() {
    local prev=$1 y
    local -a changed
    for _ in $(seq 1 30); do
        sleep 0.5
        alive
        import -window "$win" "$work/now.png"
        mapfile -t changed < <(rows_changed "$prev" "$work/now.png")
        for y in "${!quiet_noise[@]}"; do
            if [ "${quiet_noise[$y]}" = 0 ] && [ "${changed[$y]}" = 1 ]; then
                # One more moment for the rest of the frame.
                sleep 0.5
                return 0
            fi
        done
    done
    echo "screenshots.sh: no quiet row changed within 15 s after the keys" >&2
}
prev="$out/01-${tabs[0]}.png"
for i in $(seq 1 $((${#tabs[@]} - 1))); do
    xdotool key Right Return
    settled "$prev"
    prev=$(printf '%s/%02d-%s.png' "$out" $((i + 1)) "${tabs[$i]}")
    shot "$(basename "$prev")"
done
check_walk "$out"
