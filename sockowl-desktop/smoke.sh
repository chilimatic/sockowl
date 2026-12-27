#!/usr/bin/env bash
# Headless smoke test: sockowl-desktop --check against sockowl-demo --ask.
# --check connects, reads the hello and the first snapshot and exits; it
# opens no window and sends no request.
#
# Usage: sockowl-desktop/smoke.sh   (from the workspace root; builds both)
set -euo pipefail

target=${CARGO_TARGET_DIR:-target}
cargo build --locked -p sockowl --features demo --bin sockowl-demo
cargo build --locked -p sockowl-desktop

dir=$(mktemp -d)
"$target/debug/sockowl-demo" --ask "$dir" &
demo=$!
trap 'kill "$demo" 2>/dev/null || true; rm -rf "$dir"' EXIT

# The demo binds its socket at start: wait at most 10 s.
for _ in $(seq 1 100); do
    [ -S "$dir/demo.sock" ] && break
    sleep 0.1
done

out=$("$target/debug/sockowl-desktop" --socket "$dir/demo.sock" --check)
echo "$out"
# The demo has flows and, with --ask, one open question.
grep -Eq '^connected: protocol [0-9]+, [1-9][0-9]* flows, [0-9]+ rules, 1 open questions$' <<< "$out"
