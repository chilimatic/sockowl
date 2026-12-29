#!/usr/bin/env bash
# Runs the multi-node harness tests as root, and the unit tests of the
# harness with them (--include-ignored). The build runs as the
# calling user, so no file in target/ belongs to root; only the compiled
# test binaries run under sudo.
#
# SOCKOWL_HARNESS_USERNS=1 runs them in a new user namespace instead
# (unshare -Urmn), without sudo. The kernel module sch_netem must be
# loaded then: a user namespace cannot load it.
set -euo pipefail

cd "$(dirname "$0")/.."
export AYA_BUILD_SKIP="${AYA_BUILD_SKIP:-1}"

cargo build --locked -p sockowl --features demo,fleet --bins
cargo build --locked -p sockowl-relay --bins
cargo build --locked -p sockowl-hub --bins
cargo build --locked -p sockowl-harness --bins
# Build the tests first as a plain command: inside the process
# substitution below, set -e does not see a failed build.
cargo test --locked -p sockowl-harness --no-run
mapfile -t tests < <(
    cargo test --locked -p sockowl-harness --no-run --message-format=json \
        | grep '"reason":"compiler-artifact"' \
        | grep -E '"profile":\{[^}]*"test":true' \
        | grep -o '"executable":"[^"]*"' \
        | cut -d'"' -f4
)
if [ "${#tests[@]}" -eq 0 ]; then
    echo "run.sh: no test binaries found" >&2
    exit 1
fi

bin_dir="${SOCKOWL_HARNESS_BIN_DIR:-$(cargo metadata --format-version 1 --no-deps | grep -o '"target_directory":"[^"]*"' | cut -d'"' -f4)/debug}"
for t in "${tests[@]}"; do
    echo "run.sh: $t"
    if [ "${SOCKOWL_HARNESS_USERNS:-0}" = 1 ]; then
        # ip netns needs a writable /run/netns: a private tmpfs on /run.
        SOCKOWL_HARNESS_BIN_DIR="$bin_dir" unshare -Urmn --propagation private \
            sh -c 'mount -t tmpfs none /run && mkdir /run/netns && exec "$@"' sh \
            "$t" --include-ignored --test-threads=1 "$@"
    else
        sudo env "SOCKOWL_HARNESS_BIN_DIR=$bin_dir" "$t" --include-ignored --test-threads=1 "$@"
    fi
done
