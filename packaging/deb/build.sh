#!/bin/sh
# Builds the .deb files of sockowl from this repository (Debian, Ubuntu):
# sockowl (daemon, terminal UI, units) and sockowl-desktop (the Slint
# window). Only sockowl-desktop depends on GUI libraries.
# Needs: the Rust toolchain of the README (nightly with rust-src,
# bpf-linker), libfontconfig-dev and dpkg-deb.
#
# Usage: packaging/deb/build.sh [--no-build]
#   --no-build  uses the binaries in target/release as they are.
# Output: target/debian/sockowl_VERSION_ARCH.deb
#         target/debian/sockowl-desktop_VERSION_ARCH.deb
set -eu
repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"

if [ "${1:-}" != "--no-build" ]; then
    cargo build --release --locked
    # Never -p on the command above: -p replaces the default members.
    cargo build --release --locked -p sockowl-desktop
fi

version=$(sed -n 's/^version = "\(.*\)"/\1/p' sockowl/Cargo.toml | head -n1)
desktop_version=$(sed -n 's/^version = "\(.*\)"/\1/p' sockowl-desktop/Cargo.toml | head -n1)
if [ "$desktop_version" != "$version" ]; then
    echo "sockowl-desktop is $desktop_version, sockowl is $version: they must be the same" >&2
    exit 1
fi
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) arch=$(uname -m) ;;
esac
root="$repo/target/debian/sockowl_${version}_${arch}"
rm -rf "$root"
mkdir -p "$root/DEBIAN"
sh packaging/install-tree.sh "$repo" "$root"

cat > "$root/DEBIAN/control" <<EOF
Package: sockowl
Version: $version
Architecture: $arch
Maintainer: sockowl contributors
Depends: libc6, systemd
Recommends: libnotify-bin, curl
Section: net
Priority: optional
Homepage: https://github.com/chilimatic/sockowl
Description: eBPF network monitor and per-program firewall with a terminal UI
 sockowld loads eBPF programs that count traffic per connection and program
 and enforce firewall rules per executable. sockowl is the terminal UI.
EOF

cat > "$root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    systemd-sysusers sockowl.conf >/dev/null 2>&1 || getent group sockowl >/dev/null || addgroup --system sockowl
    # The fleet users and directories; the fleet units stay off.
    systemd-sysusers sockowl-fleet.conf >/dev/null 2>&1 || echo "sockowl: systemd-sysusers sockowl-fleet.conf failed: no fleet users" >&2
    systemd-tmpfiles --create sockowl-fleet.conf >/dev/null 2>&1 || true
    # The relay is in no group now (an ACL entry on the socket); an older
    # manual setup may have put it in group sockowl.
    gpasswd -d sockowl-relay sockowl >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
    # An upgrade: the UI must match the daemon's protocol version.
    systemctl try-restart sockowld.service >/dev/null 2>&1 || true
    echo "sockowl: add your user to the group sockowl, then: sudo systemctl enable --now sockowld"
fi
EOF

cat > "$root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ]; then
    systemctl disable --now sockowl-relay.service sockowl-hub.service sockowl-hub-passphrase.socket >/dev/null 2>&1 || true
    systemctl disable --now sockowld.service >/dev/null 2>&1 || true
fi
EOF

cat > "$root/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
systemctl daemon-reload >/dev/null 2>&1 || true
EOF
chmod 0755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"

# The desktop window. It needs no maintainer scripts: dpkg triggers update
# the menu and the icon cache. The X11, Wayland and xkbcommon libraries
# are loaded at run time (dlopen), so they are named here by hand; the
# binary links only libfontconfig.so.1.
droot="$repo/target/debian/sockowl-desktop_${version}_${arch}"
rm -rf "$droot"
mkdir -p "$droot/DEBIAN"
sh packaging/install-desktop.sh "$repo" "$droot"

cat > "$droot/DEBIAN/control" <<EOF
Package: sockowl-desktop
Version: $version
Architecture: $arch
Maintainer: sockowl contributors
Depends: sockowl (= $version), libc6, libfontconfig1, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libx11-6, libx11-xcb1, libxcb1, libxcursor1, libxi6
Section: net
Priority: optional
Homepage: https://github.com/chilimatic/sockowl
Description: desktop window of the sockowl network monitor and firewall
 sockowl-desktop is a window (Slint) for sockowld, next to the terminal UI
 sockowl: connections, rules, log, usage, graph and the questions of ask
 mode. It runs as a normal user in the group sockowl.
EOF

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "dpkg-deb not found: the package trees are in $root and $droot" >&2
    exit 1
fi
dpkg-deb --root-owner-group --build "$root" "$repo/target/debian/"
dpkg-deb --root-owner-group --build "$droot" "$repo/target/debian/"
