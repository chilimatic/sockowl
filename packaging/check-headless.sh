#!/bin/sh
# Checks that the headless package (sockowl) has no GUI dependency, so a
# server that installs it gets no GUI libraries:
#   - sockowl-desktop has the version of sockowl;
#   - the default members (the release build) use no GUI crate;
#   - in packaging/arch/.SRCINFO only sockowl-desktop-git depends on GUI
#     libraries (and, with makepkg, .SRCINFO matches the PKGBUILD);
#   - for each .deb or package tree given: the sockowl package names no GUI
#     library in Depends, and its binaries neither link nor name one (the
#     desktop loads most of them with dlopen); the sockowl-desktop package
#     depends on exactly this version of sockowl.
#
# Usage: packaging/check-headless.sh [DEB_OR_TREE...]
#   Without arguments it checks the crates and .SRCINFO only.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"

gui_crates='^(sockowl-desktop|ksni|slint|slint-build|i-slint-.*|winit|softbuffer|accesskit.*|wayland-.*|x11.*|xkbcommon.*|yeslogic-fontconfig-sys|fontique|fontdb|zbus.*)$'
gui_libs='lib(fontconfig|freetype|wayland-[a-z]+|X11|X11-xcb|Xcursor|Xi|Xrandr|xcb|xkbcommon|xkbcommon-x11|EGL|GL|GLX)\.so'
gui_debs='(libfontconfig|libfreetype|libxkbcommon|libwayland|libx11|libxcb|libxcursor|libxi|libegl|libgl)'
gui_arch='(fontconfig|freetype2|libxkbcommon|libxkbcommon-x11|wayland|libx11|libxcb|libxcursor|libxi|libglvnd|mesa)'

fail=0
bad() {
    echo "check-headless: $*" >&2
    fail=1
}

version=$(sed -n 's/^version = "\(.*\)"/\1/p' sockowl/Cargo.toml | head -n1)
desktop_version=$(sed -n 's/^version = "\(.*\)"/\1/p' sockowl-desktop/Cargo.toml | head -n1)
[ "$version" = "$desktop_version" ] \
    || bad "sockowl-desktop is $desktop_version, sockowl is $version"

# Without -p, cargo tree takes the default members, as cargo build does.
crates=$(cargo tree --locked -e normal,build --prefix none | awk '{print $1}' | sort -u)
found=$(printf '%s\n' "$crates" | grep -E "$gui_crates" || true)
[ -z "$found" ] || bad "the default members use GUI crates:" $found

# Everything before the desktop section: pkgbase and sockowl-git.
srcinfo=packaging/arch/.SRCINFO
found=$(sed '/^pkgname = sockowl-desktop-git$/,$d' "$srcinfo" \
    | sed -n 's/^\tdepends = //p' | grep -E "^$gui_arch([<>=].*)?$" || true)
[ -z "$found" ] || bad "$srcinfo: sockowl-git or pkgbase depends on" $found
grep -q '^pkgname = sockowl-desktop-git$' "$srcinfo" || bad "$srcinfo has no sockowl-desktop-git"
if command -v makepkg >/dev/null 2>&1; then
    (cd packaging/arch && makepkg --printsrcinfo) | cmp -s - "$srcinfo" \
        || bad "$srcinfo does not match the PKGBUILD: run makepkg --printsrcinfo > .SRCINFO"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
n=0
for arg in "$@"; do
    n=$((n + 1))
    if [ -d "$arg" ]; then
        tree=$arg
    else
        tree="$tmp/$n"
        dpkg-deb -R "$arg" "$tree"
    fi
    control="$tree/DEBIAN/control"
    package=$(sed -n 's/^Package: //p' "$control")
    depends=$(sed -n 's/^Depends: //p' "$control")
    case $package in
        sockowl)
            found=$(printf '%s\n' "$depends" | tr ',' '\n' | grep -E "^ *$gui_debs" || true)
            [ -z "$found" ] || bad "$arg: Depends names GUI libraries:" $found
            [ ! -e "$tree/usr/bin/sockowl-desktop" ] || bad "$arg contains sockowl-desktop"
            for bin in "$tree"/usr/bin/*; do
                # sockowl-geoip-update is a shell script.
                head -c4 "$bin" | grep -q 'ELF' || continue
                found=$(readelf -d "$bin" | grep NEEDED | grep -E "$gui_libs" || true)
                [ -z "$found" ] || bad "$bin links a GUI library: $found"
                found=$(strings "$bin" | grep -oE "$gui_libs[.0-9]*" | sort -u || true)
                [ -z "$found" ] || bad "$bin names a GUI library:" $found
            done
            ;;
        sockowl-desktop)
            printf '%s\n' "$depends" | tr ',' '\n' | grep -qx " *sockowl (= $version)" \
                || bad "$arg: Depends has no 'sockowl (= $version)': $depends"
            for script in preinst postinst prerm postrm; do
                [ ! -e "$tree/DEBIAN/$script" ] || bad "$arg has a $script script"
            done
            ;;
        *)
            bad "$arg: unknown package '$package'"
            ;;
    esac
    echo "check-headless: $arg ($package) checked"
done

[ "$fail" -eq 0 ] || exit 1
echo "check-headless: ok"
