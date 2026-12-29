#!/bin/sh
# Installs the built desktop window (sockowl-desktop) into a staging
# directory: the binary, the .desktop file and the icon. Only the desktop
# packages use it; packaging/install-tree.sh installs the rest.
#
# Usage: packaging/install-desktop.sh REPO_DIR STAGING_DIR
set -eu
src=$1
dest=$2
rel="$src/target/release"

install -Dm0755 "$rel/sockowl-desktop" "$dest/usr/bin/sockowl-desktop"
install -Dm0644 "$src/dist/sockowl-desktop.desktop" "$dest/usr/share/applications/sockowl-desktop.desktop"
install -Dm0644 "$src/dist/sockowl-desktop.png" "$dest/usr/share/icons/hicolor/256x256/apps/sockowl-desktop.png"
install -Dm0644 "$src/LICENSE-MIT" "$dest/usr/share/licenses/sockowl-desktop/LICENSE-MIT"
install -Dm0644 "$src/LICENSE-APACHE" "$dest/usr/share/licenses/sockowl-desktop/LICENSE-APACHE"
