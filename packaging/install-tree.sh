#!/bin/sh
# Installs the built sockowl files into a staging directory, as a package
# needs them: binaries in /usr/bin, units in /usr/lib/systemd, the group in
# sysusers.d. The PKGBUILD and the .deb build use it.
#
# Usage: packaging/install-tree.sh REPO_DIR STAGING_DIR
set -eu
src=$1
dest=$2
rel="$src/target/release"

install -Dm0755 "$rel/sockowld" "$dest/usr/bin/sockowld"
install -Dm0755 "$rel/sockowl" "$dest/usr/bin/sockowl"
install -Dm0755 "$rel/sockowl-notify" "$dest/usr/bin/sockowl-notify"
install -Dm0755 "$rel/sockowl-blocklist-update" "$dest/usr/bin/sockowl-blocklist-update"
# The fleet part: off until the machine is in a fleet (the units have a
# ConditionPathExists= on the fleet files and no package enables them).
install -Dm0755 "$rel/sockowl-relay" "$dest/usr/bin/sockowl-relay"
install -Dm0755 "$rel/sockowl-hub" "$dest/usr/bin/sockowl-hub"
install -Dm0755 "$src/dist/sockowl-geoip-update" "$dest/usr/bin/sockowl-geoip-update"

# The units in dist/ name /usr/local/bin (a manual install).
for unit in sockowld.service sockowl-geoip.service sockowl-geoip.timer sockowl-blocklists.service sockowl-blocklists.timer \
    sockowl-relay.service sockowl-hub.service sockowl-hub-passphrase.socket sockowl-hub-passphrase@.service; do
    sed 's|/usr/local/bin/|/usr/bin/|g' "$src/dist/$unit" > "$dest/tmp-unit"
    install -Dm0644 "$dest/tmp-unit" "$dest/usr/lib/systemd/system/$unit"
done
sed 's|/usr/local/bin/|/usr/bin/|g' "$src/dist/sockowl-notify.service" > "$dest/tmp-unit"
install -Dm0644 "$dest/tmp-unit" "$dest/usr/lib/systemd/user/sockowl-notify.service"
rm -f "$dest/tmp-unit"

install -Dm0644 "$src/packaging/sockowl.sysusers" "$dest/usr/lib/sysusers.d/sockowl.conf"
install -Dm0644 "$src/packaging/sockowl-fleet.sysusers" "$dest/usr/lib/sysusers.d/sockowl-fleet.conf"
install -Dm0644 "$src/packaging/sockowl-fleet.tmpfiles" "$dest/usr/lib/tmpfiles.d/sockowl-fleet.conf"
install -Dm0644 "$src/dist/sockowl-hub-passphrase.conf" "$dest/usr/share/doc/sockowl/sockowl-hub-passphrase.conf"
install -Dm0644 "$src/docs/rules.example.toml" "$dest/usr/share/doc/sockowl/rules.example.toml"
install -Dm0644 "$src/README.md" "$dest/usr/share/doc/sockowl/README.md"
install -Dm0644 "$src/LICENSE-MIT" "$dest/usr/share/licenses/sockowl/LICENSE-MIT"
install -Dm0644 "$src/LICENSE-APACHE" "$dest/usr/share/licenses/sockowl/LICENSE-APACHE"
install -dm0755 "$dest/etc/sockowl"
