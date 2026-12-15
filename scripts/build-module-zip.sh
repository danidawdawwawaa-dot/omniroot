#!/usr/bin/env bash
# build-module-zip.sh - package the manager APK and kernistd as a flashable zip.
#
# One zip, three ways to install it:
#   * TWRP / OrangeFox, etc.      -> META-INF/.../update-binary runs
#   * Magisk / KernelSU / APatch  -> the manager reads module.prop + customize.sh
#                                   and mounts system/priv-app/kernist at boot
#
# What it does NOT do: give root. There is no kernel backend in this repo, so
# the zip installs the app and the userspace daemon and says so in the installer
# output. Root still comes from a patched boot image.
#
# Output: dist/kernist-module-v<version>.zip
#
# Requires: zip, unzip, and the APK from scripts/build-apk.sh (built if missing).

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$ROOT/dist"
STAGE="$DIST/module"
GRADLE_FILE="$ROOT/manager/app/build.gradle.kts"
VERSION=$(sed -n 's/.*versionName *= *"\([^"]*\)".*/\1/p' "$GRADLE_FILE" | head -1)
VERSION_CODE=$(sed -n 's/.*versionCode *= *\([0-9]*\).*/\1/p' "$GRADLE_FILE" | head -1)
APK="$DIST/kernist-manager-debug.apk"
OUT="$DIST/kernist-module-v$VERSION.zip"

say() { printf '  %s\n' "$*"; }
die() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }

[ -f "$APK" ] || bash "$ROOT/scripts/build-apk.sh" || die "apk build"
[ -d "$ROOT/userspace/kernistd" ] || die "userspace/kernistd missing"

# Reproducible: every entry gets the same mtime, and TZ is pinned because zip
# stores DOS local time (the same lesson the APK build already learned).
export TZ=UTC

say "staging in $STAGE"
rm -rf "$STAGE"
mkdir -p "$STAGE/META-INF/com/google/android" \
         "$STAGE/system/priv-app/kernist" \
         "$STAGE/kernistd"

cp "$APK" "$STAGE/system/priv-app/kernist/kernist-manager.apk"
cp "$ROOT"/userspace/kernistd/*.py "$STAGE/kernistd/"
cp "$ROOT/userspace/kernistd/kernistd.py" "$STAGE/kernistd/kernistd"
chmod 755 "$STAGE/kernistd/kernistd"

cp "$ROOT/manager/module/module.prop" "$STAGE/module.prop"
cp "$ROOT/manager/module/customize.sh" "$STAGE/customize.sh"
cp "$ROOT/manager/module/META-INF/com/google/android/update-binary" \
   "$STAGE/META-INF/com/google/android/update-binary"
cp "$ROOT/manager/module/META-INF/com/google/android/updater-script" \
   "$STAGE/META-INF/com/google/android/updater-script"
chmod 755 "$STAGE/META-INF/com/google/android/update-binary"

# Substitute the version into the staged module.prop, keeping the source a
# template so it cannot go stale.
sed -i "s/^version=.*/version=v$VERSION/; s/^versionCode=.*/versionCode=$VERSION_CODE/" \
  "$STAGE/module.prop"

# Pin mtimes so two builds of the same inputs are byte-identical.
find "$STAGE" -exec touch -t 198001010000 {} +

say "zipping $OUT"
rm -f "$OUT"
(cd "$STAGE" && zip -q -X -r "$OUT" .) || die "zip"
say "built $OUT ($(du -h "$OUT" | cut -f1))"
say "flash in TWRP/OrangeFox, or install from the Magisk/KernelSU/APatch app"
say "reminder: this installs the app and daemon, not root"
