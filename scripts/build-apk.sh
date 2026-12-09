#!/usr/bin/env bash
# build-apk.sh - build a real, signed APK of the omniroot manager.
#
# This is the whole Android toolchain, done by hand: aapt2 compiles and links
# the resources, kotlinc compiles the Kotlin with the Compose plugin, D8 turns
# the classes into DEX, zipalign aligns, apksigner signs. No Gradle, no Android
# Studio, no device required - only downloads and a JRE.
#
# Output: dist/omniroot-manager-debug.apk (signed with a generated debug key)
#
# What this does NOT do, and why it does not matter for this app:
#   * R8/ProGuard shrinking. The APK is ~13 MB because androidx is not minified.
#     That is fine for a debug build; set MINIFY=1 on a stronger machine.
#   * Resource shrinking. Same reason.
#   * Bundles (AAB). Not needed to sideload.
#
# Requires: bash, curl, unzip, zip, java (11+), keytool.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/manager/app/src/main"
DIST="$ROOT/dist"
CACHE="${OMNIROOT_TC:-$HOME/.cache/omniroot-toolchain}"
KC="$CACHE/kotlinc"
BT="$CACHE/build-tools"
PLATFORM="$CACHE/android-35/android.jar"
LIBS="$CACHE/libs"
CPDIR="$CACHE/cp"
WORK="$CACHE/apkwork"

KOTLIN_VERSION="${KOTLIN_VERSION:-2.2.20}"
BT_VERSION="${BT_VERSION:-35.0.1}"
BT_ZIP="build-tools_r${BT_VERSION}_linux.zip"
PLATFORM_ZIP="platform-35_r02.zip"

GBASE="https://dl.google.com/dl/android/maven2"
MBASE="https://repo1.maven.org/maven2"

say() { printf '  %s\n' "$*"; }
die() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }

for c in curl unzip zip java keytool; do
  command -v "$c" >/dev/null 2>&1 || die "need $c on PATH"
done

mkdir -p "$CACHE" "$LIBS" "$CPDIR" "$DIST"

# ---------------------------------------------------------------- toolchain
ensure_kotlinc() {
  [ -x "$KC/bin/kotlinc" ] && return 0
  say "fetching kotlin $KOTLIN_VERSION"
  local z="$CACHE/kc.zip"
  curl -sL --max-time 900 --retry 2 -o "$z" \
    "https://github.com/JetBrains/kotlin/releases/download/v$KOTLIN_VERSION/kotlin-compiler-$KOTLIN_VERSION.zip" \
    || die "kotlin download"
  rm -rf "$CACHE/kcx" && mkdir -p "$CACHE/kcx"
  unzip -q -o "$z" -d "$CACHE/kcx" || die "kotlin unzip"
  mv "$CACHE/kcx/kotlinc" "$KC"
  rm -rf "$CACHE/kcx" "$z"
}

ensure_platform() {
  [ -f "$PLATFORM" ] && return 0
  say "fetching android platform 35"
  local z="$CACHE/p35.zip"
  curl -sL --max-time 900 --retry 2 -o "$z" \
    "https://dl.google.com/android/repository/$PLATFORM_ZIP" || die "platform download"
  rm -rf "$CACHE/platx" && mkdir -p "$CACHE/platx"
  unzip -q -o "$z" -d "$CACHE/platx" || die "platform unzip"
  mv "$CACHE/platx/android-35" "$CACHE/android-35"
  rm -rf "$CACHE/platx" "$z"
}

ensure_build_tools() {
  [ -x "$BT/aapt2" ] && return 0
  say "fetching build-tools $BT_VERSION"
  local z="$CACHE/bt.zip"
  curl -sL --max-time 900 --retry 2 -o "$z" \
    "https://dl.google.com/android/repository/$BT_ZIP" || die "build-tools download"
  rm -rf "$CACHE/btx" && mkdir -p "$CACHE/btx"
  unzip -q -o "$z" -d "$CACHE/btx" || die "build-tools unzip"
  mv "$CACHE/btx/android-15" "$BT"
  rm -rf "$CACHE/btx" "$z"
}

# ---------------------------------------------------------------- libraries
# aar are resources+classes; jar are classes only.
DEPS="
ui|$GBASE/androidx/compose/ui/ui-android/1.7.5/ui-android-1.7.5.aar
foundation|$GBASE/androidx/compose/foundation/foundation-android/1.7.5/foundation-android-1.7.5.aar
foundation-layout|$GBASE/androidx/compose/foundation/foundation-layout-android/1.7.5/foundation-layout-android-1.7.5.aar
material3|$GBASE/androidx/compose/material3/material3-android/1.3.1/material3-android-1.3.1.aar
material-ripple|$GBASE/androidx/compose/material/material-ripple-android/1.7.5/material-ripple-android-1.7.5.aar
runtime|$GBASE/androidx/compose/runtime/runtime-android/1.7.5/runtime-android-1.7.5.aar
ui-text|$GBASE/androidx/compose/ui/ui-text-android/1.7.5/ui-text-android-1.7.5.aar
ui-unit|$GBASE/androidx/compose/ui/ui-unit-android/1.7.5/ui-unit-android-1.7.5.aar
ui-graphics|$GBASE/androidx/compose/ui/ui-graphics-android/1.7.5/ui-graphics-android-1.7.5.aar
activity|$GBASE/androidx/activity/activity/1.9.3/activity-1.9.3.aar
activity-compose|$GBASE/androidx/activity/activity-compose/1.9.3/activity-compose-1.9.3.aar
activity-ktx|$GBASE/androidx/activity/activity-ktx/1.9.3/activity-ktx-1.9.3.aar
core|$GBASE/androidx/core/core/1.13.1/core-1.13.1.aar
core-ktx|$GBASE/androidx/core/core-ktx/1.13.1/core-ktx-1.13.1.aar
lifecycle-runtime|$GBASE/androidx/lifecycle/lifecycle-runtime-android/2.8.7/lifecycle-runtime-android-2.8.7.aar
lifecycle-runtime-compose|$GBASE/androidx/lifecycle/lifecycle-runtime-compose-android/2.8.7/lifecycle-runtime-compose-android-2.8.7.aar
lifecycle-viewmodel|$GBASE/androidx/lifecycle/lifecycle-viewmodel-android/2.8.7/lifecycle-viewmodel-android-2.8.7.aar
lifecycle-viewmodel-savedstate|$GBASE/androidx/lifecycle/lifecycle-viewmodel-savedstate/2.8.7/lifecycle-viewmodel-savedstate-2.8.7.aar
savedstate|$GBASE/androidx/savedstate/savedstate-android/1.3.0/savedstate-android-1.3.0.aar
lifecycle-common|$GBASE/androidx/lifecycle/lifecycle-common-jvm/2.8.7/lifecycle-common-jvm-2.8.7.jar
annotation|$GBASE/androidx/annotation/annotation-jvm/1.9.1/annotation-jvm-1.9.1.jar
appcompat|$GBASE/androidx/appcompat/appcompat/1.7.0/appcompat-1.7.0.aar
appcompat-resources|$GBASE/androidx/appcompat/appcompat-resources/1.7.0/appcompat-resources-1.7.0.aar
fragment|$GBASE/androidx/fragment/fragment/1.5.4/fragment-1.5.4.aar
coordinatorlayout|$GBASE/androidx/coordinatorlayout/coordinatorlayout/1.2.0/coordinatorlayout-1.2.0.aar
drawerlayout|$GBASE/androidx/drawerlayout/drawerlayout/1.1.1/drawerlayout-1.1.1.aar
recyclerview|$GBASE/androidx/recyclerview/recyclerview/1.3.2/recyclerview-1.3.2.aar
transition|$GBASE/androidx/transition/transition/1.5.0/transition-1.5.0.aar
customview|$GBASE/androidx/customview/customview/1.1.0/customview-1.1.0.aar
vectordrawable|$GBASE/androidx/vectordrawable/vectordrawable/1.1.0/vectordrawable-1.1.0.aar
vectordrawable-animated|$GBASE/androidx/vectordrawable/vectordrawable-animated/1.1.0/vectordrawable-animated-1.1.0.aar
interpolator|$GBASE/androidx/interpolator/interpolator/1.0.0/interpolator-1.0.0.aar
coroutines|$MBASE/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.9.0/kotlinx-coroutines-core-jvm-1.9.0.jar
coroutines-android|$MBASE/org/jetbrains/kotlinx/kotlinx-coroutines-android/1.9.0/kotlinx-coroutines-android-1.9.0.jar
collection|$GBASE/androidx/collection/collection-jvm/1.4.0/collection-jvm-1.4.0.jar
ui-geometry|$GBASE/androidx/compose/ui/ui-geometry-android/1.7.5/ui-geometry-android-1.7.5.aar
ui-util|$GBASE/androidx/compose/ui/ui-util-android/1.7.5/ui-util-android-1.7.5.aar
runtime-saveable|$GBASE/androidx/compose/runtime/runtime-saveable-android/1.7.5/runtime-saveable-android-1.7.5.aar
lifecycle-livedata-core|$GBASE/androidx/lifecycle/lifecycle-livedata-core/2.8.7/lifecycle-livedata-core-2.8.7.aar
startup-runtime|$GBASE/androidx/startup/startup-runtime/1.1.1/startup-runtime-1.1.1.aar
cursoradapter|$GBASE/androidx/cursoradapter/cursoradapter/1.0.0/cursoradapter-1.0.0.aar
core-common|$GBASE/androidx/arch/core/core-common/2.2.0/core-common-2.2.0.jar
core-runtime|$GBASE/androidx/arch/core/core-runtime/2.2.0/core-runtime-2.2.0.aar
animation|$GBASE/androidx/compose/animation/animation-android/1.7.5/animation-android-1.7.5.aar
animation-core|$GBASE/androidx/compose/animation/animation-core-android/1.7.5/animation-core-android-1.7.5.aar
emoji2|$GBASE/androidx/emoji2/emoji2/1.4.0/emoji2-1.4.0.aar
emoji2-views-helper|$GBASE/androidx/emoji2/emoji2-views-helper/1.4.0/emoji2-views-helper-1.4.0.aar
dynamicanimation|$GBASE/androidx/dynamicanimation/dynamicanimation/1.1.0/dynamicanimation-1.1.0.aar
tracing|$GBASE/androidx/tracing/tracing/1.2.0/tracing-1.2.0.aar
versionedparcelable|$GBASE/androidx/versionedparcelable/versionedparcelable/1.1.1/versionedparcelable-1.1.1.aar
poolingcontainer|$GBASE/androidx/customview/customview-poolingcontainer/1.0.0/customview-poolingcontainer-1.0.0.aar
graphics-path|$GBASE/androidx/graphics/graphics-path/1.0.1/graphics-path-1.0.1.aar
concurrent-futures|$GBASE/androidx/concurrent/concurrent-futures/1.2.0/concurrent-futures-1.2.0.jar
lifecycle-livedata|$GBASE/androidx/lifecycle/lifecycle-livedata/2.8.7/lifecycle-livedata-2.8.7.aar
loader|$GBASE/androidx/loader/loader/1.1.0/loader-1.1.0.aar
viewpager|$GBASE/androidx/viewpager/viewpager/1.0.0/viewpager-1.0.0.aar
"

# a truncated AAR still looks non-empty, so verify by unpacking
good_archive() { [ -s "$1" ] && unzip -t "$1" >/dev/null 2>&1; }

fetch_deps() {
  while IFS='|' read -r name url; do
    [ -z "${name:-}" ] && continue
    local ext f
    ext="${url##*.}"
    f="$LIBS/$name.$ext"
    if ! good_archive "$f"; then
      rm -f "$f"
      curl -sL --max-time 300 --retry 2 -o "$f" "$url" || { say "FAIL $name"; continue; }
      good_archive "$f" || { say "FAIL $name (bad archive)"; rm -f "$f"; continue; }
    fi
    if [ "$ext" = "aar" ]; then
      if [ ! -s "$CPDIR/$name.jar" ]; then
        local d="$CPDIR/$name.tmp"
        rm -rf "$d" && mkdir -p "$d"
        if unzip -q -o "$f" classes.jar -d "$d" 2>/dev/null && [ -s "$d/classes.jar" ]; then
          mv "$d/classes.jar" "$CPDIR/$name.jar"
        fi
        rm -rf "$d"
      fi
    else
      [ -s "$CPDIR/$name.jar" ] || cp "$f" "$CPDIR/$name.jar"
    fi
  done <<< "$DEPS"
}

# resource-bearing libs, in the order aapt2 links them
RES_LIBS="appcompat appcompat-resources fragment coordinatorlayout drawerlayout
          recyclerview transition customview vectordrawable vectordrawable-animated
          interpolator core"

# ---------------------------------------------------------------- build
ensure_kotlinc
ensure_platform
ensure_build_tools
say "fetching dependencies (cached)"
fetch_deps

export LD_LIBRARY_PATH="$BT/lib64:$BT/lib:${LD_LIBRARY_PATH:-}"

rm -rf "$WORK" && mkdir -p "$WORK/res" "$WORK/dex" "$WORK/gen"
cd "$WORK" || die "cannot enter work dir"

say "compiling resources"
"$BT/aapt2" compile --dir "$APP/res" -o res/app.zip || die "aapt2 compile app res"
for n in $RES_LIBS; do
  d="$CACHE/aar/$n/res"
  mkdir -p "$CACHE/aar/$n"
  if [ -f "$LIBS/$n.aar" ]; then
    unzip -q -o "$LIBS/$n.aar" -d "$CACHE/aar/$n" 2>/dev/null
  fi
  if [ -d "$d" ]; then
    "$BT/aapt2" compile --dir "$d" -o "res/lib-$n.zip" 2>/dev/null || say "skip $n"
  fi
done

say "linking resources + manifest"
# Version comes from build.gradle.kts, not a hardcoded literal: it previously
# said 0.1 here while gradle said otherwise, so the released APK disagreed with
# the source. Read it once and fail if it is missing.
GRADLE_FILE="$ROOT/manager/app/build.gradle.kts"
VCODE=$(sed -n 's/.*versionCode *= *\([0-9]*\).*/\1/p' "$GRADLE_FILE" | head -1)
VNAME=$(sed -n 's/.*versionName *= *"\([^"]*\)".*/\1/p' "$GRADLE_FILE" | head -1)
[ -n "$VCODE" ] && [ -n "$VNAME" ] || die "cannot read versionCode/versionName from $GRADLE_FILE"
say "version $VNAME ($VCODE) from gradle"
"$BT/aapt2" link \
  -I "$PLATFORM" \
  --manifest "$APP/AndroidManifest.xml" \
  --java gen -o base.apk \
  res/app.zip res/lib-*.zip \
  --min-sdk-version 30 --target-sdk-version 35 \
  --version-code "$VCODE" --version-name "$VNAME" \
  --auto-add-overlay || die "aapt2 link"

# classpath projects are also needed at compile time. Build the exact jar list
# here and reuse it for dexing: dexing `$CPDIR/*.jar` would sweep in any library
# that was ever downloaded, so a removed dependency would silently stay in the
# APK. That is exactly what happened with material-icons-extended (36 MB).
CP="$PLATFORM"
DEXJARS=()
while IFS='|' read -r name url; do
  [ -z "${name:-}" ] && continue
  [ -s "$CPDIR/$name.jar" ] || die "missing jar for $name"
  CP="$CP:$CPDIR/$name.jar"
  DEXJARS+=("$CPDIR/$name.jar")
done <<< "$DEPS"

# The Kotlin standard library MUST be dexed into the APK. kotlinc puts it on
# the *compile* classpath automatically, so a compile succeeds without it --
# but at runtime every lambda, `Unit`, `Pair`, `Regex`, `Lazy`, string helper
# and collection class lives there. Without it the app dies on the first frame
# with NoClassDefFoundError: kotlin/Unit. It shipped that way once.
STDLIB="$KC/lib/kotlin-stdlib.jar"
[ -s "$STDLIB" ] || die "kotlin-stdlib.jar missing from the kotlin distribution"
DEXJARS+=("$STDLIB")

say "compiling kotlin + compose"
"$KC/bin/kotlinc" -cp "$CP" -nowarn \
  -Xplugin="$KC/lib/compose-compiler-plugin.jar" \
  "$APP"/java/dev/omniroot/manager/*.kt "$APP"/java/dev/omniroot/manager/ui/*.kt "$APP"/java/dev/omniroot/manager/core/*.kt \
  -d classes 2>&1 | grep -Ev '^(WARNING|warning:)' || true
[ -d classes/dev/omniroot/manager ] || die "kotlin produced no classes"
jar cf classes.jar -C classes . || die "jar"

say "dexing"
# D8 emits non-fatal "Warning: ... Unexpected error during rewriting of Kotlin
# metadata" because D8 is older than kotlin 2.2 - metadata is cosmetic at
# runtime, so only real failures matter. Read D8's exit code, not its chatter.
java -Xmx2g -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 \
  --min-api 30 --lib "$PLATFORM" --output dex \
  classes.jar "${DEXJARS[@]}" >dex.log 2>&1
d8rc=$?
grep -E "^(Error|FAILURE)" dex.log | head -10
[ "$d8rc" -eq 0 ] || die "d8 exited $d8rc"
ls dex/classes*.dex >/dev/null 2>&1 || die "d8 produced no dex"

say "packaging"
cp base.apk unaligned.apk
zip -q -j unaligned.apk dex/classes*.dex
"$BT/zipalign" -f -p 4 unaligned.apk aligned.apk || die "zipalign"

say "signing"
KS="$CACHE/debug.keystore"
if [ ! -f "$KS" ]; then
  keytool -genkeypair -v -keystore "$KS" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1 || die "keytool"
fi
OUT="$DIST/omniroot-manager-debug.apk"
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --ks-key-alias androiddebugkey --out "$OUT" aligned.apk 2>&1 \
  | grep -Ev 'WARNING|Restricted|native access' || true

say "verifying"
if "$BT/apksigner" verify "$OUT" 2>/dev/null; then
  say "signature verifies"
else
  die "signature does not verify"
fi

# the APK must contain our entry points, not just parse
python3 - "$OUT" <<'PY' || die "apk content check"
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
blob = b"".join(z.read(n) for n in z.namelist() if n.endswith(".dex"))
need = [b"dev/omniroot/manager/MainActivity", b"dev/omniroot/manager/BootReceiver",
        b"dev/omniroot/manager/OmnirootClient", b"dev/omniroot/manager/ui/ActivityScreenKt"]
missing = [w.decode() for w in need if w not in blob]
if missing:
    print("missing from dex:", missing); sys.exit(1)
names = z.namelist()
for must in ("AndroidManifest.xml", "resources.arsc"):
    if must not in names:
        print("missing from apk:", must); sys.exit(1)
if not any(n.endswith(".dex") for n in names):
    print("no dex"); sys.exit(1)

# Regression: material-icons-extended is 36 MB / 11,105 classes and was once
# shipped wholesale in this APK because dexing globbed the whole cache. It must
# never come back. Compose only generates icon classes when they are touched, so
# an untouched one being present means the artifact was dexed after all.
for gone in (b"androidx/compose/material/icons/filled/AccountBox",
             b"androidx/compose/material/icons/filled/AccessAlarm"):
    if gone in blob:
        print("removed dependency is back in the dex:", gone.decode()); sys.exit(1)
PY

printf '\nAPK: %s (%s)\n' "$OUT" "$(du -h "$OUT" | cut -f1)"
