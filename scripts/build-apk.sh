#!/usr/bin/env bash
# build-apk.sh - build a real, signed APK of the kernist manager.
#
# This is the whole Android toolchain, done by hand: aapt2 compiles and links
# the resources, kotlinc compiles the Kotlin with the Compose plugin, D8 turns
# the classes into DEX, zipalign aligns, apksigner signs. No Gradle, no Android
# Studio, no device required - only downloads and a JRE.
#
# Output: dist/kernist-manager-debug.apk (signed with a generated debug key)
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
CACHE="${KERNIST_TC:-$HOME/.cache/kernist-toolchain}"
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

# minSdk comes from build.gradle.kts, never written twice. The APK and what
# gradle says must agree or a device can be locked out of a release.
MIN_SDK=$(sed -n 's/.*minSdk *= *\([0-9]*\).*/\1/p' "$ROOT/manager/app/build.gradle.kts" | head -1)
MIN_SDK="${MIN_SDK:-30}"
say "minSdk $MIN_SDK from build.gradle.kts"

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
# savedstate MUST be 1.2.1: activity 1.9.3 and lifecycle-viewmodel-savedstate 2.8.7
# both declare it in their POMs. 1.3.0 is an unsolicited upgrade that changes
# ViewTreeSavedStateRegistryOwner to require androidx.core.viewtree.ViewTree (a
# class that exists in no androidx.core version) and pulls in kotlinx.serialization.
# With 1.3.0 the app dies on the first frame inside ComponentActivityKt.setContent.
savedstate|$GBASE/androidx/savedstate/savedstate/1.2.1/savedstate-1.2.1.aar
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
icons-core|$GBASE/androidx/compose/material/material-icons-core-android/1.7.5/material-icons-core-android-1.7.5.aar
serialization-core|$MBASE/org/jetbrains/kotlinx/kotlinx-serialization-core-jvm/1.7.3/kotlinx-serialization-core-jvm-1.7.3.jar
listenablefuture|$MBASE/com/google/guava/listenablefuture/1.0/listenablefuture-1.0.jar
"

# a truncated AAR still looks non-empty, so verify by unpacking
good_archive() { [ -s "$1" ] && unzip -t "$1" >/dev/null 2>&1; }

# The declared version of an AAR's classes. AndroidX ships it as
# META-INF/androidx.<group>_<artifact>.version *inside* classes.jar, not at the
# AAR root, so it has to be read through both archives.
jar_version() {
  local aar="$1" tmp rc
  [ -s "$aar" ] || return 0
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/kver.XXXXXX") || return 0
  unzip -p "$aar" classes.jar > "$tmp/c.jar" 2>/dev/null
  if [ -s "$tmp/c.jar" ]; then
    unzip -p "$tmp/c.jar" 'META-INF/androidx.*.version' 2>/dev/null | head -1 | tr -d '\r\n'
  fi
  rc=$?
  rm -rf "$tmp"
  return $rc
}

# Allow the test suite to unit-test the cache helpers without running a whole
# build. Sourced -> return; executed -> exit. sed-extracting the functions
# instead is fragile (the `^}/^fn()` ranges overlap and duplicate the body).
if [ "${KERNIST_HELPERS_ONLY:-0}" = "1" ]; then
  return 0 2>/dev/null || exit 0
fi

fetch_deps() {
  while IFS='|' read -r name url; do
    case "$name" in \#*|"") continue ;; esac
    local ext f stamp
    ext="${url##*.}"
    f="$LIBS/$name.$ext"
    # A dependency that changes version keeps its name, so the cached file would
    # otherwise never be refetched. Record the URL that produced each cache entry
    # and invalidate on any change (savedstate 1.3.0 -> 1.2.1 shipped a stale jar
    # and the APK kept the broken class).
    stamp="$LIBS/$name.url"
    # Do NOT trust the stamp being present: a cache populated before the stamp
    # existed has none, and the stale entry then survives forever. Verify the
    # archive's own declared version instead -- the AAR carries
    # META-INF/androidx.<group>_<artifact>.version, and the URL ends in -<ver>.
    local want cached_ver="" jar_ver=""
    want="${url%.*}"
    want="${want##*-}"
    if [ "$ext" = "aar" ]; then
      cached_ver=$(jar_version "$f")
      jar_ver=$(jar_version "$CPDIR/$name.jar")
      # Some AARs ship a gradle properties file under that name instead of a
      # plain number ("task ':x:writeVersionFile' property 'version'"). Only
      # treat a value that looks like a version as a version.
      case "$cached_ver" in *[!0-9.]*|"") cached_ver="" ;; esac
      case "$jar_ver" in *[!0-9.]*|"") jar_ver="" ;; esac
    fi
    if { [ -f "$stamp" ] && [ "$(cat "$stamp")" != "$url" ]; } \
       || { [ "$ext" = "aar" ] && [ -n "$cached_ver" ] && [ "$cached_ver" != "$want" ]; }; then
      say "cache invalidated for $name (have ${cached_ver:-unknown}, want $want)"
      rm -f "$f" "$CPDIR/$name.jar" "$stamp"
      rm -rf "$CACHE/aar/$name"
    fi
    if ! good_archive "$f"; then
      rm -f "$f"
      curl -sL --max-time 300 --retry 2 -o "$f" "$url" || { say "FAIL $name"; continue; }
      good_archive "$f" || { say "FAIL $name (bad archive)"; rm -f "$f"; continue; }
    fi
    # Always (re)write the stamp, so entries created before this check was added
    # get one on the next build.
    printf '%s' "$url" > "$stamp"
    if [ "$ext" = "aar" ]; then
      # Re-extract when the archive is newer than the extracted jar. Checking only
      # for existence let a 1.3.0 classes.jar outlive a correct 1.2.1 download.
      if [ ! -s "$CPDIR/$name.jar" ] || [ "$f" -nt "$CPDIR/$name.jar" ] \
         || { [ -n "$jar_ver" ] && [ "$jar_ver" != "$want" ]; }; then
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

# Every dependency that ships res/ must have its resources compiled and linked,
# not just the handful of "view" libraries. Compose UI, material3, foundation and
# poolingcontainer all ship res/ and all of their R$* classes are referenced from
# their own bytecode -- ComposeView's constructor touches
# androidx.customview.poolingcontainer.R$id on the very first frame. The
# `--extra-packages` list below must stay in sync with this one.
RES_LIBS="appcompat appcompat-resources fragment coordinatorlayout drawerlayout
          recyclerview transition customview vectordrawable vectordrawable-animated
          interpolator core activity activity-compose activity-ktx animation
          animation-core core-ktx core-runtime cursoradapter dynamicanimation
          emoji2 emoji2-views-helper foundation foundation-layout graphics-path
          lifecycle-livedata lifecycle-livedata-core lifecycle-runtime
          lifecycle-runtime-compose lifecycle-viewmodel lifecycle-viewmodel-savedstate
          material-ripple material3 poolingcontainer runtime runtime-saveable
          savedstate startup-runtime tracing ui ui-geometry ui-graphics ui-text
          ui-unit ui-util versionedparcelable viewpager icons-core"

# R classes for every package whose resource id table is linked in. Without these
# the library's own code throws NoClassDefFoundError on
# `androidx.customview.poolingcontainer.R$id` the moment a ComposeView is built.
RES_R_PACKAGES="androidx.activity androidx.appcompat androidx.appcompat.resources
                androidx.compose.foundation androidx.compose.material3
                androidx.compose.ui androidx.compose.ui.graphics
                androidx.coordinatorlayout androidx.core
                androidx.customview.poolingcontainer androidx.drawerlayout
                androidx.fragment androidx.lifecycle.runtime
                androidx.lifecycle.viewmodel androidx.recyclerview
                androidx.savedstate androidx.startup androidx.transition"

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
  else
    # some AARs (customview, loader, vectordrawable, ...) legitimately ship no
    # res/ directory at all; aapt2 simply has nothing to compile for them.
    say "no res/ in $n"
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

# --extra-packages makes aapt2 emit an R.java for each listed package, using the
# resource ids it just linked. The classes must then be COMPILED and DEXED (see
# gen/R below) or the library code that references them still dies at runtime.
EXTRAPKG=$(echo $RES_R_PACKAGES | tr ' ' ':')
"$BT/aapt2" link \
  -I "$PLATFORM" \
  --manifest "$APP/AndroidManifest.xml" \
  --java gen -o base.apk \
  res/app.zip res/lib-*.zip \
  --min-sdk-version "$MIN_SDK" --target-sdk-version 35 \
  --version-code "$VCODE" --version-name "$VNAME" \
  --extra-packages "$EXTRAPKG" \
  --auto-add-overlay || die "aapt2 link"

# classpath projects are also needed at compile time. Build the exact jar list
# here and reuse it for dexing: dexing `$CPDIR/*.jar` would sweep in any library
# that was ever downloaded, so a removed dependency would silently stay in the
# APK. That is exactly what happened with material-icons-extended (36 MB).
CP="$PLATFORM"
DEXJARS=()
while IFS='|' read -r name url; do
  case "$name" in \#*|"") continue ;; esac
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
  "$APP"/java/dev/kernist/manager/*.kt "$APP"/java/dev/kernist/manager/ui/*.kt "$APP"/java/dev/kernist/manager/core/*.kt \
  -d classes 2>&1 | grep -Ev '^(WARNING|warning:)' || true
[ -d classes/dev/kernist/manager ] || die "kotlin produced no classes"
jar cf classes.jar -C classes . || die "jar"

# The R.java files aapt2 just generated (app R + one per --extra-packages entry).
# They are plain Java with only static int fields, and nothing else compiles them:
# kotlinc only ever saw the Kotlin sources. Without this the library R classes are
# referenced from bytecode but absent from the dex.
say "compiling generated R classes"
R_SRC=$(find gen -name '*.java' | sort)
[ -n "$R_SRC" ] || die "aapt2 generated no R.java"
# shellcheck disable=SC2086
javac -source 8 -target 8 -nowarn -d rclasses $R_SRC 2>&1 | grep -Ev 'warning:|^Note' || true
[ -d rclasses ] || die "javac on generated R failed"
jar cf rclasses.jar -C rclasses . || die "jar rclasses"

say "dexing"
# D8 emits non-fatal "Warning: ... Unexpected error during rewriting of Kotlin
# metadata" because D8 is older than kotlin 2.2 - metadata is cosmetic at
# runtime, so only real failures matter. Read D8's exit code, not its chatter.
java -Xmx2g -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 \
  --min-api "$MIN_SDK" --lib "$PLATFORM" --output dex \
  classes.jar rclasses.jar "${DEXJARS[@]}" >dex.log 2>&1
d8rc=$?
grep -E "^(Error|FAILURE)" dex.log | head -10
[ "$d8rc" -eq 0 ] || die "d8 exited $d8rc"
ls dex/classes*.dex >/dev/null 2>&1 || die "d8 produced no dex"

say "packaging"
cp base.apk unaligned.apk
# A reproducible build has to reproduce the whole file, not just the payload.
# `zip` stamps each entry with the file's mtime, so the two dex files carried the
# wall-clock time of the build into the archive -- and because that is inside the
# v2-signed region, the signature block differed too. Two builds of the same tree
# produced different APKs, so nobody could verify a release by rebuilding it.
# zip stores DOS local time, so the pinned mtime has to be converted in a fixed
# zone or the bytes depend on the builder's TZ.
export TZ=UTC
touch -t 198001010000 dex/classes*.dex
zip -q -X -j unaligned.apk dex/classes*.dex
"$BT/zipalign" -f -p 4 unaligned.apk aligned.apk || die "zipalign"

say "signing"
# The signing key must OUTLIVE the cache. It used to live in $CACHE, so pointing
# KERNIST_TC elsewhere (or clearing the cache) silently generated a new key and
# every previously-installed copy refused to update with
# INSTALL_FAILED_UPDATE_INCOMPATIBLE. Keep it next to the other repo secrets.
KS="${KERNIST_KEYSTORE:-$HOME/.config/kernist/debug.keystore}"
mkdir -p "$(dirname "$KS")"
chmod 700 "$(dirname "$KS")" 2>/dev/null || true
if [ ! -f "$KS" ]; then
  # Reuse a key from an older cache location if one exists, so already-published
  # APKs stay upgradeable instead of forking the signature.
  for old in "$CACHE/debug.keystore" "$HOME/.cache/kernist-toolchain/debug.keystore" \
             "$HOME/.cache/omniroot-toolchain/debug.keystore"; do
    [ -f "$old" ] || continue
    [ "$old" = "$KS" ] && continue
    cp "$old" "$KS" && say "adopted existing signing key from $old"
    break
  done
fi
if [ ! -f "$KS" ]; then
  keytool -genkeypair -v -keystore "$KS" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1 || die "keytool"
  say "generated a NEW signing key at $KS -- publish a note that older installs must be uninstalled"
fi
chmod 600 "$KS"
# Refuse to ship an APK signed by an unexpected key: an update that cannot be
# installed over the previous release is worse than a failed build.
if [ -f "$DIST/kernist-manager-debug.apk" ]; then
  want_fp=$(keytool -list -v -keystore "$KS" -storepass android 2>/dev/null \
             | sed -n 's/^[[:space:]]*SHA256: *//p' | head -1)
  have_fp=$("$BT/apksigner" verify --print-certs "$DIST/kernist-manager-debug.apk" 2>/dev/null \
             | sed -n 's/^Signer #1 certificate SHA-256 digest: *//p' | head -1)
  if [ -n "$want_fp" ] && [ -n "$have_fp" ] \
     && [ "$(echo "$want_fp" | tr -d ': ' | tr 'A-F' 'a-f')" \
        != "$(echo "$have_fp" | tr -d ':')" ]; then
    say "the previously built APK was signed by a DIFFERENT key (prev $have_fp)"
    say "installs of it will refuse this update with INSTALL_FAILED_UPDATE_INCOMPATIBLE"
  fi
fi
OUT="$DIST/kernist-manager-debug.apk"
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
need = [b"dev/kernist/manager/MainActivity", b"dev/kernist/manager/BootReceiver",
        b"dev/kernist/manager/KernistClient", b"dev/kernist/manager/ui/ActivityScreenKt"]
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
# never come back. We DO ship material-icons-core now (a dependency of
# material3), which contains a few dozen icons including AccountBox -- so the
# guard tests for an icon that exists ONLY in the extended set, and checks the
# total class count of that package.
for gone in (b"androidx/compose/material/icons/filled/AccessAlarmKt",
             b"androidx/compose/material/icons/filled/AccessibilityKt",
             b"androidx/compose/material/icons/filled/AccountBalanceWalletKt"):
    if gone in blob:
        print("material-icons-extended is back in the dex:", gone.decode()); sys.exit(1)
icon_classes = blob.count(b"Landroidx/compose/material/icons/")
if icon_classes > 2000:
    print("too many material-icon classes dexed:", icon_classes); sys.exit(1)
PY

printf '\nAPK: %s (%s)\n' "$OUT" "$(du -h "$OUT" | cut -f1)"
