#!/usr/bin/env bash
# check-compile.sh - really compile the manager app with the Kotlin compiler.
#
# There is no Android SDK or Gradle on this machine (and no root to install
# one), so this does what a build would do for the part that matters: it type
# checks and code-generates every Kotlin file against the real Android platform
# jar, the real Compose/AndroidX jars, and the real Compose compiler plugin.
#
# That catches what scripts/check-kotlin.py cannot: genuine syntax and type
# errors. It caught two real bugs the structural checker passed:
#   * `it !in ("a", "b")` on a Sequence (a tuple is not a set)
#   * `import androidx.compose.foundation.layout.weight` (weight is RowScope)
#
# What it does NOT check: resources/aapt2, DEX, packaging, manifest merging.
# For that you still need `./gradlew :app:assembleDebug` with the SDK installed.
#
# Everything is cached under $HOME/.cache/omniroot-toolchain, ~200 MB total,
# and is downloaded once.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/manager/app/src/main/java/dev/omniroot/manager"
CACHE="${OMNIROOT_TC:-$HOME/.cache/omniroot-toolchain}"
KC="$CACHE/kotlinc"
PLATFORM="$CACHE/android-35/android.jar"
LIBS="$CACHE/libs"
CPDIR="$CACHE/cp"
OUT="$CACHE/out"

KOTLIN_VERSION="${KOTLIN_VERSION:-2.2.20}"
PLATFORM_ZIP="platform-35_r02.zip"

GBASE="https://dl.google.com/dl/android/maven2"
MBASE="https://repo1.maven.org/maven2"

have() { command -v "$1" >/dev/null 2>&1; }

have curl || { echo "need curl"; exit 1; }
have java || { echo "need a JRE for kotlinc"; exit 1; }

# A Compose compiler plugin ships inside kotlinc, but its version must match the
# compiler. Older kotlinc cannot parse JDK 25's version string (JavaVersion.parse
# throws on "25.0.5"), so require 2.2+.
if [ -x "$KC/bin/kotlinc" ]; then
  got=$("$KC/bin/kotlinc" -version 2>&1 | sed -n 's/.*kotlinc-jvm \([0-9.]*\).*/\1/p')
  if [ "$got" != "$KOTLIN_VERSION" ]; then
    echo "== kotlinc version mismatch ($got), refetching $KOTLIN_VERSION =="
    rm -rf "$KC"
  fi
fi

mkdir -p "$CACHE" "$LIBS" "$CPDIR"

if [ ! -x "$KC/bin/kotlinc" ]; then
  echo "== fetching kotlin compiler $KOTLIN_VERSION (~84 MB) =="
  tmp="$CACHE/kc.zip"
  curl -sL --max-time 600 -o "$tmp" \
    "https://github.com/JetBrains/kotlin/releases/download/v$KOTLIN_VERSION/kotlin-compiler-$KOTLIN_VERSION.zip" || {
      echo "download failed"; exit 1; }
  rm -rf "$KC" && mkdir -p "$CACHE/kcx"
  unzip -q -o "$tmp" -d "$CACHE/kcx" || { echo "unzip failed"; exit 1; }
  mv "$CACHE/kcx/kotlinc" "$KC"
  rm -rf "$CACHE/kcx" "$tmp"
fi

if [ ! -f "$PLATFORM" ]; then
  echo "== fetching android platform 35 (~64 MB) =="
  tmp="$CACHE/p35.zip"
  curl -sL --max-time 600 -o "$tmp" \
    "https://dl.google.com/android/repository/$PLATFORM_ZIP" || { echo "download failed"; exit 1; }
  rm -rf "$CACHE/android-35" "$CACHE/platx"
  mkdir -p "$CACHE/platx"
  unzip -q -o "$tmp" -d "$CACHE/platx" || { echo "unzip failed"; exit 1; }
  mv "$CACHE/platx/android-35" "$CACHE/android-35"
  rm -rf "$CACHE/platx" "$tmp"
fi

# name|url. AARs (android libraries) and plain JARs are both supported.
DEPS="
ui|$GBASE/androidx/compose/ui/ui-android/1.7.5/ui-android-1.7.5.aar
foundation|$GBASE/androidx/compose/foundation/foundation-android/1.7.5/foundation-android-1.7.5.aar
foundation-layout|$GBASE/androidx/compose/foundation/foundation-layout-android/1.7.5/foundation-layout-android-1.7.5.aar
material3|$GBASE/androidx/compose/material3/material3-android/1.3.1/material3-android-1.3.1.aar
material-ripple|$GBASE/androidx/compose/material/material-ripple-android/1.7.5/material-ripple-android-1.7.5.aar
icons-core|$GBASE/androidx/compose/material/material-icons-core-android/1.7.5/material-icons-core-android-1.7.5.aar
icons-extended|$GBASE/androidx/compose/material/material-icons-extended-android/1.7.5/material-icons-extended-android-1.7.5.aar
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
coroutines|$MBASE/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.9.0/kotlinx-coroutines-core-jvm-1.9.0.jar
coroutines-android|$MBASE/org/jetbrains/kotlinx/kotlinx-coroutines-android/1.9.0/kotlinx-coroutines-android-1.9.0.jar
"

# A download is only good if it arrives complete AND unpacks. A truncated AAR
# still looks non-empty, so size alone is not a valid cache check.
fetch_ok() { # file
  [ -s "$1" ] || return 1
  case "$1" in
    *.aar) unzip -t "$1" >/dev/null 2>&1 ;;
    *.jar) unzip -t "$1" >/dev/null 2>&1 ;;
    *) return 0 ;;
  esac
}

echo "== fetching androidx/compose jars (cached) =="
while IFS='|' read -r name url; do
  [ -z "${name:-}" ] && continue
  ext="${url##*.}"
  f="$LIBS/$name.$ext"
  if fetch_ok "$f" && [ -s "$CPDIR/$name.jar" ]; then
    echo "  have $name"
    continue
  fi
  rm -f "$f"
  code=$(curl -sL --max-time 180 --retry 2 -o "$f" -w "%{http_code}" "$url")
  if [ "$code" != "200" ] || ! fetch_ok "$f"; then
    echo "  FAIL $name ($code${f:+, bad archive})"; rm -f "$f"; continue
  fi
  # aar -> classes.jar ; a plain jar is used as-is
  if [ "$ext" = "aar" ]; then
    d="$CPDIR/$name.tmp"
    rm -rf "$d" "$CPDIR/$name.jar"
    mkdir -p "$d"
    if unzip -q -o "$f" classes.jar -d "$d" 2>/dev/null && [ -s "$d/classes.jar" ]; then
      mv "$d/classes.jar" "$CPDIR/$name.jar"
    fi
    rm -rf "$d"
  else
    cp "$f" "$CPDIR/$name.jar"
  fi
  echo "  ok   $name"
done <<< "$DEPS"

# Build the classpath from what actually exists (a missing optional dep should
# show up as a compile error, not a broken classpath).
CP="$PLATFORM"
missing=0
while IFS='|' read -r name url; do
  [ -z "${name:-}" ] && continue
  if [ -s "$CPDIR/$name.jar" ]; then
    CP="$CP:$CPDIR/$name.jar"
  else
    echo "  MISSING jar for $name"; missing=$((missing+1))
  fi
done <<< "$DEPS"
if [ "$missing" -gt 0 ]; then
  echo "== $missing dependency jar(s) missing, cannot compile =="
  exit 1
fi

PLUGIN="$KC/lib/compose-compiler-plugin.jar"
if [ ! -f "$PLUGIN" ]; then
  echo "== compose compiler plugin not in $KC/lib =="
  exit 1
fi

# The Gradle file is what someone will actually build with. If it declares a
# different Kotlin version than the one verified here, the verification is
# meaningless for them, so fail loudly.
GRADLE_KOTLIN=$(sed -n 's/.*org\.jetbrains\.kotlin\.android.*version "\([0-9.]*\)".*/\1/p' \
  "$ROOT/manager/build.gradle.kts" | head -1)
if [ -n "$GRADLE_KOTLIN" ] && [ "$GRADLE_KOTLIN" != "$KOTLIN_VERSION" ]; then
  echo "== manager/build.gradle.kts declares Kotlin $GRADLE_KOTLIN but this"
  echo "   script verified $KOTLIN_VERSION - rebuild with KOTLIN_VERSION=$GRADLE_KOTLIN"
  echo "   or update the Gradle file. Refusing to claim a compile that does not"
  echo "   match what the project builds with."
  exit 1
fi

echo "== compiling $(find "$SRC" -name '*.kt' | wc -l) Kotlin files =="
rm -rf "$OUT" && mkdir -p "$OUT"
# shellcheck disable=SC2046
"$KC/bin/kotlinc" \
  -cp "$CP" \
  -nowarn \
  -Xplugin="$PLUGIN" \
  "$SRC"/*.kt "$SRC"/ui/*.kt \
  -d "$OUT" 2>&1 | grep -v '^WARNING' | grep -v '^warning:'

status=${PIPESTATUS[0]}
classes=$(find "$OUT" -name '*.class' 2>/dev/null | wc -l)

if [ "$status" -ne 0 ] || [ "$classes" -eq 0 ]; then
  echo "COMPILE FAILED (exit $status, $classes classes)"
  exit 1
fi

# every screen and entry point must have produced a class
bad=0
for c in MainActivity BootReceiver OmnirootClient \
         ui/StatusAndModulesKt ui/StoreAndAppsKt ui/ActivityScreenKt \
         ui/SettingsScreenKt ui/CreditsScreenKt ui/ComponentsKt \
         ui/ThemeKt ui/OmniIcons; do
  if [ ! -f "$OUT/dev/omniroot/manager/$c.class" ]; then
    echo "  FAIL missing class for $c"; bad=1
  fi
done
if [ "$bad" -ne 0 ]; then
  echo "COMPILE INCOMPLETE"
  exit 1
fi

echo "COMPILE OK: $classes classes from $(find "$SRC" -name '*.kt' | wc -l) files"
