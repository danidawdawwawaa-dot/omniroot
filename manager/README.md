# Omniroot Manager

Material 3 app, one surface for all three root models.

## Screens and navigation

- **Bottom bar** — Status, Modules, Store, Apps (the four used constantly)
- **Drawer** — everything above plus Settings and Credits, each with a one-line
  hint so the drawer is self-explanatory
- **Snackbar** — every daemon failure surfaces as a message; nothing fails silently

| Screen | Content |
|---|---|
| Status | backend chip (colour-coded per upstream), capability matrix, health counters, bootloop guard card with "mark this boot healthy", live mount plan |
| Modules | per-module card: status dot, version/mount/script chips, enable switch |
| Store | search field, refresh, update-all, per-repo entries with installed/update/chip state |
| Apps | grants with uid, SELinux, caps, revoke button |
| Activity | audit trail, filter chips (All / Installs / Grants / Quarantine), newest first |
| Settings | backend radio group with descriptions, repository add/remove, migration from Magisk/KernelSU/APatch, about |
| Credits | provenance table and licence split |

## Design

`ui/Theme.kt` derives the palette from the three upstreams: Magisk green
`#00AF9C` (primary), KernelSU blue `#3D7BFF` (secondary), APatch orange `#FF7A2F`
(tertiary), with a dark teal node `#6FF7E4` for the merge itself. `backendColor()`
returns the matching colour for a backend id so the Status screen reads at a
glance.

The launcher icon is an adaptive vector (no PNGs): three arcs in the upstream
colours converging on one node — the merge, literally.

## Architecture

```
MainActivity.kt        drawer + bottom bar + snackbar shell, Destination enum
BootReceiver.kt        BOOT_COMPLETED: boot counter + mark healthy (bootloop protect)
OmnirootClient.kt      the only file that talks to omnirootd (JSON contract)
ui/Theme.kt            colour scheme + backendColor()
ui/OmniIcons.kt        single source of iconography
ui/Components.kt       Chip (tappable), DetailRow, SectionHeader, StatusDot, EmptyState
ui/StatusAndModules.kt Status + Modules screens
ui/StoreAndApps.kt     Store + Apps screens
ui/ActivityScreen.kt   audit trail with filter chips
ui/SettingsScreen.kt   backend, repos, migration, about
ui/CreditsScreen.kt    provenance
```

## Building

```bash
# needs Android SDK 35 + JDK 17 (not installed on the machine this was written on)
cd manager
gradle wrapper --gradle-version 8.9   # once
./gradlew :app:assembleDebug
```

`minSdk 30` because the LKM/init_boot paths need Android 11+. The daemon binary
is expected at `/data/adb/omniroot/omnirootd`; the app shells out to it with
`--root /data/adb/omniroot`. Replace `OmnirootClient.exec()` with binder or the
ioctls in `kernel/omniroot.h` to drop the process hop.

## Verifying without a compile

```bash
python3 ../scripts/check-kotlin.py     # structure of the Kotlin
python3 ../scripts/check-contract.py   # daemon JSON vs what this client parses
../scripts/check-compile.sh            # a REAL compile (see below)
```

**`check-compile.sh` actually compiles the app.** No Android SDK is needed: it
fetches the Kotlin compiler, the Android platform 35 jar and the Compose/AndroidX
jars once into `~/.cache/omniroot-toolchain` (~340 MB), then runs `kotlinc` with
the Compose compiler plugin over every source file. 117 classes from 11 files.
It caught two real bugs that all the static checks passed:

- `it !in ("a", "b")` on a `Sequence<String>` — a tuple is not a set
- `import androidx.compose.foundation.layout.weight` — `weight` is a `RowScope`
  member, not an importable top-level function

What a real compile cannot cover: `aapt2` resource compilation, DEX, APK
packaging, manifest merging. For those, `./gradlew :app:assembleDebug` with the
SDK installed is still required.

`check-kotlin.py` is the fast structural pass (no downloads): brace/paren
balance (string- and comment-aware), unused imports, dead private composables,
every `Destination` wired to a screen, every referenced screen function defined,
gradle/manifest/res files present, every `android:name` in the manifest resolving
to a real Kotlin class (a declared receiver with no class is an install-time
crash), and every permission used in code being declared.

`check-contract.py` is the important one for `OmnirootClient.kt`: it runs the
real daemon and asserts every field this client reads is actually emitted. A
renamed key would otherwise compile fine and silently render as `0` or `""` —
`optString("versionCode")` on a daemon emitting `version_code` gives no error,
just an empty screen. All three are negative-tested: breaking the thing they
check makes them fail.
