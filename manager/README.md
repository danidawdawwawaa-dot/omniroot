# Omniroot Manager (Compose skeleton)

Shows the merged manager surface: one app that manages Magisk-style modules,
KernelSU-style App Profiles and APatch-style KPMs, and displays which backend
this device got.

Not buildable here (needs Gradle + Android SDK), but the contract to `omnirootd`
is real: every screen below reads the same JSON the daemon emits.

## Files

- `app/build.gradle.kts` — Kotlin + Compose + no exotic deps
- `app/src/main/AndroidManifest.xml`
- `app/src/main/java/dev/omniroot/manager/MainActivity.kt`
- `app/src/main/java/dev/omniroot/manager/OmnirootClient.kt` — the daemon client
- `app/src/main/java/dev/omniroot/manager/Screens.kt` — Home / Modules / Apps / KPM

## Where the real work goes

`OmnirootClient` is the only file that needs replacing to talk to the real
kernel: it currently shells out to the daemon binary and parses JSON, which is
exactly what the reference `omnirootd` emits. Swap the transport for binder or
the ioctls in `kernel/omniroot.h` and the UI does not change.

## Screens

| Screen | Backed by | Provenance |
|---|---|---|
| Home — backend, kernel, Zygisk state | `omnirootd backend get`, `/health` | new |
| Modules — install/enable/disable/remove | `omnirootd module list` | Magisk contract |
| Apps — per-app uid/gid/caps/SELinux | `omnirootd grants` | KernelSU App Profile |
| KPM — load/unload kernel modules | `omnirootd` + `OMNIROOT_IOC_KPM_LOAD` | APatch KPM |
| Migrate — import from magisk/ksu/ap | `omnirootd migrate` | new |

Deliberately absent: a SuperKey field. That is ADR-004.
