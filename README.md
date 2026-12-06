# Omniroot

A root solution that merges the best of **Magisk**, **KernelSU** and **APatch**
into one coherent project, instead of three forks that fight over `/data/adb`.

**Status: design + working userspace tooling + full module ecosystem.** No
flashable image. See [`docs/scope.md`](docs/scope.md) for exactly what is done.

```
$ ./scripts/test.sh
passed 61, failed 0

$ COMPILE=1 ./scripts/test.sh        # also really compiles the manager app
passed 62, failed 0
```

## The idea in one paragraph

The three projects already share a module format, a directory layout and a
script contract — the ecosystem is one. They differ only in **where root is
enforced**. So: one daemon, one state directory, one manager, one mount engine,
and the privilege backend becomes a **plugin**. A device gets the best backend it
can support; the manager does not care which.

| Backend | Model | Selected when |
|---|---|---|
| `app_profile` | KernelSU: per-app uid/gid/caps/SELinux enforced in kernel | GKI kernel 5.10 – 6.18, LKM available |
| `kernelpatch` | APatch: kernel binary patched, KPM loadable | arm64 kernel 3.18 – 6.12 with `CONFIG_KALLSYMS=y` |
| `userspace` | Magisk: daemon-only enforcement | anything else, always works |

## The manager app

Material 3, navigation drawer **and** bottom bar, dark/light palette derived from
the three upstreams, adaptive vector launcher icon (no binary assets).

| Screen | What it does |
|---|---|
| **Status** | Which backend this device got, its real capabilities, bootloop guard state, live mount plan |
| **Modules** | Installed modules with enable/disable, mount points, script counts |
| **Store** | Browse module repositories, search, install, per-module update, update-all |
| **Apps** | Root grants with uid, SELinux context, capabilities, revoke |
| **Activity** | Audit trail of every state change, filterable, newest first |
| **Settings** | Switch backend, manage repositories, migrate from Magisk/KernelSU/APatch |
| **Credits** | Provenance and licence split, per feature |

The app talks to the daemon over one JSON contract
(`OmnirootClient.kt`). To go native, replace `exec()` with binder calls or the
ioctls in `kernel/omniroot.h` — no other file changes.

`BootReceiver` counts the boot and marks a healthy one good, so the bootloop
protection survives a reboot cycle without the user touching anything.

## Module ecosystem

Full Magisk-compatible lifecycle, not a stub:

- **Repository indexes** — any `modules.json` shape (`modules[]`, `zipUrl` /
  `download` / `zip` aliases, `sha256`, `versionCode`), cached per repo
- **Install safety** — size caps, zip-bomb guard, path-traversal rejection,
  `module.prop` validation, id whitelist, mandatory SHA-256 verification
- **Updates** — `versionCode`-aware comparison, per-module and update-all
- **Bootloop protection** — counts boots, snapshots the enabled set at each
  healthy boot, quarantines new/updated modules after N failures, logs it
- **Mount planning** — overlay vs stacked-overlay per mount point, conflict
  detection, no metamodule required (ADR-002)
- **Migration** — import modules and root grants from Magisk, KernelSU or APatch
- **Activity log** — every mutation (install, enable, grant, backend switch,
  migration, quarantine) appended to `logs/events.jsonl` and readable through
  `omnirootd events`, which is what the app's Activity screen renders

## What actually runs today

```bash
# which backend will a given boot image get?
./patch/omniroot-patch.py plan boot.img --kernel 5.10.198

# inspect / patch / verify a boot image (header v0–v4)
./patch/omniroot-patch.py inspect boot.img
./patch/omniroot-patch.py patch   boot.img -o patched.img
./patch/omniroot-patch.py verify  patched.img

# module ecosystem
./userspace/omnirootd/omnirootd.py --root /tmp/st init
./userspace/omnirootd/omnirootd.py --root /tmp/st repo add alt \
      --url https://raw.githubusercontent.com/Magisk-Modules-Alt-Repo/json/main/modules.json
./userspace/omnirootd/omnirootd.py --root /tmp/st repo refresh
./userspace/omnirootd/omnirootd.py --root /tmp/st store updates
./userspace/omnirootd/omnirootd.py --root /tmp/st store update-all
./userspace/omnirootd/omnirootd.py --root /tmp/st boot start   # bootloop guard
./userspace/omnirootd/omnirootd.py --root /tmp/st events        # activity feed

# the whole suite, no device required
./scripts/test.sh
```

## Layout

```
docs/      design.md · decisions.md (ADRs) · scope.md · merging.md
patch/     boot image inspector/patcher + backend selection (runs on a PC)
userspace/ omnirootd reference daemon + store.py (repos, safety, boot guard)
kernel/    ABI contract (omniroot.h) + per-backend build notes
manager/   Kotlin/Compose app: drawer + bottom nav, 7 screens, adaptive icon
modules/   converter from Magisk/KernelSU/APatch modules
scripts/   test suite + Kotlin structural checker + daemon/app contract checker
           + real-compile script + synthetic boot images
toolchain/ what a device build needs
```

## The honest gaps

1. **`kernel/` is not compiled.** KPM/SUSFS are kernel C needing a matching
   kernel tree, NDK and a brickable device. `docs/scope.md` estimates 6–12 months
   for one experienced root developer and lists the six steps.
2. **The app is not built into an APK.** There is no Android SDK or Gradle on the
   machine it was written on, so there is no `aapt2`, no DEX, no packaging.
   Everything that a build actually validates in *code* is covered though: the
   app genuinely compiles with the real Kotlin compiler against the real Android
   platform jar, the real Compose/AndroidX jars and the real Compose compiler
   plugin — 117 classes from 11 files, verified by `scripts/check-compile.sh`.
   That found two real bugs a structural checker passed. The remaining step to an
   APK is `./gradlew :app:assembleDebug` on a machine with the SDK.

## Licence

Kernel parts GPL-2.0-only; everything else GPL-3.0-or-later. Mirrors upstream
provenance (KernelSU's split; APatch and Magisk are GPL-3.0).

