# Omniroot

A root solution that merges the best of **Magisk**, **KernelSU** and **APatch**
into one coherent project, instead of three forks that fight over `/data/adb`.

**Status: design + working userspace tooling + full module ecosystem + a real,
signed manager APK.** No flashable boot image yet — that is the kernel work, and
[`docs/scope.md`](docs/scope.md) says plainly how far off it is.

```
$ ./scripts/test.sh
passed 75, failed 0

$ COMPILE=1 ./scripts/test.sh        # + real compile, + real APK build
passed 79, failed 0
```

## Get the app

```bash
./scripts/build-apk.sh          # -> dist/omniroot-manager-debug.apk (6.8 MB)
```

No Android SDK, no Gradle and no device needed — the script downloads a JRE-sized
toolchain once (~350 MB) and drives the real `aapt2` → `kotlinc` + Compose plugin
→ `d8` → `zipalign` → `apksigner` pipeline itself. Then:

```bash
adb install dist/omniroot-manager-debug.apk
```

It is signed with a **self-signed debug key** — fine for sideloading and testing,
not for a release. The app opens and says "daemon not reachable" when `omnirootd`
is not installed; it does not crash.

## The idea in one paragraph

The three projects already share a module format, a directory layout and a
script contract — the ecosystem is one. They differ only in **which layer of the
problem each one solved**. So: one manager app, all three of their daemons
running **at once**, and their real code vendored under `vendor/` rather than
reimplemented ([ADR-009](docs/decisions.md)).

The integration point is a small supervisor (`userspace/omnirootd/supervisor.py`):
it starts `apd`, then `ksud`, then `magiskd`, and composes what they report. It
never claims a layer is enforced unless that layer's daemon is actually running —
"installed" and "running" are kept as separate facts on purpose.

Magisk, KernelSU and APatch are not three answers to one question. They are three
different answers:

| Layer | The problem it solves | Provided by |
|---|---|---|
| `grants` | How the kernel knows an app is allowed — per-app uid/gid/capabilities/SELinux at the syscall boundary | **KernelSU** |
| `kernel` | How to load kernel code on a locked-down GKI kernel — KPM modules, kernel binary patching | **APatch** |
| `mount` | How to replace files under `/system` without touching it — overlayfs/bind mounts | **omniroot** (was Magisk's job) |

A device runs every layer it can support. The result is reported as a **mode**:

| Mode | Meaning |
|---|---|
| `merged` | all three layers — strictly more capable than any single upstream |
| `partial` | some layers; the stack works and can do more |
| `single` | one layer |
| `none` | no layers |

There is no "pick one" and no fallback. `userspace` is not a degraded
`app_profile` — it is the filesystem layer, which the other two both still need.
See [ADR-008](docs/decisions.md).

## The manager app

Material 3, navigation drawer **and** bottom bar, dark/light palette derived from
the three upstreams, adaptive vector launcher icon (no binary assets).

| Screen | What it does |
|---|---|
| **Status** | Every merged layer and who provides it, what the merge unlocks, bootloop guard state, live mount plan |
| **Modules** | Installed modules with enable/disable, mount points, script counts |
| **Store** | Browse module repositories, search, install, per-module update, update-all |
| **Apps** | Root grants with uid, SELinux context, capabilities, revoke |
| **Activity** | Audit trail of every state change, filterable, newest first |
| **Settings** | Enable/disable individual layers, manage repositories, migrate from Magisk/KernelSU/APatch |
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
- **Activity log** — every mutation (install, enable, grant, layer change,
  migration, quarantine) appended to `logs/events.jsonl` and readable through
  `omnirootd events`, which is what the app's Activity screen renders

## What actually runs today

```bash
# which layers does a given boot image support?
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
patch/     boot image inspector/patcher + layer detection (runs on a PC)
userspace/ omnirootd reference daemon + store.py + supervisor.py (the merge)
kernel/    ABI contract (omniroot.h) + per-layer build notes
manager/   Kotlin/Compose app: drawer + bottom nav, 7 screens, adaptive icon
dist/      build output (gitignored) - the signed debug APK lives here
modules/   converter from Magisk/KernelSU/APatch modules
vendor/    Magisk + KernelSU + APatch source, byte-exact at pinned commits
scripts/   test suite + Kotlin structural checker + daemon/app contract checker
           + real-compile script + APK builder + synthetic boot images
toolchain/ what a device build needs
```

## The honest gaps

1. **`kernel/` is not compiled.** KPM/SUSFS are kernel C needing a matching
   kernel tree, NDK and a brickable device. `docs/scope.md` estimates 6–12 months
   for one experienced root developer and lists the six steps. **This is the one
   thing between this repo and a phone that actually gets root.**
2. **There is no flashable image.** `omniroot-patch` can inspect and patch a boot
   image header, but nothing in `kernel/` is loadable yet, so there is nothing
   useful to flash.
3. **The APK is debug-signed and unminified.** It builds and installs, but a
   release build wants R8 shrinking and a real signing key. The build script is
   deliberately plain `d8` rather than R8 so it has no dependency on a shrinking
   config.

## Publishing a release

```bash
export GH_TOKEN=ghp_...        # repo scope, or put it in
                               # ~/.config/omniroot/github-token (chmod 600)
./scripts/publish.sh --dry-run # print what it would do, no network
./scripts/publish.sh           # creates the repo, pushes, releases the APK
```

It refuses to run if the tests fail, never writes the token into `.git/config`
or a remote URL (GIT_ASKPASS instead), and re-running replaces the release for
that version rather than failing.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Short version: the kernel backend is the
work that matters, and checks are not to be loosened.

## Licence

Kernel parts GPL-2.0-only; everything else GPL-3.0-or-later. Mirrors upstream
provenance (KernelSU's split; APatch and Magisk are GPL-3.0). The full GPL-3
text is in [LICENSE](LICENSE).

