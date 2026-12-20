# Kernist

A root solution that merges the best of **Magisk**, **KernelSU** and **APatch**
into one coherent project, instead of three forks that fight over `/data/adb`.

**Status: design + working userspace tooling + full module ecosystem + a real,
signed manager APK that patches boot images on the phone.** No flashable boot
image yet — that is the kernel work, and [`docs/scope.md`](docs/scope.md) says
plainly how far off it is.

```
$ ./scripts/test.sh
passed 149, failed 0

$ COMPILE=1 ./scripts/test.sh        # + real compile, + real APK build
passed 163, failed 0
```

## Get the app

```bash
./scripts/build-apk.sh          # -> dist/kernist-manager-debug.apk (9.0 MB)
```

No Android SDK, no Gradle and no device needed — the script downloads a JRE-sized
toolchain once (~350 MB) and drives the real `aapt2` → `kotlinc` + Compose plugin
→ `d8` → `zipalign` → `apksigner` pipeline itself. Then:

```bash
adb install dist/kernist-manager-debug.apk
```

It is signed with a **self-signed debug key** — fine for sideloading and testing,
not for a release. The key lives in `~/.config/kernist/` and is never regenerated
silently, because a new key makes every installed copy refuse the update
(`INSTALL_FAILED_UPDATE_INCOMPATIBLE`).

On a stock unrooted phone the app opens and does three things for real: it
patches a boot image you pick with the system file picker, it signs and verifies
superkey requests, and it plans hiding. Everything that needs root says so:
`daemon not installed`, `present, not enforced`.

## The idea in one paragraph

The three projects already share a module format, a directory layout and a
script contract — the ecosystem is one. They differ only in **which layer of the
problem each one solved**. So: one manager app, all three of their daemons
running **at once**, and their real code vendored under `vendor/` rather than
reimplemented ([ADR-009](docs/decisions.md)).

The integration point is one supervisor (`userspace/kernistd/`) that owns three
**capability domains** — `grants` (KernelSU), `kernel` (APatch), `mount`
(Magisk) — and treats the upstreams as *engines* behind that boundary rather than
three peer daemons to co-ordinate ([ADR-010](docs/decisions.md)). That is what
collapses three deny-lists into one hiding checklist and three authorisation
paths into one superkey. It never claims a domain is enforced unless it actually
can be on that device: "installed" and "running" stay separate facts.

Magisk, KernelSU and APatch are not three answers to one question. They are three
different answers:

| Layer | The problem it solves | Provided by |
|---|---|---|
| `grants` | How the kernel knows an app is allowed — per-app uid/gid/capabilities/SELinux at the syscall boundary | **KernelSU** |
| `kernel` | How to load kernel code on a locked-down GKI kernel — KPM modules, kernel binary patching | **APatch** |
| `mount` | How to replace files under `/system` without touching it — overlayfs/bind mounts | **Magisk** |

A device runs every layer it can support. The result is reported as a **mode**:

| Mode | Meaning |
|---|---|
| `merged` | all three layers — strictly more capable than any single upstream |
| `partial` | some layers; the stack works and can do more |
| `single` | one layer |
| `none` | no layers |

There is no "pick one" and no fallback. The old `userspace` name is not a
degraded `app_profile` — it is the filesystem layer, which the other two both
still need. The legacy names still work in the JSON contract as aliases; they no
longer mean "choose one". See [ADR-008 and ADR-010](docs/decisions.md).

## The manager app

Material 3, navigation drawer **and** bottom bar, dark/light palette derived from
the three upstreams, adaptive vector launcher icon (no binary assets).

| Screen | What it does |
|---|---|
| **Status** | Every merged domain and which engine provides it, what the merge unlocks, bootloop guard state, live mount plan |
| **Modules** | Installed modules with enable/disable, mount points, script counts |
| **Store** | Browse module repositories, search, install, per-module update, update-all |
| **Apps** | Root grants with uid, SELinux context, capabilities, revoke |
| **Per-app** | Every app in one row: root, hidden, a computed verdict (`protected` only when hiding is actually enforceable), and one-tap **Protect** (maximum profile + deny) |
| **Boot image** | Import a `boot.img`, inspect header v0–v4, see the plan, patch to a new file, verify. Never overwrites the input |
| **Hiding** | One checklist over 10 vectors, 12 profiles (one per ecosystem tool: MagiskHide, Zygisk, Shamiko, APatch, SUSFS), denylist add/allow (picked from installed apps), and an honest "not enforcing" when there are no targets |
| **Identity** | What this device leaks: an 8-vector audit with unmeasured vectors reported as such, and personas that are recorded intent (never claimed as enforced) |
| **Integrity** | Play Integrity levels, the Google-targeted prop values, bootloader tells |
| **Gaming** | Performance profiles for games |
| **Game Mode** | One tap applies all gaming optimizations at once |
| **Builder** | Custom ROM maker and kernel maker: reads this device (props, kernel release, arch), picks a base/source, generates the build project with a retrying `build.sh`. GSI and GKI are offered too — explicitly labelled as the generic routes, not custom ones |
| **Clock** | CPU governor and frequency |
| **Tweaks** | Kernel/sysctl knobs |
| **Superkey** | Sign a body, verify it, watch a changed body get rejected, rotate the per-boot key |
| **Activity** | Audit trail of every state change, filterable, newest first |
| **Settings** | Enable/disable individual layers, manage repositories, migrate from Magisk/KernelSU/APatch |
| **Credits** | Provenance and licence split, per feature |

The app talks to the daemon over one JSON contract
(`KernistClient.kt`). To go native, replace `exec()` with binder calls or the
ioctls in `kernel/kernist.h` — no other file changes.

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
  `kernistd events`, which is what the app's Activity screen renders

## What actually runs today

```bash
# which layers does a given boot image support?
./patch/kernist-patch.py plan boot.img --kernel 5.10.198

# inspect / patch / verify a boot image (header v0–v4)
./patch/kernist-patch.py inspect boot.img
./patch/kernist-patch.py patch   boot.img -o patched.img
./patch/kernist-patch.py verify  patched.img

# the same superkey / hiding / ecosystem engine the app uses
./userspace/kernistd/kernistd.py --root /tmp/st superkey sign --body b
./userspace/kernistd/kernistd.py --root /tmp/st hide profile strict
./userspace/kernistd/kernistd.py --root /tmp/st ecosystem

# root presets, per-app kernel flags, and the ecosystem tooling map
./userspace/kernistd/kernistd.py --root /tmp/st root status
./userspace/kernistd/kernistd.py --root /tmp/st root set minimal
./userspace/kernistd/kernistd.py --root /tmp/st root kernel hide_modules umount
./userspace/kernistd/kernistd.py --root /tmp/st toolkit

# custom ROM maker / kernel maker: device snapshot, plan, then a build project
./userspace/kernistd/kernistd.py --root /tmp/st rom device
./userspace/kernistd/kernistd.py --root /tmp/st rom plan gaming
./userspace/kernistd/kernistd.py --root /tmp/st rom build gaming --out /tmp/rom
./userspace/kernistd/kernistd.py --root /tmp/st kernel-build sources
./userspace/kernistd/kernistd.py --root /tmp/st kernel-build build android-common --out /tmp/kernel

# advanced settings: CPU/GPU governors + clocks, I/O, zram, TCP, clock exposure.
# --set is repeatable and validated; the project gets a guarded tune.sh and the
# kernel fragment gets the CONFIG_ symbols the chosen values need.
./userspace/kernistd/kernistd.py --root /tmp/st rom advanced
./userspace/kernistd/kernistd.py --root /tmp/st rom build gaming \
      --set cpu_governor=performance --set gpu_max_mhz=900 --out /tmp/rom
./userspace/kernistd/kernistd.py --root /tmp/st kernel-build build gki \
      --set tcp_congestion=bbr --set expose_clocks=on --out /tmp/kernel

# module ecosystem
./userspace/kernistd/kernistd.py --root /tmp/st init
./userspace/kernistd/kernistd.py --root /tmp/st repo add alt \
      --url https://raw.githubusercontent.com/Magisk-Modules-Alt-Repo/json/main/modules.json
./userspace/kernistd/kernistd.py --root /tmp/st repo refresh
./userspace/kernistd/kernistd.py --root /tmp/st store updates
./userspace/kernistd/kernistd.py --root /tmp/st store update-all
./userspace/kernistd/kernistd.py --root /tmp/st boot start   # bootloop guard
./userspace/kernistd/kernistd.py --root /tmp/st events        # activity feed

# the whole suite, no device required
./scripts/test.sh
```

## Layout

```
docs/      design.md · decisions.md (ADRs) · scope.md · merging.md
patch/     boot image inspector/patcher + layer detection (runs on a PC)
userspace/ kernistd reference daemon + store.py + supervisor.py (the merge)
kernel/    ABI contract (kernist.h) + per-layer build notes
manager/   Kotlin/Compose app: drawer + bottom nav, 19 screens, adaptive icon,
           boot-image engine (BootImage.kt) + superkey/hiding engine (Secure.kt)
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
2. **There is no flashable image.** `kernist-patch` can inspect and patch a boot
   image header, but nothing in `kernel/` is loadable yet, so there is nothing
   useful to flash.
3. **The APK is debug-signed and unminified.** It builds and installs, but a
   release build wants R8 shrinking and a real signing key. The build script is
   deliberately plain `d8` rather than R8 so it has no dependency on a shrinking
   config.

## Publishing a release

```bash
export GH_TOKEN=ghp_...        # repo scope, or put it in
                               # ~/.config/kernist/github-token (chmod 600)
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

