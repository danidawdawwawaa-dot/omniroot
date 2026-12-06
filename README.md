# Omniroot

A root solution that merges the best of **Magisk**, **KernelSU** and **APatch**
into one coherent project, instead of three forks that fight over `/data/adb`.

**Status: design + working userspace tooling.** No flashable image. See
[`docs/scope.md`](docs/scope.md) for exactly what is and is not done.

```
$ ./scripts/test.sh
passed 33, failed 0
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

## What is taken from each

**Magisk** — module ecosystem and mount engine; built-in Zygisk; patch-any-image
ergonomics; clean reversibility.

**KernelSU** — per-app App Profile enforced in-kernel (the correct security
model); root invisible to non-granted apps by construction; LKM mode for
OTA-friendly installs; the best manager UX.

**APatch** — no kernel source needed (patch the kernel inside `boot.img`);
KPM kernel modules with inline and syscall-table hooks; SELinux bypass without
editing SELinux context; widest kernel range.

**Rejected** — APatch's user-chosen SuperKey (replaced with a per-boot ephemeral
secret), three separate daemons, metamodules as a prerequisite.

## What actually runs today

```bash
# which backend will a given boot image get?
./patch/omniroot-patch.py plan boot.img --kernel 5.10.198

# inspect / patch / verify a boot image (header v0–v4)
./patch/omniroot-patch.py inspect boot.img
./patch/omniroot-patch.py patch   boot.img -o patched.img
./patch/omniroot-patch.py verify  patched.img

# the daemon's contract: grants, modules, mount planning, migration
./userspace/omnirootd/omnirootd.py selftest
./userspace/omnirootd/omnirootd.py --root /tmp/st init
./userspace/omnirootd/omnirootd.py --root /tmp/st module install ./some-module.zip
./userspace/omnirootd/omnirootd.py --root /tmp/st mount-plan
./userspace/omnirootd/omnirootd.py --root /tmp/st migrate magisk --from /mnt/data/adb/magisk

# bring an upstream module onto omniroot (reports what changed and why)
./modules/convert.py ./extracted-module -o ./converted

# full test suite, no device required
./scripts/test.sh
```

## Layout

```
docs/      design.md · decisions.md (ADRs) · scope.md · merging.md
patch/     boot image inspector/patcher + backend selection (runs on a PC)
userspace/ omnirootd reference daemon: grants, modules, mount plan, migrate
kernel/    ABI contract (omniroot.h) + per-backend build notes
manager/   Kotlin/Compose manager skeleton wired to the daemon contract
modules/   converter from Magisk/KernelSU/APatch modules
scripts/   synthetic boot image builder + test suite
toolchain/ what a device build needs
```

## The honest gap

`kernel/` is an ABI contract with build notes, not compiled code. KPM and SUSFS
are kernel C that needs a matching kernel tree, NDK, and a device that can be
bricked. `docs/scope.md` estimates 6–12 months for one experienced root developer
to reach a device-booting release, and lists the exact six steps.

Everything in the left column of that table — image patching, backend prediction,
grants, module lifecycle, mount planning, migration, module conversion — is
working and tested here.

## Licence

Kernel parts GPL-2.0-only; everything else GPL-3.0-or-later. Mirrors upstream
provenance (KernelSU's split; APatch and Magisk are GPL-3.0).
