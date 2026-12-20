# Root paths

Every way kernist knows to get root on a device, what it needs, and how honest it
is about what it knows. The authoritative table is `TEMPORARY_ROOT` /
`BOOT_IMAGE_PATHS` in `userspace/kernistd/engines.py`; `Secure.kt` mirrors it and
the suite fails if the two diverge. The Root Radar screen prints this list ranked
for the device it runs on.

## Boot-image routes (need an unlocked bootloader)

| Method | Needs | Gives |
|---|---|---|
| Magisk | unlocked bootloader, patched boot image | systemless root, wide module support |
| KernelSU | unlocked bootloader, patched boot image, GKI kernel | kernel-level su, KernelSU modules |
| APatch | unlocked bootloader, patched boot image, `CONFIG_KALLSYMS` | kernel-level su with a superkey |

These survive a reboot on their own because the patch lives in the boot image.
kernist can inspect, patch and verify the image itself (`Boot image` screen,
`patch/kernist-patch.py`).

## Temporary-root loaders (work with the bootloader *locked*)

These exploit a kernel bug, get uid 0 for the running session, and on success
can hand that to a KernelSU-family manager to load modules. They do not survive
a reboot (Magpie is the exception: it patches and flashes). kernist does not run
them. It matches them against the device and explains the trade-off.

| Method | CVE | Kernel | Notes |
|---|---|---|---|
| GhostLock | CVE-2026-43499 (`rtmutex` UAF) | 5.10-6.12 | app; loads a KernelSU-style module after root |
| Shark | vendor advisory | 4.14-6.6 | vendor SoCs (OnePlus/OPPO/Realme/iQOO); adb/Shizuku |
| DFRoot | CVE-2026-43284 (DirtyFrag) | 5.10-6.12 | app; injects a module then starts the su daemon |
| DirtyFrag | CVE-2026-43284 | 5.10-6.12 | hardened DFRoot fork |
| Magpie | vendor advisory | 4.9-6.12 | MediaTek; patches boot.img, persistent |

Ranges are compared on `(major, minor)` only and are inclusive on both ends:
`6.12.x` is inside GhostLock's range, `6.13.0` is not.

## The tri-state

`available` is `true` (in range), `false` (out of range or bootloader locked) or
`null` (no kernel facts). The UI must never turn `null` into `false`: "I don't
know" and "no" are different answers, and a device with an unreadable kernel is
not a device that cannot be rooted.

## Proof-of-root score

`root_score()` sums one fact per check (100 max): bootloader state, verified
boot, SELinux mode, su reachable, manager installed, module loading, Play
Integrity verdict, patch recency. A check that could not be measured scores 0
and appears in `gaps` with the fix, rather than being averaged away.
