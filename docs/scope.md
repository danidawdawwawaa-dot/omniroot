# Scope — what this is, and what it is not

## Is

- A **design and reference implementation** of a merged Android root solution:
  best features of Magisk + KernelSU + APatch under one daemon, one state dir,
  one manager, one module contract, with a swappable privilege backend.
- Working, testable userspace code: boot-image **inspector/patcher**, **backend
  detection**, **grant database**, **module lifecycle**, **mount planner**,
  **migrator** for all three upstream layouts, and a **module ecosystem**
  (repository indexes, verified install, updates, bootloop quarantine, activity
  log).
- A **manager app** (Kotlin/Compose): seven screens, drawer + bottom bar,
  adaptive vector icon, boot receiver. It **compiles** with the real Kotlin
  compiler, Android platform jar and Compose compiler plugin
  (`scripts/check-compile.sh`, 117 classes), but is **not packaged into an APK** —
  no Android SDK, so no aapt2/DEX/packaging on the machine it was written on.

## Is not

- A flashable, device-booting release. There is no Android device, NDK, kernel
  tree or `magiskboot` on the machine this was written on.
- A reimplementation of KernelPatch or SUSFS. Those are kernel C with per-KMI
  fragility; `kernel/` specifies the ABI and stops there.
- Free of upstream maintenance. ADR-005 means inheriting the Zygisk burden, and
  ADR-010 means keeping three engines building behind one supervisor.

## To go from here to a phone that boots

1. **Toolchain** (`toolchain/setup.md`): Android NDK r27+, `aarch64-linux-gnu-`
   GCC or clang, `magiskboot` from Magisk v31.1 for unpack/repack validation.
2. **A sacrificial device + its stock `boot.img`/`init_boot.img`.** Use
   `patch/kernist-patch inspect` first; it reports the backend the device will
   get before anything is flashed.
3. **Kernel side, per KMI.** For `app_profile`: take the KernelSU v3.3.1 LKM
   source for your KMI and port the `Backend` ABI shim. For `kernelpatch`: take
   KernelPatch and replace SuperKey with the ephemeral-secret handshake (ADR-004).
   For `userspace` on old devices: nothing to build.
4. **Ramdisk init hook** (`userspace/init-hook.md`): the pre-`zygote` entry point
   that starts `kernistd` and does the Zygisk load.
5. **Validate the three risky interactions**, in this order:
   module mounting vs existing metamodules (ADR-002 conflict detection),
   Zygisk vs kernel-level SUSFS, KPM vs SELinux bypass on the same device.
6. **Then** test on the device: patch → flash → boot → module install →
   Play Integrity → OTA-to-inactive-slot.

Steps 3–5 are the 6–12 month estimate. Steps 1–2 are an afternoon once the
device and NDK are present.

## Hard constraints discovered while writing this

- A device can only run **one** of the three upstreams at a time: KernelSU's and
  APatch's module mounting conflicts with Magisk's magic mount. Kernist avoids
  this by owning mounting itself (ADR-002) — but it must actively *detect and
  refuse* to co-exist with a leftover upstream install.
- **Play Integrity** on Android 13+ needs a locked bootloader (hardware-backed).
  No root solution changes that. Nothing here claims otherwise.
- **Samsung Knox**: KernelSU needs GKI mode; APatch does not support it.
  Kernist inherits that: `app_profile` in GKI mode or `userspace`, never
  `kernelpatch` on Knox without separate work.
- APatch's kernel range stops at **6.12**; KernelSU reaches **6.18**. A device on
  6.13–6.18 can only use `app_profile`, never `kernelpatch`. The inspector reports this.
