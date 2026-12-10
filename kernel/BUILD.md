# Kernel side — what to build and why it is not built here

`kernist.h` is the ABI. This file is the honest build note.

## Why nothing in `kernel/` is compiled

Compiling it needs, per device:

1. Android NDK r27+ or a matching `aarch64-linux-gnu-gcc`, and `clang` with
   kernel BPF support for GKI.
2. **The kernel tree matching your exact KMI** (e.g. `android12-5.10-9`,
   `android13-5.15-11`). Backend code must be built *against* that tree — a
   kernel module from a different KMI will refuse to load or, worse, load and
   corrupt state.
3. For `app_profile`: KernelSU v3.3.1's kernel sources for that KMI, ported onto
   `struct kernist_backend_ops`.
4. For `kernelpatch`: KernelPatch, with the SuperKey path replaced by
   `KERNIST_IOC_SESSION` (ADR-004).
5. A sacrificial device. Every one of these can brick a phone.

None of those exist on the machine this was written on (no NDK, no clang, no
kernel tree, no device). Claiming a build would be lying, so `kernel/` ships the
contract only.

## Per-backend work, in order of payoff

### `userspace` (0 kernel work)
Already fully specified. `kernistd` enforces grants in userspace exactly as
`magiskd` does. Works on any kernel ≥ 3.x. This is what the reference
implementation in `userspace/` models, and it is why the project is useful
before any C exists.

### `app_profile` (KernelSU port, ~2–4 weeks for one developer)
- Take KernelSU v3.3.1 `kernel/` for the target KMI.
- Implement `grant`, `revoke`, `set_profile`, `caps` on top of its existing
  appid manager. The logic already exists; this is an adapter.
- Register with `kernist_register_backend()`.
- Keep KernelSU's LKM packaging so `init_boot` patching still applies.
- Port the `hide` path (per-app module unmount) and set
  `KERNIST_CAP_HIDE`.

### `kernelpatch` (APatch port, ~3–6 weeks)
- Take KernelPatch.
- **Delete the SuperKey check.** Replace with: kernel generates
  `secret[32]` at boot, returns it once via `KERNIST_IOC_SESSION` to the first
  caller whose signer matches the provisioned manager cert, then the ioctl is
  refused for every subsequent caller until reboot. This is the only
  non-upstream security change and it is deliberate (ADR-004).
- Wire KPM load/unload to its existing KPM loader; set `KERNIST_CAP_KPM`.
- Set `KERNIST_CAP_EPHEMERAL_KEY`.

### SUSFS (optional, ~1 week)
- Weak-link against `kernist_susfs` (already declared in the header).
- Expose `set_sus_path` / `add_sus_mount` / `hide_sus_mnts_for_non_su` through
  the `app_profile` backend, which is where KSUN/SukiSU put them.
- A kernel without SUSFS must still link — hence the weak symbol.

## Build commands (once a tree exists)

```bash
# GKI LKM, kernel 5.10 android12
export KMI=android12-5.10-9
make -C "$KDIR" M="$PWD/kernel" ARCH=arm64 LLVM=1 \
     CONFIG_KERNIST_APP_PROFILE=y modules

# non-GKI arm64, built into the kernel
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
     O=out kernist_defconfig
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O=out -j4
```

`-j4` is deliberate: the i5-6500 has 4 threads. A full arm64 kernel build on
this box is roughly 40–70 minutes.

## What to verify before flashing anything

1. `kernist-patch plan boot.img --kernel $(uname -r)` says which backend you get.
2. The module in `kernel/` loads on the device with `insmod` and `dmesg` shows
   the registered backend name.
3. `kernistd backend get` on the device matches that name.
4. Only then patch and flash — and keep the stock `boot.img` on disk.
