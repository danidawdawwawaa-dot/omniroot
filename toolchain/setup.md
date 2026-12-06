# toolchain — what a device build needs

Not installed on this machine. Listed so the next step is unambiguous.

## Required

| Tool | Why | Install |
|---|---|---|
| Android NDK r27+ | arm64 clang for kernel modules and the daemon | `sdkmanager "ndk;27.0.12077973"` |
| `aarch64-linux-gnu-gcc` | non-GKI kernel builds | `sudo dnf install -y gcc-aarch64-linux-gnu` |
| `clang` + `llvm` | GKI builds (`LLVM=1`) | `sudo dnf install -y clang llvm` |
| `magiskboot` | unpack/repack validation against the real tool | from Magisk v31.1 APK: `assets/boot_patch.sh`, `libmagiskboot.so` |
| kernel tree per KMI | the actual build | `git clone https://android.googlesource.com/kernel/common -b android12-5.10` |
| Android SDK + JDK 17 | manager app | `sdkmanager "platforms;android-35"`, `sudo dnf install -y java-17-openjdk-devel` |
| Gradle 8.7+ | manager app | `sdkmanager`/wrapper |

## This machine's reality

```
disk: 80 GB free   -> enough for one kernel tree (~2 GB) + one build (~15 GB)
ram:  8 GB         -> arm64 kernel build needs 4-8 GB; use -j2 and swap
cpu:  i5-6500 4c   -> a full arm64 kernel build is ~40-70 min, not 5
```

Add swap before any kernel build:

```bash
sudo fallocate -l 8G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
```

## Order of work

1. `magiskboot unpack` a **real** `boot.img` from your device, then
   `omniroot-patch inspect` it. These must agree on offsets; if they disagree,
   the parser is wrong, not magiskboot.
2. `omniroot-patch patch` + `magiskboot repack`, compare against a manual
   magiskboot patch of the same image.
3. Only after both agree: build `kernel/` for that device's KMI.
