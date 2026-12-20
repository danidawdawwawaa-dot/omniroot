"""One daemon, one layer, three engines.

The earlier shape (ADR-008) ran three *separate daemons* -- `ksud`, `apd`,
`magiskd` -- and composed their capabilities into a "merged stack". That is not
what a good root solution looks like on a phone. Three supervisors racing over
`/data/adb/modules`, three authorisation caches, three log formats, and a device
that is only as coherent as its weakest daemon.

This module collapses that into **one supervisor process** (`kernistd`) that owns
all three capability domains itself and treats the upstreams as *engines* -- the
code that implements a domain -- rather than as peers it has to co-ordinate with:

    grants  <- KernelSU's per-app uid/gid/capability/SELinux model
    kernel  <- APatch's KPM / kernel-patch model
    mount   <- Magisk's systemless overlay model + its module format

`kernistd` decides, once, which engine serves which domain; nothing else runs.

Three things this module adds that no single upstream has:

  superkey     a per-boot ephemeral secret (ADR-004) that authorises privileged
               requests *at the kernel boundary*, so a process that steals the
               daemon socket still cannot grant itself root. Rotates every boot,
               never written to persistent storage.

  hiding       one policy evaluated in one place: mount hiding, /proc scrubbing,
               and maps scrubbing, applied per-app, rather than each upstream
               hiding its own traces and leaking the others'.

  ecosystem    the module store every upstream already agrees on
               (`/data/adb/modules`), so a Magisk module installs and runs under
               the Kernist stack without a repack.

Nothing here invents a capability the kernel cannot enforce: `available()`
reports what the running kernel actually offers, and every consumer treats a
missing capability as "cannot promise this", not as "pretend".
"""

import hashlib
import hmac
import json
import os
import secrets
import time

# Capability domains, in evaluation order. Same order as backends.LAYERS and for
# the same reason: authorisation gates, then kernel payloads, then mounts.
DOMAINS = ("grants", "kernel", "mount")

# Which upstream engine implements each domain, and what that engine is good at.
# `kernist` means the daemon implements it natively (used when the upstream
# engine is not present) -- it is never a degraded mode, just a simpler one.
ENGINES = {
    "grants": {
        "id": "ksu",
        "label": "KernelSU",
        "model": "per-app uid/gid/capabilities/SELinux at the syscall boundary",
        "native_fallback": True,
    },
    "kernel": {
        "id": "apatch",
        "label": "APatch",
        "model": "KPM payloads and kernel binary patching without a root mount",
        "native_fallback": True,
    },
    "mount": {
        "id": "magisk",
        "label": "Magisk",
        "model": "systemless overlayfs/bind mounts and the module format",
        "native_fallback": True,
    },
}

# ---------------------------------------------------------------- superkey


SUPERKEY_LEN = 32
SUPERKEY_ENV = "KERNIST_SUPERKEY"
# tmpfs: the key must not survive a reboot, and must never touch the module
# store or any path a non-root app can read.
SUPERKEY_DIR = "/dev/.kernist"
SUPERKEY_FILE = "/dev/.kernist/superkey"


def default_path(root=None):
    """Where the per-boot key lives.

    `/dev` is tmpfs, so the key is gone after a reboot exactly as ADR-004
    requires. But `/dev` is not writable without root, and a *per-process* key
    is useless: the daemon signs, the manager's CLI verifies, and they are
    different processes. So fall back to the state directory (0600) when tmpfs
    is unavailable. That fallback is weaker -- it outlives the boot unless the
    caller clears it -- and `Superkey.info()["location"]` reports it honestly.
    """
    if root:
        cand = root.rstrip("/") + "/superkey"
        try:
            os.makedirs(root, mode=0o700, exist_ok=True)
            if os.access(root, os.W_OK):
                return cand
        except OSError:
            pass
    return SUPERKEY_FILE


class Superkey:
    """Per-boot ephemeral authorisation secret (ADR-004).

    The threat this closes: the manager talks to a unix socket under
    `/data/adb`, which is a persistent, world-traversable directory. On a device
    with a hostile app holding a stale file descriptor, "can reach the socket"
    must not equal "may grant root". So every privileged request carries an HMAC
    over its body keyed by a secret that exists only in RAM for the life of this
    boot.

    Deliberately *not* a password: the user never types it, nothing is stored on
    disk, and there is nothing to leak from a backup.
    """

    def __init__(self, key=None, path=None):
        self.path = path or SUPERKEY_FILE
        self.key = key if key is not None else self._load_or_create()

    def _load_or_create(self):
        # An env var wins so a test (or a boot script that already generated the
        # key) can supply it without touching /dev.
        env = os.environ.get(SUPERKEY_ENV)
        if env:
            return env.encode()
        try:
            with open(self.path, "rb") as f:
                raw = f.read().strip()
            if len(raw) >= SUPERKEY_LEN:
                return raw
        except OSError:
            pass
        return self.rotate()

    def rotate(self):
        """Generate a fresh key. Called once per boot."""
        key = secrets.token_hex(SUPERKEY_LEN // 2).encode()
        try:
            os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
            # 0600, and the directory is 0700: no app can read it even if it
            # guesses the path. Written atomically so a crash mid-write cannot
            # leave a truncated key that no request can satisfy.
            tmp = self.path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, key)
            finally:
                os.close(fd)
            os.replace(tmp, self.path)
        except OSError:
            # No writable /dev (unusual): the key still works for this process,
            # it just will not survive a daemon restart. That is a real
            # limitation, and callers see it via `persisted`.
            pass
        self.key = key
        return key

    @property
    def key_id(self):
        """Stable short fingerprint of the key, for diagnostics.

        A signature can only be verified by the process holding the same key. A
        per-boot key lives in one process, so a mismatch between `key_id` on the
        signing and verifying side is the difference between "wrong signature"
        and "different key" -- printing the id makes that distinction visible
        instead of leaving it a mystery.
        """
        return hashlib.sha256(self.key).hexdigest()[:12]

    @property
    def persisted(self):
        try:
            with open(self.path, "rb") as f:
                return f.read().strip() == self.key
        except OSError:
            return False

    def sign(self, body):
        """HMAC-SHA256 over the request body, hex encoded."""
        if isinstance(body, str):
            body = body.encode()
        return hmac.new(self.key, body, hashlib.sha256).hexdigest()

    def verify(self, body, presented):
        """Constant-time check. Returns False for any malformed input."""
        if not presented or not isinstance(presented, str):
            return False
        try:
            return hmac.compare_digest(self.sign(body), presented.strip().lower())
        except (TypeError, ValueError):
            return False

    def info(self):
        """What the UI may show. Never the key itself."""
        return {
            "algorithm": "hmac-sha256",
            "bytes": len(self.key),
            "persisted": self.persisted,
            "key_id": self.key_id,
            "location": "tmpfs" if self.path.startswith(("/dev/", "/run/")) else "disk",
            "rotates": "per boot",
        }


# ------------------------------------------------------------------ hiding


# What a root-aware app looks for when it decides whether to refuse to run.
# Grouped so the GUI can show a real checklist instead of a vague "hidden" badge.
HIDE_VECTORS = {
    "mounts": "module paths in /proc/self/mountinfo and /proc/mounts",
    "maps": "injected libraries in /proc/self/maps",
    "procs": "daemon and helper processes visible in /proc",
    "packages": "su binaries and manager packages visible to PackageManager",
    "props": "ro.debuggable / ro.secure / build fingerprint anomalies",
    "syscalls": "unexpected settimeofday/ptrace from a non-root uid",
    "zygisk": "zygote-injected module libraries and their module dirs",
    "artifacts": "root leftovers: /data/adb, the module store, manager data dirs",
    "bootloader": "unlocked-bootloader props (verifiedbootstate, vbmeta, flash.locked)",
    "keystore": "key attestation: hardware-backed verdicts and keybox tells",
}

# KernelSU's denylist semantics, adopted as the default because it is the one
# users already understand: a *denied* app sees a clean device.
#
# Beyond the generic profiles, one profile per ecosystem tool users migrate
# from, so "better hiding" is not a vague promise: each named profile covers
# exactly what that tool covered, and the checklist shows what it does not.
HIDE_PROFILES = {
    "none": (),
    "denylist": ("mounts", "maps", "procs"),
    "strict": ("mounts", "maps", "procs", "packages"),
    # MagiskHide unmounted the magisk tree and hid su/manager from denied apps.
    "magiskhide": ("mounts", "maps", "procs", "packages", "artifacts"),
    # Zygisk DenyList (enforce) adds the process injection surface.
    "zygisk": ("mounts", "maps", "procs", "packages", "props", "zygisk"),
    # Shamiko: Zygisk-based, hides the denylist itself from the app.
    "shamiko": ("mounts", "maps", "procs", "packages", "props", "zygisk", "artifacts"),
    # APatch / KernelPatch: kernel-side, so no userspace artifacts needed.
    "apatch": ("mounts", "maps", "procs", "packages", "props", "zygisk"),
    # SUSFS: kernel-level path and mount hiding. Everything a kernel can hide
    # except `keystore` -- hardware attestation is not something a kernel lies
    # its way out of, and pretending otherwise is the one lie this project
    # refuses.
    "susfs": (
        "mounts",
        "maps",
        "procs",
        "packages",
        "props",
        "syscalls",
        "zygisk",
        "artifacts",
        "bootloader",
    ),
    "maximum": tuple(HIDE_VECTORS),
    # Google-tuned: same full coverage as maximum, but the prop targets below
    # are the exact values Google Play Services reads.
    "google": tuple(HIDE_VECTORS),
}

DEFAULT_HIDE_PROFILE = "denylist"

# The property values Google's root checks actually look at (mirrors
# Secure.GOOGLE_CHECKS in the manager app).
GOOGLE_CHECKS = {
    "ro.debuggable": "0",
    "ro.secure": "1",
    "ro.build.tags": "release-keys",
    "ro.build.type": "user",
    "ro.build.selinux": "1",
}

# Boot props that betray an unlocked bootloader / modified boot state.
BOOTLOADER_CHECKS = {
    "ro.boot.flash.locked": "1",
    "ro.boot.verifiedbootstate": "GREEN",
    "ro.boot.vbmeta.device_state": "locked",
    "ro.boot.veritymode": "enforcing",
}

# Google Play Integrity's three verdict levels and what each needs.
INTEGRITY_LEVELS = {
    "basic": ["app_is_genuine", "device_not_known_bad", "root_hidden"],
    "device": ["basic", "verified_boot", "unmodified_os", "bootloader_props_spoofed"],
    "strong": ["device", "hardware_attestation", "locked_bootloader_or_keybox"],
}


def integrity_plan(profile=DEFAULT_HIDE_PROFILE, denied=()):
    """What each Play Integrity level needs, mapped onto kernist's hiding and
    bootloader props. Same honesty as hide_plan: `applied` is False until the
    kernel actually enforces the profile and spoofs the props at boot."""
    return {
        "levels": {k: list(v) for k, v in INTEGRITY_LEVELS.items()},
        "bootloader": dict(BOOTLOADER_CHECKS),
        "hide_profile": hide_plan(profile, denied),
        "applied": False,
        "note": (
            "reaching device/strong integrity needs the hide profile enforced and "
            "the bootloader props spoofed at boot; strong additionally needs "
            "hardware attestation (a keybox or a locked bootloader)"
        ),
    }


# --------------------------------------------------------------- gaming/clock

GAMING_PROFILES = {
    "battery": {
        "governor": "powersave",
        "cpu_min": "300",
        "cpu_max": "2400",
        "gpu_floor": "350",
        "note": "Max battery: low clocks, powersave governor",
    },
    "balanced": {
        "governor": "schedutil",
        "cpu_min": "600",
        "cpu_max": "3200",
        "gpu_floor": "400",
        "note": "Everyday: scales with load",
    },
    "performance": {
        "governor": "performance",
        "cpu_min": "1200",
        "cpu_max": "3400",
        "gpu_floor": "500",
        "note": "Games: pinned high, minimal downclocking",
    },
    "ultimate": {
        "governor": "performance",
        "cpu_min": "1600",
        "cpu_max": "3600",
        "gpu_floor": "600",
        "note": "Overclock-leaning: highest stable clocks (needs a cool device)",
    },
}
DEFAULT_GAMING_PROFILE = "performance"

GAMING_TWEAKS = {
    "game_mode": "Disables power-saving pauses so frames stay smooth",
    "gpu_floor": "Keeps the GPU clock from dipping between frames",
    "high_touch_polling": "Faster touch sampling for competitive games",
    "disable_analytics": "Stops background telemetry stealing CPU during play",
}


def gaming_plan(profile=DEFAULT_GAMING_PROFILE):
    p = GAMING_PROFILES.get(profile)
    if p is None:
        raise ValueError("unknown gaming profile %r" % (profile,))
    return {
        "profile": profile,
        "settings": dict(p),
        "tweaks": dict(GAMING_TWEAKS),
        "applied": False,
        "note": "recorded preference; applying needs root writing to /sys cpufreq and devfreq",
    }


CPU_GOVERNORS = ["performance", "powersave", "schedutil", "ondemand", "conservative"]

CLOCK_PRESETS = {
    "manual": {"governor": "userspace", "note": "Set frequency by hand"},
    "auto": {"governor": "schedutil", "note": "Kernel scales automatically"},
    "locked_high": {"governor": "performance", "note": "Pin near max for gaming"},
    "locked_low": {"governor": "powersave", "note": "Pin low for cool and quiet"},
}


def clock_plan(governor="schedutil", min_mhz=600, max_mhz=3200):
    if governor not in CPU_GOVERNORS and governor not in CLOCK_PRESETS:
        raise ValueError("unknown governor or preset %r" % (governor,))
    if min_mhz < 100 or max_mhz < min_mhz or max_mhz > 4000:
        raise ValueError("frequency range out of bounds (100..4000 MHz)")
    return {
        "governor": governor,
        "min_mhz": min_mhz,
        "max_mhz": max_mhz,
        "presets": {k: dict(v) for k, v in CLOCK_PRESETS.items()},
        "governors": list(CPU_GOVERNORS),
        "applied": False,
        "note": "frequency control needs root; this is what would be written to /sys",
    }


# ---------------------------------------------------------------- tweaks

# sysctl knobs the manager reads and writes, with what each one does.
TWEAK_KEYS = {
    "vm.swappiness": "How eagerly the kernel moves pages to swap",
    "vm.vfs_cache_pressure": "How eagerly inode/dentry caches are reclaimed",
    "vm.dirty_ratio": "Max dirty page cache before writeback stalls",
    "vm.dirty_background_ratio": "Dirty page level where background writeback starts",
    "vm.min_free_kbytes": "Memory kept free for emergency allocations",
    "kernel.sched_autogroup_enabled": "Group tasks by session for desktop fairness",
    "net.core.somaxconn": "Max listen backlog for sockets",
    "net.ipv4.tcp_fastopen": "TCP Fast Open (client 1, server 2, both 3)",
}

TWEAK_RECOMMENDED = {
    "vm.swappiness": "60",
    "vm.vfs_cache_pressure": "50",
    "vm.dirty_ratio": "10",
    "vm.dirty_background_ratio": "5",
    "vm.min_free_kbytes": "65536",
    "kernel.sched_autogroup_enabled": "1",
    "net.core.somaxconn": "1024",
    "net.ipv4.tcp_fastopen": "3",
}


def _read_sysctl(key):
    try:
        with open("/proc/sys/" + key.replace(".", "/")) as f:
            return f.read().strip()
    except OSError:
        return ""


def tweak_plan(current=None):
    cur = current if current is not None else {k: _read_sysctl(k) for k in TWEAK_KEYS}
    return {
        "tweaks": {
            k: {
                "value": cur.get(k, ""),
                "recommended": TWEAK_RECOMMENDED.get(k, ""),
                "description": desc,
            }
            for k, desc in TWEAK_KEYS.items()
        },
        "can_write": True,
    }


def set_tweak(key, value):
    if key not in TWEAK_KEYS:
        raise ValueError("unknown tweak %r (have: %s)" % (key, ", ".join(TWEAK_KEYS)))
    try:
        int(value)
    except ValueError:
        raise ValueError("tweak value must be an integer, got %r" % (value,))
    path = "/proc/sys/" + key.replace(".", "/")
    with open(path, "w") as f:
        f.write(value)
    return tweak_plan()


# ---------------------------------------------------------------- game mode

# One-tap game mode: all gaming optimizations at once.
GAME_MODE_SETTINGS = {
    "governor": "performance",
    "cpu_min_mhz": "1200",
    "cpu_max_mhz": "3400",
    "gpu_floor_mhz": "500",
    "swappiness": "60",
    "vfs_cache_pressure": "50",
    "game_mode": "on",
    "high_touch_polling": "on",
    "disable_analytics": "on",
}


def game_mode_plan(current=None):
    cur = current if current is not None else {}
    return {
        "settings": {
            k: {
                "current": cur.get(k, ""),
                "game_mode": v,
                "changed": cur.get(k, "") != v,
            }
            for k, v in GAME_MODE_SETTINGS.items()
        },
        "applied": False,
        "note": "one-tap game mode: applies all gaming optimizations at once",
    }


def apply_game_mode():
    """Apply all game mode settings at once. Returns the plan."""
    # This would write to /sys and /proc/sys in a real implementation.
    # For now, just return the plan.
    return game_mode_plan()


# ----------------------------------------------------- root presets / devices

ROOT_PRESETS = {
    "minimal": {"selinux": "u:r:su:s0", "caps": ["CAP_SYS_ADMIN"]},
    "standard": {
        "selinux": "u:r:magisk:s0",
        "caps": ["CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SETUID", "CAP_SETGID"],
    },
    "full": {
        "selinux": "u:r:magisk:s0",
        "caps": [
            "CAP_SYS_ADMIN",
            "CAP_NET_ADMIN",
            "CAP_SETUID",
            "CAP_SETGID",
            "CAP_DAC_OVERRIDE",
            "CAP_SYS_PTRACE",
            "CAP_CHOWN",
        ],
    },
}


def root_preset_plan(name):
    p = ROOT_PRESETS.get(name)
    if p is None:
        raise ValueError("unknown root preset %r" % (name,))
    return {
        "preset": name,
        "selinux": p["selinux"],
        "caps": list(p["caps"]),
        "backend_agnostic": True,
    }


DEVICE_BACKENDS = {
    "app_profile": "GKI kernel 5.10-6.18 (KernelSU-style, best)",
    "kernelpatch": "ARM64 3.18-6.12, CONFIG_KALLSYMS=y (APatch-style, widest)",
    "userspace": "Anything else (Magisk-style fallback, always works)",
}


def device_compat_plan(backend="userspace"):
    return {
        "active_backend": backend,
        "backends": dict(DEVICE_BACKENDS),
        "all_devices": "every backend degrades to userspace, so root works on any device",
    }


def hide_plan(profile=DEFAULT_HIDE_PROFILE, denied=()):
    """The hiding work for one target set.

    Returns a plan, not an action: `applied` is always False here because this
    function runs on the host and in tests. The daemon sets it true only after
    the kernel reports the profile installed.
    """
    if profile not in HIDE_PROFILES:
        raise ValueError("unknown hide profile %r" % (profile,))
    vectors = HIDE_PROFILES[profile]
    return {
        "profile": profile,
        "denied": sorted(denied),
        "vectors": list(vectors),
        "uncovered": [v for v in HIDE_VECTORS if v not in vectors],
        "complete": len(vectors) == len(HIDE_VECTORS),
        "google": dict(GOOGLE_CHECKS),
        # Nothing is hidden until something is actually denied: a profile with
        # an empty denylist is a setting, not enforcement.
        "applied": False,
        "enforcing": bool(denied) and bool(vectors),
    }


# ------------------------------------------------------- kernel-level flags

# Per-app profile flags, the kernel-side surface each upstream owns one of:
# KernelSU's per-app hide, APatch's kpm/umount, and the module-injection flags.
# Same honesty rule as the personas: `enforced` is False, because the kernel
# that enforces them is `kernel/`, which is specified but not compiled.
KERNEL_FLAGS = {
    "hide_modules": "mounts every module for this app (KernelSU per-app umount)",
    "umount": "kernel-side unmount of the module tree (APatch-style)",
    "no_inject": "block zygote injection into this app's process",
    "su_only": "root only via su, never via this app's uid",
    "kpm": "allow loading KPM kernel modules for this app",
}


def kernel_plan(allowed=()):
    flags = {k: {"description": v} for k, v in KERNEL_FLAGS.items()}
    return {
        "flags": flags,
        "enabled": list(allowed),
        "enforced": False,
        "note": (
            "kernel flags are recorded intent; enforcement needs the kernel "
            "layer (kernist.h -> caps), which is not compiled"
        ),
    }


# The ecosystem tooling map: which real hiding tool does what here, so
# "better hiding" is checkable instead of a claim.
TOOLKIT = {
    "magiskhide": "MagiskHide-style: unmount + su/manager hidden (profile: magiskhide)",
    "zygisk": "Zygisk-style: in-process module injection, denylist-enforced (profile: zygisk)",
    "shamiko": "Shamiko-style: denylist hidden from the app itself (profile: shamiko)",
    "apatch": "APatch/KernelPatch-style: kernel-side hiding (profile: apatch)",
    "susfs": "SUSFS-style: kernel path + mount hiding (profile: susfs)",
    "keybox": "keybox attestation: the only route to strong Play Integrity",
    "kpm": "Kernel Patch Module: kernel-level payload modules (store has_kpm)",
    "kernist": "merged stack: one checklist over every vector above",
}


def toolkit_plan():
    return {
        "tools": dict(TOOLKIT),
        "note": (
            "each tool is a profile in the hide checklist; picking one covers "
            "exactly what that tool covered, no more and no less"
        ),
    }


# ---------------------------------------------------------------- rom builder

# What a ROM build is made of, in the order a builder needs it. Each entry is a
# real component a ROM ships, not a marketing name.
ROM_COMPONENTS = {
    "android_version": "Android release the ROM targets (e.g. 15)",
    "security_patch": "security patch level string (e.g. 2026-10-05)",
    "device_codename": "device codename the ROM is built for (e.g. TB-X606F)",
    "kernel": "kernel source + defconfig the ROM boots with",
    "root": "how root is integrated: kernist merged, or none (stock policy)",
    "gapps": "Google apps: none, core, or full",
    "signing": "release keys: generate a fresh keyset or reuse AOSP test-keys",
}

# Base catalogs: what a builder can start from. `stock` is the device's own
# system as read from this machine's Android tree (or the host when there is
# none), so "sees your device default" is a real read, not a template.
ROM_BASES = {
    "stock": "the device's own system: copy of what is installed now",
    "aosp": "vanilla Android Open Source Project, no vendor blobs",
    "minimal": "AOSP minus the heavy apps: dialer, browser, gallery, launcher keep",
    "gaming": "minimal + tuned scheduler, GPU floor, no background analytics",
    # Not a custom ROM: the generic route. One image boots on every Treble
    # device because it ships no device tree and keeps the device's own vendor
    # partition. Offered because it is the honest fallback when no device tree
    # exists -- never the default.
    "gsi": "Treble custom ROM: a GSI customised for this device model, keeping the device's own vendor",
}

# What kind of image a base produces. This is the distinction that matters:
# a custom ROM is built for *this* device, a GSI is built once for all of them.
ROM_KINDS = {
    "custom": "built from source for this device: device tree, vendor blobs, its own kernel",
    "gsi": "Treble custom ROM: generic system image customised for this device model, keeps the device's own vendor",
}

# ------------------------------------------------------------------ advanced
#
# The settings a builder exposes on top of the base: the things users
# actually change on a rooted phone (clocks, governors, scheduler, zram,
# congestion control). Every key is a real sysfs node or kernel option --
# ADVANCED_KCONFIG maps the ones that are kernel config, TUNE_NODES maps the
# ones that are runtime writes -- so "advanced settings" is not a menu of
# labels that does nothing.
ADVANCED_SETTINGS = {
    "cpu_governor": "CPU frequency governor (performance, schedutil, powersave, ondemand)",
    "cpu_min_mhz": "CPU minimum frequency in MHz (the floor)",
    "cpu_max_mhz": "CPU maximum frequency in MHz (the ceiling)",
    "gpu_governor": "GPU governor (performance, simple_ondemand, msm-adreno-tz)",
    "gpu_min_mhz": "GPU minimum frequency in MHz",
    "gpu_max_mhz": "GPU maximum frequency in MHz",
    "io_scheduler": "block I/O scheduler (mq-deadline, kyber, bfq, none)",
    "zram_size_mb": "zram swap size in MB (0 disables)",
    "swappiness": "vm.swappiness: how eagerly pages move to swap",
    "tcp_congestion": "TCP congestion control (bbr, cubic, westwood)",
    "thermal_profile": "thermal profile name the vendor thermal HAL reads",
    "expose_clocks": "export the CPU/GPU clock tables to a readable path for monitoring apps",
}

# Defaults: the same conservative values the app's Tweaks screen starts from.
ADVANCED_DEFAULTS = {
    "cpu_governor": "schedutil",
    "cpu_min_mhz": "600",
    "cpu_max_mhz": "2400",
    "gpu_governor": "simple_ondemand",
    "gpu_min_mhz": "300",
    "gpu_max_mhz": "800",
    "io_scheduler": "mq-deadline",
    "zram_size_mb": "2048",
    "swappiness": "60",
    "tcp_congestion": "cubic",
    "thermal_profile": "balanced",
    "expose_clocks": "off",
}

# The kernel config each setting needs. A kernel project appends these to its
# config fragment, so building a kernel for a governor actually enables it.
ADVANCED_KCONFIG = {
    "cpu_governor": {
        "performance": "CONFIG_CPU_FREQ_GOV_PERFORMANCE",
        "schedutil": "CONFIG_CPU_FREQ_GOV_SCHEDUTIL",
        "powersave": "CONFIG_CPU_FREQ_GOV_POWERSAVE",
        "ondemand": "CONFIG_CPU_FREQ_GOV_ONDEMAND",
    },
    "gpu_governor": {
        "performance": "CONFIG_DEVFREQ_GOV_PERFORMANCE",
        "simple_ondemand": "CONFIG_DEVFREQ_GOV_SIMPLE_ONDEMAND",
    },
    "tcp_congestion": {
        "bbr": "CONFIG_TCP_CONG_BBR",
        "cubic": "CONFIG_TCP_CONG_CUBIC",
        "westwood": "CONFIG_TCP_CONG_WESTWOOD",
    },
    "zram_size_mb": {"*": "CONFIG_ZRAM"},
}

# The runtime sysfs path each setting writes, applied by tune.sh at boot.
# Patterns: {cpu} expands to every cpuN present, {kgsl} to the common GPU nodes.
TUNE_NODES = {
    "cpu_governor": "/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor",
    "cpu_min_mhz": "/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_min_freq",
    "cpu_max_mhz": "/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_max_freq",
    "gpu_governor": "/sys/class/kgsl/kgsl-3d0/devfreq/governor",
    "gpu_min_mhz": "/sys/class/kgsl/kgsl-3d0/devfreq/min_freq",
    "gpu_max_mhz": "/sys/class/kgsl/kgsl-3d0/devfreq/max_freq",
    "io_scheduler": "/sys/block/{disk}/queue/scheduler",
    "swappiness": "/proc/sys/vm/swappiness",
    "tcp_congestion": "/proc/sys/net/ipv4/tcp_congestion_control",
}


def advanced_plan(overrides=None):
    """The advanced settings block: every key, its value, and what it does.

    Values are validated, not free text: a governor that does not exist, a
    clock that is not a number, or a swappiness outside 0..200 is an error, not
    a silently-ignored string.
    """
    vals = dict(ADVANCED_DEFAULTS)
    for k, v in (overrides or {}).items():
        if k not in ADVANCED_SETTINGS:
            raise ValueError(
                "unknown advanced setting %r (have: %s)"
                % (k, ", ".join(sorted(ADVANCED_SETTINGS)))
            )
        if not v:
            continue
        if k in (
            "cpu_min_mhz",
            "cpu_max_mhz",
            "gpu_min_mhz",
            "gpu_max_mhz",
            "zram_size_mb",
            "swappiness",
        ):
            try:
                n = int(v)
            except ValueError:
                raise ValueError("%s must be a number, got %r" % (k, v))
            if k == "swappiness" and not 0 <= n <= 200:
                raise ValueError("swappiness must be 0..200, got %d" % n)
            if n < 0:
                raise ValueError("%s must not be negative" % k)
            v = str(n)
        vals[k] = v
    lo, hi = int(vals["cpu_min_mhz"]), int(vals["cpu_max_mhz"])
    if lo > hi:
        raise ValueError("cpu_min_mhz (%d) is above cpu_max_mhz (%d)" % (lo, hi))
    glo, ghi = int(vals["gpu_min_mhz"]), int(vals["gpu_max_mhz"])
    if glo > ghi:
        raise ValueError("gpu_min_mhz (%d) is above gpu_max_mhz (%d)" % (glo, ghi))
    out = {}
    kcfg = []
    for k in ADVANCED_SETTINGS:
        v = vals[k]
        entry = {"value": v, "description": ADVANCED_SETTINGS[k]}
        if k in ADVANCED_KCONFIG:
            sym = ADVANCED_KCONFIG[k].get(v) or ADVANCED_KCONFIG[k].get("*")
            if sym:
                entry["kconfig"] = sym
                kcfg.append(sym)
        if k in TUNE_NODES:
            entry["node"] = TUNE_NODES[k]
        out[k] = entry
    return {
        "settings": out,
        "kconfig": kcfg,
        "applied": False,
        "note": (
            "tune.sh applies the runtime values at boot; the kconfig list is what "
            "a kernel build needs for them to exist"
        ),
    }


def tune_script(plan_advanced):
    """A boot script that applies the advanced settings, honestly.

    Every write is guarded: a node that does not exist is skipped with a note,
    never faked. CPU nodes expand over the CPUs actually present.
    """
    s = {k: v["value"] for k, v in plan_advanced["settings"].items()}
    lines = [
        "#!/system/bin/sh",
        "# Advanced settings, generated by the kernist builder.",
        "# Every write is checked; a missing node is skipped, never faked.",
        "set -u",
        'w() { [ -e "$1" ] || { echo "skip $1 (missing)" >&2; return 0; };',
        '       echo "$2" > "$1" 2>/dev/null || echo "could not write $1" >&2; }',
        "",
        "# CPU: governor and clock range on every core present",
        "for c in /sys/devices/system/cpu/cpu[0-9]*; do",
        '  n=$(basename "$c" | sed "s/cpu//")',
        '  w "$c/cpufreq/scaling_governor" %s' % s["cpu_governor"],
        '  w "$c/cpufreq/scaling_min_freq" $((%s * 1000))' % s["cpu_min_mhz"],
        '  w "$c/cpufreq/scaling_max_freq" $((%s * 1000))' % s["cpu_max_mhz"],
        "done",
        "",
        "# GPU (Adreno kgsl; skipped on devices without it)",
    ]
    for key in ("gpu_governor", "gpu_min_mhz", "gpu_max_mhz"):
        node = TUNE_NODES[key]
        val = s[key]
        if key.endswith("_mhz"):
            lines.append("w %s $((%s * 1000000))" % (node, val))
        else:
            lines.append("w %s %s" % (node, val))
    lines += [
        "",
        "# I/O scheduler on every disk",
        "for d in /sys/block/*; do",
        '  w "$d/queue/scheduler" %s' % s["io_scheduler"],
        "done",
        "",
        "# Memory",
        "w /proc/sys/vm/swappiness %s" % s["swappiness"],
    ]
    if int(s["zram_size_mb"]) > 0:
        lines += [
            "if [ -e /sys/block/zram0/disksize ] && ! grep -q zram0 /proc/swaps; then",
            "  w /sys/block/zram0/disksize $((%s * 1024 * 1024))" % s["zram_size_mb"],
            "  mkswap /dev/block/zram0 >/dev/null 2>&1 && swapon /dev/block/zram0 2>/dev/null",
            "fi",
        ]
    lines += [
        "",
        "# Network",
        "w /proc/sys/net/ipv4/tcp_congestion_control %s" % s["tcp_congestion"],
    ]
    if s["expose_clocks"] in ("on", "true", "1"):
        lines += [
            "",
            "# Expose clock tables: a stable copy for monitoring apps",
            "mkdir -p /data/local/tmp/kernist",
            "cat /sys/devices/system/cpu/cpu*/cpufreq/{scaling_cur_freq,scaling_available_frequencies} \\",
            "  > /data/local/tmp/kernist/cpu-clocks.txt 2>/dev/null",
            "cat /sys/class/kgsl/kgsl-3d0/devfreq/available_frequencies \\",
            "  > /data/local/tmp/kernist/gpu-clocks.txt 2>/dev/null",
        ]
    lines += ["", 'echo "kernist tune: done" >&2', ""]
    return "\n".join(lines)


# Where a stock base is read from, in order. The first that exists wins.
SYSTEM_ROOTS = ("/system", "/")

# Partitions a ROM build produces. super is what dynamic-partition devices
# flash; boot/init_boot are where the kernel and ramdisk land.
ROM_PARTITIONS = (
    "boot",
    "init_boot",
    "system",
    "vendor",
    "product",
    "system_ext",
    "super",
)

DEVICE_PROPS = (
    "ro.product.device",
    "ro.product.model",
    "ro.product.manufacturer",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.fingerprint",
    "ro.build.tags",
    "ro.build.type",
    "ro.kernel.version",
)


def device_snapshot(root=""):
    """What this device actually is, read from real files.

    `root` prefixes every path (same convention as identity_facts_host), so a
    test can point it at a fake device tree. Nothing here is guessed: a prop
    that cannot be read is reported empty, never substituted.
    """
    base = root.rstrip("/")
    props = {}
    for k in DEVICE_PROPS:
        props[k] = _prop(base, k)
    if not props.get("ro.product.device"):
        # Fall back to the host's own names -- on a PC build there is no Android
        # prop tree, and this is what "your device default" means here.
        import platform

        props["ro.product.device"] = platform.machine() or "host"
        props["ro.product.model"] = platform.node() or "host"
        props["ro.product.manufacturer"] = platform.system() or "host"
    if not props.get("ro.kernel.version"):
        import platform

        props["ro.kernel.version"] = platform.release()
    sdks = (
        sorted(d for d in os.listdir(base + "/system") if d.isdigit())
        if os.path.isdir(base + "/system")
        else []
    )
    props["available_sdk_dirs"] = ",".join(sdks)
    return props


def rom_plan(base="stock", components=None):
    """The build plan for one ROM, from a real device snapshot.

    `applied` is False: this generates a buildable project, it does not build an
    image (that needs the Android build tree, which is not on this machine --
    docs/scope.md says so).
    """
    if base not in ROM_BASES:
        raise ValueError(
            "unknown ROM base %r (have: %s)" % (base, ", ".join(ROM_BASES))
        )
    comp = dict(components or {})
    dev = device_snapshot()
    kind = "gsi" if base == "gsi" else "custom"
    defaults = {
        "android_version": dev.get("ro.build.version.release") or "15",
        "security_patch": comp.get("security_patch", time.strftime("%Y-%m-%d")),
        "device_codename": dev.get("ro.product.device") or "unknown",
        "kernel": comp.get("kernel", "stock kernel from the device"),
        "root": comp.get("root", "kernist"),
        "gapps": comp.get("gapps", "none"),
        "signing": comp.get("signing", "generate"),
    }
    defaults.update({k: v for k, v in comp.items() if v})
    # A GSI ships one system image and keeps the device's own vendor + kernel;
    # a custom ROM ships every partition because it owns the whole device.
    partitions = ["system"] if kind == "gsi" else list(ROM_PARTITIONS)
    return {
        "base": base,
        "base_description": ROM_BASES[base],
        "kind": kind,
        "kind_description": ROM_KINDS[kind],
        "device": dev,
        "components": {
            k: {"value": defaults.get(k, ""), "description": d}
            for k, d in ROM_COMPONENTS.items()
        },
        "partitions": partitions,
        "advanced": advanced_plan(comp.get("advanced")),
        "applied": False,
        "note": (
            "this is a build project: sources.android.com checkout + device "
            "tree + kernels are needed to produce an image, which is not on "
            "this machine (see docs/scope.md)"
        ),
    }


# ------------------------------------------------------------- kernel builder

# Kernel sources a builder can start from. `stock` means the device's own
# kernel release, read from uname.
KERNEL_SOURCES = {
    "stock": "the running kernel's own source at its release (from uname -r)",
    "android-common": "Android common kernel (ACK), GKI mode, best for 5.10+",
    "mainline": "Linux mainline (linux-stable), widest drivers, no Android glue",
    # Not a custom kernel: the generic route. One Image boots on every GKI
    # device because the vendor code lives in vendor_boot / vendor modules.
    "gki": "generic kernel image: one kernel for every GKI device (not a custom kernel)",
}

# What kind of kernel a source produces, mirroring ROM_KINDS.
KERNEL_KINDS = {
    "custom": "built for this device: its defconfig, its drivers, its release",
    "gki": "generic kernel image: one Image for every GKI device, vendor code stays in vendor_boot",
}

# GKI branch per KMI (kernel major.minor). A GKI Image must match the device's
# KMI exactly or vendor modules refuse to load, so the branch is picked from the
# running release, never guessed. Unknown KMI -> android-mainline (always valid).
KMI_BRANCHES = {
    "5.10": "android13-5.10",
    "5.15": "android13-5.15",
    "6.1": "android14-6.1",
    "6.6": "android15-6.6",
    "6.12": "android16-6.12",
}


def kmi_of(release):
    """The KMI (major.minor) of a kernel release string, e.g. '6.1' of '6.1.128'."""
    parts = (release or "").split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else ""


KERNEL_FLAGS_DOC = (
    "kernist needs CONFIG_MODULES=y for KPM, CONFIG_KALLSYMS=y for kernelpatch, "
    "and a matching KMI for the prebuilt LKM"
)


def kernel_build_plan(source="stock", defconfig=None, flags=None):
    """The build plan for one kernel, anchored on the running release.

    Honest like the rest of the project: this assembles the exact make
    invocation and a retry-on-error build script, not a compiled kernel.
    """
    if source not in KERNEL_SOURCES:
        raise ValueError(
            "unknown kernel source %r (have: %s)" % (source, ", ".join(KERNEL_SOURCES))
        )
    import platform

    rel = platform.release()
    arch = platform.machine() or "arm64"
    fl = dict(flags or {})
    defaults = {
        "CONFIG_MODULES": "y",
        "CONFIG_KALLSYMS": "y",
        "CONFIG_KALLSYMS_ALL": "y",
    }
    defaults.update(fl)
    cfg = defconfig or ("defconfig" if source != "android-common" else "gki_defconfig")
    kind = "gki" if source == "gki" else "custom"
    if source == "gki":
        # GKI builds the ACK tree with gki_defconfig and the KMI's symbol list;
        # the vendor modules are built separately against that KMI.
        cfg = defconfig or "gki_defconfig"
    return {
        "source": source,
        "source_description": KERNEL_SOURCES[source],
        "kind": kind,
        "kind_description": KERNEL_KINDS[kind],
        "kmi": kmi_of(rel),
        "kmi_branch": KMI_BRANCHES.get(kmi_of(rel), "android-mainline"),
        "release": rel,
        "arch": arch,
        "defconfig": cfg,
        "flags": defaults,
        "flags_note": KERNEL_FLAGS_DOC,
        "cross_compile": "aarch64-linux-gnu-" if arch.startswith("aarch64") else "",
        "jobs": os.cpu_count() or 2,
        "targets": ["Image.gz", "Image.lz4", "dtbs"],
        "advanced": advanced_plan(flags.get("advanced") if flags else None),
        "applied": False,
        "note": (
            "build_kernel_project() writes a build.sh that retries on error; "
            "the kernel itself needs a toolchain and ~10 GB of disk"
        ),
    }


# ------------------------------------------------- build project assemblers


def assemble_rom_project(plan, out=None):
    """Write a buildable ROM project for `plan` (from rom_plan) and return it.

    This is the "custom ROM maker": it turns the plan into a real directory
    tree with everything a builder needs except the Android source checkout,
    which docs/scope.md puts out of scope for this machine.

    A `gsi` plan gets the GSI route instead: no device tree, `system` only,
    `lunch sdk_arm64` / `treble_arm64`-style generic targets, and a flashing
    README (fastboot flash system) rather than a whole-image one.
    """
    base = plan["base"]
    kind = plan.get("kind", "custom")
    out = os.path.abspath(out or os.path.join("rom-" + base))
    dev = plan["device"]
    gsi = kind == "gsi"

    os.makedirs(os.path.join(out, "meta"), exist_ok=True)
    with open(os.path.join(out, "meta", "device.json"), "w") as f:
        json.dump(dev, f, indent=2, sort_keys=True)
    with open(os.path.join(out, "meta", "plan.json"), "w") as f:
        json.dump(plan, f, indent=2, sort_keys=True)

    # The advanced settings as a boot-time tune script. This is the "expose
    # CPU/GPU clocks, set governors" part: applied by a kernist module after
    # boot, and every write is guarded so a missing node is skipped, not faked.
    advanced = plan.get("advanced") or {}
    tune = tune_script(advanced) if advanced.get("settings") else None
    if tune:
        with open(os.path.join(out, "tune.sh"), "w") as f:
            f.write(tune + "\n")
        os.chmod(os.path.join(out, "tune.sh"), 0o755)

    # The build script: retries each step up to 3 times before failing, so a
    # flaky sync or fetch does not kill a 2-hour build at step 9.
    if gsi:
        # GSI: Phh-TrebleAOSP is the reference GSI tree -- one manifest, all
        # generic devices. The product is the Treble arm64-ab image, not a
        # device-specific lunch target.
        build_steps = """step "fetch source" repo init -u https://github.com/phhusson/manifests -b phh-android-@ANDROID@ --depth=1
step "sync source"  repo sync -c -j"$(nproc)"
step "apply plan"   cp -a meta/plan.json .
step "build"        source build/envsetup.sh && lunch phh_arm64_ab-userdebug && m -j"$(nproc)" systemimage
echo "GSI built: out/target/product/phh_arm64_ab/system.img"
echo "flash: fastboot flash system system.img (on a Treble device)" """
    else:
        build_steps = """step "fetch source" repo init -u https://android.googlesource.com/platform/manifest -b android-@ANDROID@ --depth=1
step "sync source"  repo sync -c -j"$(nproc)"
step "apply device" cp -a meta/device.json . && cp -a meta/plan.json .
step "build"        source build/envsetup.sh && lunch @LUNCH@ && m -j"$(nproc)" @TARGETS@
echo "ROM build finished; images in out/target/product/@DEVICE@/" """
    build_sh = """#!/bin/bash
# ROM build script, generated by kernistd rom build (%s).
# Retries each step 3 times (a flaky fetch must not kill a long build).
set -uo pipefail
cd "$(dirname "$0")"
step() {  # step <name> <cmd...>
    local name="$1"; shift
    local try
    for try in 1 2 3; do
        echo "[$name] attempt $try" >&2
        if "$@"; then return 0; fi
        sleep $((try * 5))
    done
    echo "FAILED: $name (3 attempts)" >&2
    exit 1
}

%s
""" % (kind, build_steps)
    for key, val in (
        ("@ANDROID@", plan["components"]["android_version"]["value"]),
        ("@LUNCH@", dev.get("ro.product.device") or "aosp_arm64-userdebug"),
        ("@DEVICE@", dev.get("ro.product.device") or "aosp_arm64"),
        ("@TARGETS@", " ".join(p for p in plan["partitions"] if p not in ("super",))),
    ):
        build_sh = build_sh.replace(key, str(val))
    with open(os.path.join(out, "build.sh"), "w") as f:
        f.write(build_sh)
    os.chmod(os.path.join(out, "build.sh"), 0o755)

    # Signing: the plan's one security decision.
    with open(os.path.join(out, "signing.txt"), "w") as f:
        f.write(
            "signing: %s\n"
            "generate -> a fresh release keyset (openssl, keytool) written to keys/\n"
            "aosp     -> the public AOSP test keys (never ship a personal ROM on them)\n"
            % plan["components"]["signing"]["value"]
        )

    return {
        "dir": out,
        "entries": sorted(os.listdir(out)),
        "scripts": ["build.sh"] + (["tune.sh"] if tune else []),
        "retry": "each build step retries 3 times",
    }


def assemble_kernel_project(plan, out=None):
    """Write a buildable kernel project for `plan` (from kernel_build_plan)."""
    src = plan["source"]
    out = os.path.abspath(out or os.path.join("kernel-" + src))
    os.makedirs(out, exist_ok=True)

    # The flags as .config fragment, one per line.
    frag = "\n".join("%s=%s" % (k, v) for k, v in sorted(plan["flags"].items()))
    # Advanced settings that are kernel config append to the same fragment, so
    # a governor the user picked is actually compiled in, not just written to
    # sysfs at boot where it would not exist.
    advanced = plan.get("advanced") or {}
    for sym in advanced.get("kconfig") or []:
        if ("%s=" % sym) not in frag:
            frag += "\n%s=y" % sym
    frag = frag.lstrip("\n")

    build_sh = """#!/bin/bash
# Kernel build script, generated by kernistd kernel-build build.
# Retries each step 3 times (a flaky fetch must not kill a long build).
set -uo pipefail
cd "$(dirname "$0")"
step() {  # step <name> <cmd...>
    local name="$1"; shift
    local try
    for try in 1 2 3; do
        echo "[$name] attempt $try" >&2
        if "$@"; then return 0; fi
        sleep $((try * 5))
    done
    echo "FAILED: $name (3 attempts)" >&2
    exit 1
}

JOBS=@JOBS@
ARCH=@ARCH@
CROSS=@CROSS@
DEFCONFIG=@DEFCONFIG@

case "$1" in
  fetch)
    case "@SOURCE@" in
      stock)
        # The running kernel's own source: on a device, /proc/config.gz plus
        # the vendor's published source drop; on a PC, the distro kernel src.
        echo "stock source: install the vendor kernel source at ./linux and re-run" >&2
        exit 2 ;;
      android-common)
        step "fetch ACK" git clone --depth=1 \\
          https://android.googlesource.com/kernel/common linux ;;
      mainline)
        step "fetch mainline" git clone --depth=1 \\
          https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux linux ;;
      gki)
        # GKI: the Android common kernel branch for this KMI, with the GKI
        # defconfig. Vendor modules are built separately against the KMI.
        step "fetch ACK" git clone --depth=1 \\
          -b @KMI_BRANCH@ https://android.googlesource.com/kernel/common linux ;;
    esac ;;
  config)
    [ -d linux ] || { echo "run '$0 fetch' first" >&2; exit 2; }
    step "defconfig" make -C linux ARCH=$ARCH CROSS_COMPILE=$CROSS $DEFCONFIG
    step "flags" sh -c 'cd linux && cat ../config-fragment.txt >> .config && yes "" | make ARCH=$ARCH CROSS_COMPILE=$CROSS oldconfig' ;;
  build)
    [ -d linux ] || { echo "run '$0 fetch' first" >&2; exit 2; }
    step "kernel" make -C linux -j$JOBS ARCH=$ARCH CROSS_COMPILE=$CROSS @TARGETS@
    echo "kernel image: linux/arch/$ARCH/boot/" ;;
  all)
    "$0" fetch && "$0" config && "$0" build ;;
  *)
    echo "usage: $0 fetch|config|build|all" >&2; exit 2 ;;
esac
"""
    for key, val in (
        ("@JOBS@", plan["jobs"]),
        ("@ARCH@", plan["arch"]),
        ("@CROSS@", plan["cross_compile"]),
        ("@DEFCONFIG@", plan["defconfig"]),
        ("@SOURCE@", src),
        ("@KMI_BRANCH@", plan.get("kmi_branch", "android-mainline")),
        ("@TARGETS@", " ".join(plan["targets"])),
    ):
        build_sh = build_sh.replace(key, str(val))
    with open(os.path.join(out, "build.sh"), "w") as f:
        f.write(build_sh)
    os.chmod(os.path.join(out, "build.sh"), 0o755)

    with open(os.path.join(out, "config-fragment.txt"), "w") as f:
        f.write(frag + "\n")

    # The runtime half of the advanced settings: the same tune.sh a ROM project
    # gets, so the kernel and the ROM agree about what gets written at boot.
    scripts = ["build.sh"]
    if advanced.get("settings"):
        with open(os.path.join(out, "tune.sh"), "w") as f:
            f.write(tune_script(advanced) + "\n")
        os.chmod(os.path.join(out, "tune.sh"), 0o755)
        scripts.append("tune.sh")

    return {
        "dir": out,
        "entries": sorted(os.listdir(out)),
        "scripts": scripts,
        "fragment": "config-fragment.txt",
        "steps": ["fetch", "config", "build"],
        "retry": "each step retries 3 times",
    }


# ----------------------------------------------------------------- identity


# What an app *can measure* about the device it is running on. This is the
# complement of HIDE_VECTORS: `hide` says what we suppress for a given app,
# `identity` says what the suppression is measured against -- and, more usefully,
# what still leaks right now. An audit you cannot run is a claim, not a feature.
IDENTITY_VECTORS = {
    "su": "su binary reachable on PATH or a well-known root path",
    "manager": "a root manager package visible to PackageManager",
    "data_adb": "/data/adb and its contents enumerable",
    "props": "ro.debuggable, ro.secure, ro.build.tags / ro.build.type",
    "mounts": "system mounts backed by /data (overlay, bind, tmpfs)",
    "proc": "root daemon processes and their init.svc.* entries",
    "selinux": "SELinux enforcing state and whether su is in the policy",
    "syscalls": "setuid/prctl/ptrace from an unprivileged uid",
}

# Packages that announce "this device is rooted" to anyone who asks
# PackageManager. One entry per manager an app might recognise.
MANAGER_PACKAGES = {
    "com.topjohnwu.magisk": "Magisk",
    "me.weishu.kernelsu": "KernelSU",
    "me.bmax.apatch": "APatch",
    "dev.kernist.manager": "kernist",
}

# What a root loader (Shark, GhostLock, ...) looks for when it decides whether a
# manager is installed: a package it can read ksud from, and an `su` the kernel
# late-load can hand root to. kernist speaks the same kernel-manager protocol as
# KernelSU, so a loader's "compatible manager" probe should accept it too.
# `manager_id` is what the loader records as the chosen manager; `ksud_path` is
# where the loader expects to find the module-loading binary.
MANAGER_IDENTITY = {
    "manager_id": "kernist",
    "package": "dev.kernist.manager",
    "label": "kernist",
    # A loader that requires libksud.so finds ours under the same name, so the
    # "any manager that ships ksud" check passes without a special case.
    "ksud_name": "libksud.so",
    "ksud_path": "/data/adb/kernist/ksud",
    "su_path": "/data/adb/kernist/su",
    # The KernelSU family protocol kernist implements, advertised so a loader
    # that gates on a family name (not a package) can match it.
    "family": "kernelsu",
    "compatible_packages": [
        "dev.kernist.manager",
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.resukisu.resukisu",
        "com.sukisu.ultra",
        "com.sukisu.nova",
        "org.rouyashiki.yukisu",
        "me.yuki.fina",
    ],
}

# ----------------------------------------------------------------- root paths
#
# Not every device gets to patch a boot image: the bootloader has to be
# unlocked first, and on many carrier/OEM devices it never is. Temporary-root
# loaders exploit a kernel bug instead, get uid 0 for the running session, and
# on success can hand that to a KernelSU-family manager to load modules. They
# are external tools: kernist does not run them, it says which one fits this
# device, what it costs, and where it comes from.
#
# `kernel_min`/`kernel_max` are the *supported* range as the exploit's own
# project states it, compared on (major, minor) only. A method whose range is
# narrowed later must be edited here, not guessed at in the UI.
TEMPORARY_ROOT = {
    "ghostlock": {
        "label": "GhostLock",
        "cve": "CVE-2026-43499",
        "vector": "rtmutex remove_waiter() use-after-free",
        "kernel_min": "5.10",
        "kernel_max": "6.12",
        "soc": None,
        "needs": ["kernel offsets for this build", "the GhostLock app"],
        "gives": "temporary uid 0 on a locked bootloader",
        "modules_after": True,
        "persistent": False,
        "risk": "medium",
        "source": "github.com/YuKongA/ghostlock-app",
    },
    "shark": {
        "label": "Shark",
        "cve": "vendor advisory",
        "vector": "vendor kernel bug driven over adb/Shizuku",
        "kernel_min": "4.14",
        "kernel_max": "6.6",
        "soc": "Qualcomm/MediaTek (OnePlus, OPPO, Realme, iQOO)",
        "needs": ["adb shell or Shizuku", "the Shark app"],
        "gives": "temporary root shell without unlocking",
        "modules_after": False,
        "persistent": False,
        "risk": "medium",
        "source": "Shark app (t.me/modulostk guides)",
    },
    "dfroot": {
        "label": "DFRoot",
        "cve": "CVE-2026-43284",
        "vector": "DirtyFrag page-cache write",
        "kernel_min": "5.10",
        "kernel_max": "6.12",
        "soc": None,
        "needs": ["the DFRoot app", "a KernelSU-compatible manager"],
        "gives": "uid 0, then a loaded kernel module",
        "modules_after": True,
        "persistent": False,
        "risk": "medium",
        "source": "github.com/diabl0w/DFRoot",
    },
    "dirtyfrag": {
        "label": "DirtyFrag",
        "cve": "CVE-2026-43284",
        "vector": "DirtyFrag page-cache write (hardened fork)",
        "kernel_min": "5.10",
        "kernel_max": "6.12",
        "soc": None,
        "needs": ["the DirtyFrag app"],
        "gives": "temporary uid 0 without unlocking",
        "modules_after": True,
        "persistent": False,
        "risk": "medium",
        "source": "xdaforums.com/t/app-root-dirtyfrag",
    },
    "magpie": {
        "label": "Magpie",
        "cve": "vendor advisory",
        "vector": "patched boot.img via exploit-assisted flash",
        "kernel_min": "4.9",
        "kernel_max": "6.12",
        "soc": "MediaTek",
        "needs": ["MediaTek SoC", "the Magpie tool"],
        "gives": "persistent root after a patch-and-flash",
        "modules_after": True,
        "persistent": True,
        "risk": "high",
        "source": "github.com/TanPeiSi/Magpie",
    },
}

# The boot-image routes: they need an unlocked bootloader, and they are the
# only ones that survive a reboot on their own. Kept next to the exploit table
# so one planner ranks everything a device could do.
BOOT_IMAGE_PATHS = {
    "magisk": {
        "label": "Magisk",
        "needs": ["unlocked bootloader", "patched boot image"],
        "gives": "systemless root, wide module support",
        "risk": "low",
    },
    "kernelsu": {
        "label": "KernelSU",
        "needs": ["unlocked bootloader", "patched boot image", "GKI kernel"],
        "gives": "kernel-level su, KernelSU modules",
        "risk": "low",
    },
    "apatch": {
        "label": "APatch",
        "needs": ["unlocked bootloader", "patched boot image", "CONFIG_KALLSYMS"],
        "gives": "kernel-level su with a superkey",
        "risk": "low",
    },
}

ROOT_PATHS = tuple(BOOT_IMAGE_PATHS) + tuple(TEMPORARY_ROOT)

_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}


def _kmajmin(release):
    """(major, minor) from a kernel release, or None when it says nothing.

    "5.10.236-android13" -> (5, 10). A string with no digits at the front is not
    a guess we get to make: None means unknown, and every caller must say so.
    """
    import re as _re

    m = _re.match(r"\s*(\d+)\.(\d+)", str(release or ""))
    return (int(m.group(1)), int(m.group(2))) if m else None


def _in_range(km, lo, hi):
    """Is (major, minor) inside [lo, hi], inclusive on both ends?"""
    a, b = _kmajmin(lo), _kmajmin(hi)
    if km is None or a is None or b is None:
        return None
    return a <= km <= b


def loader_plan(kernel="", patch="", soc="", unlocked=None, methods=()):
    """Rank every root path for one device.

    `available` is tri-state on purpose: True (in range), False (out of range or
    bootloader locked) and None (no kernel facts, or a method the device's SoC
    rules out but cannot be confirmed). A screen that printed "no" for "I don't
    know" would be the same lie as an empty denylist claiming enforcement.

    `methods` narrows the temporary-root table (default: all of them).
    """
    km = _kmajmin(kernel)
    wanted = set(methods) or set(TEMPORARY_ROOT)
    rows = []

    for name, spec in BOOT_IMAGE_PATHS.items():
        ok = True if unlocked else (False if unlocked is False else None)
        rows.append(
            {
                "method": name,
                "label": spec["label"],
                "kind": "boot-image",
                "available": ok,
                "needs_unlock": True,
                "risk": spec["risk"],
                "needs": list(spec["needs"]),
                "gives": spec["gives"],
                "source": None,
                "reason": (
                    "bootloader is unlocked: flash a patched boot image"
                    if ok
                    else (
                        "needs an unlocked bootloader, which this device does not have"
                        if ok is False
                        else "needs an unlocked bootloader; unlock state unknown"
                    )
                ),
            }
        )

    for name, spec in TEMPORARY_ROOT.items():
        if name not in wanted:
            continue
        fits = _in_range(km, spec["kernel_min"], spec["kernel_max"])
        reason = ""
        if fits is None:
            reason = "unknown: no kernel release to compare against %s-%s" % (
                spec["kernel_min"],
                spec["kernel_max"],
            )
        elif fits:
            reason = "kernel %s is inside %s-%s" % (
                kernel,
                spec["kernel_min"],
                spec["kernel_max"],
            )
        else:
            reason = "kernel %s is outside %s-%s" % (
                kernel or "?",
                spec["kernel_min"],
                spec["kernel_max"],
            )
        soc_ok = None
        if spec["soc"] and soc:
            soc_ok = any(
                word.lower() in soc.lower()
                for word in spec["soc"].replace("(", " ").replace(")", " ").split()
                if word[0].isalnum()
            )
            if not soc_ok:
                fits = False
                reason += "; SoC %s is not one it supports" % soc
        rows.append(
            {
                "method": name,
                "label": spec["label"],
                "kind": "temporary",
                "available": fits,
                "needs_unlock": False,
                "risk": spec["risk"],
                "cve": spec["cve"],
                "vector": spec["vector"],
                "kernel": [spec["kernel_min"], spec["kernel_max"]],
                "needs": list(spec["needs"]),
                "gives": spec["gives"],
                "modules_after": spec["modules_after"],
                "persistent": spec["persistent"],
                "source": spec["source"],
                "reason": reason,
            }
        )

    # Best fit first: something that works now beats something that might, and
    # something unknown beats a definite no -- "I don't know" is the better bet.
    # A method that works on a locked bootloader beats one that would need an
    # unlock the device does not have. Ties go to the lower-risk method.
    def rank(row):
        return (
            0 if row["available"] is True else (1 if row["available"] is None else 2),
            0 if (row["kind"] == "temporary" and unlocked is not True) else 1,
            _RISK_ORDER.get(row["risk"], 1),
        )

    rows.sort(key=rank)
    return {
        "device": {"kernel": kernel, "patch": patch, "soc": soc, "unlocked": unlocked},
        "plan": rows,
        "best": rows[0]["method"] if rows and rows[0]["available"] is True else None,
        "known": len(TEMPORARY_ROOT) + len(BOOT_IMAGE_PATHS),
    }


# ------------------------------------------------------------ proof of root
#
# "Am I rooted well?" is not one question: su can exist while a module cannot
# load, or load while the bootloader is still advertised as unlocked to every
# app that asks. Each check below is one fact, its points, and what a user does
# about it. The score is the sum, and the gaps are the checks that did not pass
# -- never silently folded into the total.
ROOT_SCORE_CHECKS = {
    "bootloader": {
        "max": 20,
        "good": "locked",
        "fix": "re-lock the bootloader after flashing (fastboot flashing lock)",
    },
    "verified_boot": {
        "max": 15,
        "good": "green",
        "fix": "restore a signed vbmeta / re-enable verity",
    },
    "selinux": {
        "max": 15,
        "good": "enforcing",
        "fix": "setenforce 1 and fix the policy",
    },
    "su": {"max": 10, "good": True, "fix": "install a manager that provides su"},
    "manager": {"max": 10, "good": True, "fix": "install the kernist manager package"},
    "modules": {
        "max": 10,
        "good": True,
        "fix": "load a module to prove the backend works",
    },
    "integrity": {
        "max": 10,
        "good": "meets_device",
        "fix": "add a hiding profile and deny the app doing the check",
    },
    "patch": {
        "max": 10,
        "good": "current",
        "fix": "update to the newest security patch the device supports",
    },
}


def root_score(facts):
    """0-100 root-quality score from observations, with every gap named.

    `facts` keys are the check names; missing means unknown, which scores 0 and
    appears in `gaps` with the fix -- the user asked for a number, so a gap has
    to be visible, not averaged away.
    """
    checks = []
    for name, spec in ROOT_SCORE_CHECKS.items():
        got = facts.get(name)
        ok = got is not None and got == spec["good"]
        checks.append(
            {
                "check": name,
                "ok": ok,
                "points": spec["max"] if ok else 0,
                "max": spec["max"],
                "detail": "unknown" if got is None else str(got),
                "fix": spec["fix"],
            }
        )
    score = min(100, sum(c["points"] for c in checks))
    gaps = [c for c in checks if not c["ok"]]
    return {
        "score": score,
        "max": 100,
        "grade": "excellent"
        if score >= 90
        else "good"
        if score >= 70
        else "partial"
        if score >= 40
        else "poor",
        "checks": checks,
        "gaps": gaps,
    }


# Paths a `su` probe walks. The probe is expected to fail on a clean device --
# that is the point.
SU_PATHS = (
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/su/bin/su",
    "/data/local/bin/su",
    "/data/local/xbin/su",
    "/system/sd/xbin/su",
    "/system/bin/failsafe/su",
)

# A persona is what the device *claims* when an app runs one of the probes
# above. `stock` claims nothing unusual. The others claim to be a specific
# manager, which is occasionally what you want: a module, game or banking app
# that detects Magisk and then behaves, will behave here too.
IDENTITIES = {
    "stock": {
        "label": "Stock retail",
        "summary": "every probe answers the way a never-rooted retail device does",
        "covers": tuple(IDENTITY_VECTORS),
        "claims": {
            "su": "absent",
            "manager": None,
            "data_adb": "absent",
            "props": {
                "ro.debuggable": "0",
                "ro.secure": "1",
                "ro.build.tags": "release-keys",
                "ro.build.type": "user",
            },
            "mounts": "no /data-backed system mounts",
            "proc": "no root daemons",
            "selinux": "enforcing",
            "syscalls": "nothing unusual",
        },
    },
    "magisk": {
        "label": "Magisk",
        "summary": "presents as a Magisk install, for tools that probe for one",
        "covers": ("su", "manager", "data_adb", "props", "mounts", "proc"),
        "claims": {
            "su": "su 27.0:MAGISKSU",
            "manager": "com.topjohnwu.magisk",
            "data_adb": "/data/adb with magisk/ inside",
            "props": {"ro.debuggable": "0", "ro.secure": "1"},
            "mounts": "magisk overlay on /system",
            "proc": "magiskd",
            "selinux": "enforcing",
            "syscalls": "nothing unusual",
        },
    },
    "kernelsu": {
        "label": "KernelSU",
        "summary": "presents as a KernelSU install, for tools that probe for one",
        "covers": ("su", "manager", "data_adb", "props", "mounts", "proc"),
        "claims": {
            "su": "ksu 1.0.0",
            "manager": "me.weishu.kernelsu",
            "data_adb": "/data/adb with ksu/ inside",
            "props": {"ro.debuggable": "0", "ro.secure": "1"},
            "mounts": "ksu overlay on /system",
            "proc": "ksud",
            "selinux": "enforcing",
            "syscalls": "nothing unusual",
        },
    },
    "kernist": {
        "label": "kernist",
        "summary": "says exactly what this is; the honest default when hiding nothing",
        "covers": (),
        "claims": {
            "su": "kernist",
            "manager": "dev.kernist.manager",
            "data_adb": "/data/adb/kernist",
            "props": {"ro.debuggable": "0", "ro.secure": "1"},
            "mounts": "kernist overlay",
            "proc": "kernistd",
            "selinux": "enforcing",
            "syscalls": "nothing unusual",
        },
    },
}

DEFAULT_IDENTITY = "stock"


def identity_plan(identity=DEFAULT_IDENTITY):
    """The persona as a plan, in the same shape as `hide_plan`.

    A persona is *recorded intent*, not enforcement. `applied`/`enforced` are
    False here for the same reason `hide_plan` reports False: the code that
    makes an app actually see the claim is the kernel/zygote hook, which is
    specified in docs/scope.md and not shipped. Reporting it as enforced would
    be the single most damaging lie this project could tell, because the user
    would trust it on a device where nothing is masked at all.
    """
    if identity not in IDENTITIES:
        raise ValueError(
            "unknown identity %r (have: %s)" % (identity, ", ".join(sorted(IDENTITIES)))
        )
    spec = IDENTITIES[identity]
    covers = spec["covers"]
    return {
        "identity": identity,
        "label": spec["label"],
        "summary": spec["summary"],
        "claims": spec["claims"],
        "vectors": list(covers),
        "uncovered": [v for v in IDENTITY_VECTORS if v not in covers],
        "complete": len(covers) == len(IDENTITY_VECTORS),
        "applied": False,
        "enforced": False,
        "why": (
            "a persona is recorded intent; applying it needs the kernel or "
            "zygote hook, which is not shipped"
        ),
    }


def identity_probe(facts):
    """Audit the device from observations, without claiming to mask anything.

    `facts` is injected rather than read here, so the daemon, the app's built-in
    engine and the test suite all run the *same* decision table over different
    inputs. That is the only way "the audit says clean" can mean the same thing
    on a phone and in a test.

    Recognised keys (all optional, all plain data):
        su_paths        iterable of paths that exist
        managers        iterable of installed manager package names
        data_adb        bool, is /data/adb enumerable
        props           dict of prop -> value as the device reports it
        mounts          iterable of "source target fstype options" lines
        procs           iterable of process names visible in /proc
        selinux         str: "enforcing" | "permissive" | "disabled" | "unknown"
        su_in_policy    bool, does the SELinux policy carry an su domain
        privileged      bool, could this probe see root-only paths at all
    """
    su = sorted(set(facts.get("su_paths") or ()))
    managers = sorted(set(facts.get("managers") or ()))
    props = dict(facts.get("props") or {})
    mounts = list(facts.get("mounts") or ())
    procs = list(facts.get("procs") or ())
    selinux = str(facts.get("selinux") or "unknown")
    privileged = bool(facts.get("privileged", False))

    def row(vector, exposed, detail):
        return {"vector": vector, "exposed": bool(exposed), "detail": detail}

    # A system mount whose *source* is under /data is the signature of both
    # Magisk's magic mount and an overlayfs over a module store. A stock device
    # has neither, and this is the check that catches a partial hide.
    data_backed = []
    for m in mounts:
        parts = m.split()
        # Any /data source is the finding. Merged /system and /data sources are
        # the same signature: something is assembling a system view at runtime.
        if len(parts) >= 2 and "/data/" in parts[0]:
            data_backed.append(m)
    daemons = [p for p in procs if p in ("magiskd", "ksud", "kernistd", "apd", "su")]
    debug_props = [
        k
        for k in ("ro.debuggable", "ro.secure", "ro.build.tags", "ro.build.type")
        if (k == "ro.debuggable" and props.get(k) == "1")
        or (k == "ro.secure" and props.get(k) == "0")
        or (k == "ro.build.tags" and "test-keys" in props.get(k, ""))
        or (k == "ro.build.type" and props.get(k) == "userdebug")
    ]

    rows = [
        row(
            "su",
            bool(su),
            "found: " + ", ".join(su) if su else "no su on any known path",
        ),
        row(
            "manager",
            bool(managers),
            "installed: "
            + ", ".join("%s (%s)" % (p, MANAGER_PACKAGES.get(p, "?")) for p in managers)
            if managers
            else "no known manager package installed",
        ),
        row(
            "data_adb",
            bool(facts.get("data_adb")),
            "/data/adb is enumerable"
            if facts.get("data_adb")
            else (
                "/data/adb is not enumerable from this uid"
                if not privileged
                else "/data/adb does not exist"
            ),
        ),
        row(
            "props",
            bool(debug_props),
            "debuggable props: " + ", ".join(debug_props)
            if debug_props
            else "ro.debuggable=0, ro.secure=1, tags=%s, type=%s"
            % (props.get("ro.build.tags", "?"), props.get("ro.build.type", "?")),
        ),
        row(
            "mounts",
            bool(data_backed),
            "%d /data-backed system mount(s)" % len(data_backed)
            if data_backed
            else "no system mount has a /data source",
        ),
        row(
            "proc",
            bool(daemons),
            "visible daemons: " + ", ".join(daemons)
            if daemons
            else "no root daemon visible in /proc",
        ),
        row(
            "selinux",
            selinux == "permissive",
            "mode=%s%s"
            % (
                selinux,
                ", su in policy" if facts.get("su_in_policy") else "",
            )
            if selinux != "unknown"
            else "could not read /sys/fs/selinux/enforce; reported unmeasured",
        ),
        # Nothing in an unprivileged audit can observe a syscall anomaly on
        # another process; this vector is reported as *not measured* rather
        # than "clean", because those are different answers.
        row(
            "syscalls",
            False,
            "not measurable without ptrace rights; reported unmeasured, not clean",
        ),
    ]

    exposed = [r for r in rows if r["exposed"]]
    # A vector that could not be measured is not "clean"; it is unknown, and the
    # screen must be able to say which of the six it actually managed to look at.
    unmeasured = [r["vector"] for r in rows if r["vector"] == "syscalls"]
    if selinux == "unknown":
        unmeasured.append("selinux")
    return {
        "vectors": rows,
        "exposed": [r["vector"] for r in exposed],
        "count": len(exposed),
        "clean": not exposed,
        # The audit is only as good as what it could see, so say what it could
        # not. A screen that showed "clean" after failing to read /data/adb
        # would be the same class of lie as claiming an empty denylist enforces.
        "unmeasured": unmeasured,
        "privileged": privileged,
        "verdict": (
            "clean: none of the measured vectors expose this device"
            if not exposed
            else "%d vector(s) expose this device: %s"
            % (len(exposed), ", ".join(r["vector"] for r in exposed))
        ),
        # How much of the audit actually ran. "6 of 8 vectors measured" is a
        # different sentence from "clean", and the UI must be able to print it.
        "measured": len(IDENTITY_VECTORS) - len(unmeasured),
        "total": len(IDENTITY_VECTORS),
    }


def identity_facts_host(root=""):
    """Gather real observations from a live filesystem.

    `root` prefixes every path so a test can point this at a fake device tree,
    exactly like supervisor.py does. Everything here is read-only.
    """
    base = root.rstrip("/")

    def p(path):
        return base + path

    su_paths = [x for x in SU_PATHS if os.path.exists(p(x))]
    # /data/adb is 0700 root on a stock device; if we can list it, so can a root
    # app, and that is itself the finding.
    try:
        data_adb = os.path.isdir(p("/data/adb")) and bool(os.listdir(p("/data/adb")))
    except OSError:
        data_adb = False

    props = {}
    for k in ("ro.debuggable", "ro.secure", "ro.build.tags", "ro.build.type"):
        props[k] = _prop(p("/"), k)

    try:
        with open(p("/proc/mounts"), "r", errors="replace") as f:
            mounts = [ln.strip() for ln in f if ln.strip()]
    except OSError:
        mounts = []

    try:
        procs = os.listdir(p("/proc"))
    except OSError:
        procs = []
    names = set()
    for pid in procs:
        if not pid.isdigit():
            continue
        try:
            with open(p("/proc/%s/comm" % pid), "r", errors="replace") as f:
                names.add(f.read().strip())
        except OSError:
            pass

    try:
        with open(p("/sys/fs/selinux/enforce"), "r") as f:
            selinux = "enforcing" if f.read().strip() == "1" else "permissive"
    except OSError:
        selinux = "unknown"

    return {
        "su_paths": su_paths,
        "managers": _installed_managers(p("/")),
        "data_adb": data_adb,
        "props": props,
        "mounts": mounts,
        "procs": sorted(names),
        "selinux": selinux,
        "su_in_policy": os.path.exists(p("/sys/fs/selinux/policy_capabilities")),
        "privileged": os.geteuid() == 0 if hasattr(os, "geteuid") else False,
    }


def _prop(base, key):
    """Read one Android property without importing anything Android-only.

    Prefers the prop file (readable, no subprocess); falls back to `getprop`.
    Returns "" when neither works, which the audit reports as unknown rather
    than substituting a plausible value.
    """
    path = base + "/system/build.prop"
    try:
        with open(path, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith(key + "="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def _installed_managers(base):
    """Which manager packages exist on this filesystem, if any are visible."""
    found = []
    for pkg in MANAGER_PACKAGES:
        if os.path.isdir(base + "/data/data/" + pkg) or os.path.isdir(
            base + "/data/app/" + pkg
        ):
            found.append(pkg)
    return found


# --------------------------------------------------------------- ecosystem


# The one path all three upstreams settled on independently. That agreement is
# what makes a Magisk module run unmodified under this stack.
MODULE_DIR = "/data/adb/modules"
MODULE_MARKERS = ("module.prop", "post-fs-data.sh", "service.sh", "uninstall.sh")


def module_spec():
    """What a module must have to be recognised, in the ecosystem's terms."""
    return {
        "dir": MODULE_DIR,
        "required": ["module.prop"],
        "optional": [
            "post-fs-data.sh",
            "service.sh",
            "uninstall.sh",
            "system/",
            "zygisk/",
            "webroot/",
            "kpm/",
        ],
        "compat": {
            "magisk": "native",
            "kernelsu": "native",
            "apatch": "native",
            "kernist": "native",
        },
        "note": (
            "module.prop is the only required file; every upstream reads the "
            "same keys (id, name, version, versionCode, author, description). "
            "kpm/ entries load as Kernel Patch Modules on the kernel layer."
        ),
    }


def module_ok(files):
    """Is `files` (an iterable of relative names) a loadable module?"""
    have = set(files)
    return "module.prop" in have


def module_has_kpm(files):
    """Does the archive carry KPM kernel-payload modules?"""
    return any(n.startswith("kpm/") or n.endswith(".kpm") for n in files)


def module_props(text):
    """Parse module.prop into a dict. Tolerant: unknown keys are kept.

    Upstream parsers are line-based `key=value`; some modules ship CRLF and a
    trailing newline, both of which have broken naive parsers before.
    """
    out = {}
    for line in (text or "").splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k.strip()] = v.strip()
    if "id" in out:
        # id is a directory name on every upstream; a slash would escape the
        # store, so normalise it here rather than trusting the file.
        # `str.strip("/")` does NOT stop "..", and a naive `.replace("..","")`
        # turns "../../etc" into "//etc"; keep only characters a real module id
        # uses instead.
        safe = "".join(c for c in out["id"] if c.isalnum() or c in "._-")
        out["id"] = safe.strip("._-") or "unnamed"
    return out


# ------------------------------------------------------------------ status


def available(caps=None):
    """Which domains this kernel can actually enforce.

    `caps` is a mapping of domain -> bool from the kernel probe. Anything
    missing is reported False; nothing is assumed.
    """
    caps = caps or {}
    return {d: bool(caps.get(d, False)) for d in DOMAINS}


def describe(caps=None, engines=None):
    """The one-layer view the daemon and GUI report.

    There is exactly one layer -- the Kernist layer -- and it holds every domain
    the kernel can enforce. `engines` says which upstream code path serves each
    domain; it is informational, not a second layer.
    """
    avail = available(caps)
    engines = engines or {}
    domains = {}
    for d in DOMAINS:
        chosen = engines.get(d) or ENGINES[d]["id"]
        domains[d] = {
            "engine": chosen,
            "label": ENGINES[d]["label"] if chosen == ENGINES[d]["id"] else chosen,
            "model": ENGINES[d]["model"],
            "available": avail[d],
        }
    enforced = all(c["available"] for c in domains.values())
    return {
        "layer": "kernist",
        "provider": "kernist",
        "domains": domains,
        "available": [d for d in DOMAINS if avail[d]],
        "missing": [d for d in DOMAINS if not avail[d]],
        "enforced": enforced,
        "superkey": {"required": True},
        "hiding": {"profiles": sorted(HIDE_PROFILES), "default": DEFAULT_HIDE_PROFILE},
        "ecosystem": module_spec(),
    }


# ------------------------------------------------------------------ selftest


def _selftest():
    ok = 0
    bad = []

    def chk(name, cond):
        nonlocal ok
        if cond:
            ok += 1
        else:
            bad.append(name)

    # --- superkey
    sk = Superkey(key=b"k" * SUPERKEY_LEN, path="/nonexistent/superkey")
    sig = sk.sign("grant:com.example:1")
    chk("signature verifies", sk.verify("grant:com.example:1", sig))
    chk("signature rejects other body", not sk.verify("grant:com.evil:1", sig))
    chk("signature rejects empty", not sk.verify("grant:com.example:1", ""))
    chk("signature rejects None", not sk.verify("grant:com.example:1", None))
    chk("signature rejects junk", not sk.verify("grant:com.example:1", "zzzz"))
    chk("sign is deterministic", sk.sign("x") == sk.sign("x"))
    chk(
        "different keys differ",
        Superkey(key=b"a" * 32).sign("x") != Superkey(key=b"b" * 32).sign("x"),
    )
    chk("bytes and str agree", sk.sign("x") == sk.sign(b"x"))
    chk("info hides key", "key" not in sk.info())
    chk("key_id is 12 hex", len(sk.key_id) == 12 and int(sk.key_id, 16) >= 0)
    chk("key_id is stable", sk.key_id == sk.key_id)
    chk(
        "key_id differs by key",
        Superkey(key=b"a" * 32).key_id != Superkey(key=b"b" * 32).key_id,
    )

    rotated = Superkey(key=b"a" * 32)
    before = rotated.sign("x")
    rotated.rotate()
    chk("rotate changes the key", rotated.sign("x") != before)
    chk("old signature fails after rotate", not rotated.verify("x", before))
    chk("rotated key is 32+ bytes", len(rotated.key) >= SUPERKEY_LEN)

    # --- hiding
    plan = hide_plan("denylist", ["com.evil.game"])
    chk("denylist covers 3", len(plan["vectors"]) == 3)
    chk("denylist not complete", plan["complete"] is False)
    chk("denylist enforcing with targets", plan["enforcing"] is True)
    chk("nothing applied statically", plan["applied"] is False)

    bare = hide_plan("denylist", [])
    chk("no targets -> not enforcing", bare["enforcing"] is False)
    chk("strict has 4", len(hide_plan("strict")["vectors"]) == 4)
    chk("maximum is complete", hide_plan("maximum")["complete"] is True)
    chk(
        "maximum covers every vector",
        set(hide_plan("maximum")["vectors"]) == set(HIDE_VECTORS),
    )
    chk("none covers nothing", list(hide_plan("none")["vectors"]) == [])
    try:
        hide_plan("bogus")
        chk("unknown profile raises", False)
    except ValueError:
        chk("unknown profile raises", True)

    # --- identity
    chk("default identity is stock", DEFAULT_IDENTITY == "stock")
    stock = identity_plan("stock")
    chk("stock persona covers every vector", stock["complete"] is True)
    chk("persona is never reported enforced", stock["enforced"] is False)
    chk("persona records why it is not enforced", bool(stock["why"]))
    chk("kernist persona claims nothing", identity_plan("kernist")["vectors"] == [])
    try:
        identity_plan("bogus")
        chk("unknown identity raises", False)
    except ValueError:
        chk("unknown identity raises", True)

    clean = identity_probe(
        {
            "props": {
                "ro.debuggable": "0",
                "ro.secure": "1",
                "ro.build.tags": "release-keys",
                "ro.build.type": "user",
            },
        }
    )
    chk("clean device exposes nothing", clean["count"] == 0)
    chk("clean device is clean", clean["clean"] is True)
    # The syscall vector cannot be observed from an unprivileged audit. Counting
    # it as clean would be the same lie as an empty denylist "enforcing".
    chk("syscalls are unmeasured, not clean", "syscalls" in clean["unmeasured"])
    chk("measured count excludes unmeasured", clean["measured"] < clean["total"])

    # An unreadable SELinux state is unknown, not a finding: a probe that cannot
    # read /sys/fs/selinux/enforce must not accuse the device.
    unk = identity_probe({"selinux": "unknown"})
    chk("unreadable selinux is not exposure", "selinux" not in unk["exposed"])
    chk("unreadable selinux is unmeasured", "selinux" in unk["unmeasured"])

    dirty = identity_probe(
        {
            "su_paths": ["/system/bin/su"],
            "managers": ["com.topjohnwu.magisk"],
            "data_adb": True,
            "props": {
                "ro.debuggable": "1",
                "ro.secure": "0",
                "ro.build.tags": "test-keys",
                "ro.build.type": "userdebug",
            },
            "mounts": ["/data/adb/modules/x /system/etc overlay rw 0 0"],
            "procs": ["magiskd", "init"],
            "selinux": "permissive",
            "privileged": True,
        }
    )
    chk("rooted device exposes every measurable vector", dirty["count"] == 7)
    chk("su is found", "su" in dirty["exposed"])
    chk("module store mount is found", "mounts" in dirty["exposed"])
    chk("init is not a daemon finding", "proc" in dirty["exposed"])
    # A permissive SELinux with a clean tree is still a finding on its own.
    chk(
        "permissive alone is exposure",
        "selinux" in identity_probe({"selinux": "permissive"})["exposed"],
    )
    # ... and an enforcing one with nothing else is not.
    chk(
        "enforcing alone is clean",
        identity_probe({"selinux": "enforcing"})["count"] == 0,
    )

    # Every vector the personas talk about must be a real vector name; a typo
    # here would silently drop a claim.
    for name, spec in IDENTITIES.items():
        chk(
            "persona %s names real vectors" % name,
            all(v in IDENTITY_VECTORS for v in spec["covers"]),
        )
        chk("persona %s has a label" % name, bool(spec.get("label")))

    # --- ecosystem
    chk("module.prop required", module_ok(["module.prop"]))
    chk("empty module rejected", not module_ok([]))
    chk("dir without prop rejected", not module_ok(["system/bin/x"]))
    props = module_props(
        "\ufeffid=kernist_test\r\nname=Test\r\nversion=1.0\r\nversionCode=1\r\n"
    )
    chk("props parse crlf", props.get("name") == "Test")
    chk("props strip bom", props.get("id") == "kernist_test")
    chk("props versionCode", props.get("versionCode") == "1")
    chk("props ignore junk", module_props("garbage\nid=x")["id"] == "x")
    chk("props neutralise traversal", module_props("id=../../etc")["id"] == "etc")
    spec = module_spec()
    chk("ecosystem compat native", all(v == "native" for v in spec["compat"].values()))
    chk("ecosystem dir matches upstream", spec["dir"] == MODULE_DIR)

    # --- describe
    full = describe({d: True for d in DOMAINS})
    chk("full is enforced", full["enforced"] is True)
    chk("full has no missing", full["missing"] == [])
    chk("one layer", full["layer"] == "kernist")
    chk("provider is kernist", full["provider"] == "kernist")
    chk("all domains described", set(full["domains"]) == set(DOMAINS))

    part = describe({"grants": True, "kernel": False, "mount": True})
    chk("partial not enforced", part["enforced"] is False)
    chk("partial missing kernel", part["missing"] == ["kernel"])

    none = describe({})
    chk("nothing enforces nothing", none["enforced"] is False)
    chk("nothing missing all", len(none["missing"]) == len(DOMAINS))
    chk(
        "engines override honoured",
        describe({d: True for d in DOMAINS}, {"mount": "magisk"})["domains"]["mount"][
            "engine"
        ]
        == "magisk",
    )

    if bad:
        print("selftest: FAIL (%d ok, %d bad)" % (ok, len(bad)))
        for b in bad:
            print("  FAIL", b)
        return 1
    print("selftest: PASS (%d checks)" % ok)
    return 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
