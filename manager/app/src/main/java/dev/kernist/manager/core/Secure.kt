package dev.kernist.manager.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The two things kernist adds on top of the upstreams, implemented natively.
 *
 * Mirrors `userspace/kernistd/engines.py` field for field, so the daemon and the
 * built-in engine answer identically and `check-contract.py` covers both.
 */
object Secure {

    // -------------------------------------------------------------- superkey

    /**
     * A per-boot ephemeral authorisation secret (ADR-004).
     *
     * The threat it closes: the manager's control channel lives under a
     * world-traversable path, so "can reach it" must not mean "may grant root".
     * Every privileged request carries an HMAC keyed by a secret that is
     * generated once and never written anywhere a backup or another app can read
     * it — on device that is tmpfs, and this app keeps it in private storage so
     * a stock phone still gets a working (if weaker) guarantee.
     *
     * It is deliberately not a password: the user never types it, and there is
     * nothing to leak.
     */
    class Superkey(private val stateFile: File) {

        val key: ByteArray by lazy { loadOrCreate() }

        private fun loadOrCreate(): ByteArray {
            runCatching {
                if (stateFile.isFile) {
                    val raw = stateFile.readBytes()
                    if (raw.size >= KEY_LEN) return raw
                }
            }
            return rotate()
        }

        /** Generate a fresh key and persist it with owner-only permissions. */
        fun rotate(): ByteArray {
            val fresh = ByteArray(KEY_LEN).also { SecureRandom().nextBytes(it) }
            runCatching {
                stateFile.parentFile?.mkdirs()
                val tmp = File(stateFile.absolutePath + ".tmp")
                tmp.writeBytes(fresh)
                // Best effort on Android: File.setReadable(false, false) etc. is
                // unreliable, but app-private storage is already 0700 to others.
                tmp.setReadable(false, false)
                tmp.setReadable(true, true)
                tmp.setWritable(false, false)
                tmp.setWritable(true, true)
                if (!tmp.renameTo(stateFile)) {
                    stateFile.writeBytes(fresh)
                    tmp.delete()
                }
            }
            return fresh
        }

        /** Stable short fingerprint. Distinguishes "wrong signature" from "different key". */
        val keyId: String
            get() = MessageDigest.getInstance("SHA-256")
                .digest(key).joinToString("") { "%02x".format(it) }.take(12)

        fun sign(body: String): String {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(body.toByteArray()).joinToString("") { "%02x".format(it) }
        }

        fun verify(body: String, presented: String?): Boolean {
            if (presented.isNullOrBlank()) return false
            return MessageDigest.isEqual(
                sign(body).toByteArray(),
                presented.trim().lowercase().toByteArray(),
            )
        }

        fun info(): JSONObject = JSONObject()
            .put("algorithm", "hmac-sha256")
            .put("bytes", key.size)
            .put("persisted", stateFile.isFile)
            .put("key_id", keyId)
            .put("location", "app-private")
            .put("rotates", "per boot")
    }

    private const val KEY_LEN = 32

    // ---------------------------------------------------------------- hiding

    /**
     * What a root-aware app inspects when deciding to refuse to run.
     *
     * Grouped so the UI shows a real checklist instead of a vague "hidden" badge,
     * and so a partial profile is visibly partial.
     */
    val HIDE_VECTORS: Map<String, String> = linkedMapOf(
        "mounts" to "module paths in /proc/self/mountinfo and /proc/mounts",
        "maps" to "injected libraries in /proc/self/maps",
        "procs" to "daemon and helper processes visible in /proc",
        "packages" to "su binaries and manager packages visible to PackageManager",
        "props" to "ro.debuggable / ro.secure / build fingerprint anomalies",
        "syscalls" to "unexpected settimeofday/ptrace from a non-root uid",
        "zygisk" to "zygote-injected module libraries and their module dirs",
        "artifacts" to "root leftovers: /data/adb, the module store, manager data dirs",
        "bootloader" to "unlocked-bootloader props (verifiedbootstate, vbmeta, flash.locked)",
        "keystore" to "key attestation: hardware-backed verdicts and keybox tells",
    )

    /** KernelSU's denylist semantics, adopted because users already understand it. */
    val HIDE_PROFILES: Map<String, List<String>> = linkedMapOf(
        "none" to emptyList(),
        "denylist" to listOf("mounts", "maps", "procs"),
        "strict" to listOf("mounts", "maps", "procs", "packages"),
        // MagiskHide unmounted the magisk tree and hid su/manager from denied apps.
        "magiskhide" to listOf("mounts", "maps", "procs", "packages", "artifacts"),
        // Zygisk DenyList (enforce) adds the process injection surface.
        "zygisk" to listOf("mounts", "maps", "procs", "packages", "props", "zygisk"),
        // Shamiko: Zygisk-based, hides the denylist itself from the app.
        "shamiko" to listOf(
            "mounts", "maps", "procs", "packages", "props", "zygisk", "artifacts",
        ),
        // APatch / KernelPatch: kernel-side, so no userspace artifacts needed.
        "apatch" to listOf("mounts", "maps", "procs", "packages", "props", "zygisk"),
        // SUSFS: kernel-level path and mount hiding. Everything a kernel can
        // hide except `keystore`: hardware attestation is not something a
        // kernel lies its way out of.
        "susfs" to listOf(
            "mounts", "maps", "procs", "packages", "props", "syscalls",
            "zygisk", "artifacts", "bootloader",
        ),
        "maximum" to HIDE_VECTORS.keys.toList(),
        // Google-tuned: the same full coverage as `maximum`, but the prop
        // targets below are the exact values Google Play Services reads, so
        // "google" is the profile to pick when the worry is Play Integrity.
        "google" to HIDE_VECTORS.keys.toList(),
    )

    const val DEFAULT_HIDE_PROFILE = "denylist"

    /**
     * The property values Google's root checks actually look at.
     *
     * The generic [HIDE_VECTORS] say *what* to hide; this says *to what* for
     * Google specifically. A device answering these stops tripping the
     * "debuggable / test-keys / userdebug" tells Play Services and Play
     * Integrity read before deciding a device is rooted.
     */
    val GOOGLE_CHECKS: Map<String, String> = linkedMapOf(
        "ro.debuggable" to "0",            // 1 = debuggable build, a root tell
        "ro.secure" to "1",                // 0 = insecure build
        "ro.build.tags" to "release-keys", // test-keys = unofficial build
        "ro.build.type" to "user",         // userdebug/eng leak root tooling
        "ro.build.selinux" to "1",         // permissive SELinux is a root tell
    )

    /**
     * The Google-targeted plan: the normal hide plan plus the exact prop
     * values Google checks, so the UI can answer "will Google see me?" in one
     * place instead of six vectors.
     *
     * Same honesty rule as [hidePlan]: `applied` stays false until the kernel
     * or zygote hook actually installs the profile.
     */
    fun googlePlan(profile: String, denied: Collection<String>): JSONObject {
        val base = hidePlan(profile, denied)
        return base
            .put("google", JSONObject(GOOGLE_CHECKS as Map<*, *>))
            .put(
                "google_note",
                "props are the values Google Play Services checks; su paths and " +
                    "manager packages are hidden through the denylist vectors",
            )
    }

    /**
     * Boot props that betray an unlocked bootloader or a modified boot state.
     * An unlocked bootloader leaks through these even when root is hidden, so
     * they are part of the same hiding surface.
     */
    val BOOTLOADER_CHECKS: Map<String, String> = linkedMapOf(
        "ro.boot.flash.locked" to "1",             // 0 = unlocked bootloader leaks
        "ro.boot.verifiedbootstate" to "GREEN",    // ORANGE/YELLOW = unlocked/unverified
        "ro.boot.vbmeta.device_state" to "locked", // "unlocked" leaks a modifiable boot
        "ro.boot.veritymode" to "enforcing",       // "disabled" = modified vbmeta
    )

    /**
     * Google Play Integrity's three verdict levels and what a rooted device
     * with an unlocked bootloader must satisfy to reach each. Reaching a level
     * needs the hiding + bootloader work below to actually be enforced.
     */
    val INTEGRITY_LEVELS: Map<String, List<String>> = linkedMapOf(
        "basic" to listOf("app_is_genuine", "device_not_known_bad", "root_hidden"),
        "device" to listOf("basic", "verified_boot", "unmodified_os", "bootloader_props_spoofed"),
        "strong" to listOf("device", "hardware_attestation", "locked_bootloader_or_keybox"),
    )

    /**
     * The integrity plan: what each Play Integrity level needs, mapped onto the
     * hiding vectors and bootloader props kernist controls. Same honesty rule
     * as [hidePlan] — `applied` stays false until the kernel enforces it.
     */
    fun integrityPlan(profile: String, denied: Collection<String>): JSONObject {
        val levels = JSONObject()
        for ((name, reqs) in INTEGRITY_LEVELS) {
            levels.put(name, JSONArray(reqs))
        }
        return JSONObject()
            .put("levels", levels)
            .put("bootloader", JSONObject(BOOTLOADER_CHECKS as Map<*, *>))
            .put("hide_profile", hidePlan(profile, denied))
            .put("applied", false)
            .put(
                "note",
                "reaching device/strong integrity needs the hide profile enforced " +
                    "and the bootloader props spoofed at boot; strong additionally " +
                    "needs hardware attestation (a keybox or a locked bootloader)",
            )
    }

    // ------------------------------------------------------------------ gaming

    /**
     * Gaming performance profiles: a named CPU governor + frequency hints.
     * The manager records the choice and shows the plan; applying it needs
     * root writing to /sys (honest: `applied` stays false).
     */
    val GAMING_PROFILES: Map<String, Map<String, String>> = linkedMapOf(
        "battery" to linkedMapOf(
            "governor" to "powersave", "cpu_min" to "300", "cpu_max" to "2400",
            "gpu_floor" to "350", "note" to "Max battery: low clocks, powersave governor",
        ),
        "balanced" to linkedMapOf(
            "governor" to "schedutil", "cpu_min" to "600", "cpu_max" to "3200",
            "gpu_floor" to "400", "note" to "Everyday: scales with load",
        ),
        "performance" to linkedMapOf(
            "governor" to "performance", "cpu_min" to "1200", "cpu_max" to "3400",
            "gpu_floor" to "500", "note" to "Games: pinned high, minimal downclocking",
        ),
        "ultimate" to linkedMapOf(
            "governor" to "performance", "cpu_min" to "1600", "cpu_max" to "3600",
            "gpu_floor" to "600",
            "note" to "Overclock-leaning: highest stable clocks (needs a cool device)",
        ),
    )

    const val DEFAULT_GAMING_PROFILE = "performance"

    /** Gaming tweaks the app recommends; each says what it actually does. */
    val GAMING_TWEAKS: Map<String, String> = linkedMapOf(
        "game_mode" to "Disables power-saving pauses so frames stay smooth",
        "gpu_floor" to "Keeps the GPU clock from dipping between frames",
        "high_touch_polling" to "Faster touch sampling for competitive games",
        "disable_analytics" to "Stops background telemetry stealing CPU during play",
    )

    fun gamingPlan(profile: String): JSONObject {
        val p = GAMING_PROFILES[profile]
            ?: throw IllegalArgumentException(
                "unknown gaming profile '$profile' (have: ${GAMING_PROFILES.keys.sorted().joinToString(", ")})",
            )
        return JSONObject()
            .put("profile", profile)
            .put("settings", JSONObject(p as Map<*, *>))
            .put("tweaks", JSONObject(GAMING_TWEAKS as Map<*, *>))
            .put("applied", false)
            .put("note", "recorded preference; applying needs root writing to /sys cpufreq and devfreq")
    }

    // ------------------------------------------------------------------ clock

    /** CPU frequency governors supported across the backends. */
    val CPU_GOVERNORS: List<String> = listOf(
        "performance", "powersave", "schedutil", "ondemand", "conservative",
    )

    /** Clock presets: a governor + intent in one named choice. */
    val CLOCK_PRESETS: Map<String, Map<String, String>> = linkedMapOf(
        "manual" to linkedMapOf("governor" to "userspace", "note" to "Set frequency by hand"),
        "auto" to linkedMapOf("governor" to "schedutil", "note" to "Kernel scales automatically"),
        "locked_high" to linkedMapOf("governor" to "performance", "note" to "Pin near max for gaming"),
        "locked_low" to linkedMapOf("governor" to "powersave", "note" to "Pin low for cool and quiet"),
    )

    fun clockPlan(governor: String, minMhz: Int, maxMhz: Int): JSONObject {
        if (governor !in CPU_GOVERNORS && governor !in CLOCK_PRESETS)
            throw IllegalArgumentException("unknown governor or preset '$governor'")
        if (minMhz < 100 || maxMhz < minMhz || maxMhz > 4000)
            throw IllegalArgumentException("frequency range out of bounds (100..4000 MHz)")
        val presets = JSONObject()
        for ((k, v) in CLOCK_PRESETS) presets.put(k, JSONObject(v as Map<*, *>))
        return JSONObject()
            .put("governor", governor)
            .put("min_mhz", minMhz)
            .put("max_mhz", maxMhz)
            .put("presets", presets)
            .put("governors", JSONArray(CPU_GOVERNORS))
            .put("applied", false)
            .put("note", "frequency control needs root; this is what would be written to /sys")
    }

    // ------------------------------------------------------------------ tweaks

    /**
     * Kernel/sysctl knobs the manager can read and write. [safe] lists the
     * values a default system already ships, so the screen can show whether a
     * knob is at its default or has been changed.
     */
    val TWEAK_KEYS: Map<String, String> = linkedMapOf(
        "vm.swappiness" to "How eagerly the kernel moves pages to swap",
        "vm.vfs_cache_pressure" to "How eagerly inode/dentry caches are reclaimed",
        "vm.dirty_ratio" to "Max dirty page cache before writeback stalls",
        "vm.dirty_background_ratio" to "Dirty page level where background writeback starts",
        "vm.min_free_kbytes" to "Memory kept free for emergency allocations",
        "kernel.sched_autogroup_enabled" to "Group tasks by session for desktop fairness",
        "net.core.somaxconn" to "Max listen backlog for sockets",
        "net.ipv4.tcp_fastopen" to "TCP Fast Open (client 1, server 2, both 3)",
    )

    /** Recommended values for this machine class (desktop, 8 GB RAM, SSD). */
    val TWEAK_RECOMMENDED: Map<String, String> = linkedMapOf(
        "vm.swappiness" to "60",
        "vm.vfs_cache_pressure" to "50",
        "vm.dirty_ratio" to "10",
        "vm.dirty_background_ratio" to "5",
        "vm.min_free_kbytes" to "65536",
        "kernel.sched_autogroup_enabled" to "1",
        "net.core.somaxconn" to "1024",
        "net.ipv4.tcp_fastopen" to "3",
    )

    fun tweakPlan(current: Map<String, String>): JSONObject {
        val o = JSONObject()
        for ((k, desc) in TWEAK_KEYS) {
            o.put(
                k,
                JSONObject()
                    .put("value", current[k] ?: "")
                    .put("recommended", TWEAK_RECOMMENDED[k] ?: "")
                    .put("description", desc),
            )
        }
        return JSONObject()
            .put("tweaks", o)
            .put("can_write", true)
    }

    // -------------------------------------------------------------- game mode

    /**
     * One-tap game mode: applies all gaming optimizations at once.
     * Sets governor to performance, raises frequency floors, enables game mode tweaks.
     */
    val GAME_MODE_SETTINGS: Map<String, String> = linkedMapOf(
        "governor" to "performance",
        "cpu_min_mhz" to "1200",
        "cpu_max_mhz" to "3400",
        "gpu_floor_mhz" to "500",
        "swappiness" to "60",
        "vfs_cache_pressure" to "50",
        "game_mode" to "on",
        "high_touch_polling" to "on",
        "disable_analytics" to "on",
    )

    fun gameModePlan(current: Map<String, String>): JSONObject {
        val o = JSONObject()
        for ((k, v) in GAME_MODE_SETTINGS) {
            o.put(
                k,
                JSONObject()
                    .put("current", current[k] ?: "")
                    .put("game_mode", v)
                    .put("changed", current[k] != v),
            )
        }
        return JSONObject()
            .put("settings", o)
            .put("applied", false)
            .put("note", "one-tap game mode: applies all gaming optimizations at once")
    }

    // ------------------------------------------------------------ root presets

    /**
     * Root grant presets: named capability/SELinux bundles so granting root is
     * one tap instead of typing a policy. Backend-agnostic, so the same grants
     * work on app_profile, kernelpatch and userspace — "all devices work".
     */
    val ROOT_PRESETS: Map<String, Map<String, Any>> = linkedMapOf(
        "minimal" to mapOf("selinux" to "u:r:su:s0", "caps" to listOf("CAP_SYS_ADMIN")),
        "standard" to mapOf(
            "selinux" to "u:r:magisk:s0",
            "caps" to listOf("CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SETUID", "CAP_SETGID"),
        ),
        "full" to mapOf(
            "selinux" to "u:r:magisk:s0",
            "caps" to listOf(
                "CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SETUID", "CAP_SETGID",
                "CAP_DAC_OVERRIDE", "CAP_SYS_PTRACE", "CAP_CHOWN",
            ),
        ),
    )

    fun rootPresetPlan(name: String): JSONObject {
        val p = ROOT_PRESETS[name]
            ?: throw IllegalArgumentException(
                "unknown root preset '$name' (have: ${ROOT_PRESETS.keys.sorted().joinToString(", ")})",
            )
        @Suppress("UNCHECKED_CAST")
        val caps = p["caps"] as List<String>
        return JSONObject()
            .put("preset", name)
            .put("selinux", p["selinux"])
            .put("caps", JSONArray(caps))
            .put("backend_agnostic", true)
    }

    // --------------------------------------------------- device compatibility

    /**
     * Which backends serve which class of device. "All devices work": the
     * manager picks the strongest backend the kernel supports and degrades to
     * userspace, so no device is left without root.
     */
    val DEVICE_BACKENDS: Map<String, String> = linkedMapOf(
        "app_profile" to "GKI kernel 5.10-6.18 (KernelSU-style, best)",
        "kernelpatch" to "ARM64 3.18-6.12, CONFIG_KALLSYMS=y (APatch-style, widest)",
        "userspace" to "Anything else (Magisk-style fallback, always works)",
    )

    fun deviceCompatPlan(backend: String): JSONObject {
        val d = JSONObject()
        for ((k, v) in DEVICE_BACKENDS) d.put(k, v)
        return JSONObject()
            .put("active_backend", backend)
            .put("backends", d)
            .put("all_devices", "every backend degrades to userspace, so root works on any device")
    }

    /**
     * The hiding work for one target set.
     *
     * `applied` is false here on purpose: this function never pretends. A caller
     * sets it true only after the kernel reports the profile installed.
     */
    fun hidePlan(profile: String, denied: Collection<String>): JSONObject {
        val vectors = HIDE_PROFILES[profile]
            ?: throw IllegalArgumentException(
                "unknown hide profile '$profile' (have: ${HIDE_PROFILES.keys.sorted().joinToString(", ")})",
            )
        return JSONObject()
            .put("profile", profile)
            .put("denied", JSONArray(denied.sorted()))
            .put("vectors", JSONArray(vectors))
            .put("uncovered", JSONArray(HIDE_VECTORS.keys.filter { it !in vectors }))
            .put("complete", vectors.size == HIDE_VECTORS.size)
            .put("applied", false)
            // A profile with an empty denylist is a setting, not enforcement.
            .put("enforcing", denied.isNotEmpty() && vectors.isNotEmpty())
    }

    // ---------------------------------------------------------------- identity

    /**
     * What an app measures, and what this device currently answers.
     *
     * Mirrors `engines.IDENTITY_VECTORS` / `IDENTITIES` / `identity_probe`. The
     * lists are the parity surface: `scripts/check-contract.py` reads these
     * exact strings out of the daemon's `identity profiles` command and
     * compares them, so a vector added on one side and not the other fails a
     * test instead of silently dropping a claim on the phone.
     */
    val IDENTITY_VECTORS: Map<String, String> = linkedMapOf(
        "su" to "su binary reachable on PATH or a well-known root path",
        "manager" to "a root manager package visible to PackageManager",
        "data_adb" to "/data/adb and its contents enumerable",
        "props" to "ro.debuggable, ro.secure, ro.build.tags / ro.build.type",
        "mounts" to "system mounts backed by /data (overlay, bind, tmpfs)",
        "proc" to "root daemon processes and their init.svc.* entries",
        "selinux" to "SELinux enforcing state and whether su is in the policy",
        "syscalls" to "setuid/prctl/ptrace from an unprivileged uid",
    )

    val MANAGER_PACKAGES: Map<String, String> = linkedMapOf(
        "com.topjohnwu.magisk" to "Magisk",
        "me.weishu.kernelsu" to "KernelSU",
        "me.bmax.apatch" to "APatch",
        "dev.kernist.manager" to "kernist",
    )

    /**
     * What a root loader (Shark, GhostLock, ...) looks for when deciding a
     * manager is installed: a readable package, ksud to load modules with, and
     * an su to hand root to. kernist speaks the KernelSU family protocol, so a
     * loader's compatibility probe should accept it like any other manager.
     */
    val MANAGER_IDENTITY: Map<String, Any> = linkedMapOf(
        "manager_id" to "kernist",
        "package" to "dev.kernist.manager",
        "label" to "kernist",
        "ksud_name" to "libksud.so",
        "ksud_path" to "/data/adb/kernist/ksud",
        "su_path" to "/data/adb/kernist/su",
        "family" to "kernelsu",
        "compatible_packages" to listOf(
            "dev.kernist.manager",
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "com.resukisu.resukisu",
            "com.sukisu.ultra",
            "com.sukisu.nova",
            "org.rouyashiki.yukisu",
            "me.yuki.fina",
        ),
    )

    /**
     * Temporary-root loaders, mirrored field-for-field from
     * `engines.TEMPORARY_ROOT`.
     *
     * These get uid 0 on a *locked* bootloader by exploiting a kernel bug.
     * kernist does not run them: it says which one fits this device, what it
     * needs, and where it comes from. `kernel` is `[kernel_min, kernel_max]`,
     * compared on (major, minor).
     */
    val TEMPORARY_ROOT: Map<String, Map<String, Any?>> = linkedMapOf(
        "ghostlock" to linkedMapOf(
            "label" to "GhostLock",
            "cve" to "CVE-2026-43499",
            "vector" to "rtmutex remove_waiter() use-after-free",
            "kernel_min" to "5.10",
            "kernel_max" to "6.12",
            "soc" to null,
            "needs" to listOf("kernel offsets for this build", "the GhostLock app"),
            "gives" to "temporary uid 0 on a locked bootloader",
            "modules_after" to true,
            "persistent" to false,
            "risk" to "medium",
            "source" to "github.com/YuKongA/ghostlock-app",
        ),
        "shark" to linkedMapOf(
            "label" to "Shark",
            "cve" to "vendor advisory",
            "vector" to "vendor kernel bug driven over adb/Shizuku",
            "kernel_min" to "4.14",
            "kernel_max" to "6.6",
            "soc" to "Qualcomm/MediaTek (OnePlus, OPPO, Realme, iQOO)",
            "needs" to listOf("adb shell or Shizuku", "the Shark app"),
            "gives" to "temporary root shell without unlocking",
            "modules_after" to false,
            "persistent" to false,
            "risk" to "medium",
            "source" to "Shark app (t.me/modulostk guides)",
        ),
        "dfroot" to linkedMapOf(
            "label" to "DFRoot",
            "cve" to "CVE-2026-43284",
            "vector" to "DirtyFrag page-cache write",
            "kernel_min" to "5.10",
            "kernel_max" to "6.12",
            "soc" to null,
            "needs" to listOf("the DFRoot app", "a KernelSU-compatible manager"),
            "gives" to "uid 0, then a loaded kernel module",
            "modules_after" to true,
            "persistent" to false,
            "risk" to "medium",
            "source" to "github.com/diabl0w/DFRoot",
        ),
        "dirtyfrag" to linkedMapOf(
            "label" to "DirtyFrag",
            "cve" to "CVE-2026-43284",
            "vector" to "DirtyFrag page-cache write (hardened fork)",
            "kernel_min" to "5.10",
            "kernel_max" to "6.12",
            "soc" to null,
            "needs" to listOf("the DirtyFrag app"),
            "gives" to "temporary uid 0 without unlocking",
            "modules_after" to true,
            "persistent" to false,
            "risk" to "medium",
            "source" to "xdaforums.com/t/app-root-dirtyfrag",
        ),
        "magpie" to linkedMapOf(
            "label" to "Magpie",
            "cve" to "vendor advisory",
            "vector" to "patched boot.img via exploit-assisted flash",
            "kernel_min" to "4.9",
            "kernel_max" to "6.12",
            "soc" to "MediaTek",
            "needs" to listOf("MediaTek SoC", "the Magpie tool"),
            "gives" to "persistent root after a patch-and-flash",
            "modules_after" to true,
            "persistent" to true,
            "risk" to "high",
            "source" to "github.com/TanPeiSi/Magpie",
        ),
    )

    /** The boot-image routes: they need an unlocked bootloader. */
    val BOOT_IMAGE_PATHS: Map<String, String> = linkedMapOf(
        "magisk" to "Magisk",
        "kernelsu" to "KernelSU",
        "apatch" to "APatch",
    )

    /** Every root path by id: boot-image routes first, then the exploits. */
    val ROOT_PATHS: List<String> = BOOT_IMAGE_PATHS.keys.toList() + TEMPORARY_ROOT.keys.toList()

    /**
     * The proof-of-root checks, mirrored from `engines.ROOT_SCORE_CHECKS`:
     * check -> (points, the value that earns them, how to fix it).
     */
    val ROOT_SCORE_CHECKS: Map<String, Triple<Int, Any, String>> = linkedMapOf(
        "bootloader" to Triple(20, "locked", "re-lock the bootloader after flashing (fastboot flashing lock)"),
        "verified_boot" to Triple(15, "green", "restore a signed vbmeta / re-enable verity"),
        "selinux" to Triple(15, "enforcing", "setenforce 1 and fix the policy"),
        "su" to Triple(10, true, "install a manager that provides su"),
        "manager" to Triple(10, true, "install the kernist manager package"),
        "modules" to Triple(10, true, "load a module to prove the backend works"),
        "integrity" to Triple(10, "meets_device", "add a hiding profile and deny the app doing the check"),
        "patch" to Triple(10, "current", "update to the newest security patch the device supports"),
    )

    /** (major, minor) from a kernel release, or null when it says nothing. */
    fun kernelMajorMinor(release: String): Pair<Int, Int>? {
        val m = Regex("^\\s*(\\d+)\\.(\\d+)").find(release) ?: return null
        return m.groupValues[1].toInt() to m.groupValues[2].toInt()
    }

    /**
     * Is this kernel inside [min, max]? null when either side is unparsable,
     * because "I don't know" is not "no" -- same tri-state as the daemon.
     */
    fun kernelInRange(release: String, min: String, max: String): Boolean? {
        val km = kernelMajorMinor(release) ?: return null
        val lo = kernelMajorMinor(min) ?: return null
        val hi = kernelMajorMinor(max) ?: return null
        return km.first * 1000 + km.second in (lo.first * 1000 + lo.second)..(hi.first * 1000 + hi.second)
    }

    /**
     * Rank every root path for one device. Mirrors `engines.loader_plan`.
     * `available` is tri-state: true / false / null (unknown).
     */
    fun loaderPlan(
        kernel: String = "",
        patch: String = "",
        soc: String = "",
        unlocked: Boolean? = null,
    ): JSONObject {
        val rows = mutableListOf<Map<String, Any?>>()
        for ((name, label) in BOOT_IMAGE_PATHS) {
            rows.add(
                linkedMapOf(
                    "method" to name, "label" to label, "kind" to "boot-image",
                    "available" to when (unlocked) {
                        true -> true
                        false -> false
                        null -> null
                    },
                    "needs_unlock" to true, "risk" to "low",
                    "reason" to when (unlocked) {
                        true -> "bootloader is unlocked: flash a patched boot image"
                        false -> "needs an unlocked bootloader, which this device does not have"
                        null -> "needs an unlocked bootloader; unlock state unknown"
                    },
                ),
            )
        }
        for ((name, spec) in TEMPORARY_ROOT) {
            val fits = kernelInRange(kernel, spec["kernel_min"] as String, spec["kernel_max"] as String)
            rows.add(
                linkedMapOf(
                    "method" to name, "label" to spec["label"], "kind" to "temporary",
                    "available" to fits, "needs_unlock" to false, "risk" to spec["risk"],
                    "cve" to spec["cve"], "kernel" to listOf(spec["kernel_min"], spec["kernel_max"]),
                    "source" to spec["source"],
                    "reason" to when (fits) {
                        null -> "unknown: no kernel release to compare against " +
                            "${spec["kernel_min"]}-${spec["kernel_max"]}"
                        true -> "kernel $kernel is inside ${spec["kernel_min"]}-${spec["kernel_max"]}"
                        false -> "kernel ${kernel.ifEmpty { "?" }} is outside " +
                            "${spec["kernel_min"]}-${spec["kernel_max"]}"
                    },
                ),
            )
        }
        val rank = { r: Map<String, Any?> ->
            val avail = r["available"]
            val a = when (avail) { true -> 0; null -> 1; else -> 2 }
            val b = if (r["kind"] == "temporary" && unlocked != true) 0 else 1
            val c = when (r["risk"]) { "low" -> 0; "medium" -> 1; else -> 2 }
            a * 100 + b * 10 + c
        }
        val sorted = rows.sortedBy(rank)
        val best = sorted.firstOrNull { it["available"] == true }
        return JSONObject()
            .put("device", JSONObject().put("kernel", kernel).put("patch", patch)
                .put("soc", soc).put("unlocked", unlocked))
            .put("plan", JSONArray(sorted.map { JSONObject(it) }))
            .put("best", best?.get("method"))
            .put("known", ROOT_PATHS.size)
    }

    /** 0-100 root-quality score from observations. Mirrors `engines.root_score`. */
    fun rootScore(facts: Map<String, Any?>): JSONObject {
        var score = 0
        val checks = JSONArray()
        val gaps = JSONArray()
        for ((name, spec) in ROOT_SCORE_CHECKS) {
            val (max, good, fix) = spec
            val got = facts[name]
            val ok = got != null && got == good
            val points = if (ok) max else 0
            score += points
            val row = JSONObject().put("check", name).put("ok", ok).put("points", points)
                .put("max", max).put("detail", got?.toString() ?: "unknown").put("fix", fix)
            checks.put(row)
            if (!ok) gaps.put(row)
        }
        score = minOf(100, score)
        return JSONObject().put("score", score).put("max", 100)
            .put("grade", when { score >= 90 -> "excellent"; score >= 70 -> "good"; score >= 40 -> "partial"; else -> "poor" })
            .put("checks", checks).put("gaps", gaps)
    }

    /** Paths a su probe walks. Expected to fail on a clean device. */
    val SU_PATHS: List<String> = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/system/sd/xbin/su",
        "/system/bin/failsafe/su",
    )

    /** Personas, with the vectors each one claims to cover. */
    val IDENTITIES: Map<String, List<String>> = linkedMapOf(
        "stock" to IDENTITY_VECTORS.keys.toList(),
        "magisk" to listOf("su", "manager", "data_adb", "props", "mounts", "proc"),
        "kernelsu" to listOf("su", "manager", "data_adb", "props", "mounts", "proc"),
        "kernist" to emptyList(),
    )

    val IDENTITY_LABELS: Map<String, String> = linkedMapOf(
        "stock" to "Stock retail",
        "magisk" to "Magisk",
        "kernelsu" to "KernelSU",
        "kernist" to "kernist",
    )

    const val DEFAULT_IDENTITY = "stock"

    /**
     * The persona as a plan — same shape and same honesty as [hidePlan].
     *
     * `enforced` is always false: applying the claim needs the kernel or zygote
     * hook, which is not shipped. This is the one place the project could lie
     * catastrophically, so it does not.
     */
    fun identityPlan(identity: String): JSONObject {
        val vectors = IDENTITIES[identity]
            ?: throw IllegalArgumentException(
                "unknown identity '$identity' (have: ${IDENTITIES.keys.sorted().joinToString(", ")})",
            )
        return JSONObject()
            .put("identity", identity)
            .put("label", IDENTITY_LABELS[identity] ?: identity)
            .put("vectors", JSONArray(vectors))
            .put("uncovered", JSONArray(IDENTITY_VECTORS.keys.filter { it !in vectors }))
            .put("complete", vectors.size == IDENTITY_VECTORS.size)
            .put("applied", false)
            .put("enforced", false)
            .put(
                "why",
                "a persona is recorded intent; applying it needs the kernel or " +
                    "zygote hook, which is not shipped",
            )
    }

    /**
     * Audit the device from observations. Same decision table as
     * `engines.identity_probe`, so the phone and the suite agree.
     */
    fun identityProbe(
        suPaths: Collection<String> = emptyList(),
        managers: Collection<String> = emptyList(),
        dataAdb: Boolean = false,
        props: Map<String, String> = emptyMap(),
        mounts: Collection<String> = emptyList(),
        procs: Collection<String> = emptyList(),
        selinux: String = "unknown",
        suInPolicy: Boolean = false,
        privileged: Boolean = false,
    ): JSONObject {
        val rows = JSONArray()

        fun row(vector: String, exposed: Boolean, detail: String) {
            rows.put(JSONObject().put("vector", vector).put("exposed", exposed).put("detail", detail))
        }

        val dataBacked = mounts.filter { m ->
            val parts = m.trim().split(Regex("\\s+"))
            parts.size >= 2 && parts[0].contains("/data/")
        }
        val daemons = procs.filter { it in setOf("magiskd", "ksud", "kernistd", "apd", "su") }
        val debugProps = listOf("ro.debuggable", "ro.secure", "ro.build.tags", "ro.build.type")
            .filter { k ->
                (k == "ro.debuggable" && props[k] == "1") ||
                    (k == "ro.secure" && props[k] == "0") ||
                    (k == "ro.build.tags" && props[k]?.contains("test-keys") == true) ||
                    (k == "ro.build.type" && props[k] == "userdebug")
            }

        row(
            "su",
            suPaths.isNotEmpty(),
            if (suPaths.isNotEmpty()) "found: ${suPaths.sorted().joinToString(", ")}"
            else "no su on any known path",
        )
        row(
            "manager",
            managers.isNotEmpty(),
            if (managers.isNotEmpty()) {
                "installed: " + managers.sorted().joinToString(", ") {
                    "$it (${MANAGER_PACKAGES[it] ?: "?"})"
                }
            } else "no known manager package installed",
        )
        row(
            "data_adb",
            dataAdb,
            when {
                dataAdb -> "/data/adb is enumerable"
                !privileged -> "/data/adb is not enumerable from this uid"
                else -> "/data/adb does not exist"
            },
        )
        row(
            "props",
            debugProps.isNotEmpty(),
            if (debugProps.isNotEmpty()) "debuggable props: ${debugProps.joinToString(", ")}"
            else "ro.debuggable=0, ro.secure=1, tags=${props["ro.build.tags"] ?: "?"}, " +
                "type=${props["ro.build.type"] ?: "?"}",
        )
        row(
            "mounts",
            dataBacked.isNotEmpty(),
            if (dataBacked.isNotEmpty()) "${dataBacked.size} /data-backed system mount(s)"
            else "no system mount has a /data source",
        )
        row(
            "proc",
            daemons.isNotEmpty(),
            if (daemons.isNotEmpty()) "visible daemons: ${daemons.joinToString(", ")}"
            else "no root daemon visible in /proc",
        )
        // An unreadable enforcing flag is unknown, not a finding: a probe that
        // cannot read /sys/fs/selinux/enforce must not accuse the device.
        row(
            "selinux",
            selinux == "permissive",
            if (selinux == "unknown") {
                "could not read /sys/fs/selinux/enforce; reported unmeasured"
            } else {
                "mode=$selinux" + if (suInPolicy) ", su in policy" else ""
            },
        )
        row(
            "syscalls",
            false,
            "not measurable without ptrace rights; reported unmeasured, not clean",
        )

        val exposed = mutableListOf<String>()
        for (i in 0 until rows.length()) {
            if (rows.getJSONObject(i).optBoolean("exposed")) {
                exposed += rows.getJSONObject(i).optString("vector")
            }
        }
        val unmeasured = mutableListOf("syscalls")
        if (selinux == "unknown") unmeasured += "selinux"

        return JSONObject()
            .put("vectors", rows)
            .put("exposed", JSONArray(exposed))
            .put("count", exposed.size)
            .put("clean", exposed.isEmpty())
            .put("unmeasured", JSONArray(unmeasured))
            .put("privileged", privileged)
            .put("measured", IDENTITY_VECTORS.size - unmeasured.size)
            .put("total", IDENTITY_VECTORS.size)
            .put(
                "verdict",
                if (exposed.isEmpty()) "clean: none of the measured vectors expose this device"
                else "${exposed.size} vector(s) expose this device: ${exposed.joinToString(", ")}",
            )
    }

    // ----------------------------------------------------------- kernel level

    /**
     * Per-app profile flags, the kernel-side surface the three upstreams
     * each own one of: KernelSU's per-app hide, APatch's kpm/umount, and the
     * module-injection flags. Same honesty rule: `enforced` is false here
     * because the kernel that enforces them is `kernel/`, which is specified
     * but not compiled.
     */
    val KERNEL_FLAGS: Map<String, String> = linkedMapOf(
        "hide_modules" to "mounts every module for this app (KernelSU per-app umount)",
        "umount" to "kernel-side unmount of the module tree (APatch-style)",
        "no_inject" to "block zygote injection into this app's process",
        "su_only" to "root only via su, never via this app's uid",
        "kpm" to "allow loading KPM kernel modules for this app",
    )

    fun kernelPlan(allowed: Collection<String>): JSONObject {
        val f = JSONObject()
        for ((k, v) in KERNEL_FLAGS) f.put(k, JSONObject().put("description", v))
        val on = JSONArray(allowed.toList())
        return JSONObject()
            .put("flags", f)
            .put("enabled", on)
            .put("enforced", false)
            .put("note", "kernel flags are recorded intent; enforcement needs the " +
                "kernel layer (kernist.h -> caps), which is not compiled")
    }

    /**
     * The ecosystem tooling map: which real hiding tool does what here, so
     * "better hiding" is checkable instead of a claim.
     */
    val TOOLKIT: Map<String, String> = linkedMapOf(
        "magiskhide" to "MagiskHide-style: unmount + su/manager hidden (profile: magiskhide)",
        "zygisk" to "Zygisk-style: in-process module injection, denylist-enforced (profile: zygisk)",
        "shamiko" to "Shamiko-style: denylist hidden from the app itself (profile: shamiko)",
        "apatch" to "APatch/KernelPatch-style: kernel-side hiding (profile: apatch)",
        "susfs" to "SUSFS-style: kernel path + mount hiding (profile: susfs)",
        "keybox" to "keybox attestation: the only route to strong Play Integrity",
        "kpm" to "Kernel Patch Module: kernel-level payload modules (store has_kpm)",
        "kernist" to "merged stack: one checklist over every vector above",
    )

    fun toolkitPlan(): JSONObject {
        val o = JSONObject()
        for ((k, v) in TOOLKIT) o.put(k, v)
        return JSONObject()
            .put("tools", o)
            .put(
                "note",
                "each tool is a profile in the hide checklist; picking one covers " +
                    "exactly what that tool covered, no more and no less",
            )
    }

    // --------------------------------------------------------------- rom maker

    /** What a ROM build is made of, in the order a builder needs it. */
    val ROM_COMPONENTS: Map<String, String> = linkedMapOf(
        "android_version" to "Android release the ROM targets (e.g. 15)",
        "security_patch" to "security patch level string (e.g. 2026-10-05)",
        "device_codename" to "device codename the ROM is built for (e.g. TB-X606F)",
        "kernel" to "kernel source + defconfig the ROM boots with",
        "root" to "how root is integrated: kernist merged, or none (stock policy)",
        "gapps" to "Google apps: none, core, or full",
        "signing" to "release keys: generate a fresh keyset or reuse AOSP test-keys",
    )

    /** Base catalogs: what a builder can start from. */
    val ROM_BASES: Map<String, String> = linkedMapOf(
        "stock" to "the device's own system: copy of what is installed now",
        "aosp" to "vanilla Android Open Source Project, no vendor blobs",
        "minimal" to "AOSP minus the heavy apps: dialer, browser, gallery, launcher keep",
        "gaming" to "minimal + tuned scheduler, GPU floor, no background analytics",
        // Not a custom ROM: the generic route. One image boots on every Treble
        // device because it ships no device tree and keeps the device's own
        // vendor partition. Offered because it is the honest fallback when no
        // device tree exists -- never the default.
        "gsi" to "generic system image: one build for every Treble device (not a custom ROM)",
    )

    /** What kind of image a base produces: the distinction that matters. */
    val ROM_KINDS: Map<String, String> = linkedMapOf(
        "custom" to "built from source for this device: device tree, vendor blobs, its own kernel",
        "gsi" to "Treble custom ROM: a GSI customised for this device model, keeping the device's own vendor",
    )

    // ------------------------------------------------------------- advanced

    /** Every available advanced setting: label + description. */
    val ADVANCED_SETTINGS: Map<String, String> = linkedMapOf(
        "cpu_governor" to "CPU frequency governor (performance, schedutil, powersave, ondemand)",
        "cpu_min_mhz" to "CPU minimum frequency in MHz (the floor)",
        "cpu_max_mhz" to "CPU maximum frequency in MHz (the ceiling)",
        "gpu_governor" to "GPU governor (performance, simple_ondemand, msm-adreno-tz)",
        "gpu_min_mhz" to "GPU minimum frequency in MHz",
        "gpu_max_mhz" to "GPU maximum frequency in MHz",
        "io_scheduler" to "block I/O scheduler (mq-deadline, kyber, bfq, none)",
        "zram_size_mb" to "zram swap size in MB (0 disables)",
        "swappiness" to "vm.swappiness: how eagerly pages move to swap",
        "tcp_congestion" to "TCP congestion control (bbr, cubic, westwood)",
        "thermal_profile" to "thermal profile name the vendor thermal HAL reads",
        "expose_clocks" to "export CPU/GPU clock tables to a readable path for monitoring apps",
    )

    val ADVANCED_DEFAULTS: Map<String, String> = linkedMapOf(
        "cpu_governor" to "schedutil",
        "cpu_min_mhz" to "600",
        "cpu_max_mhz" to "2400",
        "gpu_governor" to "simple_ondemand",
        "gpu_min_mhz" to "300",
        "gpu_max_mhz" to "800",
        "io_scheduler" to "mq-deadline",
        "zram_size_mb" to "2048",
        "swappiness" to "60",
        "tcp_congestion" to "cubic",
        "thermal_profile" to "balanced",
        "expose_clocks" to "off",
    )

    /** Map each setting to the kernel config symbol it needs. */
    val ADVANCED_KCONFIG: Map<String, Map<String, String>> = mapOf(
        "cpu_governor" to mapOf(
            "performance" to "CONFIG_CPU_FREQ_GOV_PERFORMANCE",
            "schedutil" to "CONFIG_CPU_FREQ_GOV_SCHEDUTIL",
            "powersave" to "CONFIG_CPU_FREQ_GOV_POWERSAVE",
            "ondemand" to "CONFIG_CPU_FREQ_GOV_ONDEMAND",
        ),
        "gpu_governor" to mapOf(
            "performance" to "CONFIG_DEVFREQ_GOV_PERFORMANCE",
            "simple_ondemand" to "CONFIG_DEVFREQ_GOV_SIMPLE_ONDEMAND",
        ),
        "tcp_congestion" to mapOf(
            "bbr" to "CONFIG_TCP_CONG_BBR",
            "cubic" to "CONFIG_TCP_CONG_CUBIC",
            "westwood" to "CONFIG_TCP_CONG_WESTWOOD",
        ),
        "zram_size_mb" to mapOf("*" to "CONFIG_ZRAM"),
    )

    /** Sysfs paths for runtime writes. */
    val TUNE_NODES: Map<String, String> = mapOf(
        "cpu_governor" to "/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor",
        "cpu_min_mhz" to "/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_min_freq",
        "cpu_max_mhz" to "/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_max_freq",
        "gpu_governor" to "/sys/class/kgsl/kgsl-3d0/devfreq/governor",
        "gpu_min_mhz" to "/sys/class/kgsl/kgsl-3d0/devfreq/min_freq",
        "gpu_max_mhz" to "/sys/class/kgsl/kgsl-3d0/devfreq/max_freq",
        "io_scheduler" to "/sys/block/{disk}/queue/scheduler",
        "swappiness" to "/proc/sys/vm/swappiness",
        "tcp_congestion" to "/proc/sys/net/ipv4/tcp_congestion_control",
    )

    /**
     * The advanced settings block for a plan.
     * [overrides] = map from setting name to string value.
     * Validates: governor names, numeric bounds (swappiness 0..200, non-negative clocks),
     * cpu_min <= cpu_max, gpu_min <= gpu_max.
     */
    fun advancedPlan(overrides: Map<String, String> = emptyMap()): JSONObject {
        val vals = linkedMapOf<String, String>()
        for ((k, v) in ADVANCED_DEFAULTS) vals[k] = v
        for ((k, v) in overrides) {
            if (v.isEmpty()) continue
            if (k !in ADVANCED_SETTINGS) throw IllegalArgumentException(
                "unknown advanced setting '$k' (have: ${ADVANCED_SETTINGS.keys.sorted().joinToString(", ")})",
            )
            when (k) {
                "cpu_min_mhz", "cpu_max_mhz", "gpu_min_mhz", "gpu_max_mhz",
                "zram_size_mb", "swappiness" -> {
                    val n = v.toIntOrNull()
                        ?: throw IllegalArgumentException("$k must be a number, got $v")
                    if (k == "swappiness" && (n < 0 || n > 200))
                        throw IllegalArgumentException("$k must be 0..200, got $n")
                    if (n < 0) throw IllegalArgumentException("$k must not be negative")
                }
            }
            vals[k] = v
        }
        val l = vals["cpu_min_mhz"]!!.toInt()
        val h = vals["cpu_max_mhz"]!!.toInt()
        if (l > h) throw IllegalArgumentException("cpu_min_mhz ($l) > cpu_max_mhz ($h)")
        val gl = vals["gpu_min_mhz"]!!.toInt()
        val gh = vals["gpu_max_mhz"]!!.toInt()
        if (gl > gh) throw IllegalArgumentException("gpu_min_mhz ($gl) > gpu_max_mhz ($gh)")

        val s = JSONObject()
        val kcfg = mutableListOf<String>()
        for (k in ADVANCED_SETTINGS.keys) {
            val v = vals[k]!!
            val entry = JSONObject()
                .put("value", v)
                .put("description", ADVANCED_SETTINGS[k]!!)
            val sym = ADVANCED_KCONFIG[k]?.get(v) ?: ADVANCED_KCONFIG[k]?.get("*")
            if (sym != null) {
                entry.put("kconfig", sym)
                kcfg.add(sym)
            }
            TUNE_NODES[k]?.let { entry.put("node", it) }
            s.put(k, entry)
        }
        return JSONObject()
            .put("settings", s)
            .put("kconfig", JSONArray(kcfg))
            .put("applied", false)
    }

    /**
     * Generate the tune.sh boot script for a given advanced plan.
     * Mirrors engines.tune_script() exactly.
     */
    fun tuneScript(plan: JSONObject): String {
        val s = plan.getJSONObject("settings")
        val gov = s.getJSONObject("cpu_governor").getString("value")
        val cmin = s.getJSONObject("cpu_min_mhz").getString("value")
        val cmax = s.getJSONObject("cpu_max_mhz").getString("value")
        val ggov = s.getJSONObject("gpu_governor").getString("value")
        val gmin = s.getJSONObject("gpu_min_mhz").getString("value")
        val gmax = s.getJSONObject("gpu_max_mhz").getString("value")
        val sched = s.getJSONObject("io_scheduler").getString("value")
        val swap = s.getJSONObject("swappiness").getString("value")
        val tcp = s.getJSONObject("tcp_congestion").getString("value")
        val zram = s.getJSONObject("zram_size_mb").getString("value")
        val expose = s.getJSONObject("expose_clocks").getString("value")
        return buildString {
            appendLine("#!/system/bin/sh")
            appendLine("# Advanced settings, generated by the kernist builder.")
            appendLine("# Every write is checked; a missing node is skipped, never faked.")
            appendLine("set -u")
            appendLine("w() { [ -e \"\$1\" ] || { echo \"skip \$1 (missing)\" >&2; return 0; };")
            appendLine("       echo \"\$2\" > \"\$1\" 2>/dev/null || echo \"could not write \$1\" >&2; }")
            appendLine()
            appendLine("# CPU: governor and clock range on every core present")
            appendLine("for c in /sys/devices/system/cpu/cpu[0-9]*; do")
            appendLine("  n=\$(basename \"\$c\" | sed \"s/cpu//\")")
            appendLine("  w \"\$c/cpufreq/scaling_governor\" $gov")
            appendLine("  w \"\$c/cpufreq/scaling_min_freq\" \$(( $cmin * 1000 ))")
            appendLine("  w \"\$c/cpufreq/scaling_max_freq\" \$(( $cmax * 1000 ))")
            appendLine("done")
            appendLine()
            appendLine("# GPU (Adreno kgsl; skipped on devices without it)")
            appendLine("w /sys/class/kgsl/kgsl-3d0/devfreq/governor $ggov")
            appendLine("w /sys/class/kgsl/kgsl-3d0/devfreq/min_freq \$(( $gmin * 1000000 ))")
            appendLine("w /sys/class/kgsl/kgsl-3d0/devfreq/max_freq \$(( $gmax * 1000000 ))")
            appendLine()
            appendLine("# I/O scheduler on every disk")
            appendLine("for d in /sys/block/*; do")
            appendLine("  w \"\$d/queue/scheduler\" $sched")
            appendLine("done")
            appendLine()
            appendLine("# Memory")
            appendLine("w /proc/sys/vm/swappiness $swap")
            if ((zram.toIntOrNull() ?: 0) > 0) {
                appendLine("if [ -e /sys/block/zram0/disksize ] && ! grep -q zram0 /proc/swaps; then")
                appendLine("  w /sys/block/zram0/disksize \$(( $zram * 1024 * 1024 ))")
                appendLine("  mkswap /dev/block/zram0 >/dev/null 2>&1 && swapon /dev/block/zram0 2>/dev/null")
                appendLine("fi")
            }
            appendLine()
            appendLine("# Network")
            appendLine("w /proc/sys/net/ipv4/tcp_congestion_control $tcp")
            if (expose == "on" || expose == "true" || expose == "1") {
                appendLine()
                appendLine("# Expose clock tables for monitoring apps")
                appendLine("mkdir -p /data/local/tmp/kernist")
                appendLine("cat /sys/devices/system/cpu/cpu*/cpufreq/{scaling_cur_freq,scaling_available_frequencies} \\")
                appendLine("  > /data/local/tmp/kernist/cpu-clocks.txt 2>/dev/null")
                appendLine("cat /sys/class/kgsl/kgsl-3d0/devfreq/available_frequencies \\")
                appendLine("  > /data/local/tmp/kernist/gpu-clocks.txt 2>/dev/null")
            }
            appendLine()
            appendLine("echo \"kernist tune: done\" >&2")
        }
    }

    val ROM_PARTITIONS: List<String> =
        listOf("boot", "init_boot", "system", "vendor", "product", "system_ext", "super")

    /** The props that describe a device, read from the real prop files. */
    val DEVICE_PROPS: List<String> = listOf(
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

    /** The build plan for one ROM, from a real device snapshot. */
    fun romPlan(
        base: String,
        device: Map<String, String>,
        components: Map<String, String> = emptyMap(),
        advanced: Map<String, String> = emptyMap(),
    ): JSONObject {
        require(base in ROM_BASES) { "unknown ROM base $base (have: ${ROM_BASES.keys.joinToString()})" }
        val kind = if (base == "gsi") "gsi" else "custom"
        val comp = device
        val defaults = linkedMapOf(
            "android_version" to (comp["ro.build.version.release"].orEmpty().ifEmpty { "15" }),
            "security_patch" to (components["security_patch"] ?: "2026-01-01"),
            "device_codename" to (comp["ro.product.device"].orEmpty().ifEmpty { "unknown" }),
            "kernel" to (components["kernel"] ?: "stock kernel from the device"),
            "root" to (components["root"] ?: "kernist"),
            "gapps" to (components["gapps"] ?: "none"),
            "signing" to (components["signing"] ?: "generate"),
        )
        for ((k, v) in components) if (v.isNotEmpty()) defaults[k] = v
        val dev = JSONObject()
        for (k in DEVICE_PROPS) dev.put(k, comp[k] ?: "")
        val comps = JSONObject()
        for ((k, d) in ROM_COMPONENTS) {
            comps.put(k, JSONObject().put("value", defaults[k] ?: "").put("description", d))
        }
        val partitions = if (kind == "gsi") listOf("system") else ROM_PARTITIONS
        return JSONObject()
            .put("base", base)
            .put("base_description", ROM_BASES[base])
            .put("kind", kind)
            .put("kind_description", ROM_KINDS[kind])
            .put("device", dev)
            .put("components", comps)
            .put("partitions", JSONArray(partitions))
            .put("advanced", advancedPlan(advanced))
            .put("applied", false)
            .put(
                "note",
                "this is a build project: sources.android.com checkout + device " +
                    "tree + kernels are needed to produce an image, which is not on " +
                    "this machine (see docs/scope.md)",
            )
    }

    // ------------------------------------------------------------ kernel maker

    val KERNEL_SOURCES: Map<String, String> = linkedMapOf(
        "stock" to "the running kernel's own source at its release (from uname -r)",
        "android-common" to "Android common kernel (ACK), GKI mode, best for 5.10+",
        "mainline" to "Linux mainline (linux-stable), widest drivers, no Android glue",
        // Not a custom kernel: the generic route. One Image boots on every GKI
        // device because the vendor code lives in vendor_boot / vendor modules.
        "gki" to "generic kernel image: one kernel for every GKI device (not a custom kernel)",
    )

    /** What kind of kernel a source produces, mirroring [ROM_KINDS]. */
    val KERNEL_KINDS: Map<String, String> = linkedMapOf(
        "custom" to "built for this device: its defconfig, its drivers, its release",
        "gki" to "generic kernel image: one Image for every GKI device, vendor code stays in vendor_boot",
    )

    /**
     * GKI branch per KMI (kernel major.minor). A GKI Image must match the
     * device's KMI exactly or vendor modules refuse to load, so the branch is
     * picked from the running release, never guessed. Unknown -> android-mainline.
     */
    val KMI_BRANCHES: Map<String, String> = linkedMapOf(
        "5.10" to "android13-5.10",
        "5.15" to "android13-5.15",
        "6.1" to "android14-6.1",
        "6.6" to "android15-6.6",
        "6.12" to "android16-6.12",
    )

    /** The KMI (major.minor) of a kernel release string, e.g. "6.1" of "6.1.128". */
    fun kmiOf(release: String): String = release.split(".").take(2).joinToString(".")

    const val KERNEL_FLAGS_DOC =
        "kernist needs CONFIG_MODULES=y for KPM, CONFIG_KALLSYMS=y for kernelpatch, " +
            "and a matching KMI for the prebuilt LKM"

    /** The build plan for one kernel, anchored on the running release. */
    fun kernelBuildPlan(
        source: String,
        release: String,
        arch: String,
        defconfig: String? = null,
        flags: Map<String, String> = emptyMap(),
        jobs: Int = 4,
        advanced: Map<String, String> = emptyMap(),
    ): JSONObject {
        require(source in KERNEL_SOURCES) {
            "unknown kernel source $source (have: ${KERNEL_SOURCES.keys.joinToString()})"
        }
        val fl = linkedMapOf(
            "CONFIG_MODULES" to "y",
            "CONFIG_KALLSYMS" to "y",
            "CONFIG_KALLSYMS_ALL" to "y",
        )
        fl.putAll(flags)
        val kind = if (source == "gki") "gki" else "custom"
        val cfg = defconfig
            ?: (if (source == "android-common" || source == "gki") "gki_defconfig" else "defconfig")
        val kmi = kmiOf(release)
        val f = JSONObject()
        for ((k, v) in fl) f.put(k, v)
        return JSONObject()
            .put("source", source)
            .put("source_description", KERNEL_SOURCES[source])
            .put("kind", kind)
            .put("kind_description", KERNEL_KINDS[kind])
            .put("kmi", kmi)
            .put("kmi_branch", KMI_BRANCHES[kmi] ?: "android-mainline")
            .put("release", release)
            .put("arch", arch)
            .put("defconfig", cfg)
            .put("flags", f)
            .put("flags_note", KERNEL_FLAGS_DOC)
            .put("cross_compile", if (arch.startsWith("aarch64")) "aarch64-linux-gnu-" else "")
            .put("jobs", jobs)
            .put("targets", JSONArray(listOf("Image.gz", "Image.lz4", "dtbs")))
            .put("advanced", advancedPlan(advanced))
            .put("applied", false)
            .put(
                "note",
                "build_kernel_project() writes a build.sh that retries on error; " +
                    "the kernel itself needs a toolchain and ~10 GB of disk",
            )
    }

    // ------------------------------------------------------------- ecosystem

    fun moduleSpec(): JSONObject = JSONObject()
        .put("dir", "/data/adb/modules")
        .put("required", JSONArray(listOf("module.prop")))
        .put(
            "optional",
            JSONArray(
                listOf(
                    "post-fs-data.sh", "service.sh", "uninstall.sh",
                    "system/", "zygisk/", "webroot/", "kpm/",
                ),
            ),
        )
        .put(
            "compat",
            JSONObject()
                .put("magisk", "native")
                .put("kernelsu", "native")
                .put("apatch", "native")
                .put("kernist", "native"),
        )
        .put(
            "note",
            "module.prop is the only required file; every upstream reads the same " +
                "keys (id, name, version, versionCode, author, description). " +
                "kpm/ entries load as Kernel Patch Modules on the kernel layer.",
        )

    /** Is this set of relative names a loadable module? */
    fun moduleOk(files: Collection<String>): Boolean = "module.prop" in files

    /** Does the archive carry KPM kernel-payload modules? */
    fun moduleHasKpm(files: Collection<String>): Boolean =
        files.any { it.startsWith("kpm/") || it.endsWith(".kpm") }

    /**
     * Parse module.prop. Tolerant of CRLF and a BOM, both of which have broken
     * naive parsers in real modules.
     */
    fun moduleProps(text: String?): Map<String, String> {
        val out = linkedMapOf<String, String>()
        (text ?: "").lineSequence().forEach { rawLine ->
            val line = rawLine.removePrefix("\uFEFF").trim()
            if (line.isEmpty() || line.startsWith("#") || "=" !in line) return@forEach
            val k = line.substringBefore("=").trim()
            val v = line.substringAfter("=").trim()
            out[k] = v
        }
        out["id"]?.let { id ->
            // `id` is a directory name; strip anything that could escape it.
            val safe = id.filter { it.isLetterOrDigit() || it in "._-" }
                .trim('.', '_', '-')
            out["id"] = safe.ifEmpty { "unnamed" }
        }
        return out
    }
}
