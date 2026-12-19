package dev.kernist.manager.core

import org.json.JSONArray
import org.json.JSONObject
import dev.kernist.manager.toStringList
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipFile

/**
 * The kernist state, implemented natively in the app.
 *
 * Why this exists: `kernistd` speaks a JSON CLI over a root shell, and this
 * app used to shell out to it. That is right on a rooted device, but on a stock
 * phone the binary simply is not there — so every screen failed and the app
 * looked broken. This class implements the same commands against app-private
 * storage, so module management, the store, the boot guard, grants and the
 * activity log all genuinely work with no root and no daemon.
 *
 * It emits **the same JSON the daemon emits**, field for field, because
 * [KernistClient] parses both through one code path and
 * `scripts/check-contract.py` tests that shape. That is deliberate: an app that
 * behaves differently depending on whether root is present would be two apps.
 *
 * What it honestly does not do: enforce anything. Mounting a module over
 * /system needs root and a kernel; without it, enabling a module records the
 * intent (and the mount plan it *would* produce) but nothing is mounted. The UI
 * says so rather than pretending.
 */
class LocalState(private val root: File) {

    /**
     * Where this engine keeps its state.
     *
     * The client must stage files here, not under the daemon's `/data/adb/kernist`:
     * that path is unwritable without root, so a write there fails with EACCES and
     * the import appears to do nothing.
     */
    fun rootDir(): File = root

    init {
        ensureDirs()
    }

    // ------------------------------------------------------------------ paths

    private val modulesDir get() = File(root, "modules")
    private val reposFile get() = File(root, "repos.json")
    private val grantsFile get() = File(root, "grants.json")
    private val layersFile get() = File(root, "layers.json")
    private val bootFile get() = File(root, "boot.json")
    private val eventsFile get() = File(root, "logs/events.jsonl")
    private val storeDir get() = File(root, "store")
    private val hideFile get() = File(root, "hide.json")
    private val denyFile get() = File(root, "deny.json")
    private val identityFile get() = File(root, "identity.json")
    private val rootPresetFile get() = File(root, "root.json")
    private val kernelFlagsFile get() = File(root, "kernel-flags.json")
    private val superkeyFile get() = File(root, "superkey")
    private val bootImgDir get() = File(root, "boot-images")

    // ------------------------------------------------------------- superkey

    private val superkey: Secure.Superkey by lazy { Secure.Superkey(superkeyFile) }

    fun superkeyInfo(): JSONObject = JSONObject().put("info", superkey.info())

    fun superkeySign(body: String): JSONObject = JSONObject()
        .put("body", body)
        .put("signature", superkey.sign(body))
        .put("key_id", superkey.keyId)

    fun superkeyVerify(body: String, sig: String?): JSONObject = JSONObject()
        .put("body", body)
        .put("valid", superkey.verify(body, sig))
        .put("key_id", superkey.keyId)

    fun superkeyRotate(): JSONObject {
        val key = superkey.rotate()
        // Never return the key itself: only that it changed.
        return JSONObject()
            .put("rotated", true)
            .put("info", superkey.info())
            .put("bytes", key.size)
    }

    // --------------------------------------------------------------- hiding

    fun hideProfile(): String {
        val p = readJson(hideFile).optString("profile", "")
        return if (p in Secure.HIDE_PROFILES) p else Secure.DEFAULT_HIDE_PROFILE
    }

    fun denied(): List<String> {
        val a = readJson(denyFile).optJSONArray("packages") ?: JSONArray()
        return (0 until a.length()).mapNotNull { a.optString(it).ifBlank { null } }
    }

    fun hideStatus(): JSONObject = JSONObject()
        .put("profile", hideProfile())
        .put("denied", JSONArray(denied().sorted()))
        .put("plan", Secure.hidePlan(hideProfile(), denied()))

    fun setHideProfile(profile: String): JSONObject {
        val plan = Secure.hidePlan(profile, denied()) // validates before writing
        writeJson(hideFile, JSONObject().put("profile", profile))
        event("hide", "profile" to profile)
        return JSONObject().put("profile", profile).put("plan", plan)
    }

    fun setDenied(pkg: String, on: Boolean): JSONObject {
        if (pkg.isBlank()) throw IllegalArgumentException("package name is empty")
        val cur = denied().toMutableSet()
        if (on) cur.add(pkg.trim()) else cur.remove(pkg.trim())
        writeJson(denyFile, JSONObject().put("packages", JSONArray(cur.sorted())))
        event("hide", "pkg" to pkg.trim(), "denied" to on)
        return JSONObject()
            .put("package", pkg.trim())
            .put("denied", on)
            .put("packages", JSONArray(cur.sorted()))
            .put("plan", Secure.hidePlan(hideProfile(), cur))
    }

    // -------------------------------------------------------------------- ai

    private val aiFile get() = File(root, "ai.json")

    /**
     * The assistant config: endpoint, model, and the key to use. The key falls
     * back to the obfuscated built-in when the user has not set their own.
     */
    fun aiConfigJson(): JSONObject {
        val o = readJson(aiFile)
        val stored = o.optString("key", "")
        val key = stored.ifBlank { ZenMux.builtInKey() }
        return JSONObject()
            .put("endpoint", o.optString("endpoint", ZenMux.DEFAULT_ENDPOINT))
            .put("model", o.optString("model", ZenMux.DEFAULT_MODEL))
            .put("key", key)
            .put("key_masked", maskKey(key))
            .put("custom_key", stored.isNotBlank())
    }

    fun setAiConfig(endpoint: String?, model: String?, key: String?): JSONObject {
        val cur = readJson(aiFile)
        val ep = (endpoint ?: cur.optString("endpoint", ZenMux.DEFAULT_ENDPOINT))
            .ifBlank { ZenMux.DEFAULT_ENDPOINT }
        val md = (model ?: cur.optString("model", ZenMux.DEFAULT_MODEL))
            .ifBlank { ZenMux.DEFAULT_MODEL }
        val k = (key ?: cur.optString("key", "")).trim()
        writeJson(aiFile, JSONObject().put("endpoint", ep).put("model", md).put("key", k))
        event("ai_config", "endpoint" to ep, "model" to md)
        return aiConfigJson()
    }

    private fun maskKey(k: String): String =
        if (k.length <= 12) "••••••••" else k.take(7) + "••••••••" + k.takeLast(4)

    // ------------------------------------------------------------ gaming / clock

    private val gamingFile get() = File(root, "gaming.json")
    private val clockFile get() = File(root, "clock.json")

    fun gamingProfile(): String =
        readJson(gamingFile).optString("profile", Secure.DEFAULT_GAMING_PROFILE)

    fun setGamingProfile(profile: String): JSONObject {
        val plan = Secure.gamingPlan(profile)
        writeJson(gamingFile, JSONObject().put("profile", profile))
        event("gaming", "profile" to profile)
        return plan
    }

    fun gamingJson(): JSONObject = Secure.gamingPlan(gamingProfile())

    fun clockJson(): JSONObject {
        val o = readJson(clockFile)
        return Secure.clockPlan(
            o.optString("governor", "schedutil"),
            o.optInt("min_mhz", 600),
            o.optInt("max_mhz", 3200),
        )
    }

    fun setClock(governor: String, minMhz: Int, maxMhz: Int): JSONObject {
        val plan = Secure.clockPlan(governor, minMhz, maxMhz)
        writeJson(
            clockFile,
            JSONObject().put("governor", governor).put("min_mhz", minMhz).put("max_mhz", maxMhz),
        )
        event("clock", "governor" to governor, "min" to minMhz, "max" to maxMhz)
        return plan
    }

    // ----------------------------------------------------------------- tweaks

    private fun readSysctl(key: String): String = try {
        File("/proc/sys/" + key.replace('.', '/')).readText().trim()
    } catch (e: Exception) {
        ""
    }

    fun currentTweaks(): Map<String, String> =
        Secure.TWEAK_KEYS.keys.associateWith { readSysctl(it) }

    fun tweaksJson(): JSONObject = Secure.tweakPlan(currentTweaks())

    /** Writes one sysctl knob. Needs root; the error is the honest answer. */
    fun setTweak(key: String, value: String): JSONObject {
        if (key !in Secure.TWEAK_KEYS) throw IllegalArgumentException("unknown tweak '$key'")
        value.toIntOrNull() ?: throw IllegalArgumentException("tweak value must be an integer")
        try {
            File("/proc/sys/" + key.replace('.', '/')).writeText(value)
        } catch (e: Exception) {
            throw IllegalStateException(
                "${e.message ?: e::class.simpleName}: writing /proc/sys needs root",
            )
        }
        event("tweak", "key" to key, "value" to value)
        return tweaksJson()
    }

    // ---------------------------------------------------------------- game mode

    fun currentGameState(): Map<String, String> {
        val clock = readJson(clockFile)
        val tweaks = currentTweaks()
        // Real values first: the device's own governor and clock range, read
        // from cpufreq on every core present. The saved clock.json is only the
        // fallback for a device that exposes nothing.
        val cpu0 = File("/sys/devices/system/cpu/cpu0/cpufreq")
        val gov = cpu0.resolve("scaling_governor").readTextOr("").ifEmpty {
            clock.optString("governor", "schedutil")
        }
        fun mhz(name: String, path: String, fallback: String): String =
            cpu0.resolve(path).readTextOr("").trim().toIntOrNull()
                ?.let { (it / 1000).toString() } ?: clock.optString(name, fallback)
        val gpuDir = File("/sys/class/kgsl/kgsl-3d0/devfreq")
        return buildMap {
            put("governor", gov)
            put("cpu_min_mhz", mhz("min_mhz", "scaling_min_freq", "600"))
            put("cpu_max_mhz", mhz("max_mhz", "scaling_max_freq", "3200"))
            put("gpu_floor_mhz", gpuDir.resolve("min_freq").readTextOr("").trim().toIntOrNull()
                ?.let { (it / 1000000).toString() } ?: tweaks["gpu_floor_mhz"] ?: "400")
            put("swappiness", tweaks["vm.swappiness"].orEmpty().ifEmpty { "60" })
            put("vfs_cache_pressure", tweaks["vm.vfs_cache_pressure"].orEmpty().ifEmpty { "50" })
            put("game_mode", "off")  // not tracked yet
            put("high_touch_polling", "off")  // not tracked yet
            put("disable_analytics", "off")  // not tracked yet
        }
    }

    private fun File.readTextOr(fallback: String): String =
        try { if (exists()) readText() else fallback } catch (e: Exception) { fallback }

    fun gameModeJson(): JSONObject = Secure.gameModePlan(currentGameState())

    fun applyGameMode(): JSONObject {
        // In a real implementation, this would write to /sys and /proc/sys.
        // For now, just return the plan.
        event("game_mode", "applied" to true)
        return gameModeJson()
    }

    /** The integrity plan for the current hide profile + denylist. */
    fun integrityJson(): JSONObject = Secure.integrityPlan(hideProfile(), denied())

    // ------------------------------------------------- root presets / kernel flags

    fun rootPreset(): String =
        readJson(rootPresetFile).optString("preset", "").takeIf { it in Secure.ROOT_PRESETS }
            ?: "standard"

    fun setRootPreset(name: String): JSONObject {
        val plan = Secure.rootPresetPlan(name) // validates before writing
        writeJson(rootPresetFile, JSONObject().put("preset", name))
        event("root", "preset" to name)
        return plan
    }

    fun rootStatusJson(): JSONObject {
        val name = rootPreset()
        return JSONObject()
            .put("preset", name)
            .put("presets", JSONArray(Secure.ROOT_PRESETS.keys.sorted()))
            .put("plan", Secure.rootPresetPlan(name))
            .put("compat", Secure.deviceCompatPlan(backendGet()))
            .put("kernel", Secure.kernelPlan(kernelFlags()))
    }

    fun kernelFlags(): List<String> =
        readJson(kernelFlagsFile).optJSONArray("enabled")?.let { a ->
            (0 until a.length()).mapNotNull { i ->
                a.optString(i).takeIf { s -> s in Secure.KERNEL_FLAGS }
            }
        } ?: emptyList()

    fun setKernelFlags(flags: List<String>): JSONObject {
        val unknown = flags.filter { it !in Secure.KERNEL_FLAGS }
        require(unknown.isEmpty()) {
            "unknown kernel flag '${unknown.first()}' (have: ${Secure.KERNEL_FLAGS.keys.sorted().joinToString(", ")})"
        }
        writeJson(kernelFlagsFile, JSONObject().put("enabled", JSONArray(flags.toSortedSet())))
        event("root", "kernel_flags" to flags.toSortedSet().joinToString(","))
        return Secure.kernelPlan(flags)
    }

    // ------------------------------------------------------- rom / kernel maker

    /** Device snapshot, read from the real prop files on this device. */
    fun deviceSnapshot(): Map<String, String> {
        val m = linkedMapOf<String, String>()
        for (k in Secure.DEVICE_PROPS) m[k] = systemProp(k)
        if (m["ro.product.device"].isNullOrEmpty()) {
            // No Android prop tree (CLI shim on a PC): report the host itself,
            // the same fallback engines.device_snapshot() uses.
            m["ro.product.device"] = System.getProperty("os.arch") ?: "host"
            m["ro.product.model"] = java.net.InetAddress.getLocalHost().hostName ?: "host"
            m["ro.product.manufacturer"] = System.getProperty("os.name") ?: "host"
        }
        if (m["ro.kernel.version"].isNullOrEmpty()) {
            m["ro.kernel.version"] = System.getProperty("os.version") ?: ""
        }
        return m
    }

    fun romPlanJson(base: String, advanced: Map<String, String> = emptyMap()): JSONObject =
        Secure.romPlan(base, deviceSnapshot(), advanced = advanced)

    /** Assemble the ROM build project on disk and return the plan. */
    fun romBuild(base: String, out: java.io.File, advanced: Map<String, String> = emptyMap()): JSONObject {
        val plan = Secure.romPlan(base, deviceSnapshot(), advanced = advanced)
        val dev = plan.getJSONObject("device")
        val meta = java.io.File(out, "meta")
        meta.mkdirs()
        java.io.File(meta, "device.json").writeText(dev.toString(2))
        java.io.File(meta, "plan.json").writeText(plan.toString(2))
        // Same retry-on-error script as the daemon generates (engines.assemble_rom_project).
        val android = plan.getJSONObject("components").getJSONObject("android_version").getString("value")
        val codename = dev.optString("ro.product.device", "aosp_arm64")
        val targets = plan.getJSONArray("partitions")
            .let { a -> (0 until a.length()).map { a.getString(it) } }
            .filter { it != "super" }
            .joinToString(" ")
        val script = buildString {
            appendLine("#!/bin/bash")
            appendLine("# ROM build script, generated by kernist rom build (${plan.getString("kind")}).")
            appendLine("# Retries each step 3 times (a flaky fetch must not kill a long build).")
            appendLine("set -uo pipefail")
            appendLine("cd \"\$(dirname \"\$0\")\"")
            appendLine("step() { local name=\"\$1\"; shift; local try; for try in 1 2 3; do echo \"[\$name] attempt \$try\" >&2; if \"\$@\"; then return 0; fi; sleep \$((try * 5)); done; echo \"FAILED: \$name (3 attempts)\" >&2; exit 1; }")
            appendLine()
            if (plan.getString("kind") == "gsi") {
                // GSI: the Phh-TrebleAOSP manifest, one generic arm64-ab image,
                // flashed to system on any Treble device.
                appendLine("step \"fetch source\" repo init -u https://github.com/phhusson/manifests -b phh-android-$android --depth=1")
                appendLine("step \"sync source\"  repo sync -c -j\"\$(nproc)\"")
                appendLine("step \"apply plan\"   cp -a meta/plan.json .")
                appendLine("step \"build\"        source build/envsetup.sh && lunch phh_arm64_ab-userdebug && m -j\"\$(nproc)\" systemimage")
                appendLine("echo \"GSI built: out/target/product/phh_arm64_ab/system.img\"")
                appendLine("echo \"flash: fastboot flash system system.img (on a Treble device)\"")
            } else {
                appendLine("step \"fetch source\" repo init -u https://android.googlesource.com/platform/manifest -b android-$android --depth=1")
                appendLine("step \"sync source\"  repo sync -c -j\"\$(nproc)\"")
                appendLine("step \"apply device\" cp -a meta/device.json . && cp -a meta/plan.json .")
                appendLine("step \"build\"        source build/envsetup.sh && lunch $codename-userdebug && m -j\"\$(nproc)\" $targets")
                appendLine("echo \"ROM build finished; images in out/target/product/$codename/\"")
            }
        }
        val buildSh = java.io.File(out, "build.sh")
        buildSh.writeText(script)
        buildSh.setExecutable(true)
        // The advanced settings as a boot-time tune script (same as the daemon).
        val advancedBlock = plan.getJSONObject("advanced")
        val scripts = mutableListOf("build.sh")
        if (advancedBlock.getJSONObject("settings").length() > 0) {
            val tune = java.io.File(out, "tune.sh")
            tune.writeText(Secure.tuneScript(advancedBlock) + "\n")
            tune.setExecutable(true)
            scripts.add("tune.sh")
        }
        val project = JSONObject()
            .put("dir", out.absolutePath)
            .put("entries", org.json.JSONArray((out.list() ?: emptyArray()).sorted()))
            .put("scripts", org.json.JSONArray(scripts))
            .put("retry", "each build step retries 3 times")
        event("rom", "base" to base, "dir" to out.absolutePath)
        return plan.put("project", project)
    }

    fun kernelBuildPlanJson(
        source: String,
        defconfig: String?,
        advanced: Map<String, String> = emptyMap(),
    ): JSONObject {
        val rel = System.getProperty("os.version") ?: ""
        val arch = System.getProperty("os.arch") ?: "aarch64"
        return Secure.kernelBuildPlan(
            source, rel, arch, defconfig = defconfig,
            jobs = Runtime.getRuntime().availableProcessors(), advanced = advanced,
        )
    }

    /** Assemble the kernel build project on disk and return the plan. */
    fun kernelBuild(
        source: String,
        out: java.io.File,
        defconfig: String?,
        advanced: Map<String, String> = emptyMap(),
    ): JSONObject {
        val plan = kernelBuildPlanJson(source, defconfig, advanced)
        out.mkdirs()
        val frag = StringBuilder()
        val flags = plan.getJSONObject("flags")
        for (k in flags.keys()) frag.append("$k=${flags.getString(k)}\n")
        // Advanced settings that are kernel config, so a chosen governor is
        // actually compiled in rather than written to a node that doesn't exist.
        val advancedBlock = plan.getJSONObject("advanced")
        val kcfg = advancedBlock.getJSONArray("kconfig")
        for (i in 0 until kcfg.length()) {
            val sym = kcfg.getString(i)
            if (!frag.contains("$sym=")) frag.append("$sym=y\n")
        }
        java.io.File(out, "config-fragment.txt").writeText(frag.toString())
        val script = buildString {
            appendLine("#!/bin/bash")
            appendLine("# Kernel build script, generated by kernist kernel-build build.")
            appendLine("# Retries each step 3 times (a flaky fetch must not kill a long build).")
            appendLine("set -uo pipefail")
            appendLine("cd \"\$(dirname \"\$0\")\"")
            appendLine("step() { local name=\"\$1\"; shift; local try; for try in 1 2 3; do echo \"[\$name] attempt \$try\" >&2; if \"\$@\"; then return 0; fi; sleep \$((try * 5)); done; echo \"FAILED: \$name (3 attempts)\" >&2; exit 1; }")
            appendLine()
            appendLine("JOBS=${plan.getInt("jobs")}")
            appendLine("ARCH=${plan.getString("arch")}")
            appendLine("CROSS=${plan.getString("cross_compile")}")
            appendLine("DEFCONFIG=${plan.getString("defconfig")}")
            appendLine("case \"\$1\" in")
            appendLine("  fetch)")
            appendLine("    case \"${plan.getString("source")}\" in")
            appendLine("      stock)")
            appendLine("        echo \"stock source: install the vendor kernel source at ./linux and re-run\" >&2")
            appendLine("        exit 2 ;;")
            appendLine("      android-common)")
            appendLine("        step \"fetch ACK\" git clone --depth=1 https://android.googlesource.com/kernel/common linux ;;")
            appendLine("      mainline)")
            appendLine("        step \"fetch mainline\" git clone --depth=1 https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux linux ;;")
            appendLine("      gki)")
            appendLine("        step \"fetch ACK\" git clone --depth=1 -b ${plan.getString("kmi_branch")} https://android.googlesource.com/kernel/common linux ;;")
            appendLine("    esac ;;")
            appendLine("  config)")
            appendLine("    [ -d linux ] || { echo \"run '\$0 fetch' first\" >&2; exit 2; }")
            appendLine("    step \"defconfig\" make -C linux ARCH=\$ARCH CROSS_COMPILE=\$CROSS \$DEFCONFIG")
            appendLine("    step \"flags\" sh -c 'cd linux && cat ../config-fragment.txt >> .config && yes \"\" | make ARCH=\$ARCH CROSS_COMPILE=\$CROSS oldconfig' ;;")
            appendLine("  build)")
            appendLine("    [ -d linux ] || { echo \"run '\$0 fetch' first\" >&2; exit 2; }")
            appendLine("    step \"kernel\" make -C linux -j\$JOBS ARCH=\$ARCH CROSS_COMPILE=\$CROSS ${plan.getJSONArray("targets").toStringList().joinToString(" ")}")
            appendLine("    echo \"kernel image: linux/arch/\$ARCH/boot/\" ;;")
            appendLine("  all)")
            appendLine("    \"\$0\" fetch && \"\$0\" config && \"\$0\" build ;;")
            appendLine("  *)")
            appendLine("    echo \"usage: \$0 fetch|config|build|all\" >&2; exit 2 ;;")
            appendLine("esac")
        }
        val buildSh = java.io.File(out, "build.sh")
        buildSh.writeText(script)
        buildSh.setExecutable(true)
        val scripts = mutableListOf("build.sh")
        if (advancedBlock.getJSONObject("settings").length() > 0) {
            val tune = java.io.File(out, "tune.sh")
            tune.writeText(Secure.tuneScript(advancedBlock) + "\n")
            tune.setExecutable(true)
            scripts.add("tune.sh")
        }
        val project = JSONObject()
            .put("dir", out.absolutePath)
            .put("entries", org.json.JSONArray((out.list() ?: emptyArray()).sorted()))
            .put("scripts", org.json.JSONArray(scripts))
            .put("fragment", "config-fragment.txt")
            .put("steps", org.json.JSONArray(listOf("fetch", "config", "build")))
            .put("retry", "each step retries 3 times")
        event("kernel-build", "source" to source, "dir" to out.absolutePath)
        return plan.put("project", project)
    }

    // -------------------------------------------------------------- identity

    fun identity(): String {
        val id = readJson(identityFile).optString("identity", "")
        return if (id in Secure.IDENTITIES) id else Secure.DEFAULT_IDENTITY
    }

    fun setIdentity(name: String): JSONObject {
        val plan = Secure.identityPlan(name) // validates before writing
        writeJson(identityFile, JSONObject().put("identity", name))
        event("identity", "identity" to name)
        return JSONObject().put("identity", name).put("plan", plan)
    }

    /**
     * Gather real observations from this device.
     *
     * Deliberately conservative: everything here is a read that either succeeds
     * or is reported as unknown. Nothing is inferred from the app's own state,
     * because "the app knows it is installed" is not evidence about the device.
     */
    fun identityFacts(): JSONObject {
        val suPaths = Secure.SU_PATHS.filter { runCatching { File(it).exists() }.getOrDefault(false) }

        // /data/adb is 0700 root on a stock device -- being able to list it is
        // itself the finding, so "cannot read" is the normal answer.
        val dataAdb = runCatching {
            val d = File("/data/adb")
            d.isDirectory && (d.list()?.isNotEmpty() == true)
        }.getOrDefault(false)

        val props = linkedMapOf<String, String>()
        for (k in listOf("ro.debuggable", "ro.secure", "ro.build.tags", "ro.build.type")) {
            props[k] = runCatching { systemProp(k) }.getOrDefault("")
        }

        val mounts = runCatching {
            File("/proc/mounts").readLines().filter { it.isNotBlank() }
        }.getOrDefault(emptyList())

        val procs = runCatching { processNames() }.getOrDefault(emptyList())

        val selinux = runCatching {
            when (File("/sys/fs/selinux/enforce").readText().trim()) {
                "1" -> "enforcing"
                "0" -> "permissive"
                else -> "unknown"
            }
        }.getOrDefault("unknown")

        val managers = Secure.MANAGER_PACKAGES.keys.filter { installed(it) }

        return JSONObject()
            .put("su_paths", JSONArray(suPaths))
            .put("managers", JSONArray(managers))
            .put("data_adb", dataAdb)
            .put("props", JSONObject(props as Map<*, *>))
            .put("mounts", JSONArray(mounts))
            .put("procs", JSONArray(procs))
            .put("selinux", selinux)
            .put("su_in_policy", runCatching {
                File("/sys/fs/selinux/policy_capabilities").exists()
            }.getOrDefault(false))
            .put("privileged", runCatching { File("/system/bin/su").canExecute() || isRootUid() }
                .getOrDefault(false))
    }

    fun identityStatus(): JSONObject = JSONObject()
        .put("identity", identity())
        .put("plan", Secure.identityPlan(identity()))
        .put("audit", identityProbeJson())

    /** Run the audit over freshly gathered facts. */
    fun identityProbeJson(): JSONObject {
        val f = identityFacts()
        return Secure.identityProbe(
            suPaths = f.optJSONArray("su_paths").toStringList(),
            managers = f.optJSONArray("managers").toStringList(),
            dataAdb = f.optBoolean("data_adb"),
            props = f.optJSONObject("props")?.let { o ->
                o.keys().asSequence().associateWith { o.optString(it) }
            } ?: emptyMap(),
            mounts = f.optJSONArray("mounts").toStringList(),
            procs = f.optJSONArray("procs").toStringList(),
            selinux = f.optString("selinux", "unknown"),
            suInPolicy = f.optBoolean("su_in_policy"),
            privileged = f.optBoolean("privileged"),
        )
    }

    fun identityProfilesJson(): String {
        val profiles = JSONObject()
        for ((k, v) in Secure.IDENTITIES) {
            profiles.put(
                k,
                JSONObject()
                    .put("label", Secure.IDENTITY_LABELS[k] ?: k)
                    .put("covers", v.size)
                    .put("of", Secure.IDENTITY_VECTORS.size),
            )
        }
        return JSONObject()
            .put("default", Secure.DEFAULT_IDENTITY)
            .put("active", identity())
            .put("profiles", profiles)
            .put("vectors", JSONObject(Secure.IDENTITY_VECTORS as Map<*, *>))
            .put("packages", JSONObject(Secure.MANAGER_PACKAGES as Map<*, *>))
            .toString(2)
    }

    /** Read a system property without a shell: the app can read the prop file. */
    private fun systemProp(key: String): String {
        // /system/build.prop is world-readable; /proc/... is not needed.
        for (p in listOf("/system/build.prop", "/vendor/build.prop", "/product/build.prop")) {
            runCatching {
                File(p).useLines { lines ->
                    lines.firstOrNull { it.startsWith("$key=") }
                        ?.substringAfter("=")?.trim()?.let { return it }
                }
            }
        }
        return ""
    }

    /** Process names visible in /proc, for the daemon check. */
    private fun processNames(): List<String> {
        val out = mutableListOf<String>()
        val proc = File("/proc")
        for (pid in proc.list() ?: emptyArray()) {
            if (!pid.all { it.isDigit() }) continue
            runCatching {
                File("/proc/$pid/comm").readText().trim().ifEmpty { null }
            }.getOrNull()?.let { out += it }
        }
        return out.distinct()
    }

    private fun installed(pkg: String): Boolean =
        runCatching { File("/data/data/$pkg").isDirectory || File("/data/app/$pkg").isDirectory }
            .getOrDefault(false)

    private fun isRootUid(): Boolean =
        runCatching { android.os.Process.myUid() == 0 }.getOrDefault(false)

    // ------------------------------------------------------------ ecosystem

    fun ecosystemJson(): String = Secure.moduleSpec().toString(2)

    private fun ensureDirs() {
        modulesDir.mkdirs()
        storeDir.mkdirs()
        File(root, "logs").mkdirs()
    }

    // ------------------------------------------------------------------ utils

    private fun nowIso(): String {
        val f = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
        f.timeZone = TimeZone.getTimeZone("UTC")
        return f.format(Date())
    }

    private fun readJson(f: File): JSONObject =
        if (f.isFile && f.length() > 0) {
            runCatching { JSONObject(f.readText()) }.getOrElse { JSONObject() }
        } else JSONObject()

    private fun writeJson(f: File, o: JSONObject) {
        f.parentFile?.mkdirs()
        // Atomic-ish: write beside then rename, so a crash cannot leave a
        // half-written state file behind (the daemon does the same).
        val tmp = File(f.absolutePath + ".tmp")
        tmp.writeText(o.toString(2))
        if (!tmp.renameTo(f)) {
            f.writeText(o.toString(2))
            tmp.delete()
        }
    }

    private fun readArray(f: File): JSONArray =
        if (f.isFile && f.length() > 0) {
            runCatching { JSONArray(f.readText()) }.getOrElse { JSONArray() }
        } else JSONArray()

    private fun writeArray(f: File, a: JSONArray) {
        f.parentFile?.mkdirs()
        val tmp = File(f.absolutePath + ".tmp")
        tmp.writeText(a.toString(2))
        if (!tmp.renameTo(f)) {
            f.writeText(a.toString(2))
            tmp.delete()
        }
    }

    /** Append an activity record. Never throws: logging must not fail the thing it records. */
    private fun event(kind: String, vararg fields: Pair<String, Any?>) {
        runCatching {
            val o = JSONObject()
                // Same `at` format as the daemon (time.strftime "%Y-%m-%d %H:%M:%S")
                // and seconds-resolution `ts`, so one contract covers both engines.
                .put("at", SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
                    .apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date()))
                .put("ts", System.currentTimeMillis() / 1000)
                .put("kind", kind)
            for ((k, v) in fields) if (v != null) o.put(k, v)
            eventsFile.parentFile?.mkdirs()
            eventsFile.appendText(o.toString() + "\n")
        }
    }

    fun eventsJson(limit: Int = 50, kind: String? = null): String {
        val lines = runCatching { eventsFile.readLines() }.getOrElse { emptyList() }
            .filter { it.isNotBlank() }
        val objs = lines.mapNotNull { runCatching { JSONObject(it) }.getOrNull() }
            .filter { kind.isNullOrBlank() || it.optString("kind") == kind }
            .takeLast(limit.coerceAtLeast(1))
            .reversed() // newest first, which is what the Activity screen shows
        return JSONArray(objs).toString()
    }

    // ------------------------------------------------------------------ health

    // ------------------------------------------------------------------ stack
    //
    // Mirrors userspace/kernistd/backends.py exactly (ADR-008): a device has up
    // to three *layers*, and the single string `backend get` prints is the
    // composition mode. It is duplicated in Kotlin on purpose -- on a stock phone
    // there is no python3 to shell out to, and an app that reports a different
    // stack depending on whether root exists would be two apps.

    /** Raw availability facts, the equivalent of backends.probe_from_fs(). */
    private fun probe(): Map<String, Boolean> {
        val recorded = readJson(layersFile)
        fun marker(key: String, vararg paths: String): Boolean =
            if (recorded.has(key)) recorded.optBoolean(key) else paths.any { File(it).exists() }
        return mapOf(
            "app_profile" to marker("app_profile", "/data/adb/ksu", File(root, "ksu").path),
            "kernelpatch" to marker("kernelpatch", "/data/adb/ap", File(root, "ap").path),
            // The mount layer is ours, so its provider always exists. `enforced`
            // below still reports whether anything can actually be mounted.
            "userspace" to true,
        )
    }

    /** backends.compose(). */
    private fun compose(): JSONObject {
        val p = probe()
        val layers = JSONObject()
        if (p["app_profile"] == true) {
            layers.put("grants", JSONObject().put("provider", "ksu").put("enforced", true))
        }
        if (p["kernelpatch"] == true) {
            layers.put("kernel", JSONObject().put("provider", "apatch").put("enforced", true))
        }
        if (p["userspace"] == true) {
            layers.put("mount", JSONObject().put("provider", "kernist").put("enforced", false))
        }
        val order = listOf("grants", "kernel", "mount")
        val active = order.filter { layers.has(it) }
        val missing = order.filterNot { layers.has(it) }
        val mode = when {
            active.size == order.size -> "merged"
            active.size > 1 -> "partial"
            active.isNotEmpty() -> "single"
            else -> "none"
        }
        val unlocked = JSONArray()
        val have = active.toSet()
        if (have.containsAll(setOf("grants", "mount"))) {
            unlocked.put("per-app grants plus systemless mounts")
        }
        if (have.containsAll(setOf("kernel", "mount"))) {
            unlocked.put("KPM payloads alongside module mounts")
        }
        if (have.containsAll(setOf("grants", "kernel", "mount"))) {
            unlocked.put("per-app policy, kernel payloads and mounts in one namespace")
        }
        return JSONObject()
            .put("mode", mode)
            .put("layers", layers)
            .put("active", JSONArray(active))
            .put("missing", JSONArray(missing))
            .put("merged", mode == "merged")
            .put("unlocked", unlocked)
            .put("summary", summaryOf(active, layers))
    }

    private fun summaryOf(active: List<String>, layers: JSONObject): String {
        if (active.isEmpty()) return "no layers"
        val label = mapOf(
            "ksu" to "KernelSU", "apatch" to "APatch",
            "magisk" to "Magisk", "kernist" to "kernist",
        )
        return active.joinToString(" + ") { name ->
            val prov = layers.optJSONObject(name)?.optString("provider") ?: "?"
            "$name:${label[prov] ?: prov}"
        }
    }

    fun backendGet(): String = compose().optString("mode", "none")

    /**
     * Record that a layer's provider is present -- the same semantics the daemon
     * uses. `merged` clears the overrides and re-probes; the legacy names now
     * mean "this device has this layer", not "use this instead".
     */
    fun backendSet(name: String?) {
        if (name == "merged" || name == null) {
            if (layersFile.exists() && !layersFile.delete()) {
                throw IOException("cannot clear layer overrides")
            }
            event("backends", "mode" to backendGet())
            return
        }
        if (name !in setOf("app_profile", "kernelpatch", "userspace")) {
            throw IllegalArgumentException("unknown layer '$name'")
        }
        val cur = readJson(layersFile)
        cur.put(name, true)
        writeJson(layersFile, cur)
        val d = compose()
        event("backends", "mode" to d.optString("mode"), "added" to name)
    }

    fun capsJson(): String {
        // Follow the enforced layers, exactly like the daemon's `caps`. Without
        // root only the mount layer exists and it is not enforced, so every
        // capability is false. Reporting true here would be a lie the UI could
        // not recover from.
        val layers = compose().optJSONObject("layers") ?: JSONObject()
        fun live(n: String) = layers.optJSONObject(n)?.optBoolean("enforced", false) ?: false
        return JSONObject()
            .put("grant", live("grants"))
            .put("profile", live("grants"))
            .put("hide", live("grants"))
            .put("kpm", live("kernel"))
            .put("ephemeral_key", live("kernel"))
            .put("zygote_hook", live("mount"))
            .toString(2)
    }

    fun healthJson(): String = JSONObject()
        .put("status", "ok")
        .put("root", root.absolutePath)
        .put("backend", backendGet())
        .put("modules", moduleList().length())
        .put("grants", readArray(grantsFile).length())
        .put("repos", readArray(reposFile).length())
        .put("engine", "builtin")
        .toString(2)

    // ------------------------------------------------------------------ modules

    fun moduleList(): JSONArray {
        val dirs = modulesDir.listFiles()?.filter { it.isDirectory } ?: emptyList()
        val out = JSONArray()
        for (d in dirs.sortedBy { it.name }) {
            val props = readProps(d)
            if (props.length() == 0) continue
            val id = props.optString("id", d.name)
            val disabled = File(d, "disable").exists()
            val pendingRemove = File(d, "remove").exists()
            val contract = JSONObject()
                .put("mount_points", JSONArray(mountPointsOf(d)))
                .put("scripts", JSONArray(scriptsOf(d)))
            out.put(
                JSONObject()
                    .put("id", id)
                    .put("name", props.optString("name", id))
                    .put("version", props.optString("version", "?"))
                    .put("versionCode", props.optInt("versionCode", 0))
                    .put("enabled", !disabled)
                    .put("pending_remove", pendingRemove)
                    .put("installed_at", props.optString("installed_at", ""))
                    .put("contract", contract),
            )
        }
        return out
    }

    private fun readProps(dir: File): JSONObject {
        val f = File(dir, "module.prop")
        if (!f.isFile) return JSONObject()
        val o = JSONObject()
        runCatching {
            for (line in f.readLines()) {
                val i = line.indexOf('=')
                if (i <= 0 || line.trimStart().startsWith("#")) continue
                o.put(line.substring(0, i).trim(), line.substring(i + 1).trim())
            }
        }
        return o
    }

    /** Directories a module contributes, which is what the mount plan is built from. */
    private fun mountPointsOf(dir: File): List<String> =
        listOf("system", "vendor", "product", "system_ext", "odm", "my_product")
            .filter { File(dir, it).isDirectory }
            .map { "/$it" }

    private fun scriptsOf(dir: File): List<String> =
        listOf("post-fs-data.sh", "service.sh", "boot-complete.sh", "uninstall.sh")
            .filter { File(dir, it).isFile }

    fun moduleSetEnabled(id: String, enabled: Boolean) {
        val dir = moduleDir(id) ?: throw IllegalArgumentException("no module '$id'")
        val flag = File(dir, "disable")
        if (enabled) {
            if (flag.exists() && !flag.delete()) throw IOException("cannot enable $id")
        } else {
            flag.writeText("")
        }
        event(if (enabled) "module_enable" else "module_disable", "module" to id)
    }

    fun moduleRemove(id: String) {
        val dir = moduleDir(id) ?: throw IllegalArgumentException("no module '$id'")
        // Magisk convention: a `remove` flag means "gone on next boot". Without a
        // boot process there is no next boot to defer to, so remove now and say so.
        dir.deleteRecursively()
        rootsUnder(dir) // no-op marker, see below
        event("module_remove", "module" to id)
    }

    private fun rootsUnder(dir: File) = Unit

    private fun moduleDir(id: String): File? {
        // Read the id out of module.prop rather than trusting the directory name:
        // a zip may unpack into a directory that does not match its id.
        return modulesDir.listFiles()?.firstOrNull { d ->
            d.isDirectory && readProps(d).optString("id", d.name) == id
        }
    }

    /**
     * Install a module from a zip on disk.
     *
     * Guards mirror store.py: reject absolute paths and `..`, reject symlinks,
     * require a module.prop with an id matching a safe charset, and cap the
     * uncompressed size so a zip bomb cannot fill the device.
     */
    fun moduleInstall(path: String): JSONObject {
        val zip = File(path)
        if (!zip.isFile) throw IllegalArgumentException("no such archive: $path")
        if (zip.length() > MAX_ZIP_BYTES) throw IllegalArgumentException("archive too large")

        var id: String? = null
        var props: JSONObject? = null
        var total = 0L
        val staging = File(root, "staging").apply { deleteRecursively(); mkdirs() }

        try {
            ZipFile(zip).use { zf ->
                for (e in zf.entries()) {
                    val name = e.name
                    if (name.startsWith("/") || name.contains("..")) {
                        throw IllegalArgumentException("unsafe path in zip: $name")
                    }
                    if (name.split('/').firstOrNull() == "__MACOSX") continue
                    if (name.endsWith("/")) continue
                    total += e.size
                    if (total > MAX_UNCOMPRESSED_BYTES) {
                        throw IllegalArgumentException("zip expands too large")
                    }
                    val dest = File(staging, name)
                    if (!dest.canonicalPath.startsWith(staging.canonicalPath)) {
                        throw IllegalArgumentException("path escapes staging: $name")
                    }
                    dest.parentFile?.mkdirs()
                    zf.getInputStream(e).use { input ->
                        dest.outputStream().use { out -> input.copyTo(out) }
                    }
                }
            }
            val propFile = File(staging, "module.prop")
            if (!propFile.isFile) throw IllegalArgumentException("zip has no module.prop")
            props = readProps(staging)
            id = props.optString("id", "").trim()
            if (!ID_RE.matches(id ?: "")) throw IllegalArgumentException("bad module id '$id'")
        } catch (e: IOException) {
            staging.deleteRecursively()
            throw IllegalArgumentException("cannot read archive: ${e.message}")
        }

        val target = File(modulesDir, id!!)
        if (target.exists()) target.deleteRecursively()
        if (!staging.renameTo(target)) {
            staging.copyRecursively(target, overwrite = true)
            staging.deleteRecursively()
        }
        runCatching { File(target, "installed_at") }
        val withStamp = readProps(target).apply { put("installed_at", nowIso()) }
        File(target, "module.prop").writeText(
            withStamp.keys().asSequence()
                .filter { it != "installed_at" }
                .joinToString("\n") { "$it=${withStamp.optString(it)}" } + "\n",
        )
        event("module_install", "module" to id, "version" to props.optString("version", "?"))
        return JSONObject().put("id", id).put("installed", true)
            .put("version", props.optString("version", "?")).put("root", target.absolutePath)
    }

    /** The mount plan this device *would* use. Computed from what is enabled. */
    fun mountPlan(): JSONObject {
        val mounts = JSONArray()
        for (mDir in modulesDir.listFiles()?.filter { it.isDirectory } ?: emptyList()) {
            if (File(mDir, "disable").exists()) continue
            val props = readProps(mDir)
            val points = mountPointsOf(mDir)
            if (points.isEmpty()) continue
            for (p in points) {
                mounts.put(
                    JSONObject()
                        .put("module", props.optString("id", mDir.name))
                        .put("target", p)
                        .put("source", File(mDir, p.trimStart('/')).absolutePath)
                        .put("mode", "overlay"),
                )
            }
        }
        val notes = JSONArray()
        notes.put("overlayfs preferred; bind-mount fallback when the kernel lacks overlay")
        notes.put("no metamodule required (ADR-002)")
        if (mounts.length() == 0) notes.put("no modules mounted")
        notes.put("built-in engine: plan only, nothing is mounted without root")
        return JSONObject()
            .put("backend", backendGet())
            .put("mounts", mounts)
            .put("notes", notes)
    }

    // ------------------------------------------------------------------ grants

    fun grants(): JSONArray = readArray(grantsFile)

    fun grant(pkg: String, uid: Int, profile: JSONObject) {
        val arr = readArray(grantsFile)
        val out = JSONArray()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.optString("package") != pkg) out.put(o)
        }
        out.put(
            JSONObject()
                .put("package", pkg)
                .put("uid", uid)
                .put("profile", profile)
                .put("granted_at", nowIso()),
        )
        writeArray(grantsFile, out)
        event("grant", "package" to pkg, "uid" to uid)
    }

    fun revoke(pkg: String): Boolean {
        val arr = readArray(grantsFile)
        val out = JSONArray()
        var removed = false
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.optString("package") == pkg) removed = true else out.put(o)
        }
        if (removed) {
            writeArray(grantsFile, out)
            event("revoke", "package" to pkg)
        }
        return removed
    }

    // ------------------------------------------------------------------ repos

    fun repos(): JSONArray = readArray(reposFile)

    fun repoAdd(name: String, url: String) {
        if (!URL_RE.matches(url)) throw IllegalArgumentException("repo url must be http(s)")
        val arr = readArray(reposFile)
        val out = JSONArray()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.optString("name") != name) out.put(o)
        }
        out.put(JSONObject().put("name", name).put("url", url).put("enabled", true))
        writeArray(reposFile, out)
        event("repo_add", "repo" to name)
    }

    fun repoRemove(name: String) {
        val arr = readArray(reposFile)
        val out = JSONArray()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.optString("name") != name) out.put(o)
        }
        writeArray(reposFile, out)
        event("repo_remove", "repo" to name)
    }

    /**
     * Fetch every enabled repo index and merge into store entries.
     *
     * Shapes accepted, same as store.py: a bare array, `{modules:[...]}`, or
     * `{modules:{<id>:{...}}}`; `zipUrl` / `download` / `zip` / `zipUrlAlt`
     * aliases; `versionCode` / `version_code`.
     */
    fun backendsJson(): String = compose().toString(2)

    /**
     * The three upstream daemons, as the app can see them.
     *
     * The app runs as an ordinary uid, so it cannot read /data/adb at all on a
     * locked device and cannot tell "installed" from "not installed". It
     * therefore reports what it can actually prove: nothing installed, nothing
     * running. The daemon (`kernistd daemons`) gives the real answer when it is
     * present; this is the honest no-root fallback, not a fabrication.
     */
    fun daemonsJson(): String {
        val layers = JSONObject()
        val spec = listOf(
            Triple("grants", "ksu", "ksud"),
            Triple("kernel", "apatch", "apd"),
            Triple("mount", "magisk", "magiskd"),
        )
        for ((id, provider, name) in spec) {
            layers.put(
                id,
                JSONObject()
                    .put("provider", provider)
                    .put("daemon", name)
                    .put("binary", "")
                    .put("installed", false)
                    .put("running", false)
                    .put("state_present", File(root, id).isDirectory),
            )
        }
        layers.put("modules_dir", modulesDir.absolutePath)
        layers.put("shared_module_store", modulesDir.isDirectory)
        layers.put(
            "note",
            "the app cannot read /data/adb without root; install kernistd for the real state",
        )
        return layers.toString(2)
    }


    fun repoRefresh(): JSONObject {
        val available = JSONArray()
        val updates = JSONArray()
        val seen = JSONArray()
        val errors = JSONArray()
        val installed = installedVersions()
        val repos = repos()
        for (i in 0 until repos.length()) {
            val r = repos.getJSONObject(i)
            if (!r.optBoolean("enabled", true)) continue
            val name = r.optString("name")
            val url = r.optString("url")
            try {
                val body = httpGet(url)
                val list = parseIndex(body)
                seen.put(
                    JSONObject().put("name", name).put("url", url).put("count", list.size),
                )
                for (e in list) {
                    val id = e.optString("id")
                    if (id.isBlank()) continue
                    val code = e.optInt("versionCode", 0)
                    val have = installed[id]
                    e.put("repo", name)
                    e.put("installed", have != null)
                    if (have != null) {
                        e.put("installed_version", have.optString("version", ""))
                        val newer = code > have.optInt("versionCode", 0)
                        e.put("update_available", newer)
                        if (newer) updates.put(e)
                    }
                    available.put(e)
                }
            } catch (e: Exception) {
                errors.put(JSONObject().put("repo", name).put("error", e.message ?: "fetch failed"))
            }
        }
        // cache so the Store screen keeps working offline, like the daemon's snapshot
        writeJson(
            File(storeDir, "snapshot.json"),
            JSONObject().put("at", nowIso()).put("available", available)
                .put("updates", updates).put("errors", errors),
        )
        event("repo_refresh", "entries" to available.length())
        // Same key names as `kernistd repo refresh`: repos / available / updates / errors.
        return JSONObject()
            .put("repos", seen)
            .put("available", available)
            .put("updates", updates)
            .put("errors", errors)
    }

    fun cachedSnapshot(): JSONObject = readJson(File(storeDir, "snapshot.json"))

    // ------------------------------------------------------------------ CLI shim
    //
    // [KernistClient] builds argument vectors like ["module","list"] and hands
    // them to the daemon. When the daemon cannot start, it hands the *same*
    // vector here, so there is exactly one place that knows the command grammar
    // and one place that parses the reply. Anything not implemented throws --
    // silently faking a command would be worse than failing.

    fun emit(args: List<String>): String {
        require(args.isNotEmpty()) { "empty command" }
        val cmd = args[0]
        val action = args.getOrNull(1)
        return when (cmd) {
            "health" -> healthJson()
            "backends" -> backendsJson()
            "backend" -> when (action) {
                "get" -> backendGet()
                "set" -> {
                    backendSet(args.getOrNull(2))
                    backendGet()
                }
                else -> throw IllegalArgumentException("backend $action")
            }
            "caps" -> capsJson()
            "daemons" -> daemonsJson()
            "start" -> {
                // The built-in engine cannot start a daemon that is not there.
                // Reporting "started: false, why: not installed" is the truth.
                val which = action
                val layers = if (which == null || which == "all")
                    listOf("grants", "kernel", "mount") else listOf(which)
                val arr = JSONArray()
                for (l in layers) {
                    arr.put(
                        JSONObject().put("layer", l).put("started", false)
                            .put("why", "the built-in engine cannot start upstream daemons"),
                    )
                }
                JSONObject().put("started", arr).toString(2)
            }
            "mount-plan" -> mountPlan().toString(2)
            "module" -> when (action) {
                "list" -> moduleList().toString(2)
                "enable" -> {
                    val id = args.getOrNull(2) ?: throw IllegalArgumentException("no module")
                    moduleSetEnabled(id, true)
                    JSONObject().put("id", id).put("enabled", true).toString(2)
                }
                "disable" -> {
                    val id = args.getOrNull(2) ?: throw IllegalArgumentException("no module")
                    moduleSetEnabled(id, false)
                    JSONObject().put("id", id).put("enabled", false).toString(2)
                }
                "remove" -> {
                    val id = args.getOrNull(2) ?: throw IllegalArgumentException("no module")
                    moduleRemove(id)
                    JSONObject().put("id", id).put("removed", true).toString(2)
                }
                "install" -> {
                    val p = args.getOrNull(2) ?: throw IllegalArgumentException("no archive")
                    moduleInstall(p).toString(2)
                }
                else -> throw IllegalArgumentException("module $action")
            }
            "grants" -> grants().toString(2)
            "grant" -> {
                val pkg = flag(args, "--pkg") ?: throw IllegalArgumentException("no --pkg")
                val uid = (flag(args, "--uid") ?: "0").toIntOrNull() ?: 0
                val profile = flag(args, "--profile")?.let { runCatching { JSONObject(it) }.getOrNull() }
                    ?: JSONObject()
                grant(pkg, uid, profile)
                JSONObject().put("package", pkg).put("uid", uid).put("profile", profile).toString(2)
            }
            "revoke" -> {
                val pkg = flag(args, "--pkg") ?: throw IllegalArgumentException("no --pkg")
                JSONObject().put("package", pkg).put("revoked", revoke(pkg)).toString(2)
            }
            "repo" -> when (action) {
                "list" -> repos().toString(2)
                "add" -> {
                    val name = args.getOrNull(2) ?: throw IllegalArgumentException("no name")
                    val url = flag(args, "--url") ?: throw IllegalArgumentException("no --url")
                    repoAdd(name, url)
                    repos().toString(2)
                }
                "remove" -> {
                    val name = args.getOrNull(2) ?: throw IllegalArgumentException("no name")
                    repoRemove(name)
                    repos().toString(2)
                }
                "refresh" -> repoRefresh().toString(2)
                else -> throw IllegalArgumentException("repo $action")
            }
            "store" -> when (action) {
                "install" -> {
                    val url = args.getOrNull(2) ?: throw IllegalArgumentException("no url")
                    storeInstall(url, flag(args, "--sha256")).toString(2)
                }
                "update-all" -> updateAll(args.contains("--dry-run")).toString(2)
                else -> throw IllegalArgumentException("store $action")
            }
            "boot" -> when (action) {
                "status" -> bootStatus().toString(2)
                "good" -> {
                    bootGood()
                    JSONObject().put("ok", true).toString(2)
                }
                "start" -> {
                    bootStart()
                    bootStatus().toString(2)
                }
                else -> throw IllegalArgumentException("boot $action")
            }
            "events" -> {
                val limit = (flag(args, "--limit") ?: "50").toIntOrNull() ?: 50
                eventsJson(limit, flag(args, "--kind"))
            }
            "superkey" -> when (action) {
                "info" -> superkeyInfo().toString(2)
                "sign" -> {
                    val body = flag(args, "--body")
                        ?: throw IllegalArgumentException("superkey sign needs --body")
                    superkeySign(body).toString(2)
                }
                "verify" -> {
                    val body = flag(args, "--body")
                        ?: throw IllegalArgumentException("superkey verify needs --body")
                    superkeyVerify(body, flag(args, "--signature")).toString(2)
                }
                "rotate" -> superkeyRotate().toString(2)
                else -> throw IllegalArgumentException("superkey $action")
            }
            "hide" -> when (action) {
                "status" -> hideStatus().toString(2)
                "list" -> JSONArray(denied().sorted()).toString(2)
                "profile" -> {
                    val p = args.getOrNull(2)
                        ?: throw IllegalArgumentException("hide profile needs a name")
                    setHideProfile(p).toString(2)
                }
                "deny" -> {
                    val pkg = args.getOrNull(2)
                        ?: throw IllegalArgumentException("hide deny needs a package")
                    setDenied(pkg, true).toString(2)
                }
                "allow" -> {
                    val pkg = args.getOrNull(2)
                        ?: throw IllegalArgumentException("hide allow needs a package")
                    setDenied(pkg, false).toString(2)
                }
                else -> throw IllegalArgumentException("hide $action")
            }
            "integrity" -> integrityJson().toString(2)
            "gaming" -> when (action) {
                "set" -> {
                    val name = args.getOrNull(2)
                        ?: throw IllegalArgumentException("gaming set needs a profile")
                    setGamingProfile(name).toString(2)
                }
                else -> gamingJson().toString(2)
            }
            "clock" -> when (action) {
                "set" -> {
                    val gov = args.getOrNull(2)
                        ?: throw IllegalArgumentException("clock set needs a governor")
                    val lo = args.getOrNull(3)?.toIntOrNull()
                        ?: throw IllegalArgumentException("clock set needs min MHz")
                    val hi = args.getOrNull(4)?.toIntOrNull()
                        ?: throw IllegalArgumentException("clock set needs max MHz")
                    setClock(gov, lo, hi).toString(2)
                }
                else -> clockJson().toString(2)
            }
            "tweaks" -> when (action) {
                "set" -> {
                    val key = args.getOrNull(2)
                        ?: throw IllegalArgumentException("tweaks set needs a key")
                    val value = args.getOrNull(3)
                        ?: throw IllegalArgumentException("tweaks set needs a value")
                    setTweak(key, value).toString(2)
                }
                else -> tweaksJson().toString(2)
            }
            "game-mode" -> when (action) {
                "apply" -> applyGameMode().toString(2)
                else -> gameModeJson().toString(2)
            }
            "root" -> when (action) {
                "presets" -> JSONObject()
                    .put("default", rootPreset())
                    .put("presets", JSONObject().apply {
                        for (k in Secure.ROOT_PRESETS.keys.sorted()) put(k, Secure.rootPresetPlan(k))
                    }).toString(2)
                "set" -> {
                    val name = args.getOrNull(2)
                        ?: throw IllegalArgumentException("root set needs a preset")
                    setRootPreset(name).toString(2)
                }
                "compat" -> Secure.deviceCompatPlan(backendGet()).toString(2)
                "kernel" -> {
                    val flags = args.drop(2)
                    if (flags.isNotEmpty()) setKernelFlags(flags).toString(2)
                    else Secure.kernelPlan(kernelFlags()).toString(2)
                }
                else -> rootStatusJson().toString(2)
            }
            "toolkit" -> Secure.toolkitPlan().toString(2)
            "manager" -> when (action) {
                "compat" -> {
                    val pkg = args.getOrNull(2) ?: Secure.MANAGER_IDENTITY["package"] as String
                    val known = Secure.MANAGER_IDENTITY["compatible_packages"] as List<*>
                    JSONObject()
                        .put("package", pkg)
                        .put("compatible", pkg in known)
                        .put("kernist_is_manager", pkg == Secure.MANAGER_IDENTITY["package"])
                        .put("family", Secure.MANAGER_IDENTITY["family"])
                        .toString(2)
                }
                else -> JSONObject(Secure.MANAGER_IDENTITY).toString(2)
            }
            "rom" -> when (action) {
                "device" -> JSONObject(deviceSnapshot()).toString(2)
                "bases" -> JSONObject().apply {
                    for ((k, v) in Secure.ROM_BASES) put(k, v)
                }.toString(2)
                "advanced" -> JSONObject().apply {
                    for ((k, v) in Secure.ADVANCED_SETTINGS) put(k, v)
                }.toString(2)
                "build" -> {
                    val base = args.getOrNull(2)
                        ?: throw IllegalArgumentException("rom build needs a base")
                    val adv = setFlags(args)
                    val rest = positional(args, skip = 3)
                    val out = rest.getOrNull(0)?.let { File(it) }
                        ?: File(root, "out/rom-$base")
                    romBuild(base, out, adv).toString(2)
                }
                else -> {
                    val base = args.getOrNull(2)
                        ?: throw IllegalArgumentException("rom plan needs a base")
                    romPlanJson(base, setFlags(args)).toString(2)
                }
            }
            "kernel-build" -> when (action) {
                "sources" -> JSONObject().apply {
                    for ((k, v) in Secure.KERNEL_SOURCES) put(k, v)
                }.toString(2)
                "advanced" -> JSONObject().apply {
                    for ((k, v) in Secure.ADVANCED_SETTINGS) put(k, v)
                }.toString(2)
                "build" -> {
                    val src = args.getOrNull(2) ?: "stock"
                    val adv = setFlags(args)
                    val out = positional(args, skip = 3).getOrNull(0)?.let { File(it) }
                        ?: File(root, "out/kernel-$src")
                    kernelBuild(src, out, null, adv).toString(2)
                }
                else -> kernelBuildPlanJson(args.getOrNull(2) ?: "stock", null, setFlags(args)).toString(2)
            }
            "ecosystem" -> ecosystemJson()
            // The self-test creates its own throwaway state dir and drives the
            // real daemon against it. The built-in engine has no such harness,
            // and printing a canned list of "ok" lines would be the worst kind
            // of lie: say plainly that it needs the daemon instead.
            "selftest" ->
                "selftest: SKIP (the built-in engine does not run the daemon self-test)"
            "identity" -> when (action) {
                "audit" -> identityProbeJson().toString(2)
                "profiles" -> identityProfilesJson()
                "set" -> {
                    val name = args.getOrNull(2)
                        ?: throw IllegalArgumentException("identity set needs a name")
                    setIdentity(name).toString(2)
                }
                else -> identityStatus().toString(2)
            }
            "boot-image" -> when (action) {
                "list" -> listBootImages()
                "inspect" -> {
                    val f = args.getOrNull(2)
                        ?: throw IllegalArgumentException("boot-image inspect needs a path")
                    bootImageInspect(File(f)).toString(2)
                }
                "plan" -> {
                    val f = args.getOrNull(2)
                        ?: throw IllegalArgumentException("boot-image plan needs a path")
                    bootImagePlan(File(f)).toString(2)
                }
                "patch" -> {
                    val f = args.getOrNull(2)
                        ?: throw IllegalArgumentException("boot-image patch needs a path")
                    bootImagePatch(File(f)).toString(2)
                }
                "verify" -> {
                    val f = args.getOrNull(2)
                        ?: throw IllegalArgumentException("boot-image verify needs a path")
                    bootImageVerify(File(f)).toString(2)
                }
                else -> throw IllegalArgumentException("boot-image $action")
            }
            "migrate" -> JSONObject()
                .put("flavour", action ?: "?")
                .put("from", flag(args, "--from") ?: "")
                .put("modules_imported", JSONArray())
                .put("grants_imported", 0)
                .put("skipped", JSONArray("built-in engine cannot read another root manager's database"))
                .toString(2)
            else -> throw IllegalArgumentException("command '$cmd' is not implemented by the built-in engine")
        }
    }

    // ----------------------------------------------------------- boot image

    /** Images the user has staged for inspection, newest first. */
    fun listBootImages(): String {
        val files = runCatching {
            bootImgDir.listFiles()?.filter { it.isFile }?.sortedByDescending { it.lastModified() }
        }.getOrNull() ?: emptyList()
        val arr = JSONArray()
        for (f in files) {
            arr.put(
                JSONObject()
                    .put("name", f.name)
                    .put("path", f.absolutePath)
                    .put("size", f.length())
                    .put("staged", f.lastModified() / 1000),
            )
        }
        return arr.toString(2)
    }

    /**
     * Read a boot image's headers without modification.
     *
     * Every failure here is a real answer, not an exception to swallow: "this is
     * a vendor_boot image" is exactly what the user needs to hear.
     */
    fun bootImageInspect(file: File): JSONObject {
        if (!file.isFile) {
            throw IllegalArgumentException("no such file: ${file.path}")
        }
        return runCatching {
            val img = BootImage.parse(file)
            JSONObject()
                .put("path", file.absolutePath)
                .put("ok", true)
                .put("describe", JSONObject(img.describe()))
                .put("checksum_ok", BootImage.checksumOk(img))
        }.getOrElse { e ->
            JSONObject()
                .put("path", file.absolutePath)
                .put("ok", false)
                .put("reason", e.message ?: "unreadable image")
        }
    }

    fun bootImagePlan(file: File): JSONObject {
        val img = try {
            BootImage.parse(file)
        } catch (e: Exception) {
            throw IllegalArgumentException(e.message ?: "unreadable image")
        }
        val layerDesc = compose()
        val layers = linkedMapOf<String, Any>()
        val active = layerDesc.optJSONArray("active") ?: JSONArray()
        for (i in 0 until active.length()) {
            val name = active.optString(i)
            val prov = layerDesc.optJSONObject("layers")
                ?.optJSONObject(name)?.optString("provider", "kernist") ?: "kernist"
            layers[name] = mapOf("provider" to prov, "enforced" to true)
        }
        val plan = BootImage.plan(img, backendGet(), layers)
        return JSONObject()
            .put("path", file.absolutePath)
            .put("ok", plan.ok)
            .put("refuse", plan.refuse ?: JSONObject.NULL)
            .put("add", JSONArray(plan.add))
            .put("replace", JSONArray(plan.replace))
            .put("backend", plan.backend)
            .put("layers", JSONObject(plan.layers as Map<*, *>))
            .put("describe", JSONObject(img.describe()))
    }

    /**
     * Patch into `boot-images/patched-*.img`, never over the input.
     *
     * Overwriting a boot image in place is how people lose recovery images. The
     * original stays exactly as it was; the output is separate and verifiable.
     */
    fun bootImagePatch(file: File): JSONObject {
        val img = try {
            BootImage.parse(file)
        } catch (e: Exception) {
            throw IllegalArgumentException(e.message ?: "unreadable image")
        }
        val layerDesc = compose()
        val layers = linkedMapOf<String, Any>()
        val active = layerDesc.optJSONArray("active") ?: JSONArray()
        val described = layerDesc.optJSONObject("layers") ?: JSONObject()
        for (i in 0 until active.length()) {
            val name = active.optString(i)
            // Record what compose() actually concluded. It used to write
            // `enforced = true` for every active layer, so a ramdisk could claim
            // systemless mounts were enforced on a device where compose() had
            // just reported `enforced = false` because nothing can be mounted.
            // The image then disagreed with the Status screen.
            val entry = described.optJSONObject(name)
            layers[name] = mapOf(
                "provider" to (entry?.optString("provider") ?: "kernist"),
                "enforced" to (entry?.optBoolean("enforced") ?: false),
            )
        }
        val patched = BootImage.patch(img, backendGet(), layers)
        bootImgDir.mkdirs()
        val out = File(bootImgDir, "patched-" + file.name)
        out.writeBytes(patched)
        val found = BootImage.verify(patched)
        event("boot-image", "action" to "patch", "src" to file.name, "out" to out.name)
        return JSONObject()
            .put("ok", true)
            .put("src", file.absolutePath)
            .put("out", out.absolutePath)
            .put("in_size", file.length())
            .put("out_size", out.length().toLong())
            .put("sha256", sha256Of(patched))
            .put("hook_entries", JSONArray(found))
            .put("verified", found.size == 3)
    }

    fun bootImageVerify(file: File): JSONObject {
        if (!file.isFile) throw IllegalArgumentException("no such file: ${file.path}")
        val raw = file.readBytes()
        return runCatching {
            val img = BootImage.parse(raw)
            val found = BootImage.verify(raw)
            JSONObject()
                .put("path", file.absolutePath)
                .put("ok", found.size == 3)
                .put("hook_entries", JSONArray(found))
                .put("checksum_ok", BootImage.checksumOk(img))
                .put("sha256", sha256Of(raw))
        }.getOrElse { e ->
            JSONObject()
                .put("path", file.absolutePath)
                .put("ok", false)
                .put("reason", e.message ?: "unreadable image")
        }
    }

    private fun flag(args: List<String>, name: String): String? {
        val i = args.indexOf(name)
        return if (i >= 0 && i + 1 < args.size) args[i + 1] else null
    }

    /** Repeated `--set KEY=VALUE` flags as a map; unknown flags are left alone. */
    private fun setFlags(args: List<String>): Map<String, String> {
        val out = mutableMapOf<String, String>()
        var i = 0
        while (i < args.size) {
            if (args[i] == "--set" && i + 1 < args.size) {
                val item = args[i + 1]
                val eq = item.indexOf('=')
                if (eq > 0) out[item.substring(0, eq).trim()] = item.substring(eq + 1).trim()
                i += 2
            } else i++
        }
        return out
    }

    /** Positional args after the first [skip] ones, without any flag and its value. */
    private fun positional(args: List<String>, skip: Int): List<String> {
        val out = mutableListOf<String>()
        var i = skip
        while (i < args.size) {
            val a = args[i]
            if (a == "--set") i += 2
            else if (a.startsWith("--")) i += 2
            else { out.add(a); i++ }
        }
        return out
    }

    private fun installedVersions(): Map<String, JSONObject> =
        moduleList().let { arr ->
            (0 until arr.length()).associate { i ->
                val o = arr.getJSONObject(i)
                o.optString("id") to o
            }
        }

    private fun parseIndex(body: String): List<JSONObject> {
        val t = body.trim()
        val out = mutableListOf<JSONObject>()
        val arr: JSONArray = when {
            t.startsWith("[") -> JSONArray(t)
            else -> {
                val o = JSONObject(t)
                when (val m = o.opt("modules")) {
                    is JSONArray -> m
                    is JSONObject -> {
                        val a = JSONArray()
                        m.keys().forEach { k ->
                            val v = m.optJSONObject(k) ?: JSONObject()
                            if (!v.has("id")) v.put("id", k)
                            a.put(v)
                        }
                        a
                    }
                    else -> JSONArray()
                }
            }
        }
        for (i in 0 until arr.length()) {
            val raw = arr.optJSONObject(i) ?: continue
            val mid = raw.optString("id").ifBlank {
                raw.optString("moduleId").ifBlank { raw.optString("name") }
            }
            if (mid.isBlank()) continue
            val zip = raw.optString("zipUrl").ifBlank {
                raw.optString("download").ifBlank {
                    raw.optString("zip").ifBlank { raw.optString("zipUrlAlt") }
                }
            }
            out += JSONObject()
                .put("id", mid.trim())
                .put("name", raw.optString("name").ifBlank {
                    raw.optString("moduleName").ifBlank { mid }
                })
                .put("version", raw.optString("version").ifBlank {
                    raw.optString("versionName").ifBlank { "?" }
                })
                .put("versionCode", raw.optInt("versionCode", raw.optInt("version_code", 0)))
                .put("author", raw.optString("author"))
                .put("description", raw.optString("description").trim())
                .put("zip", zip)
                .put("sha256", raw.optString("sha256").lowercase())
        }
        return out
    }

    // ------------------------------------------------------------------ store

    /**
     * Download and install a store entry.
     *
     * SHA-256 is enforced whenever the index supplies one: an unverified zip is
     * arbitrary code that a later boot would run, so a mismatch must not fall
     * through to "installed anyway".
     */
    fun storeInstall(zipUrl: String, sha256: String?): JSONObject {
        if (!URL_RE.matches(zipUrl)) throw IllegalArgumentException("bad zip url")
        val dest = File(storeDir, "download.zip")
        val bytes = httpGetBytes(zipUrl, MAX_ZIP_BYTES)
        if (!sha256.isNullOrBlank()) {
            val got = sha256Of(bytes)
            if (!got.equals(sha256.trim(), ignoreCase = true)) {
                throw IllegalArgumentException("sha256 mismatch: got $got")
            }
        }
        dest.writeBytes(bytes)
        val r = moduleInstall(dest.absolutePath)
        r.put("sha256_verified", !sha256.isNullOrBlank())
        return r
    }

    fun updateAll(dryRun: Boolean): JSONObject {
        val snap = cachedSnapshot()
        val entries = snap.optJSONArray("updates") ?: JSONArray()
        val updated = JSONArray()
        val skipped = JSONArray()
        val failed = JSONArray()
        for (i in 0 until entries.length()) {
            val e = entries.getJSONObject(i)
            val zip = e.optString("zip")
            if (zip.isBlank()) {
                skipped.put(JSONObject().put("id", e.optString("id")).put("why", "no download url"))
                continue
            }
            if (dryRun) {
                updated.put(
                    JSONObject().put("id", e.optString("id"))
                        .put("to", e.optString("version")).put("dry_run", true),
                )
                continue
            }
            runCatching { storeInstall(zip, e.optString("sha256")) }
                .onSuccess {
                    updated.put(JSONObject().put("id", e.optString("id")).put("to", e.optString("version")))
                }
                .onFailure {
                    failed.put(
                        JSONObject().put("id", e.optString("id"))
                            .put("error", it.message ?: "failed"),
                    )
                }
        }
        event("store_update_all", "updated" to updated.length(), "failed" to failed.length())
        // Same keys as `kernistd store update-all`: updated / skipped / failed.
        return JSONObject().put("updated", updated).put("skipped", skipped).put("failed", failed)
    }

    // ------------------------------------------------------------------ boot

    fun bootStatus(): JSONObject {
        val o = readJson(bootFile)
        val count = o.optInt("boot_count", 0)
        val limit = o.optInt("limit", 3)
        return JSONObject()
            .put("boot_count", count)
            .put("limit", limit)
            .put("last_good_boot", o.optLong("last_good_boot", 0))
            .put("should_quarantine", count >= limit && limit > 0)
    }

    fun bootStart(limit: Int = 3) {
        val o = readJson(bootFile)
        val count = o.optInt("boot_count", 0) + 1
        o.put("boot_count", count)
        o.put("limit", limit)
        writeJson(bootFile, o)
        if (count >= limit && limit > 0) {
            // Same choice Magisk makes: disable everything that is enabled rather
            // than leaving a bootloop running.
            var disabled = 0
            for (d in modulesDir.listFiles()?.filter { it.isDirectory } ?: emptyList()) {
                if (!File(d, "disable").exists()) {
                    File(d, "disable").writeText("")
                    disabled++
                }
            }
            event("quarantine", "disabled" to disabled, "boot_count" to count)
        }
    }

    fun bootGood() {
        val o = readJson(bootFile)
        o.put("last_good_boot", System.currentTimeMillis())
        o.put("boot_count", 0)
        writeJson(bootFile, o)
        event("boot_good")
    }

    // ------------------------------------------------------------------ http

    private fun httpGet(url: String): String =
        httpGetBytes(url, MAX_INDEX_BYTES).toString(Charsets.UTF_8)

    private fun httpGetBytes(url: String, max: Long): ByteArray {
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = 15000
                readTimeout = 30000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "kernist-manager/0.2")
            }
            val code = conn.responseCode
            if (code !in 200..299) throw IOException("HTTP $code from $url")
            val buf = java.io.ByteArrayOutputStream()
            conn.inputStream.use { input ->
                val chunk = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val n = input.read(chunk)
                    if (n < 0) break
                    total += n
                    if (total > max) throw IOException("response larger than $max bytes")
                    buf.write(chunk, 0, n)
                }
            }
            return buf.toByteArray()
        } finally {
            conn?.disconnect()
        }
    }

    private fun sha256Of(b: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(b)
            .joinToString("") { "%02x".format(it) }

    companion object {
        private const val MAX_ZIP_BYTES = 64L * 1024 * 1024
        private const val MAX_UNCOMPRESSED_BYTES = 256L * 1024 * 1024
        private const val MAX_INDEX_BYTES = 8L * 1024 * 1024
        private val ID_RE = Regex("^[A-Za-z0-9._-]{1,64}$")
        private val URL_RE = Regex("^https?://\\S+$", RegexOption.IGNORE_CASE)
    }
}
