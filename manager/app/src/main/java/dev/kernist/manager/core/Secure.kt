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
    )

    /** KernelSU's denylist semantics, adopted because users already understand it. */
    val HIDE_PROFILES: Map<String, List<String>> = linkedMapOf(
        "none" to emptyList(),
        "denylist" to listOf("mounts", "maps", "procs"),
        "strict" to listOf("mounts", "maps", "procs", "packages"),
        "maximum" to HIDE_VECTORS.keys.toList(),
    )

    const val DEFAULT_HIDE_PROFILE = "denylist"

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

    // ------------------------------------------------------------- ecosystem

    fun moduleSpec(): JSONObject = JSONObject()
        .put("dir", "/data/adb/modules")
        .put("required", JSONArray(listOf("module.prop")))
        .put(
            "optional",
            JSONArray(
                listOf(
                    "post-fs-data.sh", "service.sh", "uninstall.sh",
                    "system/", "zygisk/", "webroot/",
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
                "keys (id, name, version, versionCode, author, description).",
        )

    /** Is this set of relative names a loadable module? */
    fun moduleOk(files: Collection<String>): Boolean = "module.prop" in files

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
