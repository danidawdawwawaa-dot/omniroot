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
