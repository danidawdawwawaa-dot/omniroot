package dev.omniroot.manager

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.IOException

/**
 * Client for omnirootd — the seam between the app and the privilege backend
 * (ADR-003). Everything the UI needs comes through here, and the JSON shapes
 * match what `omnirootd` actually emits (verified by scripts/test.sh).
 *
 * To go native later, replace `exec()` with binder calls or the ioctls in
 * kernel/omniroot.h. No other file changes.
 */
class OmnirootClient(
    private val binary: String = "/data/adb/omniroot/omnirootd",
    private val stateDir: String = "/data/adb/omniroot",
) {
    // ---------------------------------------------------------------- models

    enum class Backend(val id: String, val label: String, val blurb: String) {
        AppProfile(
            "app_profile", "KernelSU model",
            "Per-app uid/gid/caps/SELinux enforced in the kernel",
        ),
        KernelPatch(
            "kernelpatch", "APatch model",
            "Kernel binary patched in boot.img; KPM modules available",
        ),
        Userspace(
            "userspace", "Magisk model",
            "Userspace enforcement — works on any kernel",
        );

        companion object {
            fun of(id: String): Backend =
                entries.firstOrNull { it.id == id.trim() } ?: Userspace
        }
    }

    data class Caps(
        val grant: Boolean = false,
        val profile: Boolean = false,
        val hide: Boolean = false,
        val kpm: Boolean = false,
        val ephemeralKey: Boolean = false,
        val zygoteHook: Boolean = false,
    )

    data class Module(
        val id: String,
        val name: String,
        val version: String,
        val enabled: Boolean,
        val pendingRemove: Boolean,
        val mountPoints: List<String>,
        val scripts: List<String>,
        val installedAt: String,
    )

    data class Grant(
        val pkg: String,
        val uid: Int,
        val selinux: String,
        val caps: List<String>,
        val grantedAt: String,
    )

    data class Repo(val name: String, val url: String, val enabled: Boolean = true)

    data class StoreEntry(
        val id: String,
        val name: String,
        val version: String,
        val versionCode: Int,
        val author: String,
        val description: String,
        val zip: String?,
        val sha256: String?,
        val installed: Boolean,
        val installedVersion: String?,
        val updateAvailable: Boolean,
        val repo: String,
    )

    data class Event(
        val at: String,
        val ts: Long,
        val kind: String,
        val module: String?,
        val pkg: String?,
        val detail: String,
    )

    data class BootStatus(
        val bootCount: Int,
        val limit: Int,
        val lastGoodBoot: Long,
        val shouldQuarantine: Boolean,
    )

    data class Health(
        val backend: Backend,
        val modules: Int,
        val grants: Int,
        val repos: Int,
    )

    class DaemonError(message: String) : Exception(message)

    /**
     * Thrown when the daemon binary cannot be started at all — not installed, or
     * not executable by this uid. Distinct from [DaemonError] (the daemon ran and
     * refused) because the UI should say "omniroot isn't installed on this device"
     * rather than showing a shell diagnostic.
     */
    class DaemonMissing(message: String) : Exception(message)

    fun stateDirLabel(): String = stateDir
    fun binaryLabel(): String = binary

    // ---------------------------------------------------------------- transport

    private suspend fun exec(vararg args: String): String = withContext(Dispatchers.IO) {
        val cmd = mutableListOf(binary, "--root", stateDir)
        cmd += args
        // ProcessBuilder.start() throws IOException when the binary is absent or
        // not executable, and on Android that escapes as a crash rather than a
        // message. Someone installing this APK before the daemon will hit exactly
        // that, so turn it into something the UI can explain.
        val proc = try {
            ProcessBuilder(cmd).redirectErrorStream(true).start()
        } catch (e: IOException) {
            throw DaemonMissing(
                "omnirootd is not installed at $binary — install omniroot first " +
                    "(${e.message ?: e.javaClass.simpleName})",
            )
        } catch (e: SecurityException) {
            throw DaemonMissing("not permitted to run $binary (${e.message ?: "denied"})")
        }
        val out = proc.inputStream.bufferedReader().use(BufferedReader::readText)
        val code = proc.waitFor()
        if (code != 0) {
            throw DaemonError("omnirootd ${args.joinToString(" ")} failed ($code): ${out.trim()}")
        }
        out
    }

    private suspend fun execJson(vararg args: String): String = exec(*args).trim()

    // ---------------------------------------------------------------- status

    suspend fun health(): Health {
        val o = JSONObject(execJson("health"))
        return Health(
            backend = Backend.of(o.optString("backend", "userspace")),
            modules = o.optInt("modules"),
            grants = o.optInt("grants"),
            repos = o.optInt("repos"),
        )
    }

    suspend fun backend(): Backend =
        Backend.of(exec("backend", "get").trim())

    suspend fun setBackend(b: Backend) = exec("backend", "set", b.id).let { }

    suspend fun caps(): Caps {
        val o = JSONObject(execJson("caps"))
        return Caps(
            grant = o.optBoolean("grant"),
            profile = o.optBoolean("profile"),
            hide = o.optBoolean("hide"),
            kpm = o.optBoolean("kpm"),
            ephemeralKey = o.optBoolean("ephemeral_key"),
            zygoteHook = o.optBoolean("zygote_hook"),
        )
    }

    suspend fun mountPlan(): String = exec("mount-plan")

    // ---------------------------------------------------------------- modules

    suspend fun modules(): List<Module> {
        val arr = JSONArray(execJson("module", "list"))
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val contract = o.optJSONObject("contract") ?: JSONObject()
            Module(
                id = o.getString("id"),
                name = o.optString("name", o.getString("id")),
                version = o.optString("version", "?"),
                enabled = o.optBoolean("enabled", true),
                pendingRemove = o.optBoolean("pending_remove", false),
                mountPoints = contract.optJSONArray("mount_points").toStringList(),
                scripts = contract.optJSONArray("scripts").toStringList(),
                installedAt = o.optString("installed_at", ""),
            )
        }
    }

    suspend fun setModuleEnabled(id: String, enabled: Boolean) =
        exec("module", if (enabled) "enable" else "disable", id).let { }

    suspend fun removeModule(id: String) = exec("module", "remove", id).let { }

    suspend fun installModule(path: String) = exec("module", "install", path).let { }

    // ---------------------------------------------------------------- grants

    suspend fun grants(): List<Grant> {
        val arr = JSONArray(execJson("grants"))
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val prof = o.optJSONObject("profile") ?: JSONObject()
            Grant(
                pkg = o.getString("package"),
                uid = o.optInt("uid"),
                selinux = prof.optString("selinux", ""),
                caps = prof.optJSONArray("caps").toStringList(),
                grantedAt = o.optString("granted_at", ""),
            )
        }
    }

    suspend fun grant(pkg: String, uid: Int, selinux: String, caps: List<String>) {
        // ADR-004: authorisation is by package + signer, never a typed key.
        val profile = JSONObject()
            .put("selinux", selinux)
            .put("caps", JSONArray(caps))
        exec("grant", "--pkg", pkg, "--uid", uid.toString(), "--profile", profile.toString())
    }

    suspend fun revoke(pkg: String) = exec("revoke", "--pkg", pkg).let { }

    // ---------------------------------------------------------------- store

    suspend fun repos(): List<Repo> {
        val arr = JSONArray(execJson("repo", "list"))
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            Repo(
                name = o.getString("name"),
                url = o.optString("url", ""),
                enabled = o.optBoolean("enabled", true),
            )
        }
    }

    suspend fun addRepo(name: String, url: String) =
        exec("repo", "add", name, "--url", url).let { }

    suspend fun removeRepo(name: String) = exec("repo", "remove", name).let { }

    /** One screen load = one `repo refresh`. */
    data class StoreSnapshot(
        val entries: List<StoreEntry>,
        val errors: List<String>,
    ) {
        val updates: List<StoreEntry> get() = entries.filter { it.updateAvailable }
    }

    suspend fun storeSnapshot(): StoreSnapshot {
        val o = JSONObject(execJson("repo", "refresh"))
        val arr = o.optJSONArray("available") ?: JSONArray()
        val entries = (0 until arr.length()).map { i ->
            val e = arr.getJSONObject(i)
            StoreEntry(
                id = e.getString("id"),
                name = e.optString("name", e.getString("id")),
                version = e.optString("version", "?"),
                versionCode = e.optInt("versionCode"),
                author = e.optString("author", ""),
                description = e.optString("description", ""),
                zip = e.optString("zip", "").takeIf { it.isNotBlank() },
                sha256 = e.optString("sha256", "").takeIf { it.isNotBlank() },
                installed = e.optBoolean("installed", false),
                installedVersion = e.optString("installed_version", "").takeIf { it.isNotBlank() },
                updateAvailable = e.optBoolean("update_available", false),
                repo = e.optString("repo", ""),
            )
        }
        val errArr = o.optJSONArray("errors") ?: JSONArray()
        val errors = (0 until errArr.length()).map {
            val o2 = errArr.getJSONObject(it)
            "${o2.optString("repo", "?")}: ${o2.optString("error", "unknown error")}"
        }
        return StoreSnapshot(entries, errors)
    }

    suspend fun refreshStore(): List<StoreEntry> = storeSnapshot().entries

    suspend fun installFromStore(url: String, sha256: String? = null): String {
        val args = mutableListOf("store", "install", url)
        if (!sha256.isNullOrBlank()) {
            args += "--sha256"
            args += sha256
        }
        return exec(*args.toTypedArray())
    }

    suspend fun updateAll(dryRun: Boolean = false): String {
        val args = mutableListOf("store", "update-all")
        if (dryRun) args += "--dry-run"
        return exec(*args.toTypedArray())
    }

    /** Filter an already fetched list — the Store screen must not re-fetch per keystroke. */
    fun search(query: String, entries: List<StoreEntry>): List<StoreEntry> {
        val q = query.trim()
        if (q.isEmpty()) return entries
        return entries.filter {
            it.id.contains(q, true) ||
                it.name.contains(q, true) ||
                it.description.contains(q, true)
        }
    }

    // ---------------------------------------------------------------- boot guard

    suspend fun bootStatus(): BootStatus {
        val o = JSONObject(execJson("boot", "status"))
        return BootStatus(
            bootCount = o.optInt("boot_count"),
            limit = o.optInt("limit", 3),
            lastGoodBoot = o.optLong("last_good_boot"),
            shouldQuarantine = o.optBoolean("should_quarantine"),
        )
    }

    suspend fun markBootGood() = exec("boot", "good").let { }

    suspend fun migrate(flavour: String, from: String): String =
        exec("migrate", flavour, "--from", from)

    // ---------------------------------------------------------------- activity

    suspend fun events(limit: Int = 50, kind: String? = null): List<Event> {
        val args = mutableListOf("events", "--limit", limit.toString())
        if (!kind.isNullOrBlank()) {
            args += "--kind"
            args += kind
        }
        val arr = JSONArray(execJson(*args.toTypedArray()))
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val extra = o.keys().asSequence()
                .filter { it !in setOf("at", "ts", "kind") }
                .map { k ->
                    val v = o.optString(k, "")
                    if (v.isBlank()) null else "$k=$v"
                }
                .filterNotNull()
                .joinToString("  ")
            Event(
                at = o.optString("at", ""),
                ts = o.optLong("ts"),
                kind = o.optString("kind", "?"),
                module = o.optString("module", "").takeIf { it.isNotBlank() },
                pkg = o.optString("package", "").takeIf { it.isNotBlank() },
                detail = extra,
            )
        }
    }
}

private fun JSONArray?.toStringList(): List<String> {
    if (this == null) return emptyList()
    return (0 until length()).map { optString(it, "") }.filter { it.isNotEmpty() }
}
