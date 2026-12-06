package dev.omniroot.manager

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File

/**
 * Client for omnirootd.
 *
 * This is the seam between the app and the privilege backend (ADR-003). It
 * currently drives the reference daemon over its CLI/JSON contract, which is
 * exactly the contract the real binary must expose. Swapping to binder or the
 * ioctls in kernel/omniroot.h changes only this file.
 */
class OmnirootClient(
    private val binary: String = "/data/adb/omniroot/omnirootd",
) {
    sealed class Backend(val id: String) {
        object AppProfile : Backend("app_profile")   // KernelSU model
        object KernelPatch : Backend("kernelpatch")  // APatch model
        object Userspace : Backend("userspace")      // Magisk model

        companion object {
            fun of(id: String): Backend = when (id) {
                "app_profile" -> AppProfile
                "kernelpatch" -> KernelPatch
                else -> Userspace
            }
        }
    }

    data class Capabilities(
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
        val mountPoints: List<String>,
    )

    data class Grant(
        val pkg: String,
        val uid: Int,
        val selinux: String,
        val caps: List<String>,
    )

    /** Run one daemon command and return its JSON payload. */
    private suspend fun exec(vararg args: String): String = withContext(Dispatchers.IO) {
        val proc = ProcessBuilder(listOf(binary) + args.toList())
            .redirectErrorStream(true)
            .start()
        val out = proc.inputStream.bufferedReader().use(BufferedReader::readText)
        val code = proc.waitFor()
        if (code != 0) error("omnirootd ${args.joinToString(" ")} failed ($code): $out")
        out
    }

    suspend fun backend(): Backend =
        Backend.of(exec("backend", "get").trim())

    suspend fun capabilities(): Capabilities {
        val o = JSONObject(exec("caps"))
        return Capabilities(
            grant = o.optBoolean("grant"),
            profile = o.optBoolean("profile"),
            hide = o.optBoolean("hide"),
            kpm = o.optBoolean("kpm"),
            ephemeralKey = o.optBoolean("ephemeral_key"),
            zygoteHook = o.optBoolean("zygote_hook"),
        )
    }

    suspend fun modules(): List<Module> {
        val arr = JSONArray(exec("module", "list"))
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val contract = o.optJSONObject("contract") ?: JSONObject()
            val mps = contract.optJSONArray("mount_points") ?: JSONArray()
            Module(
                id = o.getString("id"),
                name = o.optString("name", o.getString("id")),
                version = o.optString("version", "?"),
                enabled = o.optBoolean("enabled", true),
                mountPoints = (0 until mps.length()).map { mps.getString(it) },
            )
        }
    }

    suspend fun setModuleEnabled(id: String, enabled: Boolean) {
        exec("module", if (enabled) "enable" else "disable", id)
    }

    suspend fun removeModule(id: String) = exec("module", "remove", id).let { }

    suspend fun installModule(path: String) = exec("module", "install", path).let { }

    suspend fun grants(): List<Grant> {
        val arr = JSONArray(exec("grants"))
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val prof = o.optJSONObject("profile") ?: JSONObject()
            val caps = prof.optJSONArray("caps") ?: JSONArray()
            Grant(
                pkg = o.getString("package"),
                uid = o.getInt("uid"),
                selinux = prof.optString("selinux", ""),
                caps = (0 until caps.length()).map { caps.getString(it) },
            )
        }
    }

    suspend fun grant(pkg: String, uid: Int, selinux: String, caps: List<String>) {
        // ADR-004: authorisation is by package + signer, not a typed key.
        val profile = JSONObject()
            .put("selinux", selinux)
            .put("caps", JSONArray(caps))
        exec("grant", "--pkg", pkg, "--uid", uid.toString(),
             "--profile", profile.toString())
    }

    suspend fun revoke(pkg: String) = exec("revoke", "--pkg", pkg).let { }

    suspend fun mountPlan(): String = exec("mount-plan")

    suspend fun migrate(flavour: String, from: String): String =
        exec("migrate", flavour, "--from", from)

    suspend fun stateExists(): Boolean =
        withContext(Dispatchers.IO) { File("/data/adb/omniroot/grants.db").exists() }

    suspend fun init(): String = exec("init")
}
