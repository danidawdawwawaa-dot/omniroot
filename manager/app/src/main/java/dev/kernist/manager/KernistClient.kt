package dev.kernist.manager

import dev.kernist.manager.core.LocalState
import dev.kernist.manager.core.ZenMux
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import dev.kernist.manager.core.Secure
import java.io.BufferedReader
import java.io.IOException

/**
 * Client for kernistd — the seam between the app and the privilege backend
 * (ADR-003). Everything the UI needs comes through here, and the JSON shapes
 * match what `kernistd` actually emits (verified by scripts/test.sh).
 *
 * To go native later, replace `exec()` with binder calls or the ioctls in
 * kernel/kernist.h. No other file changes.
 */
class KernistClient(
    private val binary: String = "/data/adb/kernist/kernistd",
    private val stateDir: String = "/data/adb/kernist",
    /**
     * The built-in engine, used when [binary] cannot run (stock device, or the
     * app installed before kernist itself). Null means "daemon only".
     */
    private val local: LocalState? = null,
) {
    // ---------------------------------------------------------------- models

    /**
     * A capability *layer*, contributed by one upstream.
     *
     * The app used to model the three upstreams as alternatives you pick
     * between. They are not: KernelSU governs authorisation, APatch loads kernel
     * payloads, Magisk (and our own engine) supplies the filesystem layer. A
     * device runs all three at once and the merged stack is strictly more
     * capable. `Provider` is who contributed a layer, not a choice.
     */
    enum class Layer(val id: String, val label: String, val blurb: String, val defaultProvider: Provider) {
        Grants(
            "grants", "Authorisation",
            "Per-app uid/gid/capabilities/SELinux, enforced at the syscall boundary",
            Provider.Ksu,
        ),
        Kernel(
            "kernel", "Kernel payloads",
            "Loadable kernel modules on a patched or LKM-capable kernel",
            Provider.Apatch,
        ),
        Mount(
            "mount", "Filesystem",
            "Systemless module mounts — overlayfs, or bind where the kernel lacks it",
            Provider.Kernist,
        );

        companion object {
            fun of(id: String): Layer? = entries.firstOrNull { it.id == id.trim() }

            /** Evaluation order: authorisation gates, then kernel, then mounts. */
            val order: List<Layer> = listOf(Grants, Kernel, Mount)
        }
    }

    /**
     * Layer -> the probe key `backend set` records, mirroring `BACKENDS` in
     * `userspace/kernistd/kernistd.py` and `backends.py` (ADR-008).
     *
     * The layer is the user-facing name; the probe key is the historical one the
     * daemon and the in-app engine still store in `layers.json`. Keeping the
     * mapping here means neither caller has to know the legacy vocabulary.
     */
    val LAYER_PROBE: Map<Layer, String> = mapOf(
        Layer.Grants to "app_profile",
        Layer.Kernel to "kernelpatch",
        Layer.Mount to "userspace",
    )

    enum class Provider(val id: String, val label: String) {
        Ksu("ksu", "KernelSU"),
        Apatch("apatch", "APatch"),
        Magisk("magisk", "Magisk"),
        Kernist("kernist", "kernist");

        companion object {
            fun of(id: String): Provider? = entries.firstOrNull { it.id == id.trim() }
        }
    }

    /** One active layer, as the daemon reports it. */
    data class ActiveLayer(
        val layer: Layer,
        val provider: Provider,
        /** False means the layer is planned/known but nothing is enforced. */
        val enforced: Boolean,
    )

    /**
     * One vendored upstream daemon, as the supervisor observes it (ADR-009).
     *
     * [installed] and [running] are deliberately separate: a daemon can be on
     * disk and not up (no root to start it), which enforces nothing. Collapsing
     * them would let the UI claim root it does not have.
     */
    data class Daemon(
        val layer: Layer,
        val provider: Provider,
        val binary: String,
        val installed: Boolean,
        val running: Boolean,
        val statePresent: Boolean,
    )

    /**
     * The composed stack.
     *
     * [mode] is the single string the daemon has always printed (`merged`,
     * `partial`, `single`, `none`) so old callers keep working; [layers] is the
     * detail that makes the merge visible.
     */
    data class Stack(
        val mode: String,
        val layers: List<ActiveLayer>,
        val missing: List<Layer>,
        val unlocked: List<String>,
        val summary: String = "",
    ) {
        val merged: Boolean get() = mode == "merged"
        val anyEnforced: Boolean get() = layers.any { it.enforced }
        fun has(l: Layer): Boolean = layers.any { it.layer == l }
        fun providerOf(l: Layer): Provider? = layers.firstOrNull { it.layer == l }?.provider

        companion object {
            val empty = Stack("none", emptyList(), Layer.order, emptyList())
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
        val mode: String,
        val modules: Int,
        val grants: Int,
        val repos: Int,
    )

    class DaemonError(message: String) : Exception(message)

    /**
     * Thrown when the daemon binary cannot be started at all — not installed, or
     * not executable by this uid. Distinct from [DaemonError] (the daemon ran and
     * refused) because the UI should say "kernist isn't installed on this device"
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
            return@withContext localOrMissing(args.toList(), e.message)
        } catch (e: SecurityException) {
            return@withContext localOrMissing(args.toList(), e.message)
        }
        val out = proc.inputStream.bufferedReader().use(BufferedReader::readText)
        val code = proc.waitFor()
        if (code != 0) {
            // A daemon that exists but cannot serve (wrong ABI, missing python3 on
            // an older build) is still "not installed" from the user's point of
            // view, so try the built-in engine before failing the screen.
            if (localAvailable() && looksUnusable(out)) {
                return@withContext localOrMissing(args.toList(), out.trim())
            }
            throw DaemonError("kernistd ${args.joinToString(" ")} failed ($code): ${out.trim()}")
        }
        out
    }

    /**
     * Run the command against the built-in engine, or report the daemon missing.
     *
     * This is the whole point of [LocalState]: every screen keeps working on a
     * stock device instead of showing a shell diagnostic.
     */
    private fun localOrMissing(args: List<String>, why: String?): String {
        val engine = local
        if (engine != null) {
            try {
                return engine.emit(args)
            } catch (e: UnsupportedOperationException) {
                throw DaemonMissing("built-in engine cannot '$args': ${e.message}")
            } catch (e: IllegalArgumentException) {
                throw DaemonError("built-in engine rejected '$args': ${e.message}")
            } catch (e: Exception) {
                throw DaemonError("built-in engine failed on '$args': ${e.message}")
            }
        }
        throw DaemonMissing(
            "kernistd is not installed at $binary — install kernist first " +
                "(${why ?: "binary not found"})",
        )
    }

    private fun localAvailable(): Boolean = local != null

    /**
     * Does this daemon output mean "cannot work here", as opposed to a real
     * command error? Only the former should silently fall back to the in-app
     * engine — a genuine refusal must still surface.
     */
    private fun looksUnusable(out: String): Boolean {
        val t = out.lowercase()
        return t.contains("no module named") ||
            t.contains("python3") && t.contains("not found") ||
            t.contains("exec format error") ||
            t.contains("permission denied") ||
            t.contains("cannot execute") ||
            t.contains("bad cpu type")
    }

    private suspend fun execJson(vararg args: String): String = exec(*args).trim()

    // ---------------------------------------------------------------- status

    suspend fun health(): Health {
        val o = JSONObject(execJson("health"))
        return Health(
            mode = o.optString("backend", "none"),
            modules = o.optInt("modules"),
            grants = o.optInt("grants"),
            repos = o.optInt("repos"),
        )
    }

    /** The composition mode only (`merged` / `partial` / `single` / `none`). */
    suspend fun backendMode(): String = exec("backend", "get").trim()

    /**
     * The full merged stack: every active layer and who provides it.
     *
     * Falls back to an empty stack if the daemon predates `backends` rather than
     * throwing, because an older install should still render a usable screen.
     */
    suspend fun stack(): Stack {
        val raw = try {
            execJson("backends")
        } catch (e: DaemonMissing) {
            throw e // both engines failed: the UI must show "not installed"
        } catch (e: Exception) {
            // An older daemon without `backends` should still render a usable
            // screen, so degrade to the mode string it does have.
            return Stack.empty.copy(mode = runCatching { backendMode() }.getOrDefault("none"))
        }
        val o = runCatching { JSONObject(raw) }.getOrNull()
            ?: return Stack.empty.copy(mode = runCatching { backendMode() }.getOrDefault("none"))
        val map = o.optJSONObject("layers") ?: JSONObject()
        val layers = mutableListOf<ActiveLayer>()
        for (l in Layer.order) {
            val e = map.optJSONObject(l.id) ?: continue
            val prov = Provider.of(e.optString("provider")) ?: l.defaultProvider
            layers += ActiveLayer(l, prov, e.optBoolean("enforced", false))
        }
        val missing = (o.optJSONArray("missing")?.toStringList() ?: emptyList())
            .mapNotNull { Layer.of(it) }
        val unlocked = o.optJSONArray("unlocked")?.toStringList() ?: emptyList()
        return Stack(
            mode = o.optString("mode", "none"),
            layers = layers,
            missing = missing,
            unlocked = unlocked,
            summary = o.optString("summary", ""),
        )
    }

    /**
     * Record that a layer's provider is present; `null` re-probes everything.
     *
     * The screen speaks in layer ids (`grants`/`kernel`/`mount`), but
     * `backend set` records *probe* keys (`app_profile`/`kernelpatch`/
     * `userspace`) -- the same names `backends.py` composes from. Passing the
     * layer id straight through made every "add" fail with "unknown layer".
     */
    suspend fun addLayer(id: String?) {
        val probe = id?.let { l ->
            Layer.of(l)?.let { LAYER_PROBE[it] }
                ?: throw IllegalArgumentException("unknown layer '$l'")
        }
        exec("backend", "set", probe ?: "merged")
    }

    /** True when this client is serving from the in-app engine, not the daemon. */
    fun isBuiltin(): Boolean = local != null

    /**
     * The three vendored upstream daemons, as observed.
     *
     * Returns an empty list rather than throwing when the command is missing
     * (older daemon), so the Status screen keeps rendering.
     */
    suspend fun daemons(): List<Daemon> {
        val raw = runCatching { execJson("daemons") }.getOrNull() ?: return emptyList()
        val o = runCatching { JSONObject(raw) }.getOrNull() ?: return emptyList()
        val out = mutableListOf<Daemon>()
        for (l in Layer.order) {
            val e = o.optJSONObject(l.id) ?: continue
            out += Daemon(
                layer = l,
                provider = Provider.of(e.optString("provider")) ?: l.defaultProvider,
                binary = e.optString("binary", ""),
                installed = e.optBoolean("installed", false),
                running = e.optBoolean("running", false),
                statePresent = e.optBoolean("state_present", false),
            )
        }
        return out
    }

    /** Bring the merged stack up. `null` = all three, kernel layer first. */
    suspend fun startStack(layer: String? = null) {
        exec("start", layer ?: "all")
    }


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

    // ------------------------------------------------------------- superkey

    data class SuperkeyInfo(
        val algorithm: String,
        val bytes: Int,
        val persisted: Boolean,
        val keyId: String,
        val location: String,
        val rotates: String,
    )

    suspend fun superkeyInfo(): SuperkeyInfo {
        val o = JSONObject(execJson("superkey", "info")).optJSONObject("info") ?: JSONObject()
        return SuperkeyInfo(
            algorithm = o.optString("algorithm", "hmac-sha256"),
            bytes = o.optInt("bytes"),
            persisted = o.optBoolean("persisted"),
            keyId = o.optString("key_id", ""),
            location = o.optString("location", "?"),
            rotates = o.optString("rotates", "?"),
        )
    }

    /** Sign a request body. Returns the signature (never the key). */
    suspend fun superkeySign(body: String): String =
        JSONObject(execJson("superkey", "sign", "--body", body)).optString("signature")

    /** Would this signature authorise this body right now? */
    suspend fun superkeyVerify(body: String, signature: String): Boolean =
        JSONObject(execJson("superkey", "verify", "--body", body, "--signature", signature))
            .optBoolean("valid")

    suspend fun superkeyRotate(): SuperkeyInfo {
        JSONObject(execJson("superkey", "rotate")) // rotates as a side effect
        return superkeyInfo()
    }

    // ---------------------------------------------------------------- hiding

    data class HidePlan(
        val profile: String,
        val denied: List<String>,
        val vectors: List<String>,
        val uncovered: List<String>,
        val complete: Boolean,
        val enforcing: Boolean,
    ) {
        companion object {
            fun of(o: JSONObject) = HidePlan(
                profile = o.optString("profile", "none"),
                denied = o.optJSONArray("denied").toStringList(),
                vectors = o.optJSONArray("vectors").toStringList(),
                uncovered = o.optJSONArray("uncovered").toStringList(),
                complete = o.optBoolean("complete"),
                enforcing = o.optBoolean("enforcing"),
            )
        }
    }

    suspend fun hideStatus(): HidePlan =
        HidePlan.of(JSONObject(execJson("hide", "status")).optJSONObject("plan") ?: JSONObject())

    /** Every vector and whether the active profile covers it. */
    suspend fun hideVectors(): List<Pair<String, Boolean>> {
        val plan = hideStatus()
        return Secure.HIDE_VECTORS.keys.map { it to (it in plan.vectors) }
    }

    suspend fun setHideProfile(profile: String): HidePlan =
        HidePlan.of(JSONObject(execJson("hide", "profile", profile)).optJSONObject("plan") ?: JSONObject())

    suspend fun deny(pkg: String, denied: Boolean): HidePlan =
        HidePlan.of(
            JSONObject(execJson("hide", if (denied) "deny" else "allow", pkg))
                .optJSONObject("plan") ?: JSONObject(),
        )

    suspend fun deniedPackages(): List<String> =
        execJson("hide", "list").let { JSONObject("{\"p\":$it}").optJSONArray("p").toStringList() }

    // -------------------------------------------------------------------- ai

    data class AiConfig(
        val endpoint: String,
        val model: String,
        val key: String,
        val keyMasked: String,
        val customKey: Boolean,
    ) {
        companion object {
            fun of(o: JSONObject) = AiConfig(
                endpoint = o.optString("endpoint", ZenMux.DEFAULT_ENDPOINT),
                model = o.optString("model", ZenMux.DEFAULT_MODEL),
                key = o.optString("key", ZenMux.builtInKey()),
                keyMasked = o.optString("key_masked", ""),
                customKey = o.optBoolean("custom_key"),
            )
        }
    }

    /** The assistant config. App-side only — the daemon is not involved. */
    fun aiConfig(): AiConfig {
        val o = local?.aiConfigJson() ?: JSONObject()
            .put("endpoint", ZenMux.DEFAULT_ENDPOINT)
            .put("model", ZenMux.DEFAULT_MODEL)
            .put("key", ZenMux.builtInKey())
            .put("key_masked", "")
            .put("custom_key", false)
        return AiConfig.of(o)
    }

    fun setAiConfig(endpoint: String?, model: String?, key: String?): AiConfig {
        val o = local?.setAiConfig(endpoint, model, key) ?: JSONObject()
            .put("endpoint", endpoint ?: ZenMux.DEFAULT_ENDPOINT)
            .put("model", model ?: ZenMux.DEFAULT_MODEL)
            .put("key", key ?: ZenMux.builtInKey())
            .put("key_masked", "")
            .put("custom_key", !key.isNullOrBlank())
        return AiConfig.of(o)
    }

    /** One assistant turn. [history] is the conversation so far (oldest first). */
    suspend fun aiChat(history: List<ZenMux.ChatMessage>, cfg: AiConfig): String =
        ZenMux.chat(history, cfg.endpoint, cfg.key, cfg.model)

    // ---------------------------------------------------------------- integrity

    data class IntegrityPlan(
        val levels: Map<String, List<String>>,
        val bootloader: Map<String, String>,
        val hideProfile: HidePlan,
        val applied: Boolean,
        val note: String,
    ) {
        companion object {
            fun of(o: JSONObject): IntegrityPlan {
                val lv = o.optJSONObject("levels") ?: JSONObject()
                val levels = lv.keys().asSequence().associateWith { k ->
                    lv.optJSONArray(k)?.toStringList() ?: emptyList()
                }
                val bl = o.optJSONObject("bootloader") ?: JSONObject()
                val bootloader = bl.keys().asSequence().associateWith { bl.optString(it) }
                val hp = o.optJSONObject("hide_profile")
                return IntegrityPlan(
                    levels = levels,
                    bootloader = bootloader,
                    hideProfile = HidePlan.of(hp ?: JSONObject()),
                    applied = o.optBoolean("applied"),
                    note = o.optString("note"),
                )
            }
        }
    }

    /** What each Play Integrity level needs, plus the bootloader props. */
    suspend fun integrityStatus(): IntegrityPlan =
        IntegrityPlan.of(JSONObject(execJson("integrity")))

    // ------------------------------------------------------------------ gaming

    data class GamingPlan(
        val profile: String,
        val settings: Map<String, String>,
        val tweaks: Map<String, String>,
        val applied: Boolean,
        val note: String,
    ) {
        companion object {
            fun of(o: JSONObject): GamingPlan {
                val s = o.optJSONObject("settings") ?: JSONObject()
                val t = o.optJSONObject("tweaks") ?: JSONObject()
                return GamingPlan(
                    profile = o.optString("profile", Secure.DEFAULT_GAMING_PROFILE),
                    settings = s.keys().asSequence().associateWith { s.optString(it) },
                    tweaks = t.keys().asSequence().associateWith { t.optString(it) },
                    applied = o.optBoolean("applied"),
                    note = o.optString("note"),
                )
            }
        }
    }

    /** The current gaming profile plan (recorded locally, applied needs root). */
    suspend fun gamingStatus(): GamingPlan =
        GamingPlan.of(JSONObject(execJson("gaming", "status")))

    suspend fun setGamingProfile(name: String): GamingPlan =
        GamingPlan.of(JSONObject(execJson("gaming", "set", name)))

    // ------------------------------------------------------------------- clock

    data class ClockPlan(
        val governor: String,
        val minMhz: Int,
        val maxMhz: Int,
        val presets: Map<String, String>,
        val governors: List<String>,
        val applied: Boolean,
        val note: String,
    ) {
        companion object {
            fun of(o: JSONObject): ClockPlan {
                val pr = o.optJSONObject("presets") ?: JSONObject()
                return ClockPlan(
                    governor = o.optString("governor", "schedutil"),
                    minMhz = o.optInt("min_mhz", 600),
                    maxMhz = o.optInt("max_mhz", 3200),
                    presets = pr.keys().asSequence().associateWith { pr.optString(it) },
                    governors = o.optJSONArray("governors")?.toStringList() ?: emptyList(),
                    applied = o.optBoolean("applied"),
                    note = o.optString("note"),
                )
            }
        }
    }

    /** The current CPU clock plan. */
    suspend fun clockStatus(): ClockPlan =
        ClockPlan.of(JSONObject(execJson("clock", "status")))

    suspend fun setClock(governor: String, minMhz: Int, maxMhz: Int): ClockPlan =
        ClockPlan.of(JSONObject(execJson("clock", "set", governor, minMhz.toString(), maxMhz.toString())))

    // ------------------------------------------------------------------ tweaks

    data class Tweak(
        val key: String,
        val value: String,
        val recommended: String,
        val description: String,
    ) {
        val atRecommended get() = value == recommended
    }

    data class TweakPlan(
        val tweaks: List<Tweak>,
        val canWrite: Boolean,
    ) {
        companion object {
            fun of(o: JSONObject): TweakPlan {
                val t = o.optJSONObject("tweaks") ?: JSONObject()
                val rows = t.keys().asSequence().map { k ->
                    val r = t.getJSONObject(k)
                    Tweak(
                        key = k,
                        value = r.optString("value"),
                        recommended = r.optString("recommended"),
                        description = r.optString("description"),
                    )
                }.toList()
                return TweakPlan(rows, o.optBoolean("can_write", true))
            }
        }
    }

    /** Live sysctl values against the recommended set for this machine. */
    suspend fun tweaksStatus(): TweakPlan =
        TweakPlan.of(JSONObject(execJson("tweaks")))

    /** Write one sysctl knob (needs root). */
    suspend fun setTweak(key: String, value: String): TweakPlan =
        TweakPlan.of(JSONObject(execJson("tweaks", "set", key, value)))

    // ---------------------------------------------------------------- game mode

    data class GameModeSetting(
        val key: String,
        val current: String,
        val gameMode: String,
        val changed: Boolean,
    )

    data class GameModePlan(
        val settings: Map<String, GameModeSetting>,
        val applied: Boolean,
        val note: String,
    ) {
        companion object {
            fun of(o: JSONObject): GameModePlan {
                val s = o.optJSONObject("settings") ?: JSONObject()
                val rows = s.keys().asSequence().associateWith { k ->
                    val r = s.getJSONObject(k)
                    GameModeSetting(
                        key = k,
                        current = r.optString("current"),
                        gameMode = r.optString("game_mode"),
                        changed = r.optBoolean("changed"),
                    )
                }
                return GameModePlan(
                    settings = rows,
                    applied = o.optBoolean("applied"),
                    note = o.optString("note"),
                )
            }
        }
    }

    /** One-tap game mode: what will change when applied. */
    suspend fun gameModeStatus(): GameModePlan =
        GameModePlan.of(JSONObject(execJson("game-mode")))

    /** Apply all game mode settings at once (needs root). */
    suspend fun applyGameMode(): GameModePlan =
        GameModePlan.of(JSONObject(execJson("game-mode", "apply")))

    // ---------------------------------------------------------------- identity

    data class IdentityVector(
        val vector: String,
        val exposed: Boolean,
        val detail: String,
    )

    data class IdentityAudit(
        val vectors: List<IdentityVector>,
        val exposed: List<String>,
        val unmeasured: List<String>,
        val clean: Boolean,
        val measured: Int,
        val total: Int,
        val verdict: String,
    ) {
        companion object {
            fun of(o: JSONObject): IdentityAudit {
                val vs = o.optJSONArray("vectors")
                val rows = (0 until (vs?.length() ?: 0)).map { i ->
                    val r = vs!!.getJSONObject(i)
                    IdentityVector(
                        vector = r.optString("vector"),
                        exposed = r.optBoolean("exposed"),
                        detail = r.optString("detail"),
                    )
                }
                return IdentityAudit(
                    vectors = rows,
                    exposed = o.optJSONArray("exposed").toStringList(),
                    unmeasured = o.optJSONArray("unmeasured").toStringList(),
                    clean = o.optBoolean("clean"),
                    measured = o.optInt("measured"),
                    total = o.optInt("total", Secure.IDENTITY_VECTORS.size),
                    verdict = o.optString("verdict"),
                )
            }
        }
    }

    data class IdentityPlan(
        val identity: String,
        val label: String,
        val vectors: List<String>,
        val uncovered: List<String>,
        val complete: Boolean,
        val enforced: Boolean,
        val why: String,
    ) {
        companion object {
            fun of(o: JSONObject) = IdentityPlan(
                identity = o.optString("identity", Secure.DEFAULT_IDENTITY),
                label = o.optString("label", "?"),
                vectors = o.optJSONArray("vectors").toStringList(),
                uncovered = o.optJSONArray("uncovered").toStringList(),
                complete = o.optBoolean("complete"),
                enforced = o.optBoolean("enforced"),
                why = o.optString("why"),
            )
        }
    }

    /** The active persona plus a live audit of the device. */
    suspend fun identityStatus(): Pair<IdentityPlan, IdentityAudit> {
        val o = JSONObject(execJson("identity", "status"))
        return IdentityPlan.of(o.optJSONObject("plan") ?: JSONObject()) to
            IdentityAudit.of(o.optJSONObject("audit") ?: JSONObject())
    }

    /** Audit only, without the persona in the way. */
    suspend fun identityAudit(): IdentityAudit =
        IdentityAudit.of(JSONObject(execJson("identity", "audit")))

    suspend fun setIdentity(name: String): IdentityPlan =
        IdentityPlan.of(
            JSONObject(execJson("identity", "set", name)).optJSONObject("plan") ?: JSONObject(),
        )

    // ------------------------------------------------------------ root radar

    /** One root path as the daemon ranks it. `available` is tri-state. */
    data class RootPath(
        val method: String,
        val label: String,
        val kind: String,
        val available: Boolean?,
        val needsUnlock: Boolean,
        val risk: String,
        val reason: String,
        val cve: String,
        val source: String,
        val kernel: List<String>,
    ) {
        companion object {
            fun of(o: JSONObject) = RootPath(
                method = o.optString("method"),
                label = o.optString("label", o.optString("method")),
                kind = o.optString("kind", "temporary"),
                available = if (o.isNull("available")) null else o.optBoolean("available"),
                needsUnlock = o.optBoolean("needs_unlock"),
                risk = o.optString("risk", "medium"),
                reason = o.optString("reason"),
                cve = o.optString("cve"),
                source = o.optString("source"),
                kernel = o.optJSONArray("kernel").toStringList(),
            )
        }
    }

    data class RootGap(
        val check: String,
        val fix: String,
        val detail: String,
        val points: Int,
        val max: Int,
    )

    data class RootScore(
        val score: Int,
        val grade: String,
        val gaps: List<RootGap>,
    ) {
        companion object {
            fun of(o: JSONObject): RootScore {
                val g = o.optJSONArray("gaps")
                val gaps = (0 until (g?.length() ?: 0)).map { i ->
                    val r = g!!.getJSONObject(i)
                    RootGap(
                        check = r.optString("check"),
                        fix = r.optString("fix"),
                        detail = r.optString("detail"),
                        points = r.optInt("points"),
                        max = r.optInt("max"),
                    )
                }
                return RootScore(
                    score = o.optInt("score"),
                    grade = o.optString("grade", "?"),
                    gaps = gaps,
                )
            }
        }
    }

    data class RootRadar(
        val kernel: String,
        val patch: String,
        val soc: String,
        val unlocked: Boolean?,
        val best: String?,
        val plan: List<RootPath>,
        val score: RootScore,
    ) {
        companion object {
            fun of(o: JSONObject): RootRadar {
                val dev = o.optJSONObject("device") ?: JSONObject()
                val plan = o.optJSONArray("plan")
                return RootRadar(
                    kernel = dev.optString("kernel"),
                    patch = dev.optString("patch"),
                    soc = dev.optString("soc"),
                    unlocked = if (dev.isNull("unlocked")) null else dev.optBoolean("unlocked"),
                    best = if (o.isNull("best")) null else o.optString("best"),
                    plan = (0 until (plan?.length() ?: 0)).map { RootPath.of(plan!!.getJSONObject(it)) },
                    score = RootScore.of(o.optJSONObject("score") ?: JSONObject()),
                )
            }
        }
    }

    /** Device facts, every root path ranked, and the proof-of-root score. */
    suspend fun rootRadar(): RootRadar = RootRadar.of(JSONObject(execJson("loader")))

    // ------------------------------------------------------------- ecosystem

    data class Ecosystem(
        val dir: String,
        val required: List<String>,
        val optional: List<String>,
        val compat: Map<String, String>,
        val note: String,
    )

    /**
     * Run the daemon's end-to-end self-test and return its raw report.
     *
     * The daemon prints one line per check plus a final `selftest: PASS|FAIL`,
     * so the caller shows the text as-is: parsing it into a boolean would throw
     * away which check failed, which is the only useful part.
     */
    suspend fun selftest(): String = exec("selftest")

    suspend fun ecosystem(): Ecosystem {
        val o = JSONObject(execJson("ecosystem"))
        val compat = o.optJSONObject("compat") ?: JSONObject()
        return Ecosystem(
            dir = o.optString("dir", "/data/adb/modules"),
            required = o.optJSONArray("required").toStringList(),
            optional = o.optJSONArray("optional").toStringList(),
            compat = compat.keys().asSequence().associateWith { compat.optString(it) },
            note = o.optString("note", ""),
        )
    }

    // ---------------------------------------------------------- root / toolkit

    data class RootStatus(
        val preset: String,
        val presets: List<String>,
        val selinux: String,
        val caps: List<String>,
        val compat: Map<String, String>,
        val kernelFlags: Map<String, String>,
        val kernelEnabled: List<String>,
        val kernelEnforced: Boolean,
        val note: String,
    ) {
        companion object {
            fun of(o: JSONObject): RootStatus {
                val plan = o.optJSONObject("plan") ?: JSONObject()
                val compat = o.optJSONObject("compat")?.optJSONObject("backends") ?: JSONObject()
                val kernel = o.optJSONObject("kernel") ?: JSONObject()
                val flags = kernel.optJSONObject("flags") ?: JSONObject()
                return RootStatus(
                    preset = o.optString("preset"),
                    presets = o.optJSONArray("presets").toStringList(),
                    selinux = plan.optString("selinux"),
                    caps = plan.optJSONArray("caps").toStringList(),
                    compat = compat.keys().asSequence().associateWith { compat.optString(it) },
                    kernelFlags = flags.keys().asSequence().associateWith {
                        flags.optJSONObject(it)?.optString("description").orEmpty()
                    },
                    kernelEnabled = kernel.optJSONArray("enabled").toStringList(),
                    kernelEnforced = kernel.optBoolean("enforced"),
                    note = kernel.optString("note"),
                )
            }
        }
    }

    suspend fun rootStatus(): RootStatus = RootStatus.of(JSONObject(execJson("root")))

    suspend fun setRootPreset(name: String): RootStatus {
        execJson("root", "set", name)
        return rootStatus()
    }

    suspend fun setKernelFlags(flags: List<String>): RootStatus {
        execJson("root", "kernel", *flags.toTypedArray())
        return rootStatus()
    }

    /** The ecosystem tooling map: each tool and what it covers. */
    suspend fun toolkit(): Map<String, String> {
        val o = JSONObject(execJson("toolkit")).optJSONObject("tools") ?: JSONObject()
        return o.keys().asSequence().associateWith { o.optString(it) }
    }

    // ----------------------------------------------------- rom / kernel maker

    data class RomPlan(
        val base: String,
        val baseDescription: String,
        val device: Map<String, String>,
        val components: Map<String, String>,
        val partitions: List<String>,
        val applied: Boolean,
        val note: String,
        val project: String,
    ) {
        companion object {
            fun of(o: JSONObject): RomPlan {
                val dev = o.optJSONObject("device") ?: JSONObject()
                val comps = o.optJSONObject("components") ?: JSONObject()
                return RomPlan(
                    base = o.optString("base"),
                    baseDescription = o.optString("base_description"),
                    device = dev.keys().asSequence().associateWith { dev.optString(it) },
                    components = comps.keys().asSequence().associateWith {
                        comps.optJSONObject(it)?.optString("value").orEmpty()
                    },
                    partitions = o.optJSONArray("partitions").toStringList(),
                    applied = o.optBoolean("applied"),
                    note = o.optString("note"),
                    project = o.optJSONObject("project")?.optString("dir").orEmpty(),
                )
            }
        }
    }

    data class KernelBuildPlan(
        val source: String,
        val sourceDescription: String,
        val release: String,
        val arch: String,
        val defconfig: String,
        val flags: Map<String, String>,
        val jobs: Int,
        val targets: List<String>,
        val applied: Boolean,
        val note: String,
        val project: String,
    ) {
        companion object {
            fun of(o: JSONObject): KernelBuildPlan {
                val fl = o.optJSONObject("flags") ?: JSONObject()
                return KernelBuildPlan(
                    source = o.optString("source"),
                    sourceDescription = o.optString("source_description"),
                    release = o.optString("release"),
                    arch = o.optString("arch"),
                    defconfig = o.optString("defconfig"),
                    flags = fl.keys().asSequence().associateWith { fl.optString(it) },
                    jobs = o.optInt("jobs"),
                    targets = o.optJSONArray("targets").toStringList(),
                    applied = o.optBoolean("applied"),
                    note = o.optString("note"),
                    project = o.optJSONObject("project")?.optString("dir").orEmpty(),
                )
            }
        }
    }

    suspend fun romPlan(base: String, advanced: Map<String, String> = emptyMap()): RomPlan =
        RomPlan.of(JSONObject(execJson("rom", "plan", base, *setArgs(advanced))))

    suspend fun romBuild(base: String, advanced: Map<String, String> = emptyMap()): RomPlan =
        RomPlan.of(JSONObject(execJson("rom", "build", base, *setArgs(advanced))))

    suspend fun kernelBuildPlan(source: String, advanced: Map<String, String> = emptyMap()): KernelBuildPlan =
        KernelBuildPlan.of(JSONObject(execJson("kernel-build", "plan", source, *setArgs(advanced))))

    suspend fun kernelBuild(source: String, advanced: Map<String, String> = emptyMap()): KernelBuildPlan =
        KernelBuildPlan.of(JSONObject(execJson("kernel-build", "build", source, *setArgs(advanced))))

    /** `--set KEY=VALUE` pairs for the builder commands. */
    private fun setArgs(advanced: Map<String, String>): Array<String> =
        advanced.flatMap { (k, v) -> listOf("--set", "$k=$v") }.toTypedArray()

    // ------------------------------------------------------------ boot image

    data class BootImageInfo(
        val path: String,
        val ok: Boolean,
        val reason: String?,
        val headerVersion: Int,
        val pageSize: Int,
        val kernelKind: String,
        val ramdiskKind: String,
        val repackable: Boolean,
        val size: Long,
        val checksumOk: Boolean,
    )

    suspend fun bootImageInspect(path: String): BootImageInfo {
        val o = JSONObject(execJson("boot-image", "inspect", path))
        val d = o.optJSONObject("describe") ?: JSONObject()
        return BootImageInfo(
            path = o.optString("path", path),
            ok = o.optBoolean("ok"),
            reason = o.optString("reason", "").takeIf { it.isNotBlank() },
            headerVersion = d.optInt("header_version"),
            pageSize = d.optInt("page_size"),
            kernelKind = d.optString("kernel", "?"),
            ramdiskKind = d.optString("ramdisk", "?"),
            repackable = d.optBoolean("repackable"),
            size = d.optLong("size"),
            checksumOk = o.optBoolean("checksum_ok"),
        )
    }

    data class BootPatchPlan(
        val ok: Boolean,
        val refuse: String?,
        val add: List<String>,
        val replace: List<String>,
        val backend: String,
    )

    suspend fun bootImagePlan(path: String): BootPatchPlan {
        val o = JSONObject(execJson("boot-image", "plan", path))
        val refuse = o.opt("refuse")
        return BootPatchPlan(
            ok = o.optBoolean("ok"),
            refuse = if (refuse == null || refuse == JSONObject.NULL) null else refuse.toString(),
            add = o.optJSONArray("add").toStringList(),
            replace = o.optJSONArray("replace").toStringList(),
            backend = o.optString("backend", "?"),
        )
    }

    data class BootPatchResult(
        val ok: Boolean,
        val out: String,
        val outSize: Long,
        val sha256: String,
        val hookEntries: List<String>,
        val verified: Boolean,
    )

    suspend fun bootImagePatch(path: String): BootPatchResult {
        val o = JSONObject(execJson("boot-image", "patch", path))
        return BootPatchResult(
            ok = o.optBoolean("ok"),
            out = o.optString("out"),
            outSize = o.optLong("out_size"),
            sha256 = o.optString("sha256"),
            hookEntries = o.optJSONArray("hook_entries").toStringList(),
            verified = o.optBoolean("verified"),
        )
    }

    data class BootVerify(
        val ok: Boolean,
        val hookEntries: List<String>,
        val checksumOk: Boolean,
        val sha256: String,
        val reason: String?,
    )

    suspend fun bootImageVerify(path: String): BootVerify {
        val o = JSONObject(execJson("boot-image", "verify", path))
        return BootVerify(
            ok = o.optBoolean("ok"),
            hookEntries = o.optJSONArray("hook_entries").toStringList(),
            checksumOk = o.optBoolean("checksum_ok"),
            sha256 = o.optString("sha256"),
            reason = o.optString("reason", "").takeIf { it.isNotBlank() },
        )
    }

    data class StagedImage(val name: String, val path: String, val size: Long, val staged: Long)

    suspend fun stagedImages(): List<StagedImage> {
        val arr = JSONArray(execJson("boot-image", "list"))
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            StagedImage(
                name = o.optString("name"),
                path = o.optString("path"),
                size = o.optLong("size"),
                staged = o.optLong("staged"),
            )
        }
    }

    /** Copy a picked boot image into app storage so the engine can read it. */
    fun stageImage(source: java.io.InputStream, name: String): java.io.File {
        // Stage where the *engine that will read it* lives. Writing under the
        // daemon's /data/adb/kernist fails without root and the import silently
        // does nothing, which is worse than telling the user.
        val dir = local?.rootDir() ?: java.io.File(stateDir)
        val out = java.io.File(dir, "boot-images/$name")
        out.parentFile?.mkdirs()
        source.use { input -> out.outputStream().use { input.copyTo(it) } }
        if (!out.isFile || out.length() == 0L) {
            throw java.io.IOException("could not write ${out.absolutePath}")
        }
        return out
    }

    /**
     * Paths shown to the user. On a stock device this is the app-private engine
     * dir; with the daemon present it is the daemon's state dir.
     */
    fun stagingDirLabel(): String =
        (local?.rootDir() ?: java.io.File(stateDir)).absolutePath + "/boot-images"

    /**
     * Stage a module zip where `module install` can read it. Same rule as
     * stageImage: the picker's content:// URI dies with its grant, and the
     * engine needs a real path, so copy into the app's own storage first.
     */
    fun stageModule(source: java.io.InputStream, name: String): java.io.File {
        val dir = local?.rootDir() ?: java.io.File(stateDir)
        val out = java.io.File(dir, "module-zips/$name")
        out.parentFile?.mkdirs()
        source.use { input -> out.outputStream().use { input.copyTo(it) } }
        if (!out.isFile || out.length() == 0L) {
            throw java.io.IOException(
                "staged nothing at ${out.absolutePath} -- the write did not happen",
            )
        }
        return out
    }

    fun moduleZipDirLabel(): String =
        (local?.rootDir() ?: java.io.File(stateDir)).absolutePath + "/module-zips"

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

/**
 * `JSONArray` -> `List<String>`, skipping blanks.
 *
 * `internal`, not `private`: [LocalState] parses the same daemon shapes and must
 * use the same reading of them. Two copies of this would be two different
 * opinions about what an empty array means.
 */
internal fun JSONArray?.toStringList(): List<String> {
    if (this == null) return emptyList()
    return (0 until length()).map { optString(it, "") }.filter { it.isNotEmpty() }
}
