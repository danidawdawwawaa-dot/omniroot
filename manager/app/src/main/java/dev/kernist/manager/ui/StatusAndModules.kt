package dev.kernist.manager.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.kernist.manager.KernistClient
import dev.kernist.manager.KernistClient.Caps
import dev.kernist.manager.KernistClient.Module
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Snackbar-ish message surface shared by the screens. */
data class UiMessage(val text: String, val error: Boolean = false)

@Composable
fun StatusScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var stack by remember { mutableStateOf(KernistClient.Stack.empty) }
    var caps by remember { mutableStateOf<Caps?>(null) }
    var health by remember { mutableStateOf<KernistClient.Health?>(null) }
    var daemons by remember { mutableStateOf<List<KernistClient.Daemon>>(emptyList()) }
    var plan by remember { mutableStateOf("") }
    var boot by remember { mutableStateOf<KernistClient.BootStatus?>(null) }
    var loading by remember { mutableStateOf(true) }
    var missing by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        loading = true
        missing = null
        runCatching {
            health = client.health()
            stack = client.stack()
            caps = client.caps()
            daemons = client.daemons()
            plan = client.mountPlan()
            boot = client.bootStatus()
        }.onFailure {
            // DaemonMissing means kernist is not on this device at all. Closing
            // the loop with an explicit screen is the difference between "the app
            // is broken" and "the app is fine, the daemon is not installed yet".
            if (it is KernistClient.DaemonMissing) {
                missing = it.message
            } else {
                onMessage(UiMessage(it.message ?: "daemon unreachable", true))
            }
        }
        loading = false
    }

    LaunchedEffect(Unit) { reload() }

    missing?.let { reason ->
        LazyColumn(
            modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            item {
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                )) {
                    Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("kernist is not installed", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "The manager talks to the kernistd daemon, and it is not on " +
                                "this device yet. Nothing is broken — there is no root " +
                                "backend to talk to.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Text(
                            reason,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                        )
                    }
                }
            }
            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        SectionHeader("What to do")
                        Text(
                            "1. Patch a boot image with kernist-patch and flash it:\n" +
                                "   ./patch/kernist-patch.py patch boot.img -o patched.img\n" +
                                "2. Or install the userspace daemon where the app can reach it:\n" +
                                "   " + client.binaryLabel() + "\n" +
                                "3. Come back and pull to refresh.",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                        )
                        DetailRow("State directory", client.stateDirLabel())
                        FilledTonalButton(onClick = { scope.launch { reload() } }) {
                            Text("Check again")
                        }
                    }
                }
            }
        }
        return
    }

    LazyColumn(
        modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            StackCard(stack, caps, health, daemons, loading) { layerId ->
                scope.launch {
                    runCatching { client.addLayer(layerId) }
                        .onSuccess { onMessage(UiMessage("Layer updated")); reload() }
                        .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                }
            }
        }
        item {
            BootGuardCard(boot) {
                scope.launch {
                    runCatching { client.markBootGood() }
                        .onSuccess { onMessage(UiMessage("Boot marked healthy")); reload() }
                        .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                }
            }
        }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    SectionHeader("Mount plan", action = {
                        IconButton(onClick = { scope.launch { reload() } }) {
                            Icon(OmniIcons.Refresh, contentDescription = "Refresh",
                                 modifier = Modifier.size(18.dp))
                        }
                    })
                    Text(
                        plan.ifBlank { "no modules mounted" },
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                    )
                }
            }
        }
    }
}

@Composable
private fun StackCard(
    stack: KernistClient.Stack,
    caps: Caps?,
    health: KernistClient.Health?,
    daemons: List<KernistClient.Daemon>,
    loading: Boolean,
    onAddLayer: (String?) -> Unit,
) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Merged stack", style = MaterialTheme.typography.titleMedium)
                Chip(stack.mode, modeColor(stack.mode))
            }

            Text(
                when (stack.mode) {
                    "merged" -> "All three layers active — this is the whole point of kernist."
                    "partial" -> "Some layers active. The stack works; it can do more."
                    "single" -> "One layer active."
                    else -> "No layers active."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (loading) Text("loading…", style = MaterialTheme.typography.bodySmall)

            // One row per layer, always all three, so the merge is legible even
            // when a layer is missing — absence is information here.
            for (l in KernistClient.Layer.order) {
                val active = stack.layers.firstOrNull { it.layer == l }
                LayerRow(l, active, stack, daemons.firstOrNull { it.layer == l }, onAddLayer)
            }

            if (stack.unlocked.isNotEmpty()) {
                SectionHeader("Only possible merged")
                for (u in stack.unlocked) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Icon(OmniIcons.Ok, contentDescription = null,
                             modifier = Modifier.size(14.dp),
                             tint = MaterialTheme.colorScheme.primary)
                        Text(u, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }

            health?.let {
                DetailRow("Modules", it.modules.toString())
                DetailRow("Root grants", it.grants.toString())
                DetailRow("Repositories", it.repos.toString())
            }

            caps?.let { c ->
                SectionHeader("Enforcement")
                DetailRow("Grant enforced in kernel", yesNo(c.grant))
                DetailRow("Per-app profile", yesNo(c.profile))
                DetailRow("Per-app module hiding", yesNo(c.hide))
                DetailRow("Kernel modules (KPM)", yesNo(c.kpm))
                DetailRow("Ephemeral auth (no SuperKey)", yesNo(c.ephemeralKey))
                DetailRow("Zygisk in core", yesNo(c.zygoteHook))
            }
        }
    }
}

/** One capability layer: what it is, who provides it, whether it is live. */
@Composable
private fun LayerRow(
    layer: KernistClient.Layer,
    active: KernistClient.ActiveLayer?,
    stack: KernistClient.Stack,
    daemon: KernistClient.Daemon?,
    onAddLayer: (String?) -> Unit,
) {
    val color = active?.let { providerColor(it.provider.id) }
        ?: MaterialTheme.colorScheme.onSurfaceVariant
    Column(
        Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                StatusDot(ok = active?.enforced == true, tint = color)
                Text(layer.label, style = MaterialTheme.typography.titleSmall)
            }
            if (active != null) {
                Chip(active.provider.label, color)
            } else {
                TextButton(onClick = { onAddLayer(layer.id) }) { Text("add") }
            }
        }
        Text(
            layer.blurb,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        // The upstream daemon is the thing that actually enforces this layer
        // (ADR-009), so its state is shown separately from the layer's.
        daemon?.let { d ->
            val label = when {
                d.running -> "${d.layer.label.split(' ').first()} daemon running"
                d.installed -> "daemon installed, not running"
                else -> "daemon not installed"
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically) {
                StatusDot(
                    ok = d.running,
                    tint = if (d.installed) color else MaterialTheme.colorScheme.outline,
                )
                Text(
                    label,
                    style = MaterialTheme.typography.labelSmall,
                    color = when {
                        d.running -> MaterialTheme.colorScheme.onSurfaceVariant
                        d.installed -> MaterialTheme.colorScheme.error
                        else -> MaterialTheme.colorScheme.outline
                    },
                )
            }
        }
        // A layer that is present but not enforcing must say so: on a stock
        // device the mount layer exists as a plan only.
        if (active != null && !active.enforced) {
            Text(
                "present, not enforced",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}

@Composable
private fun BootGuardCard(
    boot: KernistClient.BootStatus?,
    onMarkGood: () -> Unit,
) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp),
                 verticalAlignment = Alignment.CenterVertically) {
                Icon(OmniIcons.Warn, contentDescription = null,
                     modifier = Modifier.size(16.dp))
                Text("Bootloop protection", style = MaterialTheme.typography.titleMedium)
            }
            boot?.let {
                DetailRow("Consecutive boots", "${it.bootCount} / ${it.limit}")
                DetailRow(
                    "Last healthy boot",
                    if (it.lastGoodBoot == 0L) "never"
                    else java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US)
                        .format(java.util.Date(it.lastGoodBoot * 1000)),
                )
                if (it.shouldQuarantine) {
                    Text(
                        "Limit reached — modules will be quarantined on next boot.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                FilledTonalButton(onClick = onMarkGood) {
                    Icon(OmniIcons.Ok, contentDescription = null,
                         modifier = Modifier.size(16.dp))
                    Text("  Mark this boot healthy")
                }
            } ?: Text("unavailable", style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
fun ModulesScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var mods by remember { mutableStateOf<List<Module>?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val context = androidx.compose.ui.platform.LocalContext.current

    suspend fun reload() {
        runCatching { mods = client.modules() }
            .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
    }

    // Pick a module zip from anywhere the system can read. The engine needs a
    // real path, so stage it into app storage first -- same as boot images.
    val zipPicker = rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument(),
    ) { uri: android.net.Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            busy = true
            runCatching {
                val name = withContext(kotlinx.coroutines.Dispatchers.IO) {
                    val resolver = context.contentResolver
                    val display = resolver.query(uri, null, null, null, null)?.use { c ->
                        val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
                    }
                    val safe = (display ?: "module.zip").replace(Regex("[^A-Za-z0-9._-]"), "_")
                    val input = resolver.openInputStream(uri)
                        ?: throw java.io.IOException("cannot open the picked file")
                    val staged = client.stageModule(input, safe)
                    client.installModule(staged.absolutePath)
                    safe
                }
                reload()
                onMessage(UiMessage("Installed $name"))
            }.onFailure { onMessage(UiMessage(it.message ?: "install failed", true)) }
            busy = false
        }
    }

    LaunchedEffect(Unit) { reload() }

    Column(modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FilledTonalButton(
                onClick = { zipPicker.launch(arrayOf("application/zip", "application/octet-stream")) },
                enabled = !busy,
            ) {
                Icon(OmniIcons.Build, contentDescription = null, modifier = Modifier.size(16.dp))
                Text("  Install from zip")
            }
        }
        val list = mods
        if (list == null) {
            EmptyState("Loading modules", "talking to kernistd…", OmniIcons.Modules,
                       Modifier.weight(1f))
            return@Column
        }
        if (list.isEmpty()) {
            EmptyState(
                "No modules installed",
                "Install one from the Store tab, or from a module zip on this device.",
                OmniIcons.Modules, Modifier.weight(1f),
            )
            return@Column
        }

        LazyColumn(
            Modifier.weight(1f),
            contentPadding = PaddingValues(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(list, key = { it.id }) { m ->
                Card(
                    Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = if (m.enabled)
                            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)
                        else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.15f),
                    ),
                ) {
                    Row(
                        Modifier.fillMaxWidth().padding(14.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        StatusDot(m.enabled)
                        Column(Modifier.weight(1f)) {
                            Text(m.name, style = MaterialTheme.typography.titleSmall)
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Chip(
                                    // module.prop authors write both "1.2" and "v1.2";
                                    // blindly prefixing rendered "vv1.2".
                                    if (m.version.startsWith("v", ignoreCase = true)) m.version
                                    else "v${m.version}",
                                    MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                if (m.mountPoints.isNotEmpty()) {
                                    Chip("mounts ${m.mountPoints.size}", MaterialTheme.colorScheme.secondary)
                                }
                                if (m.scripts.isNotEmpty()) {
                                    Chip("${m.scripts.size} scripts", MaterialTheme.colorScheme.tertiary)
                                }
                            }
                            if (m.mountPoints.isNotEmpty()) {
                                Text(
                                    // mountPoints already come with a leading slash
                                    // ("/system"); prepending another rendered "//system".
                                    m.mountPoints.joinToString { it.removePrefix("/") .let { p -> "/$p" } },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Text(
                                m.id,
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp),
                               horizontalAlignment = Alignment.End) {
                            Switch(
                                checked = m.enabled,
                                onCheckedChange = { on ->
                                    scope.launch {
                                        runCatching { client.setModuleEnabled(m.id, on) }
                                            .onSuccess {
                                                onMessage(UiMessage("${m.id} ${if (on) "enabled" else "disabled"}"))
                                                reload()
                                            }
                                            .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                    }
                                },
                            )
                            // Uninstall was engine-only before: the JSON command
                            // existed and no screen called it.
                            TextButton(
                                onClick = {
                                    scope.launch {
                                        runCatching { client.removeModule(m.id) }
                                            .onSuccess {
                                                onMessage(UiMessage("Removed ${m.id}"))
                                                reload()
                                            }
                                            .onFailure { onMessage(UiMessage(it.message ?: "remove failed", true)) }
                                    }
                                },
                            ) { Text("Remove", color = MaterialTheme.colorScheme.error) }
                        }
                    }
                }
            }
        }
    }
}

private fun yesNo(v: Boolean) = if (v) "yes" else "no"
