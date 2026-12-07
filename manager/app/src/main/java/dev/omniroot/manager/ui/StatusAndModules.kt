package dev.omniroot.manager.ui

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
import dev.omniroot.manager.OmnirootClient
import dev.omniroot.manager.OmnirootClient.Backend
import dev.omniroot.manager.OmnirootClient.Caps
import dev.omniroot.manager.OmnirootClient.Module
import kotlinx.coroutines.launch

/** Snackbar-ish message surface shared by the screens. */
data class UiMessage(val text: String, val error: Boolean = false)

@Composable
fun StatusScreen(
    client: OmnirootClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var backend by remember { mutableStateOf(Backend.Userspace) }
    var caps by remember { mutableStateOf<Caps?>(null) }
    var health by remember { mutableStateOf<OmnirootClient.Health?>(null) }
    var plan by remember { mutableStateOf("") }
    var boot by remember { mutableStateOf<OmnirootClient.BootStatus?>(null) }
    var loading by remember { mutableStateOf(true) }
    var missing by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        loading = true
        missing = null
        runCatching {
            health = client.health()
            backend = health!!.backend
            caps = client.caps()
            plan = client.mountPlan()
            boot = client.bootStatus()
        }.onFailure {
            // DaemonMissing means omniroot is not on this device at all. Closing
            // the loop with an explicit screen is the difference between "the app
            // is broken" and "the app is fine, the daemon is not installed yet".
            if (it is OmnirootClient.DaemonMissing) {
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
                        Text("omniroot is not installed", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "The manager talks to the omnirootd daemon, and it is not on " +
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
                            "1. Patch a boot image with omniroot-patch and flash it:\n" +
                                "   ./patch/omniroot-patch.py patch boot.img -o patched.img\n" +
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
            BackendCard(backend, caps, health, loading)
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
private fun BackendCard(
    backend: Backend,
    caps: Caps?,
    health: OmnirootClient.Health?,
    loading: Boolean,
) {
    val color = backendColor(backend.id)
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Privilege backend", style = MaterialTheme.typography.titleMedium)
                Chip(backend.id, color)
            }
            Text(backend.label, style = MaterialTheme.typography.titleSmall, color = color)
            Text(
                backend.blurb,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (loading) {
                Text("loading…", style = MaterialTheme.typography.bodySmall)
            }
            health?.let {
                DetailRow("Modules", it.modules.toString())
                DetailRow("Root grants", it.grants.toString())
                DetailRow("Repositories", it.repos.toString())
            }
            caps?.let { c ->
                SectionHeader("Capabilities")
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

@Composable
private fun BootGuardCard(
    boot: OmnirootClient.BootStatus?,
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
    client: OmnirootClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var mods by remember { mutableStateOf<List<Module>?>(null) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { mods = client.modules() }
            .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    val list = mods
    if (list == null) {
        EmptyState("Loading modules", "talking to omnirootd…", OmniIcons.Modules, modifier)
        return
    }
    if (list.isEmpty()) {
        EmptyState(
            "No modules installed",
            "Install one from the Store tab, or point the installer at a module zip.",
            OmniIcons.Modules, modifier,
        )
        return
    }

    LazyColumn(
        modifier.fillMaxSize(),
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
                            Chip("v${m.version}", MaterialTheme.colorScheme.onSurfaceVariant)
                            if (m.mountPoints.isNotEmpty()) {
                                Chip("mounts ${m.mountPoints.size}", MaterialTheme.colorScheme.secondary)
                            }
                            if (m.scripts.isNotEmpty()) {
                                Chip("${m.scripts.size} scripts", MaterialTheme.colorScheme.tertiary)
                            }
                        }
                        if (m.mountPoints.isNotEmpty()) {
                            Text(
                                m.mountPoints.joinToString { "/$it" },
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
                }
            }
        }
    }
}

private fun yesNo(v: Boolean) = if (v) "yes" else "no"
