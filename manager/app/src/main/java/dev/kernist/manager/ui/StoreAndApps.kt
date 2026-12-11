package dev.kernist.manager.ui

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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.kernist.manager.KernistClient
import dev.kernist.manager.KernistClient.StoreEntry
import kotlinx.coroutines.launch

@Composable
fun StoreScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by remember { mutableStateOf("") }
    var entries by remember { mutableStateOf<List<StoreEntry>?>(null) }
    var errors by remember { mutableStateOf<List<String>>(emptyList()) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        busy = true
        runCatching { client.storeSnapshot() }
            .onSuccess {
                entries = it.entries
                errors = it.errors
            }
            .onFailure { onMessage(UiMessage(it.message ?: "store unavailable", true)) }
        busy = false
    }

    LaunchedEffect(Unit) { reload() }

    val list = entries
    val updates = list?.filter { it.updateAvailable } ?: emptyList()
    val shown = list?.let { client.search(query, it) } ?: emptyList()

    Column(modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
               verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text("Search modules") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = { scope.launch { reload() } },
                    enabled = !busy,
                ) {
                    Icon(OmniIcons.Refresh, contentDescription = null,
                         modifier = Modifier.size(16.dp))
                    Text("  Refresh")
                }
                if (updates.isNotEmpty()) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                busy = true
                                runCatching { client.updateAll() }
                                    .onSuccess {
                                        onMessage(UiMessage("${updates.size} update(s) installed"))
                                        reload()
                                    }
                                    .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                busy = false
                            }
                        },
                        enabled = !busy,
                    ) {
                        Icon(OmniIcons.Update, contentDescription = null,
                             modifier = Modifier.size(16.dp))
                        Text("  Update all (${updates.size})")
                    }
                }
            }
            if (busy) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(Modifier.size(16.dp))
                    Text("working…", style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        if (errors.isNotEmpty()) {
            Card(Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        "${errors.size} repository error(s)",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                    errors.take(4).forEach {
                        Text(
                            it,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        if (list == null) {
            EmptyState(
                "No repositories",
                "Add a module index to browse the ecosystem.",
                OmniIcons.Store, modifier,
            )
            return@Column
        }
        if (shown.isEmpty()) {
            EmptyState(
                "Nothing matches",
                "No module in your repositories matches “$query”.",
                OmniIcons.Store, modifier,
            )
            return@Column
        }

        LazyColumn(
            Modifier.fillMaxSize(),
            contentPadding = PaddingValues(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(shown, key = { it.repo + "/" + it.id }) { e ->
                StoreCard(e) {
                    val zip = e.zip
                    if (zip == null) {
                        onMessage(UiMessage("${e.id} has no download link", true))
                    } else {
                        scope.launch {
                            busy = true
                            runCatching { client.installFromStore(zip, e.sha256) }
                                .onSuccess {
                                    onMessage(UiMessage("${e.id} ${if (e.updateAvailable) "updated" else "installed"}"))
                                    reload()
                                }
                                .onFailure { onMessage(UiMessage(it.message ?: "install failed", true)) }
                            busy = false
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StoreCard(e: StoreEntry, onInstall: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(e.name, style = MaterialTheme.typography.titleSmall)
                    Text(
                        e.id,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                when {
                    e.updateAvailable -> Chip(
                        "update ${e.installedVersion} → ${e.version}",
                        MaterialTheme.colorScheme.tertiary, OmniIcons.Update)
                    e.installed -> Chip("installed", MaterialTheme.colorScheme.primary, OmniIcons.Ok)
                    else -> Chip("v${e.version}", MaterialTheme.colorScheme.secondary)
                }
            }
            if (e.description.isNotBlank()) {
                Text(
                    e.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 3,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically) {
                if (e.author.isNotBlank()) {
                    Text("by ${e.author}", style = MaterialTheme.typography.labelSmall,
                         color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (e.zip != null) {
                    TextButton(onClick = onInstall) {
                        Text(if (e.updateAvailable) "Update" else "Install")
                    }
                } else {
                    Text("no download link", style = MaterialTheme.typography.labelSmall,
                         color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
}

@Composable
fun AppsScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var grants by remember { mutableStateOf<List<KernistClient.Grant>?>(null) }
    var showGrant by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { grants = client.grants() }
            .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    if (showGrant) {
        GrantDialog(
            onDismiss = { showGrant = false },
            onGrant = { pkg, uid, selinux, caps ->
                showGrant = false
                scope.launch {
                    runCatching { client.grant(pkg, uid, selinux, caps) }
                        .onSuccess {
                            onMessage(UiMessage("Granted root to $pkg"))
                            reload()
                        }
                        .onFailure { onMessage(UiMessage(it.message ?: "grant failed", true)) }
                }
            },
        )
    }

    Column(modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp)) {
            FilledTonalButton(onClick = { showGrant = true }) {
                Text("Grant root manually")
            }
        }
        val list = grants
        when {
            list == null -> EmptyState("Loading", "reading the grant database…",
                                      OmniIcons.Apps, Modifier.weight(1f))
            list.isEmpty() -> EmptyState(
                "No apps have root",
                "Apps request root themselves, or grant one here; approved apps " +
                    "appear with their uid, SELinux context and capabilities.",
                OmniIcons.Apps, Modifier.weight(1f),
            )
            else -> LazyColumn(
                Modifier.weight(1f),
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(list, key = { it.pkg }) { g ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(
                                Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(g.pkg, style = MaterialTheme.typography.titleSmall)
                                TextButton(onClick = {
                                    scope.launch {
                                        runCatching { client.revoke(g.pkg) }
                                            .onSuccess {
                                                onMessage(UiMessage("Revoked ${g.pkg}"))
                                                reload()
                                            }
                                            .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                    }
                                }) { Text("Revoke") }
                            }
                            DetailRow("uid", g.uid.toString(), mono = true)
                            if (g.selinux.isNotBlank()) {
                                DetailRow("selinux", g.selinux, mono = true)
                            }
                            if (g.caps.isNotEmpty()) {
                                DetailRow("caps", g.caps.joinToString(), mono = true)
                            }
                            if (g.grantedAt.isNotBlank()) {
                                DetailRow("granted", g.grantedAt)
                            }
                        }
                    }
                }
            }
        }
    }
}

/**
 * Manual grant. uid defaults to the app's real uid on this device when the
 * package exists -- a grant to a uid the package does not run as would be a
 * silent no-op, which is the kind of lie this screen refuses to tell.
 */
@Composable
private fun GrantDialog(
    onDismiss: () -> Unit,
    onGrant: (pkg: String, uid: Int, selinux: String, caps: List<String>) -> Unit,
) {
    var pkg by remember { mutableStateOf("") }
    var uidText by remember { mutableStateOf("") }
    var selinux by remember { mutableStateOf("") }
    var capsText by remember { mutableStateOf("") }

    val context = androidx.compose.ui.platform.LocalContext.current
    val resolvedUid: Int? = remember(pkg, uidText) {
        uidText.toIntOrNull() ?: if (pkg.isBlank()) null else runCatching {
            context.packageManager.getPackageUid(pkg.trim(), 0)
        }.getOrNull()
    }

    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Grant root") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = pkg,
                    onValueChange = { pkg = it },
                    label = { Text("Package name") },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = uidText,
                    onValueChange = { uidText = it },
                    label = {
                        Text(if (resolvedUid != null && uidText.isBlank())
                                 "uid (resolved: $resolvedUid)" else "uid")
                    },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = selinux,
                    onValueChange = { selinux = it },
                    label = { Text("SELinux context (optional)") },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = capsText,
                    onValueChange = { capsText = it },
                    label = { Text("Capabilities, comma-separated (optional)") },
                    singleLine = true,
                )
                if (pkg.isNotBlank() && resolvedUid == null) {
                    Text(
                        "Package not installed on this device; type the uid yourself.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val uid = uidText.toIntOrNull() ?: resolvedUid ?: return@TextButton
                    onGrant(
                        pkg.trim(),
                        uid,
                        selinux.trim(),
                        capsText.split(',').mapNotNull { it.trim().takeIf(String::isNotEmpty) },
                    )
                },
                enabled = pkg.isNotBlank() && (uidText.isNotBlank() || resolvedUid != null),
            ) { Text("Grant") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
