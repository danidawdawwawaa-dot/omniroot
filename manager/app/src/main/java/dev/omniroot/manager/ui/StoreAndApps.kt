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
import dev.omniroot.manager.OmnirootClient
import dev.omniroot.manager.OmnirootClient.StoreEntry
import kotlinx.coroutines.launch

@Composable
fun StoreScreen(
    client: OmnirootClient,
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
    client: OmnirootClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var grants by remember { mutableStateOf<List<OmnirootClient.Grant>?>(null) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { grants = client.grants() }
            .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    val list = grants
    if (list == null) {
        EmptyState("Loading", "reading the grant database…", OmniIcons.Apps, modifier)
        return
    }
    if (list.isEmpty()) {
        EmptyState(
            "No apps have root",
            "Apps request root themselves; approved ones appear here with their " +
                "uid, SELinux context and capabilities.",
            OmniIcons.Apps, modifier,
        )
        return
    }
    LazyColumn(
        modifier.fillMaxSize(),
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
