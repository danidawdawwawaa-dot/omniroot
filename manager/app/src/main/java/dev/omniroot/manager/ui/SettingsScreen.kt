package dev.omniroot.manager.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.weight
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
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
import dev.omniroot.manager.OmnirootClient
import dev.omniroot.manager.OmnirootClient.Backend
import dev.omniroot.manager.OmnirootClient.Repo
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(
    client: OmnirootClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var backend by remember { mutableStateOf(Backend.Userspace) }
    var repos by remember { mutableStateOf<List<Repo>?>(null) }
    var newName by remember { mutableStateOf("") }
    var newUrl by remember { mutableStateOf("") }
    var migrateFrom by remember { mutableStateOf("") }
    var migrateFlavour by remember { mutableStateOf("magisk") }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching {
            backend = client.backend()
            repos = client.repos()
        }.onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                SectionHeader("Privilege backend")
                Text(
                    "Pick which model enforces root. The best backend your kernel " +
                        "supports is chosen automatically at patch time; this overrides it.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Backend.entries.forEach { b ->
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(
                            selected = backend == b,
                            onClick = {
                                scope.launch {
                                    runCatching { client.setBackend(b) }
                                        .onSuccess {
                                            onMessage(UiMessage("Backend set to ${b.id}"))
                                            reload()
                                        }
                                        .onFailure {
                                            onMessage(UiMessage(it.message ?: "failed", true))
                                        }
                                }
                            },
                        )
                        Column {
                            Text(b.label, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                b.blurb,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Repositories")
                repos?.forEach { r ->
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(r.name, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                r.url,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                            )
                        }
                        TextButton(onClick = {
                            scope.launch {
                                runCatching { client.removeRepo(r.name) }
                                    .onSuccess { onMessage(UiMessage("Removed ${r.name}")); reload() }
                                    .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                            }
                        }) { Text("Remove") }
                    }
                } ?: Text("loading…", style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(
                    value = newName,
                    onValueChange = { newName = it },
                    label = { Text("Repository name") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = newUrl,
                    onValueChange = { newUrl = it },
                    label = { Text("Index URL (https://…/modules.json)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        scope.launch {
                            runCatching { client.addRepo(newName.trim(), newUrl.trim()) }
                                .onSuccess {
                                    onMessage(UiMessage("Added ${newName.trim()}"))
                                    newName = ""
                                    newUrl = ""
                                    reload()
                                }
                                .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                        }
                    },
                    enabled = newName.isNotBlank() && newUrl.isNotBlank(),
                ) { Text("Add repository") }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Migrate from another root solution")
                Text(
                    "Imports modules and root grants from an existing Magisk, " +
                        "KernelSU or APatch install without losing either.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf("magisk" to "Magisk", "ksu" to "KernelSU", "ap" to "APatch")
                        .forEach { (id, label) ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                RadioButton(
                                    selected = migrateFlavour == id,
                                    onClick = { migrateFlavour = id },
                                )
                                Text(label, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                }
                OutlinedTextField(
                    value = migrateFrom,
                    onValueChange = { migrateFrom = it },
                    label = { Text("Path, e.g. /data/adb/magisk") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        scope.launch {
                            runCatching { client.migrate(migrateFlavour, migrateFrom.trim()) }
                                .onSuccess { onMessage(UiMessage("Import finished")); reload() }
                                .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                        }
                    },
                    enabled = migrateFrom.isNotBlank(),
                ) { Text("Import") }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                SectionHeader("About")
                DetailRow("State directory", client.stateDirLabel(), mono = true)
                DetailRow("Daemon", client.binaryLabel(), mono = true)
                Text(
                    "omniroot merges Magisk, KernelSU and APatch: one daemon, one " +
                        "module contract, one manager, swappable privilege backend.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
