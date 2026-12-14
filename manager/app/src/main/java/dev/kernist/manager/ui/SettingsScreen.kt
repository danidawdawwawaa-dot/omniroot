package dev.kernist.manager.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.kernist.manager.KernistClient
import dev.kernist.manager.KernistClient.Repo
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var stack by remember { mutableStateOf(KernistClient.Stack.empty) }
    var repos by remember { mutableStateOf<List<Repo>?>(null) }
    var newName by remember { mutableStateOf("") }
    var newUrl by remember { mutableStateOf("") }
    var migrateFrom by remember { mutableStateOf("") }
    var migrateFlavour by remember { mutableStateOf("magisk") }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching {
            stack = client.stack()
            repos = client.repos()
        }.onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Merged stack")
                Text(
                    "kernist runs all three upstreams at once: KernelSU's " +
                        "authorisation model, APatch's kernel payloads, and Magisk's " +
                        "systemless mounts. These are layers, not a choice — a device " +
                        "with all three is strictly more capable than any one alone.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                for (l in KernistClient.Layer.order) {
                    val active = stack.layers.firstOrNull { it.layer == l }
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        // Not a radio group: more than one can be on, which is the
                        // entire point. A switch says "enable this layer".
                        Switch(
                            checked = active != null,
                            onCheckedChange = { want ->
                                scope.launch {
                                    val id = when (l) {
                                        KernistClient.Layer.Grants -> "app_profile"
                                        KernistClient.Layer.Kernel -> "kernelpatch"
                                        KernistClient.Layer.Mount -> "userspace"
                                    }
                                    runCatching { if (want) client.addLayer(id) else client.addLayer(null) }
                                        .onSuccess {
                                            onMessage(
                                                UiMessage(
                                                    if (want) "${l.label} layer added"
                                                    else "re-probed layers",
                                                ),
                                            )
                                            reload()
                                        }
                                        .onFailure {
                                            onMessage(UiMessage(it.message ?: "failed", true))
                                        }
                                }
                            },
                        )
                        Column(Modifier.padding(start = 8.dp)) {
                            Text(l.label, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                active?.let { "provided by ${it.provider.label}" }
                                    ?: l.blurb,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                if (stack.mode != "merged") {
                    Text(
                        "Missing: " + stack.missing.joinToString { it.label },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error,
                    )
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
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Diagnostics")
                Text(
                    "Runs the daemon's end-to-end self-test against a throwaway " +
                        "state directory: grants, modules, mount plans, repo " +
                        "updates, quarantine. Nothing here touches your real state.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                var report by remember { mutableStateOf<String?>(null) }
                var running by remember { mutableStateOf(false) }
                Button(
                    onClick = {
                        scope.launch {
                            running = true
                            report = null
                            runCatching { client.selftest() }
                                .onSuccess { report = it }
                                .onFailure { report = "selftest failed to run: ${it.message}" }
                            running = false
                        }
                    },
                    enabled = !running,
                ) { Text(if (running) "Running…" else "Run self-test") }
                report?.let { text ->
                    val pass = text.lineSequence().lastOrNull { it.isNotBlank() }?.contains("PASS") == true
                    // No inner scroll: this Column already scrolls, and a second
                    // vertical scrollable in the same direction fights it (the
                    // nested one measures against an unbounded height).
                    Text(
                        text,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = if (pass) MaterialTheme.colorScheme.primary
                        else MaterialTheme.colorScheme.error,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                SectionHeader("About")
                DetailRow("State directory", client.stateDirLabel(), mono = true)
                DetailRow("Daemon", client.binaryLabel(), mono = true)
                Text(
                    "kernist merges Magisk, KernelSU and APatch: one daemon, one " +
                        "module contract, one manager, swappable privilege backend.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
