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
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.kernist.manager.KernistClient
import dev.kernist.manager.KernistClient.Event
import kotlinx.coroutines.launch

/**
 * Everything that changed state, newest first. Read-only: this is the audit
 * trail for a root tool, so nothing here is editable.
 */
@Composable
fun ActivityScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var events by remember { mutableStateOf<List<Event>?>(null) }
    var filter by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { events = client.events(limit = 200, kind = filter) }
            .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
    }

    LaunchedEffect(filter) { reload() }

    val list = events
    Column(modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FILTERS.forEach { (id, label) ->
                Chip(
                    label,
                    if (filter == id) MaterialTheme.colorScheme.primary
                    else MaterialTheme.colorScheme.onSurfaceVariant,
                    onClick = { filter = id },
                )
            }
            IconButton(onClick = { scope.launch { reload() } }) {
                Icon(OmniIcons.Refresh, contentDescription = "Refresh",
                     modifier = Modifier.size(18.dp))
            }
        }

        if (list == null) {
            EmptyState("Loading activity", "reading the event log…", OmniIcons.Build, modifier)
            return@Column
        }
        if (list.isEmpty()) {
            EmptyState(
                "Nothing yet",
                "Installs, enables, grants and backend changes will appear here.",
                OmniIcons.Build, modifier,
            )
            return@Column
        }

        LazyColumn(
            Modifier.fillMaxSize(),
            contentPadding = PaddingValues(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            items(list) { e ->
                Card(Modifier.fillMaxWidth()) {
                    Row(
                        Modifier.fillMaxWidth().padding(12.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        StatusDot(e.kind !in FAILURE_KINDS)
                        Column(Modifier.weight(1f)) {
                            Row(
                                Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    e.kind.replace('_', ' '),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = kindColor(e.kind),
                                )
                                Text(
                                    e.at,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            val subject = e.module ?: e.pkg
                            if (subject != null) {
                                Text(
                                    subject,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                            if (e.detail.isNotBlank()) {
                                Text(
                                    e.detail,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

private val FILTERS = listOf(
    null to "All",
    "install" to "Installs",
    "grant" to "Grants",
    "revoke" to "Revokes",
    "remove" to "Removed",
    "enable" to "Enabled",
    "disable" to "Disabled",
    "backends" to "Backends",
    "migrate" to "Migration",
    "bootloop_quarantine" to "Quarantine",
)

private val FAILURE_KINDS = setOf("bootloop_quarantine", "remove", "revoke")

@Composable
private fun kindColor(kind: String): Color = when {
    kind in FAILURE_KINDS -> MaterialTheme.colorScheme.error
    kind == "install" || kind == "enable" -> MaterialTheme.colorScheme.primary
    kind == "grant" -> MaterialTheme.colorScheme.secondary
    else -> MaterialTheme.colorScheme.tertiary
}
