package dev.kernist.manager.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.kernist.manager.KernistClient
import kotlinx.coroutines.launch

/**
 * Kernel/sysctl tweaks: live values, the recommended set for this machine,
 * and one-tap writes (through the daemon, which needs root).
 */
@Composable
fun TweaksScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var plan by remember { mutableStateOf<KernistClient.TweakPlan?>(null) }
    var busy by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { plan = client.tweaksStatus() }
            .onFailure { onMessage(UiMessage(it.message ?: "tweaks unavailable", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Kernel tweaks")
                Text(
                    "Live values from /proc/sys, next to what this machine class " +
                        "should run. Writing needs root.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val p = plan
                if (p == null) {
                    Text("reading…", style = MaterialTheme.typography.bodySmall)
                } else {
                    for (t in p.tweaks) {
                        Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(t.key, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                Text(
                                    if (t.atRecommended) "✓ ${t.value}" else "${t.value} → ${t.recommended}",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (t.atRecommended) MaterialTheme.colorScheme.primary
                                    else MaterialTheme.colorScheme.tertiary,
                                )
                            }
                            Text(
                                t.description,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            if (!t.atRecommended) {
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            busy = t.key
                                            runCatching { plan = client.setTweak(t.key, t.recommended) }
                                                .onSuccess { onMessage(UiMessage("${t.key} set to ${t.recommended}")) }
                                                .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                            busy = null
                                        }
                                    },
                                    enabled = busy == null,
                                ) {
                                    Text(if (busy == t.key) "writing…" else "Set to ${t.recommended}")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
