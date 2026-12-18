package dev.kernist.manager.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.kernist.manager.KernistClient
import dev.kernist.manager.core.Secure
import kotlinx.coroutines.launch

/** Gaming performance: CPU governor, frequency floors, GPU floor, and tweak flags. */
@Composable
fun GamingScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var plan by remember { mutableStateOf<KernistClient.GamingPlan?>(null) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { plan = client.gamingStatus() }
            .onFailure { onMessage(UiMessage(it.message ?: "gaming unavailable", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Profile picker
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                SectionHeader("Performance profile")
                Text(
                    "Governor + frequency floors for games. Applied needs root writing to /sys.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                for (name in Secure.GAMING_PROFILES.keys) {
                    val p = Secure.GAMING_PROFILES[name]!!
                    Row(
                        Modifier.fillMaxWidth().selectable(
                            selected = plan?.profile == name,
                            onClick = {
                                scope.launch {
                                    runCatching { plan = client.setGamingProfile(name) }
                                        .onSuccess {
                                            onMessage(UiMessage("Gaming profile set to '$name'"))
                                        }
                                        .onFailure {
                                            onMessage(UiMessage(it.message ?: "failed", true))
                                        }
                                }
                            },
                            role = Role.RadioButton,
                        ),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = plan?.profile == name, onClick = null)
                        Column(Modifier.padding(start = 8.dp)) {
                            Text(
                                name.replaceFirstChar { it.uppercase() },
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Text(
                                p["note"] ?: "",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        // Active settings
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Current settings")
                val s = plan?.settings
                if (s == null) {
                    Text("measuring…", style = MaterialTheme.typography.bodySmall)
                } else {
                    DetailRow("Governor", s["governor"] ?: "—", mono = true)
                    DetailRow("CPU min", "${s["cpu_min"] ?: "—"} MHz", mono = true)
                    DetailRow("CPU max", "${s["cpu_max"] ?: "—"} MHz", mono = true)
                    DetailRow("GPU floor", "${s["gpu_floor"] ?: "—"} MHz", mono = true)
                }
            }
        }

        // Tweaks reference
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Tweaks available")
                Text(
                    "These are the levers the manager knows about. Each needs root.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                for ((tweak, desc) in Secure.GAMING_TWEAKS) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
                        Text(
                            "• $tweak",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.weight(0.4f),
                        )
                        Text(
                            desc,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(0.6f),
                        )
                    }
                }
            }
        }
    }
}
