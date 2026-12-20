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
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.kernist.manager.KernistClient
import kotlinx.coroutines.launch

/**
 * Root Radar: what can root *this* device, ranked, plus what a root is worth.
 *
 * The plan mixes two families in one list on purpose. Boot-image routes
 * (Magisk/KernelSU/APatch) need an unlocked bootloader; temporary-root loaders
 * (GhostLock, Shark, DFRoot, DirtyFrag, Magpie) exploit a kernel bug and work
 * with the bootloader locked, at the cost of not surviving a reboot. Ranking
 * them together is the only way the screen can answer "what is the best I can
 * do right now" instead of making the user compare two screens themselves.
 *
 * `available` is tri-state and the UI says so: a grey "unknown" chip is a
 * different sentence from a red "no", and collapsing them would be the same
 * class of lie as an empty denylist claiming enforcement.
 */
@Composable
fun RootRadarScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var radar by remember { mutableStateOf<KernistClient.RootRadar?>(null) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { radar = client.rootRadar() }
            .onFailure { onMessage(UiMessage(it.message ?: "loader unavailable", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        val r = radar
        if (r == null) {
            Text("reading the device…", style = MaterialTheme.typography.bodySmall)
            return@Column
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                SectionHeader("This device")
                Text(
                    "kernel ${r.kernel.ifEmpty { "?" }}" +
                        if (r.patch.isEmpty()) "" else " · patch ${r.patch}",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    "soc ${r.soc.ifEmpty { "?" }} · bootloader " +
                        when (r.unlocked) {
                            true -> "unlocked"
                            false -> "locked"
                            null -> "unknown"
                        },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Proof of root")
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        "${r.score.score} / 100",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Chip(r.score.grade, color = MaterialTheme.colorScheme.primary)
                }
                LinearProgressIndicator(
                    progress = { r.score.score / 100f },
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    "Each point is a fact that was actually read. A gap is a check that " +
                        "failed or could not be measured, with what to do about it.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (r.score.gaps.isEmpty()) {
                    Text("No gaps: every check passed.", style = MaterialTheme.typography.bodySmall)
                }
                for (g in r.score.gaps) {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Icon(OmniIcons.Warn, contentDescription = null, tint = MaterialTheme.colorScheme.error)
                        Column {
                            Text(
                                "${g.check} (0/${g.max}) · ${g.detail}",
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                g.fix,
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
                SectionHeader("Every way in, best first")
                Text(
                    "kernist does not run these. Each row is a method, whether it fits this " +
                        "device, and where it comes from.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                for (p in r.plan) {
                    val color = when (p.available) {
                        true -> MaterialTheme.colorScheme.primary
                        false -> MaterialTheme.colorScheme.error
                        null -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    Column(
                        Modifier.fillMaxWidth().padding(vertical = 4.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(p.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Chip(
                                when (p.available) {
                                    true -> if (p.method == r.best) "best fit" else "fits"
                                    false -> "no"
                                    null -> "unknown"
                                },
                                color = color,
                            )
                            if (p.kind == "temporary") Chip("no unlock", color = MaterialTheme.colorScheme.secondary)
                            if (p.risk == "high") Chip("risky", color = MaterialTheme.colorScheme.error)
                        }
                        Text(
                            p.reason,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (p.kernel.isNotEmpty()) {
                            Text(
                                "${p.cve} · kernel ${p.kernel.joinToString("-")} · ${p.source}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        TextButton(onClick = { scope.launch { reload() } }) { Text("Re-read the device") }
    }
}
