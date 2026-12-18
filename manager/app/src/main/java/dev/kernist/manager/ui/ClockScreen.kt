package dev.kernist.manager.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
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
import kotlin.math.roundToInt

/** CPU clock control: governor, min/max frequency, presets. */
@Composable
fun ClockScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var plan by remember { mutableStateOf<KernistClient.ClockPlan?>(null) }
    var sliderMin by remember { mutableFloatStateOf(600f) }
    var sliderMax by remember { mutableFloatStateOf(3200f) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { client.clockStatus() }
            .onSuccess {
                plan = it
                sliderMin = it.minMhz.toFloat()
                sliderMax = it.maxMhz.toFloat()
            }
            .onFailure { onMessage(UiMessage(it.message ?: "clock unavailable", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    fun apply(governor: String, minMhz: Int, maxMhz: Int) {
        scope.launch {
            runCatching { plan = client.setClock(governor, minMhz, maxMhz) }
                .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
        }
    }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Governor picker
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                SectionHeader("CPU governor")
                Text(
                    "Which scaling algorithm controls frequency. Locking to performance " +
                        "is best for games; schedutil is best for battery.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Column(Modifier.selectableGroup()) {
                    for (gov in Secure.CLOCK_PRESETS.keys) {
                        val p = Secure.CLOCK_PRESETS[gov]!!
                        Row(
                            Modifier.fillMaxWidth().selectable(
                                selected = plan?.governor == p["governor"],
                                onClick = {
                                    apply(p["governor"]!!, plan?.minMhz ?: 600, plan?.maxMhz ?: 3200)
                                    onMessage(UiMessage("Governor set to '${p["governor"]}'"))
                                },
                                role = Role.RadioButton,
                            ),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = plan?.governor == p["governor"],
                                onClick = null,
                            )
                            Column(Modifier.padding(start = 8.dp)) {
                                Text(gov.replaceFirstChar { it.uppercase() }, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    p["note"] ?: "",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    // raw governors
                    for (gov in Secure.CPU_GOVERNORS) {
                        Row(
                            Modifier.fillMaxWidth().selectable(
                                selected = plan?.governor == gov,
                                onClick = {
                                    apply(gov, plan?.minMhz ?: 600, plan?.maxMhz ?: 3200)
                                    onMessage(UiMessage("Governor set to '$gov'"))
                                },
                                role = Role.RadioButton,
                            ),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = plan?.governor == gov, onClick = null)
                            Text(gov, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(start = 8.dp))
                        }
                    }
                }
            }
        }

        // Frequency range sliders
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                SectionHeader("Frequency range")
                Text(
                    "Min and max CPU frequencies (MHz). Games benefit from a high min.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text("Min: ${sliderMin.roundToInt()} MHz — Max: ${sliderMax.roundToInt()} MHz",
                    style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                Text("Min", style = MaterialTheme.typography.labelSmall)
                Slider(
                    value = sliderMin,
                    onValueChange = { sliderMin = it },
                    valueRange = 100f..4000f,
                    steps = 38,
                    onValueChangeFinished = {
                        apply(plan?.governor ?: "schedutil", sliderMin.roundToInt(), sliderMax.roundToInt())
                    },
                )
                Text("Max", style = MaterialTheme.typography.labelSmall)
                Slider(
                    value = sliderMax,
                    onValueChange = { sliderMax = it },
                    valueRange = 100f..4000f,
                    steps = 38,
                    onValueChangeFinished = {
                        apply(plan?.governor ?: "schedutil", sliderMin.roundToInt(), sliderMax.roundToInt())
                    },
                )
            }
        }

        // Active state + note
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Active clock plan")
                val p = plan
                if (p == null) {
                    Text("measuring…", style = MaterialTheme.typography.bodySmall)
                } else {
                    DetailRow("Governor", p.governor, mono = true)
                    DetailRow("Min", "${p.minMhz} MHz", mono = true)
                    DetailRow("Max", "${p.maxMhz} MHz", mono = true)
                    Text(
                        p.note,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.tertiary,
                    )
                }
            }
        }
    }
}
