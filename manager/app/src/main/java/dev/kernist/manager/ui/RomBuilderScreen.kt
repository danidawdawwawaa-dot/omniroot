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
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import dev.kernist.manager.core.Secure
import kotlinx.coroutines.launch

/**
 * Custom ROM maker and kernel maker.
 *
 * Both cards start from what this device actually is (props, kernel release,
 * arch read at runtime), let you pick a base/source, and generate the build
 * project on disk: the plan, the device metadata, and a build.sh that retries
 * each step so a flaky fetch cannot kill a long build.
 *
 * Honest like the rest of the app: `applied` is false on every plan, because
 * producing an actual image needs the Android build tree (ROM) or a toolchain
 * and ~10 GB (kernel), which are not on this machine (docs/scope.md).
 */
@Composable
fun RomBuilderScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var romBase by remember { mutableStateOf("stock") }
    var kernelSource by remember { mutableStateOf("stock") }
    var rom by remember { mutableStateOf<KernistClient.RomPlan?>(null) }
    var kernel by remember { mutableStateOf<KernistClient.KernelBuildPlan?>(null) }
    var busy by remember { mutableStateOf("") }
    var advanced by remember { mutableStateOf(emptyMap<String, String>()) }
    var showAdvanced by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    suspend fun previewRom() {
        runCatching { rom = client.romPlan(romBase, advanced) }
            .onFailure { onMessage(UiMessage(it.message ?: "rom plan unavailable", true)) }
    }

    suspend fun previewKernel() {
        runCatching { kernel = client.kernelBuildPlan(kernelSource, advanced) }
            .onFailure { onMessage(UiMessage(it.message ?: "kernel plan unavailable", true)) }
    }

    LaunchedEffect(Unit) {
        previewRom()
        previewKernel()
    }

    fun act(label: String, block: suspend () -> Unit) {
        scope.launch {
            busy = label
            runCatching { block() }
                .onSuccess { onMessage(UiMessage("$label done")) }
                .onFailure { onMessage(UiMessage(it.message ?: "$label failed", true)) }
            busy = ""
        }
    }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    SectionHeader("Advanced settings")
                    OutlinedButton(
                        onClick = { showAdvanced = !showAdvanced },
                        enabled = busy.isEmpty(),
                    ) { Text(if (showAdvanced) "hide" else "edit") }
                }
                Text(
                    "CPU/GPU governors and clock ranges, I/O scheduler, zram, " +
                        "swappiness, TCP congestion, clock exposure. Applied by a guarded " +
                        "tune.sh at boot and, for the kernel, compiled in via the config fragment.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (showAdvanced) {
                    for ((name, desc) in Secure.ADVANCED_SETTINGS) {
                        val val_ = advanced[name] ?: Secure.ADVANCED_DEFAULTS[name].orEmpty()
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedTextField(
                                value = val_,
                                onValueChange = { v -> advanced = advanced + (name to v) },
                                label = { Text(name, fontFamily = FontFamily.Monospace) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            Text(desc, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.weight(1f).padding(top = 12.dp))
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                advanced = emptyMap()
                                scope.launch { previewRom(); previewKernel() }
                            },
                            enabled = busy.isEmpty(),
                        ) { Text("reset defaults") }
                        Button(
                            onClick = {
                                act("apply settings") { previewRom(); previewKernel() }
                            },
                            enabled = busy.isEmpty(),
                        ) { Text("apply to plans") }
                    }
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Custom ROM maker")
                Text(
                    "Sees this device (model, codename, Android version, kernel) and " +
                        "builds a flashable-ROM project from a base you pick. The project " +
                        "lands on disk with a retrying build.sh.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val r = rom
                if (r == null) {
                    Text("reading device…", style = MaterialTheme.typography.bodySmall)
                } else {
                    for (k in listOf("ro.product.manufacturer", "ro.product.model", "ro.product.device",
                        "ro.build.version.release", "ro.kernel.version")) {
                        val v = r.device[k].orEmpty()
                        if (v.isNotEmpty()) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(k.removePrefix("ro."), fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall)
                                Text(v, fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                    Text(
                        "partitions: ${r.partitions.joinToString(", ")}",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text("Base", style = MaterialTheme.typography.labelMedium)
                for ((name, desc) in Secure.ROM_BASES) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                romBase = name
                                act("rom plan $name") { previewRom() }
                            },
                            enabled = busy.isEmpty(),
                        ) { Text(if (romBase == name) "• $name" else name) }
                        Text(desc, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f).padding(top = 12.dp))
                    }
                }
                if (romBase == "gsi") {
                    Text(
                        "GSI is the generic route, not a custom ROM: one system image " +
                            "boots on every Treble device using the device's own vendor " +
                            "and kernel. Pick a Treble-capable device, or it will not boot.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                Button(
                    onClick = { act("rom build") { rom = client.romBuild(romBase, advanced) } },
                    enabled = busy.isEmpty(),
                ) { Text(if (busy == "rom build") "Assembling…" else "Build project ($romBase)") }
                rom?.let {
                    if (it.project.isNotEmpty()) {
                        Text("project: ${it.project}", fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall)
                    }
                    Text(it.note, style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Custom kernel maker")
                Text(
                    "Anchored on the running kernel (release + arch read now), with the " +
                        "flags kernist itself needs. Generates the kernel project and its " +
                        "retrying build.sh.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val k = kernel
                if (k == null) {
                    Text("reading kernel…", style = MaterialTheme.typography.bodySmall)
                } else {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("running", fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall)
                        Text("${k.release} (${k.arch})", fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Text(
                        "flags: " + k.flags.entries.joinToString(" ") { "${it.key}=${it.value}" },
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        "targets: ${k.targets.joinToString(", ")} · jobs: ${k.jobs}",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text("Source", style = MaterialTheme.typography.labelMedium)
                for ((name, desc) in Secure.KERNEL_SOURCES) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                kernelSource = name
                                act("kernel plan $name") { previewKernel() }
                            },
                            enabled = busy.isEmpty(),
                        ) { Text(if (kernelSource == name) "• $name" else name) }
                        Text(desc, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f).padding(top = 12.dp))
                    }
                }
                if (kernelSource == "gki") {
                    Text(
                        "GKI is the generic route, not a custom kernel: one Image for " +
                            "every GKI device, with the branch chosen from this kernel's " +
                            "KMI so vendor modules still load.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                Button(
                    onClick = { act("kernel build") { kernel = client.kernelBuild(kernelSource, advanced) } },
                    enabled = busy.isEmpty(),
                ) { Text(if (busy == "kernel build") "Assembling…" else "Build project ($kernelSource)") }
                kernel?.let {
                    if (it.project.isNotEmpty()) {
                        Text("project: ${it.project}", fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall)
                    }
                    Text(it.note, style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}
