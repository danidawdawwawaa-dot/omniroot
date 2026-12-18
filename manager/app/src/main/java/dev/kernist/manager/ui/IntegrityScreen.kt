package dev.kernist.manager.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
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
 * Play Integrity and bootloader state: what each verdict level needs, and the
 * boot props kernist spoofs so an unlocked bootloader still reads as locked.
 *
 * Honest like the rest of the app: the plan is what *would* satisfy each
 * level; `applied` stays false until the kernel enforces the hide profile and
 * the prop overrides at boot.
 */
@Composable
fun IntegrityScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var plan by remember { mutableStateOf<KernistClient.IntegrityPlan?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    suspend fun reload() {
        runCatching { plan = client.integrityStatus() }
            .onFailure { onMessage(UiMessage(it.message ?: "integrity unavailable", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Play Integrity levels")
                Text(
                    "What Google's Play Integrity check requires at each verdict. A " +
                        "rooted phone with an unlocked bootloader can reach basic and " +
                        "device once root is hidden and the boot props below are " +
                        "spoofed; strong needs hardware attestation.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val p = plan
                if (p == null) {
                    Text("measuring…", style = MaterialTheme.typography.bodySmall)
                } else {
                    for ((level, reqs) in p.levels) {
                        Text(
                            level.replaceFirstChar { it.uppercase() },
                            style = MaterialTheme.typography.titleSmall,
                            modifier = Modifier.padding(top = 4.dp),
                        )
                        for (r in reqs) {
                            Text(
                                "• $r",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                    }
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("Bootloader protection")
                Text(
                    "Boot props that leak an unlocked bootloader. kernist spoofs these " +
                        "at boot so the device reads as locked and verified even though " +
                        "the bootloader is open.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val props = plan?.bootloader ?: Secure.BOOTLOADER_CHECKS
                for ((prop, value) in props) {
                    DetailRow(prop, value, mono = true)
                }
            }
        }

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionHeader("How it connects")
                val p = plan
                if (p != null) {
                    Text(
                        "Hide profile: ${p.hideProfile.profile} " +
                            "(${p.hideProfile.vectors.size} of ${Secure.HIDE_VECTORS.size} vectors)",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        if (p.applied) "Enforced on this device."
                        else "Plan only — not enforced yet. ${p.note}",
                        style = MaterialTheme.typography.bodySmall,
                        color = if (p.applied) MaterialTheme.colorScheme.primary
                        else MaterialTheme.colorScheme.tertiary,
                    )
                }
                Button(
                    onClick = {
                        scope.launch {
                            busy = true
                            reload()
                            busy = false
                        }
                    },
                    enabled = !busy,
                ) { Text(if (busy) "Re-checking…" else "Re-check integrity") }
            }
        }
    }
}