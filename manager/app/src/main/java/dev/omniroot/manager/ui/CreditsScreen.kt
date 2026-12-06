package dev.omniroot.manager.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

private data class Credit(val what: String, val from: String, val licence: String)

private val CREDITS = listOf(
    Credit("Module format, /data/adb layout, script contract", "Magisk", "GPL-3.0"),
    Credit("Magic mount engine, built-in Zygisk, patch-any-image UX", "Magisk", "GPL-3.0"),
    Credit("Per-app App Profile (uid/gid/caps/SELinux), LKM mode", "KernelSU", "GPL-2.0 / GPL-3.0+"),
    Credit("Kernel binary patching, KPM, SELinux bypass", "APatch", "GPL-3.0"),
    Credit("SUSFS integration points", "KernelSU Next / SukiSU Ultra", "GPL-2.0 / GPL-3.0"),
    Credit("SuperKey — deliberately NOT used", "APatch", "—"),
)

@Composable
fun ApacheCreditsScreen(modifier: Modifier = Modifier) {
    LazyColumn(
        modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("What this is", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "omniroot merges three root solutions into one project: a single " +
                            "daemon, one state directory, one module contract, one manager, " +
                            "and a swappable privilege backend. A device gets the best " +
                            "backend its kernel supports — the manager does not care which.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
        item {
            Text(
                "Provenance",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 4.dp),
            )
        }
        items(CREDITS) { c ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(c.what, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "${c.from}  ·  ${c.licence}",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Licence split", style = MaterialTheme.typography.titleSmall)
                    Text(
                        "Kernel-side code: GPL-2.0-only. Everything else: GPL-3.0-or-later. " +
                            "This mirrors upstream provenance so modified kernel code stays " +
                            "redistributable on the same terms.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        "Not affiliated with Magisk, KernelSU or APatch.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}
