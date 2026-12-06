package dev.omniroot.manager

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val client = OmnirootClient()
        setContent { MaterialTheme { OmnirootApp(client) } }
    }
}

private enum class Tab(val label: String) {
    Home("Status"), Modules("Modules"), Apps("Apps"), Kpm("KPM")
}

@Composable
fun OmnirootApp(client: OmnirootClient) {
    var tab by remember { mutableStateOf(Tab.Home) }
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.weight(1f)) {
            when (tab) {
                Tab.Home -> HomeScreen(client)
                Tab.Modules -> ModulesScreen(client)
                Tab.Apps -> AppsScreen(client)
                Tab.Kpm -> KpmScreen(client)
            }
        }
        NavigationBar {
            Tab.values().forEach { t ->
                NavigationBarItem(
                    selected = tab == t,
                    onClick = { tab = t },
                    icon = {},
                    label = { Text(t.label) },
                )
            }
        }
    }
}

@Composable
private fun HomeScreen(client: OmnirootClient) {
    var backend by remember { mutableStateOf("...") }
    var caps by remember { mutableStateOf<OmnirootClient.Capabilities?>(null) }
    var plan by remember { mutableStateOf("") }

    LaunchedEffect(Unit) {
        backend = client.backend().id
        caps = runCatching { client.capabilities() }.getOrNull()
        plan = runCatching { client.mountPlan() }.getOrElse { it.message ?: "" }
    }

    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Backend: $backend", style = MaterialTheme.typography.titleMedium)
                Text(
                    when (backend) {
                        "app_profile" -> "KernelSU model — per-app control enforced in kernel"
                        "kernelpatch" -> "APatch model — kernel binary patched, KPM available"
                        else -> "Magisk model — userspace enforcement (works on any kernel)"
                    },
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        caps?.let { c ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text("Capabilities", style = MaterialTheme.typography.titleSmall)
                    CapRow("grant in kernel", c.grant)
                    CapRow("per-app profile", c.profile)
                    CapRow("per-app hide", c.hide)
                    CapRow("KPM", c.kpm)
                    CapRow("ephemeral auth (no SuperKey)", c.ephemeralKey)
                    CapRow("Zygisk in core", c.zygoteHook)
                }
            }
        }
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Mount plan", style = MaterialTheme.typography.titleSmall)
                Text(plan, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun CapRow(label: String, has: Boolean) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label)
        Text(if (has) "yes" else "no")
    }
}

@Composable
private fun ModulesScreen(client: OmnirootClient) {
    var mods by remember { mutableStateOf<List<OmnirootClient.Module>?>(null) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) { mods = runCatching { client.modules() }.getOrNull() }

    val list = mods
    if (list == null) {
        CircularProgressIndicator(Modifier.padding(32.dp))
        return
    }
    LazyColumn(Modifier.padding(12.dp)) {
        items(list, key = { it.id }) { m ->
            Card(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                Row(
                    Modifier.fillMaxWidth().padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(m.name, style = MaterialTheme.typography.titleSmall)
                        Text("${m.id} · v${m.version}", style = MaterialTheme.typography.bodySmall)
                        if (m.mountPoints.isNotEmpty()) {
                            Text("mounts: ${m.mountPoints.joinToString()}",
                                 style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    Switch(
                        checked = m.enabled,
                        onCheckedChange = { on ->
                            scope.launch {
                                client.setModuleEnabled(m.id, on)
                                mods = runCatching { client.modules() }.getOrNull()
                            }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun AppsScreen(client: OmnirootClient) {
    var grants by remember { mutableStateOf<List<OmnirootClient.Grant>?>(null) }
    LaunchedEffect(Unit) { grants = runCatching { client.grants() }.getOrNull() }

    val list = grants
    if (list == null) {
        CircularProgressIndicator(Modifier.padding(32.dp))
        return
    }
    if (list.isEmpty()) {
        Text("No apps granted root.", Modifier.padding(16.dp))
        return
    }
    LazyColumn(Modifier.padding(12.dp)) {
        items(list, key = { it.pkg }) { g ->
            Card(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                Column(Modifier.padding(16.dp)) {
                    Text(g.pkg, style = MaterialTheme.typography.titleSmall)
                    Text("uid ${g.uid}", style = MaterialTheme.typography.bodySmall)
                    if (g.selinux.isNotEmpty()) {
                        Text("selinux ${g.selinux}", style = MaterialTheme.typography.bodySmall)
                    }
                    if (g.caps.isNotEmpty()) {
                        Text("caps ${g.caps.joinToString()}", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}

@Composable
private fun KpmScreen(client: OmnirootClient) {
    var backend by remember { mutableStateOf("...") }
    LaunchedEffect(Unit) { backend = client.backend().id }

    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Kernel modules", style = MaterialTheme.typography.titleMedium)
        if (backend == "kernelpatch") {
            Text("KPM available on this device (backend: kernelpatch).",
                 style = MaterialTheme.typography.bodySmall)
        } else {
            Text(
                "KPM requires the kernelpatch backend. This device is on $backend, " +
                "so kernel modules cannot be loaded (ADR-003).",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
