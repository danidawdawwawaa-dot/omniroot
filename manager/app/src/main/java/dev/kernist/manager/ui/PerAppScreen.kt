package dev.kernist.manager.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * One row per installed app: does it have root, does it see a clean device,
 * and what can actually be enforced for it.
 *
 * This is the screen the three separate dials (Apps = grants, Hiding =
 * denylist) were missing. A gamer deciding whether a game or a banking app will
 * work needs all three answers *for that app* on one line, not three screens.
 *
 * Every row is a real decision from the engine, never a badge: `root` is the
 * grant database, `hidden` is the denylist, and `verdict` is computed from those
 * two facts plus whether the profile covers the vectors that matter.
 */
@Composable
fun PerAppScreen(
    client: KernistClient,
    onMessage: (UiMessage) -> Unit,
    modifier: Modifier = Modifier,
) {
    var apps by remember { mutableStateOf<List<AppRow>?>(null) }
    var filter by remember { mutableStateOf("") }
    var onlyTouched by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val context = androidx.compose.ui.platform.LocalContext.current

    suspend fun reload() {
        runCatching {
            val grants = client.grants().associateBy { it.pkg }
            val denied = client.deniedPackages().toSet()
            val plan = client.hideStatus()
            val labelOf = withContext(Dispatchers.IO) {
                runCatching {
                    context.packageManager.getInstalledPackages(0)
                        .mapNotNull { pi ->
                            val ai = pi.applicationInfo ?: return@mapNotNull null
                            pi.packageName to context.packageManager
                                .getApplicationLabel(ai).toString()
                        }
                        .toMap()
                }.getOrDefault(emptyMap())
            }
            val packages = (grants.keys + denied + labelOf.keys).sorted()
            apps = packages.map { pkg ->
                val uid = withContext(Dispatchers.IO) {
                    runCatching { context.packageManager.getPackageUid(pkg, 0) }.getOrNull()
                }
                AppRow(
                    pkg = pkg,
                    label = labelOf[pkg] ?: pkg,
                    uid = uid,
                    granted = pkg in grants,
                    denied = pkg in denied,
                    profile = plan.profile,
                    vectors = plan.vectors,
                    enforcing = plan.enforcing,
                    installed = pkg in labelOf,
                )
            }
        }.onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
    }

    LaunchedEffect(Unit) { reload() }

    Column(modifier.fillMaxSize()) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp)) {
            OutlinedTextField(
                value = filter,
                onValueChange = { filter = it },
                label = { Text("Find an app") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.padding(top = 6.dp),
            ) {
                FilterChip(
                    selected = onlyTouched,
                    onClick = { onlyTouched = !onlyTouched },
                    label = { Text("Only root/hidden") },
                )
                Text(
                    "hiding: ${apps?.firstOrNull()?.profile ?: "?"}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        val list = apps
        when {
            list == null -> EmptyState("Loading", "reading apps, grants and denylist…",
                                       OmniIcons.Apps, Modifier.weight(1f))
            else -> {
                val shown = list
                    .filter { filter.isBlank() || it.label.contains(filter, true) || it.pkg.contains(filter, true) }
                    .filter { !onlyTouched || it.granted || it.denied }
                if (shown.isEmpty()) {
                    EmptyState(
                        "No matching apps",
                        if (onlyTouched) "Nothing has root or a denylist entry yet."
                        else "Type a different name.",
                        OmniIcons.Apps, Modifier.weight(1f),
                    )
                } else {
                    LazyColumn(
                        Modifier.weight(1f),
                        contentPadding = PaddingValues(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(shown, key = { it.pkg }) { a ->
                            Card(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Row(
                                        Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Column(Modifier.weight(1f)) {
                                            Text(a.label, style = MaterialTheme.typography.titleSmall)
                                            Text(
                                                a.pkg,
                                                style = MaterialTheme.typography.labelSmall,
                                                fontFamily = FontFamily.Monospace,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                        Text(
                                            a.verdict(),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = if (a.isProtected()) MaterialTheme.colorScheme.primary
                                            else MaterialTheme.colorScheme.tertiary,
                                        )
                                    }
                                    Row(
                                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Chip(if (a.granted) "root" else "no root",
                                             if (a.granted) MaterialTheme.colorScheme.primary
                                             else MaterialTheme.colorScheme.outline)
                                        Chip(if (a.denied) "hidden" else "visible",
                                             if (a.denied) MaterialTheme.colorScheme.primary
                                             else MaterialTheme.colorScheme.tertiary)
                                        if (a.uid != null) Chip("uid ${a.uid}", MaterialTheme.colorScheme.secondary)
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        TextButton(
                                            enabled = !busy && a.uid != null,
                                            onClick = {
                                                val uid = a.uid ?: return@TextButton
                                                scope.launch {
                                                    busy = true
                                                    runCatching {
                                                        if (a.granted) client.revoke(a.pkg)
                                                        else client.grant(a.pkg, uid, "", emptyList())
                                                    }.onSuccess {
                                                        onMessage(UiMessage(if (a.granted) "Revoked ${a.pkg}" else "Granted root to ${a.pkg}"))
                                                        reload()
                                                    }.onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                                    busy = false
                                                }
                                            },
                                        ) { Text(if (a.granted) "Unroot" else "Root") }
                                        TextButton(
                                            enabled = !busy,
                                            onClick = {
                                                scope.launch {
                                                    busy = true
                                                    runCatching { client.deny(a.pkg, !a.denied) }
                                                        .onSuccess { reload() }
                                                        .onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                                    busy = false
                                                }
                                            },
                                        ) { Text(if (a.denied) "Unhide" else "Hide") }
                                        // One tap does what a gamer actually wants before a
                                        // session: strongest profile + deny this app. Two
                                        // separate screens otherwise, and a half-done setup
                                        // is the difference between a game launching and a
                                        // "device is rooted" screen.
                                        TextButton(
                                            enabled = !busy && !a.isProtected(),
                                            onClick = {
                                                scope.launch {
                                                    busy = true
                                                    runCatching {
                                                        client.setHideProfile("maximum")
                                                        client.deny(a.pkg, true)
                                                    }.onSuccess {
                                                        onMessage(UiMessage("${a.label}: max hiding"))
                                                        reload()
                                                    }.onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                                                    busy = false
                                                }
                                            },
                                        ) { Text("Protect") }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private data class AppRow(
    val pkg: String,
    val label: String,
    val uid: Int?,
    val granted: Boolean,
    val denied: Boolean,
    val profile: String,
    val vectors: List<String>,
    val enforcing: Boolean,
    val installed: Boolean,
) {
    /**
     * What this app should expect, in one sentence.
     *
     * Deliberately conservative: "protected" needs the app to be hidden *and*
     * the profile to cover the vectors anti-cheat actually checks. A hidden app
     * under profile `none` would be a lie, because nothing is suppressed.
     */
    fun verdict(): String = when {
        denied && enforcing && "mounts" in vectors && "maps" in vectors &&
            "procs" in vectors -> "protected"
        denied && !enforcing -> "hidden, profile not enforcing"
        denied -> "hidden, partial vectors"
        granted -> "root, visible"
        else -> "plain app"
    }

    fun isProtected(): Boolean = verdict() == "protected"
}
