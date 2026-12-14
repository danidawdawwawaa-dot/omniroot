package dev.kernist.manager.ui

import androidx.compose.foundation.Image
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
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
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
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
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
    var icons by remember { mutableStateOf<Map<String, ImageBitmap>>(emptyMap()) }
    var filter by remember { mutableStateOf("") }
    var onlyTouched by remember { mutableStateOf(false) }
    var gamesOnly by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var bulkProgress by remember { mutableStateOf<String?>(null) }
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
            // Icons are the one thing that makes a 200-row list usable: a
            // gamer recognises the game by its tile, not by "com.supercell...".
            // Loaded once per reload, and a failed icon is simply absent.
            icons = withContext(Dispatchers.IO) {
                labelOf.keys.mapNotNull { pkg ->
                    runCatching {
                        val d = context.packageManager.getApplicationIcon(pkg)
                        val bmp = if (d is android.graphics.drawable.BitmapDrawable) d.bitmap
                        else {
                            val b = android.graphics.Bitmap.createBitmap(
                                d.intrinsicWidth.coerceAtLeast(1),
                                d.intrinsicHeight.coerceAtLeast(1),
                                android.graphics.Bitmap.Config.ARGB_8888,
                            )
                            val c = android.graphics.Canvas(b)
                            d.setBounds(0, 0, c.width, c.height)
                            d.draw(c)
                            b
                        }
                        pkg to bmp.asImageBitmap()
                    }.getOrNull()
                }.toMap()
            }
            val packages = (grants.keys + denied + labelOf.keys).sorted()
            apps = packages.map { pkg ->
                val info = withContext(Dispatchers.IO) {
                    runCatching { context.packageManager.getApplicationInfo(pkg, 0) }.getOrNull()
                }
                AppRow(
                    pkg = pkg,
                    label = labelOf[pkg] ?: pkg,
                    uid = info?.uid,
                    granted = pkg in grants,
                    denied = pkg in denied,
                    profile = plan.profile,
                    vectors = plan.vectors,
                    uncovered = plan.uncovered,
                    enforcing = plan.enforcing,
                    installed = pkg in labelOf,
                    // The system's own category is the honest source: a game
                    // declares android:appCategory="game", so this is a fact
                    // about the APK rather than a guess from its package name.
                    game = info?.category == android.content.pm.ApplicationInfo.CATEGORY_GAME,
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
                FilterChip(
                    selected = gamesOnly,
                    onClick = { gamesOnly = !gamesOnly },
                    label = { Text("Games") },
                )
                Text(
                    "hiding: ${apps?.firstOrNull()?.profile ?: "?"}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            // Compact status line: protected / games / total. Tells a gamer
            // at a glance whether their session is ready.
            val gamesTotal = apps?.count { it.game } ?: 0
            val gamesProtected = apps?.count { it.game && it.isProtected() } ?: 0
            val allProtected = apps?.count { it.isProtected() } ?: 0
            if (gamesTotal > 0) {
                Text(
                    "protected: $allProtected total · $gamesProtected / $gamesTotal games",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
            // One action for every game that is not protected yet. A gamer
            // with 30 installed games should not have to tap Protect 30 times,
            // and the profile is set once, not per app.
            val unprotectedGames = apps?.count { it.game && !it.isProtected() } ?: 0
            if (unprotectedGames > 0) {
                TextButton(
                    enabled = !busy,
                    modifier = Modifier.padding(top = 2.dp),
                    onClick = {
                        scope.launch {
                            busy = true
                            var done = 0
                            var failed = 0
                            runCatching {
                                client.setHideProfile("maximum")
                                val targets = apps.orEmpty()
                                    .filter { it.game && !it.isProtected() }
                                for (g in targets) {
                                    bulkProgress = "${g.label} ($done/${targets.size})"
                                    runCatching { client.deny(g.pkg, true) }
                                        .onSuccess { done++ }
                                        .onFailure { failed++ }
                                }
                            }.onFailure { onMessage(UiMessage(it.message ?: "failed", true)) }
                            bulkProgress = null
                            busy = false
                            onMessage(
                                UiMessage(
                                    if (failed == 0) "Protected $done games"
                                    else "Protected $done games, $failed failed",
                                    failed > 0,
                                ),
                            )
                            reload()
                        }
                    },
                ) {
                    Text(
                        bulkProgress ?: "Protect all $unprotectedGames games",
                        style = MaterialTheme.typography.labelMedium,
                    )
                }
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
                    .filter { !gamesOnly || it.game }
                if (shown.isEmpty()) {
                    EmptyState(
                        "No matching apps",
                        when {
                            gamesOnly -> "No installed app declares the game category."
                            onlyTouched -> "Nothing has root or a denylist entry yet."
                            else -> "Type a different name."
                        },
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
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        ) {
                                            val icon = icons[a.pkg]
                                            if (icon != null) {
                                                Image(
                                                    icon,
                                                    contentDescription = null,
                                                    modifier = Modifier.size(28.dp),
                                                )
                                            } else {
                                                Icon(
                                                    OmniIcons.Apps,
                                                    contentDescription = null,
                                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    modifier = Modifier.size(28.dp),
                                                )
                                            }
                                            Column {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    Text(a.label, style = MaterialTheme.typography.titleSmall)
                                                    if (a.game) {
                                                        Text(
                                                            "  game",
                                                            style = MaterialTheme.typography.labelSmall,
                                                            color = MaterialTheme.colorScheme.secondary,
                                                        )
                                                    }
                                                }
                                                Text(
                                                    a.pkg,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontFamily = FontFamily.Monospace,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                )
                                            }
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
    val uncovered: List<String>,
    val enforcing: Boolean,
    val installed: Boolean,
    val game: Boolean = false,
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
        denied -> "hidden, still leaks " + uncovered.joinToString(", ")
        granted -> "root, visible"
        else -> "plain app"
    }

    fun isProtected(): Boolean = verdict() == "protected"
}
