package dev.kernist.manager

import android.os.Bundle
import java.io.File
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.kernist.manager.core.LocalState
import dev.kernist.manager.ui.ApacheCreditsScreen
import dev.kernist.manager.ui.ActivityScreen
import dev.kernist.manager.ui.AiScreen
import dev.kernist.manager.ui.ClockScreen
import dev.kernist.manager.ui.GamingScreen
import dev.kernist.manager.ui.AppsScreen
import dev.kernist.manager.ui.BootImageScreen
import dev.kernist.manager.ui.HidingScreen
import dev.kernist.manager.ui.GameModeScreen
import dev.kernist.manager.ui.RomBuilderScreen
import dev.kernist.manager.ui.IdentityScreen
import dev.kernist.manager.ui.RootRadarScreen
import dev.kernist.manager.ui.IntegrityScreen
import dev.kernist.manager.ui.TweaksScreen
import dev.kernist.manager.ui.SuperkeyScreen
import dev.kernist.manager.ui.ModulesScreen
import dev.kernist.manager.ui.OmniIcons
import dev.kernist.manager.ui.PerAppScreen
import dev.kernist.manager.ui.KernistTheme
import dev.kernist.manager.ui.SettingsScreen
import dev.kernist.manager.ui.StatusScreen
import dev.kernist.manager.ui.StoreScreen
import dev.kernist.manager.ui.UiMessage
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The in-app engine keeps every screen working when the daemon is absent
        // (stock device, or the app installed before kernist). It lives in
        // app-private storage because /data/adb is not writable without root.
        val local = LocalState(File(filesDir, "kernist-state"))
        val client = KernistClient(local = local)
        setContent {
            KernistTheme { KernistApp(client) }
        }
    }
}

/** Destinations, in the order they appear in the drawer. */
enum class Destination(
    val label: String,
    val hint: String,
    val icon: ImageVector,
    val inBottomBar: Boolean,
) {
    Status("Status", "Backend, capabilities, boot guard", OmniIcons.Status, true),
    Modules("Modules", "Installed modules", OmniIcons.Modules, true),
    Store("Store", "Browse and update modules", OmniIcons.Store, true),
    Apps("Apps", "Root grants and app profiles", OmniIcons.Apps, true),
    PerApp("Per-app", "Root, hiding and verdict for each app", OmniIcons.Apps, false),
    Boot("Boot image", "Inspect, patch and verify boot.img", OmniIcons.Build, false),
    Hiding("Hiding", "Denylist and what an app can see", OmniIcons.Hide, false),
    Identity("Identity", "What this device leaks, and what it claims", OmniIcons.Fingerprint, false),
    RootRadar("Root Radar", "Every way in, ranked, and what a root is worth", OmniIcons.Fingerprint, false),
    Integrity("Integrity", "Play Integrity levels and bootloader props", OmniIcons.Lock, false),
    Gaming("Gaming", "Performance profiles for games", OmniIcons.Gamepad, false),
    GameMode("Game Mode", "One-tap gaming optimization", OmniIcons.Gamepad, false),
    Builder("Builder", "Custom ROM maker and kernel maker", OmniIcons.Build, false),
    Clock("Clock", "CPU governor and frequency", OmniIcons.Clock, false),
    Tweaks("Tweaks", "Kernel/sysctl knobs", OmniIcons.Tune, false),
    Superkey("Superkey", "Per-boot authorisation secret", OmniIcons.Key, false),
    Activity("Activity", "Audit trail of every change", OmniIcons.Activity, false),
    Settings("Settings", "Backend, repositories, migration", OmniIcons.Settings, false),
    AI("AI", "Kernist assistant — hiding, modules, root", OmniIcons.Ai, false),
    Credits("Credits", "What this merges, and licences", OmniIcons.Build, false),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KernistApp(client: KernistClient) {
    var current by remember { mutableStateOf(Destination.Status) }
    val drawer = rememberDrawerState(DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }

    fun notify(msg: UiMessage) {
        scope.launch {
            snackbar.showSnackbar(msg.text)
        }
    }

    ModalNavigationDrawer(
        drawerState = drawer,
        drawerContent = {
            ModalDrawerSheet {
                // The sheet is not scrollable by itself, so on a short screen
                // (or in landscape) every destination below the fold -- Settings
                // included -- could not be reached at all.
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Column(Modifier.padding(20.dp)) {
                        Text(
                            "kernist",
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.headlineSmall,
                        )
                        Text(
                            "Magisk · KernelSU · APatch, merged",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Destination.entries.forEach { d ->
                        NavigationDrawerItem(
                            label = { Text(d.label) },
                            icon = { Icon(d.icon, contentDescription = null, Modifier.size(20.dp)) },
                            selected = current == d,
                            onClick = {
                                current = d
                                scope.launch { drawer.close() }
                            },
                            modifier = Modifier.padding(horizontal = 12.dp),
                        )
                        Text(
                            d.hint,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(start = 56.dp, bottom = 4.dp),
                        )
                    }
                }
            }
        },
    ) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text(current.label) },
                    navigationIcon = {
                        IconButton(onClick = { scope.launch { drawer.open() } }) {
                            Icon(OmniIcons.Menu, contentDescription = "Open menu")
                        }
                    },
                )
            },
            snackbarHost = { SnackbarHost(snackbar) },
            bottomBar = {
                NavigationBar {
                    Destination.entries.filter { it.inBottomBar }.forEach { d ->
                        NavigationBarItem(
                            selected = current == d,
                            onClick = { current = d },
                            icon = { Icon(d.icon, contentDescription = null) },
                            label = { Text(d.label) },
                        )
                    }
                }
            },
        ) { padding ->
            Row(Modifier.fillMaxSize().padding(padding)) {
                Column(Modifier.weight(1f)) {
                    when (current) {
                        Destination.Status -> StatusScreen(client, ::notify)
                        Destination.Modules -> ModulesScreen(client, ::notify)
                        Destination.Store -> StoreScreen(client, ::notify)
                        Destination.Apps -> AppsScreen(client, ::notify)
                        Destination.PerApp -> PerAppScreen(client, ::notify)
                        Destination.Boot -> BootImageScreen(client, ::notify)
                        Destination.Hiding -> HidingScreen(client, ::notify)
                        Destination.Identity -> IdentityScreen(client, ::notify)
                        Destination.RootRadar -> RootRadarScreen(client, ::notify)
                        Destination.Integrity -> IntegrityScreen(client, ::notify)
                        Destination.Gaming -> GamingScreen(client, ::notify)
                        Destination.GameMode -> GameModeScreen(client, ::notify)
                        Destination.Builder -> RomBuilderScreen(client, ::notify)
                        Destination.Clock -> ClockScreen(client, ::notify)
                        Destination.Tweaks -> TweaksScreen(client, ::notify)
                        Destination.Superkey -> SuperkeyScreen(client, ::notify)
                        Destination.Activity -> ActivityScreen(client, ::notify)
                        Destination.Settings -> SettingsScreen(client, ::notify)
                        Destination.AI -> AiScreen(client, ::notify)
                        Destination.Credits -> ApacheCreditsScreen()
                    }
                }
            }
        }
    }
}
