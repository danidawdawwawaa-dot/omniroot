package dev.omniroot.manager.ui

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Extension
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material.icons.filled.Warning
import androidx.compose.ui.graphics.vector.ImageVector

/**
 * One place for the app's iconography so the drawer, bottom bar and cards stay
 * consistent. Material Icons Extended is a dependency of this module.
 */
object OmniIcons {
    val Status: ImageVector = Icons.Filled.Dashboard
    val Modules: ImageVector = Icons.Filled.Extension
    val Store: ImageVector = Icons.Filled.Storage
    val Apps: ImageVector = Icons.Filled.Security
    val Settings: ImageVector = Icons.Filled.Settings
    val Activity: ImageVector = Icons.Filled.History

    val Update: ImageVector = Icons.Filled.SystemUpdate
    val Refresh: ImageVector = Icons.Filled.Refresh
    val Ok: ImageVector = Icons.Filled.CheckCircle
    val Warn: ImageVector = Icons.Filled.Warning
    val Fail: ImageVector = Icons.Filled.Error
    val Build: ImageVector = Icons.Filled.Build
}
