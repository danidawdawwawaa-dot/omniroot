package dev.omniroot.manager.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// The palette is derived from the three upstreams this project merges:
// Magisk green, KernelSU blue, APatch orange.
private val MagiskGreen = Color(0xFF00AF9C)
private val KernelBlue = Color(0xFF3D7BFF)
private val ApatchOrange = Color(0xFFFF7A2F)

private val DarkColors = darkColorScheme(
    primary = MagiskGreen,
    onPrimary = Color(0xFF00201C),
    primaryContainer = Color(0xFF005046),
    onPrimaryContainer = Color(0xFF6FF7E4),
    secondary = KernelBlue,
    onSecondary = Color(0xFF001A41),
    secondaryContainer = Color(0xFF002E6B),
    onSecondaryContainer = Color(0xFFD8E2FF),
    tertiary = ApatchOrange,
    onTertiary = Color(0xFF331200),
    tertiaryContainer = Color(0xFF4F2000),
    onTertiaryContainer = Color(0xFFFFDBC7),
    error = Color(0xFFFFB4AB),
    background = Color(0xFF0F1413),
    onBackground = Color(0xFFDEE4E1),
    surface = Color(0xFF0F1413),
    onSurface = Color(0xFFDEE4E1),
    surfaceVariant = Color(0xFF3F4946),
    onSurfaceVariant = Color(0xFFBEC9C5),
    outline = Color(0xFF889390),
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF00695C),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF6FF7E4),
    onPrimaryContainer = Color(0xFF00201C),
    secondary = Color(0xFF1B4EA8),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFD8E2FF),
    onSecondaryContainer = Color(0xFF001A41),
    tertiary = Color(0xFF9A4500),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFFDBC7),
    onTertiaryContainer = Color(0xFF331200),
    background = Color(0xFFFAFDFB),
    onBackground = Color(0xFF191C1B),
    surface = Color(0xFFFAFDFB),
    onSurface = Color(0xFF191C1B),
    surfaceVariant = Color(0xFFDBE5E1),
    onSurfaceVariant = Color(0xFF3F4946),
    outline = Color(0xFF6F7976),
)

/**
 * Colour per *provider*, so a layer's origin reads at a glance. The three
 * upstreams each keep their identity, and the merged stack shows all three
 * colours side by side — which is the visual point of the merge.
 */
fun providerColor(id: String, dark: Boolean = false): Color = when (id) {
    "ksu" -> if (dark) Color(0xFF9DB9FF) else KernelBlue
    "apatch" -> if (dark) Color(0xFFFFB68C) else ApatchOrange
    "magisk" -> if (dark) Color(0xFF7AF7C8) else Color(0xFF00897B)
    else -> if (dark) Color(0xFF6FF7E4) else Color(0xFF00695C)
}

/** Colour for a composition mode chip. */
fun modeColor(mode: String, dark: Boolean = false): Color = when (mode) {
    "merged" -> if (dark) Color(0xFF6FF7E4) else Color(0xFF00695C)
    "partial" -> if (dark) Color(0xFFE8C07A) else Color(0xFF8D6E00)
    "single" -> if (dark) Color(0xFFB8C4C0) else Color(0xFF5C6B67)
    else -> if (dark) Color(0xFFFFB4AB) else Color(0xFFB3261E)
}

@Composable
fun OmnirootTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
