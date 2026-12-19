// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import org.safeky.android.data.ThemeMode

private val LightColors = lightColorScheme(
    primary = Color(0xFF0B5F57),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFB7EBE1),
    onPrimaryContainer = Color(0xFF00201C),
    secondary = Color(0xFF4A635F),
    onSecondary = Color.White,
    background = Color(0xFFF6FAF8),
    onBackground = Color(0xFF0F1F1C),
    surface = Color(0xFFF6FAF8),
    onSurface = Color(0xFF0F1F1C),
    surfaceVariant = Color(0xFFDCE5E1),
    onSurfaceVariant = Color(0xFF3F4946),
    error = Color(0xFFBA1A1A),
    onError = Color.White,
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF8CD5C9),
    onPrimary = Color(0xFF003731),
    primaryContainer = Color(0xFF005048),
    onPrimaryContainer = Color(0xFFB7EBE1),
    secondary = Color(0xFFB1CCC6),
    onSecondary = Color(0xFF1C3532),
    background = Color(0xFF101414),
    onBackground = Color(0xFFE1E3E1),
    surface = Color(0xFF101414),
    onSurface = Color(0xFFE1E3E1),
    surfaceVariant = Color(0xFF3F4946),
    onSurfaceVariant = Color(0xFFBFC9C5),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
)

private val HighContrastColors = darkColorScheme(
    primary = Color(0xFFFFE100),
    onPrimary = Color.Black,
    primaryContainer = Color(0xFF332D00),
    onPrimaryContainer = Color(0xFFFFFFFF),
    secondary = Color(0xFF7DFFFF),
    onSecondary = Color.Black,
    background = Color.Black,
    onBackground = Color.White,
    surface = Color.Black,
    onSurface = Color.White,
    surfaceVariant = Color(0xFF1A1A1A),
    onSurfaceVariant = Color.White,
    outline = Color.White,
    error = Color(0xFFFF6B6B),
    onError = Color.Black,
)

@Composable
fun SafekyTheme(mode: ThemeMode, content: @Composable () -> Unit) {
    val dark = when (mode) {
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
        ThemeMode.HIGH_CONTRAST -> true
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    val colors = when (mode) {
        ThemeMode.HIGH_CONTRAST -> HighContrastColors
        else -> if (dark) DarkColors else LightColors
    }
    MaterialTheme(colorScheme = colors, content = content)
}
