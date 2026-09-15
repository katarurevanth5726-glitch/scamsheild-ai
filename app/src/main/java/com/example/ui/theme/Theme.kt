package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

private val ElegantDarkColorScheme = darkColorScheme(
    primary = ElegantBluePrimary,
    onPrimary = Color.White,
    primaryContainer = ElegantBlueBright,
    onPrimaryContainer = Color.White,
    secondary = ElegantBlueLight,
    onSecondary = Color(0xFF002244),
    secondaryContainer = ElegantDarkSurfaceElevated,
    onSecondaryContainer = Color.White,
    tertiary = ElegantPurple,
    onTertiary = Color.White,
    background = ElegantDarkBg,
    onBackground = TextSlate100,
    surface = ElegantDarkSurface,
    onSurface = TextSlate100,
    surfaceVariant = ElegantDarkSurfaceElevated,
    onSurfaceVariant = TextSlate400,
    outline = ElegantDarkBorder,
    error = RiskRoseHigh,
    onError = Color.White
)

private val ElegantLightColorScheme = lightColorScheme(
    primary = ElegantBluePrimary,
    onPrimary = Color.White,
    primaryContainer = ElegantBlueBright,
    onPrimaryContainer = Color.White,
    secondary = ElegantBluePrimary,
    onSecondary = Color.White,
    secondaryContainer = ElegantLightSurfaceElevated,
    onSecondaryContainer = TextLightSlate900,
    tertiary = ElegantPurple,
    onTertiary = Color.White,
    background = ElegantLightBg,
    onBackground = TextLightSlate900,
    surface = ElegantLightSurface,
    onSurface = TextLightSlate900,
    surfaceVariant = ElegantLightSurfaceElevated,
    onSurfaceVariant = TextLightSlate700,
    outline = ElegantLightBorder,
    error = RiskRoseHigh,
    onError = Color.White
)

data class CustomAppColors(
    val isDark: Boolean,
    val background: Color,
    val surface: Color,
    val surfaceElevated: Color,
    val surfaceSubtle: Color,
    val navBg: Color,
    val border: Color,
    val borderSubtle: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color
)

val LocalAppColors = staticCompositionLocalOf {
    CustomAppColors(
        isDark = true,
        background = ElegantDarkBg,
        surface = ElegantDarkSurface,
        surfaceElevated = ElegantDarkSurfaceElevated,
        surfaceSubtle = ElegantDarkSurfaceSubtle,
        navBg = ElegantDarkNav,
        border = ElegantDarkBorder,
        borderSubtle = ElegantDarkBorderSubtle,
        textPrimary = TextSlate100,
        textSecondary = TextSlate300,
        textMuted = TextSlate500
    )
}

@Composable
fun MyApplicationTheme(
    darkTheme: Boolean = true,
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) ElegantDarkColorScheme else ElegantLightColorScheme

    val customColors = if (darkTheme) {
        CustomAppColors(
            isDark = true,
            background = ElegantDarkBg,
            surface = ElegantDarkSurface,
            surfaceElevated = ElegantDarkSurfaceElevated,
            surfaceSubtle = ElegantDarkSurfaceSubtle,
            navBg = ElegantDarkNav,
            border = ElegantDarkBorder,
            borderSubtle = ElegantDarkBorderSubtle,
            textPrimary = TextSlate100,
            textSecondary = TextSlate300,
            textMuted = TextSlate500
        )
    } else {
        CustomAppColors(
            isDark = false,
            background = ElegantLightBg,
            surface = ElegantLightSurface,
            surfaceElevated = ElegantLightSurfaceElevated,
            surfaceSubtle = ElegantLightSurfaceSubtle,
            navBg = ElegantLightNav,
            border = ElegantLightBorder,
            borderSubtle = ElegantLightBorderSubtle,
            textPrimary = TextLightSlate900,
            textSecondary = TextLightSlate700,
            textMuted = TextLightSlate500
        )
    }

    CompositionLocalProvider(LocalAppColors provides customColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = Typography,
            content = content
        )
    }
}
