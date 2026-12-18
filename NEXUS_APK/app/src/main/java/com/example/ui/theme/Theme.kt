package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.unit.dp
import com.example.data.prefs.AppThemeStyle

internal val DarkGraphiteColorScheme = darkColorScheme(
    primary = DeepBlueAccent,
    onPrimary = Color.White,
    primaryContainer = SoftBlueTint,
    onPrimaryContainer = Color(0xFFDBEAFE),
    secondary = ElectricCyan,
    onSecondary = Color(0xFF081426),
    secondaryContainer = Color(0xFF1C2738),
    onSecondaryContainer = Color(0xFFBFDBFE),
    tertiary = StatusEmerald,
    onTertiary = Color(0xFF04261B),
    background = ObsidianBg,
    onBackground = TextPrimary,
    surface = SurfaceDark,
    onSurface = TextPrimary,
    surfaceVariant = CardSurface,
    onSurfaceVariant = TextSecondary,
    surfaceContainerLowest = Color(0xFF090B0E),
    surfaceContainerLow = SurfaceDark,
    surfaceContainer = CardSurface,
    surfaceContainerHigh = ElevatedSurface,
    surfaceContainerHighest = Color(0xFF2A303C),
    outline = SubtleOutline,
    outlineVariant = Color(0xFF20252E),
    error = StatusCrimson,
    onError = Color(0xFF1F0607),
    errorContainer = Color(0xFF3B1518),
    onErrorContainer = Color(0xFFFECACA)
)

internal val PureOledColorScheme = DarkGraphiteColorScheme.copy(
    background = PureOledBg,
    surface = PureOledSurface,
    surfaceVariant = PureOledCard,
    surfaceContainerLowest = PureOledBg,
    surfaceContainerLow = PureOledSurface,
    surfaceContainer = PureOledCard,
    surfaceContainerHigh = Color(0xFF1A1E26),
    surfaceContainerHighest = Color(0xFF242A35)
)

internal val LightGraphiteColorScheme = lightColorScheme(
    primary = LightPrimaryBlue,
    onPrimary = Color.White,
    primaryContainer = LightBlueContainer,
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = StatusBlueLight,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE0F2FE),
    onSecondaryContainer = Color(0xFF0C4A6E),
    tertiary = StatusEmeraldLight,
    onTertiary = Color.White,
    background = LightSlateBg,
    onBackground = LightTextPrimary,
    surface = LightSurface,
    onSurface = LightTextPrimary,
    surfaceVariant = LightElevatedSurface,
    onSurfaceVariant = LightTextSecondary,
    surfaceContainerLowest = LightSurface,
    surfaceContainerLow = LightCardSurface,
    surfaceContainer = LightSurface,
    surfaceContainerHigh = LightElevatedSurface,
    surfaceContainerHighest = Color(0xFFE2E8F0),
    outline = LightOutline,
    outlineVariant = Color(0xFFE2E8F0),
    error = StatusCrimsonLight,
    onError = Color.White,
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF7F1D1D)
)

fun colorSchemeForThemeStyle(themeStyle: AppThemeStyle): ColorScheme = when (themeStyle) {
    AppThemeStyle.DARK_CHARCOAL -> DarkGraphiteColorScheme
    AppThemeStyle.OLED_OBSIDIAN -> PureOledColorScheme
    AppThemeStyle.LIGHT_GRAPHITE -> LightGraphiteColorScheme
}

@Composable
fun nexusIsDarkTheme(): Boolean = MaterialTheme.colorScheme.background.luminance() < 0.5f

@Composable
fun nexusSuccessColor(): Color = if (nexusIsDarkTheme()) StatusEmerald else StatusEmeraldLight

@Composable
fun nexusWarningColor(): Color = if (nexusIsDarkTheme()) StatusAmber else StatusAmberLight

@Composable
fun nexusErrorColor(): Color = if (nexusIsDarkTheme()) StatusCrimson else StatusCrimsonLight

@Composable
fun nexusAccentColor(): Color = if (nexusIsDarkTheme()) ElectricCyan else StatusBlueLight

private val Remote296Shapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp)
)

@Composable
fun Remote296Theme(
    themeStyle: AppThemeStyle = AppThemeStyle.DARK_CHARCOAL,
    content: @Composable () -> Unit
) {
    val colorScheme = colorSchemeForThemeStyle(themeStyle)

    MaterialTheme(
        colorScheme = colorScheme,
        typography = Remote296Typography,
        shapes = Remote296Shapes,
        content = content
    )
}
