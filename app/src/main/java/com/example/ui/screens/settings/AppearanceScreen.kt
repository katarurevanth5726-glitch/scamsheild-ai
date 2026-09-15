package com.example.ui.screens.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.BrightnessAuto
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.settings.LocalizationManager
import com.example.data.settings.ThemeMode
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantPurple
import com.example.ui.theme.LocalAppColors
import com.example.ui.theme.RiskAmberCaution
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.viewmodel.SettingsViewModel

@Composable
fun AppearanceScreen(
    settingsViewModel: SettingsViewModel,
    onNavigateBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    val uiState by settingsViewModel.uiState.collectAsState()
    val colors = LocalAppColors.current

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(colors.background)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("appearance_screen")
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(
                onClick = onNavigateBack,
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(colors.surfaceElevated)
                    .testTag("appearance_back_btn")
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = "Back",
                    tint = colors.textPrimary,
                    modifier = Modifier.size(20.dp)
                )
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column {
                Text(
                    text = settingsViewModel.getString(LocalizationManager.Key.APPEARANCE_TITLE),
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = colors.textPrimary
                )
                Text(
                    text = settingsViewModel.getString(LocalizationManager.Key.THEME_DESC),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textMuted
                )
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Theme Mode Options
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ThemeOptionCard(
                title = settingsViewModel.getString(LocalizationManager.Key.DARK_MODE),
                subtitle = "High-contrast cyber dark aesthetic (#050810) designed for low-light threat inspection",
                icon = Icons.Default.DarkMode,
                iconTint = ElegantPurple,
                isSelected = uiState.settings.themeMode == ThemeMode.DARK,
                onClick = { settingsViewModel.setThemeMode(ThemeMode.DARK) },
                previewBg = Color(0xFF050810),
                previewSurface = Color(0xFF161B2E),
                testTag = "theme_option_dark"
            )

            ThemeOptionCard(
                title = settingsViewModel.getString(LocalizationManager.Key.LIGHT_MODE),
                subtitle = "Crisp and clear high-contrast light theme (#F8FAFC) for daylight environments",
                icon = Icons.Default.LightMode,
                iconTint = RiskAmberCaution,
                isSelected = uiState.settings.themeMode == ThemeMode.LIGHT,
                onClick = { settingsViewModel.setThemeMode(ThemeMode.LIGHT) },
                previewBg = Color(0xFFF8FAFC),
                previewSurface = Color(0xFFFFFFFF),
                testTag = "theme_option_light"
            )

            ThemeOptionCard(
                title = settingsViewModel.getString(LocalizationManager.Key.SYSTEM_DEFAULT),
                subtitle = "Automatically follows your Android system night/day theme preferences",
                icon = Icons.Default.BrightnessAuto,
                iconTint = ElegantBlueBright,
                isSelected = uiState.settings.themeMode == ThemeMode.SYSTEM,
                onClick = { settingsViewModel.setThemeMode(ThemeMode.SYSTEM) },
                previewBg = Color(0xFF1E293B),
                previewSurface = Color(0xFF334155),
                testTag = "theme_option_system"
            )
        }
    }
}

@Composable
private fun ThemeOptionCard(
    title: String,
    subtitle: String,
    icon: ImageVector,
    iconTint: Color,
    isSelected: Boolean,
    onClick: () -> Unit,
    previewBg: Color,
    previewSurface: Color,
    testTag: String
) {
    val colors = LocalAppColors.current

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(if (isSelected) ElegantBluePrimary.copy(alpha = 0.12f) else colors.surface)
            .border(
                1.dp,
                if (isSelected) ElegantBlueBright else colors.border,
                RoundedCornerShape(16.dp)
            )
            .clickable { onClick() }
            .padding(16.dp)
            .testTag(testTag)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
            ) {
                // Mini theme preview icon
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(previewBg)
                        .border(1.dp, previewSurface, RoundedCornerShape(10.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = iconTint,
                        modifier = Modifier.size(24.dp)
                    )
                }

                Spacer(modifier = Modifier.width(14.dp))

                Column {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Bold),
                        color = colors.textPrimary
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textMuted,
                        lineHeight = 16.sp
                    )
                }
            }

            Spacer(modifier = Modifier.width(8.dp))

            if (isSelected) {
                Box(
                    modifier = Modifier
                        .size(24.dp)
                        .clip(CircleShape)
                        .background(RiskEmeraldSafe),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Default.Check,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(16.dp)
                    )
                }
            } else {
                Box(
                    modifier = Modifier
                        .size(24.dp)
                        .clip(CircleShape)
                        .border(1.dp, colors.border, CircleShape)
                )
            }
        }
    }
}
