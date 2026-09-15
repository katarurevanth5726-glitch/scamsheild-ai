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
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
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
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantPurple
import com.example.ui.theme.LocalAppColors
import com.example.ui.theme.RiskAmberCaution
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.viewmodel.SettingsViewModel

@Composable
fun SettingsMainScreen(
    settingsViewModel: SettingsViewModel,
    onNavigateBack: () -> Unit,
    onNavigateToLanguage: () -> Unit,
    onNavigateToPrivacy: () -> Unit,
    onNavigateToAppearance: () -> Unit,
    onNavigateToNotifications: () -> Unit,
    onNavigateToPermissions: () -> Unit,
    onNavigateToVoice: () -> Unit,
    onNavigateToAbout: () -> Unit,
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
            .testTag("settings_main_screen")
    ) {
        // Top Header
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
                    .testTag("settings_back_btn")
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
                    text = settingsViewModel.getString(LocalizationManager.Key.SETTINGS_TITLE),
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = colors.textPrimary
                )
                Text(
                    text = settingsViewModel.getString(LocalizationManager.Key.SETTINGS_SUBTITLE),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textMuted
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Section Cards
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {

            // 1. Language
            SettingsSectionCard(
                icon = Icons.Default.Language,
                iconTint = ElegantBlueBright,
                title = settingsViewModel.getString(LocalizationManager.Key.SECTION_LANGUAGE),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SECTION_LANGUAGE_DESC),
                trailingBadge = "${uiState.currentLanguage.flagEmoji} ${uiState.currentLanguage.nativeName}",
                onClick = onNavigateToLanguage,
                testTag = "setting_item_language"
            )

            // 2. Privacy & Security
            SettingsSectionCard(
                icon = Icons.Default.Security,
                iconTint = RiskEmeraldSafe,
                title = settingsViewModel.getString(LocalizationManager.Key.SECTION_PRIVACY),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SECTION_PRIVACY_DESC),
                trailingBadge = "Active",
                onClick = onNavigateToPrivacy,
                testTag = "setting_item_privacy"
            )

            // 3. Appearance
            SettingsSectionCard(
                icon = Icons.Default.DarkMode,
                iconTint = ElegantPurple,
                title = settingsViewModel.getString(LocalizationManager.Key.SECTION_APPEARANCE),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SECTION_APPEARANCE_DESC),
                trailingBadge = uiState.settings.themeMode.displayName,
                onClick = onNavigateToAppearance,
                testTag = "setting_item_appearance"
            )

            // 4. Notifications
            SettingsSectionCard(
                icon = Icons.Default.Notifications,
                iconTint = RiskAmberCaution,
                title = settingsViewModel.getString(LocalizationManager.Key.SECTION_NOTIFICATIONS),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SECTION_NOTIFICATIONS_DESC),
                trailingBadge = if (uiState.settings.notificationsEnabled) "ON" else "OFF",
                onClick = onNavigateToNotifications,
                testTag = "setting_item_notifications"
            )

            // 5. Permissions
            SettingsSectionCard(
                icon = Icons.Default.Shield,
                iconTint = ElegantBluePrimary,
                title = settingsViewModel.getString(LocalizationManager.Key.SECTION_PERMISSIONS),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SECTION_PERMISSIONS_DESC),
                trailingBadge = "Manage",
                onClick = onNavigateToPermissions,
                testTag = "setting_item_permissions"
            )

            // 6. Voice Assistant
            SettingsSectionCard(
                icon = Icons.Default.Mic,
                iconTint = ElegantBlueBright,
                title = settingsViewModel.getString(LocalizationManager.Key.SECTION_VOICE),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SECTION_VOICE_DESC),
                trailingBadge = if (uiState.settings.voiceAssistantEnabled) "Enabled" else "Disabled",
                onClick = onNavigateToVoice,
                testTag = "setting_item_voice"
            )

            // 7. About
            SettingsSectionCard(
                icon = Icons.Default.Info,
                iconTint = colors.textMuted,
                title = settingsViewModel.getString(LocalizationManager.Key.SECTION_ABOUT),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SECTION_ABOUT_DESC),
                trailingBadge = "v1.0.0",
                onClick = onNavigateToAbout,
                testTag = "setting_item_about"
            )
        }

        Spacer(modifier = Modifier.height(28.dp))

        // Security Status Banner
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surfaceElevated)
                .border(1.dp, colors.border, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(RiskEmeraldSafe.copy(alpha = 0.15f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Default.Shield,
                        contentDescription = null,
                        tint = RiskEmeraldSafe,
                        modifier = Modifier.size(22.dp)
                    )
                }

                Spacer(modifier = Modifier.width(12.dp))

                Column {
                    Text(
                        text = "ScamShield Guard Active",
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Bold),
                        color = colors.textPrimary
                    )
                    Text(
                        text = "All preferences are saved locally on device.",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textMuted
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}

@Composable
fun SettingsSectionCard(
    icon: ImageVector,
    iconTint: Color,
    title: String,
    subtitle: String,
    trailingBadge: String? = null,
    onClick: () -> Unit,
    testTag: String
) {
    val colors = LocalAppColors.current

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(colors.surface)
            .border(1.dp, colors.border, RoundedCornerShape(16.dp))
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
                Box(
                    modifier = Modifier
                        .size(42.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(iconTint.copy(alpha = 0.15f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = iconTint,
                        modifier = Modifier.size(22.dp)
                    )
                }

                Spacer(modifier = Modifier.width(14.dp))

                Column {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.SemiBold),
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

            Row(verticalAlignment = Alignment.CenterVertically) {
                if (trailingBadge != null) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(colors.surfaceElevated)
                            .padding(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Text(
                            text = trailingBadge,
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Medium),
                            color = colors.textSecondary
                        )
                    }
                    Spacer(modifier = Modifier.width(6.dp))
                }

                Icon(
                    imageVector = Icons.Default.ChevronRight,
                    contentDescription = null,
                    tint = colors.textMuted,
                    modifier = Modifier.size(20.dp)
                )
            }
        }
    }
}
