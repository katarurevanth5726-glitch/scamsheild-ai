package com.example.ui.screens.settings

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.NotificationsActive
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.settings.LocalizationManager
import com.example.ui.components.CyberButton
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.LocalAppColors
import com.example.ui.theme.RiskAmberCaution
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.viewmodel.SettingsViewModel

@Composable
fun NotificationSettingsScreen(
    settingsViewModel: SettingsViewModel,
    onNavigateBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    val uiState by settingsViewModel.uiState.collectAsState()
    val colors = LocalAppColors.current
    val context = LocalContext.current

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(colors.background)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("notification_settings_screen")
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
                    .testTag("notifs_back_btn")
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
                    text = settingsViewModel.getString(LocalizationManager.Key.NOTIFICATIONS_TITLE),
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = colors.textPrimary
                )
                Text(
                    text = "Alerts & Security Intelligence Delivery",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textMuted
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Main Notifications Master Switch
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surface)
                .border(
                    1.dp,
                    if (uiState.settings.notificationsEnabled) ElegantBlueBright else colors.border,
                    RoundedCornerShape(16.dp)
                )
                .padding(16.dp)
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
                            .background(
                                if (uiState.settings.notificationsEnabled)
                                    ElegantBluePrimary.copy(alpha = 0.2f)
                                else colors.surfaceElevated
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (uiState.settings.notificationsEnabled)
                                Icons.Default.NotificationsActive
                            else Icons.Default.Notifications,
                            contentDescription = null,
                            tint = if (uiState.settings.notificationsEnabled)
                                ElegantBlueBright
                            else colors.textMuted,
                            modifier = Modifier.size(24.dp)
                        )
                    }

                    Spacer(modifier = Modifier.width(14.dp))

                    Column {
                        Text(
                            text = settingsViewModel.getString(LocalizationManager.Key.ALLOW_NOTIFICATIONS),
                            style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Bold),
                            color = colors.textPrimary
                        )
                        Text(
                            text = if (uiState.settings.notificationsEnabled) "All alert channels enabled" else "All notifications silenced",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textMuted
                        )
                    }
                }

                Switch(
                    checked = uiState.settings.notificationsEnabled,
                    onCheckedChange = { settingsViewModel.setNotificationsEnabled(it) },
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = Color.White,
                        checkedTrackColor = ElegantBluePrimary,
                        uncheckedThumbColor = colors.textMuted,
                        uncheckedTrackColor = colors.surfaceElevated
                    ),
                    modifier = Modifier.testTag("master_notifications_switch")
                )
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Sub-Channels (Disabled if master is off)
        val isMasterOn = uiState.settings.notificationsEnabled

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            NotificationChannelRow(
                icon = Icons.Default.Warning,
                iconTint = RiskRoseHigh,
                title = settingsViewModel.getString(LocalizationManager.Key.SCAM_ALERTS),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SCAM_ALERTS_DESC),
                enabled = isMasterOn,
                checked = uiState.settings.scamAlertsEnabled && isMasterOn,
                onCheckedChange = { settingsViewModel.setScamAlertsEnabled(it) },
                testTag = "scam_alerts_switch"
            )

            NotificationChannelRow(
                icon = Icons.Default.Shield,
                iconTint = RiskEmeraldSafe,
                title = settingsViewModel.getString(LocalizationManager.Key.SECURITY_TIPS),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SECURITY_TIPS_DESC),
                enabled = isMasterOn,
                checked = uiState.settings.securityTipsEnabled && isMasterOn,
                onCheckedChange = { settingsViewModel.setSecurityTipsEnabled(it) },
                testTag = "security_tips_switch"
            )

            NotificationChannelRow(
                icon = Icons.Default.Info,
                iconTint = ElegantBlueBright,
                title = settingsViewModel.getString(LocalizationManager.Key.SCAN_RESULT_NOTIFS),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.SCAN_RESULT_NOTIFS_DESC),
                enabled = isMasterOn,
                checked = uiState.settings.scanResultNotifsEnabled && isMasterOn,
                onCheckedChange = { settingsViewModel.setScanResultNotifsEnabled(it) },
                testTag = "scan_result_notifs_switch"
            )
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Why We Use Notifications Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surfaceElevated)
                .border(1.dp, colors.border, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Row(verticalAlignment = Alignment.Top) {
                Icon(
                    imageVector = Icons.Default.Info,
                    contentDescription = null,
                    tint = ElegantBlueBright,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = settingsViewModel.getString(LocalizationManager.Key.NOTIFICATIONS_REASON),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                    lineHeight = 18.sp
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Test Notification Preview Button
        CyberButton(
            text = settingsViewModel.getString(LocalizationManager.Key.TEST_NOTIFICATION_BTN),
            onClick = {
                settingsViewModel.triggerTestNotification()
                Toast.makeText(
                    context,
                    "🔔 [ScamShield Alert Preview] High-risk electricity bill SMS scam detected in your region.",
                    Toast.LENGTH_LONG
                ).show()
            },
            isPrimary = false,
            icon = Icons.Default.NotificationsActive,
            testTag = "test_alert_btn"
        )
    }
}

@Composable
private fun NotificationChannelRow(
    icon: ImageVector,
    iconTint: Color,
    title: String,
    subtitle: String,
    enabled: Boolean,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String
) {
    val colors = LocalAppColors.current

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(colors.surface.copy(alpha = if (enabled) 1f else 0.5f))
            .border(1.dp, colors.border.copy(alpha = if (enabled) 1f else 0.4f), RoundedCornerShape(14.dp))
            .padding(14.dp)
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
                        .size(36.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(iconTint.copy(alpha = if (enabled) 0.15f else 0.05f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = if (enabled) iconTint else colors.textMuted,
                        modifier = Modifier.size(20.dp)
                    )
                }

                Spacer(modifier = Modifier.width(12.dp))

                Column {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = if (enabled) colors.textPrimary else colors.textMuted
                    )
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textMuted,
                        lineHeight = 14.sp
                    )
                }
            }

            Switch(
                checked = checked,
                onCheckedChange = onCheckedChange,
                enabled = enabled,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = Color.White,
                    checkedTrackColor = ElegantBluePrimary,
                    uncheckedThumbColor = colors.textMuted,
                    uncheckedTrackColor = colors.surfaceElevated,
                    disabledCheckedTrackColor = colors.border,
                    disabledUncheckedTrackColor = colors.surfaceElevated
                ),
                modifier = Modifier.testTag(testTag)
            )
        }
    }
}
