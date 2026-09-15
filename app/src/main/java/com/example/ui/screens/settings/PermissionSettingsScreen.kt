package com.example.ui.screens.settings

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.LocalAppColors
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.viewmodel.SettingsViewModel

@Composable
fun PermissionSettingsScreen(
    settingsViewModel: SettingsViewModel,
    onNavigateBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    val uiState by settingsViewModel.uiState.collectAsState()
    val colors = LocalAppColors.current
    val context = LocalContext.current

    val cameraLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        settingsViewModel.refreshPermissions()
    }

    val micLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        settingsViewModel.refreshPermissions()
    }

    val photoLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        settingsViewModel.refreshPermissions()
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(colors.background)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("permission_settings_screen")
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
                    .testTag("permissions_back_btn")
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
                    text = settingsViewModel.getString(LocalizationManager.Key.PERMISSIONS_TITLE),
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = colors.textPrimary
                )
                Text(
                    text = "Hardware & Storage Access Control",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textMuted
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Permission Items
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {

            // 1. Camera
            PermissionStatusCard(
                icon = Icons.Default.CameraAlt,
                title = settingsViewModel.getString(LocalizationManager.Key.CAMERA_PERMISSION),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.CAMERA_PERMISSION_DESC),
                isAllowed = uiState.permissions.cameraAllowed,
                onActionClick = {
                    if (uiState.permissions.cameraAllowed) {
                        openAppSettings(context)
                    } else {
                        cameraLauncher.launch(Manifest.permission.CAMERA)
                    }
                },
                allowedText = settingsViewModel.getString(LocalizationManager.Key.ALLOWED),
                notAllowedText = settingsViewModel.getString(LocalizationManager.Key.NOT_ALLOWED),
                allowText = settingsViewModel.getString(LocalizationManager.Key.ALLOW),
                manageText = settingsViewModel.getString(LocalizationManager.Key.MANAGE_PERMISSION),
                testTag = "perm_camera_card"
            )

            // 2. Microphone
            PermissionStatusCard(
                icon = Icons.Default.Mic,
                title = settingsViewModel.getString(LocalizationManager.Key.MIC_PERMISSION),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.MIC_PERMISSION_DESC),
                isAllowed = uiState.permissions.micAllowed,
                onActionClick = {
                    if (uiState.permissions.micAllowed) {
                        openAppSettings(context)
                    } else {
                        micLauncher.launch(Manifest.permission.RECORD_AUDIO)
                    }
                },
                allowedText = settingsViewModel.getString(LocalizationManager.Key.ALLOWED),
                notAllowedText = settingsViewModel.getString(LocalizationManager.Key.NOT_ALLOWED),
                allowText = settingsViewModel.getString(LocalizationManager.Key.ALLOW),
                manageText = settingsViewModel.getString(LocalizationManager.Key.MANAGE_PERMISSION),
                testTag = "perm_mic_card"
            )

            // 3. Photos / Storage
            PermissionStatusCard(
                icon = Icons.Default.Image,
                title = settingsViewModel.getString(LocalizationManager.Key.PHOTOS_PERMISSION),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.PHOTOS_PERMISSION_DESC),
                isAllowed = uiState.permissions.photosAllowed,
                onActionClick = {
                    if (uiState.permissions.photosAllowed) {
                        openAppSettings(context)
                    } else {
                        photoLauncher.launch(Manifest.permission.READ_EXTERNAL_STORAGE)
                    }
                },
                allowedText = settingsViewModel.getString(LocalizationManager.Key.ALLOWED),
                notAllowedText = settingsViewModel.getString(LocalizationManager.Key.NOT_ALLOWED),
                allowText = settingsViewModel.getString(LocalizationManager.Key.ALLOW),
                manageText = settingsViewModel.getString(LocalizationManager.Key.MANAGE_PERMISSION),
                testTag = "perm_photos_card"
            )
        }

        Spacer(modifier = Modifier.height(24.dp))

        // System Notice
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
                    text = settingsViewModel.getString(LocalizationManager.Key.PERMISSION_PROTOTYPE_NOTICE),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                    lineHeight = 18.sp
                )
            }
        }
    }
}

@Composable
private fun PermissionStatusCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    isAllowed: Boolean,
    onActionClick: () -> Unit,
    allowedText: String,
    notAllowedText: String,
    allowText: String,
    manageText: String,
    testTag: String
) {
    val colors = LocalAppColors.current

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(colors.surface)
            .border(1.dp, colors.border, RoundedCornerShape(16.dp))
            .padding(16.dp)
            .testTag(testTag)
    ) {
        Column {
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
                            .size(40.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(
                                if (isAllowed) RiskEmeraldSafe.copy(alpha = 0.15f)
                                else RiskRoseHigh.copy(alpha = 0.15f)
                            ),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = icon,
                            contentDescription = null,
                            tint = if (isAllowed) RiskEmeraldSafe else RiskRoseHigh,
                            modifier = Modifier.size(22.dp)
                        )
                    }

                    Spacer(modifier = Modifier.width(12.dp))

                    Column {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Bold),
                            color = colors.textPrimary
                        )
                        Text(
                            text = subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textMuted,
                            lineHeight = 16.sp
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                // Status Badge
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(
                            if (isAllowed) RiskEmeraldSafe.copy(alpha = 0.15f)
                            else RiskRoseHigh.copy(alpha = 0.15f)
                        )
                        .padding(horizontal = 10.dp, vertical = 5.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = if (isAllowed) Icons.Default.Check else Icons.Default.Close,
                            contentDescription = null,
                            tint = if (isAllowed) RiskEmeraldSafe else RiskRoseHigh,
                            modifier = Modifier.size(14.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = if (isAllowed) allowedText else notAllowedText,
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                            color = if (isAllowed) RiskEmeraldSafe else RiskRoseHigh
                        )
                    }
                }

                // Action Button
                if (!isAllowed) {
                    Button(
                        onClick = onActionClick,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = ElegantBluePrimary)
                    ) {
                        Text(text = allowText, style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold))
                    }
                } else {
                    OutlinedButton(
                        onClick = onActionClick,
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text(text = manageText, style = MaterialTheme.typography.labelMedium, color = colors.textPrimary)
                    }
                }
            }
        }
    }
}

private fun openAppSettings(context: android.content.Context) {
    try {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", context.packageName, null)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        context.startActivity(intent)
    } catch (e: Exception) {
        // Fallback
    }
}
