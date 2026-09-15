package com.example.ui.screens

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
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.PhonelinkSetup
import androidx.compose.material.icons.filled.PrivacyTip
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VoiceChat
import androidx.compose.material3.Icon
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
import com.example.data.model.RiskLevel
import com.example.data.model.ScanResult
import com.example.ui.components.CyberButton
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.LocalAppColors
import com.example.ui.theme.RiskAmberCaution
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.viewmodel.AuthViewModel
import com.example.ui.viewmodel.ScanViewModel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ProfileScreen(
    authViewModel: AuthViewModel,
    scanViewModel: ScanViewModel,
    onNavigateToAbout: () -> Unit,
    onNavigateToLanguage: () -> Unit = {},
    onNavigateToPrivacy: () -> Unit = {},
    onNavigateToAppearance: () -> Unit = {},
    onNavigateToNotifications: () -> Unit = {},
    onNavigateToPermissions: () -> Unit = {},
    onNavigateToVoice: () -> Unit = {},
    onNavigateToEditProfile: () -> Unit = {},
    onNavigateToScanResult: (ScanResult) -> Unit = {},
    onNavigateToScanCenter: () -> Unit = {},
    onLogout: () -> Unit,
    modifier: Modifier = Modifier
) {
    val authState by authViewModel.uiState.collectAsState()
    val scans by scanViewModel.allScans.collectAsState()
    val totalCount by scanViewModel.totalScans.collectAsState()
    val safeCount by scanViewModel.safeScans.collectAsState()
    val cautionCount by scanViewModel.cautionScans.collectAsState()
    val highRiskCount by scanViewModel.highRiskScans.collectAsState()
    
    val colors = LocalAppColors.current

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(colors.background)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("profile_screen")
    ) {
        // PROFILE HEADER
        ProfileHeader(
            name = authState.user.name,
            email = authState.user.email,
            onEditClick = onNavigateToEditProfile
        )

        Spacer(modifier = Modifier.height(20.dp))

        // PROTECTION STATUS
        ProtectionStatusCard()

        Spacer(modifier = Modifier.height(24.dp))

        // USER ACTIVITY
        UserActivitySection(
            total = totalCount,
            safe = safeCount,
            caution = cautionCount,
            highRisk = highRiskCount
        )

        Spacer(modifier = Modifier.height(24.dp))

        // SCAN ACTIVITY (Recent)
        RecentActivitySection(
            recentScans = scans.take(3),
            onScanClick = onNavigateToScanResult,
            onStartScan = onNavigateToScanCenter
        )

        Spacer(modifier = Modifier.height(24.dp))

        // SECURITY SUMMARY
        SecuritySummaryCard(
            totalCount = totalCount,
            highRiskCount = highRiskCount,
            avgRiskScore = if (scans.isNotEmpty()) scans.map { it.riskScore }.average().toInt() else 0,
            lastScanDate = if (scans.isNotEmpty()) SimpleDateFormat("MMM d, HH:mm", Locale.getDefault()).format(Date(scans.first().timestamp)) else "N/A"
        )

        Spacer(modifier = Modifier.height(24.dp))

        // ACCOUNT & SETTINGS
        AccountSettingsSection(
            onEditProfile = onNavigateToEditProfile,
            onLanguage = onNavigateToLanguage,
            onPrivacy = onNavigateToPrivacy,
            onAppearance = onNavigateToAppearance,
            onNotifications = onNavigateToNotifications,
            onPermissions = onNavigateToPermissions,
            onVoiceAssistant = onNavigateToVoice,
            onLogout = onLogout
        )

        Spacer(modifier = Modifier.height(24.dp))

        // ABOUT
        AboutSection(onAboutClick = onNavigateToAbout)

        Spacer(modifier = Modifier.height(32.dp))
    }
}

@Composable
private fun ProfileHeader(
    name: String,
    email: String,
    onEditClick: () -> Unit
) {
    val colors = LocalAppColors.current
    
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(colors.surface)
            .border(1.dp, colors.border, RoundedCornerShape(20.dp))
            .padding(20.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(64.dp)
                    .clip(CircleShape)
                    .background(ElegantBluePrimary),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Default.Person,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(36.dp)
                )
            }

            Spacer(modifier = Modifier.width(16.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = name,
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = colors.textPrimary
                )
                Text(
                    text = email,
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.textMuted
                )
                Spacer(modifier = Modifier.height(8.dp))
                CyberButton(
                    text = "Edit Profile",
                    onClick = onEditClick,
                    modifier = Modifier.height(32.dp),
                    isPrimary = false,
                    testTag = "profile_edit_btn"
                )
            }
        }
    }
}

@Composable
private fun ProtectionStatusCard() {
    val colors = LocalAppColors.current
    
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(RiskEmeraldSafe.copy(alpha = 0.1f))
            .border(1.dp, RiskEmeraldSafe.copy(alpha = 0.3f), RoundedCornerShape(16.dp))
            .padding(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Default.Shield,
                contentDescription = null,
                tint = RiskEmeraldSafe,
                modifier = Modifier.size(32.dp)
            )
            Spacer(modifier = Modifier.width(16.dp))
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = "ScamShield Protection",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                        color = colors.textPrimary
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Box(
                        modifier = Modifier
                            .clip(CircleShape)
                            .background(RiskEmeraldSafe)
                            .size(8.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = "ACTIVE",
                        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                        color = RiskEmeraldSafe
                    )
                }
                Text(
                    text = "Your scam-analysis tools are ready to help you evaluate suspicious digital content.",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textMuted
                )
            }
        }
    }
}

@Composable
private fun UserActivitySection(
    total: Int,
    safe: Int,
    caution: Int,
    highRisk: Int
) {
    val colors = LocalAppColors.current
    
    Column {
        Text(
            text = "Your Activity",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = colors.textPrimary
        )
        Spacer(modifier = Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            ActivityStatCard(label = "Total Scans", value = total.toString(), color = ElegantBlueBright, modifier = Modifier.weight(1f))
            ActivityStatCard(label = "Safe", value = safe.toString(), color = RiskEmeraldSafe, modifier = Modifier.weight(1f))
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            ActivityStatCard(label = "Caution", value = caution.toString(), color = RiskAmberCaution, modifier = Modifier.weight(1f))
            ActivityStatCard(label = "High Risk", value = highRisk.toString(), color = RiskRoseHigh, modifier = Modifier.weight(1f))
        }
    }
}

@Composable
private fun ActivityStatCard(
    label: String,
    value: String,
    color: Color,
    modifier: Modifier = Modifier
) {
    val colors = LocalAppColors.current
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(colors.surface)
            .border(1.dp, colors.border, RoundedCornerShape(14.dp))
            .padding(14.dp)
    ) {
        Column {
            Text(text = label, style = MaterialTheme.typography.labelSmall, color = colors.textMuted)
            Text(text = value, style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Black), color = color)
        }
    }
}

@Composable
private fun RecentActivitySection(
    recentScans: List<ScanResult>,
    onScanClick: (ScanResult) -> Unit,
    onStartScan: () -> Unit
) {
    val colors = LocalAppColors.current
    
    Column {
        Text(
            text = "Recent Activity",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = colors.textPrimary
        )
        Spacer(modifier = Modifier.height(12.dp))
        
        if (recentScans.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(colors.surface)
                    .border(1.dp, colors.border, RoundedCornerShape(16.dp))
                    .padding(32.dp),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(text = "No scans yet", color = colors.textMuted)
                    Spacer(modifier = Modifier.height(16.dp))
                    CyberButton(
                        text = "Start Your First Scan",
                        onClick = onStartScan,
                        isPrimary = true
                    )
                }
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                recentScans.forEach { scan ->
                    RecentScanItem(scan = scan, onClick = { onScanClick(scan) })
                }
            }
        }
    }
}

@Composable
private fun RecentScanItem(
    scan: ScanResult,
    onClick: () -> Unit
) {
    val colors = LocalAppColors.current
    val riskColor = when (scan.riskLevel) {
        RiskLevel.SAFE -> RiskEmeraldSafe
        RiskLevel.CAUTION -> RiskAmberCaution
        RiskLevel.HIGH_RISK -> RiskRoseHigh
    }
    
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(colors.surface)
            .border(1.dp, colors.border, RoundedCornerShape(12.dp))
            .clickable { onClick() }
            .padding(12.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(riskColor.copy(alpha = 0.1f)),
                contentAlignment = Alignment.Center
            ) {
                Text(text = scan.riskLevel.emoji, fontSize = 18.sp)
            }
            
            Spacer(modifier = Modifier.width(12.dp))
            
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = scan.scanType.displayName,
                    style = MaterialTheme.typography.labelSmall,
                    color = ElegantBlueBright
                )
                Text(
                    text = scan.inputPreview,
                    style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Bold),
                    color = colors.textPrimary,
                    maxLines = 1
                )
            }
            
            Column(horizontalAlignment = Alignment.End) {
                Text(
                    text = "${scan.riskScore} • ${scan.riskLevel.label}",
                    style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                    color = riskColor
                )
                Text(
                    text = SimpleDateFormat("MMM d, HH:mm", Locale.getDefault()).format(Date(scan.timestamp)),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textMuted
                )
            }
        }
    }
}

@Composable
private fun SecuritySummaryCard(
    totalCount: Int,
    highRiskCount: Int,
    avgRiskScore: Int,
    lastScanDate: String
) {
    val colors = LocalAppColors.current
    
    Column {
        Text(
            text = "Security Summary",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = colors.textPrimary
        )
        Spacer(modifier = Modifier.height(12.dp))
        
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surface)
                .border(1.dp, colors.border, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                SummaryRow(label = "Total scans", value = totalCount.toString())
                SummaryRow(label = "Average risk score", value = avgRiskScore.toString())
                SummaryRow(label = "High-risk scans", value = highRiskCount.toString(), valueColor = RiskRoseHigh)
                SummaryRow(label = "Last scan", value = lastScanDate)
            }
        }
    }
}

@Composable
private fun SummaryRow(label: String, value: String, valueColor: Color = Color.Unspecified) {
    val colors = LocalAppColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(text = label, style = MaterialTheme.typography.bodySmall, color = colors.textMuted)
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Bold),
            color = if (valueColor == Color.Unspecified) colors.textPrimary else valueColor
        )
    }
}

@Composable
private fun AccountSettingsSection(
    onEditProfile: () -> Unit,
    onLanguage: () -> Unit,
    onPrivacy: () -> Unit,
    onAppearance: () -> Unit,
    onNotifications: () -> Unit,
    onPermissions: () -> Unit,
    onVoiceAssistant: () -> Unit,
    onLogout: () -> Unit
) {
    val colors = LocalAppColors.current
    
    Column {
        Text(
            text = "Account & Settings",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = colors.textPrimary
        )
        Spacer(modifier = Modifier.height(12.dp))
        
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surface)
                .border(1.dp, colors.border, RoundedCornerShape(16.dp))
        ) {
            SettingsItem(icon = Icons.Default.Person, title = "Edit Profile", onClick = onEditProfile)
            SettingsItem(icon = Icons.Default.Language, title = "Language", onClick = onLanguage)
            SettingsItem(icon = Icons.Default.Lock, title = "Privacy & Security", onClick = onPrivacy)
            SettingsItem(icon = Icons.Default.Palette, title = "Appearance", onClick = onAppearance)
            SettingsItem(icon = Icons.Default.Notifications, title = "Notifications", onClick = onNotifications)
            SettingsItem(icon = Icons.Default.PhonelinkSetup, title = "Permissions", onClick = onPermissions)
            SettingsItem(icon = Icons.Default.VoiceChat, title = "Voice Assistant", onClick = onVoiceAssistant)
            SettingsItem(
                icon = Icons.AutoMirrored.Filled.Logout,
                title = "Logout",
                onClick = onLogout,
                titleColor = RiskRoseHigh
            )
        }
    }
}

@Composable
private fun SettingsItem(
    icon: ImageVector,
    title: String,
    onClick: () -> Unit,
    titleColor: Color = Color.Unspecified
) {
    val colors = LocalAppColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onClick() }
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (titleColor == RiskRoseHigh) RiskRoseHigh else ElegantBlueBright,
            modifier = Modifier.size(22.dp)
        )
        Spacer(modifier = Modifier.width(16.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
            color = if (titleColor == Color.Unspecified) colors.textPrimary else titleColor,
            modifier = Modifier.weight(1f)
        )
        Icon(
            imageVector = Icons.Default.ChevronRight,
            contentDescription = null,
            tint = colors.textMuted,
            modifier = Modifier.size(20.dp)
        )
    }
}

@Composable
private fun AboutSection(onAboutClick: () -> Unit) {
    val colors = LocalAppColors.current
    
    Column {
        Text(
            text = "About ScamShield AI",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = colors.textPrimary
        )
        Spacer(modifier = Modifier.height(12.dp))
        
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surface)
                .border(1.dp, colors.border, RoundedCornerShape(16.dp))
        ) {
            SettingsItem(icon = Icons.Default.Info, title = "About ScamShield AI", onClick = onAboutClick)
            SettingsItem(icon = Icons.Default.Settings, title = "Help & Support", onClick = {})
            SettingsItem(icon = Icons.Default.Lock, title = "Privacy", onClick = {})
            SettingsItem(icon = Icons.Default.PrivacyTip, title = "Disclaimer", onClick = {})
            SettingsItem(icon = Icons.Default.PhonelinkSetup, title = "App Version: 1.0.0", onClick = {})
        }
        
        Spacer(modifier = Modifier.height(20.dp))
        
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = "ScamShield AI",
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Black),
                color = colors.textPrimary
            )
            Text(
                text = "\"Detect. Understand. Stay Safe.\"",
                style = MaterialTheme.typography.bodySmall,
                color = ElegantBlueBright
            )
            Text(
                text = "Version 1.0.0",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textMuted
            )
            
            Spacer(modifier = Modifier.height(16.dp))
            
            Text(
                text = "ScamShield AI provides risk assessment and should not be treated as a guaranteed fraud verdict. Always verify important information through official channels.",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textMuted,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                modifier = Modifier.padding(horizontal = 24.dp)
            )
        }
    }
}
