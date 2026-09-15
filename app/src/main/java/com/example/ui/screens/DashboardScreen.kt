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
import androidx.compose.material.icons.automirrored.filled.Chat
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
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
import com.example.data.model.RiskLevel
import com.example.data.model.ScanResult
import com.example.data.model.ScanType
import com.example.data.model.ThreatSignal
import com.example.data.model.SignalSeverity
import com.example.ui.components.CyberButton
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantDarkBg
import com.example.ui.theme.ElegantDarkBorder
import com.example.ui.theme.ElegantDarkSurface
import com.example.ui.theme.ElegantDarkSurfaceElevated
import com.example.ui.theme.LocalAppColors
import com.example.ui.theme.RiskAmberCaution
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.theme.TextSlate100
import com.example.ui.theme.TextSlate400
import com.example.ui.theme.TextSlate500
import com.example.ui.viewmodel.ScanViewModel

@Composable
fun DashboardScreen(
    scanViewModel: ScanViewModel,
    onNavigateToScanCenter: () -> Unit,
    onNavigateToUrlScan: () -> Unit,
    onNavigateToMessageScan: () -> Unit,
    onNavigateToImageScan: () -> Unit,
    onNavigateToQrScan: () -> Unit,
    onNavigateToPaymentScan: () -> Unit,
    onNavigateToResult: (ScanResult) -> Unit,
    onNavigateToHistory: () -> Unit,
    onNavigateToSettings: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val totalScans by scanViewModel.totalScans.collectAsState()
    val safeScans by scanViewModel.safeScans.collectAsState()
    val cautionScans by scanViewModel.cautionScans.collectAsState()
    val highRiskScans by scanViewModel.highRiskScans.collectAsState()
    val allScansList by scanViewModel.allScans.collectAsState()

    // Default demonstration recent items if list is empty
    val displayRecentScans = if (allScansList.isNotEmpty()) {
        allScansList.take(4)
    } else {
        listOf(
            ScanResult(
                id = 1,
                scanType = ScanType.URL,
                inputPreview = "http://secure-update-hdfc-kyc-auth.net-verify.com",
                fullInput = "http://secure-update-hdfc-kyc-auth.net-verify.com/login",
                riskScore = 91,
                riskLevel = RiskLevel.HIGH_RISK,
                signals = listOf(
                    ThreatSignal("Probable Brand Impersonation: HDFC Bank", "Unverified domain mimicking bank portal.", SignalSeverity.CRITICAL),
                    ThreatSignal("Security & Credential Lures", "Contains phishing action keywords.", SignalSeverity.WARNING)
                ),
                explanation = "This URL contains multiple characteristics commonly associated with phishing attempts.",
                recommendations = listOf("Do not enter your password, OTP or payment information."),
                analysisEngine = "Prototype Risk Assessment",
                timestamp = System.currentTimeMillis() - 3600000
            ),
            ScanResult(
                id = 2,
                scanType = ScanType.MESSAGE,
                inputPreview = "URGENT NOTICE: Electricity disconnection...",
                fullInput = "URGENT NOTICE: Your electricity connection will be disconnected tonight at 9:30 PM. Call 9876543210.",
                riskScore = 76,
                riskLevel = RiskLevel.HIGH_RISK,
                signals = listOf(
                    ThreatSignal("Artificial Urgency & Threat", "Uses panic tactics and fake authority phone number.", SignalSeverity.CRITICAL)
                ),
                explanation = "The message uses urgency and fear of service disconnection to encourage immediate compliance.",
                recommendations = listOf("Verify utility status directly via your official bill or power provider."),
                analysisEngine = "Prototype Risk Assessment",
                timestamp = System.currentTimeMillis() - 7200000
            ),
            ScanResult(
                id = 3,
                scanType = ScanType.URL,
                inputPreview = "https://www.google.com",
                fullInput = "https://www.google.com",
                riskScore = 8,
                riskLevel = RiskLevel.SAFE,
                signals = listOf(
                    ThreatSignal("Standard Domain Structure", "Official verified SSL domain.", SignalSeverity.INFO)
                ),
                explanation = "Standard legitimate web service with valid SSL encryption.",
                recommendations = listOf("Continue routine secure browsing."),
                analysisEngine = "Prototype Risk Assessment",
                timestamp = System.currentTimeMillis() - 14400000
            )
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(ElegantDarkBg)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("dashboard_screen")
    ) {
        // App Header Brand
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(ElegantDarkSurfaceElevated)
                        .border(1.dp, ElegantBlueBright.copy(alpha = 0.5f), CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Default.Shield,
                        contentDescription = "Shield",
                        tint = ElegantBlueBright,
                        modifier = Modifier.size(22.dp)
                    )
                }
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                    Text(
                        text = "SCAMSHIELD AI",
                        style = MaterialTheme.typography.titleMedium.copy(
                            fontWeight = FontWeight.Black,
                            letterSpacing = 1.sp
                        ),
                        color = TextSlate100
                    )
                    Text(
                        text = "Active Protection Engine",
                        style = MaterialTheme.typography.labelSmall,
                        color = ElegantBlueBright
                    )
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(20.dp))
                        .background(RiskEmeraldSafe.copy(alpha = 0.15f))
                        .border(1.dp, RiskEmeraldSafe.copy(alpha = 0.3f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = "● LIVE",
                        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                        color = RiskEmeraldSafe
                    )
                }

                Spacer(modifier = Modifier.width(8.dp))

                IconButton(
                    onClick = onNavigateToSettings,
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(ElegantDarkSurfaceElevated)
                        .border(1.dp, ElegantDarkBorder, CircleShape)
                        .testTag("dashboard_settings_btn")
                ) {
                    Icon(
                        imageVector = Icons.Default.Settings,
                        contentDescription = "Settings",
                        tint = TextSlate100,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Hero Banner
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(18.dp))
                .padding(18.dp)
        ) {
            Column {
                Text(
                    text = "Stay Safe, Stay Protected",
                    style = MaterialTheme.typography.headlineSmall.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Analyze suspicious digital content before you interact with it.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextSlate400,
                    lineHeight = 20.sp
                )
                Spacer(modifier = Modifier.height(16.dp))
                CyberButton(
                    text = "+ Scan Something Suspicious",
                    onClick = onNavigateToScanCenter,
                    icon = Icons.Default.Add,
                    testTag = "dashboard_scan_suspicious_btn"
                )
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // 5 Quick Scan Cards
        Text(
            text = "Quick Analyzers",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = TextSlate100
        )
        Spacer(modifier = Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            QuickScanTile(
                icon = Icons.Default.Language,
                title = "Check URL",
                onClick = onNavigateToUrlScan,
                modifier = Modifier.weight(1f),
                testTag = "quick_scan_url"
            )
            QuickScanTile(
                icon = Icons.AutoMirrored.Filled.Chat,
                title = "Analyze Message",
                onClick = onNavigateToMessageScan,
                modifier = Modifier.weight(1f),
                testTag = "quick_scan_message"
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            QuickScanTile(
                icon = Icons.Default.Image,
                title = "Analyze Image",
                onClick = onNavigateToImageScan,
                modifier = Modifier.weight(1f),
                testTag = "quick_scan_image"
            )
            QuickScanTile(
                icon = Icons.Default.QrCodeScanner,
                title = "Scan QR",
                onClick = onNavigateToQrScan,
                modifier = Modifier.weight(1f),
                testTag = "quick_scan_qr"
            )
            QuickScanTile(
                icon = Icons.Default.CreditCard,
                title = "Check Payment",
                onClick = onNavigateToPaymentScan,
                modifier = Modifier.weight(1f),
                testTag = "quick_scan_payment"
            )
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Statistics Grid
        Text(
            text = "Analysis Statistics",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = TextSlate100
        )
        Spacer(modifier = Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            StatCard(title = "TOTAL", count = if (totalScans > 0) totalScans else 3, color = ElegantBlueBright, modifier = Modifier.weight(1f))
            StatCard(title = "SAFE", count = if (safeScans > 0) safeScans else 1, color = RiskEmeraldSafe, modifier = Modifier.weight(1f))
            StatCard(title = "CAUTION", count = cautionScans, color = RiskAmberCaution, modifier = Modifier.weight(1f))
            StatCard(title = "HIGH RISK", count = if (highRiskScans > 0) highRiskScans else 2, color = RiskRoseHigh, modifier = Modifier.weight(1f))
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Safety Status Banner
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth()
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(RiskEmeraldSafe.copy(alpha = 0.15f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Default.Security,
                        contentDescription = null,
                        tint = RiskEmeraldSafe,
                        modifier = Modifier.size(24.dp)
                    )
                }
                Spacer(modifier = Modifier.width(14.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Your Digital Safety",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )
                    Text(
                        text = "Threat intelligence engine active. Always verify OTP & payment requests.",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSlate400
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Recent Scans Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Recent Scans",
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                color = TextSlate100
            )

            Text(
                text = "View All",
                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                color = ElegantBlueBright,
                modifier = Modifier
                    .clickable { onNavigateToHistory() }
                    .padding(4.dp)
            )
        }

        Spacer(modifier = Modifier.height(12.dp))

        // Recent Scan Items
        displayRecentScans.forEach { scan ->
            RecentScanCard(
                scan = scan,
                onClick = {
                    scanViewModel.selectScanForDetails(scan)
                    onNavigateToResult(scan)
                }
            )
            Spacer(modifier = Modifier.height(10.dp))
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}

@Composable
private fun QuickScanTile(
    icon: ImageVector,
    title: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    testTag: String = "quick_scan_tile"
) {
    Box(
        modifier = modifier
            .height(84.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(ElegantDarkSurface)
            .border(1.dp, ElegantDarkBorder, RoundedCornerShape(14.dp))
            .clickable { onClick() }
            .padding(10.dp)
            .testTag(testTag),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = icon,
                contentDescription = title,
                tint = ElegantBlueBright,
                modifier = Modifier.size(24.dp)
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.labelMedium.copy(
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 12.sp
                ),
                color = TextSlate100,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun StatCard(
    title: String,
    count: Int,
    color: Color,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(ElegantDarkSurface)
            .border(1.dp, color.copy(alpha = 0.3f), RoundedCornerShape(12.dp))
            .padding(vertical = 12.dp, horizontal = 6.dp),
        contentAlignment = Alignment.Center
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = count.toString(),
                style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Black),
                color = color
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.labelSmall.copy(
                    fontWeight = FontWeight.Bold,
                    fontSize = 10.sp
                ),
                color = TextSlate500,
                maxLines = 1
            )
        }
    }
}

@Composable
fun RecentScanCard(
    scan: ScanResult,
    onClick: () -> Unit
) {
    val riskColor = when (scan.riskLevel) {
        RiskLevel.SAFE -> RiskEmeraldSafe
        RiskLevel.CAUTION -> RiskAmberCaution
        RiskLevel.HIGH_RISK -> RiskRoseHigh
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(ElegantDarkSurface)
            .border(1.dp, ElegantDarkBorder, RoundedCornerShape(14.dp))
            .clickable { onClick() }
            .padding(14.dp)
            .testTag("recent_scan_item")
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .background(ElegantDarkSurfaceElevated),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = when (scan.scanType) {
                        ScanType.URL -> Icons.Default.Language
                        ScanType.MESSAGE -> Icons.AutoMirrored.Filled.Chat
                        ScanType.IMAGE -> Icons.Default.Image
                        ScanType.QR_CODE -> Icons.Default.QrCodeScanner
                        ScanType.PAYMENT -> Icons.Default.CreditCard
                    },
                    contentDescription = null,
                    tint = ElegantBlueBright,
                    modifier = Modifier.size(20.dp)
                )
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = scan.inputPreview,
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100,
                    maxLines = 1
                )
                Spacer(modifier = Modifier.height(2.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = scan.scanType.displayName,
                        style = MaterialTheme.typography.labelSmall,
                        color = TextSlate500
                    )
                }
            }

            Spacer(modifier = Modifier.width(8.dp))

            Column(horizontalAlignment = Alignment.End) {
                Text(
                    text = "${scan.riskScore}/100",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                    color = riskColor
                )
                Text(
                    text = "${scan.riskLevel.emoji} ${scan.riskLevel.label}",
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp
                    ),
                    color = riskColor
                )
            }
        }
    }
}
