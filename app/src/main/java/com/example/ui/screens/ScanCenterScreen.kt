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
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.model.ScanType
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBlueLight
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantDarkBg
import com.example.ui.theme.ElegantDarkBorder
import com.example.ui.theme.ElegantDarkSurface
import com.example.ui.theme.ElegantDarkSurfaceElevated
import com.example.ui.theme.ElegantPurple
import com.example.ui.theme.RiskAmberCaution
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.theme.TextSlate100
import com.example.ui.theme.TextSlate400
import com.example.ui.theme.TextSlate500

@Composable
fun ScanCenterScreen(
    onNavigateToUrlScan: () -> Unit,
    onNavigateToMessageScan: () -> Unit,
    onNavigateToImageScan: () -> Unit,
    onNavigateToQrScan: () -> Unit,
    onNavigateToPaymentScan: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .background(ElegantDarkBg)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("scan_center_screen")
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(ElegantBluePrimary),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Default.Shield,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(24.dp)
                )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Column {
                Text(
                    text = "Security Scan Center",
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Text(
                    text = "Select a content type to analyze for threats",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate400
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Scan Category List
        ScanCategoryCard(
            title = "URL & Link Analyzer",
            description = "Inspect suspicious links, shortened URLs, typosquatting and fake bank login portals.",
            badge = "Recommended",
            icon = Icons.Default.Language,
            accentColor = ElegantBlueBright,
            onClick = onNavigateToUrlScan,
            testTag = "scan_cat_url"
        )

        Spacer(modifier = Modifier.height(12.dp))

        ScanCategoryCard(
            title = "SMS & Message AI",
            description = "Detect phishing, electricity cut threats, lottery scams, job traps, and fake delivery texts.",
            badge = "AI Powered",
            icon = Icons.AutoMirrored.Filled.Chat,
            accentColor = ElegantPurple,
            onClick = onNavigateToMessageScan,
            testTag = "scan_cat_message"
        )

        Spacer(modifier = Modifier.height(12.dp))

        ScanCategoryCard(
            title = "Screenshot & Image OCR",
            description = "Extract text and analyze visual cues from scam chats, fake receipts, and threatening notices.",
            badge = "Vision OCR",
            icon = Icons.Default.Image,
            accentColor = ElegantBlueLight,
            onClick = onNavigateToImageScan,
            testTag = "scan_cat_image"
        )

        Spacer(modifier = Modifier.height(12.dp))

        ScanCategoryCard(
            title = "QR Code Scanner",
            description = "Decode payment QRs, phishing URLs embedded in QR codes, and reverse payload links.",
            badge = "Camera / File",
            icon = Icons.Default.QrCodeScanner,
            accentColor = RiskAmberCaution,
            onClick = onNavigateToQrScan,
            testTag = "scan_cat_qr"
        )

        Spacer(modifier = Modifier.height(12.dp))

        ScanCategoryCard(
            title = "UPI & Payment Checker",
            description = "Verify UPI IDs (VPA), reverse charge traps, and refund fraud lures before sending money.",
            badge = "Financial Safety",
            icon = Icons.Default.CreditCard,
            accentColor = RiskEmeraldSafe,
            onClick = onNavigateToPaymentScan,
            testTag = "scan_cat_payment"
        )

        Spacer(modifier = Modifier.height(24.dp))
    }
}

@Composable
private fun ScanCategoryCard(
    title: String,
    description: String,
    badge: String,
    icon: ImageVector,
    accentColor: Color,
    onClick: () -> Unit,
    testTag: String
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(ElegantDarkSurface)
            .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
            .clickable { onClick() }
            .padding(16.dp)
            .testTag(testTag)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            Box(
                modifier = Modifier
                    .size(48.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(accentColor.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accentColor,
                    modifier = Modifier.size(26.dp)
                )
            }

            Spacer(modifier = Modifier.width(14.dp))

            Column(modifier = Modifier.weight(1f)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(accentColor.copy(alpha = 0.15f))
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    ) {
                        Text(
                            text = badge,
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontWeight = FontWeight.Bold,
                                fontSize = 10.sp
                            ),
                            color = accentColor
                        )
                    }
                }

                Spacer(modifier = Modifier.height(4.dp))

                Text(
                    text = description,
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate400,
                    lineHeight = 18.sp
                )
            }

            Spacer(modifier = Modifier.width(8.dp))

            Icon(
                imageVector = Icons.Default.ChevronRight,
                contentDescription = null,
                tint = TextSlate500,
                modifier = Modifier.size(20.dp)
            )
        }
    }
}
