package com.example.ui.screens

import android.widget.Toast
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
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.BookmarkBorder
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Psychology
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.model.RiskLevel
import com.example.data.model.ScanResult
import com.example.ui.components.CyberButton
import com.example.ui.components.RiskGauge
import com.example.ui.components.ThreatSignalCard
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantDarkBg
import com.example.ui.theme.ElegantDarkBorder
import com.example.ui.theme.ElegantDarkSurface
import com.example.ui.theme.ElegantDarkSurfaceElevated
import com.example.ui.theme.RiskAmberCaution
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.theme.TextSlate100
import com.example.ui.theme.TextSlate300
import com.example.ui.theme.TextSlate400
import com.example.ui.theme.TextSlate500
import com.example.ui.viewmodel.ScanViewModel

@Composable
fun ResultScreen(
    scanResult: ScanResult?,
    scanViewModel: ScanViewModel,
    onNavigateBack: () -> Unit,
    onScanAnother: () -> Unit,
    modifier: Modifier = Modifier
) {
    val uiState by scanViewModel.uiState.collectAsState()
    val activeResult = scanResult ?: uiState.currentResult
    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current

    if (activeResult == null) {
        Column(
            modifier = modifier
                .fillMaxSize()
                .background(ElegantDarkBg)
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Text("No scan result to display", color = TextSlate400)
            Spacer(modifier = Modifier.height(16.dp))
            CyberButton(text = "Go to Scan Center", onClick = onScanAnother)
        }
        return
    }

    val riskColor = when (activeResult.riskLevel) {
        RiskLevel.SAFE -> RiskEmeraldSafe
        RiskLevel.CAUTION -> RiskAmberCaution
        RiskLevel.HIGH_RISK -> RiskRoseHigh
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(ElegantDarkBg)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("result_screen")
    ) {
        // Top Navigation Bar
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(
                    onClick = onNavigateBack,
                    modifier = Modifier.testTag("result_back_button")
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                        tint = TextSlate100
                    )
                }
                Spacer(modifier = Modifier.width(4.dp))
                Column {
                    Text(
                        text = "Safety Assessment",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )
                    Text(
                        text = activeResult.scanType.displayName,
                        style = MaterialTheme.typography.labelSmall,
                        color = TextSlate400
                    )
                }
            }

            Row {
                IconButton(
                    onClick = {
                        val reportText = buildString {
                            appendLine("🛡️ ScamShield AI Security Report")
                            appendLine("Type: ${activeResult.scanType.displayName}")
                            appendLine("Risk: ${activeResult.riskLevel.label} (${activeResult.riskScore}/100)")
                            appendLine("Content: ${activeResult.inputPreview}")
                            appendLine("\nExplanation: ${activeResult.explanation}")
                            appendLine("\nRecommendations:")
                            activeResult.recommendations.forEach { appendLine("• $it") }
                        }
                        clipboardManager.setText(AnnotatedString(reportText))
                        Toast.makeText(context, "Report copied to clipboard", Toast.LENGTH_SHORT).show()
                    },
                    modifier = Modifier.testTag("copy_report_btn")
                ) {
                    Icon(
                        imageVector = Icons.Default.ContentCopy,
                        contentDescription = "Copy Report",
                        tint = TextSlate400
                    )
                }

                IconButton(
                    onClick = {
                        if (!uiState.isResultSaved) {
                            scanViewModel.saveCurrentScan()
                            Toast.makeText(context, "Saved to History", Toast.LENGTH_SHORT).show()
                        }
                    },
                    modifier = Modifier.testTag("save_result_btn")
                ) {
                    Icon(
                        imageVector = if (uiState.isResultSaved) Icons.Default.Bookmark else Icons.Default.BookmarkBorder,
                        contentDescription = "Save",
                        tint = if (uiState.isResultSaved) ElegantBlueBright else TextSlate400
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Risk Gauge Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, riskColor.copy(alpha = 0.35f), RoundedCornerShape(20.dp))
                .padding(20.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                RiskGauge(
                    score = activeResult.riskScore,
                    riskLevel = activeResult.riskLevel
                )

                Spacer(modifier = Modifier.height(14.dp))

                Text(
                    text = when (activeResult.riskLevel) {
                        RiskLevel.SAFE -> "Low threat probability. Standard legitimate patterns detected."
                        RiskLevel.CAUTION -> "Moderate risk. Exercise caution before proceeding."
                        RiskLevel.HIGH_RISK -> "High probability scam. Do not share OTP, credentials, or funds."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextSlate300,
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                    modifier = Modifier.padding(horizontal = 12.dp)
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Analyzed Content Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurfaceElevated)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Analyzed Content",
                        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate400
                    )
                    Text(
                        text = activeResult.scanType.displayName,
                        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                        color = ElegantBlueBright
                    )
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = activeResult.fullInput,
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextSlate100,
                    modifier = Modifier.testTag("analyzed_full_content")
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // AI Threat Explanation
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Default.Psychology,
                        contentDescription = null,
                        tint = ElegantBlueBright,
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Analysis Explanation",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = activeResult.explanation,
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextSlate300,
                    lineHeight = 22.sp,
                    modifier = Modifier.testTag("explanation_text")
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Detected Threat Signals List
        Text(
            text = "Detected Indicators (${activeResult.signals.size})",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = TextSlate100
        )
        Spacer(modifier = Modifier.height(10.dp))

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            activeResult.signals.forEach { signal ->
                ThreatSignalCard(signal = signal)
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Recommendations List
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Default.Shield,
                        contentDescription = null,
                        tint = RiskEmeraldSafe,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Recommended Safety Steps",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )
                }

                activeResult.recommendations.forEach { rec ->
                    Row(
                        verticalAlignment = Alignment.Top,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Box(
                            modifier = Modifier
                                .size(18.dp)
                                .clip(CircleShape)
                                .background(RiskEmeraldSafe.copy(alpha = 0.15f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Default.Check,
                                contentDescription = null,
                                tint = RiskEmeraldSafe,
                                modifier = Modifier.size(12.dp)
                            )
                        }
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = rec,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSlate300,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        if (activeResult.technicalDetails.isNotEmpty()) {
            Spacer(modifier = Modifier.height(20.dp))

            // Technical Details Inspector
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(ElegantDarkSurfaceElevated)
                    .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                    .padding(16.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Technical Telemetry Signals",
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    activeResult.technicalDetails.forEach { (key, value) ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = key.replace("_", " ").capitalizeWords(),
                                style = MaterialTheme.typography.labelSmall,
                                color = TextSlate400
                            )
                            Text(
                                text = value,
                                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                                color = TextSlate100
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Action Buttons
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            CyberButton(
                text = if (uiState.isResultSaved) "✓ Saved to History" else "Save Report to History",
                onClick = {
                    if (!uiState.isResultSaved) {
                        scanViewModel.saveCurrentScan()
                        Toast.makeText(context, "Saved to History", Toast.LENGTH_SHORT).show()
                    }
                },
                isPrimary = !uiState.isResultSaved,
                testTag = "save_report_btn"
            )

            CyberButton(
                text = "Scan Something Else",
                onClick = onScanAnother,
                isPrimary = false,
                icon = Icons.Default.Refresh,
                testTag = "scan_another_btn"
            )
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}

private fun String.capitalizeWords(): String = split(" ").joinToString(" ") { word ->
    word.replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }
}
