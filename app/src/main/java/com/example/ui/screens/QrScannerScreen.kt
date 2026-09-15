package com.example.ui.screens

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
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.model.SampleData
import com.example.data.model.ScanResult
import com.example.data.model.ScanType
import com.example.ui.components.CyberButton
import com.example.ui.components.SamplePickerRow
import com.example.ui.components.ScanProgressDialog
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantDarkBg
import com.example.ui.theme.ElegantDarkBorder
import com.example.ui.theme.ElegantDarkSurface
import com.example.ui.theme.ElegantDarkSurfaceElevated
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.theme.TextSlate100
import com.example.ui.theme.TextSlate400
import com.example.ui.viewmodel.ScanViewModel

@Composable
fun QrScannerScreen(
    scanViewModel: ScanViewModel,
    onNavigateBack: () -> Unit,
    onScanSuccess: (ScanResult) -> Unit,
    modifier: Modifier = Modifier
) {
    var qrPayload by remember { mutableStateOf("") }
    val clipboardManager = LocalClipboardManager.current
    val uiState by scanViewModel.uiState.collectAsState()

    if (uiState.isScanning) {
        ScanProgressDialog(
            currentStage = uiState.currentStage,
            stageIndex = uiState.stageIndex,
            totalStages = uiState.totalStages
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(ElegantDarkBg)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("qr_scanner_screen")
    ) {
        // Top Bar
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            IconButton(
                onClick = onNavigateBack,
                modifier = Modifier.testTag("back_button")
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = "Back",
                    tint = TextSlate100
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Column {
                Text(
                    text = "QR Code Scanner",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Text(
                    text = "Detect QR phishing (quishing), hidden intent URLs and fake VPAs",
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSlate400
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Scanner viewfinder representation
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(24.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Box(
                    modifier = Modifier
                        .size(90.dp)
                        .clip(RoundedCornerShape(18.dp))
                        .background(ElegantDarkSurfaceElevated)
                        .border(2.dp, ElegantBlueBright.copy(alpha = 0.5f), RoundedCornerShape(18.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Default.QrCodeScanner,
                        contentDescription = null,
                        tint = ElegantBlueBright,
                        modifier = Modifier.size(54.dp)
                    )
                }

                Spacer(modifier = Modifier.height(14.dp))

                Text(
                    text = "Camera & QR Payload Decoder",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )

                Spacer(modifier = Modifier.height(4.dp))

                Text(
                    text = "Scans and analyzes embedded payloads before opening or paying",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate400
                )
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // QR Raw Payload Input Box
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column {
                Text(
                    text = "Decoded QR String / Payload",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Spacer(modifier = Modifier.height(10.dp))

                OutlinedTextField(
                    value = qrPayload,
                    onValueChange = {
                        qrPayload = it
                        scanViewModel.clearError()
                    },
                    placeholder = { Text("upi://pay?pa=... or https://login-bank.xyz?ref=qr") },
                    trailingIcon = {
                        if (qrPayload.isNotEmpty()) {
                            IconButton(onClick = { qrPayload = "" }) {
                                Icon(Icons.Default.Clear, contentDescription = "Clear", tint = TextSlate400)
                            }
                        } else {
                            IconButton(onClick = {
                                clipboardManager.getText()?.text?.let { qrPayload = it }
                            }) {
                                Icon(Icons.Default.ContentPaste, contentDescription = "Paste", tint = ElegantBlueBright)
                            }
                        }
                    },
                    minLines = 2,
                    maxLines = 4,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("qr_payload_field"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBluePrimary,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurfaceElevated,
                        unfocusedContainerColor = ElegantDarkSurfaceElevated
                    )
                )

                Spacer(modifier = Modifier.height(14.dp))

                CyberButton(
                    text = "Analyze QR Safety",
                    onClick = {
                        scanViewModel.performScan(
                            type = ScanType.QR_CODE,
                            content = qrPayload,
                            onSuccess = onScanSuccess
                        )
                    },
                    icon = Icons.Default.Security,
                    enabled = qrPayload.isNotBlank(),
                    testTag = "scan_qr_btn"
                )
            }
        }

        if (uiState.errorMessage != null) {
            Spacer(modifier = Modifier.height(12.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(RiskRoseHigh.copy(alpha = 0.15f))
                    .border(1.dp, RiskRoseHigh.copy(alpha = 0.4f), RoundedCornerShape(8.dp))
                    .padding(12.dp)
            ) {
                Text(
                    text = uiState.errorMessage ?: "",
                    style = MaterialTheme.typography.bodySmall,
                    color = RiskRoseHigh
                )
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Preset Samples
        SamplePickerRow(
            samples = SampleData.sampleQrs,
            onSelectSample = { sample ->
                qrPayload = sample.content
            }
        )
    }
}
