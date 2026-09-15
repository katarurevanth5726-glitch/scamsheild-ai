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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Language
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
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
import com.example.ui.theme.TextSlate500
import com.example.ui.viewmodel.ScanViewModel

@Composable
fun UrlScannerScreen(
    scanViewModel: ScanViewModel,
    onNavigateBack: () -> Unit,
    onScanSuccess: (ScanResult) -> Unit,
    modifier: Modifier = Modifier
) {
    var urlInput by remember { mutableStateOf("") }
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
            .testTag("url_scanner_screen")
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
                    text = "URL & Link Scanner",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Text(
                    text = "Inspect domains, IP lures, SSL protocols and redirects",
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSlate400
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Input Card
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
                    text = "Enter Website URL or Link",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Spacer(modifier = Modifier.height(10.dp))

                OutlinedTextField(
                    value = urlInput,
                    onValueChange = {
                        urlInput = it
                        scanViewModel.clearError()
                    },
                    placeholder = { Text("https://example.com/login or bit.ly/...") },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Default.Language,
                            contentDescription = null,
                            tint = ElegantBlueBright
                        )
                    },
                    trailingIcon = {
                        if (urlInput.isNotEmpty()) {
                            IconButton(onClick = { urlInput = "" }) {
                                Icon(Icons.Default.Clear, contentDescription = "Clear", tint = TextSlate400)
                            }
                        } else {
                            IconButton(onClick = {
                                clipboardManager.getText()?.text?.let { urlInput = it }
                            }) {
                                Icon(Icons.Default.ContentPaste, contentDescription = "Paste", tint = ElegantBlueBright)
                            }
                        }
                    },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("url_input_field"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBluePrimary,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurfaceElevated,
                        unfocusedContainerColor = ElegantDarkSurfaceElevated
                    )
                )

                Spacer(modifier = Modifier.height(14.dp))

                CyberButton(
                    text = "Analyze URL Safety",
                    onClick = {
                        scanViewModel.performScan(
                            type = ScanType.URL,
                            content = urlInput,
                            onSuccess = onScanSuccess
                        )
                    },
                    icon = Icons.Default.Security,
                    enabled = urlInput.isNotBlank(),
                    testTag = "scan_url_btn"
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
            samples = SampleData.sampleUrls,
            onSelectSample = { sample ->
                urlInput = sample.content
            }
        )

        Spacer(modifier = Modifier.height(24.dp))

        // Threat Checks Explanation
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurfaceElevated)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "What ScamShield AI inspects in URLs:",
                    style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Text(
                    text = "• Domain typosquatting mimicking banks, Netflix, Amazon & Microsoft",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate400
                )
                Text(
                    text = "• IP address hosts (e.g. http://192.168.1.1/login)",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate400
                )
                Text(
                    text = "• Insecure non-HTTPS HTTP connections asking for sensitive credentials",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate400
                )
                Text(
                    text = "• Free subdomains (e.g., .tk, .ga, firebaseapp, ngrok.io tunnels)",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate400
                )
            }
        }
    }
}
