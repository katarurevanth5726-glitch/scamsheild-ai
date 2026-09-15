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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Chat
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Stop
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
import com.example.ui.theme.LocalAppColors
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.viewmodel.ScanViewModel
import com.example.ui.viewmodel.SettingsViewModel

@Composable
fun MessageScannerScreen(
    scanViewModel: ScanViewModel,
    settingsViewModel: SettingsViewModel? = null,
    onNavigateBack: () -> Unit,
    onScanSuccess: (ScanResult) -> Unit,
    modifier: Modifier = Modifier
) {
    var messageInput by remember { mutableStateOf("") }
    var senderInput by remember { mutableStateOf("") }
    val clipboardManager = LocalClipboardManager.current
    val uiState by scanViewModel.uiState.collectAsState()
    val colors = LocalAppColors.current

    val isSpeaking = settingsViewModel?.voiceService?.isSpeaking?.collectAsState()?.value ?: false
    val isListening = settingsViewModel?.voiceService?.isListening?.collectAsState()?.value ?: false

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
            .background(colors.background)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("message_scanner_screen")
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
                    tint = colors.textPrimary
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Column {
                Text(
                    text = "SMS & Message Scanner",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = colors.textPrimary
                )
                Text(
                    text = "Detect urgency manipulation, fake bank alerts and lottery scams",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textMuted
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Input Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surface)
                .border(1.dp, colors.border, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Message Content",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                        color = colors.textPrimary
                    )

                    if (settingsViewModel != null) {
                        IconButton(
                            onClick = {
                                if (isListening) {
                                    settingsViewModel.voiceService.stopListening()
                                } else {
                                    settingsViewModel.voiceService.startListening(
                                        langCode = settingsViewModel.uiState.value.currentLanguage.code,
                                        onResult = { text ->
                                            messageInput = text
                                        }
                                    )
                                }
                            },
                            modifier = Modifier.size(36.dp)
                        ) {
                            Icon(
                                imageVector = if (isListening) Icons.Default.Stop else Icons.Default.Mic,
                                contentDescription = "Voice Dictation",
                                tint = if (isListening) RiskEmeraldSafe else ElegantBlueBright
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                OutlinedTextField(
                    value = messageInput,
                    onValueChange = {
                        messageInput = it
                        scanViewModel.clearError()
                    },
                    placeholder = { Text("Paste suspicious SMS, WhatsApp message, or email body here...", color = colors.textMuted) },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.Chat,
                            contentDescription = null,
                            tint = ElegantBlueBright
                        )
                    },
                    trailingIcon = {
                        if (messageInput.isNotEmpty()) {
                            IconButton(onClick = { messageInput = "" }) {
                                Icon(Icons.Default.Clear, contentDescription = "Clear", tint = colors.textMuted)
                            }
                        } else {
                            IconButton(onClick = {
                                clipboardManager.getText()?.text?.let { messageInput = it }
                            }) {
                                Icon(Icons.Default.ContentPaste, contentDescription = "Paste", tint = ElegantBlueBright)
                            }
                        }
                    },
                    minLines = 4,
                    maxLines = 8,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("message_input_field"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBluePrimary,
                        unfocusedBorderColor = colors.border,
                        focusedContainerColor = colors.surfaceElevated,
                        unfocusedContainerColor = colors.surfaceElevated,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary
                    )
                )

                Spacer(modifier = Modifier.height(10.dp))

                // Optional Sender
                OutlinedTextField(
                    value = senderInput,
                    onValueChange = { senderInput = it },
                    placeholder = { Text("Sender info / Header (Optional, e.g. +91-XXXX or VM-HDFCBK)", color = colors.textMuted) },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("sender_input_field"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBluePrimary,
                        unfocusedBorderColor = colors.border,
                        focusedContainerColor = colors.surfaceElevated,
                        unfocusedContainerColor = colors.surfaceElevated,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary
                    )
                )

                Spacer(modifier = Modifier.height(14.dp))

                // Action Buttons Row
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    CyberButton(
                        text = "Analyze Message with AI",
                        onClick = {
                            val meta = if (senderInput.isNotBlank()) mapOf("sender" to senderInput) else emptyMap()
                            scanViewModel.performScan(
                                type = ScanType.MESSAGE,
                                content = messageInput,
                                metadata = meta,
                                onSuccess = onScanSuccess
                            )
                        },
                        icon = Icons.Default.Security,
                        enabled = messageInput.isNotBlank(),
                        testTag = "scan_message_btn"
                    )

                    // Speak Message button as requested
                    CyberButton(
                        text = if (isSpeaking) "⏹️ Stop Speaking" else "🔊 Speak Message",
                        onClick = {
                            if (settingsViewModel != null) {
                                if (isSpeaking) {
                                    settingsViewModel.stopSpeaking()
                                } else {
                                    settingsViewModel.speakMessageAndExplain(messageInput)
                                }
                            }
                        },
                        isPrimary = false,
                        icon = if (isSpeaking) Icons.Default.Stop else Icons.AutoMirrored.Filled.VolumeUp,
                        enabled = messageInput.isNotBlank(),
                        testTag = "speak_message_btn"
                    )
                }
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
            samples = SampleData.sampleMessages,
            onSelectSample = { sample ->
                messageInput = sample.content
            }
        )

        Spacer(modifier = Modifier.height(24.dp))

        // Threat signals card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surfaceElevated)
                .border(1.dp, colors.border, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Social Engineering Vectors detected:",
                    style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                    color = colors.textPrimary
                )
                Text(
                    text = "• Electricity & Power Disconnection Threats (immediate deadline pressure)",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textMuted
                )
                Text(
                    text = "• KYC Expiry & Bank Account Suspension warnings",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textMuted
                )
                Text(
                    text = "• Work-From-Home / Part-Time YouTube like & subscribe investment traps",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textMuted
                )
                Text(
                    text = "• Fake Package / Parcel Delivery hold requests with phishing links",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textMuted
                )
            }
        }
    }
}
