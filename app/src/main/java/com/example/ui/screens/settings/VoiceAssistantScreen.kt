package com.example.ui.screens.settings

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Psychology
import androidx.compose.material.icons.filled.RecordVoiceOver
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.settings.LocalizationManager
import com.example.ui.components.CyberButton
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantPurple
import com.example.ui.theme.LocalAppColors
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.viewmodel.SettingsViewModel

@Composable
fun VoiceAssistantScreen(
    settingsViewModel: SettingsViewModel,
    onNavigateBack: () -> Unit,
    onNavigateToLanguage: () -> Unit,
    onNavigateToRoute: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val uiState by settingsViewModel.uiState.collectAsState()
    val isListening by settingsViewModel.voiceService.isListening.collectAsState()
    val isSpeaking by settingsViewModel.voiceService.isSpeaking.collectAsState()
    val colors = LocalAppColors.current

    // Interactive Voice Assistant Dialog
    if (uiState.isVoiceAssistantDialogOpen) {
        AlertDialog(
            onDismissRequest = { settingsViewModel.setVoiceAssistantDialogOpen(false) },
            containerColor = colors.surface,
            shape = RoundedCornerShape(20.dp),
            title = {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(36.dp)
                                .clip(CircleShape)
                                .background(ElegantBluePrimary),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Default.Mic,
                                contentDescription = null,
                                tint = Color.White,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = "ScamShield Voice Assistant",
                            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                            color = colors.textPrimary
                        )
                    }

                    IconButton(
                        onClick = { settingsViewModel.setVoiceAssistantDialogOpen(false) },
                        modifier = Modifier.size(32.dp)
                    ) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = colors.textMuted)
                    }
                }
            },
            text = {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Spacer(modifier = Modifier.height(8.dp))

                    // Pulse Voice Wave
                    Box(
                        modifier = Modifier
                            .size(72.dp)
                            .clip(CircleShape)
                            .background(
                                if (isListening) RiskEmeraldSafe.copy(alpha = 0.2f)
                                else if (isSpeaking) ElegantBlueBright.copy(alpha = 0.2f)
                                else colors.surfaceElevated
                            )
                            .border(
                                2.dp,
                                if (isListening) RiskEmeraldSafe else if (isSpeaking) ElegantBlueBright else colors.border,
                                CircleShape
                            )
                            .clickable {
                                if (isSpeaking) {
                                    settingsViewModel.stopSpeaking()
                                } else {
                                    settingsViewModel.voiceService.startListening(
                                        langCode = uiState.currentLanguage.code,
                                        onResult = { text ->
                                            settingsViewModel.executeVoiceCommand(text) { route ->
                                                onNavigateToRoute(route)
                                            }
                                        }
                                    )
                                }
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (isSpeaking) Icons.Default.GraphicEq else Icons.Default.Mic,
                            contentDescription = null,
                            tint = if (isListening) RiskEmeraldSafe else if (isSpeaking) ElegantBlueBright else colors.textPrimary,
                            modifier = Modifier.size(36.dp)
                        )
                    }

                    Spacer(modifier = Modifier.height(12.dp))

                    Text(
                        text = if (isListening) "Listening... Speak your question"
                        else if (isSpeaking) "Speaking response (${uiState.currentLanguage.nativeName})..."
                        else if (uiState.isVoiceThinking) "Analyzing security request..."
                        else "Tap mic to speak in ${uiState.currentLanguage.nativeName}",
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = if (isListening) RiskEmeraldSafe else if (isSpeaking) ElegantBlueBright else colors.textPrimary
                    )

                    if (uiState.voiceDialogTranscript.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(12.dp))
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(colors.surfaceElevated)
                                .padding(10.dp)
                        ) {
                            Column {
                                Text("You said:", style = MaterialTheme.typography.labelSmall, color = colors.textMuted)
                                Text(
                                    text = "\"${uiState.voiceDialogTranscript}\"",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = colors.textPrimary
                                )
                            }
                        }
                    }

                    if (uiState.voiceBotResponse.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(ElegantBluePrimary.copy(alpha = 0.12f))
                                .border(1.dp, ElegantBlueBright.copy(alpha = 0.3f), RoundedCornerShape(10.dp))
                                .padding(10.dp)
                        ) {
                            Column {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.Psychology, contentDescription = null, tint = ElegantBlueBright, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("ScamShield Response:", style = MaterialTheme.typography.labelSmall, color = ElegantBlueBright)
                                }
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = uiState.voiceBotResponse,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textPrimary
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(16.dp))

                    Text(
                        text = "Or tap a quick command:",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textMuted
                    )
                    Spacer(modifier = Modifier.height(8.dp))

                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        QuickVoiceCommandChip(
                            text = "Check this message",
                            onClick = {
                                settingsViewModel.executeVoiceCommand("Check this message") { route ->
                                    onNavigateToRoute(route)
                                }
                            }
                        )
                        QuickVoiceCommandChip(
                            text = "Open URL scanner",
                            onClick = {
                                settingsViewModel.executeVoiceCommand("Open URL scanner") { route ->
                                    onNavigateToRoute(route)
                                }
                            }
                        )
                        QuickVoiceCommandChip(
                            text = "Give me safety tips",
                            onClick = {
                                settingsViewModel.executeVoiceCommand("Give me safety tips") { route ->
                                    onNavigateToRoute(route)
                                }
                            }
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { settingsViewModel.setVoiceAssistantDialogOpen(false) }) {
                    Text("Done", color = ElegantBlueBright)
                }
            }
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(colors.background)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("voice_assistant_screen")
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
                    .testTag("voice_back_btn")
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
                    text = settingsViewModel.getString(LocalizationManager.Key.VOICE_ASSISTANT_TITLE),
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = colors.textPrimary
                )
                Text(
                    text = "Speech Commands & Audio Explanations",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textMuted
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Master Voice Assistant Switch
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surface)
                .border(
                    1.dp,
                    if (uiState.settings.voiceAssistantEnabled) ElegantBlueBright else colors.border,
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
                            .background(ElegantBluePrimary.copy(alpha = 0.18f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Default.Mic,
                            contentDescription = null,
                            tint = ElegantBlueBright,
                            modifier = Modifier.size(24.dp)
                        )
                    }

                    Spacer(modifier = Modifier.width(14.dp))

                    Column {
                        Text(
                            text = settingsViewModel.getString(LocalizationManager.Key.ENABLE_VOICE_ASSISTANT),
                            style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Bold),
                            color = colors.textPrimary
                        )
                        Text(
                            text = if (uiState.settings.voiceAssistantEnabled) "Voice features active in app" else "Voice features disabled",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textMuted
                        )
                    }
                }

                Switch(
                    checked = uiState.settings.voiceAssistantEnabled,
                    onCheckedChange = { settingsViewModel.setVoiceAssistantEnabled(it) },
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = Color.White,
                        checkedTrackColor = ElegantBluePrimary,
                        uncheckedThumbColor = colors.textMuted,
                        uncheckedTrackColor = colors.surfaceElevated
                    ),
                    modifier = Modifier.testTag("voice_master_switch")
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        val isVoiceMaster = uiState.settings.voiceAssistantEnabled

        // Sub Voice Options
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            // Voice Input
            VoiceOptionCard(
                icon = Icons.Default.RecordVoiceOver,
                title = settingsViewModel.getString(LocalizationManager.Key.VOICE_INPUT),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.VOICE_INPUT_DESC),
                enabled = isVoiceMaster,
                checked = uiState.settings.voiceInputEnabled && isVoiceMaster,
                onCheckedChange = { settingsViewModel.setVoiceInputEnabled(it) },
                testTag = "voice_input_switch"
            )

            // Voice Responses
            VoiceOptionCard(
                icon = Icons.AutoMirrored.Filled.VolumeUp,
                title = settingsViewModel.getString(LocalizationManager.Key.VOICE_RESPONSES),
                subtitle = settingsViewModel.getString(LocalizationManager.Key.VOICE_RESPONSES_DESC),
                enabled = isVoiceMaster,
                checked = uiState.settings.voiceResponsesEnabled && isVoiceMaster,
                onCheckedChange = { settingsViewModel.setVoiceResponsesEnabled(it) },
                testTag = "voice_responses_switch"
            )

            // Voice Language Card
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(colors.surface)
                    .border(1.dp, colors.border, RoundedCornerShape(14.dp))
                    .clickable { onNavigateToLanguage() }
                    .padding(14.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(36.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .background(ElegantPurple.copy(alpha = 0.15f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(Icons.Default.Language, contentDescription = null, tint = ElegantPurple, modifier = Modifier.size(20.dp))
                        }
                        Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Text(
                                text = settingsViewModel.getString(LocalizationManager.Key.VOICE_LANGUAGE),
                                style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                                color = colors.textPrimary
                            )
                            Text(
                                text = "${uiState.currentLanguage.flagEmoji} ${uiState.currentLanguage.nativeName} (${uiState.currentLanguage.englishName})",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.textMuted
                            )
                        }
                    }

                    Icon(Icons.Default.ChevronRight, contentDescription = null, tint = colors.textMuted, modifier = Modifier.size(20.dp))
                }
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Open Voice Assistant Button
        CyberButton(
            text = settingsViewModel.getString(LocalizationManager.Key.TRY_ASSISTANT_BTN),
            onClick = {
                settingsViewModel.setVoiceAssistantDialogOpen(true)
            },
            isPrimary = true,
            icon = Icons.Default.Mic,
            testTag = "open_voice_assistant_btn"
        )

        Spacer(modifier = Modifier.height(24.dp))

        // Example Voice Commands Guide
        Text(
            text = settingsViewModel.getString(LocalizationManager.Key.EXAMPLE_COMMANDS_TITLE),
            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
            color = colors.textPrimary
        )
        Spacer(modifier = Modifier.height(10.dp))

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(colors.surfaceElevated)
                .border(1.dp, colors.border, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                ExampleCommandRow(text = settingsViewModel.getString(LocalizationManager.Key.CMD_CHECK_MESSAGE))
                ExampleCommandRow(text = settingsViewModel.getString(LocalizationManager.Key.CMD_OPEN_URL_SCANNER))
                ExampleCommandRow(text = settingsViewModel.getString(LocalizationManager.Key.CMD_SHOW_RECENT))
                ExampleCommandRow(text = settingsViewModel.getString(LocalizationManager.Key.CMD_EXPLAIN_RESULT))
                ExampleCommandRow(text = settingsViewModel.getString(LocalizationManager.Key.CMD_WHAT_HIGH_RISK))
                ExampleCommandRow(text = settingsViewModel.getString(LocalizationManager.Key.CMD_GIVE_TIPS))
            }
        }

        Spacer(modifier = Modifier.height(20.dp))
    }
}

@Composable
private fun VoiceOptionCard(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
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
                        .background(ElegantBlueBright.copy(alpha = if (enabled) 0.15f else 0.05f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = if (enabled) ElegantBlueBright else colors.textMuted,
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

@Composable
private fun QuickVoiceCommandChip(
    text: String,
    onClick: () -> Unit
) {
    val colors = LocalAppColors.current

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(colors.surfaceElevated)
            .border(1.dp, colors.border, RoundedCornerShape(8.dp))
            .clickable { onClick() }
            .padding(horizontal = 12.dp, vertical = 8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(text = text, style = MaterialTheme.typography.bodySmall, color = colors.textPrimary)
            Icon(Icons.Default.PlayArrow, contentDescription = null, tint = ElegantBlueBright, modifier = Modifier.size(16.dp))
        }
    }
}

@Composable
private fun ExampleCommandRow(text: String) {
    val colors = LocalAppColors.current

    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(ElegantBlueBright)
        )
        Spacer(modifier = Modifier.width(10.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.bodyMedium,
            color = colors.textSecondary
        )
    }
}
