package com.example.ui.viewmodel

import android.Manifest
import android.app.Application
import android.content.pm.PackageManager
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.settings.AppLanguage
import com.example.data.settings.LocalizationManager
import com.example.data.settings.SettingsRepository
import com.example.data.settings.ThemeMode
import com.example.data.settings.UserSettings
import com.example.service.VoiceAssistantService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class PermissionsState(
    val cameraAllowed: Boolean = false,
    val micAllowed: Boolean = false,
    val photosAllowed: Boolean = false,
)

data class SettingsUiState(
    val settings: UserSettings = UserSettings(),
    val currentLanguage: AppLanguage = AppLanguage.SUPPORTED_LANGUAGES.first(),
    val languageSearchQuery: String = "",
    val permissions: PermissionsState = PermissionsState(),
    val isClearHistoryDialogOpen: Boolean = false,
    val showTestNotificationToast: Boolean = false,
    val isVoiceAssistantDialogOpen: Boolean = false,
    val voiceDialogTranscript: String = "",
    val isVoiceThinking: Boolean = false,
    val voiceBotResponse: String = ""
)

class SettingsViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = SettingsRepository(application)
    val voiceService = VoiceAssistantService(application)

    private val _uiState = MutableStateFlow(
        SettingsUiState(
            settings = repository.settings.value,
            currentLanguage = AppLanguage.fromCode(repository.settings.value.languageCode),
            permissions = checkPermissions()
        )
    )
    val uiState: StateFlow<SettingsUiState> = _uiState.asStateFlow()

    val filteredLanguages: StateFlow<List<AppLanguage>> = _uiState.combine(
        MutableStateFlow(AppLanguage.SUPPORTED_LANGUAGES)
    ) { state, allLangs ->
        val query = state.languageSearchQuery.trim().lowercase()
        if (query.isEmpty()) {
            allLangs
        } else {
            allLangs.filter { lang ->
                lang.englishName.lowercase().contains(query) ||
                        lang.nativeName.lowercase().contains(query) ||
                        lang.code.lowercase().contains(query)
            }
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), AppLanguage.SUPPORTED_LANGUAGES)

    init {
        viewModelScope.launch {
            repository.settings.collect { newSettings ->
                _uiState.value = _uiState.value.copy(
                    settings = newSettings,
                    currentLanguage = AppLanguage.fromCode(newSettings.languageCode)
                )
            }
        }
        refreshPermissions()
    }

    fun setLanguageSearchQuery(query: String) {
        _uiState.value = _uiState.value.copy(languageSearchQuery = query)
    }

    fun selectLanguage(lang: AppLanguage) {
        repository.setLanguage(lang.code)
    }

    fun setThemeMode(themeMode: ThemeMode) {
        repository.setThemeMode(themeMode)
    }

    fun setNotificationsEnabled(enabled: Boolean) {
        repository.setNotificationsEnabled(enabled)
    }

    fun setScamAlertsEnabled(enabled: Boolean) {
        repository.setScamAlertsEnabled(enabled)
    }

    fun setSecurityTipsEnabled(enabled: Boolean) {
        repository.setSecurityTipsEnabled(enabled)
    }

    fun setScanResultNotifsEnabled(enabled: Boolean) {
        repository.setScanResultNotifsEnabled(enabled)
    }

    fun setVoiceAssistantEnabled(enabled: Boolean) {
        repository.setVoiceAssistantEnabled(enabled)
    }

    fun setVoiceInputEnabled(enabled: Boolean) {
        repository.setVoiceInputEnabled(enabled)
    }

    fun setVoiceResponsesEnabled(enabled: Boolean) {
        repository.setVoiceResponsesEnabled(enabled)
    }

    fun setAiPrivacyMode(enabled: Boolean) {
        repository.setAiPrivacyMode(enabled)
    }

    fun setClearHistoryDialogOpen(open: Boolean) {
        _uiState.value = _uiState.value.copy(isClearHistoryDialogOpen = open)
    }

    fun setVoiceAssistantDialogOpen(open: Boolean) {
        if (!open) {
            voiceService.stopSpeaking()
            voiceService.stopListening()
        }
        _uiState.value = _uiState.value.copy(
            isVoiceAssistantDialogOpen = open,
            voiceDialogTranscript = if (open) "" else _uiState.value.voiceDialogTranscript,
            voiceBotResponse = if (open) "" else _uiState.value.voiceBotResponse
        )
    }

    fun triggerTestNotification() {
        _uiState.value = _uiState.value.copy(showTestNotificationToast = true)
    }

    fun dismissTestNotification() {
        _uiState.value = _uiState.value.copy(showTestNotificationToast = false)
    }

    fun refreshPermissions() {
        _uiState.value = _uiState.value.copy(permissions = checkPermissions())
    }

    private fun checkPermissions(): PermissionsState {
        val app = getApplication<Application>()
        val cam = ContextCompat.checkSelfPermission(app, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        val mic = ContextCompat.checkSelfPermission(app, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        val photo = ContextCompat.checkSelfPermission(app, Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED ||
                ContextCompat.checkSelfPermission(app, "android.permission.READ_MEDIA_IMAGES") == PackageManager.PERMISSION_GRANTED

        return PermissionsState(
            cameraAllowed = cam,
            micAllowed = mic,
            photosAllowed = photo
        )
    }

    fun speakText(text: String) {
        val lang = _uiState.value.settings.languageCode
        if (_uiState.value.settings.voiceResponsesEnabled) {
            voiceService.speak(text, lang)
        }
    }

    fun stopSpeaking() {
        voiceService.stopSpeaking()
    }

    fun speakMessageAndExplain(message: String) {
        val lang = _uiState.value.settings.languageCode
        val promptText = "Message content: $message. Voice analysis: Reviewing for urgency cues, suspicious links, and unverified sender requests."
        voiceService.speak(promptText, lang)
    }

    fun getString(key: LocalizationManager.Key): String {
        return LocalizationManager.getString(key, _uiState.value.settings.languageCode)
    }

    fun executeVoiceCommand(command: String, onNavigate: (String) -> Unit) {
        _uiState.value = _uiState.value.copy(
            voiceDialogTranscript = command,
            isVoiceThinking = true
        )

        val cmdLower = command.lowercase()
        val lang = _uiState.value.settings.languageCode

        viewModelScope.launch {
            kotlinx.coroutines.delay(600)
            var responseText = ""
            when {
                cmdLower.contains("url") || cmdLower.contains("link") || cmdLower.contains("వెబ్సైట్") -> {
                    responseText = "Opening URL and Phishing Scanner."
                    onNavigate("url_scanner")
                }
                cmdLower.contains("message") || cmdLower.contains("sms") || cmdLower.contains("సందేశం") || cmdLower.contains("संदेश") -> {
                    responseText = "Opening SMS and Message Scanner."
                    onNavigate("message_scanner")
                }
                cmdLower.contains("recent") || cmdLower.contains("history") || cmdLower.contains("రికార్డు") || cmdLower.contains("इतिहास") -> {
                    responseText = "Navigating to your Scan History."
                    onNavigate("history")
                }
                cmdLower.contains("high risk") || cmdLower.contains("risk") || cmdLower.contains("ప్రమాదం") || cmdLower.contains("खतरा") -> {
                    responseText = "High Risk indicates multiple confirmed threat indicators such as suspicious domain mismatch, urgency manipulation, or credential theft attempts."
                }
                cmdLower.contains("tips") || cmdLower.contains("safety") || cmdLower.contains("భద్రత") || cmdLower.contains("सुझाव") -> {
                    responseText = "Always verify caller IDs, never share OTP codes, and never enter your UPI PIN to receive money."
                }
                else -> {
                    responseText = "I heard: \"$command\". You can ask me to check a message, scan a URL, or explain risk ratings."
                }
            }

            _uiState.value = _uiState.value.copy(
                isVoiceThinking = false,
                voiceBotResponse = responseText
            )

            if (_uiState.value.settings.voiceResponsesEnabled) {
                voiceService.speak(responseText, lang)
            }
        }
    }

    override fun onCleared() {
        super.onCleared()
        voiceService.destroy()
    }
}
