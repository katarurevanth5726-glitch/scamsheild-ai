package com.example.data.settings

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class SettingsRepository(context: Context) {

    private val prefs: SharedPreferences = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(loadSettings())
    val settings: StateFlow<UserSettings> = _settings.asStateFlow()

    private fun loadSettings(): UserSettings {
        val langCode = prefs.getString(KEY_LANGUAGE_CODE, "en") ?: "en"
        val themeOrdinal = prefs.getInt(KEY_THEME_MODE, ThemeMode.DARK.ordinal)
        val themeMode = ThemeMode.values().getOrElse(themeOrdinal) { ThemeMode.DARK }
        val notifs = prefs.getBoolean(KEY_NOTIFICATIONS_ENABLED, true)
        val scamAlerts = prefs.getBoolean(KEY_SCAM_ALERTS_ENABLED, true)
        val secTips = prefs.getBoolean(KEY_SECURITY_TIPS_ENABLED, true)
        val scanResultNotifs = prefs.getBoolean(KEY_SCAN_RESULT_NOTIFS_ENABLED, true)
        val voiceAssist = prefs.getBoolean(KEY_VOICE_ASSISTANT_ENABLED, true)
        val voiceInput = prefs.getBoolean(KEY_VOICE_INPUT_ENABLED, true)
        val voiceResp = prefs.getBoolean(KEY_VOICE_RESPONSES_ENABLED, true)
        val aiPrivacy = prefs.getBoolean(KEY_AI_PRIVACY_MODE, true)

        return UserSettings(
            languageCode = langCode,
            themeMode = themeMode,
            notificationsEnabled = notifs,
            scamAlertsEnabled = scamAlerts,
            securityTipsEnabled = secTips,
            scanResultNotifsEnabled = scanResultNotifs,
            voiceAssistantEnabled = voiceAssist,
            voiceInputEnabled = voiceInput,
            voiceResponsesEnabled = voiceResp,
            aiPrivacyMode = aiPrivacy
        )
    }

    fun setLanguage(languageCode: String) {
        prefs.edit().putString(KEY_LANGUAGE_CODE, languageCode).apply()
        _settings.value = _settings.value.copy(languageCode = languageCode)
    }

    fun setThemeMode(themeMode: ThemeMode) {
        prefs.edit().putInt(KEY_THEME_MODE, themeMode.ordinal).apply()
        _settings.value = _settings.value.copy(themeMode = themeMode)
    }

    fun setNotificationsEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_NOTIFICATIONS_ENABLED, enabled).apply()
        _settings.value = _settings.value.copy(notificationsEnabled = enabled)
    }

    fun setScamAlertsEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_SCAM_ALERTS_ENABLED, enabled).apply()
        _settings.value = _settings.value.copy(scamAlertsEnabled = enabled)
    }

    fun setSecurityTipsEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_SECURITY_TIPS_ENABLED, enabled).apply()
        _settings.value = _settings.value.copy(securityTipsEnabled = enabled)
    }

    fun setScanResultNotifsEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_SCAN_RESULT_NOTIFS_ENABLED, enabled).apply()
        _settings.value = _settings.value.copy(scanResultNotifsEnabled = enabled)
    }

    fun setVoiceAssistantEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_VOICE_ASSISTANT_ENABLED, enabled).apply()
        _settings.value = _settings.value.copy(voiceAssistantEnabled = enabled)
    }

    fun setVoiceInputEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_VOICE_INPUT_ENABLED, enabled).apply()
        _settings.value = _settings.value.copy(voiceInputEnabled = enabled)
    }

    fun setVoiceResponsesEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_VOICE_RESPONSES_ENABLED, enabled).apply()
        _settings.value = _settings.value.copy(voiceResponsesEnabled = enabled)
    }

    fun setAiPrivacyMode(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AI_PRIVACY_MODE, enabled).apply()
        _settings.value = _settings.value.copy(aiPrivacyMode = enabled)
    }

    companion object {
        private const val PREFS_NAME = "scamshield_settings_prefs"
        private const val KEY_LANGUAGE_CODE = "key_language_code"
        private const val KEY_THEME_MODE = "key_theme_mode"
        private const val KEY_NOTIFICATIONS_ENABLED = "key_notifications_enabled"
        private const val KEY_SCAM_ALERTS_ENABLED = "key_scam_alerts_enabled"
        private const val KEY_SECURITY_TIPS_ENABLED = "key_security_tips_enabled"
        private const val KEY_SCAN_RESULT_NOTIFS_ENABLED = "key_scan_result_notifs_enabled"
        private const val KEY_VOICE_ASSISTANT_ENABLED = "key_voice_assistant_enabled"
        private const val KEY_VOICE_INPUT_ENABLED = "key_voice_input_enabled"
        private const val KEY_VOICE_RESPONSES_ENABLED = "key_voice_responses_enabled"
        private const val KEY_AI_PRIVACY_MODE = "key_ai_privacy_mode"
    }
}
