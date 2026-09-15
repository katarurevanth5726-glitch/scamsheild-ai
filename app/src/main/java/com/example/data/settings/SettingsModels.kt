package com.example.data.settings

enum class ThemeMode(val displayName: String) {
    DARK("Dark Mode"),
    LIGHT("Light Mode"),
    SYSTEM("System Default")
}

data class AppLanguage(
    val code: String,
    val nativeName: String,
    val englishName: String,
    val isRtl: Boolean = false,
    val flagEmoji: String = ""
) {
    companion object {
        val SUPPORTED_LANGUAGES = listOf(
            AppLanguage("en", "English", "English", false, "🇺🇸"),
            AppLanguage("hi", "हिन्दी", "Hindi", false, "🇮🇳"),
            AppLanguage("te", "తెలుగు", "Telugu", false, "🇮🇳"),
            AppLanguage("ta", "தமிழ்", "Tamil", false, "🇮🇳"),
            AppLanguage("kn", "ಕನ್ನಡ", "Kannada", false, "🇮🇳"),
            AppLanguage("ml", "മലയാളം", "Malayalam", false, "🇮🇳"),
            AppLanguage("bn", "বাংলা", "Bengali", false, "🇮🇳"),
            AppLanguage("mr", "मराठी", "Marathi", false, "🇮🇳"),
            AppLanguage("gu", "ગુજરાતી", "Gujarati", false, "🇮🇳"),
            AppLanguage("pa", "ਪੰਜਾਬੀ", "Punjabi", false, "🇮🇳"),
            AppLanguage("ur", "اردو", "Urdu", true, "🇵🇰"),
            AppLanguage("or", "ଓଡ଼ିଆ", "Odia", false, "🇮🇳"),
            AppLanguage("as", "অসমীয়া", "Assamese", false, "🇮🇳"),
            AppLanguage("ne", "नेपाली", "Nepali", false, "🇳🇵"),
            AppLanguage("es", "Español", "Spanish", false, "🇪🇸"),
            AppLanguage("fr", "Français", "French", false, "🇫🇷"),
            AppLanguage("de", "Deutsch", "German", false, "🇩🇪"),
            AppLanguage("pt", "Português", "Portuguese", false, "🇵🇹"),
            AppLanguage("ar", "العربية", "Arabic", true, "🇸🇦"),
            AppLanguage("ja", "日本語", "Japanese", false, "🇯🇵")
        )

        fun fromCode(code: String): AppLanguage {
            return SUPPORTED_LANGUAGES.find { it.code.equals(code, ignoreCase = true) }
                ?: SUPPORTED_LANGUAGES.first()
        }
    }
}

data class UserSettings(
    val languageCode: String = "en",
    val themeMode: ThemeMode = ThemeMode.DARK,
    val notificationsEnabled: Boolean = true,
    val scamAlertsEnabled: Boolean = true,
    val securityTipsEnabled: Boolean = true,
    val scanResultNotifsEnabled: Boolean = true,
    val voiceAssistantEnabled: Boolean = true,
    val voiceInputEnabled: Boolean = true,
    val voiceResponsesEnabled: Boolean = true,
    val aiPrivacyMode: Boolean = true
)
