package com.example.ui.navigation

sealed class Screen(val route: String) {
    object Welcome : Screen("welcome")
    object Auth : Screen("auth")
    object Dashboard : Screen("dashboard")
    object ScanCenter : Screen("scan_center")
    object UrlScanner : Screen("url_scanner")
    object MessageScanner : Screen("message_scanner")
    object ImageScanner : Screen("image_scanner")
    object QrScanner : Screen("qr_scanner")
    object PaymentScanner : Screen("payment_scanner")
    object Result : Screen("result")
    object History : Screen("history")
    object Safety : Screen("safety")
    object Profile : Screen("profile")
    object EditProfile : Screen("edit_profile")
    object About : Screen("about")
    object Settings : Screen("settings")
    object SettingsLanguage : Screen("settings_language")
    object SettingsPrivacy : Screen("settings_privacy")
    object SettingsAppearance : Screen("settings_appearance")
    object SettingsNotifications : Screen("settings_notifications")
    object SettingsPermissions : Screen("settings_permissions")
    object SettingsVoice : Screen("settings_voice")
}

sealed class BottomNavItem(
    val route: String,
    val title: String,
    val iconName: String
) {
    object Home : BottomNavItem(Screen.Dashboard.route, "Home", "home")
    object Scan : BottomNavItem(Screen.ScanCenter.route, "Scan", "shield")
    object History : BottomNavItem(Screen.History.route, "History", "history")
    object Safety : BottomNavItem(Screen.Safety.route, "Safety", "verified_user")
    object Profile : BottomNavItem(Screen.Profile.route, "Profile", "person")
}
