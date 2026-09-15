package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.data.settings.ThemeMode
import com.example.ui.navigation.Screen
import com.example.ui.screens.AboutScreen
import com.example.ui.screens.AuthScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.EditProfileScreen
import com.example.ui.screens.HistoryScreen
import com.example.ui.screens.ImageScannerScreen
import com.example.ui.screens.MessageScannerScreen
import com.example.ui.screens.PaymentScannerScreen
import com.example.ui.screens.ProfileScreen
import com.example.ui.screens.QrScannerScreen
import com.example.ui.screens.ResultScreen
import com.example.ui.screens.SafetyScreen
import com.example.ui.screens.ScanCenterScreen
import com.example.ui.screens.UrlScannerScreen
import com.example.ui.screens.WelcomeScreen
import com.example.ui.screens.settings.AppearanceScreen
import com.example.ui.screens.settings.LanguageSelectionScreen
import com.example.ui.screens.settings.NotificationSettingsScreen
import com.example.ui.screens.settings.PermissionSettingsScreen
import com.example.ui.screens.settings.PrivacySecurityScreen
import com.example.ui.screens.settings.SettingsMainScreen
import com.example.ui.screens.settings.VoiceAssistantScreen
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.LocalAppColors
import com.example.ui.theme.MyApplicationTheme
import com.example.ui.viewmodel.AuthViewModel
import com.example.ui.viewmodel.ScanViewModel
import com.example.ui.viewmodel.SettingsViewModel

data class BottomNavTab(
    val title: String,
    val route: String,
    val icon: ImageVector,
    val testTag: String,
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            val settingsViewModel: SettingsViewModel = viewModel()
            val settingsState by settingsViewModel.uiState.collectAsState()

            val isDark = when (settingsState.settings.themeMode) {
                ThemeMode.DARK -> true
                ThemeMode.LIGHT -> false
                ThemeMode.SYSTEM -> isSystemInDarkTheme()
            }

            MyApplicationTheme(darkTheme = isDark) {
                ScamShieldApp(settingsViewModel = settingsViewModel)
            }
        }
    }
}

@Composable
fun ScamShieldApp(
    settingsViewModel: SettingsViewModel = viewModel(),
) {
    val navController = rememberNavController()
    val authViewModel: AuthViewModel = viewModel()
    val scanViewModel: ScanViewModel = viewModel()

    val authState by authViewModel.uiState.collectAsState()
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = navBackStackEntry?.destination?.route
    val colors = LocalAppColors.current

    val bottomNavItems = listOf(
        BottomNavTab("Home", Screen.Dashboard.route, Icons.Default.Home, "nav_home"),
        BottomNavTab("Scan", Screen.ScanCenter.route, Icons.Default.QrCodeScanner, "nav_scan"),
        BottomNavTab("Safety Hub", Screen.Safety.route, Icons.Default.Shield, "nav_safety"),
        BottomNavTab("History", Screen.History.route, Icons.Default.History, "nav_history"),
        BottomNavTab("Profile", Screen.Profile.route, Icons.Default.Person, "nav_profile")
    )

    val showBottomBar = currentRoute in listOf(
        Screen.Dashboard.route,
        Screen.ScanCenter.route,
        Screen.Safety.route,
        Screen.History.route,
        Screen.Profile.route
    )

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = colors.background,
        bottomBar = {
            if (showBottomBar) {
                NavigationBar(
                    containerColor = colors.surface,
                    contentColor = colors.textPrimary,
                    tonalElevation = 8.dp,
                    modifier = Modifier
                        .border(1.dp, colors.border)
                        .testTag("bottom_nav_bar")
                ) {
                    bottomNavItems.forEach { item ->
                        val isSelected = currentRoute == item.route
                        NavigationBarItem(
                            icon = {
                                Icon(
                                    imageVector = item.icon,
                                    contentDescription = item.title,
                                    modifier = Modifier.size(24.dp)
                                )
                            },
                            label = {
                                Text(
                                    text = item.title,
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
                                        fontSize = 11.sp
                                    )
                                )
                            },
                            selected = isSelected,
                            onClick = {
                                if (currentRoute != item.route) {
                                    navController.navigate(item.route) {
                                        popUpTo(navController.graph.findStartDestination().id) {
                                            saveState = true
                                        }
                                        launchSingleTop = true
                                        restoreState = true
                                    }
                                }
                            },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = ElegantBlueBright,
                                selectedTextColor = ElegantBlueBright,
                                indicatorColor = ElegantBluePrimary.copy(alpha = 0.25f),
                                unselectedIconColor = colors.textMuted,
                                unselectedTextColor = colors.textMuted
                            ),
                            modifier = Modifier.testTag(item.testTag)
                        )
                    }
                }
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = Screen.Welcome.route,
            modifier = Modifier.padding(innerPadding)
        ) {
            composable(Screen.Welcome.route) {
                WelcomeScreen(
                    onGetStarted = {
                        if (authState.isAuthenticated) {
                            navController.navigate(Screen.Dashboard.route) {
                                popUpTo(Screen.Welcome.route) { inclusive = true }
                            }
                        } else {
                            navController.navigate(Screen.Auth.route) {
                                popUpTo(Screen.Welcome.route) { inclusive = true }
                            }
                        }
                    },
                    onTryDemo = {
                        authViewModel.signInAsGuest()
                        navController.navigate(Screen.Dashboard.route) {
                            popUpTo(Screen.Welcome.route) { inclusive = true }
                        }
                    },
                    onSkipToDemo = {
                        authViewModel.signInAsGuest()
                        navController.navigate(Screen.Dashboard.route) {
                            popUpTo(Screen.Welcome.route) { inclusive = true }
                        }
                    }
                )
            }

            composable(Screen.Auth.route) {
                AuthScreen(
                    authViewModel = authViewModel,
                    onAuthSuccess = {
                        navController.navigate(Screen.Dashboard.route) {
                            popUpTo(Screen.Auth.route) { inclusive = true }
                        }
                    },
                    onSkipAsGuest = {
                        authViewModel.signInAsGuest()
                        navController.navigate(Screen.Dashboard.route) {
                            popUpTo(Screen.Auth.route) { inclusive = true }
                        }
                    }
                )
            }

            composable(Screen.Dashboard.route) {
                DashboardScreen(
                    scanViewModel = scanViewModel,
                    onNavigateToScanCenter = { navController.navigate(Screen.ScanCenter.route) },
                    onNavigateToUrlScan = { navController.navigate(Screen.UrlScanner.route) },
                    onNavigateToMessageScan = { navController.navigate(Screen.MessageScanner.route) },
                    onNavigateToImageScan = { navController.navigate(Screen.ImageScanner.route) },
                    onNavigateToQrScan = { navController.navigate(Screen.QrScanner.route) },
                    onNavigateToPaymentScan = { navController.navigate(Screen.PaymentScanner.route) },
                    onNavigateToResult = { scanResult ->
                        scanViewModel.setCurrentResult(scanResult)
                        navController.navigate(Screen.Result.route)
                    },
                    onNavigateToHistory = { navController.navigate(Screen.History.route) },
                    onNavigateToSettings = { navController.navigate(Screen.Settings.route) }
                )
            }

            composable(Screen.ScanCenter.route) {
                ScanCenterScreen(
                    onNavigateToUrlScan = { navController.navigate(Screen.UrlScanner.route) },
                    onNavigateToMessageScan = { navController.navigate(Screen.MessageScanner.route) },
                    onNavigateToImageScan = { navController.navigate(Screen.ImageScanner.route) },
                    onNavigateToQrScan = { navController.navigate(Screen.QrScanner.route) },
                    onNavigateToPaymentScan = { navController.navigate(Screen.PaymentScanner.route) }
                )
            }

            composable(Screen.UrlScanner.route) {
                UrlScannerScreen(
                    scanViewModel = scanViewModel,
                    onNavigateBack = { navController.popBackStack() },
                    onScanSuccess = {
                        navController.navigate(Screen.Result.route)
                    }
                )
            }

            composable(Screen.MessageScanner.route) {
                MessageScannerScreen(
                    scanViewModel = scanViewModel,
                    settingsViewModel = settingsViewModel,
                    onNavigateBack = { navController.popBackStack() },
                    onScanSuccess = {
                        navController.navigate(Screen.Result.route)
                    }
                )
            }

            composable(Screen.ImageScanner.route) {
                ImageScannerScreen(
                    scanViewModel = scanViewModel,
                    onNavigateBack = { navController.popBackStack() },
                    onScanSuccess = {
                        navController.navigate(Screen.Result.route)
                    }
                )
            }

            composable(Screen.QrScanner.route) {
                QrScannerScreen(
                    scanViewModel = scanViewModel,
                    onNavigateBack = { navController.popBackStack() },
                    onScanSuccess = {
                        navController.navigate(Screen.Result.route)
                    }
                )
            }

            composable(Screen.PaymentScanner.route) {
                PaymentScannerScreen(
                    scanViewModel = scanViewModel,
                    onNavigateBack = { navController.popBackStack() },
                    onScanSuccess = {
                        navController.navigate(Screen.Result.route)
                    }
                )
            }

            composable(Screen.Result.route) {
                ResultScreen(
                    scanResult = scanViewModel.uiState.collectAsState().value.currentResult,
                    scanViewModel = scanViewModel,
                    onNavigateBack = { navController.popBackStack() },
                    onScanAnother = {
                        navController.navigate(Screen.ScanCenter.route) {
                            popUpTo(Screen.Dashboard.route)
                        }
                    }
                )
            }

            composable(Screen.History.route) {
                HistoryScreen(
                    scanViewModel = scanViewModel,
                    onSelectScan = { scanResult ->
                        scanViewModel.setCurrentResult(scanResult)
                        navController.navigate(Screen.Result.route)
                    }
                )
            }

            composable(Screen.Safety.route) {
                SafetyScreen()
            }

            composable(Screen.Profile.route) {
                ProfileScreen(
                    authViewModel = authViewModel,
                    scanViewModel = scanViewModel,
                    onNavigateToAbout = { navController.navigate(Screen.About.route) },
                    onNavigateToLanguage = { navController.navigate(Screen.SettingsLanguage.route) },
                    onNavigateToPrivacy = { navController.navigate(Screen.SettingsPrivacy.route) },
                    onNavigateToAppearance = { navController.navigate(Screen.SettingsAppearance.route) },
                    onNavigateToNotifications = { navController.navigate(Screen.SettingsNotifications.route) },
                    onNavigateToPermissions = { navController.navigate(Screen.SettingsPermissions.route) },
                    onNavigateToVoice = { navController.navigate(Screen.SettingsVoice.route) },
                    onNavigateToEditProfile = { navController.navigate(Screen.EditProfile.route) },
                    onNavigateToScanResult = { scanResult ->
                        scanViewModel.setCurrentResult(scanResult)
                        navController.navigate(Screen.Result.route)
                    },
                    onNavigateToScanCenter = { navController.navigate(Screen.ScanCenter.route) },
                    onLogout = {
                        authViewModel.logout()
                        navController.navigate(Screen.Welcome.route) {
                            popUpTo(0) { inclusive = true }
                        }
                    }
                )
            }

            composable(Screen.EditProfile.route) {
                EditProfileScreen(
                    authViewModel = authViewModel,
                    onNavigateBack = { navController.popBackStack() }
                )
            }

            composable(Screen.About.route) {
                AboutScreen(
                    onNavigateBack = { navController.popBackStack() }
                )
            }

            // Settings Navigation Routes
            composable(Screen.Settings.route) {
                SettingsMainScreen(
                    settingsViewModel = settingsViewModel,
                    onNavigateBack = { navController.popBackStack() },
                    onNavigateToLanguage = { navController.navigate(Screen.SettingsLanguage.route) },
                    onNavigateToPrivacy = { navController.navigate(Screen.SettingsPrivacy.route) },
                    onNavigateToAppearance = { navController.navigate(Screen.SettingsAppearance.route) },
                    onNavigateToNotifications = { navController.navigate(Screen.SettingsNotifications.route) },
                    onNavigateToPermissions = { navController.navigate(Screen.SettingsPermissions.route) },
                    onNavigateToVoice = { navController.navigate(Screen.SettingsVoice.route) },
                    onNavigateToAbout = { navController.navigate(Screen.About.route) }
                )
            }

            composable(Screen.SettingsLanguage.route) {
                LanguageSelectionScreen(
                    settingsViewModel = settingsViewModel,
                    onNavigateBack = { navController.popBackStack() }
                )
            }

            composable(Screen.SettingsPrivacy.route) {
                PrivacySecurityScreen(
                    settingsViewModel = settingsViewModel,
                    scanViewModel = scanViewModel,
                    onNavigateBack = { navController.popBackStack() }
                )
            }

            composable(Screen.SettingsAppearance.route) {
                AppearanceScreen(
                    settingsViewModel = settingsViewModel,
                    onNavigateBack = { navController.popBackStack() }
                )
            }

            composable(Screen.SettingsNotifications.route) {
                NotificationSettingsScreen(
                    settingsViewModel = settingsViewModel,
                    onNavigateBack = { navController.popBackStack() }
                )
            }

            composable(Screen.SettingsPermissions.route) {
                PermissionSettingsScreen(
                    settingsViewModel = settingsViewModel,
                    onNavigateBack = { navController.popBackStack() }
                )
            }

            composable(Screen.SettingsVoice.route) {
                VoiceAssistantScreen(
                    settingsViewModel = settingsViewModel,
                    onNavigateBack = { navController.popBackStack() },
                    onNavigateToLanguage = { navController.navigate(Screen.SettingsLanguage.route) },
                    onNavigateToRoute = { route ->
                        navController.navigate(route)
                    }
                )
            }
        }
    }
}
