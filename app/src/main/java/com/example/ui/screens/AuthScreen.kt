package com.example.ui.screens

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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.TabRowDefaults
import androidx.compose.material3.TabRowDefaults.tabIndicatorOffset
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.ui.components.CyberButton
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantDarkBg
import com.example.ui.theme.ElegantDarkBorder
import com.example.ui.theme.ElegantDarkSurface
import com.example.ui.theme.ElegantDarkSurfaceElevated
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.theme.TextSlate100
import com.example.ui.theme.TextSlate400
import com.example.ui.viewmodel.AuthViewModel

@Composable
fun AuthScreen(
    authViewModel: AuthViewModel,
    onAuthSuccess: () -> Unit,
    onSkipAsGuest: () -> Unit = {
        authViewModel.signInAsGuest()
        onAuthSuccess()
    },
    modifier: Modifier = Modifier
) {
    val authState by authViewModel.uiState.collectAsState()
    var selectedTab by remember { mutableStateOf(0) } // 0: Login, 1: Register

    var loginEmail by remember { mutableStateOf("user@scamshield.ai") }
    var loginPassword by remember { mutableStateOf("••••••••") }

    var registerName by remember { mutableStateOf("") }
    var registerEmail by remember { mutableStateOf("") }
    var registerPassword by remember { mutableStateOf("") }
    var registerConfirmPassword by remember { mutableStateOf("") }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(ElegantDarkBg)
            .verticalScroll(rememberScrollState())
            .padding(24.dp)
            .testTag("auth_screen"),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(modifier = Modifier.height(24.dp))

        // Shield Logo
        Box(
            modifier = Modifier
                .size(70.dp)
                .clip(CircleShape)
                .background(ElegantBluePrimary.copy(alpha = 0.15f))
                .border(1.5.dp, ElegantBlueBright, CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.Default.Shield,
                contentDescription = null,
                tint = ElegantBlueBright,
                modifier = Modifier.size(36.dp)
            )
        }

        Spacer(modifier = Modifier.height(16.dp))

        Text(
            text = "SCAMSHIELD AI",
            style = MaterialTheme.typography.titleLarge.copy(
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.sp
            ),
            color = TextSlate100
        )

        Text(
            text = if (selectedTab == 0) "Sign in to access your security dashboard" else "Create your ScamShield account",
            style = MaterialTheme.typography.bodySmall,
            color = TextSlate400
        )

        Spacer(modifier = Modifier.height(24.dp))

        // Tabs
        TabRow(
            selectedTabIndex = selectedTab,
            containerColor = ElegantDarkSurface,
            contentColor = ElegantBlueBright,
            indicator = { tabPositions ->
                TabRowDefaults.SecondaryIndicator(
                    modifier = Modifier.tabIndicatorOffset(tabPositions[selectedTab]),
                    color = ElegantBlueBright
                )
            },
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(12.dp))
        ) {
            Tab(
                selected = selectedTab == 0,
                onClick = { selectedTab = 0 },
                text = {
                    Text(
                        text = "Login",
                        fontWeight = if (selectedTab == 0) FontWeight.Bold else FontWeight.Normal,
                        color = if (selectedTab == 0) ElegantBlueBright else TextSlate400
                    )
                },
                modifier = Modifier.testTag("tab_login")
            )
            Tab(
                selected = selectedTab == 1,
                onClick = { selectedTab = 1 },
                text = {
                    Text(
                        text = "Register",
                        fontWeight = if (selectedTab == 1) FontWeight.Bold else FontWeight.Normal,
                        color = if (selectedTab == 1) ElegantBlueBright else TextSlate400
                    )
                },
                modifier = Modifier.testTag("tab_register")
            )
        }

        Spacer(modifier = Modifier.height(24.dp))

        if (authState.authError != null) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(RiskRoseHigh.copy(alpha = 0.15f))
                    .border(1.dp, RiskRoseHigh.copy(alpha = 0.4f), RoundedCornerShape(8.dp))
                    .padding(12.dp)
            ) {
                Text(
                    text = authState.authError ?: "",
                    style = MaterialTheme.typography.bodySmall,
                    color = RiskRoseHigh
                )
            }
            Spacer(modifier = Modifier.height(16.dp))
        }

        if (selectedTab == 0) {
            // LOGIN FORM
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                OutlinedTextField(
                    value = loginEmail,
                    onValueChange = {
                        loginEmail = it
                        authViewModel.clearError()
                    },
                    label = { Text("Email Address") },
                    leadingIcon = { Icon(Icons.Default.Email, contentDescription = null, tint = ElegantBlueBright) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("login_email_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBlueBright,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurface,
                        unfocusedContainerColor = ElegantDarkSurface,
                        focusedTextColor = TextSlate100,
                        unfocusedTextColor = TextSlate100
                    )
                )

                OutlinedTextField(
                    value = loginPassword,
                    onValueChange = {
                        loginPassword = it
                        authViewModel.clearError()
                    },
                    label = { Text("Password") },
                    leadingIcon = { Icon(Icons.Default.Lock, contentDescription = null, tint = ElegantBlueBright) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("login_password_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBlueBright,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurface,
                        unfocusedContainerColor = ElegantDarkSurface,
                        focusedTextColor = TextSlate100,
                        unfocusedTextColor = TextSlate100
                    )
                )

                Spacer(modifier = Modifier.height(8.dp))

                CyberButton(
                    text = "Login",
                    onClick = {
                        authViewModel.login(loginEmail, loginPassword, onAuthSuccess)
                    },
                    testTag = "auth_login_btn"
                )
            }
        } else {
            // REGISTER FORM
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                OutlinedTextField(
                    value = registerName,
                    onValueChange = {
                        registerName = it
                        authViewModel.clearError()
                    },
                    label = { Text("Full Name") },
                    leadingIcon = { Icon(Icons.Default.Person, contentDescription = null, tint = ElegantBlueBright) },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("register_name_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBlueBright,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurface,
                        unfocusedContainerColor = ElegantDarkSurface,
                        focusedTextColor = TextSlate100,
                        unfocusedTextColor = TextSlate100
                    )
                )

                OutlinedTextField(
                    value = registerEmail,
                    onValueChange = {
                        registerEmail = it
                        authViewModel.clearError()
                    },
                    label = { Text("Email Address") },
                    leadingIcon = { Icon(Icons.Default.Email, contentDescription = null, tint = ElegantBlueBright) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("register_email_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBlueBright,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurface,
                        unfocusedContainerColor = ElegantDarkSurface,
                        focusedTextColor = TextSlate100,
                        unfocusedTextColor = TextSlate100
                    )
                )

                OutlinedTextField(
                    value = registerPassword,
                    onValueChange = {
                        registerPassword = it
                        authViewModel.clearError()
                    },
                    label = { Text("Password") },
                    leadingIcon = { Icon(Icons.Default.Lock, contentDescription = null, tint = ElegantBlueBright) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("register_password_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBlueBright,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurface,
                        unfocusedContainerColor = ElegantDarkSurface,
                        focusedTextColor = TextSlate100,
                        unfocusedTextColor = TextSlate100
                    )
                )

                OutlinedTextField(
                    value = registerConfirmPassword,
                    onValueChange = {
                        registerConfirmPassword = it
                        authViewModel.clearError()
                    },
                    label = { Text("Confirm Password") },
                    leadingIcon = { Icon(Icons.Default.Lock, contentDescription = null, tint = ElegantBlueBright) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("register_confirm_password_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBlueBright,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurface,
                        unfocusedContainerColor = ElegantDarkSurface,
                        focusedTextColor = TextSlate100,
                        unfocusedTextColor = TextSlate100
                    )
                )

                Spacer(modifier = Modifier.height(8.dp))

                CyberButton(
                    text = "Create Account",
                    onClick = {
                        authViewModel.register(
                            name = registerName,
                            email = registerEmail,
                            pass = registerPassword,
                            confirmPass = registerConfirmPassword,
                            onSuccess = onAuthSuccess
                        )
                    },
                    testTag = "auth_create_account_btn"
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Demo Quick-Fill
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(10.dp))
                .background(ElegantDarkSurfaceElevated)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(10.dp))
                .clickable {
                    loginEmail = "alex.rivera@scamshield.ai"
                    loginPassword = "Password123"
                    authViewModel.login(loginEmail, loginPassword, onAuthSuccess)
                }
                .padding(horizontal = 16.dp, vertical = 10.dp)
                .testTag("quick_demo_login_btn")
        ) {
            Text(
                text = "⚡ Quick Demo Auto-Login",
                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                color = ElegantBlueBright
            )
        }
    }
}
