package com.example.ui.viewmodel

import androidx.lifecycle.ViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class UserProfile(
    val id: String = "user_7482",
    val name: String = "Alex Rivera",
    val email: String = "alex.rivera@example.com",
    val createdAt: String = "August 2026",
    val securityLevel: String = "Protected",
    val isDemoMode: Boolean = true
)

data class AuthUiState(
    val isAuthenticated: Boolean = true, // Default to demo authenticated for smooth experience
    val user: UserProfile = UserProfile(),
    val isRegisterMode: Boolean = false,
    val authError: String? = null
)

class AuthViewModel : ViewModel() {
    private val _uiState = MutableStateFlow(AuthUiState())
    val uiState: StateFlow<AuthUiState> = _uiState.asStateFlow()

    fun login(email: String, pass: String, onSuccess: () -> Unit) {
        if (email.isBlank() || pass.isBlank()) {
            _uiState.value = _uiState.value.copy(authError = "Please enter both email and password")
            return
        }
        val nameFromEmail = email.substringBefore("@").replace(".", " ").capitalizeWords()
        _uiState.value = AuthUiState(
            isAuthenticated = true,
            user = UserProfile(name = nameFromEmail.ifBlank { "Alex Rivera" }, email = email),
            authError = null
        )
        onSuccess()
    }

    fun register(name: String, email: String, pass: String, confirmPass: String, onSuccess: () -> Unit) {
        if (name.isBlank() || email.isBlank() || pass.isBlank()) {
            _uiState.value = _uiState.value.copy(authError = "Please fill in all registration fields")
            return
        }
        if (pass != confirmPass) {
            _uiState.value = _uiState.value.copy(authError = "Passwords do not match")
            return
        }
        _uiState.value = AuthUiState(
            isAuthenticated = true,
            user = UserProfile(name = name, email = email),
            authError = null
        )
        onSuccess()
    }

    fun signInAsGuest() {
        _uiState.value = AuthUiState(
            isAuthenticated = true,
            user = UserProfile(name = "Guest User", email = "guest@scamshield.ai"),
            authError = null
        )
    }

    fun logout() {
        _uiState.value = _uiState.value.copy(isAuthenticated = false)
    }

    fun updateProfile(name: String, email: String) {
        _uiState.value = _uiState.value.copy(
            user = _uiState.value.user.copy(name = name, email = email)
        )
    }

    fun clearError() {
        _uiState.value = _uiState.value.copy(authError = null)
    }

    private fun String.capitalizeWords(): String = split(" ").joinToString(" ") { word ->
        word.replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }
    }
}
