package com.example.ui.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.local.AppDatabase
import com.example.data.model.RiskLevel
import com.example.data.model.ScanResult
import com.example.data.model.ScanType
import com.example.domain.ScamRepository
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class ScanUiState(
    val isScanning: Boolean = false,
    val currentStage: String = "",
    val stageIndex: Int = 1,
    val totalStages: Int = 4,
    val currentResult: ScanResult? = null,
    val isResultSaved: Boolean = false,
    val errorMessage: String? = null,
)

class ScanViewModel(application: Application) : AndroidViewModel(application) {

    private val repository: ScamRepository = ScamRepository(
        database = AppDatabase.getDatabase(application)
    )

    private val _uiState = MutableStateFlow(ScanUiState())
    val uiState: StateFlow<ScanUiState> = _uiState.asStateFlow()

    private val _searchQuery = MutableStateFlow("")
    val searchQuery = _searchQuery.asStateFlow()

    private val _selectedTypeFilter = MutableStateFlow<ScanType?>(null)
    val selectedTypeFilter = _selectedTypeFilter.asStateFlow()

    private val _selectedRiskFilter = MutableStateFlow<RiskLevel?>(null)
    val selectedRiskFilter = _selectedRiskFilter.asStateFlow()

    val allScans: StateFlow<List<ScanResult>> = combine(
        repository.allScans,
        _searchQuery,
        _selectedTypeFilter,
        _selectedRiskFilter
    ) { scans, query, typeFilter, riskFilter ->
        scans.filter { scan ->
            val matchesQuery = if (query.isBlank()) true else {
                scan.inputPreview.contains(query, ignoreCase = true) ||
                        scan.explanation.contains(query, ignoreCase = true) ||
                        scan.signals.any { it.title.contains(query, ignoreCase = true) }
            }
            val matchesType = (typeFilter == null) || (scan.scanType == typeFilter)
            val matchesRisk = (riskFilter == null) || (scan.riskLevel == riskFilter)
            matchesQuery && matchesType && matchesRisk
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val totalScans = repository.totalScansCount.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)
    val safeScans = repository.safeScansCount.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)
    val cautionScans = repository.cautionScansCount.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)
    val highRiskScans = repository.highRiskScansCount.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    fun setSearchQuery(query: String) {
        _searchQuery.value = query
    }

    fun setTypeFilter(type: ScanType?) {
        _selectedTypeFilter.value = type
    }

    fun setRiskFilter(risk: RiskLevel?) {
        _selectedRiskFilter.value = risk
    }

    fun performScan(
        type: ScanType,
        content: String,
        metadata: Map<String, String> = emptyMap(),
        onSuccess: (ScanResult) -> Unit
    ) {
        if (content.isBlank()) {
            _uiState.value = _uiState.value.copy(errorMessage = "Please enter or select content to analyze.")
            return
        }

        viewModelScope.launch {
            _uiState.value = ScanUiState(
                isScanning = true,
                currentStage = "1/4: Parsing syntax and protocols...",
                stageIndex = 1
            )
            delay(400)

            _uiState.value = _uiState.value.copy(
                currentStage = "2/4: Extracting suspicious signals & indicators...",
                stageIndex = 2
            )
            delay(400)

            _uiState.value = _uiState.value.copy(
                currentStage = "3/4: Evaluating risk vectors with AI threat engine...",
                stageIndex = 3
            )

            val result = repository.analyzeContent(type, content, metadata)
            delay(350)

            _uiState.value = _uiState.value.copy(
                currentStage = "4/4: Generating explainable safety report...",
                stageIndex = 4
            )
            delay(300)

            _uiState.value = _uiState.value.copy(
                isScanning = false,
                currentResult = result,
                isResultSaved = false,
                errorMessage = null
            )

            onSuccess(result)
        }
    }

    fun saveCurrentScan() {
        val result = _uiState.value.currentResult ?: return
        viewModelScope.launch {
            val insertedId = repository.saveScan(result)
            _uiState.value = _uiState.value.copy(
                isResultSaved = true,
                currentResult = result.copy(id = insertedId)
            )
        }
    }

    fun setCurrentResult(scan: ScanResult) {
        selectScanForDetails(scan)
    }

    fun selectScanForDetails(scan: ScanResult) {
        _uiState.value = _uiState.value.copy(
            currentResult = scan,
            isResultSaved = true
        )
    }

    fun deleteScan(id: Long) {
        viewModelScope.launch {
            repository.deleteScan(id)
        }
    }

    fun clearAllHistory() {
        viewModelScope.launch {
            repository.clearAllHistory()
        }
    }

    fun clearError() {
        _uiState.value = _uiState.value.copy(errorMessage = null)
    }

    fun setErrorMessage(message: String?) {
        _uiState.value = _uiState.value.copy(errorMessage = message)
    }
}
