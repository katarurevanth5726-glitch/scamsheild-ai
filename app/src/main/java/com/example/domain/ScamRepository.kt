package com.example.domain

import com.example.data.local.AppDatabase
import com.example.data.local.ScanEntity
import com.example.data.model.ScanResult
import com.example.data.model.ScanType
import com.example.data.remote.GeminiService
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

class ScamRepository(
    database: AppDatabase,
    private val geminiService: GeminiService = GeminiService(),
) {
    private val scanDao = database.scanDao()

    val allScans: Flow<List<ScanResult>> = scanDao.getAllScans().map { entities ->
        entities.map { it.toScanResult() }
    }

    val totalScansCount: Flow<Int> = scanDao.getTotalScansCount()
    val safeScansCount: Flow<Int> = scanDao.getSafeScansCount()
    val cautionScansCount: Flow<Int> = scanDao.getCautionScansCount()
    val highRiskScansCount: Flow<Int> = scanDao.getHighRiskScansCount()

    suspend fun analyzeContent(
        type: ScanType,
        content: String,
        metadata: Map<String, String> = emptyMap(),
        forceLocal: Boolean = false
    ): ScanResult {
        return if (forceLocal) {
            ScamRiskEngine.analyze(type, content, metadata)
        } else {
            geminiService.analyzeContentWithAi(type, content, metadata)
        }
    }

    suspend fun saveScan(scanResult: ScanResult): Long {
        val entity = ScanEntity.fromScanResult(scanResult)
        return scanDao.insertScan(entity)
    }

    suspend fun getScanById(id: Long): ScanResult? {
        return scanDao.getScanById(id)?.toScanResult()
    }

    suspend fun deleteScan(id: Long) {
        scanDao.deleteScanById(id)
    }

    suspend fun clearAllHistory() {
        scanDao.deleteAllScans()
    }

    suspend fun seedInitialHistoryIfEmpty() {
        // We can seed a few initial demonstration scans if empty
    }
}
