package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanDao {
    @Query("SELECT * FROM scans ORDER BY timestamp DESC")
    fun getAllScans(): Flow<List<ScanEntity>>

    @Query("SELECT * FROM scans WHERE id = :id")
    suspend fun getScanById(id: Long): ScanEntity?

    @Query("SELECT * FROM scans WHERE scanType = :type ORDER BY timestamp DESC")
    fun getScansByType(type: String): Flow<List<ScanEntity>>

    @Query("SELECT * FROM scans WHERE riskLevel = :riskLevel ORDER BY timestamp DESC")
    fun getScansByRisk(riskLevel: String): Flow<List<ScanEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertScan(scan: ScanEntity): Long

    @Query("DELETE FROM scans WHERE id = :id")
    suspend fun deleteScanById(id: Long)

    @Query("DELETE FROM scans")
    suspend fun deleteAllScans()

    @Query("SELECT COUNT(*) FROM scans")
    fun getTotalScansCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM scans WHERE riskLevel = 'SAFE'")
    fun getSafeScansCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM scans WHERE riskLevel = 'CAUTION'")
    fun getCautionScansCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM scans WHERE riskLevel = 'HIGH_RISK'")
    fun getHighRiskScansCount(): Flow<Int>
}
