package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey
import com.example.data.model.RiskLevel
import com.example.data.model.ScanResult
import com.example.data.model.ScanType
import com.example.data.model.SignalSeverity
import com.example.data.model.ThreatSignal
import org.json.JSONArray
import org.json.JSONObject

@Entity(tableName = "scans")
data class ScanEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val userId: String = "default_user",
    val scanType: String,
    val inputPreview: String,
    val fullInput: String,
    val riskScore: Int,
    val riskLevel: String,
    val signalsJson: String,
    val explanation: String,
    val recommendationsJson: String,
    val analysisEngine: String,
    val timestamp: Long,
    val technicalDetailsJson: String = "{}"
) {
    fun toScanResult(): ScanResult {
        val signalsList = mutableListOf<ThreatSignal>()
        try {
            val jsonArray = JSONArray(signalsJson)
            for (i in 0 until jsonArray.length()) {
                val obj = jsonArray.getJSONObject(i)
                signalsList.add(
                    ThreatSignal(
                        title = obj.optString("title", "Signal"),
                        description = obj.optString("description", ""),
                        severity = try {
                            SignalSeverity.valueOf(obj.optString("severity", "WARNING"))
                        } catch (e: Exception) {
                            SignalSeverity.WARNING
                        }
                    )
                )
            }
        } catch (e: Exception) {
            // ignore
        }

        val recsList = mutableListOf<String>()
        try {
            val jsonArray = JSONArray(recommendationsJson)
            for (i in 0 until jsonArray.length()) {
                recsList.add(jsonArray.getString(i))
            }
        } catch (e: Exception) {
            // ignore
        }

        val techMap = mutableMapOf<String, String>()
        try {
            val jsonObject = JSONObject(technicalDetailsJson)
            val keys = jsonObject.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                techMap[key] = jsonObject.optString(key)
            }
        } catch (e: Exception) {
            // ignore
        }

        val type = try {
            ScanType.valueOf(scanType)
        } catch (e: Exception) {
            ScanType.URL
        }

        val level = try {
            RiskLevel.valueOf(riskLevel)
        } catch (e: Exception) {
            RiskLevel.fromScore(riskScore)
        }

        return ScanResult(
            id = id,
            scanType = type,
            inputPreview = inputPreview,
            fullInput = fullInput,
            riskScore = riskScore,
            riskLevel = level,
            signals = signalsList,
            explanation = explanation,
            recommendations = recsList,
            analysisEngine = analysisEngine,
            timestamp = timestamp,
            technicalDetails = techMap
        )
    }

    companion object {
        fun fromScanResult(scan: ScanResult, userId: String = "default_user"): ScanEntity {
            val signalsArray = JSONArray()
            scan.signals.forEach { signal ->
                val obj = JSONObject()
                obj.put("title", signal.title)
                obj.put("description", signal.description)
                obj.put("severity", signal.severity.name)
                signalsArray.put(obj)
            }

            val recsArray = JSONArray()
            scan.recommendations.forEach { recsArray.put(it) }

            val techObj = JSONObject()
            scan.technicalDetails.forEach { (k, v) -> techObj.put(k, v) }

            return ScanEntity(
                id = scan.id,
                userId = userId,
                scanType = scan.scanType.name,
                inputPreview = scan.inputPreview,
                fullInput = scan.fullInput,
                riskScore = scan.riskScore,
                riskLevel = scan.riskLevel.name,
                signalsJson = signalsArray.toString(),
                explanation = scan.explanation,
                recommendationsJson = recsArray.toString(),
                analysisEngine = scan.analysisEngine,
                timestamp = scan.timestamp,
                technicalDetailsJson = techObj.toString()
            )
        }
    }
}
