package com.example.data.model

enum class ScanType(val displayName: String, val iconName: String) {
    URL("URL / Website", "language"),
    MESSAGE("Message / SMS", "chat"),
    IMAGE("Screenshot / Image", "image"),
    QR_CODE("QR Code", "qr_code_scanner"),
    PAYMENT("Payment / UPI", "payment")
}

enum class RiskLevel(val label: String, val emoji: String, val description: String) {
    SAFE("SAFE", "🟢", "No significant threat indicators detected"),
    CAUTION("CAUTION", "🟡", "Potential risk signals found. Exercise caution"),
    HIGH_RISK("HIGH RISK", "🔴", "Multiple critical scam or phishing indicators identified");

    companion object {
        fun fromScore(score: Int): RiskLevel {
            return when {
                score < 30 -> SAFE
                score < 70 -> CAUTION
                else -> HIGH_RISK
            }
        }
    }
}

enum class SignalSeverity {
    CRITICAL,
    WARNING,
    INFO
}

data class ThreatSignal(
    val title: String,
    val description: String,
    val severity: SignalSeverity
)

data class ScanResult(
    val id: Long = 0,
    val scanType: ScanType,
    val inputPreview: String,
    val fullInput: String,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val signals: List<ThreatSignal>,
    val explanation: String,
    val recommendations: List<String>,
    val analysisEngine: String = "AI Risk Assessment", // "AI Risk Assessment" or "Prototype Risk Assessment"
    val timestamp: Long = System.currentTimeMillis(),
    val technicalDetails: Map<String, String> = emptyMap(),
    val extractedMetadata: Map<String, String> = emptyMap()
)
