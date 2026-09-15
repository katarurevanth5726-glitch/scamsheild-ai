package com.example.data.remote

import android.util.Log
import com.example.BuildConfig
import com.example.data.model.RiskLevel
import com.example.data.model.ScanResult
import com.example.data.model.ScanType
import com.example.data.model.SignalSeverity
import com.example.data.model.ThreatSignal
import com.example.domain.ScamRiskEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class GeminiService {

    private val client = OkHttpClient.Builder()
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(30, TimeUnit.SECONDS)
        .build()

    suspend fun analyzeContentWithAi(
        type: ScanType,
        content: String,
        metadata: Map<String, String> = emptyMap()
    ): ScanResult = withContext(Dispatchers.IO) {
        val apiKey = BuildConfig.GEMINI_API_KEY
        if (apiKey.isBlank() || apiKey == "MY_GEMINI_API_KEY") {
            Log.d("GeminiService", "Using Prototype Risk Assessment Engine (no API key configured)")
            return@withContext ScamRiskEngine.analyze(type, content, metadata, isAiDerived = false)
        }

        try {
            val prompt = buildAiPrompt(type, content, metadata)
            val jsonPayload = JSONObject().apply {
                val contentsArray = JSONArray().apply {
                    val partObj = JSONObject().apply {
                        put("text", prompt)
                    }
                    val partsArray = JSONArray().apply { put(partObj) }
                    put(JSONObject().apply { put("parts", partsArray) })
                }
                put("contents", contentsArray)

                val genConfig = JSONObject().apply {
                    put("temperature", 0.2)
                    val respFormat = JSONObject().apply {
                        put("mimeType", "application/json")
                    }
                    put("responseFormat", respFormat)
                }
                put("generationConfig", genConfig)

                val systemInstruction = JSONObject().apply {
                    val parts = JSONArray().apply {
                        put(JSONObject().apply {
                            put("text", "You are ScamShield AI, an expert cybersecurity threat analyst. Analyze the given content for scams, phishing, fraud, or legitimate patterns. Output STRICT JSON only.")
                        })
                    }
                    put("parts", parts)
                }
                put("systemInstruction", systemInstruction)
            }

            val requestBody = jsonPayload.toString().toRequestBody("application/json".toMediaType())
            val request = Request.Builder()
                .url("https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=$apiKey")
                .post(requestBody)
                .build()

            val response = client.newCall(request).execute()
            if (!response.isSuccessful) {
                Log.w("GeminiService", "AI API returned ${response.code}, falling back to local risk engine")
                return@withContext ScamRiskEngine.analyze(type, content, metadata, isAiDerived = false)
            }

            val responseBodyString = response.body?.string() ?: ""
            val parsedResult = parseGeminiResponse(responseBodyString, type, content, metadata)
            if (parsedResult != null) {
                return@withContext parsedResult
            } else {
                return@withContext ScamRiskEngine.analyze(type, content, metadata, isAiDerived = false)
            }
        } catch (e: Exception) {
            Log.w("GeminiService", "Exception during AI call: ${e.message}, falling back to local risk engine", e)
            return@withContext ScamRiskEngine.analyze(type, content, metadata, isAiDerived = false)
        }
    }

    private fun buildAiPrompt(type: ScanType, content: String, metadata: Map<String, String>): String {
        return """
            Analyze the following ${type.displayName} suspicious digital content for scam risk.
            Content:
            ```
            $content
            ```
            ${if (metadata.isNotEmpty()) "Context Metadata: $metadata" else ""}

            Evaluate:
            - Urgency, threats, panic triggers
            - Financial requests, rewards, prizes, refunds
            - OTP / password / KYC credential harvesting
            - Impersonation of trusted brands, government, or utilities
            - Domain, URL, or UPI structures

            Provide a JSON response with this EXACT schema:
            {
              "riskScore": <integer between 0 and 100>,
              "riskLevel": "<SAFE | CAUTION | HIGH_RISK>",
              "signals": [
                {
                  "title": "<Short signal title>",
                  "description": "<Detailed reason why this signal was identified>",
                  "severity": "<CRITICAL | WARNING | INFO>"
                }
              ],
              "explanation": "<Concise paragraph explaining why this content received this risk score>",
              "recommendations": [
                "<Actionable safety recommendation 1>",
                "<Actionable safety recommendation 2>",
                "<Actionable safety recommendation 3>"
              ],
              "technicalSignals": {
                "<key1>": "<value1>",
                "<key2>": "<value2>"
              }
            }
        """.trimIndent()
    }

    private fun parseGeminiResponse(
        jsonStr: String,
        type: ScanType,
        originalContent: String,
        metadata: Map<String, String>
    ): ScanResult? {
        try {
            val root = JSONObject(jsonStr)
            val candidates = root.optJSONArray("candidates") ?: return null
            if (candidates.length() == 0) return null
            val contentObj = candidates.getJSONObject(0).optJSONObject("content") ?: return null
            val parts = contentObj.optJSONArray("parts") ?: return null
            if (parts.length() == 0) return null
            val rawText = parts.getJSONObject(0).optString("text", "")
            if (rawText.isBlank()) return null

            val aiJson = JSONObject(rawText)
            val score = aiJson.optInt("riskScore", 50).coerceIn(0, 100)
            val levelStr = aiJson.optString("riskLevel", RiskLevel.fromScore(score).name)
            val level = try {
                RiskLevel.valueOf(levelStr)
            } catch (e: Exception) {
                RiskLevel.fromScore(score)
            }

            val signalsList = mutableListOf<ThreatSignal>()
            val signalsArray = aiJson.optJSONArray("signals")
            if (signalsArray != null) {
                for (i in 0 until signalsArray.length()) {
                    val sigObj = signalsArray.getJSONObject(i)
                    signalsList.add(
                        ThreatSignal(
                            title = sigObj.optString("title", "Signal"),
                            description = sigObj.optString("description", ""),
                            severity = try {
                                SignalSeverity.valueOf(sigObj.optString("severity", "WARNING"))
                            } catch (e: Exception) {
                                SignalSeverity.WARNING
                            }
                        )
                    )
                }
            }

            val recsList = mutableListOf<String>()
            val recsArray = aiJson.optJSONArray("recommendations")
            if (recsArray != null) {
                for (i in 0 until recsArray.length()) {
                    recsList.add(recsArray.getString(i))
                }
            }

            val techMap = mutableMapOf<String, String>()
            val techObj = aiJson.optJSONObject("technicalSignals")
            if (techObj != null) {
                val keys = techObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    techMap[k] = techObj.optString(k)
                }
            }

            val explanation = aiJson.optString("explanation", "AI analyzed content patterns and threat characteristics.")

            return ScanResult(
                scanType = type,
                inputPreview = if (originalContent.length > 50) originalContent.take(47) + "..." else originalContent,
                fullInput = originalContent,
                riskScore = score,
                riskLevel = level,
                signals = signalsList.ifEmpty {
                    listOf(
                        ThreatSignal("AI Pattern Scan Complete", "Evaluated linguistic and structural markers.", SignalSeverity.INFO)
                    )
                },
                explanation = explanation,
                recommendations = recsList.ifEmpty {
                    listOf(
                        "Always verify unknown requests through verified official channels."
                    )
                },
                analysisEngine = "AI Risk Assessment",
                technicalDetails = techMap,
                extractedMetadata = metadata
            )
        } catch (e: Exception) {
            Log.w("GeminiService", "Failed parsing Gemini JSON: ${e.message}")
            return null
        }
    }
}
