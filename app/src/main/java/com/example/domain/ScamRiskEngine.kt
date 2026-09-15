package com.example.domain

import com.example.data.model.RiskLevel
import com.example.data.model.ScanResult
import com.example.data.model.ScanType
import com.example.data.model.SignalSeverity
import com.example.data.model.ThreatSignal
import java.net.URI
import java.util.Locale

object ScamRiskEngine {

    /**
     * Analyzes content deterministically with multi-signal threat scoring.
     */
    fun analyze(
        type: ScanType,
        content: String,
        metadata: Map<String, String> = emptyMap(),
        @Suppress("UNUSED_PARAMETER") isAiDerived: Boolean = false,
    ): ScanResult {
        return when (type) {
            ScanType.URL -> analyzeUrl(content)
            ScanType.MESSAGE -> analyzeMessage(content)
            ScanType.IMAGE -> analyzeImageContent(content, metadata)
            ScanType.QR_CODE -> analyzeQrContent(content, metadata)
            ScanType.PAYMENT -> analyzePaymentContent(content, metadata)
        }
    }

    // ----------------------------------------------------
    // 1. URL / WEBSITE SCANNER
    // ----------------------------------------------------
    fun analyzeUrl(rawUrl: String): ScanResult {
        val trimmed = rawUrl.trim()
        val normalized = if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
            "http://$trimmed"
        } else {
            trimmed
        }

        var score = 5
        val signals = mutableListOf<ThreatSignal>()
        val technical = mutableMapOf<String, String>()

        val uri = try {
            URI(normalized)
        } catch (e: Exception) {
            null
        }

        val host = uri?.host?.lowercase(Locale.ROOT) ?: trimmed.lowercase(Locale.ROOT)
        val scheme = uri?.scheme?.lowercase(Locale.ROOT) ?: ""
        val path = uri?.path?.lowercase(Locale.ROOT) ?: ""
        val query = uri?.query?.lowercase(Locale.ROOT) ?: ""

        technical["Host"] = host
        technical["Protocol"] = if (scheme.isNotEmpty()) scheme.uppercase(Locale.ROOT) else "UNKNOWN"
        technical["URL Length"] = "${trimmed.length} characters"

        // 1. Scheme Check
        if (scheme == "http") {
            score += 20
            signals.add(
                ThreatSignal(
                    title = "Unencrypted Protocol (HTTP)",
                    description = "Connection is unencrypted. Legitimate banking and authentication portals always require HTTPS.",
                    severity = SignalSeverity.WARNING
                )
            )
            technical["Encryption"] = "Insecure (Plaintext HTTP)"
        } else if (scheme == "https") {
            technical["Encryption"] = "SSL/TLS Active (HTTPS)"
        }

        // 2. IP Address in Host
        val ipRegex = Regex("""^(\d{1,3}\.){3}\d{1,3}$""")
        if (ipRegex.matches(host)) {
            score += 45
            signals.add(
                ThreatSignal(
                    title = "Direct IP Address Host",
                    description = "URL uses a raw IP address instead of an authenticated domain name, typical of phishing relays.",
                    severity = SignalSeverity.CRITICAL
                )
            )
            technical["IP Host Detected"] = "True"
        }

        // 3. High-Risk / Suspicious TLDs
        val suspiciousTlds = listOf(".xyz", ".top", ".work", ".biz", ".club", ".tk", ".click", ".loan", ".stream", ".win", ".gq", ".cf", ".ga", ".ml", ".cc", ".icu", ".vip")
        val matchedTld = suspiciousTlds.firstOrNull { host.endsWith(it) }
        if (matchedTld != null) {
            score += 25
            signals.add(
                ThreatSignal(
                    title = "High-Risk Top-Level Domain ($matchedTld)",
                    description = "The domain uses a TLD with historically high abuse rates in automated phishing campaigns.",
                    severity = SignalSeverity.WARNING
                )
            )
            technical["TLD Category"] = "High Risk / Discounted registrar"
        }

        // 4. Excessive Subdomains / Hyphens (Domain masking)
        val parts = host.split(".")
        if (parts.size > 3) {
            score += 20
            signals.add(
                ThreatSignal(
                    title = "Excessive Subdomain Depth (${parts.size} levels)",
                    description = "Multiple nested subdomains frequently conceal unauthorized domain ownership.",
                    severity = SignalSeverity.WARNING
                )
            )
            technical["Subdomain Levels"] = parts.size.toString()
        }

        val hyphenCount = host.count { it == '-' }
        if (hyphenCount >= 3) {
            score += 20
            signals.add(
                ThreatSignal(
                    title = "High Hyphen Density in Domain ($hyphenCount hyphens)",
                    description = "Hyphenated keyword stuffing is a known technique to construct deceptively authentic looking names.",
                    severity = SignalSeverity.WARNING
                )
            )
        }

        // 5. Brand Impersonation in Non-Official Domain
        val majorBrands = listOf(
            "hdfc" to "HDFC Bank",
            "sbi" to "State Bank of India",
            "icici" to "ICICI Bank",
            "paytm" to "Paytm",
            "paypal" to "PayPal",
            "netflix" to "Netflix",
            "amazon" to "Amazon",
            "google" to "Google",
            "apple" to "Apple",
            "microsoft" to "Microsoft",
            "meta" to "Meta / WhatsApp",
            "whatsapp" to "WhatsApp",
            "phonepe" to "PhonePe",
            "gpay" to "Google Pay",
            "axis" to "Axis Bank",
            "yono" to "SBI YONO"
        )

        for ((keyword, brandName) in majorBrands) {
            if (host.contains(keyword)) {
                val isOfficial = (host == "$keyword.com") || host.endsWith(".$keyword.com") || (host == "$keyword.in") || host.endsWith(".$keyword.in") || (host == "$keyword.co.in") || host.endsWith(".$keyword.co.in") || (host == "$keyword.org")
                if (!isOfficial) {
                    score += 40
                    signals.add(
                        ThreatSignal(
                            title = "Probable Brand Impersonation: $brandName",
                            description = "The domain name references '$keyword' but does not belong to the verified official $brandName domain registry.",
                            severity = SignalSeverity.CRITICAL
                        )
                    )
                    technical["Impersonated Target"] = brandName
                }
            }
        }

        // 6. Phishing & Login Trap Keywords in Path/Host
        val credentialKeywords = listOf("login", "signin", "verify", "verification", "kyc", "pan", "update", "secure", "auth", "account", "unlock", "confirm", "otp", "credential", "banking", "refund", "claim", "reward", "lucky", "winner", "prize")
        val foundKeywords = credentialKeywords.filter { host.contains(it) || path.contains(it) || query.contains(it) }
        if (foundKeywords.isNotEmpty()) {
            val isLegitGoogle = host.contains("google.com") || host.contains("apple.com") || host.contains("microsoft.com")
            if (!isLegitGoogle) {
                score += (foundKeywords.size * 12).coerceAtMost(35)
                signals.add(
                    ThreatSignal(
                        title = "Security & Credential Lures Detected",
                        description = "Contains sensitive action triggers: [${foundKeywords.joinToString(", ")}].",
                        severity = SignalSeverity.WARNING
                    )
                )
                technical["Keywords Found"] = foundKeywords.joinToString(", ")
            }
        }

        // 7. URL Shortener Detection
        val shorteners = listOf("bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "cutt.ly", "rb.gy")
        if (shorteners.any { host.contains(it) }) {
            score += 25
            signals.add(
                ThreatSignal(
                    title = "URL Shortener / Obfuscation Service",
                    description = "Shortened links obscure the final landing destination and bypass preliminary domain filters.",
                    severity = SignalSeverity.WARNING
                )
            )
            technical["Link Cloaking"] = "Shortener Active"
        }

        // Bound score
        score = score.coerceIn(5, 98)
        val level = RiskLevel.fromScore(score)

        if (signals.isEmpty()) {
            signals.add(
                ThreatSignal(
                    title = "Standard Domain Structure",
                    description = "No obvious impersonation patterns, deceptive subdomains, or unencrypted credential forms identified.",
                    severity = SignalSeverity.INFO
                )
            )
        }

        val explanation = when (level) {
            RiskLevel.HIGH_RISK -> "This URL exhibits critical characteristics commonly associated with credential harvesting and phishing attacks, including deceptive domain patterns and unverified identity markers."
            RiskLevel.CAUTION -> "This URL shows suspicious attributes such as unusual domain structures or link obfuscation. Proceed with vigilance."
            RiskLevel.SAFE -> "This URL appears structured according to standard web conventions and does not exhibit known scam signatures."
        }

        val recommendations = when (level) {
            RiskLevel.HIGH_RISK -> listOf(
                "Do NOT enter passwords, OTPs, PINs, or PAN/Aadhaar numbers.",
                "Do NOT download files, apps (APKs), or configuration profiles from this website.",
                "Verify domain authenticity via your official search engine or trusted bookmarks.",
                "Report this link as phishing to your security administrator or cyber cell."
            )
            RiskLevel.CAUTION -> listOf(
                "Verify that the web address strictly matches the official organization's domain.",
                "Inspect the SSL lock icon and certificate issuer in your browser address bar.",
                "Avoid providing financial details unless identity is independently confirmed."
            )
            RiskLevel.SAFE -> listOf(
                "Ensure HTTPS remains active throughout your entire web session.",
                "Practice routine safety by avoiding entering credentials if prompted unexpectedly."
            )
        }

        return ScanResult(
            scanType = ScanType.URL,
            inputPreview = if (trimmed.length > 50) trimmed.take(47) + "..." else trimmed,
            fullInput = trimmed,
            riskScore = score,
            riskLevel = level,
            signals = signals,
            explanation = explanation,
            recommendations = recommendations,
            analysisEngine = "Prototype Risk Assessment",
            technicalDetails = technical
        )
    }

    // ----------------------------------------------------
    // 2. MESSAGE / SMS / SOCIAL ANALYZER
    // ----------------------------------------------------
    fun analyzeMessage(text: String): ScanResult {
        val lower = text.lowercase(Locale.ROOT)
        var score = 5
        val signals = mutableListOf<ThreatSignal>()
        val technical = mutableMapOf<String, String>()

        technical["Message Length"] = "${text.length} characters"
        technical["Word Count"] = "${text.split(Regex("\\s+")).filter { it.isNotBlank() }.size} words"

        // 1. Urgency & Coercive Pressure
        val urgencyWords = listOf("urgent", "immediately", "within 24 hours", "tonight", "at 9:30 pm", "at 10 pm", "last warning", "final notice", "cut off", "disconnected", "expire today", "immediate action")
        val foundUrgency = urgencyWords.filter { lower.contains(it) }
        if (foundUrgency.isNotEmpty()) {
            score += 25
            signals.add(
                ThreatSignal(
                    title = "Artificial Urgency & Time Pressure",
                    description = "Scammers enforce tight deadlines to induce panic and prevent victims from verifying claims.",
                    severity = SignalSeverity.CRITICAL
                )
            )
            technical["Urgency Triggers"] = foundUrgency.joinToString(", ")
        }

        // 2. Financial Bait & Lottery / Prize / Refund Claims
        val prizeWords = listOf("won", "winner", "congratulations", "prize", "cashback", "reward", "lucky draw", "lottery", "50,000", "50000", "25,000", "1,00,000", "credited", "refund approved")
        val foundPrize = prizeWords.filter { lower.contains(it) }
        if (foundPrize.isNotEmpty()) {
            score += 30
            signals.add(
                ThreatSignal(
                    title = "Unsolicited Financial Bait / Prize Lure",
                    description = "Promising unexpected money or rewards is one of the most widespread social engineering tactics.",
                    severity = SignalSeverity.CRITICAL
                )
            )
            technical["Financial Baits"] = foundPrize.joinToString(", ")
        }

        // 3. Credential & Private Token Harvesting (OTP / PIN / Password / KYC)
        val sensitiveWords = listOf("otp", "one time password", "cvv", "pin", "kyc", "pan card", "aadhaar", "bank account blocked", "suspended", "yono", "sbi", "hdfc", "debit card")
        val foundSensitive = sensitiveWords.filter { lower.contains(it) }
        if (foundSensitive.isNotEmpty()) {
            score += 30
            signals.add(
                ThreatSignal(
                    title = "Account Threat / Credential Harvesting Notice",
                    description = "Claims that accounts are suspended or require immediate KYC/OTP submission.",
                    severity = SignalSeverity.CRITICAL
                )
            )
            technical["Credential Vectors"] = foundSensitive.joinToString(", ")
        }

        // 4. Utility / Legal / Law Enforcement Threats
        val threatWords = listOf("electricity", "power dept", "court", "police", "fir", "arrest", "legal notice", "power station")
        val foundThreats = threatWords.filter { lower.contains(it) }
        if (foundThreats.isNotEmpty()) {
            score += 20
            signals.add(
                ThreatSignal(
                    title = "Utility Disconnection / Authority Threat",
                    description = "Falsely impersonating government utilities or legal bodies to intimidate the recipient.",
                    severity = SignalSeverity.WARNING
                )
            )
        }

        // 5. Embedded Links / APK Downloads
        if (lower.contains("http://") || lower.contains("https://") || lower.contains(".xyz") || lower.contains(".apk") || lower.contains("bit.ly") || lower.contains("tinyurl")) {
            score += 20
            signals.add(
                ThreatSignal(
                    title = "Suspicious External Link / File Download Included",
                    description = "Directs user to an unverified external portal or mobile APK installation package.",
                    severity = SignalSeverity.WARNING
                )
            )
            technical["Embedded Link Found"] = "True"
        }

        // 6. Direct Phone / WhatsApp Redirection
        val phoneRegex = Regex("""(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}""")
        if (phoneRegex.containsMatchIn(text)) {
            score += 10
            signals.add(
                ThreatSignal(
                    title = "Direct Personal Contact Redirection",
                    description = "Requests calling an unofficial phone number rather than verified customer service desks.",
                    severity = SignalSeverity.INFO
                )
            )
        }

        score = score.coerceIn(5, 96)
        val level = RiskLevel.fromScore(score)

        if (signals.isEmpty()) {
            signals.add(
                ThreatSignal(
                    title = "Normal Conversational Tone",
                    description = "No coercive keywords, prize baits, or credential requests detected.",
                    severity = SignalSeverity.INFO
                )
            )
        }

        val explanation = when (level) {
            RiskLevel.HIGH_RISK -> "The message employs classic social engineering manipulation, combining high urgency, fear of loss, or prize incentives to induce unverified action."
            RiskLevel.CAUTION -> "The message contains potential risk triggers such as external hyperlinks or unverified contact requests."
            RiskLevel.SAFE -> "No known social-engineering or manipulative scam patterns were identified in this message."
        }

        val recommendations = when (level) {
            RiskLevel.HIGH_RISK -> listOf(
                "Never call the phone number or click any link provided in this message.",
                "Never share OTPs, UPI PINs, passwords, or bank details.",
                "Verify utility status directly via your official bill or legitimate electricity provider app.",
                "Block and report the sender number as spam."
            )
            RiskLevel.CAUTION -> listOf(
                "Do not click unsolicited links in SMS or chat messages.",
                "Confirm the status of your order or package on the official retailer website."
            )
            RiskLevel.SAFE -> listOf(
                "Always stay mindful when interacting with unexpected messages from unknown contacts."
            )
        }

        return ScanResult(
            scanType = ScanType.MESSAGE,
            inputPreview = if (text.length > 50) text.take(47) + "..." else text,
            fullInput = text,
            riskScore = score,
            riskLevel = level,
            signals = signals,
            explanation = explanation,
            recommendations = recommendations,
            analysisEngine = "Prototype Risk Assessment",
            technicalDetails = technical
        )
    }

    // ----------------------------------------------------
    // 3. IMAGE / SCREENSHOT ANALYZER
    // ----------------------------------------------------
    fun analyzeImageContent(extractedText: String, @Suppress("UNUSED_PARAMETER") metadata: Map<String, String>): ScanResult {
        // Base analysis delegates to message engine with OCR contextual enrichment
        val baseResult = analyzeMessage(extractedText)
        val signals = baseResult.signals.toMutableList()
        val technical = baseResult.technicalDetails.toMutableMap()

        technical["Analysis Modality"] = "Visual OCR + Neural Heuristics"
        if (metadata.containsKey("detectedUrls")) {
            technical["Extracted URLs"] = metadata["detectedUrls"] ?: ""
            signals.add(
                ThreatSignal(
                    title = "OCR Extracted URL Indicator",
                    description = "Identified embedded web link: ${metadata["detectedUrls"]}",
                    severity = SignalSeverity.WARNING
                )
            )
        }
        if (metadata.containsKey("detectedUpi")) {
            technical["Extracted UPI Handle"] = metadata["detectedUpi"] ?: ""
            signals.add(
                ThreatSignal(
                    title = "OCR Extracted Payment Handle",
                    description = "Detected UPI payment address: ${metadata["detectedUpi"]}",
                    severity = SignalSeverity.WARNING
                )
            )
        }
        if (metadata.containsKey("detectedPhones")) {
            technical["Extracted Contacts"] = metadata["detectedPhones"] ?: ""
        }

        val finalScore = (baseResult.riskScore + (if (metadata.containsKey("detectedUrls") || metadata.containsKey("detectedUpi")) 5 else 0)).coerceIn(5, 96)
        val finalLevel = RiskLevel.fromScore(finalScore)

        return baseResult.copy(
            scanType = ScanType.IMAGE,
            riskScore = finalScore,
            riskLevel = finalLevel,
            signals = signals,
            technicalDetails = technical,
            analysisEngine = "Prototype Risk Assessment",
            extractedMetadata = metadata
        )
    }

    // ----------------------------------------------------
    // 4. QR CODE ANALYZER
    // ----------------------------------------------------
    fun analyzeQrContent(qrData: String, @Suppress("UNUSED_PARAMETER") metadata: Map<String, String>): ScanResult {
        val trimmed = qrData.trim()
        val signals = mutableListOf<ThreatSignal>()
        val technical = mutableMapOf<String, String>()
        var score = 5

        technical["Raw QR Payload"] = trimmed

        if (trimmed.startsWith("upi://pay")) {
            technical["QR Category"] = "UPI Direct Payment Protocol"
            // Parse UPI Parameters
            val vpa = extractQueryParam(trimmed, "pa") ?: metadata["vpa"] ?: ""
            val payeeName = extractQueryParam(trimmed, "pn") ?: metadata["payeeName"] ?: ""
            val amount = extractQueryParam(trimmed, "am") ?: metadata["amount"] ?: ""

            technical["Payee VPA"] = vpa.ifEmpty { "Not Specified" }
            technical["Payee Display Name"] = payeeName.ifEmpty { "Not Specified" }
            technical["Embedded Amount"] = if (amount.isNotEmpty()) "$amount INR" else "Open (User entered)"

            // Fraud signals on UPI QR
            val scamVpaKeywords = listOf("refund", "support", "helpdesk", "reward", "lottery", "cashback", "officer", "care")
            if (scamVpaKeywords.any { vpa.lowercase(Locale.ROOT).contains(it) }) {
                score += 55
                signals.add(
                    ThreatSignal(
                        title = "Suspicious Helpdesk / Refund Handle in Payee VPA",
                        description = "The payment address '$vpa' masquerades as official customer care or refund department.",
                        severity = SignalSeverity.CRITICAL
                    )
                )
            }

            if (amount.isNotEmpty()) {
                score += 25
                signals.add(
                    ThreatSignal(
                        title = "Pre-Set Debit Amount: ₹$amount",
                        description = "Scanning and authenticating this QR will DEBIT ₹$amount from your account. Scanning a QR NEVER deposits money.",
                        severity = SignalSeverity.CRITICAL
                    )
                )
            } else {
                signals.add(
                    ThreatSignal(
                        title = "Standard Merchant Payee Identifier",
                        description = "QR encodes standard UPI payment protocol fields.",
                        severity = SignalSeverity.INFO
                    )
                )
            }
        } else if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
            technical["QR Category"] = "Web URL Redirect QR"
            val urlAnalysis = analyzeUrl(trimmed)
            score = urlAnalysis.riskScore
            signals.addAll(urlAnalysis.signals)
            technical.putAll(urlAnalysis.technicalDetails)
        } else {
            technical["QR Category"] = "Plaintext / Custom Protocol Data"
            signals.add(
                ThreatSignal(
                    title = "Non-Standard QR Data Format",
                    description = "QR does not match standard UPI or HTTPS schema.",
                    severity = SignalSeverity.INFO
                )
            )
        }

        score = score.coerceIn(5, 95)
        val level = RiskLevel.fromScore(score)

        val explanation = if (trimmed.startsWith("upi://pay")) {
            if (score >= 70) {
                "This QR code encodes an unauthorized payment request under the guise of a refund or support department. Authenticating this QR will transfer money out of your account."
            } else {
                "This QR code initiates a standard UPI payment transaction. Always verify the merchant name displayed before entering your PIN."
            }
        } else {
            "QR code redirects to an external destination. Scan analysis verified URL structure and security attributes."
        }

        val recommendations = listOf(
            "CRITICAL: Scanning a QR code and entering your UPI PIN always DEBITS money from your account, never credits.",
            "Always inspect the payee name before completing payment.",
            "Never scan QR codes sent by unknown individuals on WhatsApp or OLX/classifieds claiming to send advance payments."
        )

        return ScanResult(
            scanType = ScanType.QR_CODE,
            inputPreview = if (trimmed.length > 50) trimmed.take(47) + "..." else trimmed,
            fullInput = trimmed,
            riskScore = score,
            riskLevel = level,
            signals = signals,
            explanation = explanation,
            recommendations = recommendations,
            analysisEngine = "Prototype Risk Assessment",
            technicalDetails = technical
        )
    }

    // ----------------------------------------------------
    // 5. PAYMENT / UPI ANALYZER
    // ----------------------------------------------------
    fun analyzePaymentContent(content: String, @Suppress("UNUSED_PARAMETER") metadata: Map<String, String>): ScanResult {
        val lower = content.lowercase(Locale.ROOT)
        val signals = mutableListOf<ThreatSignal>()
        val technical = mutableMapOf<String, String>()
        var score = 10

        technical["Payment Input"] = content

        // Check for UPI handle impersonation
        val impersonationKeywords = listOf("refund", "helpdesk", "customercare", "kyc-desk", "support", "nodal", "officer", "claim", "reward")
        val foundKeywords = impersonationKeywords.filter { lower.contains(it) }
        if (foundKeywords.isNotEmpty()) {
            score += 45
            signals.add(
                ThreatSignal(
                    title = "Deceptive Support / Refund VPA Keyword",
                    description = "Payment handle contains deceptive authority identifiers [${foundKeywords.joinToString(", ")}]. Legitimate banks do not accept refunds through personal VPA IDs.",
                    severity = SignalSeverity.CRITICAL
                )
            )
            technical["Impersonation Keywords"] = foundKeywords.joinToString(", ")
        }

        // Check for Reverse Collect Scam / Enter PIN narrative
        if (lower.contains("pin") && (lower.contains("receive") || lower.contains("refund") || lower.contains("claim") || lower.contains("credit"))) {
            score += 45
            signals.add(
                ThreatSignal(
                    title = "UPI PIN 'Receive Money' Scam Pattern",
                    description = "Instructions claiming you must enter your UPI PIN to 'receive' or 'verify' a refund are 100% fraudulent. UPI PIN is solely used for authorizing debits.",
                    severity = SignalSeverity.CRITICAL
                )
            )
            technical["Scam Modality"] = "UPI PIN Reverse Debit Fraud"
        }

        // Advance payment for high-value items
        if (lower.contains("advance") || lower.contains("booking") || lower.contains("delivery charge") || lower.contains("token")) {
            score += 25
            signals.add(
                ThreatSignal(
                    title = "Unverified Advance Payment Request",
                    description = "Demanding upfront token amounts without buyer protection or escrow mechanisms.",
                    severity = SignalSeverity.WARNING
                )
            )
        }

        score = score.coerceIn(5, 95)
        val level = RiskLevel.fromScore(score)

        if (signals.isEmpty()) {
            signals.add(
                ThreatSignal(
                    title = "Standard Payment Identity",
                    description = "No obvious collect fraud or support impersonation flags found.",
                    severity = SignalSeverity.INFO
                )
            )
        }

        val explanation = when (level) {
            RiskLevel.HIGH_RISK -> "High-risk payment deception detected. Instructions attempt to manipulate you into authorizing an outgoing transfer under false pretenses."
            RiskLevel.CAUTION -> "Caution advised on this transaction handle. Ensure the recipient is an authentic verified entity before transferring funds."
            RiskLevel.SAFE -> "No immediate deceptive UPI fraud indicators observed."
        }

        val recommendations = listOf(
            "RULE OF THUMB: You NEVER need to enter your UPI PIN to receive money.",
            "Decline unknown UPI collect requests on Google Pay, PhonePe, or Paytm.",
            "Verify official merchant contacts only through verified applications."
        )

        return ScanResult(
            scanType = ScanType.PAYMENT,
            inputPreview = if (content.length > 50) content.take(47) + "..." else content,
            fullInput = content,
            riskScore = score,
            riskLevel = level,
            signals = signals,
            explanation = explanation,
            recommendations = recommendations,
            analysisEngine = "Prototype Risk Assessment",
            technicalDetails = technical
        )
    }

    private fun extractQueryParam(uriStr: String, key: String): String? {
        val questionMark = uriStr.indexOf('?')
        if (questionMark == -1) return null
        val query = uriStr.substring(questionMark + 1)
        val pairs = query.split('&')
        for (pair in pairs) {
            val idx = pair.indexOf('=')
            if (idx != -1) {
                val k = pair.substring(0, idx)
                val v = pair.substring(idx + 1)
                if (k.equals(key, ignoreCase = true)) {
                    return java.net.URLDecoder.decode(v, "UTF-8")
                }
            }
        }
        return null
    }
}
