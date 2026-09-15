package com.example.data.model

data class SampleScanItem(
    val title: String,
    val description: String,
    val type: ScanType,
    val content: String,
    val riskCategory: String, // "Safe", "Caution", "High Risk"
    val imageResName: String? = null,
    val metadata: Map<String, String> = emptyMap()
)

object SampleScans {
    val urlSamples = listOf(
        SampleScanItem(
            title = "Google Official Search",
            description = "Legitimate search engine homepage",
            type = ScanType.URL,
            content = "https://www.google.com",
            riskCategory = "Safe"
        ),
        SampleScanItem(
            title = "Suspicious Promo Domain",
            description = "Unverified promotion with unknown TLD",
            type = ScanType.URL,
            content = "http://super-discount-deal99.xyz/offer?promo=save80",
            riskCategory = "Caution"
        ),
        SampleScanItem(
            title = "Fake Bank KYC Phishing Link",
            description = "Impersonates bank security update to steal credentials",
            type = ScanType.URL,
            content = "http://secure-update-hdfc-kyc-auth.net-verify.com/login",
            riskCategory = "High Risk"
        )
    )

    val messageSamples = listOf(
        SampleScanItem(
            title = "Friendly Family Message",
            description = "Routine personal SMS without links or requests",
            type = ScanType.MESSAGE,
            content = "Hi, I will reach home by 7:30 PM today. Please keep the dinner ready!",
            riskCategory = "Safe"
        ),
        SampleScanItem(
            title = "Courier Address Update Notice",
            description = "Delivery issue notification containing a shortened link",
            type = ScanType.MESSAGE,
            content = "Dear customer, your courier parcel #IN-98213 has an incorrect delivery address. Update immediately here: https://tinyurl.com/pkg-verify-892",
            riskCategory = "Caution"
        ),
        SampleScanItem(
            title = "Urgent Electricity Disconnection Scam",
            description = "Panic-inducing fake utility threat with fake officer number",
            type = ScanType.MESSAGE,
            content = "URGENT NOTICE: Dear consumer, your electricity connection will be disconnected tonight at 9:30 PM from the power station because your previous month bill was not updated. Please immediately contact our Electricity Officer at 9876543210 to avoid disconnection.",
            riskCategory = "High Risk"
        ),
        SampleScanItem(
            title = "Lottery / Prize Money Claim",
            description = "Financial prize bait attempting to elicit personal details",
            type = ScanType.MESSAGE,
            content = "Congratulations! You have won ₹50,000 in the National Grand Lucky Draw. Click immediately to claim your cash reward into your bank account: http://claim-reward-prize50k.xyz/win",
            riskCategory = "High Risk"
        )
    )

    val imageSamples = listOf(
        SampleScanItem(
            title = "Bank Account Blocked SMS Screenshot",
            description = "Screenshot of an urgent text claiming account suspension with APK link",
            type = ScanType.IMAGE,
            content = "State Bank Alert: Dear Customer, your SBI YONO account has been suspended due to pending PAN card verification. Download the KYC update app immediately: http://sbi-yono-update.apk.biz or call 8800112233.",
            riskCategory = "High Risk",
            metadata = mapOf(
                "extractedText" to "State Bank Alert: Dear Customer, your SBI YONO account has been suspended due to pending PAN card verification. Download the KYC update app immediately: http://sbi-yono-update.apk.biz",
                "detectedUrls" to "http://sbi-yono-update.apk.biz",
                "detectedPhones" to "8800112233",
                "detectedType" to "SMS Screenshot"
            )
        ),
        SampleScanItem(
            title = "Electricity Bill Arrears Notice Screenshot",
            description = "Screenshot of high-urgency utility disconnection scam message",
            type = ScanType.IMAGE,
            content = "POWER DEPT ALERT: Your power supply will be cut off tonight at 10 PM. Pay unpaid arrears ₹1,240 via UPI refund-power@ybl immediately.",
            riskCategory = "High Risk",
            metadata = mapOf(
                "extractedText" to "POWER DEPT ALERT: Your power supply will be cut off tonight at 10 PM. Pay unpaid arrears ₹1,240 via UPI refund-power@ybl immediately.",
                "detectedUpi" to "refund-power@ybl",
                "detectedType" to "Notice Screenshot"
            )
        ),
        SampleScanItem(
            title = "Authentic Food Order Delivery Invoice",
            description = "Screenshot of valid digital delivery receipt",
            type = ScanType.IMAGE,
            content = "Order #8921 Delivered. Total ₹420 paid via UPI. Thank you for ordering on FreshBites.",
            riskCategory = "Safe",
            metadata = mapOf(
                "extractedText" to "Order #8921 Delivered. Total ₹420 paid via UPI. Thank you for ordering on FreshBites.",
                "detectedType" to "Receipt Screenshot"
            )
        )
    )

    val qrSamples = listOf(
        SampleScanItem(
            title = "Fake Refund UPI Payment QR",
            description = "QR encoded with UPI collect request pretending to be a refund",
            type = ScanType.QR_CODE,
            content = "upi://pay?pa=refund-support-desk@okhdfcbank&pn=OfficialSupportDesk&am=5000&cu=INR",
            riskCategory = "High Risk",
            metadata = mapOf(
                "vpa" to "refund-support-desk@okhdfcbank",
                "payeeName" to "OfficialSupportDesk",
                "amount" to "5000 INR",
                "intent" to "UPI Payment Request"
            )
        ),
        SampleScanItem(
            title = "Phishing Login Web QR",
            description = "QR redirecting to a fake account synchronization portal",
            type = ScanType.QR_CODE,
            content = "http://whatsapp-web-qr-sync.auth-session.top/scan?token=92831",
            riskCategory = "High Risk",
            metadata = mapOf(
                "targetUrl" to "http://whatsapp-web-qr-sync.auth-session.top",
                "intent" to "Web Login QR"
            )
        ),
        SampleScanItem(
            title = "Verified Retail Merchant QR",
            description = "Standard in-store merchant checkout QR",
            type = ScanType.QR_CODE,
            content = "upi://pay?pa=freshmart.retail@icici&pn=FreshMartStore&cu=INR",
            riskCategory = "Safe",
            metadata = mapOf(
                "vpa" to "freshmart.retail@icici",
                "payeeName" to "FreshMartStore",
                "intent" to "Merchant Checkout"
            )
        )
    )

    val paymentSamples = listOf(
        SampleScanItem(
            title = "Customer Care Refund VPA Scam",
            description = "Fraudulent UPI ID asking user to approve collect request for refund",
            type = ScanType.PAYMENT,
            content = "upi:paytm-refund-helpdesk@ybl | Message: 'Approve ₹4,999 request in your GPay app and enter PIN to receive instant bank refund.'",
            riskCategory = "High Risk",
            metadata = mapOf(
                "upiId" to "paytm-refund-helpdesk@ybl",
                "amount" to "₹4,999",
                "narrative" to "Enter PIN to receive refund"
            )
        ),
        SampleScanItem(
            title = "Unfamiliar Individual Payment Handle",
            description = "Personal UPI ID from an unverified online marketplace seller",
            type = ScanType.PAYMENT,
            content = "upi:deals99_fast@apl | Message: 'Pay 50% advance for iPhone 15 Pro delivery'",
            riskCategory = "Caution",
            metadata = mapOf(
                "upiId" to "deals99_fast@apl",
                "narrative" to "Advance payment for luxury item"
            )
        ),
        SampleScanItem(
            title = "Registered Commercial Utility Merchant",
            description = "Verified bill payment aggregator gateway",
            type = ScanType.PAYMENT,
            content = "upi:electricity.billpay@axisbank | Official Utility Bill",
            riskCategory = "Safe",
            metadata = mapOf(
                "upiId" to "electricity.billpay@axisbank",
                "narrative" to "Monthly utility payment"
            )
        )
    )
}
