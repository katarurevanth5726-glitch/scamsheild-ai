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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.ElectricBolt
import androidx.compose.material.icons.filled.Help
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Payments
import androidx.compose.material.icons.filled.Report
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantDarkBg
import com.example.ui.theme.ElegantDarkBorder
import com.example.ui.theme.ElegantDarkSurface
import com.example.ui.theme.ElegantDarkSurfaceElevated
import com.example.ui.theme.ElegantPurple
import com.example.ui.theme.RiskAmberCaution
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.theme.TextSlate100
import com.example.ui.theme.TextSlate300
import com.example.ui.theme.TextSlate400
import com.example.ui.theme.TextSlate500

@Composable
fun SafetyScreen(
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .background(ElegantDarkBg)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("safety_screen")
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(RiskEmeraldSafe),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Default.Shield,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(24.dp)
                )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Column {
                Text(
                    text = "Safety Knowledge Hub",
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Text(
                    text = "Proven rules and defense patterns against cyber fraud",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate400
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Cardinal Rules Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantBlueBright.copy(alpha = 0.4f), RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "The 4 Golden Defense Rules",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )

                RuleItem(
                    number = "1",
                    title = "Never share OTP or PIN with anyone",
                    desc = "Banks, government officials, or delivery agents will NEVER ask for your OTP or UPI PIN."
                )
                RuleItem(
                    number = "2",
                    title = "Receiving money NEVER requires your UPI PIN",
                    desc = "Scanning a QR code or entering a PIN only deducts money from your account."
                )
                RuleItem(
                    number = "3",
                    title = "Beware of artificial urgency & threats",
                    desc = "Electricity disconnection, SIM block, or legal arrest threats are standard intimidation tactics."
                )
                RuleItem(
                    number = "4",
                    title = "Verify through official websites or apps only",
                    desc = "Never call phone numbers sent inside unverified SMS messages."
                )
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Common Scam Vectors
        Text(
            text = "Common Fraud Archetypes",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = TextSlate100
        )
        Spacer(modifier = Modifier.height(12.dp))

        ScamGuideAccordion(
            title = "⚡ Electricity Bill Disconnection Scam",
            risk = "High",
            description = "Scammers send urgent SMS stating your electricity will be disconnected at 9:30 PM due to unpaid previous month's bill, giving an unofficial mobile number to call.",
            defense = "Always check pending dues in your official utility board app (e.g. BESCOM, TNEB, Tata Power) or physical bill. Utility providers never use personal mobile numbers for disconnections."
        )

        Spacer(modifier = Modifier.height(10.dp))

        ScamGuideAccordion(
            title = "💳 Bank KYC & Account Freeze Lure",
            risk = "High",
            description = "Messages claim your bank account or debit card has been blocked due to uncompleted KYC, directing you to click an unverified .apk or fake phishing link.",
            defense = "Banks never update KYC via external web links or APK files. Visit your local branch or use the official mobile banking app."
        )

        Spacer(modifier = Modifier.height(10.dp))

        ScamGuideAccordion(
            title = "💼 Part-Time YouTube / Telegram Job Scams",
            risk = "Critical",
            description = "Victims are offered ₹3,000–₹5,000/day for liking YouTube videos or rating hotels. After paying small initial rewards, they demand large 'investment deposits' to withdraw earnings.",
            defense = "Legitimate companies never ask you to pay money to get a salary or freelance work. Block Telegram/WhatsApp recruiters offering easy income."
        )

        Spacer(modifier = Modifier.height(10.dp))

        ScamGuideAccordion(
            title = "📦 Courier Parcel Delivery Hold",
            risk = "Medium",
            description = "SMS claims an incoming package address is incomplete and requires a ₹5 update fee via an unknown link.",
            defense = "Track your parcel directly on the official carrier site (India Post, BlueDart, FedEx, DTDC) using your original tracking number."
        )

        Spacer(modifier = Modifier.height(24.dp))

        // Emergency Helplines
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurfaceElevated)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Default.Call,
                        contentDescription = null,
                        tint = RiskRoseHigh,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Cybercrime Emergency Helplines",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )
                }

                Text(
                    text = "If you have lost money or entered credentials to a fraudster:",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate400
                )

                Spacer(modifier = Modifier.height(4.dp))

                HelplineTile(number = "1930", label = "National Cyber Crime Helpline (India)")
                HelplineTile(number = "cybercrime.gov.in", label = "Official Cyber Reporting Portal")
                HelplineTile(number = "Bank Customer Care", label = "Block your ATM/Debit card & NetBanking immediately")
            }
        }

        Spacer(modifier = Modifier.height(20.dp))
    }
}

@Composable
private fun RuleItem(number: String, title: String, desc: String) {
    Row(
        verticalAlignment = Alignment.Top,
        modifier = Modifier.fillMaxWidth()
    ) {
        Box(
            modifier = Modifier
                .size(24.dp)
                .clip(CircleShape)
                .background(ElegantBluePrimary),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = number,
                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                color = Color.White
            )
        }
        Spacer(modifier = Modifier.width(10.dp))
        Column {
            Text(
                text = title,
                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                color = TextSlate100
            )
            Text(
                text = desc,
                style = MaterialTheme.typography.bodySmall,
                color = TextSlate400
            )
        }
    }
}

@Composable
private fun ScamGuideAccordion(
    title: String,
    risk: String,
    description: String,
    defense: String
) {
    var isExpanded by remember { mutableStateOf(false) }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(ElegantDarkSurface)
            .border(1.dp, ElegantDarkBorder, RoundedCornerShape(14.dp))
            .clickable { isExpanded = !isExpanded }
            .padding(14.dp)
    ) {
        Column {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100,
                    modifier = Modifier.weight(1f)
                )
                Icon(
                    imageVector = Icons.Default.ChevronRight,
                    contentDescription = null,
                    tint = TextSlate400
                )
            }

            if (isExpanded) {
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSlate300,
                    lineHeight = 18.sp
                )
                Spacer(modifier = Modifier.height(8.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(ElegantDarkSurfaceElevated)
                        .padding(10.dp)
                ) {
                    Text(
                        text = "🛡️ How to Stay Safe: $defense",
                        style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                        color = RiskEmeraldSafe
                    )
                }
            }
        }
    }
}

@Composable
private fun HelplineTile(number: String, label: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(ElegantDarkSurface)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column {
            Text(text = label, style = MaterialTheme.typography.labelSmall, color = TextSlate400)
            Text(text = number, style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold), color = ElegantBlueBright)
        }
    }
}
