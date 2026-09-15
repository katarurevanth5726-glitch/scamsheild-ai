package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.model.SampleData
import com.example.data.model.ScanResult
import com.example.data.model.ScanType
import com.example.ui.components.CyberButton
import com.example.ui.components.SamplePickerRow
import com.example.ui.components.ScanProgressDialog
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantDarkBg
import com.example.ui.theme.ElegantDarkBorder
import com.example.ui.theme.ElegantDarkSurface
import com.example.ui.theme.ElegantDarkSurfaceElevated
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.theme.TextSlate100
import com.example.ui.theme.TextSlate400
import com.example.ui.theme.TextSlate500
import com.example.ui.viewmodel.ScanViewModel

@Composable
fun PaymentScannerScreen(
    scanViewModel: ScanViewModel,
    onNavigateBack: () -> Unit,
    onScanSuccess: (ScanResult) -> Unit,
    modifier: Modifier = Modifier
) {
    var upiIdInput by remember { mutableStateOf("") }
    var payeeNameInput by remember { mutableStateOf("") }
    var amountInput by remember { mutableStateOf("") }
    val uiState by scanViewModel.uiState.collectAsState()

    if (uiState.isScanning) {
        ScanProgressDialog(
            currentStage = uiState.currentStage,
            stageIndex = uiState.stageIndex,
            totalStages = uiState.totalStages
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(ElegantDarkBg)
            .verticalScroll(rememberScrollState())
            .padding(16.dp)
            .testTag("payment_scanner_screen")
    ) {
        // Top Bar
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            IconButton(
                onClick = onNavigateBack,
                modifier = Modifier.testTag("back_button")
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = "Back",
                    tint = TextSlate100
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Column {
                Text(
                    text = "UPI & Payment Safety",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Text(
                    text = "Detect fake VPAs, refund scams and reverse collect requests",
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSlate400
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Important Notice Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(ElegantDarkSurfaceElevated)
                .border(1.dp, ElegantBlueBright.copy(alpha = 0.3f), RoundedCornerShape(14.dp))
                .padding(14.dp)
        ) {
            Row(verticalAlignment = Alignment.Top) {
                Icon(
                    imageVector = Icons.Default.Info,
                    contentDescription = null,
                    tint = ElegantBlueBright,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    text = "Golden Rule: You NEVER need to enter your UPI PIN to RECEIVE money. Entering UPI PIN always deducts funds.",
                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                    color = TextSlate100
                )
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Input Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = "UPI ID / VPA Details",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )

                OutlinedTextField(
                    value = upiIdInput,
                    onValueChange = {
                        upiIdInput = it
                        scanViewModel.clearError()
                    },
                    label = { Text("UPI ID (e.g., cashback.hdfc@okaxis)") },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Default.CreditCard,
                            contentDescription = null,
                            tint = ElegantBlueBright
                        )
                    },
                    trailingIcon = {
                        if (upiIdInput.isNotEmpty()) {
                            IconButton(onClick = { upiIdInput = "" }) {
                                Icon(Icons.Default.Clear, contentDescription = "Clear", tint = TextSlate400)
                            }
                        }
                    },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("upi_id_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBluePrimary,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurfaceElevated,
                        unfocusedContainerColor = ElegantDarkSurfaceElevated
                    )
                )

                OutlinedTextField(
                    value = payeeNameInput,
                    onValueChange = { payeeNameInput = it },
                    label = { Text("Display Name / Claimed Merchant (Optional)") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("payee_name_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBluePrimary,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurfaceElevated,
                        unfocusedContainerColor = ElegantDarkSurfaceElevated
                    )
                )

                OutlinedTextField(
                    value = amountInput,
                    onValueChange = { amountInput = it },
                    label = { Text("Requested Amount (Optional)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("payment_amount_input"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBluePrimary,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurfaceElevated,
                        unfocusedContainerColor = ElegantDarkSurfaceElevated
                    )
                )

                Spacer(modifier = Modifier.height(4.dp))

                CyberButton(
                    text = "Verify Payment Safety",
                    onClick = {
                        val meta = mutableMapOf<String, String>()
                        if (payeeNameInput.isNotBlank()) meta["claimed_payee"] = payeeNameInput
                        if (amountInput.isNotBlank()) meta["amount"] = amountInput

                        scanViewModel.performScan(
                            type = ScanType.PAYMENT,
                            content = upiIdInput,
                            metadata = meta,
                            onSuccess = onScanSuccess
                        )
                    },
                    icon = Icons.Default.Security,
                    enabled = upiIdInput.isNotBlank(),
                    testTag = "scan_payment_btn"
                )
            }
        }

        if (uiState.errorMessage != null) {
            Spacer(modifier = Modifier.height(12.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(RiskRoseHigh.copy(alpha = 0.15f))
                    .border(1.dp, RiskRoseHigh.copy(alpha = 0.4f), RoundedCornerShape(8.dp))
                    .padding(12.dp)
            ) {
                Text(
                    text = uiState.errorMessage ?: "",
                    style = MaterialTheme.typography.bodySmall,
                    color = RiskRoseHigh
                )
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        // Preset Samples
        SamplePickerRow(
            samples = SampleData.samplePayments,
            onSelectSample = { sample ->
                upiIdInput = sample.content
                payeeNameInput = sample.metadata["claimed_payee"] ?: ""
            }
        )
    }
}
