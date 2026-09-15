package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.data.model.RiskLevel
import com.example.data.model.ScanResult
import com.example.data.model.ScanType
import com.example.ui.theme.ElegantBlueBright
import com.example.ui.theme.ElegantBluePrimary
import com.example.ui.theme.ElegantDarkBg
import com.example.ui.theme.ElegantDarkBorder
import com.example.ui.theme.ElegantDarkSurface
import com.example.ui.theme.ElegantDarkSurfaceElevated
import com.example.ui.theme.RiskAmberCaution
import com.example.ui.theme.RiskEmeraldSafe
import com.example.ui.theme.RiskRoseHigh
import com.example.ui.theme.TextSlate100
import com.example.ui.theme.TextSlate300
import com.example.ui.theme.TextSlate400
import com.example.ui.theme.TextSlate500
import com.example.ui.viewmodel.ScanViewModel

@Composable
fun HistoryScreen(
    scanViewModel: ScanViewModel,
    onSelectScan: (ScanResult) -> Unit,
    modifier: Modifier = Modifier
) {
    val scans by scanViewModel.allScans.collectAsState()
    val searchQuery by scanViewModel.searchQuery.collectAsState()
    val selectedTypeFilter by scanViewModel.selectedTypeFilter.collectAsState()
    val selectedRiskFilter by scanViewModel.selectedRiskFilter.collectAsState()

    var showClearConfirmDialog by remember { mutableStateOf(false) }

    if (showClearConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showClearConfirmDialog = false },
            title = { Text("Clear Scan History?", color = TextSlate100, fontWeight = FontWeight.Bold) },
            text = { Text("This will permanently remove all past scan records from your device.", color = TextSlate400) },
            confirmButton = {
                TextButton(
                    onClick = {
                        scanViewModel.clearAllHistory()
                        showClearConfirmDialog = false
                    }
                ) {
                    Text("Clear All", color = RiskRoseHigh, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirmDialog = false }) {
                    Text("Cancel", color = TextSlate400)
                }
            },
            containerColor = ElegantDarkSurface
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(ElegantDarkBg)
            .padding(16.dp)
            .testTag("history_screen")
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(ElegantBluePrimary),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Default.History,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(22.dp)
                    )
                }
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                    Text(
                        text = "Scan History",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )
                    Text(
                        text = "${scans.size} total reports stored locally",
                        style = MaterialTheme.typography.labelSmall,
                        color = TextSlate400
                    )
                }
            }

            if (scans.isNotEmpty()) {
                IconButton(
                    onClick = { showClearConfirmDialog = true },
                    modifier = Modifier.testTag("clear_history_btn")
                ) {
                    Icon(
                        imageVector = Icons.Default.DeleteSweep,
                        contentDescription = "Clear History",
                        tint = RiskRoseHigh
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Search Input
        OutlinedTextField(
            value = searchQuery,
            onValueChange = { scanViewModel.setSearchQuery(it) },
            placeholder = { Text("Search scans, URLs, messages...") },
            leadingIcon = {
                Icon(Icons.Default.Search, contentDescription = null, tint = ElegantBlueBright)
            },
            trailingIcon = {
                if (searchQuery.isNotEmpty()) {
                    IconButton(onClick = { scanViewModel.setSearchQuery("") }) {
                        Icon(Icons.Default.Clear, contentDescription = "Clear", tint = TextSlate400)
                    }
                }
            },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("history_search_input"),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = ElegantBluePrimary,
                unfocusedBorderColor = ElegantDarkBorder,
                focusedContainerColor = ElegantDarkSurface,
                unfocusedContainerColor = ElegantDarkSurface
            )
        )

        Spacer(modifier = Modifier.height(10.dp))

        // Filter chips row
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            // Type filters
            FilterChipItem(
                label = "All Types",
                isSelected = selectedTypeFilter == null,
                onClick = { scanViewModel.setTypeFilter(null) }
            )
            ScanType.entries.forEach { type ->
                FilterChipItem(
                    label = type.displayName,
                    isSelected = selectedTypeFilter == type,
                    onClick = { scanViewModel.setTypeFilter(if (selectedTypeFilter == type) null else type) }
                )
            }
        }

        Spacer(modifier = Modifier.height(6.dp))

        // Risk Level filters row
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChipItem(
                label = "All Risk Levels",
                isSelected = selectedRiskFilter == null,
                onClick = { scanViewModel.setRiskFilter(null) }
            )
            RiskLevel.values().forEach { risk ->
                FilterChipItem(
                    label = "${risk.emoji} ${risk.label}",
                    isSelected = selectedRiskFilter == risk,
                    onClick = { scanViewModel.setRiskFilter(if (selectedRiskFilter == risk) null else risk) }
                )
            }
        }

        Spacer(modifier = Modifier.height(14.dp))

        // Scans List
        if (scans.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(top = 40.dp),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(
                        imageVector = Icons.Default.History,
                        contentDescription = null,
                        tint = TextSlate500,
                        modifier = Modifier.size(48.dp)
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = if (searchQuery.isNotBlank()) "No matching scan records" else "No saved scans in history yet",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSlate400
                    )
                }
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(scans, key = { it.id }) { scan ->
                    HistoryItemCard(
                        scan = scan,
                        onClick = { onSelectScan(scan) },
                        onDelete = { scanViewModel.deleteScan(scan.id) }
                    )
                }
            }
        }
    }
}

@Composable
private fun FilterChipItem(
    label: String,
    isSelected: Boolean,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(if (isSelected) ElegantBluePrimary else ElegantDarkSurfaceElevated)
            .border(
                1.dp,
                if (isSelected) ElegantBlueBright else ElegantDarkBorder,
                RoundedCornerShape(8.dp)
            )
            .clickable { onClick() }
            .padding(horizontal = 10.dp, vertical = 6.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall.copy(
                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal
            ),
            color = if (isSelected) Color.White else TextSlate400
        )
    }
}

@Composable
private fun HistoryItemCard(
    scan: ScanResult,
    onClick: () -> Unit,
    @Suppress("UNUSED_PARAMETER") onDelete: () -> Unit
) {
    val riskColor = when (scan.riskLevel) {
        RiskLevel.SAFE -> RiskEmeraldSafe
        RiskLevel.CAUTION -> RiskAmberCaution
        RiskLevel.HIGH_RISK -> RiskRoseHigh
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(ElegantDarkSurface)
            .border(1.dp, ElegantDarkBorder, RoundedCornerShape(14.dp))
            .clickable { onClick() }
            .padding(14.dp)
            .testTag("history_item_card")
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
        ) {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .clip(CircleShape)
                    .background(riskColor.copy(alpha = 0.12f)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = scan.riskLevel.emoji,
                    fontSize = 18.sp
                )
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = scan.inputPreview,
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100,
                    maxLines = 1
                )
                Spacer(modifier = Modifier.height(2.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = scan.scanType.displayName,
                        style = MaterialTheme.typography.labelSmall,
                        color = ElegantBlueBright
                    )
                    Text(
                        text = " • ${scan.signals.size} signals",
                        style = MaterialTheme.typography.labelSmall,
                        color = TextSlate500
                    )
                }
            }

            Spacer(modifier = Modifier.width(8.dp))

            Column(horizontalAlignment = Alignment.End) {
                Text(
                    text = "${scan.riskScore}/100",
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                    color = riskColor
                )
                Text(
                    text = scan.riskLevel.label,
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontWeight = FontWeight.Bold,
                        fontSize = 10.sp
                    ),
                    color = riskColor
                )
            }
        }
    }
}
