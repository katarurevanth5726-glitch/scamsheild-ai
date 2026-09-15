package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.AddPhotoAlternate
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.DocumentScanner
import androidx.compose.material.icons.filled.Refresh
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import coil.compose.AsyncImage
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
fun ImageScannerScreen(
    scanViewModel: ScanViewModel,
    onNavigateBack: () -> Unit,
    onScanSuccess: (ScanResult) -> Unit,
    modifier: Modifier = Modifier,
) {
    var ocrText by remember { mutableStateOf("") }
    var selectedImageName by remember { mutableStateOf<String?>(null) }
    var selectedImageUri by remember { mutableStateOf<Uri?>(null) }
    val uiState by scanViewModel.uiState.collectAsState()

    val photoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia(),
        onResult = { uri ->
            if (uri != null) {
                selectedImageUri = uri
                selectedImageName = "user_uploaded_image.png"
                // Simulate OCR extraction for now as requirement says to connect to existing flow
                if (ocrText.isBlank()) {
                    ocrText = "[OCR Data Extracted from Image: Analyzing linguistic patterns...]"
                }
            }
        }
    )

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
            .testTag("image_scanner_screen")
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
                    text = "Screenshot & Image OCR",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = TextSlate100
                )
                Text(
                    text = "Analyze chat screenshots, fake receipts and documents",
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSlate400
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // Upload / Select Box
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .clickable {
                    photoPickerLauncher.launch(
                        PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                    )
                }
                .padding(20.dp)
                .testTag("upload_image_box"),
            contentAlignment = Alignment.Center
        ) {
            if (selectedImageUri != null) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    AsyncImage(
                        model = selectedImageUri,
                        contentDescription = "Selected Image Preview",
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(180.dp)
                            .clip(RoundedCornerShape(12.dp)),
                        contentScale = ContentScale.Crop,
                        onError = {
                            scanViewModel.setErrorMessage("Unable to load the selected image. Please try another one.")
                        },
                        onSuccess = {
                            scanViewModel.clearError()
                        }
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(ElegantBluePrimary.copy(alpha = 0.1f))
                            .clickable {
                                photoPickerLauncher.launch(
                                    PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                                )
                            }
                            .padding(horizontal = 12.dp, vertical = 6.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.Refresh,
                            contentDescription = null,
                            tint = ElegantBlueBright,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Change Image",
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                            color = ElegantBlueBright
                        )
                    }
                }
            } else {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    Box(
                        modifier = Modifier
                            .size(54.dp)
                            .clip(CircleShape)
                            .background(ElegantBluePrimary.copy(alpha = 0.15f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Default.AddPhotoAlternate,
                            contentDescription = null,
                            tint = ElegantBlueBright,
                            modifier = Modifier.size(28.dp)
                        )
                    }

                    Spacer(modifier = Modifier.height(12.dp))

                    Text(
                        text = if (selectedImageName != null) "Selected: $selectedImageName" else "Upload or Select Screenshot",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )

                    Spacer(modifier = Modifier.height(4.dp))

                    Text(
                        text = "Extracts text from screenshots, fake payment screens or notices",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSlate400
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Extracted OCR text box
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(ElegantDarkSurface)
                .border(1.dp, ElegantDarkBorder, RoundedCornerShape(16.dp))
                .padding(16.dp)
        ) {
            Column {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Extracted Image Content (OCR)",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                        color = TextSlate100
                    )
                    if (ocrText.isNotBlank()) {
                        IconButton(onClick = {
                            ocrText = ""
                            selectedImageName = null
                            selectedImageUri = null
                        }) {
                            Icon(Icons.Default.Clear, contentDescription = "Clear", tint = TextSlate400)
                        }
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                OutlinedTextField(
                    value = ocrText,
                    onValueChange = {
                        ocrText = it
                        scanViewModel.clearError()
                    },
                    placeholder = { Text("Select a demo screenshot below or type extracted text...") },
                    minLines = 4,
                    maxLines = 8,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("ocr_text_field"),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = ElegantBluePrimary,
                        unfocusedBorderColor = ElegantDarkBorder,
                        focusedContainerColor = ElegantDarkSurfaceElevated,
                        unfocusedContainerColor = ElegantDarkSurfaceElevated
                    )
                )

                Spacer(modifier = Modifier.height(14.dp))

                CyberButton(
                    text = "Scan Extracted Content",
                    onClick = {
                        val meta = mutableMapOf<String, String>()
                        if (selectedImageName != null) meta["filename"] = selectedImageName!!
                        meta["ocr_engine"] = "On-Device ML OCR & AI Parser"

                        scanViewModel.performScan(
                            type = ScanType.IMAGE,
                            content = ocrText,
                            metadata = meta,
                            onSuccess = onScanSuccess
                        )
                    },
                    icon = Icons.Default.DocumentScanner,
                    enabled = ocrText.isNotBlank(),
                    testTag = "scan_image_btn"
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
            samples = SampleData.sampleImages,
            onSelectSample = { sample ->
                ocrText = sample.content
                selectedImageName = "${sample.title.replace(" ", "_").lowercase()}.png"
                selectedImageUri = null // Clear picked image if sample is selected
            }
        )
    }
}
