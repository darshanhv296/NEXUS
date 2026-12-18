package com.example.ui.screens

import android.content.ContentResolver
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import com.example.ui.theme.NexusIcons
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.crypto.DynamicRotationPattern
import com.example.crypto.PasswordFileMatchStatus
import com.example.data.db.DeviceEntity
import com.example.data.prefs.AppThemeStyle
import com.example.data.prefs.ScreenOffBehavior
import com.example.data.prefs.ScreenshotQuality
import com.example.data.prefs.StreamResolutionPreset
import com.example.network.RelayConnectionState
import com.example.network.RelayTestResult
import com.example.protocol.ProtocolConfig
import com.example.service.BatteryOptimizationHelper
import com.example.ui.components.BadgeTone
import com.example.ui.components.CooldownBanner
import com.example.ui.components.DestructiveConfirmDialog
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatTimestamp
import com.example.ui.theme.MonoFontFamily
import com.example.ui.theme.nexusAccentColor
import com.example.ui.theme.nexusSuccessColor
import com.example.ui.theme.nexusWarningColor
import com.example.viewmodel.Remote296UiState
import kotlin.math.roundToInt

enum class SettingsSection(val label: String) {
    CONNECTION("Server"),
    SECURE_ACCESS("Credentials"),
    PREFERENCES("Controls")
}

@Composable
fun SettingsScreen(
    uiState: Remote296UiState,
    initialSection: SettingsSection = SettingsSection.CONNECTION,
    isTestingRelay: Boolean,
    relayTestResult: RelayTestResult?,
    onConnectService: () -> Unit,
    onDisconnectService: () -> Unit,
    onTestRelayUrl: (String, Boolean) -> Unit,
    onSaveRelayUrl: (String, Boolean, (Result<String>) -> Unit) -> Unit,
    onImportCredentialsFile: (ContentResolver, Uri) -> Unit,
    onReloadCredentials: (ContentResolver?) -> Unit,
    onRemoveCredentials: () -> Unit,
    onRemovePairing: (String) -> Unit,
    onRotateIdentity: () -> Unit,
    onClearActivityLogs: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onSetThemeStyle: (AppThemeStyle) -> Unit,
    onSetAutoReconnect: (Boolean) -> Unit,
    onSetNotifications: (Boolean) -> Unit,
    onSetDeviceName: (String) -> Unit,
    onSetMouseSensitivity: (Float) -> Unit,
    onSetMouseUpdateHz: (Int) -> Unit,
    onSetDefaultZoom: (Float) -> Unit,
    onSetTapToClick: (Boolean) -> Unit,
    onSetNaturalScroll: (Boolean) -> Unit,
    onSetKeyboardAutoShow: (Boolean) -> Unit,
    onSelectMonitor: (String) -> Unit,
    onSetScreenshotQuality: (ScreenshotQuality) -> Unit,
    onSetAutoRefresh: (Boolean) -> Unit,
    onSetPreferDelta: (Boolean) -> Unit,
    onSetStreamTargetFps: (Int) -> Unit = {},
    onSetStreamResolution: (StreamResolutionPreset) -> Unit = {},
    onSetScreenOffBehavior: (ScreenOffBehavior) -> Unit = {},
    onSetRemoteIdleTimeoutMinutes: (Int) -> Unit = {},
    onSetPcSessionIdleTimeoutMinutes: (Int) -> Unit = {},
    onSetRotationPattern: (String, (Result<String>) -> Unit) -> Unit = { _, _ -> },
    requestedSection: SettingsSection? = null,
    sectionRequestToken: Int = 0,
    onConsumeSectionRequest: () -> Unit = {}
) {
    val context = LocalContext.current
    var activeSection by rememberSaveable(initialSection) { mutableStateOf(initialSection) }
    LaunchedEffect(sectionRequestToken) {
        if (sectionRequestToken > 0 && requestedSection != null) {
            activeSection = requestedSection
            onConsumeSectionRequest()
        }
    }

    var serviceAddressInput by remember(uiState.settings.relayUrl) { mutableStateOf(uiState.settings.relayUrl) }
    var allowLocalWs by remember(uiState.settings.allowLocalInsecureWs) { mutableStateOf(uiState.settings.allowLocalInsecureWs) }
    var addressValidationMsg by remember { mutableStateOf<String?>(null) }
    var showAdvancedConnection by remember { mutableStateOf(false) }
    var showDeveloperDiagnostics by remember { mutableStateOf(false) }
    var deviceNameInput by remember(uiState.settings.deviceDisplayName) { mutableStateOf(uiState.settings.deviceDisplayName) }
    val savedRotationPattern = remember(uiState.settings.rotationPattern) {
        DynamicRotationPattern.fromPersistedOrDefault(uiState.settings.rotationPattern).raw
    }
    var rotationPatternInput by rememberSaveable(savedRotationPattern) { mutableStateOf(savedRotationPattern) }
    var rotationPatternFeedback by rememberSaveable { mutableStateOf<String?>(null) }
    var rotationPatternFeedbackIsError by rememberSaveable { mutableStateOf(false) }

    var showRotateConfirm by remember { mutableStateOf(false) }
    var showRemoveCredentialsConfirm by remember { mutableStateOf(false) }
    var showClearLogsConfirm by remember { mutableStateOf(false) }
    var pendingUnpairDevice by remember { mutableStateOf<DeviceEntity?>(null) }

    val credentialsFileLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            onImportCredentialsFile(context.contentResolver, uri)
        }
    }

    val pairedDevices = remember(uiState.devices) {
        uiState.devices.filter { it.isPaired }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("settings_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "settings_title") {
            SectionHeader(
                title = "Settings",
                subtitle = "Relay server, security verification, and control preferences"
            )
        }

        item(key = "settings_tabs") {
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SettingsSection.entries.forEachIndexed { idx, section ->
                    SegmentedButton(
                        selected = activeSection == section,
                        onClick = { activeSection = section },
                        shape = SegmentedButtonDefaults.itemShape(idx, SettingsSection.entries.size),
                        modifier = Modifier.testTag("settings_tab_${section.name.lowercase()}")
                    ) {
                        Text(section.label, maxLines = 1)
                    }
                }
            }
        }

        when (activeSection) {
            SettingsSection.CONNECTION -> {
                item(key = "settings_relay_card") {
                    val serviceLabel = when (uiState.relayState) {
                        RelayConnectionState.CONNECTED -> "Server Online"
                        RelayConnectionState.CONNECTING, RelayConnectionState.RECONNECTING -> "Connecting"
                        RelayConnectionState.ERROR -> "Error"
                        else -> "Server Offline"
                    }
                    val serviceTone = when (uiState.relayState) {
                        RelayConnectionState.CONNECTED -> BadgeTone.SUCCESS
                        RelayConnectionState.CONNECTING, RelayConnectionState.RECONNECTING -> BadgeTone.INFO
                        RelayConnectionState.ERROR -> BadgeTone.ERROR
                        else -> BadgeTone.NEUTRAL
                    }

                    TechCard {
                        SectionHeader(
                            title = "Relay Server",
                            subtitle = "Manage connection to the NEXUS 296 relay service",
                            trailing = { StatusPill(serviceLabel, serviceTone) }
                        )
                        Spacer(Modifier.height(12.dp))

                        if (uiState.isCooldownActive) {
                            CooldownBanner(remainingFormatted = uiState.cooldownRemainingFormatted)
                            Spacer(Modifier.height(12.dp))
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Button(
                                onClick = onConnectService,
                                enabled = uiState.canConnectToService,
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("settings_connect_service_button")
                            ) {
                                Icon(NexusIcons.Link, null, Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Connect")
                            }
                            OutlinedButton(
                                onClick = onDisconnectService,
                                enabled = uiState.isServiceOnline || uiState.isServiceConnecting,
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("settings_disconnect_service_button")
                            ) {
                                Icon(NexusIcons.PowerSettingsNew, null, Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Disconnect")
                            }
                        }

                        Spacer(Modifier.height(12.dp))
                        HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                        Spacer(Modifier.height(8.dp))

                        SettingsToggleRow(
                            title = "Automatic Reconnect",
                            subtitle = "Reconnect automatically when network returns",
                            checked = uiState.settings.autoReconnect,
                            onCheckedChange = onSetAutoReconnect
                        )
                    }
                }

                // Connection, Screen-Off & Idle Behavior Controls
                item(key = "settings_idle_behavior") {
                    TechCard(modifier = Modifier.testTag("settings_idle_behavior_card")) {
                        SectionHeader(
                            title = "Session & Idle Behavior",
                            subtitle = "Control screen-off actions and Android idle timeouts"
                        )
                        Spacer(Modifier.height(12.dp))

                        Text(
                            text = "When Screen Turns Off / App Backgrounds",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            ScreenOffBehavior.entries.forEach { behavior ->
                                FilterChip(
                                    selected = uiState.settings.screenOffBehavior == behavior,
                                    onClick = { onSetScreenOffBehavior(behavior) },
                                    label = { Text(behavior.label) },
                                    modifier = Modifier.testTag("settings_screen_off_${behavior.name.lowercase()}")
                                )
                            }
                        }

                        Spacer(Modifier.height(12.dp))
                        Text(
                            text = "Remote-Control Idle Timeout",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            listOf(0 to "Never", 5 to "5 min", 15 to "15 min", 30 to "30 min").forEach { (mins, label) ->
                                FilterChip(
                                    selected = uiState.settings.remoteIdleTimeoutMinutes == mins,
                                    onClick = { onSetRemoteIdleTimeoutMinutes(mins) },
                                    label = { Text(label) },
                                    modifier = Modifier.testTag("settings_remote_idle_$mins")
                                )
                            }
                        }

                        Spacer(Modifier.height(12.dp))
                        Text(
                            text = "PC Session Idle Timeout",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            listOf(0 to "Agent Default", 15 to "15 min", 30 to "30 min", 60 to "60 min").forEach { (mins, label) ->
                                FilterChip(
                                    selected = uiState.settings.pcSessionIdleTimeoutMinutes == mins,
                                    onClick = { onSetPcSessionIdleTimeoutMinutes(mins) },
                                    label = { Text(label) },
                                    modifier = Modifier.testTag("settings_pc_idle_$mins")
                                )
                            }
                        }

                        Spacer(Modifier.height(12.dp))
                        HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                        Spacer(Modifier.height(10.dp))

                        val isBatteryUnrestricted = remember(context) {
                            BatteryOptimizationHelper.isIgnoringBatteryOptimizations(context)
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Background Battery Optimization",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = if (isBatteryUnrestricted) {
                                        "Unrestricted — Android allows uninterrupted background sessions"
                                    } else {
                                        "Optimized — set NEXUS 296 to Unrestricted in Android settings to keep sessions alive when screen is off"
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            OutlinedButton(
                                onClick = { BatteryOptimizationHelper.openBatteryOptimizationSettings(context) },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("settings_battery_optimization_button")
                            ) {
                                Text(if (isBatteryUnrestricted) "Manage" else "Allow")
                            }
                        }

                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = "Active desktop/window streams, interactive shells, running commands, and file transfers are never interrupted. Android idle never disconnects the PC Agent from the Render relay.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                // Collapsible Relay Address & Identity Settings
                item(key = "settings_advanced_connection") {
                    TechCard {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { showAdvancedConnection = !showAdvancedConnection }
                                .testTag("settings_advanced_connection_toggle"),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(NexusIcons.Cloud, null, tint = nexusAccentColor(), modifier = Modifier.size(20.dp))
                                Column {
                                    Text("Relay Server Address & Identity", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                    Text(
                                        "Custom WebSocket URL and APK device identifier",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                            Icon(
                                imageVector = if (showAdvancedConnection) NexusIcons.ExpandLess else NexusIcons.ExpandMore,
                                contentDescription = "Toggle server address settings"
                            )
                        }

                        AnimatedVisibility(visible = showAdvancedConnection) {
                            Column {
                                Spacer(Modifier.height(12.dp))
                                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                                Spacer(Modifier.height(12.dp))

                                OutlinedTextField(
                                    value = serviceAddressInput,
                                    onValueChange = {
                                        serviceAddressInput = it
                                        addressValidationMsg = null
                                    },
                                    label = { Text("Relay Server URL") },
                                    singleLine = true,
                                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = MonoFontFamily),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .testTag("settings_service_address_input")
                                )
                                Spacer(Modifier.height(8.dp))

                                if (com.example.BuildConfig.DEBUG) {
                                    SettingsToggleRow(
                                        title = "Allow Local Development Address",
                                        subtitle = "Permit local ws:// addresses for LAN testing",
                                        checked = allowLocalWs,
                                        onCheckedChange = { allowLocalWs = it }
                                    )
                                }

                                if (addressValidationMsg != null) {
                                    Spacer(Modifier.height(6.dp))
                                    Text(addressValidationMsg!!, style = MaterialTheme.typography.bodySmall, color = nexusWarningColor())
                                }

                                if (relayTestResult != null) {
                                    Spacer(Modifier.height(6.dp))
                                    Text(
                                        text = relayTestResult.summary,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = if (relayTestResult.success) nexusSuccessColor() else MaterialTheme.colorScheme.error
                                    )
                                }

                                Spacer(Modifier.height(10.dp))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    OutlinedButton(
                                        onClick = { onTestRelayUrl(serviceAddressInput, allowLocalWs) },
                                        enabled = !isTestingRelay,
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = 48.dp)
                                            .testTag("test_service_address_button")
                                    ) {
                                        if (isTestingRelay) {
                                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                        } else {
                                            Text("Test")
                                        }
                                    }
                                    Button(
                                        onClick = {
                                            onSaveRelayUrl(serviceAddressInput, allowLocalWs) { res ->
                                                addressValidationMsg = res.fold(
                                                    onSuccess = { "Relay address saved." },
                                                    onFailure = { it.message ?: "Invalid server address." }
                                                )
                                            }
                                        },
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = 48.dp)
                                            .testTag("save_service_address_button")
                                    ) {
                                        Text("Save")
                                    }
                                }

                                TextButton(
                                    onClick = {
                                        serviceAddressInput = ProtocolConfig.DEFAULT_RELAY_URL
                                        allowLocalWs = false
                                        addressValidationMsg = null
                                    }
                                ) {
                                    Text("Reset to Default Relay URL")
                                }

                                Spacer(Modifier.height(8.dp))
                                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                                Spacer(Modifier.height(10.dp))

                                Text("APK Device ID", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(
                                    text = uiState.identity.deviceId.ifBlank { "Unavailable" },
                                    fontFamily = MonoFontFamily,
                                    style = MaterialTheme.typography.bodySmall
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = when {
                                        uiState.isIdentityRevoked -> stringResource(id = R.string.identity_revoked_banner_body)
                                        uiState.isRegistrationRejected -> uiState.security.authMessage
                                        else -> stringResource(id = R.string.identity_rotation_repair_notice)
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (uiState.isIdentityRevoked || uiState.isRegistrationRejected) {
                                        MaterialTheme.colorScheme.error
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                )
                                Spacer(Modifier.height(8.dp))
                                OutlinedButton(
                                    onClick = { showRotateConfirm = true },
                                    border = BorderStroke(1.dp, nexusWarningColor().copy(alpha = 0.6f)),
                                    modifier = Modifier
                                        .heightIn(min = 48.dp)
                                        .testTag("settings_rotate_identity_button")
                                ) {
                                    Icon(Icons.Default.Refresh, null, tint = nexusWarningColor(), modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(
                                        text = if (uiState.isIdentityRevoked) {
                                            stringResource(id = R.string.action_reset_device_identity)
                                        } else {
                                            "Rotate Device Identity"
                                        },
                                        color = nexusWarningColor()
                                    )
                                }
                            }
                        }
                    }
                }

                // Diagnostics Shortcut Card
                item(key = "settings_diagnostics_link") {
                    TechCard(modifier = Modifier.clickable(onClick = onOpenDiagnostics)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Icon(NexusIcons.History, null, tint = nexusAccentColor(), modifier = Modifier.size(20.dp))
                                Column {
                                    Text("Activity & Diagnostics", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                                    Text(
                                        "${uiState.activityLogs.size} local log event(s)",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                            Icon(Icons.AutoMirrored.Filled.ArrowForward, contentDescription = "Open Diagnostics")
                        }
                    }
                }
            }

            SettingsSection.SECURE_ACCESS -> {
                item(key = "settings_pass_txt") {
                    val pf = uiState.passwordFile
                    val statusTone = when (pf.matchStatus) {
                        PasswordFileMatchStatus.MATCHED,
                        PasswordFileMatchStatus.LOADED_UNVERIFIED -> BadgeTone.SUCCESS
                        PasswordFileMatchStatus.MATCHING -> BadgeTone.INFO
                        PasswordFileMatchStatus.MISMATCH, PasswordFileMatchStatus.ERROR -> BadgeTone.ERROR
                        PasswordFileMatchStatus.NOT_SELECTED -> BadgeTone.WARNING
                    }

                    TechCard(modifier = Modifier.testTag("secure_access_card")) {
                        SectionHeader(
                            title = "Security Verification File",
                            subtitle = "Stored privately on this device — never sent to the relay server",
                            trailing = {
                                StatusPill(
                                    label = pf.matchStatus.label,
                                    tone = statusTone,
                                    modifier = Modifier.testTag("credentials_security_status_badge")
                                )
                            }
                        )
                        Spacer(Modifier.height(12.dp))

                        if (uiState.isCooldownActive) {
                            CooldownBanner(remainingFormatted = uiState.cooldownRemainingFormatted)
                            Spacer(Modifier.height(12.dp))
                        }

                        Surface(
                            shape = MaterialTheme.shapes.small,
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                InfoRow("File", if (pf.isLoaded) pf.fileName.ifBlank { "Imported file" } else "Not imported")
                                InfoRow("Status", pf.matchStatus.label)
                                InfoRow("Last Verified", formatTimestamp(pf.lastValidatedMs))
                            }
                        }

                        if (pf.statusDetail.isNotBlank()) {
                            Spacer(Modifier.height(10.dp))
                            Text(
                                text = pf.statusDetail,
                                style = MaterialTheme.typography.bodySmall,
                                color = when (pf.matchStatus) {
                                    PasswordFileMatchStatus.MISMATCH, PasswordFileMatchStatus.ERROR -> MaterialTheme.colorScheme.error
                                    PasswordFileMatchStatus.MATCHED -> nexusSuccessColor()
                                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                                }
                            )
                        }

                        Spacer(Modifier.height(14.dp))

                        Button(
                            onClick = { credentialsFileLauncher.launch(arrayOf("*/*")) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("settings_import_credentials_button")
                        ) {
                            Icon(NexusIcons.FileOpen, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(if (pf.isLoaded) "Replace Security File" else "Import Security File")
                        }

                        if (pf.isLoaded || pf.matchStatus == PasswordFileMatchStatus.ERROR) {
                            Spacer(Modifier.height(10.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                OutlinedButton(
                                    onClick = { onReloadCredentials(context.contentResolver) },
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .testTag("settings_reload_credentials_button")
                                ) {
                                    Icon(Icons.Default.Refresh, null, Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Reload")
                                }
                                OutlinedButton(
                                    onClick = { showRemoveCredentialsConfirm = true },
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.6f)),
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .testTag("settings_remove_credentials_button")
                                ) {
                                    Icon(NexusIcons.DeleteOutline, null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Remove", color = MaterialTheme.colorScheme.error)
                                }
                            }
                        }

                        Spacer(Modifier.height(12.dp))
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(NexusIcons.Security, null, tint = nexusAccentColor(), modifier = Modifier.size(16.dp))
                            Text(
                                text = "Your security verification state is managed automatically on this device. Your PC access password is entered only in the connection dialog.",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                // Configurable 3-Digit Dynamic Rotation Pattern
                item(key = "settings_rotation_pattern") {
                    val isSavedDefault = savedRotationPattern == ProtocolConfig.DEFAULT_ROTATION_PATTERN
                    val isPatternValid = DynamicRotationPattern.isValid(rotationPatternInput)
                    val isPatternChanged = rotationPatternInput != savedRotationPattern

                    TechCard(modifier = Modifier.testTag("settings_rotation_pattern_card")) {
                        SectionHeader(
                            title = stringResource(R.string.rotation_pattern_title),
                            subtitle = stringResource(R.string.rotation_pattern_subtitle),
                            trailing = {
                                StatusPill(
                                    label = stringResource(
                                        if (isSavedDefault) R.string.rotation_pattern_status_default
                                        else R.string.rotation_pattern_status_custom
                                    ),
                                    tone = if (isSavedDefault) BadgeTone.SUCCESS else BadgeTone.WARNING,
                                    modifier = Modifier.testTag("settings_rotation_pattern_status")
                                )
                            }
                        )
                        Spacer(Modifier.height(12.dp))

                        OutlinedTextField(
                            value = rotationPatternInput,
                            onValueChange = { updated ->
                                rotationPatternInput = updated
                                rotationPatternFeedback = null
                                rotationPatternFeedbackIsError = false
                            },
                            label = { Text(stringResource(R.string.rotation_pattern_input_label)) },
                            placeholder = { Text("\u2022\u2022\u2022") },
                            singleLine = true,
                            isError = !isPatternValid,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.NumberPassword,
                                imeAction = ImeAction.Done
                            ),
                            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = MonoFontFamily),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("settings_rotation_pattern_input")
                        )

                        if (!isPatternValid) {
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = stringResource(R.string.rotation_pattern_validation_error),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                                modifier = Modifier.testTag("settings_rotation_pattern_error")
                            )
                        } else if (rotationPatternFeedback != null) {
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = rotationPatternFeedback!!,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (rotationPatternFeedbackIsError) {
                                    MaterialTheme.colorScheme.error
                                } else {
                                    nexusSuccessColor()
                                },
                                modifier = Modifier.testTag("settings_rotation_pattern_feedback")
                            )
                        }

                        Spacer(Modifier.height(10.dp))
                        val updatedSuccessMsg = stringResource(R.string.rotation_pattern_updated)
                        val validationErrorMsg = stringResource(R.string.rotation_pattern_validation_error)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Button(
                                onClick = {
                                    if (DynamicRotationPattern.isValid(rotationPatternInput)) {
                                        onSetRotationPattern(rotationPatternInput) { res ->
                                            rotationPatternFeedback = res.fold(
                                                onSuccess = { updatedSuccessMsg },
                                                onFailure = { it.message ?: validationErrorMsg }
                                            )
                                            rotationPatternFeedbackIsError = res.isFailure
                                        }
                                    } else {
                                        rotationPatternFeedback = validationErrorMsg
                                        rotationPatternFeedbackIsError = true
                                    }
                                },
                                enabled = isPatternValid && isPatternChanged,
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("settings_rotation_pattern_save_button")
                            ) {
                                Text(stringResource(R.string.action_save))
                            }
                            OutlinedButton(
                                onClick = {
                                    rotationPatternInput = ProtocolConfig.DEFAULT_ROTATION_PATTERN
                                    onSetRotationPattern(ProtocolConfig.DEFAULT_ROTATION_PATTERN) { res ->
                                        rotationPatternFeedback = res.fold(
                                            onSuccess = { updatedSuccessMsg },
                                            onFailure = { it.message ?: validationErrorMsg }
                                        )
                                        rotationPatternFeedbackIsError = res.isFailure
                                    }
                                },
                                enabled = !isSavedDefault || rotationPatternInput != ProtocolConfig.DEFAULT_ROTATION_PATTERN,
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("settings_rotation_pattern_reset_button")
                            ) {
                                Text(stringResource(R.string.rotation_pattern_restore_default))
                            }
                        }

                        Spacer(Modifier.height(10.dp))
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = NexusIcons.Security,
                                contentDescription = null,
                                tint = if (isSavedDefault) nexusAccentColor() else nexusWarningColor(),
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                text = stringResource(
                                    if (isSavedDefault) R.string.rotation_pattern_compat_default
                                    else R.string.rotation_pattern_compat_custom
                                ),
                                style = MaterialTheme.typography.labelSmall,
                                color = if (isSavedDefault) {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                } else {
                                    nexusWarningColor()
                                },
                                modifier = Modifier.testTag("settings_rotation_pattern_compat_note")
                            )
                        }
                    }
                }

                // Trusted / Paired Devices Management
                item(key = "settings_trusted_devices") {
                    TechCard {
                        SectionHeader(
                            title = "Trusted Devices",
                            subtitle = "${pairedDevices.size} paired PC(s) with pinned public keys"
                        )
                        Spacer(Modifier.height(10.dp))
                        if (pairedDevices.isEmpty()) {
                            Text(
                                text = "No paired PCs yet. Pair an online computer from the Devices tab.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                pairedDevices.forEach { dev ->
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(dev.name, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                                            Text(
                                                text = if (!dev.pinnedPublicKey.isNullOrBlank()) "Pinned key verified" else "Paired",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        OutlinedButton(
                                            onClick = { pendingUnpairDevice = dev },
                                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f))
                                        ) {
                                            Icon(NexusIcons.LinkOff, null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("Unlink", color = MaterialTheme.colorScheme.error)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            SettingsSection.PREFERENCES -> {
                item(key = "settings_device_appearance") {
                    TechCard {
                        SectionHeader(title = "Device & Appearance")
                        Spacer(Modifier.height(10.dp))

                        OutlinedTextField(
                            value = deviceNameInput,
                            onValueChange = { deviceNameInput = it },
                            label = { Text("This Android Device Name") },
                            singleLine = true,
                            trailingIcon = {
                                TextButton(onClick = { onSetDeviceName(deviceNameInput) }) { Text("Save") }
                            },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(12.dp))

                        Text("Theme", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            AppThemeStyle.entries.forEach { style ->
                                FilterChip(
                                    selected = uiState.settings.themeStyle == style,
                                    onClick = { onSetThemeStyle(style) },
                                    modifier = Modifier.testTag("settings_theme_${style.name.lowercase()}"),
                                    label = {
                                        Text(
                                            when (style) {
                                                AppThemeStyle.DARK_CHARCOAL -> "Dark Graphite"
                                                AppThemeStyle.OLED_OBSIDIAN -> "Pure Black"
                                                AppThemeStyle.LIGHT_GRAPHITE -> "Light Slate"
                                            }
                                        )
                                    }
                                )
                            }
                        }

                        Spacer(Modifier.height(8.dp))
                        SettingsToggleRow(
                            title = "Notifications",
                            subtitle = "Show status feedback for sessions and transfers",
                            checked = uiState.settings.notificationsEnabled,
                            onCheckedChange = onSetNotifications
                        )
                    }
                }

                item(key = "settings_display_mouse") {
                    TechCard {
                        SectionHeader(
                            title = "Mouse & Display",
                            subtitle = "Adjust touchpad speed, zoom, and desktop frame quality"
                        )
                        Spacer(Modifier.height(10.dp))

                        Text("Screen Quality", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            ScreenshotQuality.entries.forEach { q ->
                                FilterChip(
                                    selected = uiState.settings.screenshotQuality == q,
                                    onClick = { onSetScreenshotQuality(q) },
                                    label = { Text(q.label) },
                                    modifier = Modifier.testTag("settings_quality_${q.name.lowercase()}")
                                )
                            }
                        }

                        Spacer(Modifier.height(8.dp))
                        Text("Stream Resolution", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            StreamResolutionPreset.entries.forEach { preset ->
                                FilterChip(
                                    selected = uiState.settings.streamResolution == preset,
                                    onClick = { onSetStreamResolution(preset) },
                                    label = { Text(preset.label) },
                                    modifier = Modifier.testTag("settings_stream_res_${preset.name.lowercase()}")
                                )
                            }
                        }

                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Stream Target FPS (${uiState.settings.streamTargetFps} FPS)",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Slider(
                            value = uiState.settings.streamTargetFps.toFloat(),
                            onValueChange = { onSetStreamTargetFps(it.roundToInt()) },
                            valueRange = ProtocolConfig.MIN_STREAM_TARGET_FPS.toFloat()..ProtocolConfig.MAX_STREAM_TARGET_FPS.toFloat(),
                            modifier = Modifier.testTag("settings_stream_fps_slider")
                        )

                        Spacer(Modifier.height(8.dp))
                        SettingsToggleRow(
                            title = "Automatic Frame Updates",
                            subtitle = "Continuously fetch screen snapshots while viewing Remote Desktop",
                            checked = uiState.settings.autoRefreshScreen,
                            onCheckedChange = onSetAutoRefresh
                        )
                        SettingsToggleRow(
                            title = "Efficient Frame Updates",
                            subtitle = "Prefer delta/cached frame updates to save bandwidth",
                            checked = uiState.settings.preferDeltaFrames,
                            onCheckedChange = onSetPreferDelta
                        )
                        SettingsToggleRow(
                            title = "Tap to Click",
                            subtitle = "Single tap performs a left click on Touchpad & Desktop",
                            checked = uiState.settings.tapToClick,
                            onCheckedChange = onSetTapToClick
                        )
                        SettingsToggleRow(
                            title = "Natural Scrolling",
                            subtitle = "Match touch scroll direction on 2-finger scroll",
                            checked = uiState.settings.naturalScroll,
                            onCheckedChange = onSetNaturalScroll
                        )
                        SettingsToggleRow(
                            title = "Auto-Show Keyboard",
                            subtitle = "Show keyboard bar automatically in full-screen desktop",
                            checked = uiState.settings.keyboardAutoShow,
                            onCheckedChange = onSetKeyboardAutoShow
                        )

                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "Mouse Sensitivity (${"%.1f".format(uiState.settings.mouseSensitivity)}x)",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Slider(
                            value = uiState.settings.mouseSensitivity,
                            onValueChange = onSetMouseSensitivity,
                            valueRange = 0.5f..2.5f
                        )

                        Text(
                            text = "Default Desktop Zoom (${"%.1f".format(uiState.settings.defaultDesktopZoom)}x)",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Slider(
                            value = uiState.settings.defaultDesktopZoom,
                            onValueChange = onSetDefaultZoom,
                            valueRange = 1.0f..3.0f
                        )

                        Text(
                            text = "Pointer Update Rate (${uiState.settings.mouseUpdateHz} Hz)",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Slider(
                            value = uiState.settings.mouseUpdateHz.toFloat(),
                            onValueChange = { onSetMouseUpdateHz(it.roundToInt()) },
                            valueRange = ProtocolConfig.MIN_MOUSE_UPDATE_HZ.toFloat()..ProtocolConfig.MAX_MOUSE_UPDATE_HZ.toFloat()
                        )

                        if (uiState.monitors.size > 1) {
                            Spacer(Modifier.height(8.dp))
                            Text("Preferred Display", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                uiState.monitors.forEach { mon ->
                                    FilterChip(
                                        selected = uiState.activeMonitor?.monitorId == mon.monitorId,
                                        onClick = { onSelectMonitor(mon.monitorId) },
                                        label = { Text(mon.name) }
                                    )
                                }
                            }
                        }

                        Spacer(Modifier.height(10.dp))
                        HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                        Spacer(Modifier.height(10.dp))
                        OutlinedButton(
                            onClick = { showClearLogsConfirm = true },
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f))
                        ) {
                            Text("Clear Activity History", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }

                // App Info & Diagnostics
                item(key = "settings_app_info") {
                    TechCard {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { showDeveloperDiagnostics = !showDeveloperDiagnostics }
                                .testTag("settings_dev_diagnostics_toggle"),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Icon(NexusIcons.Tune, null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
                                Text("App Information & Diagnostics", style = MaterialTheme.typography.titleSmall)
                            }
                            Icon(
                                imageVector = if (showDeveloperDiagnostics) NexusIcons.ExpandLess else NexusIcons.ExpandMore,
                                contentDescription = "Toggle app info"
                            )
                        }
                        AnimatedVisibility(visible = showDeveloperDiagnostics) {
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Spacer(Modifier.height(10.dp))
                                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                                Spacer(Modifier.height(8.dp))
                                InfoRow("Client", "NEXUS (NEXUS 296)")
                                InfoRow("App Version", ProtocolConfig.APP_VERSION)
                                InfoRow("Protocol", "${ProtocolConfig.PROTOCOL_NAME} v${ProtocolConfig.PROTOCOL_VERSION}")
                                InfoRow("Relay Status", if (uiState.isServiceOnline) "Online" else "Offline")
                            }
                        }
                    }
                }
            }
        }
    }

    pendingUnpairDevice?.let { target ->
        DestructiveConfirmDialog(
            title = "Unlink ${target.name}?",
            message = "This removes the pairing and pinned public key for ${target.name}.",
            confirmLabel = "Unlink",
            onConfirm = {
                onRemovePairing(target.deviceId)
                pendingUnpairDevice = null
            },
            onDismiss = { pendingUnpairDevice = null }
        )
    }

    if (showRemoveCredentialsConfirm) {
        DestructiveConfirmDialog(
            title = "Remove Security File?",
            message = "Removes the imported security verification file from this device. You can re-import a file anytime.",
            confirmLabel = "Remove",
            onConfirm = {
                showRemoveCredentialsConfirm = false
                onRemoveCredentials()
            },
            onDismiss = { showRemoveCredentialsConfirm = false }
        )
    }

    if (showRotateConfirm) {
        DestructiveConfirmDialog(
            title = "Rotate Device Identity?",
            message = "Generating a new Android Ed25519 key requires re-pairing with your PCs.",
            confirmLabel = "Rotate",
            onConfirm = {
                showRotateConfirm = false
                onRotateIdentity()
            },
            onDismiss = { showRotateConfirm = false }
        )
    }

    if (showClearLogsConfirm) {
        DestructiveConfirmDialog(
            title = "Clear Activity History?",
            message = "Permanently deletes saved local activity logs from this device.",
            confirmLabel = "Clear",
            onConfirm = {
                showClearLogsConfirm = false
                onClearActivityLogs()
            },
            onDismiss = { showClearLogsConfirm = false }
        )
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun SettingsToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
