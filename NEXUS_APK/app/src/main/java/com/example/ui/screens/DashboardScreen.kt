package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import com.example.ui.theme.NexusIcons
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.db.DeviceEntity
import com.example.network.RelayConnectionState
import com.example.protocol.ProtocolConfig
import com.example.ui.components.BadgeTone
import com.example.ui.components.BrandSymbolBadge
import com.example.ui.components.CooldownBanner
import com.example.ui.components.QuickActionTile
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatRelativeLastSeen
import com.example.ui.components.formatTimestamp
import com.example.ui.theme.nexusAccentColor
import com.example.ui.theme.nexusSuccessColor
import com.example.ui.theme.nexusWarningColor
import com.example.viewmodel.Remote296UiState

@Composable
fun DashboardScreen(
    uiState: Remote296UiState,
    onConnectService: () -> Unit,
    onDisconnectService: () -> Unit,
    onDisconnectComputer: () -> Unit,
    onRequestConnectDevice: (DeviceEntity) -> Unit,
    onRefreshDevices: () -> Unit,
    onOpenDevices: () -> Unit,
    onOpenDesktop: () -> Unit,
    onOpenApplications: () -> Unit,
    onOpenTerminal: () -> Unit,
    onOpenActivity: () -> Unit,
    onOpenCredentialsSetup: () -> Unit,
    onRecoverRevokedIdentity: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val activePc = if (uiState.isSessionActive) uiState.selectedDevice else null

    val relayLabel = when (uiState.relayState) {
        RelayConnectionState.CONNECTED -> "Server Online"
        RelayConnectionState.CONNECTING -> "Connecting..."
        RelayConnectionState.RECONNECTING -> "Reconnecting..."
        RelayConnectionState.ERROR -> "Server Error"
        RelayConnectionState.DISCONNECTED,
        RelayConnectionState.STOPPED -> "Server Offline"
    }
    val relayTone = when (uiState.relayState) {
        RelayConnectionState.CONNECTED -> BadgeTone.SUCCESS
        RelayConnectionState.CONNECTING, RelayConnectionState.RECONNECTING -> BadgeTone.INFO
        RelayConnectionState.ERROR -> BadgeTone.ERROR
        else -> BadgeTone.NEUTRAL
    }

    val recentDevices = uiState.devices
        .sortedWith(
            compareByDescending<DeviceEntity> { uiState.isSessionActive && it.deviceId == uiState.settings.selectedDeviceId }
                .thenByDescending { uiState.isServiceOnline && it.isOnline && it.isPaired }
                .thenByDescending { it.isPaired }
                .thenByDescending { it.lastSeenMs }
        )
        .take(4)

    val recentLogs = uiState.activityLogs.take(4)

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("dashboard_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Brand Header + Relay Server Connection Card
        item(key = "home_brand_server") {
            TechCard(
                borderColor = when {
                    uiState.isSessionActive -> nexusSuccessColor().copy(alpha = 0.50f)
                    uiState.isServiceOnline -> MaterialTheme.colorScheme.primary.copy(alpha = 0.40f)
                    else -> MaterialTheme.colorScheme.outline
                }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        BrandSymbolBadge(symbol = stringResource(id = R.string.brand_symbol))
                        Column {
                            Text(
                                text = stringResource(id = R.string.brand_wordmark),
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.testTag("dashboard_brand_title")
                            )
                            Text(
                                text = stringResource(id = R.string.brand_subtitle),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    StatusPill(
                        label = relayLabel,
                        tone = relayTone,
                        modifier = Modifier.testTag("home_relay_status_pill")
                    )
                }

                Spacer(modifier = Modifier.height(14.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = if (uiState.isServiceOnline) NexusIcons.Cloud else NexusIcons.CloudOff,
                        contentDescription = null,
                        tint = if (uiState.isServiceOnline) nexusAccentColor() else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = when {
                            uiState.isIdentityRevoked ->
                                uiState.security.authMessage.ifBlank {
                                    stringResource(id = R.string.identity_revoked_banner_body)
                                }
                            uiState.isRegistrationRejected ->
                                uiState.security.authMessage.ifBlank {
                                    "Device registration was rejected by the relay server."
                                }
                            uiState.isSessionActive && activePc != null ->
                                "Connected to ${activePc.name}"
                            uiState.isServiceOnline ->
                                "${uiState.onlineCount} online • ${uiState.pairedCount} paired device(s)"
                            uiState.isServiceConnecting ->
                                "Connecting to relay server..."
                            !uiState.relayLastError.isNullOrBlank() ->
                                uiState.relayLastError
                            else ->
                                "Connect to the relay server to discover and control your PCs."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = if (uiState.relayState == RelayConnectionState.ERROR || uiState.isIdentityRevoked || uiState.isRegistrationRejected) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        maxLines = 3,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                }

                if (uiState.isServiceConnecting) {
                    Spacer(modifier = Modifier.height(10.dp))
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("home_relay_progress"),
                        color = MaterialTheme.colorScheme.primary
                    )
                }

                if (uiState.isCooldownActive) {
                    Spacer(modifier = Modifier.height(12.dp))
                    CooldownBanner(remainingFormatted = uiState.cooldownRemainingFormatted)
                }

                Spacer(modifier = Modifier.height(14.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    if (uiState.isIdentityRevoked && onRecoverRevokedIdentity != null) {
                        Button(
                            onClick = onRecoverRevokedIdentity,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("dashboard_reset_revoked_identity_button")
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(id = R.string.action_reset_device_identity))
                        }
                    } else if (!uiState.isServiceOnline && !uiState.isServiceConnecting) {
                        Button(
                            onClick = onConnectService,
                            enabled = uiState.canConnectToService,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("dashboard_connect_service_button")
                        ) {
                            Icon(NexusIcons.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                if (uiState.relayState == RelayConnectionState.ERROR) {
                                    "Retry Connection"
                                } else {
                                    stringResource(id = R.string.action_connect_server)
                                }
                            )
                        }
                    } else {
                        OutlinedButton(
                            onClick = onOpenDevices,
                            enabled = uiState.isServiceOnline,
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("home_browse_devices_button")
                        ) {
                            Icon(NexusIcons.Computer, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Devices")
                        }
                        OutlinedButton(
                            onClick = onDisconnectService,
                            enabled = uiState.isServiceOnline || uiState.isServiceConnecting,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.45f)),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("dashboard_disconnect_service_button")
                        ) {
                            Icon(
                                NexusIcons.PowerSettingsNew,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Disconnect", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }

        // 2. Active PC Session Hero Card (when connected to a PC)
        if (activePc != null) {
            item(key = "home_active_session") {
                TechCard(
                    borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.55f),
                    containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.38f),
                    modifier = Modifier.testTag("home_active_session_card")
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "ACTIVE PC SESSION",
                                style = MaterialTheme.typography.labelSmall,
                                color = nexusAccentColor(),
                                fontWeight = FontWeight.SemiBold
                            )
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = activePc.name,
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            val monitor = uiState.activeMonitor
                            if (monitor != null) {
                                Text(
                                    text = "${monitor.name} • ${monitor.widthPx}×${monitor.heightPx}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        StatusPill(label = "Connected", tone = BadgeTone.SUCCESS)
                    }

                    Spacer(modifier = Modifier.height(14.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = onOpenDesktop,
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("dashboard_open_desktop_button")
                        ) {
                            Icon(NexusIcons.DesktopWindows, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Live Desktop")
                        }
                        OutlinedButton(
                            onClick = onDisconnectComputer,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f)),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("home_disconnect_pc_button")
                        ) {
                            Icon(
                                NexusIcons.PowerSettingsNew,
                                contentDescription = "Disconnect PC",
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("End PC", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }

        // 3. Quick Workspace Access Grid
        item(key = "home_quick_workspace") {
            SectionHeader(
                title = "Remote Workspace",
                subtitle = if (uiState.isSessionActive) {
                    "Ready on ${activePc?.name ?: "connected PC"}"
                } else {
                    "Connect to a paired PC to unlock controls"
                }
            )
            Spacer(modifier = Modifier.height(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    QuickActionTile(
                        title = "Live Desktop",
                        subtitle = if (uiState.isSessionActive) "Screen & Touchpad" else "Locked",
                        icon = NexusIcons.DesktopWindows,
                        enabled = uiState.isSessionActive,
                        onClick = onOpenDesktop,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("home_tile_desktop")
                    )
                    QuickActionTile(
                        title = "Applications",
                        subtitle = if (uiState.isSessionActive) "PC Apps & Windows" else "Locked",
                        icon = NexusIcons.Apps,
                        enabled = uiState.isSessionActive,
                        onClick = onOpenApplications,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("home_tile_applications")
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    QuickActionTile(
                        title = "Terminal",
                        subtitle = if (uiState.isSessionActive) "Command Center" else "Locked",
                        icon = NexusIcons.Terminal,
                        enabled = uiState.isSessionActive,
                        onClick = onOpenTerminal,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dashboard_open_console_button")
                    )
                    QuickActionTile(
                        title = "Diagnostics",
                        subtitle = "Session & Logs",
                        icon = NexusIcons.History,
                        enabled = true,
                        onClick = onOpenActivity,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dashboard_open_activity_button")
                    )
                }
            }
        }

        // 4. Optional pass.txt setup reminder (clean, single line, non-cluttered)
        if (!uiState.passwordFile.isLoaded) {
            item(key = "home_credentials_hint") {
                val warnColor = nexusWarningColor()
                Surface(
                    onClick = onOpenCredentialsSetup,
                    shape = MaterialTheme.shapes.medium,
                    color = warnColor.copy(alpha = 0.10f),
                    border = BorderStroke(1.dp, warnColor.copy(alpha = 0.40f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("home_credentials_hint")
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Icon(
                            imageVector = NexusIcons.Key,
                            contentDescription = null,
                            tint = warnColor,
                            modifier = Modifier.size(20.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Import Security File for Pairing",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "Required for first-time pairing and device verification.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                            contentDescription = "Open Settings",
                            tint = warnColor,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            }
        }

        // 5. Previously Connected & Known Computers
        item(key = "home_devices_header") {
            SectionHeader(
                title = "Computers",
                subtitle = if (uiState.isServiceOnline) {
                    "Live relay availability"
                } else {
                    "Saved device history • Connect to server for live status"
                },
                trailing = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        if (uiState.isServiceOnline) {
                            IconButton(
                                onClick = onRefreshDevices,
                                modifier = Modifier.testTag("home_refresh_devices_button")
                            ) {
                                Icon(
                                    Icons.Default.Refresh,
                                    contentDescription = stringResource(id = R.string.cd_refresh_devices),
                                    tint = nexusAccentColor()
                                )
                            }
                        }
                        TextButton(onClick = onOpenDevices) {
                            Text("All")
                        }
                    }
                }
            )
        }

        if (recentDevices.isEmpty()) {
            item(key = "home_devices_empty") {
                TechCard {
                    Text(
                        text = if (uiState.isServiceOnline) "No computers detected yet" else "No saved computers",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = if (uiState.isServiceOnline) {
                            "Start the NEXUS 296 agent on your Windows PC and tap Refresh."
                        } else {
                            "Connect to the NEXUS 296 relay server to discover available computers."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            items(recentDevices, key = { it.deviceId }) { device ->
                HomeDeviceRowCard(
                    device = device,
                    isRelayOnline = uiState.isServiceOnline,
                    isActiveSession = uiState.isSessionActive && uiState.settings.selectedDeviceId == device.deviceId,
                    canConnect = uiState.canConnectDevice(device),
                    onConnect = { onRequestConnectDevice(device) },
                    onOpenDesktop = onOpenDesktop,
                    onManageDevices = onOpenDevices
                )
            }
        }

        // 6. Recent Activity & Sessions
        item(key = "home_activity_header") {
            SectionHeader(
                title = "Recent Activity",
                subtitle = "Latest connections and remote events",
                trailing = {
                    TextButton(
                        onClick = onOpenActivity,
                        modifier = Modifier.testTag("home_view_activity_button")
                    ) {
                        Text("Diagnostics")
                    }
                }
            )
        }

        if (recentLogs.isEmpty()) {
            item(key = "home_activity_empty") {
                TechCard {
                    Text(
                        text = "No recent sessions recorded",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            item(key = "home_activity_list") {
                TechCard(contentPadding = PaddingValues(14.dp)) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        recentLogs.forEach { log ->
                            val tone = when (log.severity.uppercase()) {
                                "SUCCESS" -> BadgeTone.SUCCESS
                                "WARNING" -> BadgeTone.WARNING
                                "ERROR" -> BadgeTone.ERROR
                                else -> BadgeTone.INFO
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                    Text(
                                        text = log.title,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = formatTimestamp(log.timestampMs),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                StatusPill(label = log.category.lowercase().replaceFirstChar { it.uppercase() }, tone = tone, showDot = false)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HomeDeviceRowCard(
    device: DeviceEntity,
    isRelayOnline: Boolean,
    isActiveSession: Boolean,
    canConnect: Boolean,
    onConnect: () -> Unit,
    onOpenDesktop: () -> Unit,
    onManageDevices: () -> Unit
) {
    val isLiveOnline = isRelayOnline && device.isOnline
    val statusLabel: String
    val statusTone: BadgeTone
    when {
        isActiveSession -> {
            statusLabel = "Connected"
            statusTone = BadgeTone.SUCCESS
        }
        !isRelayOnline -> {
            statusLabel = "History"
            statusTone = BadgeTone.NEUTRAL
        }
        !device.isOnline -> {
            statusLabel = "Offline"
            statusTone = BadgeTone.NEUTRAL
        }
        device.availabilityStatus == ProtocolConfig.DeviceAvailability.REMOTE_DISABLED -> {
            statusLabel = "Remote Off"
            statusTone = BadgeTone.WARNING
        }
        device.isBusy || device.availabilityStatus == ProtocolConfig.DeviceAvailability.BUSY -> {
            statusLabel = "Busy"
            statusTone = BadgeTone.WARNING
        }
        else -> {
            statusLabel = "Online"
            statusTone = BadgeTone.SUCCESS
        }
    }

    TechCard(
        borderColor = if (isActiveSession) nexusSuccessColor().copy(alpha = 0.5f) else MaterialTheme.colorScheme.outline,
        contentPadding = PaddingValues(14.dp),
        modifier = Modifier.testTag("home_device_card_${device.deviceId}")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = if (isLiveOnline) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                modifier = Modifier.size(40.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        imageVector = NexusIcons.Computer,
                        contentDescription = null,
                        tint = if (isLiveOnline) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = device.name,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(3.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    StatusPill(label = statusLabel, tone = statusTone)
                    Text(
                        text = if (device.isPaired) "Paired • ${formatRelativeLastSeen(device.lastSeenMs)}" else "Unpaired",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            when {
                isActiveSession -> {
                    Button(
                        onClick = onOpenDesktop,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                        modifier = Modifier.heightIn(min = 48.dp)
                    ) {
                        Text("Open")
                    }
                }
                canConnect -> {
                    Button(
                        onClick = onConnect,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("home_connect_device_${device.deviceId}")
                    ) {
                        Text("Connect")
                    }
                }
                isLiveOnline && !device.isPaired -> {
                    OutlinedButton(
                        onClick = onManageDevices,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                        modifier = Modifier.heightIn(min = 48.dp)
                    ) {
                        Text("Pair")
                    }
                }
            }
        }
    }
}
