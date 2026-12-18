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
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import com.example.ui.theme.NexusIcons
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.db.DeviceEntity
import com.example.protocol.ProtocolConfig
import com.example.ui.components.BadgeTone
import com.example.ui.components.CooldownBanner
import com.example.ui.components.DestructiveConfirmDialog
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatRelativeLastSeen
import com.example.ui.theme.nexusAccentColor
import com.example.ui.theme.nexusSuccessColor
import com.example.ui.theme.nexusWarningColor
import com.example.viewmodel.Remote296UiState

@Composable
fun DevicesScreen(
    uiState: Remote296UiState,
    onConnectService: () -> Unit,
    onRefreshDevices: () -> Unit,
    onRequestConnectDevice: (DeviceEntity) -> Unit,
    onDisconnectComputer: () -> Unit,
    onOpenDesktop: () -> Unit,
    onPairDevice: (DeviceEntity) -> Unit,
    onRemovePairing: (String) -> Unit,
    onOpenCredentialsSetup: () -> Unit,
    modifier: Modifier = Modifier
) {
    var pendingUnpairDevice by remember { mutableStateOf<DeviceEntity?>(null) }

    pendingUnpairDevice?.let { target ->
        DestructiveConfirmDialog(
            title = "Unlink ${target.name}?",
            message = "This removes the pairing and pinned public key for ${target.name} from this device. You will need to pair again to reconnect.",
            confirmLabel = "Unlink",
            onConfirm = {
                onRemovePairing(target.deviceId)
                pendingUnpairDevice = null
            },
            onDismiss = { pendingUnpairDevice = null }
        )
    }

    val sortedDevices = remember(uiState.devices, uiState.isServiceOnline, uiState.isSessionActive, uiState.settings.selectedDeviceId) {
        uiState.devices.sortedWith(
            compareByDescending<DeviceEntity> { uiState.isSessionActive && it.deviceId == uiState.settings.selectedDeviceId }
                .thenByDescending { uiState.isServiceOnline && it.isOnline && it.isPaired && !it.isBusy }
                .thenByDescending { uiState.isServiceOnline && it.isOnline }
                .thenByDescending { it.isPaired }
                .thenByDescending { it.lastSeenMs }
        )
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("devices_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "devices_header") {
            SectionHeader(
                title = "Devices",
                subtitle = if (uiState.isServiceOnline) {
                    "${uiState.onlineCount} online • ${uiState.pairedCount} paired"
                } else {
                    "Connect to relay server for live availability"
                },
                trailing = {
                    IconButton(
                        onClick = onRefreshDevices,
                        enabled = uiState.isServiceOnline,
                        modifier = Modifier.testTag("devices_refresh_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.Refresh,
                            contentDescription = stringResource(id = R.string.cd_refresh_devices),
                            tint = if (uiState.isServiceOnline) nexusAccentColor() else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            )
        }

        if (uiState.isCooldownActive) {
            item(key = "devices_cooldown") {
                CooldownBanner(remainingFormatted = uiState.cooldownRemainingFormatted)
            }
        }

        if (!uiState.isServiceOnline) {
            item(key = "devices_offline_banner") {
                TechCard(borderColor = MaterialTheme.colorScheme.outline) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Icon(
                            imageVector = NexusIcons.CloudOff,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(22.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = when {
                                    uiState.isIdentityRevoked -> stringResource(id = R.string.identity_revoked_banner_title)
                                    uiState.isServiceConnecting -> "Connecting to Relay Server..."
                                    else -> "Relay Server Offline"
                                },
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = if (uiState.isIdentityRevoked) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = if (uiState.isIdentityRevoked) {
                                    stringResource(id = R.string.identity_revoked_banner_body)
                                } else {
                                    "Live PC online status is unavailable while offline. Devices shown below are cached history only."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    if (uiState.isServiceConnecting) {
                        Spacer(modifier = Modifier.height(10.dp))
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = MaterialTheme.colorScheme.primary)
                    } else {
                        Spacer(modifier = Modifier.height(12.dp))
                        Button(
                            onClick = onConnectService,
                            enabled = uiState.canConnectToService,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("devices_connect_server_button")
                        ) {
                            Icon(NexusIcons.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(id = R.string.action_connect_server))
                        }
                    }
                }
            }
        }

        if (sortedDevices.isEmpty()) {
            item(key = "devices_empty") {
                TechCard {
                    Text(
                        text = if (uiState.isServiceOnline) "No computers available" else "No saved devices",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = if (uiState.isServiceOnline) {
                            "Ensure your Windows PC agent is running and registered with the relay server, then tap Refresh."
                        } else {
                            "Connect to the relay server to discover paired and nearby computers."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (uiState.isServiceOnline) {
                        Spacer(modifier = Modifier.height(12.dp))
                        OutlinedButton(
                            onClick = onRefreshDevices,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("devices_empty_refresh_button")
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Refresh Computers")
                        }
                    }
                }
            }
        } else {
            items(sortedDevices, key = { it.deviceId }) { device ->
                val isActivePc = uiState.isSessionActive && uiState.settings.selectedDeviceId == device.deviceId
                val canConnect = uiState.canConnectDevice(device)

                DeviceListCard(
                    device = device,
                    isRelayOnline = uiState.isServiceOnline,
                    isActivePc = isActivePc,
                    canConnect = canConnect,
                    isCredentialsLoaded = uiState.passwordFile.isLoaded,
                    isCooldownActive = uiState.isCooldownActive,
                    isConnecting = uiState.computerProgress.isConnecting,
                    onConnect = { onRequestConnectDevice(device) },
                    onDisconnect = onDisconnectComputer,
                    onOpenDesktop = onOpenDesktop,
                    onPair = { onPairDevice(device) },
                    onUnpair = { pendingUnpairDevice = device },
                    onOpenCredentialsSetup = onOpenCredentialsSetup
                )
            }
        }
    }
}

@Composable
private fun DeviceListCard(
    device: DeviceEntity,
    isRelayOnline: Boolean,
    isActivePc: Boolean,
    canConnect: Boolean,
    isCredentialsLoaded: Boolean,
    isCooldownActive: Boolean,
    isConnecting: Boolean,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onOpenDesktop: () -> Unit,
    onPair: () -> Unit,
    onUnpair: () -> Unit,
    onOpenCredentialsSetup: () -> Unit
) {
    val isLiveOnline = isRelayOnline && device.isOnline
    val isRemoteDisabled = isLiveOnline && device.availabilityStatus == ProtocolConfig.DeviceAvailability.REMOTE_DISABLED
    val isBusy = isLiveOnline && (device.isBusy || device.availabilityStatus == ProtocolConfig.DeviceAvailability.BUSY)

    val statusLabel: String
    val statusTone: BadgeTone
    when {
        isActivePc -> {
            statusLabel = "Connected"
            statusTone = BadgeTone.SUCCESS
        }
        !isRelayOnline -> {
            statusLabel = "Cached"
            statusTone = BadgeTone.NEUTRAL
        }
        !device.isOnline -> {
            statusLabel = "Offline"
            statusTone = BadgeTone.NEUTRAL
        }
        isRemoteDisabled -> {
            statusLabel = "Remote Disabled"
            statusTone = BadgeTone.WARNING
        }
        isBusy -> {
            statusLabel = "Busy"
            statusTone = BadgeTone.WARNING
        }
        else -> {
            statusLabel = "Online"
            statusTone = BadgeTone.SUCCESS
        }
    }

    TechCard(
        borderColor = when {
            isActivePc -> nexusSuccessColor().copy(alpha = 0.55f)
            canConnect -> MaterialTheme.colorScheme.primary.copy(alpha = 0.40f)
            else -> MaterialTheme.colorScheme.outline
        },
        modifier = Modifier.testTag("device_card_${device.deviceId}")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (isLiveOnline) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                modifier = Modifier.size(44.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        imageVector = NexusIcons.Computer,
                        contentDescription = null,
                        tint = when {
                            isActivePc -> nexusSuccessColor()
                            isLiveOnline -> MaterialTheme.colorScheme.onPrimaryContainer
                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        modifier = Modifier.size(22.dp)
                    )
                }
            }

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = device.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "${device.platform.replaceFirstChar { it.uppercase() }} • Last seen ${formatRelativeLastSeen(device.lastSeenMs)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            StatusPill(label = statusLabel, tone = statusTone)
        }

        Spacer(modifier = Modifier.height(10.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            StatusPill(
                label = if (device.isPaired) "Paired" else "Unpaired",
                tone = if (device.isPaired) BadgeTone.INFO else BadgeTone.WARNING,
                showDot = false
            )
            if (isBusy && !isActivePc) {
                Text(
                    text = "In use by another controller",
                    style = MaterialTheme.typography.labelSmall,
                    color = nexusWarningColor()
                )
            } else if (isRemoteDisabled) {
                Text(
                    text = "Enable Remote ON on PC agent",
                    style = MaterialTheme.typography.labelSmall,
                    color = nexusWarningColor()
                )
            } else if (!isRelayOnline) {
                Text(
                    text = "Offline snapshot",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // Action row — Connect shown ONLY when strictly eligible
        Spacer(modifier = Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            when {
                isActivePc -> {
                    Button(
                        onClick = onOpenDesktop,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("device_open_desktop_${device.deviceId}")
                    ) {
                        Icon(NexusIcons.DesktopWindows, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Open Desktop")
                    }
                    OutlinedButton(
                        onClick = onDisconnect,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f)),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("device_disconnect_${device.deviceId}")
                    ) {
                        Icon(
                            NexusIcons.PowerSettingsNew,
                            contentDescription = "Disconnect PC",
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Disconnect", color = MaterialTheme.colorScheme.error)
                    }
                }

                canConnect -> {
                    Button(
                        onClick = onConnect,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("device_connect_${device.deviceId}")
                    ) {
                        Icon(NexusIcons.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Connect")
                    }
                    OutlinedButton(
                        onClick = onUnpair,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("device_unpair_${device.deviceId}")
                    ) {
                        Icon(NexusIcons.LinkOff, contentDescription = "Unlink PC", modifier = Modifier.size(18.dp))
                    }
                }

                isLiveOnline && !device.isPaired -> {
                    if (isCredentialsLoaded) {
                        Button(
                            onClick = onPair,
                            enabled = !isCooldownActive && !isConnecting,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("device_pair_${device.deviceId}")
                        ) {
                            Icon(NexusIcons.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Pair Device")
                        }
                    } else {
                        OutlinedButton(
                            onClick = onOpenCredentialsSetup,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("device_import_pass_${device.deviceId}")
                        ) {
                            Icon(NexusIcons.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Import Security File to Pair")
                        }
                    }
                }

                device.isPaired -> {
                    Text(
                        text = when {
                            !isRelayOnline -> "Connect to server to check availability"
                            !device.isOnline -> "Turn on your PC agent to connect"
                            isRemoteDisabled -> "Remote control is disabled on this PC"
                            isBusy -> "PC is busy with another session"
                            else -> "Unavailable"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedButton(
                        onClick = onUnpair,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("device_unpair_${device.deviceId}")
                    ) {
                        Icon(NexusIcons.LinkOff, contentDescription = "Unlink PC", modifier = Modifier.size(18.dp))
                    }
                }
            }
        }
    }
}
