package com.example.ui.screens

import android.graphics.BitmapFactory
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import com.example.ui.theme.NexusIcons
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.AppCatalogValidation
import com.example.data.AppOutputMode
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteWindowInfo
import com.example.ui.components.BadgeTone
import com.example.ui.components.DestructiveConfirmDialog
import com.example.ui.components.FailClosedGuardBanner
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.theme.MonoFontFamily
import com.example.viewmodel.Remote296UiState
import org.bouncycastle.util.encoders.Base64

@Composable
fun ApplicationsScreen(
    uiState: Remote296UiState,
    onRefreshWindows: () -> Unit,
    onFocusWindow: (RemoteWindowInfo) -> Unit,
    onCloseWindow: (RemoteWindowInfo) -> Unit,
    onLaunchApp: (String) -> Unit,
    onOpenAppOutput: (RemoteRegisteredApp, RemoteWindowInfo?) -> Unit = { _, _ -> },
    onOpenWindowOutput: (RemoteWindowInfo) -> Unit = {},
    onNavigateToDevices: () -> Unit,
    onManualRefresh: () -> Unit = onRefreshWindows,
    onVisibleAppsChanged: (List<String>) -> Unit = {},
    onScreenHidden: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    var searchQuery by remember { mutableStateOf("") }
    var pendingCloseWindow by remember { mutableStateOf<RemoteWindowInfo?>(null) }
    val listState = rememberLazyListState()

    LaunchedEffect(uiState.isSessionActive) {
        if (uiState.isSessionActive) {
            onRefreshWindows()
        }
    }

    DisposableEffect(Unit) {
        onDispose { onScreenHidden() }
    }

    val normalizedQuery = searchQuery.trim()
    val orderedApps = remember(uiState.registeredApps) {
        AppCatalogValidation.sortAppsForDisplay(uiState.registeredApps)
    }
    val filteredApps = remember(orderedApps, normalizedQuery) {
        if (normalizedQuery.isEmpty()) {
            orderedApps
        } else {
            orderedApps.filter { app ->
                app.name.contains(normalizedQuery, ignoreCase = true) ||
                    app.appId.contains(normalizedQuery, ignoreCase = true) ||
                    app.path.contains(normalizedQuery, ignoreCase = true)
            }
        }
    }

    LaunchedEffect(listState, filteredApps, uiState.isSessionActive) {
        if (!uiState.isSessionActive || filteredApps.isEmpty()) return@LaunchedEffect
        val appIdByNormalizedKey = filteredApps.associateBy { it.appId.trim().lowercase() }
        snapshotFlow {
            val visibleKeys = listState.layoutInfo.visibleItemsInfo.mapNotNull { info ->
                val normalized = (info.key as? String)?.takeIf { it.startsWith("app_") }?.removePrefix("app_")
                normalized?.let { appIdByNormalizedKey[it]?.appId ?: it }
            }
            if (visibleKeys.isNotEmpty()) visibleKeys else filteredApps.take(6).map { it.appId }
        }
            .distinctUntilChanged()
            .collect { visibleIds ->
                if (visibleIds.isNotEmpty()) {
                    onVisibleAppsChanged(visibleIds)
                }
            }
    }

    val filteredWindows = remember(uiState.remoteWindows, normalizedQuery) {
        if (normalizedQuery.isEmpty()) {
            uiState.remoteWindows
        } else {
            uiState.remoteWindows.filter { win ->
                win.title.contains(normalizedQuery, ignoreCase = true) ||
                    win.processName.contains(normalizedQuery, ignoreCase = true) ||
                    (win.appId?.contains(normalizedQuery, ignoreCase = true) == true)
            }
        }
    }

    pendingCloseWindow?.let { target ->
        DestructiveConfirmDialog(
            title = "Close Application?",
            message = "Request security confirmation from ${uiState.selectedDevice?.name ?: "your PC"} and close \"${target.title}\" (HWND ${target.hwnd ?: "n/a"})? Unsaved changes in that app may be lost.",
            confirmLabel = "Confirm & Close",
            onConfirm = {
                onCloseWindow(target)
                pendingCloseWindow = null
            },
            onDismiss = { pendingCloseWindow = null }
        )
    }

    LazyColumn(
        state = listState,
        modifier = modifier
            .fillMaxSize()
            .testTag("applications_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "apps_header") {
            SectionHeader(
                title = "Applications",
                subtitle = if (uiState.isSessionActive && uiState.selectedDevice != null) {
                    "PC-supported apps & running windows on ${uiState.selectedDevice!!.name}"
                } else {
                    "Automatic PC application discovery, launch, output & window control"
                },
                trailing = {
                    IconButton(
                        onClick = onManualRefresh,
                        enabled = uiState.isSessionActive && !uiState.isLoadingWindows && !uiState.isLoadingRegisteredApps,
                        modifier = Modifier.testTag("apps_refresh_button")
                    ) {
                        Icon(
                            Icons.Default.Refresh,
                            contentDescription = "Refresh PC applications and windows",
                            tint = if (uiState.isSessionActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            )
        }

        if (!uiState.isSessionActive) {
            item(key = "apps_guard") {
                FailClosedGuardBanner(
                    reason = stringResource(id = R.string.security_fail_closed_notice),
                    actionLabel = "Devices",
                    onActionClick = onNavigateToDevices
                )
            }
        }

        // Search Bar for Automatic PC Applications & Open Windows
        item(key = "apps_search_bar") {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                enabled = uiState.isSessionActive,
                placeholder = { Text("Search PC applications or windows...") },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Default.Search,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(
                            onClick = { searchQuery = "" },
                            modifier = Modifier.testTag("apps_search_clear")
                        ) {
                            Icon(Icons.Default.Clear, contentDescription = "Clear search")
                        }
                    }
                },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("apps_search_input")
            )
        }

        // Section 1: PC-Supported Applications (`app.list`)
        item(key = "apps_catalog_header") {
            SectionHeader(
                title = "PC Applications",
                subtitle = when {
                    uiState.isLoadingRegisteredApps -> "Fetching supported application list from PC agent..."
                    orderedApps.isNotEmpty() -> {
                        val availCount = orderedApps.count { it.isAvailable }
                        val runningCount = orderedApps.count { it.isRunning }
                        "$availCount/${orderedApps.size} available • $runningCount running"
                    }
                    else -> "Automatically discovered from the connected Windows PC"
                },
                trailing = {
                    if (orderedApps.isNotEmpty()) {
                        StatusPill(
                            label = "${filteredApps.size} Shown",
                            tone = BadgeTone.INFO
                        )
                    }
                }
            )
        }

        if (uiState.isLoadingRegisteredApps) {
            item(key = "apps_catalog_loading") {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth(),
                    color = MaterialTheme.colorScheme.primary
                )
            }
        } else if (!uiState.registeredAppsStatusNote.isNullOrBlank() && filteredApps.isNotEmpty()) {
            item(key = "apps_catalog_status_banner") {
                TechCard(
                    borderColor = MaterialTheme.colorScheme.outline,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    modifier = Modifier.testTag("registered_apps_retry_banner")
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.Info,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = uiState.registeredAppsStatusNote,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedButton(
                            onClick = onManualRefresh,
                            enabled = uiState.isSessionActive,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("registered_apps_retry_button")
                        ) {
                            Text("Retry", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }

        if (filteredApps.isEmpty()) {
            item(key = "apps_catalog_empty") {
                TechCard(modifier = Modifier.testTag("registered_apps_empty_state")) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier.size(40.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = if (!uiState.registeredAppsStatusNote.isNullOrBlank()) Icons.Default.Info else NexusIcons.Apps,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = when {
                                    !uiState.isSessionActive -> "Not connected to a PC"
                                    uiState.isLoadingRegisteredApps -> "Loading PC applications..."
                                    normalizedQuery.isNotEmpty() && uiState.registeredApps.isNotEmpty() ->
                                        "No matching applications"
                                    else -> "No supported PC applications reported"
                                },
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = when {
                                    normalizedQuery.isNotEmpty() && uiState.registeredApps.isNotEmpty() ->
                                        "No applications match \"$normalizedQuery\". Clear search to view all ${uiState.registeredApps.size} applications."
                                    !uiState.registeredAppsStatusNote.isNullOrBlank() ->
                                        uiState.registeredAppsStatusNote
                                    uiState.isSessionActive ->
                                        "Tap Refresh to fetch the complete supported application list from the Windows PC agent."
                                    else ->
                                        "Connect to a paired PC from Devices to discover supported applications automatically."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.testTag("registered_apps_status_note")
                            )
                        }
                    }
                    if (uiState.isSessionActive && !uiState.isLoadingRegisteredApps && normalizedQuery.isEmpty()) {
                        Spacer(modifier = Modifier.height(12.dp))
                        OutlinedButton(
                            onClick = onRefreshWindows,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .testTag("apps_catalog_retry_button")
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Refresh Applications")
                        }
                    }
                }
            }
        } else {
            items(filteredApps, key = { "app_${it.appId.trim().lowercase()}" }) { app ->
                val isRunning = app.isRunning
                val matchingWindows = remember(app, uiState.remoteWindows) {
                    if (isRunning) matchAllWindowsForApp(app, uiState.remoteWindows) else emptyList()
                }
                var selectedWindowHwnd by remember(app.appId) { mutableStateOf<Long?>(null) }
                val matchedWindow = remember(matchingWindows, selectedWindowHwnd) {
                    selectedWindowHwnd?.let { sel -> matchingWindows.firstOrNull { it.hwnd == sel } }
                        ?: matchingWindows.firstOrNull { it.isActive }
                        ?: matchingWindows.firstOrNull()
                }
                val effectiveHwnd = AppCatalogValidation.resolveEffectiveOutputHwnd(app, matchedWindow)
                val canClose = effectiveHwnd != null
                val isClosing = effectiveHwnd != null && effectiveHwnd in uiState.closingWindowHwnds
                val decodedIcon by produceState<ImageBitmap?>(initialValue = null, key1 = app.iconBase64) {
                    val b64 = app.iconBase64
                    value = if (b64.isNullOrBlank()) {
                        null
                    } else {
                        withContext(Dispatchers.Default) {
                            decodeAppIconBitmap(b64)
                        }
                    }
                }

                TechCard(
                    borderColor = when {
                        isRunning -> MaterialTheme.colorScheme.primary.copy(alpha = 0.50f)
                        !app.isAvailable -> MaterialTheme.colorScheme.outline.copy(alpha = 0.65f)
                        else -> MaterialTheme.colorScheme.outline
                    },
                    modifier = Modifier.testTag("registered_app_row_${app.appId}")
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (isRunning) {
                                MaterialTheme.colorScheme.primaryContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            },
                            modifier = Modifier.size(44.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                val iconBitmap = decodedIcon
                                if (iconBitmap != null) {
                                    Image(
                                        bitmap = iconBitmap,
                                        contentDescription = "${app.name} icon",
                                        contentScale = ContentScale.Crop,
                                        modifier = Modifier
                                            .size(32.dp)
                                            .clip(RoundedCornerShape(8.dp))
                                    )
                                } else {
                                    Icon(
                                        imageVector = resolveAppIconVector(app),
                                        contentDescription = "${app.name} icon",
                                        tint = if (isRunning) {
                                            MaterialTheme.colorScheme.onPrimaryContainer
                                        } else {
                                            MaterialTheme.colorScheme.onSurfaceVariant
                                        },
                                        modifier = Modifier.size(22.dp)
                                    )
                                }
                            }
                        }

                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = app.name,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = buildString {
                                    append(app.appId)
                                    if (app.path.isNotBlank()) append(" • ${app.path}")
                                },
                                fontFamily = MonoFontFamily,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    // Status badges: Availability, Running status, and PC-reported Output Mode
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        StatusPill(
                            label = if (app.isAvailable) "Available" else "Unavailable",
                            tone = if (app.isAvailable) BadgeTone.SUCCESS else BadgeTone.WARNING
                        )
                        StatusPill(
                            label = if (isRunning) "Running" else "Stopped",
                            tone = if (isRunning) BadgeTone.INFO else BadgeTone.NEUTRAL
                        )
                        if (matchingWindows.size > 1) {
                            StatusPill(
                                label = "${matchingWindows.size} Windows",
                                tone = BadgeTone.INFO,
                                showDot = false
                            )
                        }
                        if (app.outputType != AppOutputMode.UNKNOWN) {
                            StatusPill(
                                label = if (app.outputType == AppOutputMode.TEXT) "TEXT" else "WINDOW",
                                tone = BadgeTone.NEUTRAL,
                                showDot = false
                            )
                        }
                    }

                    // Multi-window selector when a running app/browser has multiple open windows
                    if (matchingWindows.size > 1) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState())
                                .testTag("app_window_selector_${app.appId}"),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            matchingWindows.forEach { win ->
                                val isSelected = matchedWindow?.hwnd == win.hwnd
                                OutlinedButton(
                                    onClick = { selectedWindowHwnd = win.hwnd },
                                    border = BorderStroke(
                                        1.dp,
                                        if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline
                                    ),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                    modifier = Modifier
                                        .heightIn(min = 36.dp)
                                        .testTag("app_window_choice_${win.hwnd ?: win.id}")
                                ) {
                                    Text(
                                        text = win.title.take(24),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    // Actions: Reuse/Open (when running with HWND) or Launch, View Output, Close
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = {
                                if (isRunning && matchedWindow != null && (matchedWindow.hwnd ?: 0L) > 0L) {
                                    onOpenAppOutput(app, matchedWindow)
                                } else {
                                    onLaunchApp(app.appId)
                                }
                            },
                            enabled = uiState.isSessionActive && app.isAvailable,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("registered_app_launch_${app.appId}")
                        ) {
                            Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(if (isRunning) "Open" else "Launch")
                        }

                        val hasValidOutputSource = AppCatalogValidation.hasValidOutputSource(app, matchedWindow)
                        val canOpenOutput = uiState.isSessionActive && hasValidOutputSource
                        OutlinedButton(
                            onClick = { onOpenAppOutput(app, matchedWindow) },
                            enabled = canOpenOutput,
                            border = BorderStroke(
                                1.dp,
                                if (canOpenOutput) {
                                    MaterialTheme.colorScheme.outline
                                } else {
                                    MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
                                }
                            ),
                            colors = ButtonDefaults.outlinedButtonColors(
                                disabledContentColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f)
                            ),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("registered_app_output_${app.appId}")
                        ) {
                            Icon(
                                imageVector = if (app.outputType == AppOutputMode.TEXT) NexusIcons.Terminal else NexusIcons.Visibility,
                                contentDescription = if (canOpenOutput) {
                                    "View application output"
                                } else {
                                    "Output unavailable for ${app.name}"
                                },
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(4.dp))
                            Text("Output")
                        }

                        if (isRunning && canClose) {
                            val closeTarget = matchedWindow ?: RemoteWindowInfo(
                                id = effectiveHwnd.toString(),
                                hwnd = effectiveHwnd,
                                title = app.name,
                                appId = app.appId,
                                pid = app.pid
                            )
                            OutlinedButton(
                                onClick = { pendingCloseWindow = closeTarget },
                                enabled = uiState.isSessionActive && !isClosing,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.55f)),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("registered_app_close_${app.appId}")
                            ) {
                                Icon(
                                    Icons.Default.Close,
                                    contentDescription = "Close application",
                                    tint = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(Modifier.width(4.dp))
                                Text(
                                    text = if (isClosing) "Closing..." else "Close",
                                    color = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                    }
                }
            }
        }

        // Section 2: Open Windows (`app.list_windows`)
        item(key = "apps_windows_header") {
            SectionHeader(
                title = "Open Windows",
                subtitle = if (uiState.remoteWindows.isNotEmpty()) {
                    "${filteredWindows.size} of ${uiState.remoteWindows.size} active window(s) on PC"
                } else {
                    "Fetched directly from PC agent (app.list_windows)"
                }
            )
        }

        if (uiState.isLoadingWindows) {
            item(key = "apps_loading") {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth(),
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }

        if (filteredWindows.isEmpty()) {
            item(key = "apps_empty") {
                TechCard(modifier = Modifier.testTag("apps_empty_state")) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier.size(40.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = if (uiState.windowsStatusNote != null) Icons.Default.Info else NexusIcons.Apps,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = when {
                                    !uiState.isSessionActive -> "Not connected to a PC"
                                    uiState.isLoadingWindows -> "Loading open windows..."
                                    normalizedQuery.isNotEmpty() && uiState.remoteWindows.isNotEmpty() ->
                                        "No matching windows"
                                    else -> "No open windows available"
                                },
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = when {
                                    normalizedQuery.isNotEmpty() && uiState.remoteWindows.isNotEmpty() ->
                                        "No open windows match \"$normalizedQuery\"."
                                    uiState.windowsStatusNote != null -> uiState.windowsStatusNote
                                    uiState.isSessionActive ->
                                        "Tap Refresh to query currently open desktop windows from the PC agent."
                                    else ->
                                        "Connect to a paired PC from Devices to view and control open applications."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    if (uiState.isSessionActive && !uiState.isLoadingWindows && normalizedQuery.isEmpty()) {
                        Spacer(modifier = Modifier.height(12.dp))
                        OutlinedButton(
                            onClick = onRefreshWindows,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Query Open Windows")
                        }
                    }
                }
            }
        } else {
            items(filteredWindows, key = { "win_${it.id}" }) { window ->
                val hasIdentifier = window.hwnd != null || window.processName.isNotBlank() || window.title.isNotBlank() || !window.appId.isNullOrBlank()
                val hasValidHwnd = window.hwnd != null && window.hwnd > 0L
                val isClosing = window.hwnd != null && window.hwnd in uiState.closingWindowHwnds
                TechCard(
                    borderColor = if (window.isActive) MaterialTheme.colorScheme.primary.copy(alpha = 0.55f) else MaterialTheme.colorScheme.outline,
                    modifier = Modifier.testTag("app_window_card_${window.id}")
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = if (window.isActive) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier.size(40.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = NexusIcons.WebAsset,
                                    contentDescription = null,
                                    tint = if (window.isActive) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = window.title,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            val subtitle = buildString {
                                if (window.processName.isNotBlank()) append(window.processName)
                                window.pid?.let {
                                    if (isNotEmpty()) append(" • ")
                                    append("PID $it")
                                }
                                window.hwnd?.let {
                                    if (isNotEmpty()) append(" • ")
                                    append("HWND $it")
                                }
                            }
                            if (subtitle.isNotBlank()) {
                                Text(
                                    text = subtitle,
                                    fontFamily = MonoFontFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        if (window.isActive) {
                            StatusPill(label = "Active", tone = BadgeTone.SUCCESS)
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = { onOpenWindowOutput(window) },
                            enabled = uiState.isSessionActive && hasIdentifier,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("app_snapshot_${window.id}")
                        ) {
                            Icon(NexusIcons.Image, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Snapshot")
                        }
                        OutlinedButton(
                            onClick = { onFocusWindow(window) },
                            enabled = uiState.isSessionActive && hasIdentifier,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("app_focus_${window.id}")
                        ) {
                            Icon(NexusIcons.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Focus")
                        }
                        OutlinedButton(
                            onClick = { pendingCloseWindow = window },
                            enabled = uiState.isSessionActive && hasValidHwnd && !isClosing,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.55f)),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("app_close_${window.id}")
                        ) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = "Close window",
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(4.dp))
                            Text(
                                text = if (isClosing) "Closing..." else "Close",
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                }
            }
        }
    }
}

internal fun matchAllWindowsForApp(
    app: RemoteRegisteredApp,
    windows: List<RemoteWindowInfo>
): List<RemoteWindowInfo> {
    val validAppHwnd = AppCatalogValidation.sanitizeValidHwnd(app.hwnd)
    if (windows.isEmpty() || (!app.isRunning && validAppHwnd == null)) return emptyList()
    val exeBase = app.path.trim()
        .substringAfterLast('\\')
        .substringAfterLast('/')
        .substringBeforeLast('.')
    return windows.filter { w ->
        val validWinHwnd = AppCatalogValidation.sanitizeValidHwnd(w.hwnd) ?: return@filter false
        (validAppHwnd != null && validWinHwnd == validAppHwnd) ||
            (!w.appId.isNullOrBlank() && w.appId.equals(app.appId, ignoreCase = true)) ||
            (app.isRunning && app.pid != null && app.pid > 0 && w.pid != null && w.pid == app.pid) ||
            (app.isRunning && w.appId.isNullOrBlank() && w.processName.isNotBlank() && (
                w.processName.substringBeforeLast('.').equals(app.appId, ignoreCase = true) ||
                    (exeBase.isNotEmpty() && w.processName.substringBeforeLast('.').equals(exeBase, ignoreCase = true))
                ))
    }
}

internal fun matchWindowForApp(
    app: RemoteRegisteredApp,
    windows: List<RemoteWindowInfo>
): RemoteWindowInfo? = matchAllWindowsForApp(app, windows).let { list ->
    list.firstOrNull { it.isActive } ?: list.firstOrNull()
}

private fun decodeAppIconBitmap(iconBase64: String?): ImageBitmap? {
    val clean = iconBase64?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    return runCatching {
        val raw = Base64.decode(clean.substringAfter("base64,", clean))
        BitmapFactory.decodeByteArray(raw, 0, raw.size)?.asImageBitmap()
    }.getOrNull()
}

private fun resolveAppIconVector(app: RemoteRegisteredApp): ImageVector {
    val hint = "${app.appId} ${app.name} ${app.path}".lowercase()
    return when {
        app.outputType == AppOutputMode.TEXT || "terminal" in hint || "powershell" in hint || "cmd" in hint || "shell" in hint || "python" in hint ->
            NexusIcons.Terminal
        "code" in hint || "studio" in hint || "idea" in hint || "git" in hint || "dev" in hint ->
            NexusIcons.Code
        "chrome" in hint || "edge" in hint || "firefox" in hint || "browser" in hint ->
            NexusIcons.Language
        "explorer" in hint || "files" in hint || "folder" in hint ->
            NexusIcons.Folder
        "note" in hint || "word" in hint || "doc" in hint || "pdf" in hint ->
            NexusIcons.Description
        else -> NexusIcons.WebAsset
    }
}
