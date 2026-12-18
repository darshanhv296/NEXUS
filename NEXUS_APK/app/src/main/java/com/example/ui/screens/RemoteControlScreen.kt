package com.example.ui.screens

import android.graphics.BitmapFactory
import android.view.Surface
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import com.example.ui.theme.NexusIcons
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import com.example.R
import com.example.control.DecodedDesktopFrame
import com.example.control.DesktopCoordinateMapper
import com.example.control.FramePipelineMetrics
import com.example.control.LiveVideoStreamState
import com.example.control.TouchpadGestureEngine
import com.example.control.TouchpadGestureListener
import com.example.data.prefs.ScreenOffBehavior
import com.example.data.prefs.ScreenshotQuality
import com.example.protocol.MonitorInfo
import com.example.ui.components.BadgeTone
import com.example.ui.components.DestructiveConfirmDialog
import com.example.ui.components.FailClosedGuardBanner
import com.example.ui.components.H264VideoSurface
import com.example.ui.components.StatusPill
import com.example.ui.theme.MonoFontFamily
import com.example.ui.theme.nexusAccentColor
import com.example.ui.theme.nexusSuccessColor
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.roundToInt

private enum class ActiveDesktopOverlay {
    NONE,
    TOUCHPAD,
    KEYBOARD
}

@Composable
fun RemoteControlScreen(
    uiState: Remote296UiState,
    onDesktopVisible: () -> Unit,
    onDesktopHidden: () -> Unit,
    onMouseMove: (Float, Float) -> Unit,
    onAbsoluteMove: (Int, Int, String) -> Unit,
    onMouseClick: (String, Boolean) -> Unit,
    onClickAt: (String, Boolean, Int?, Int?) -> Unit,
    onMouseScroll: (Float, Float) -> Unit,
    onMouseButtonDown: (String, Boolean) -> Unit,
    onMouseButtonDownAt: (String, Boolean, Int?, Int?) -> Unit,
    onToggleModifier: (String) -> Unit,
    onReleaseAllInputs: () -> Unit,
    onKeyPress: (String) -> Unit,
    onTextInput: (String) -> Unit,
    onShortcut: (String) -> Unit,
    onSelectMonitor: (String) -> Unit,
    onSystemPowerAction: (String) -> Unit,
    onRequestScreenRefresh: (Boolean) -> Unit,
    onLaunchLandscapeDesktop: () -> Unit,
    onDisconnectComputer: () -> Unit,
    onOpenApplications: () -> Unit,
    onOpenTerminal: () -> Unit,
    onNavigateToDevices: () -> Unit,
    onSetScreenshotQuality: (ScreenshotQuality) -> Unit = {},
    renderedFrameFlow: StateFlow<DecodedDesktopFrame?>? = null,
    frameMetricsFlow: StateFlow<FramePipelineMetrics>? = null,
    videoStateFlow: StateFlow<LiveVideoStreamState>? = null,
    onAttachVideoSurface: ((Surface) -> Unit)? = null,
    onDetachVideoSurface: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    val coroutineScope = rememberCoroutineScope()

    var activeOverlay by remember { mutableStateOf(ActiveDesktopOverlay.NONE) }
    var dragLockActive by remember { mutableStateOf(false) }
    var showFunctionKeys by remember { mutableStateOf(false) }
    var textBuffer by remember { mutableStateOf("") }
    var sentFeedbackVisible by remember { mutableStateOf(false) }
    var showPowerSheet by remember { mutableStateOf(false) }
    var pendingPowerAction by remember { mutableStateOf<String?>(null) }

    // Zoom & pan state for the desktop screen viewport (strictly separate from PC mouse movement when zoomed)
    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    var zoom by remember(uiState.settings.defaultDesktopZoom) {
        mutableFloatStateOf(uiState.settings.defaultDesktopZoom.coerceIn(1f, 4f))
    }
    var panX by remember { mutableFloatStateOf(0f) }
    var panY by remember { mutableFloatStateOf(0f) }
    var lastTapMs by remember { mutableLongStateOf(0L) }

    val latestSessionActive by rememberUpdatedState(uiState.isSessionActive)
    val latestScreenOffBehavior by rememberUpdatedState(uiState.settings.screenOffBehavior)
    val latestOnDesktopVisible by rememberUpdatedState(onDesktopVisible)
    val latestOnDesktopHidden by rememberUpdatedState(onDesktopHidden)
    val latestOnReleaseAllInputs by rememberUpdatedState(onReleaseAllInputs)

    var viewerReportedVisible by remember { mutableStateOf(false) }

    fun notifyDesktopVisible() {
        if (!viewerReportedVisible) {
            viewerReportedVisible = true
            latestOnDesktopVisible()
        }
    }

    fun notifyDesktopHidden() {
        if (viewerReportedVisible) {
            viewerReportedVisible = false
            latestOnDesktopHidden()
        }
    }

    // Manage desktop frame updates lifecycle cleanly
    LaunchedEffect(uiState.isSessionActive) {
        if (uiState.isSessionActive) {
            notifyDesktopVisible()
        } else {
            dragLockActive = false
            activeOverlay = ActiveDesktopOverlay.NONE
            latestOnReleaseAllInputs()
            notifyDesktopHidden()
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            dragLockActive = false
            latestOnReleaseAllInputs()
            notifyDesktopHidden()
        }
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                dragLockActive = false
                latestOnReleaseAllInputs()
                if (latestScreenOffBehavior != ScreenOffBehavior.KEEP_CONNECTED) {
                    notifyDesktopHidden()
                }
            } else if (event == Lifecycle.Event.ON_START && latestSessionActive) {
                notifyDesktopVisible()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // Track only boolean frame presence at screen level so 60 FPS bitmap swaps never recompose parent/touchpad
    var hasValidFrame by remember { mutableStateOf(false) }

    val videoState = videoStateFlow?.collectAsStateWithLifecycle()?.value
    val monitor = uiState.activeMonitor ?: videoState?.takeIf { it.widthPx > 0 && it.heightPx > 0 }?.let {
        MonitorInfo(
            monitorId = "0",
            name = "Display",
            widthPx = it.widthPx,
            heightPx = it.heightPx,
            originX = 0,
            originY = 0,
            isPrimary = true
        )
    }
    val latestMonitor by rememberUpdatedState(monitor)
    val latestViewport by rememberUpdatedState(viewportSize)
    val latestZoom by rememberUpdatedState(zoom)
    val latestPanX by rememberUpdatedState(panX)
    val latestPanY by rememberUpdatedState(panY)
    val latestHasFrame by rememberUpdatedState(hasValidFrame)

    fun mapPoint(x: Float, y: Float) = latestMonitor?.let { mon ->
        DesktopCoordinateMapper.mapTouchToPc(
            x, y,
            latestViewport.width.toFloat(), latestViewport.height.toFloat(),
            mon, latestZoom, latestPanX, latestPanY
        )
    }

    fun resetZoomAndPan() {
        zoom = 1f
        panX = 0f
        panY = 0f
    }

    // Gesture engine for direct screen preview interaction when not zoomed in
    val previewGestureEngine = remember {
        TouchpadGestureEngine(
            listener = object : TouchpadGestureListener {
                override fun onMove(dx: Float, dy: Float, pointerX: Float, pointerY: Float) {
                    if (!latestSessionActive) return
                    if (latestZoom > 1.05f) {
                        val clamped = DesktopCoordinateMapper.clampPan(
                            latestPanX + dx, latestPanY + dy,
                            latestViewport.width.toFloat(), latestViewport.height.toFloat(), latestZoom
                        )
                        panX = clamped.first
                        panY = clamped.second
                    } else {
                        val mon = latestMonitor ?: return
                        val pt = mapPoint(pointerX, pointerY) ?: return
                        onAbsoluteMove(pt.x, pt.y, mon.monitorId)
                    }
                }

                override fun onLeftClick(x: Float, y: Float) {
                    if (!latestSessionActive || !latestHasFrame) return
                    val pt = mapPoint(x, y)
                    onClickAt("left", false, pt?.x, pt?.y)
                }

                override fun onDoubleClick(x: Float, y: Float) {
                    if (!latestSessionActive || !latestHasFrame) return
                    // Double-tap resets zoom if zoomed in, otherwise sends PC double-click at mapped point
                    if (latestZoom > 1.05f) {
                        resetZoomAndPan()
                    } else {
                        val pt = mapPoint(x, y)
                        onClickAt("left", true, pt?.x, pt?.y)
                    }
                }

                override fun onRightClick(x: Float, y: Float) {
                    if (!latestSessionActive || !latestHasFrame) return
                    val pt = mapPoint(x, y)
                    onClickAt("right", false, pt?.x, pt?.y)
                }

                override fun onDragStart(x: Float, y: Float) {
                    if (!latestSessionActive || !latestHasFrame) return
                    val pt = mapPoint(x, y)
                    onMouseButtonDownAt("left", true, pt?.x, pt?.y)
                }

                override fun onDragMove(dx: Float, dy: Float, x: Float, y: Float) {
                    if (!latestSessionActive) return
                    val mon = latestMonitor ?: return
                    val pt = mapPoint(x, y) ?: return
                    onAbsoluteMove(pt.x, pt.y, mon.monitorId)
                }

                override fun onDragEnd(x: Float, y: Float) {
                    if (!latestSessionActive) return
                    val pt = mapPoint(x, y)
                    onMouseButtonDownAt("left", false, pt?.x, pt?.y)
                }

                override fun onScroll(dx: Float, dy: Float) {
                    if (!latestSessionActive) return
                    // 2-finger parallel drag ALWAYS scrolls the remote PC (both unzoomed and zoomed).
                    onMouseScroll(dx, dy)
                }
            }
        )
    }

    LaunchedEffect(uiState.settings.tapToClick) {
        previewGestureEngine.tapToClickEnabled = uiState.settings.tapToClick
    }

    DisposableEffect(Unit) {
        onDispose { previewGestureEngine.cancelAndRelease() }
    }

    // Power action picker dialog
    if (showPowerSheet) {
        AlertDialog(
            onDismissRequest = { showPowerSheet = false },
            containerColor = MaterialTheme.colorScheme.surface,
            title = { Text("PC Power Controls", style = MaterialTheme.typography.titleMedium) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Choose a power action for ${uiState.selectedDevice?.name ?: "your PC"}. Confirmation is required before sending.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedButton(
                        onClick = {
                            showPowerSheet = false
                            pendingPowerAction = "lock_screen"
                        },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                    ) {
                        Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Lock Screen")
                    }
                    OutlinedButton(
                        onClick = {
                            showPowerSheet = false
                            pendingPowerAction = "restart"
                        },
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f)),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                    ) {
                        Icon(NexusIcons.RestartAlt, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Restart PC", color = MaterialTheme.colorScheme.error)
                    }
                    OutlinedButton(
                        onClick = {
                            showPowerSheet = false
                            pendingPowerAction = "shutdown"
                        },
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f)),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                    ) {
                        Icon(NexusIcons.PowerSettingsNew, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Shut Down PC", color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showPowerSheet = false }) { Text("Close") }
            }
        )
    }

    pendingPowerAction?.let { op ->
        val friendlyName = when (op) {
            "lock_screen" -> "Lock Screen"
            "restart" -> "Restart"
            "shutdown" -> "Shut Down"
            else -> op
        }
        DestructiveConfirmDialog(
            title = "Confirm $friendlyName",
            message = "Send a $friendlyName request to ${uiState.selectedDevice?.name ?: "your computer"}?",
            confirmLabel = friendlyName,
            onConfirm = {
                onSystemPowerAction(op)
                pendingPowerAction = null
            },
            onDismiss = { pendingPowerAction = null }
        )
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .testTag("remote_desktop_screen")
    ) {
        // 1. Compact Top Session Header Bar
        Surface(
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.7f)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = uiState.selectedDevice?.name ?: "Live Desktop",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        StatusPill(
                            label = if (uiState.isSessionActive) "Connected" else "Offline",
                            tone = if (uiState.isSessionActive) BadgeTone.SUCCESS else BadgeTone.NEUTRAL
                        )
                    }
                    IsolatedDesktopFrameMetaText(
                        monitor = monitor,
                        isSessionActive = uiState.isSessionActive,
                        fallbackFrameCount = uiState.screenState.frameCount,
                        frameMetricsFlow = frameMetricsFlow,
                        videoStateFlow = videoStateFlow
                    )
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    IconButton(
                        onClick = { onRequestScreenRefresh(false) },
                        enabled = uiState.isSessionActive,
                        modifier = Modifier.testTag("refresh_screen_button")
                    ) {
                        Icon(
                            Icons.Default.Refresh,
                            contentDescription = stringResource(id = R.string.cd_refresh_screen),
                            tint = if (uiState.isSessionActive) nexusAccentColor() else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(
                        onClick = onLaunchLandscapeDesktop,
                        enabled = uiState.isSessionActive,
                        modifier = Modifier.testTag("launch_landscape_desktop_button")
                    ) {
                        Icon(
                            NexusIcons.Fullscreen,
                            contentDescription = "Full-screen Live Desktop",
                            tint = if (uiState.isSessionActive) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (uiState.isSessionActive) {
                        IconButton(
                            onClick = {
                                dragLockActive = false
                                onReleaseAllInputs()
                                onDisconnectComputer()
                            },
                            modifier = Modifier.testTag("desktop_disconnect_pc_button")
                        ) {
                            Icon(
                                NexusIcons.PowerSettingsNew,
                                contentDescription = "Disconnect PC",
                                tint = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                }
            }
        }

        // Optional multi-monitor strip
        if (uiState.isSessionActive && uiState.monitors.size > 1) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 12.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                uiState.monitors.forEach { mon ->
                    FilterChip(
                        selected = mon.monitorId == monitor?.monitorId,
                        onClick = { onSelectMonitor(mon.monitorId) },
                        label = { Text("${mon.name} (${mon.widthPx}×${mon.heightPx})") }
                    )
                }
            }
        }

        if (!uiState.isSessionActive) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp)
            ) {
                FailClosedGuardBanner(
                    reason = stringResource(id = R.string.security_fail_closed_notice),
                    actionLabel = "Devices",
                    onActionClick = onNavigateToDevices
                )
            }
        }

        // 2. Display-Dominant Remote Screen Preview Viewport
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .background(Color(0xFF07080A))
                .onSizeChanged { viewportSize = it }
                .testTag("desktop_preview_viewport")
                .pointerInput(uiState.isSessionActive) {
                    if (!uiState.isSessionActive) return@pointerInput
                    var longPressJob: Job? = null
                    var singleTapFlushJob: Job? = null
                    awaitEachGesture {
                        val firstDown = awaitFirstDown(requireUnconsumed = false)
                        singleTapFlushJob?.cancel()
                        previewGestureEngine.onPrimaryDown(
                            firstDown.position.x,
                            firstDown.position.y,
                            System.currentTimeMillis()
                        )
                        longPressJob?.cancel()
                        longPressJob = coroutineScope.launch {
                            delay(450L)
                            previewGestureEngine.onLongPressTimerFired(System.currentTimeMillis())
                        }

                        var lastPointerPos = firstDown.position
                        var wasTwoFinger = false
                        var prevPinchDist = 0f
                        var prevCentroidX = 0f
                        var prevCentroidY = 0f
                        var isPinchZooming = false
                        var isTwoFingerScrolling = false

                        try {
                            while (true) {
                                val event = awaitPointerEvent()
                                val pressed = event.changes.filter { it.pressed }
                                if (pressed.isEmpty()) {
                                    longPressJob?.cancel()
                                    if (!isPinchZooming) {
                                        val releasePos = event.changes.firstOrNull()?.position ?: lastPointerPos
                                        previewGestureEngine.onAllPointersUp(
                                            releasePos.x,
                                            releasePos.y,
                                            System.currentTimeMillis()
                                        )
                                        if (previewGestureEngine.hasPendingSingleTap()) {
                                            singleTapFlushJob?.cancel()
                                            singleTapFlushJob = coroutineScope.launch {
                                                delay(235L)
                                                previewGestureEngine.onDoubleTapWindowExpired(System.currentTimeMillis())
                                            }
                                        }
                                    } else {
                                        previewGestureEngine.cancelAndRelease()
                                    }
                                    break
                                } else if (pressed.size >= 2) {
                                    longPressJob?.cancel()
                                    val p0 = pressed[0].position
                                    val p1 = pressed[1].position
                                    val cx = (p0.x + p1.x) / 2f
                                    val cy = (p0.y + p1.y) / 2f
                                    val dist = hypot((p1.x - p0.x).toDouble(), (p1.y - p0.y).toDouble()).toFloat()

                                    if (!wasTwoFinger) {
                                        wasTwoFinger = true
                                        prevPinchDist = dist
                                        prevCentroidX = cx
                                        prevCentroidY = cy
                                        isPinchZooming = false
                                        isTwoFingerScrolling = false
                                        previewGestureEngine.onSecondaryDown(cx, cy, System.currentTimeMillis())
                                    } else {
                                        val scaleRatio = if (prevPinchDist > 12f) dist / prevPinchDist else 1f
                                        val distDelta = abs(dist - prevPinchDist)
                                        val centroidDelta = hypot(
                                            (cx - prevCentroidX).toDouble(),
                                            (cy - prevCentroidY).toDouble()
                                        ).toFloat()
                                        val pinchDominates = distDelta > 8f &&
                                            abs(scaleRatio - 1f) > 0.045f &&
                                            distDelta > centroidDelta * 1.15f
                                        if (isPinchZooming || (!isTwoFingerScrolling && pinchDominates)) {
                                            isPinchZooming = true
                                            zoom = (zoom * scaleRatio).coerceIn(1f, 4f)
                                            val clamped = DesktopCoordinateMapper.clampPan(
                                                panX, panY,
                                                viewportSize.width.toFloat(), viewportSize.height.toFloat(),
                                                zoom
                                            )
                                            panX = clamped.first
                                            panY = clamped.second
                                        } else {
                                            if (centroidDelta > 6f) isTwoFingerScrolling = true
                                            previewGestureEngine.onTwoFingerMove(cx, cy)
                                        }
                                        prevPinchDist = dist
                                        prevCentroidX = cx
                                        prevCentroidY = cy
                                    }
                                    pressed.forEach { it.consume() }
                                } else {
                                    val p = pressed[0]
                                    lastPointerPos = p.position
                                    if (!wasTwoFinger) {
                                        previewGestureEngine.onPrimaryMove(
                                            p.position.x,
                                            p.position.y,
                                            System.currentTimeMillis()
                                        )
                                    }
                                    p.consume()
                                }
                            }
                        } catch (e: Exception) {
                            longPressJob?.cancel()
                            previewGestureEngine.cancelAndRelease()
                            throw e
                        }
                    }
                },
            contentAlignment = Alignment.Center
        ) {
            IsolatedDesktopFrameCanvas(
                isSessionActive = uiState.isSessionActive,
                fallbackImageBytes = uiState.screenState.imageBytes,
                fallbackFrameId = uiState.screenState.frameId,
                renderedFrameFlow = renderedFrameFlow,
                videoStateFlow = videoStateFlow,
                onAttachVideoSurface = onAttachVideoSurface,
                onDetachVideoSurface = onDetachVideoSurface,
                zoomProvider = { zoom },
                panXProvider = { panX },
                panYProvider = { panY },
                onHasFrameChanged = { hasValidFrame = it },
                onRequestScreenRefresh = { onRequestScreenRefresh(false) },
                monitor = monitor
            )

            if (uiState.screenState.isLoading) {
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.90f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                    modifier = Modifier
                        .align(Alignment.TopStart)
                        .padding(10.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(12.dp),
                            strokeWidth = 1.8.dp,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = "Updating frame",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }

            // Floating Zoom Controls Pill (top-right inside screen viewport)
            if (uiState.isSessionActive) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.90f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(10.dp)
                        .testTag("desktop_zoom_controls")
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(horizontal = 4.dp)
                    ) {
                        IconButton(
                            onClick = {
                                zoom = (zoom - 0.5f).coerceAtLeast(1f)
                                val c = DesktopCoordinateMapper.clampPan(
                                    panX, panY, viewportSize.width.toFloat(), viewportSize.height.toFloat(), zoom
                                )
                                panX = c.first
                                panY = c.second
                            },
                            modifier = Modifier.size(40.dp).testTag("desktop_preview_zoom_out")
                        ) {
                            Icon(NexusIcons.ZoomOut, contentDescription = "Zoom out", modifier = Modifier.size(18.dp))
                        }
                        Text(
                            text = String.format("%.1fx", zoom),
                            fontFamily = MonoFontFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (zoom > 1.05f) nexusAccentColor() else MaterialTheme.colorScheme.onSurface
                        )
                        IconButton(
                            onClick = {
                                zoom = (zoom + 0.5f).coerceAtMost(4f)
                            },
                            modifier = Modifier.size(40.dp).testTag("desktop_preview_zoom_in")
                        ) {
                            Icon(NexusIcons.ZoomIn, contentDescription = "Zoom in", modifier = Modifier.size(18.dp))
                        }
                        if (zoom > 1.05f) {
                            IconButton(
                                onClick = { resetZoomAndPan() },
                                modifier = Modifier.size(40.dp).testTag("desktop_preview_zoom_reset")
                            ) {
                                Icon(NexusIcons.FitScreen, contentDescription = "Reset zoom", tint = nexusAccentColor(), modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
            }

            // Subtle zoom-pan indicator when zoomed in
            if (zoom > 1.05f && uiState.isSessionActive) {
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.92f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)),
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(bottom = 10.dp)
                ) {
                    Text(
                        text = "1-finger pans • 2-finger scrolls PC • Double-tap resets",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp)
                    )
                }
            }
        }

        // 3. Dedicated Touchpad Overlay Panel (Phase 6)
        AnimatedVisibility(
            visible = activeOverlay == ActiveDesktopOverlay.TOUCHPAD,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut()
        ) {
            TouchpadOverlayPanel(
                enabled = uiState.isSessionActive,
                tapToClick = uiState.settings.tapToClick,
                dragLockActive = dragLockActive,
                onMouseMove = onMouseMove,
                onLeftClick = { onMouseClick("left", false) },
                onDoubleClick = { onMouseClick("left", true) },
                onRightClick = { onMouseClick("right", false) },
                onDragStart = {
                    dragLockActive = true
                    onMouseButtonDown("left", true)
                },
                onDragEnd = {
                    dragLockActive = false
                    onMouseButtonDown("left", false)
                },
                onToggleDragLock = {
                    dragLockActive = !dragLockActive
                    onMouseButtonDown("left", dragLockActive)
                },
                onScroll = onMouseScroll,
                onClose = {
                    dragLockActive = false
                    onReleaseAllInputs()
                    activeOverlay = ActiveDesktopOverlay.NONE
                }
            )
        }

        // 4. Floating Keyboard Overlay Panel (Phase 7)
        AnimatedVisibility(
            visible = activeOverlay == ActiveDesktopOverlay.KEYBOARD,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut()
        ) {
            FloatingKeyboardOverlay(
                enabled = uiState.isSessionActive,
                textBuffer = textBuffer,
                onTextChange = { textBuffer = it },
                sentFeedbackVisible = sentFeedbackVisible,
                heldModifiers = uiState.heldModifiers,
                showFunctionKeys = showFunctionKeys,
                onToggleFunctionKeys = { showFunctionKeys = !showFunctionKeys },
                onSendText = {
                    val payload = textBuffer
                    if (payload.isNotEmpty()) {
                        textBuffer = ""
                        onTextInput(payload)
                        sentFeedbackVisible = true
                        coroutineScope.launch {
                            delay(1_100L)
                            sentFeedbackVisible = false
                        }
                    }
                },
                onImeSend = {
                    val payload = textBuffer
                    if (payload.isNotEmpty()) {
                        textBuffer = ""
                        onTextInput(payload)
                        sentFeedbackVisible = true
                        coroutineScope.launch {
                            delay(1_100L)
                            sentFeedbackVisible = false
                        }
                    } else {
                        onKeyPress("Enter")
                    }
                },
                onSendEnterButton = {
                    val payload = textBuffer
                    if (payload.isNotEmpty()) {
                        textBuffer = ""
                        onTextInput(payload)
                    }
                    onKeyPress("Enter")
                },
                onToggleModifier = onToggleModifier,
                onReleaseAll = onReleaseAllInputs,
                onKeyPress = onKeyPress,
                onShortcut = onShortcut,
                onClose = {
                    textBuffer = ""
                    showFunctionKeys = false
                    onReleaseAllInputs()
                    activeOverlay = ActiveDesktopOverlay.NONE
                }
            )
        }

        // 5. Floating Action Dock (Mouse/Touchpad, Keyboard, Quality, Apps, Files, Terminal, Power)
        Surface(
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 10.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                DesktopDockToggleChip(
                    label = "Touchpad",
                    icon = NexusIcons.Mouse,
                    selected = activeOverlay == ActiveDesktopOverlay.TOUCHPAD,
                    enabled = uiState.isSessionActive,
                    tag = "desktop_toggle_touchpad_button",
                    onClick = {
                        if (activeOverlay == ActiveDesktopOverlay.TOUCHPAD) {
                            dragLockActive = false
                            onReleaseAllInputs()
                            activeOverlay = ActiveDesktopOverlay.NONE
                        } else {
                            activeOverlay = ActiveDesktopOverlay.TOUCHPAD
                        }
                    }
                )
                DesktopDockToggleChip(
                    label = "Keyboard",
                    icon = NexusIcons.Keyboard,
                    selected = activeOverlay == ActiveDesktopOverlay.KEYBOARD,
                    enabled = uiState.isSessionActive,
                    tag = "desktop_toggle_keyboard_button",
                    onClick = {
                        if (activeOverlay == ActiveDesktopOverlay.KEYBOARD) {
                            showFunctionKeys = false
                            onReleaseAllInputs()
                            activeOverlay = ActiveDesktopOverlay.NONE
                        } else {
                            activeOverlay = ActiveDesktopOverlay.KEYBOARD
                        }
                    }
                )
                DesktopDockActionChip(
                    label = "Quality: ${uiState.settings.screenshotQuality.label}",
                    icon = NexusIcons.DesktopWindows,
                    enabled = uiState.isSessionActive,
                    tag = "desktop_quality_cycle_chip",
                    onClick = {
                        val all = ScreenshotQuality.entries
                        val next = all[(uiState.settings.screenshotQuality.ordinal + 1) % all.size]
                        onSetScreenshotQuality(next)
                    }
                )
                DesktopDockActionChip(
                    label = "Apps",
                    icon = NexusIcons.Apps,
                    enabled = uiState.isSessionActive,
                    tag = "desktop_shortcut_apps",
                    onClick = onOpenApplications
                )
                DesktopDockActionChip(
                    label = "Terminal",
                    icon = NexusIcons.Terminal,
                    enabled = uiState.isSessionActive,
                    tag = "desktop_shortcut_terminal",
                    onClick = onOpenTerminal
                )
                DesktopDockActionChip(
                    label = "Power",
                    icon = NexusIcons.PowerSettingsNew,
                    enabled = uiState.isSessionActive,
                    tag = "desktop_shortcut_power",
                    onClick = { showPowerSheet = true }
                )
            }
        }
    }
}

@Composable
private fun DesktopDockToggleChip(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    selected: Boolean,
    enabled: Boolean,
    tag: String,
    onClick: () -> Unit
) {
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(12.dp),
        color = if (selected) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
        border = BorderStroke(
            1.dp,
            if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.65f) else MaterialTheme.colorScheme.outline
        ),
        modifier = Modifier
            .heightIn(min = 48.dp)
            .testTag(tag)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = label,
                tint = when {
                    !enabled -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f)
                    selected -> MaterialTheme.colorScheme.primary
                    else -> MaterialTheme.colorScheme.onSurface
                },
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                color = when {
                    !enabled -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f)
                    selected -> MaterialTheme.colorScheme.primary
                    else -> MaterialTheme.colorScheme.onSurface
                }
            )
        }
    }
}

@Composable
private fun DesktopDockActionChip(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    enabled: Boolean,
    tag: String,
    onClick: () -> Unit
) {
    Surface(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        modifier = Modifier
            .heightIn(min = 48.dp)
            .testTag(tag)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = label,
                tint = if (enabled) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f),
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                color = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f)
            )
        }
    }
}

@Composable
private fun TouchpadOverlayPanel(
    enabled: Boolean,
    tapToClick: Boolean,
    dragLockActive: Boolean,
    onMouseMove: (Float, Float) -> Unit,
    onLeftClick: () -> Unit,
    onDoubleClick: () -> Unit,
    onRightClick: () -> Unit,
    onDragStart: () -> Unit,
    onDragEnd: () -> Unit,
    onToggleDragLock: () -> Unit,
    onScroll: (Float, Float) -> Unit,
    onClose: () -> Unit
) {
    val coroutineScope = rememberCoroutineScope()
    val latestMove by rememberUpdatedState(onMouseMove)
    val latestTap by rememberUpdatedState(onLeftClick)
    val latestDoubleTap by rememberUpdatedState(onDoubleClick)
    val latestRightClick by rememberUpdatedState(onRightClick)
    val latestDragStart by rememberUpdatedState(onDragStart)
    val latestDragEnd by rememberUpdatedState(onDragEnd)
    val latestScroll by rememberUpdatedState(onScroll)

    var longPressIndicator by remember { mutableStateOf(false) }

    val engine = remember {
        TouchpadGestureEngine(
            listener = object : TouchpadGestureListener {
                override fun onMove(dx: Float, dy: Float, pointerX: Float, pointerY: Float) = latestMove(dx, dy)
                override fun onLeftClick(x: Float, y: Float) = latestTap()
                override fun onDoubleClick(x: Float, y: Float) = latestDoubleTap()
                override fun onRightClick(x: Float, y: Float) = latestRightClick()
                override fun onDragStart(x: Float, y: Float) = latestDragStart()
                override fun onDragMove(dx: Float, dy: Float, x: Float, y: Float) = latestMove(dx, dy)
                override fun onDragEnd(x: Float, y: Float) = latestDragEnd()
                override fun onScroll(dx: Float, dy: Float) = latestScroll(dx, dy)
            }
        )
    }

    LaunchedEffect(tapToClick) { engine.tapToClickEnabled = tapToClick }
    DisposableEffect(enabled) {
        onDispose {
            longPressIndicator = false
            engine.cancelAndRelease()
        }
    }

    Surface(
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("desktop_touchpad_overlay")
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Touchpad • 1-finger move, tap click, 2-finger scroll",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                IconButton(
                    onClick = onClose,
                    modifier = Modifier.size(36.dp).testTag("desktop_close_touchpad_button")
                ) {
                    Icon(Icons.Default.Close, contentDescription = "Close touchpad", modifier = Modifier.size(18.dp))
                }
            }

            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(172.dp),
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                border = BorderStroke(
                    1.5.dp,
                    when {
                        dragLockActive || longPressIndicator -> MaterialTheme.colorScheme.primary
                        enabled -> MaterialTheme.colorScheme.outline
                        else -> MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)
                    }
                )
            ) {
                Row(modifier = Modifier.fillMaxSize()) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .testTag("remote_trackpad_surface")
                            .pointerInput(enabled) {
                                if (!enabled) return@pointerInput
                                var longPressJob: Job? = null
                                var singleTapFlushJob: Job? = null
                                awaitEachGesture {
                                    val firstDown = awaitFirstDown(requireUnconsumed = false)
                                    singleTapFlushJob?.cancel()
                                    engine.onPrimaryDown(firstDown.position.x, firstDown.position.y, System.currentTimeMillis())

                                    longPressJob?.cancel()
                                    longPressJob = coroutineScope.launch {
                                        delay(450L)
                                        if (engine.onLongPressTimerFired(System.currentTimeMillis())) {
                                            longPressIndicator = true
                                        }
                                    }

                                    var lastPointerPos = firstDown.position
                                    var wasTwoFinger = false
                                    try {
                                        while (true) {
                                            val event = awaitPointerEvent()
                                            val pressed = event.changes.filter { it.pressed }
                                            if (pressed.isEmpty()) {
                                                longPressJob?.cancel()
                                                longPressIndicator = false
                                                val releasePos = event.changes.firstOrNull()?.position ?: lastPointerPos
                                                engine.onAllPointersUp(releasePos.x, releasePos.y, System.currentTimeMillis())
                                                if (engine.hasPendingSingleTap()) {
                                                    singleTapFlushJob?.cancel()
                                                    singleTapFlushJob = coroutineScope.launch {
                                                        delay(235L)
                                                        engine.onDoubleTapWindowExpired(System.currentTimeMillis())
                                                    }
                                                }
                                                break
                                            } else if (pressed.size >= 2) {
                                                longPressJob?.cancel()
                                                longPressIndicator = false
                                                val cx = (pressed[0].position.x + pressed[1].position.x) / 2f
                                                val cy = (pressed[0].position.y + pressed[1].position.y) / 2f
                                                if (!wasTwoFinger) {
                                                    wasTwoFinger = true
                                                    engine.onSecondaryDown(cx, cy, System.currentTimeMillis())
                                                } else {
                                                    engine.onTwoFingerMove(cx, cy)
                                                }
                                                pressed.forEach { it.consume() }
                                            } else {
                                                val p = pressed[0]
                                                lastPointerPos = p.position
                                                if (!wasTwoFinger) {
                                                    engine.onPrimaryMove(p.position.x, p.position.y, System.currentTimeMillis())
                                                }
                                                p.consume()
                                            }
                                        }
                                    } catch (e: Exception) {
                                        longPressJob?.cancel()
                                        longPressIndicator = false
                                        engine.cancelAndRelease()
                                        throw e
                                    }
                                }
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        val gridDotColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)
                        val activeAccent = nexusAccentColor()
                        Canvas(modifier = Modifier.fillMaxSize()) {
                            val step = 28.dp.toPx()
                            var x = step
                            while (x < size.width) {
                                var y = step
                                while (y < size.height) {
                                    drawCircle(gridDotColor, 1.1.dp.toPx(), Offset(x, y))
                                    y += step
                                }
                                x += step
                            }
                        }
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Icon(
                                imageVector = NexusIcons.TouchApp,
                                contentDescription = null,
                                tint = if (dragLockActive || longPressIndicator) activeAccent else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f),
                                modifier = Modifier.size(22.dp)
                            )
                            Text(
                                text = when {
                                    dragLockActive -> "DRAG LOCKED"
                                    longPressIndicator -> "RIGHT CLICK / DRAG"
                                    else -> "TOUCHPAD"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = if (dragLockActive || longPressIndicator) activeAccent else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f)
                            )
                        }
                    }

                    Box(
                        modifier = Modifier
                            .width(44.dp)
                            .fillMaxHeight()
                            .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                            .testTag("remote_scroll_strip")
                            .pointerInput(enabled) {
                                if (!enabled) return@pointerInput
                                detectDragGestures { change, dragAmount ->
                                    change.consume()
                                    latestScroll(0f, dragAmount.y)
                                }
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            NexusIcons.UnfoldMore,
                            contentDescription = "Scroll strip",
                            tint = nexusAccentColor().copy(alpha = if (enabled) 0.85f else 0.35f)
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = onLeftClick,
                    enabled = enabled,
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("mouse_left_click_button")
                ) { Text("Left") }
                OutlinedButton(
                    onClick = onDoubleClick,
                    enabled = enabled,
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("mouse_double_click_button")
                ) { Text("Double") }
                OutlinedButton(
                    onClick = onRightClick,
                    enabled = enabled,
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("mouse_right_click_button")
                ) { Text("Right") }
                FilterChip(
                    selected = dragLockActive,
                    enabled = enabled,
                    onClick = onToggleDragLock,
                    label = { Text("Drag") },
                    modifier = Modifier.heightIn(min = 48.dp).testTag("mouse_drag_toggle")
                )
            }
        }
    }
}

@Composable
private fun FloatingKeyboardOverlay(
    enabled: Boolean,
    textBuffer: String,
    onTextChange: (String) -> Unit,
    sentFeedbackVisible: Boolean,
    heldModifiers: Set<String>,
    showFunctionKeys: Boolean,
    onToggleFunctionKeys: () -> Unit,
    onSendText: () -> Unit,
    onImeSend: () -> Unit,
    onSendEnterButton: () -> Unit,
    onToggleModifier: (String) -> Unit,
    onReleaseAll: () -> Unit,
    onKeyPress: (String) -> Unit,
    onShortcut: (String) -> Unit,
    onClose: () -> Unit
) {
    var suppressNextImeSend by remember { mutableStateOf(false) }

    Surface(
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("desktop_floating_keyboard")
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = textBuffer,
                    onValueChange = { updated ->
                        suppressNextImeSend = false
                        onTextChange(updated)
                    },
                    enabled = enabled,
                    placeholder = { Text("Type text to send to PC...") },
                    singleLine = false,
                    maxLines = 3,
                    keyboardOptions = KeyboardOptions(
                        imeAction = ImeAction.Send,
                        autoCorrectEnabled = false,
                        capitalization = KeyboardCapitalization.None,
                        keyboardType = KeyboardType.Text
                    ),
                    keyboardActions = KeyboardActions(
                        onSend = {
                            if (suppressNextImeSend) {
                                suppressNextImeSend = false
                            } else if (enabled) {
                                onImeSend()
                            }
                        }
                    ),
                    modifier = Modifier
                        .weight(1f)
                        .onPreviewKeyEvent { event ->
                            if (!enabled || event.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
                            when (event.key) {
                                Key.Backspace -> {
                                    if (textBuffer.isEmpty()) {
                                        onKeyPress("backspace")
                                        true
                                    } else {
                                        false
                                    }
                                }
                                Key.Delete -> {
                                    if (textBuffer.isEmpty()) {
                                        onKeyPress("delete")
                                        true
                                    } else {
                                        false
                                    }
                                }
                                Key.Enter, Key.NumPadEnter -> {
                                    suppressNextImeSend = true
                                    onImeSend()
                                    true
                                }
                                else -> false
                            }
                        }
                        .testTag("remote_text_input")
                )
                Button(
                    onClick = onSendText,
                    enabled = enabled && textBuffer.isNotEmpty(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .testTag("remote_send_text_button")
                ) {
                    Icon(
                        imageVector = if (sentFeedbackVisible) Icons.Default.Check else Icons.AutoMirrored.Filled.Send,
                        contentDescription = "Send text",
                        modifier = Modifier.size(18.dp)
                    )
                }
                IconButton(
                    onClick = onClose,
                    modifier = Modifier.testTag("desktop_close_keyboard_button")
                ) {
                    Icon(Icons.Default.Close, contentDescription = "Hide keyboard")
                }
            }

            if (sentFeedbackVisible) {
                Text(
                    text = "Text sent to PC",
                    style = MaterialTheme.typography.labelSmall,
                    color = nexusSuccessColor()
                )
            }

            // Modifiers + Fn toggle
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                listOf("Ctrl", "Alt", "Shift", "Win").forEach { mod ->
                    FilterChip(
                        selected = heldModifiers.any { it.equals(mod, ignoreCase = true) },
                        enabled = enabled,
                        onClick = { onToggleModifier(mod) },
                        label = { Text(mod) },
                        modifier = Modifier.testTag("remote_mod_${mod.lowercase()}")
                    )
                }
                FilterChip(
                    selected = showFunctionKeys,
                    enabled = enabled,
                    onClick = onToggleFunctionKeys,
                    label = { Text("Fn") },
                    modifier = Modifier.testTag("remote_fn_toggle")
                )
                if (heldModifiers.isNotEmpty()) {
                    AssistChip(onClick = onReleaseAll, label = { Text("Release") })
                }
            }

            AnimatedVisibility(visible = showFunctionKeys) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    (1..12).forEach { n ->
                        val fKey = "F$n"
                        OutlinedButton(
                            onClick = { onKeyPress(fKey) },
                            enabled = enabled,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                        ) { Text(fKey, maxLines = 1) }
                    }
                }
            }

            // Essential keys & arrows
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf(
                    Triple("Esc", "esc", "remote_key_esc"),
                    Triple("Tab", "tab", "remote_key_tab"),
                    Triple("Bksp", "backspace", "remote_key_backspace"),
                    Triple("Del", "delete", "remote_key_delete"),
                    Triple("Enter", "Enter", "remote_key_enter"),
                    Triple("Left", "left", "remote_key_left"),
                    Triple("Up", "up", "remote_key_up"),
                    Triple("Down", "down", "remote_key_down"),
                    Triple("Right", "right", "remote_key_right")
                ).forEach { (label, protocolKey, tag) ->
                    OutlinedButton(
                        onClick = {
                            if (label == "Enter") {
                                onSendEnterButton()
                            } else {
                                onKeyPress(protocolKey)
                            }
                        },
                        enabled = enabled,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier
                            .heightIn(min = 40.dp)
                            .testTag(tag)
                    ) { Text(label, maxLines = 1, style = MaterialTheme.typography.labelMedium) }
                }
            }

            // PC-supported shortcuts
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf(
                    "Ctrl+C", "Ctrl+V", "Ctrl+A", "Ctrl+Z",
                    "Ctrl+S", "Alt+Tab", "Win+D", "Ctrl+Shift+Esc"
                ).forEach { combo ->
                    AssistChip(
                        onClick = { onShortcut(combo) },
                        enabled = enabled,
                        label = { Text(combo) },
                        modifier = Modifier.testTag("shortcut_${combo.lowercase().replace("+", "_")}")
                    )
                }
            }
        }
    }
}

@Composable
internal fun IsolatedDesktopFrameMetaText(
    monitor: MonitorInfo?,
    isSessionActive: Boolean,
    fallbackFrameCount: Long,
    frameMetricsFlow: StateFlow<FramePipelineMetrics>?,
    videoStateFlow: StateFlow<LiveVideoStreamState>? = null
) {
    val metrics = frameMetricsFlow?.collectAsStateWithLifecycle()?.value
    val videoState = videoStateFlow?.collectAsStateWithLifecycle()?.value
    val useVideo = videoState != null && (videoState.isStreaming || videoState.hasRenderedVideoFrame)
    val count = if (useVideo) {
        videoState!!.renderedFrameCount
    } else {
        metrics?.renderedFrames ?: fallbackFrameCount
    }
    val fps = if (useVideo) videoState!!.renderedFps else (metrics?.renderedFps ?: 0.0)
    val resW = videoState?.widthPx?.takeIf { it > 0 } ?: monitor?.widthPx
    val resH = videoState?.heightPx?.takeIf { it > 0 } ?: monitor?.heightPx
    val meta = buildString {
        if (resW != null && resH != null) append("${resW}×${resH}")
        if (useVideo) {
            if (isNotEmpty()) append(" • ")
            append("H.264")
        }
        if (isSessionActive && count > 0L) {
            if (isNotEmpty()) append(" • ")
            if (fps >= 1.0) {
                append("${fps.roundToInt()} FPS • ")
            }
            append("Frame #$count")
        } else if (!isSessionActive) {
            if (isNotEmpty()) append(" • ")
            append("Select a paired PC to start")
        } else if (useVideo && videoState!!.awaitingKeyframe) {
            append(" • Syncing keyframe")
        }
    }
    if (meta.isNotBlank()) {
        Text(
            text = meta,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
internal fun IsolatedDesktopFrameCanvas(
    isSessionActive: Boolean,
    fallbackImageBytes: ByteArray?,
    fallbackFrameId: String?,
    renderedFrameFlow: StateFlow<DecodedDesktopFrame?>?,
    zoomProvider: () -> Float,
    panXProvider: () -> Float,
    panYProvider: () -> Float,
    onHasFrameChanged: (Boolean) -> Unit,
    onRequestScreenRefresh: (() -> Unit)? = null,
    waitingTitle: String = if (isSessionActive) "Waiting for desktop frame..." else "Desktop Preview Inactive",
    waitingSubtitle: String = if (isSessionActive) {
        "Connecting H.264 live stream. Tap Refresh for a manual snapshot."
    } else {
        "Connect to a paired PC from Devices to view and control its screen."
    },
    isLandscapePlaceholder: Boolean = false,
    landscapeStatusNote: String = "",
    monitor: MonitorInfo? = null,
    videoStateFlow: StateFlow<LiveVideoStreamState>? = null,
    onAttachVideoSurface: ((Surface) -> Unit)? = null,
    onDetachVideoSurface: (() -> Unit)? = null
) {
    val pipelineFrame = renderedFrameFlow?.collectAsStateWithLifecycle()?.value
    val videoState = videoStateFlow?.collectAsStateWithLifecycle()?.value
    var fallbackBitmap by remember { mutableStateOf<ImageBitmap?>(null) }

    if (renderedFrameFlow == null) {
        LaunchedEffect(fallbackFrameId, fallbackImageBytes) {
            val bytes = fallbackImageBytes
            if (bytes == null) {
                fallbackBitmap = null
            } else if (bytes.isNotEmpty()) {
                val decoded = withContext(Dispatchers.Default) {
                    runCatching {
                        BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
                    }.getOrNull()
                }
                if (decoded != null) {
                    fallbackBitmap = decoded
                }
            }
        }
    }

    val bitmap = pipelineFrame?.bitmap ?: fallbackBitmap
    val hasLiveVideoRendered = isSessionActive && videoState?.hasRenderedVideoFrame == true
    val showLiveVideoSurface = isSessionActive && onAttachVideoSurface != null
    val hasFrame = hasLiveVideoRendered || (isSessionActive && videoState?.isConfigured == true) || bitmap != null
    LaunchedEffect(hasFrame) {
        onHasFrameChanged(hasFrame)
    }

    if (showLiveVideoSurface || bitmap != null) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier.fillMaxSize()
        ) {
            if (showLiveVideoSurface) {
                val targetW = videoState?.widthPx?.takeIf { it > 0 }
                    ?: monitor?.widthPx?.takeIf { it > 0 }
                    ?: pipelineFrame?.widthPx?.takeIf { it > 0 }
                    ?: 1280
                val targetH = videoState?.heightPx?.takeIf { it > 0 }
                    ?: monitor?.heightPx?.takeIf { it > 0 }
                    ?: pipelineFrame?.heightPx?.takeIf { it > 0 }
                    ?: 720
                H264VideoSurface(
                    videoWidth = targetW,
                    videoHeight = targetH,
                    zoom = zoomProvider(),
                    panX = panXProvider(),
                    panY = panYProvider(),
                    onSurfaceAvailable = onAttachVideoSurface!!,
                    onSurfaceDestroyed = { onDetachVideoSurface?.invoke() },
                    testTag = "desktop_h264_video_surface"
                )
            }

            if (!hasLiveVideoRendered && bitmap != null) {
                val frameVersion = pipelineFrame?.renderVersion ?: 0L
                Image(
                    bitmap = bitmap,
                    contentDescription = "Remote PC desktop screen",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier
                        .fillMaxSize()
                        .testTag("desktop_live_frame_image")
                        .semantics {
                            stateDescription = "Frame #$frameVersion"
                        }
                        .graphicsLayer {
                            val z = zoomProvider()
                            scaleX = z
                            scaleY = z
                            translationX = panXProvider()
                            translationY = panYProvider()
                        }
                )
                // Remote PC cursor overlay when cursor coordinates are reported by the PC Agent
                val cX = pipelineFrame?.cursorX
                val cY = pipelineFrame?.cursorY
                if (pipelineFrame != null && pipelineFrame.cursorVisible && cX != null && cY != null) {
                    val effectiveMon = monitor ?: MonitorInfo(
                        monitorId = "0",
                        name = "Display",
                        widthPx = pipelineFrame.widthPx.coerceAtLeast(1),
                        heightPx = pipelineFrame.heightPx.coerceAtLeast(1),
                        originX = 0,
                        originY = 0,
                        isPrimary = true
                    )
                    Canvas(
                        modifier = Modifier
                            .fillMaxSize()
                            .testTag("desktop_remote_cursor_overlay")
                    ) {
                        val mapped = DesktopCoordinateMapper.mapPcToViewport(
                            pcX = cX,
                            pcY = cY,
                            viewportWidth = size.width,
                            viewportHeight = size.height,
                            monitor = effectiveMon,
                            zoom = zoomProvider(),
                            panX = panXProvider(),
                            panY = panYProvider()
                        ) ?: return@Canvas
                        val x = mapped.first
                        val y = mapped.second
                        val s = 18.dp.toPx()
                        val arrow = Path().apply {
                            moveTo(x, y)
                            lineTo(x, y + s)
                            lineTo(x + s * 0.28f, y + s * 0.76f)
                            lineTo(x + s * 0.50f, y + s * 1.12f)
                            lineTo(x + s * 0.68f, y + s * 1.02f)
                            lineTo(x + s * 0.46f, y + s * 0.66f)
                            lineTo(x + s * 0.78f, y + s * 0.66f)
                            close()
                        }
                        drawPath(
                            path = arrow,
                            color = Color.Black.copy(alpha = 0.85f),
                            style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
                        )
                        drawPath(path = arrow, color = Color.White)
                    }
                }
            } else if (!hasLiveVideoRendered && bitmap == null) {
                DesktopWaitingPlaceholder(
                    isSessionActive = isSessionActive,
                    waitingTitle = waitingTitle,
                    waitingSubtitle = waitingSubtitle,
                    isLandscapePlaceholder = isLandscapePlaceholder,
                    landscapeStatusNote = landscapeStatusNote,
                    onRequestScreenRefresh = onRequestScreenRefresh
                )
            }
        }
    } else {
        DesktopWaitingPlaceholder(
            isSessionActive = isSessionActive,
            waitingTitle = waitingTitle,
            waitingSubtitle = waitingSubtitle,
            isLandscapePlaceholder = isLandscapePlaceholder,
            landscapeStatusNote = landscapeStatusNote,
            onRequestScreenRefresh = onRequestScreenRefresh
        )
    }
}

@Composable
private fun DesktopWaitingPlaceholder(
    isSessionActive: Boolean,
    waitingTitle: String,
    waitingSubtitle: String,
    isLandscapePlaceholder: Boolean,
    landscapeStatusNote: String,
    onRequestScreenRefresh: (() -> Unit)?
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(if (isLandscapePlaceholder) 10.dp else 8.dp),
        modifier = Modifier.padding(24.dp)
    ) {
        Icon(
            imageVector = NexusIcons.DesktopWindows,
            contentDescription = null,
            tint = if (isSessionActive || isLandscapePlaceholder) nexusAccentColor() else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(if (isLandscapePlaceholder) 44.dp else 40.dp)
        )
        Text(
            text = waitingTitle,
            style = if (isLandscapePlaceholder) MaterialTheme.typography.titleMedium else MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = Color(0xFFF3F6FA)
        )
        if (isLandscapePlaceholder) {
            if (landscapeStatusNote.isNotBlank()) {
                Text(
                    text = landscapeStatusNote,
                    fontFamily = MonoFontFamily,
                    style = MaterialTheme.typography.labelSmall,
                    color = Color(0xFFC0CAD8)
                )
            }
        } else {
            Text(
                text = waitingSubtitle,
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFFC0CAD8)
            )
            if (isSessionActive && onRequestScreenRefresh != null) {
                Spacer(modifier = Modifier.height(4.dp))
                OutlinedButton(
                    onClick = onRequestScreenRefresh,
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Fetch Screen")
                }
            }
        }
    }
}

