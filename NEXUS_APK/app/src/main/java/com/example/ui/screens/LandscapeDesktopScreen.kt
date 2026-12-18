package com.example.ui.screens

import android.app.Activity
import android.content.pm.ActivityInfo
import android.view.Surface
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.detectVerticalDragGestures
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AssistChip
import com.example.ui.theme.NexusIcons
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.control.DecodedDesktopFrame
import com.example.control.DesktopCoordinateMapper
import com.example.control.FramePipelineMetrics
import com.example.control.LiveVideoStreamState
import com.example.control.TouchpadGestureEngine
import com.example.control.TouchpadGestureListener
import com.example.data.prefs.ScreenOffBehavior
import com.example.data.prefs.ScreenshotQuality
import com.example.network.RelayConnectionState
import com.example.protocol.MonitorInfo
import com.example.protocol.ProtocolConfig
import com.example.ui.components.BadgeTone
import com.example.ui.components.StatusPill
import com.example.ui.theme.MonoFontFamily
import com.example.ui.theme.nexusAccentColor
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.roundToInt

private const val OVERLAY_AUTO_HIDE_MS = 3_500L

private enum class LiveDesktopOrientationMode(val label: String, val androidOrientation: Int) {
    AUTO("Auto", ActivityInfo.SCREEN_ORIENTATION_FULL_SENSOR),
    LANDSCAPE("Landscape", ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE),
    PORTRAIT("Portrait", ActivityInfo.SCREEN_ORIENTATION_SENSOR_PORTRAIT)
}

/**
 * NEXUS 296 Full-Screen Live Desktop viewer & controller.
 *
 * Features:
 * - Starts desktop streaming only while this screen is active; stops cleanly on exit or background.
 * - Supports full-screen Landscape and Portrait (Auto full-sensor by default, with one-tap orientation lock).
 * - Hideable floating toolbar (explicit Hide Controls button + auto-hide + corner Controls reveal pill)
 *   so the Windows desktop fills nearly the entire display.
 * - Natural touchpad gestures directly on the live screen (tap = left click, double tap = double click,
 *   1-finger drag = cursor move, long press = right-click, long press + move = drag & drop,
 *   2-finger pinch = zoom, 2-finger drag = scroll or pan, 2-finger tap = right-click).
 * - Explicit Left Click, Right Click, Scroll strip, Fit-to-Screen, Zoom In/Out, Mouse/Pan mode,
 *   On-Screen Keyboard + shortcuts (Ctrl+C/V/A/Z/S, Alt+Tab, Win+D, Ctrl+Shift+Esc),
 *   clear connection indicator, and Disconnect.
 */
@Composable
fun LandscapeDesktopScreen(
    uiState: Remote296UiState,
    onDesktopVisible: () -> Unit,
    onDesktopHidden: () -> Unit,
    onAbsoluteMove: (Int, Int, String) -> Unit,
    onClickAt: (String, Boolean, Int?, Int?) -> Unit,
    onMouseButtonDown: (String, Boolean, Int?, Int?) -> Unit,
    onScroll: (Float, Float) -> Unit,
    onScrollNotches: (Int, Int) -> Unit = { dyNotches, dxNotches ->
        onScroll(
            dxNotches * ProtocolConfig.SCROLL_PIXELS_PER_NOTCH,
            dyNotches * ProtocolConfig.SCROLL_PIXELS_PER_NOTCH
        )
    },
    onToggleModifier: (String) -> Unit,
    onReleaseAllInputs: () -> Unit,
    onKeyPress: (String) -> Unit,
    onTextInput: (String) -> Unit,
    onShortcut: (String) -> Unit,
    onSelectMonitor: (String) -> Unit,
    onRequestRefresh: () -> Unit,
    onEmergencyDisconnect: () -> Unit,
    onExitDesktop: () -> Unit,
    onSetScreenshotQuality: (ScreenshotQuality) -> Unit = {},
    renderedFrameFlow: StateFlow<DecodedDesktopFrame?>? = null,
    frameMetricsFlow: StateFlow<FramePipelineMetrics>? = null,
    videoStateFlow: StateFlow<LiveVideoStreamState>? = null,
    onAttachVideoSurface: ((Surface) -> Unit)? = null,
    onDetachVideoSurface: (() -> Unit)? = null
) {
    val context = LocalContext.current
    val view = LocalView.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val coroutineScope = rememberCoroutineScope()
    var orientationMode by remember { mutableStateOf(LiveDesktopOrientationMode.AUTO) }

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

    // Enter immersive full-screen system bar mode supporting both Landscape & Portrait; restore cleanly on exit
    DisposableEffect(context, view) {
        val activity = context as? Activity
        val previousOrientation = activity?.requestedOrientation ?: ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
        activity?.requestedOrientation = orientationMode.androidOrientation

        val window = activity?.window
        val insetsController = window?.let { WindowCompat.getInsetsController(it, view) }
        insetsController?.apply {
            systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            hide(WindowInsetsCompat.Type.systemBars())
        }

        if (latestSessionActive) {
            notifyDesktopVisible()
        }
        onDispose {
            latestOnReleaseAllInputs()
            notifyDesktopHidden()
            insetsController?.show(WindowInsetsCompat.Type.systemBars())
            activity?.requestedOrientation = previousOrientation
        }
    }

    LaunchedEffect(orientationMode, context) {
        (context as? Activity)?.requestedOrientation = orientationMode.androidOrientation
    }

    // Release held modifiers/buttons & pause/resume streaming cleanly across background transitions
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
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

    LaunchedEffect(uiState.isSessionActive) {
        if (uiState.isSessionActive) {
            notifyDesktopVisible()
        } else {
            latestOnReleaseAllInputs()
            notifyDesktopHidden()
        }
    }

    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    var zoom by remember(uiState.settings.defaultDesktopZoom) {
        mutableFloatStateOf(uiState.settings.defaultDesktopZoom.coerceIn(1f, 4f))
    }
    var panX by remember { mutableFloatStateOf(0f) }
    var panY by remember { mutableFloatStateOf(0f) }
    var panMode by remember { mutableStateOf(false) } // false = Touchpad/Mouse mode, true = Pan mode
    var showKeyboardBar by remember(uiState.settings.keyboardAutoShow) { mutableStateOf(uiState.settings.keyboardAutoShow) }
    var showFunctionKeys by remember { mutableStateOf(false) }
    var showScrollPad by remember { mutableStateOf(false) }
    var textBuffer by remember { mutableStateOf("") }

    // Auto-hiding floating overlay controls
    var controlsVisible by remember { mutableStateOf(true) }
    var lastControlTouchMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

    fun touchControls(keepVisible: Boolean = true) {
        controlsVisible = keepVisible
        lastControlTouchMs = System.currentTimeMillis()
    }

    // Track only boolean frame presence at screen level so 60 FPS bitmap swaps never recompose parent/gestures
    var hasValidFrame by remember { mutableStateOf(false) }

    // Auto-hide toolbar after inactivity once a live stream is active and auxiliary drawers are closed
    LaunchedEffect(controlsVisible, lastControlTouchMs, showKeyboardBar, showScrollPad, hasValidFrame) {
        if (controlsVisible && !showKeyboardBar && !showScrollPad && hasValidFrame) {
            delay(OVERLAY_AUTO_HIDE_MS)
            controlsVisible = false
        }
    }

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
    val latestPanMode by rememberUpdatedState(panMode)

    fun mapPoint(x: Float, y: Float) = latestMonitor?.let { mon ->
        DesktopCoordinateMapper.mapTouchToPc(
            x, y,
            latestViewport.width.toFloat(), latestViewport.height.toFloat(),
            mon, latestZoom, latestPanX, latestPanY
        )
    }

    val desktopGestureEngine = remember {
        TouchpadGestureEngine(
            listener = object : TouchpadGestureListener {
                override fun onMove(dx: Float, dy: Float, pointerX: Float, pointerY: Float) {
                    if (latestPanMode || latestZoom > 1.05f) {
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
                    if (!latestHasFrame || latestMonitor == null) {
                        touchControls(!controlsVisible)
                    } else {
                        val pt = mapPoint(x, y)
                        onClickAt("left", false, pt?.x, pt?.y)
                    }
                }

                override fun onDoubleClick(x: Float, y: Float) {
                    if (latestHasFrame && latestMonitor != null) {
                        val pt = mapPoint(x, y)
                        onClickAt("left", true, pt?.x, pt?.y)
                    }
                }

                override fun onRightClick(x: Float, y: Float) {
                    if (latestHasFrame && latestMonitor != null) {
                        val pt = mapPoint(x, y)
                        onClickAt("right", false, pt?.x, pt?.y)
                    }
                }

                override fun onDragStart(x: Float, y: Float) {
                    if (latestHasFrame && latestMonitor != null) {
                        val pt = mapPoint(x, y)
                        onMouseButtonDown("left", true, pt?.x, pt?.y)
                    }
                }

                override fun onDragMove(dx: Float, dy: Float, x: Float, y: Float) {
                    val mon = latestMonitor ?: return
                    val pt = mapPoint(x, y) ?: return
                    onAbsoluteMove(pt.x, pt.y, mon.monitorId)
                }

                override fun onDragEnd(x: Float, y: Float) {
                    val pt = mapPoint(x, y)
                    onMouseButtonDown("left", false, pt?.x, pt?.y)
                }

                override fun onScroll(dx: Float, dy: Float) {
                    // 2-finger parallel drag ALWAYS scrolls the remote PC (both unzoomed and zoomed).
                    onScroll(dx, dy)
                }
            }
        )
    }

    LaunchedEffect(uiState.settings.tapToClick) {
        desktopGestureEngine.tapToClickEnabled = uiState.settings.tapToClick
    }

    DisposableEffect(Unit) {
        onDispose { desktopGestureEngine.cancelAndRelease() }
    }

    val isReconnecting = uiState.screenState.isReconnecting ||
        uiState.relayState == RelayConnectionState.RECONNECTING

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
            .testTag("landscape_desktop_root")
    ) {
        // Edge-to-Edge Remote Desktop Viewport with unified natural touchpad & pinch-zoom gesture loop
        Box(
            modifier = Modifier
                .fillMaxSize()
                .onSizeChanged { viewportSize = it }
                .pointerInput(Unit) {
                    var longPressJob: Job? = null
                    var singleTapFlushJob: Job? = null
                    awaitEachGesture {
                        val firstDown = awaitFirstDown(requireUnconsumed = false)
                        singleTapFlushJob?.cancel()
                        desktopGestureEngine.onPrimaryDown(
                            firstDown.position.x,
                            firstDown.position.y,
                            System.currentTimeMillis()
                        )
                        longPressJob?.cancel()
                        longPressJob = coroutineScope.launch {
                            delay(450L)
                            desktopGestureEngine.onLongPressTimerFired(System.currentTimeMillis())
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
                                        desktopGestureEngine.onAllPointersUp(
                                            releasePos.x,
                                            releasePos.y,
                                            System.currentTimeMillis()
                                        )
                                        if (desktopGestureEngine.hasPendingSingleTap()) {
                                            singleTapFlushJob?.cancel()
                                            singleTapFlushJob = coroutineScope.launch {
                                                delay(235L)
                                                desktopGestureEngine.onDoubleTapWindowExpired(System.currentTimeMillis())
                                            }
                                        }
                                    } else {
                                        desktopGestureEngine.cancelAndRelease()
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
                                        desktopGestureEngine.onSecondaryDown(cx, cy, System.currentTimeMillis())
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
                                            desktopGestureEngine.onTwoFingerMove(cx, cy)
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
                                        desktopGestureEngine.onPrimaryMove(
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
                            desktopGestureEngine.cancelAndRelease()
                            throw e
                        }
                    }
                },
            contentAlignment = Alignment.Center
        ) {
            val placeholderTitle = when {
                isReconnecting -> "Reconnecting to computer..."
                uiState.isSessionActive -> "Waiting for shared screen..."
                uiState.relayState == RelayConnectionState.STOPPED ||
                    uiState.relayState == RelayConnectionState.DISCONNECTED -> "Not connected"
                else -> uiState.connectionStage.label
            }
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
                waitingTitle = placeholderTitle,
                isLandscapePlaceholder = true,
                landscapeStatusNote = videoState?.statusNote?.takeIf { it.isNotBlank() } ?: uiState.screenState.statusNote,
                monitor = monitor
            )

            if (isReconnecting) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = Color.Black.copy(alpha = 0.80f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.6f)),
                    modifier = Modifier
                        .align(Alignment.Center)
                        .testTag("desktop_reconnecting_overlay")
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = "Reconnecting to computer...",
                            style = MaterialTheme.typography.bodyMedium,
                            color = Color.White
                        )
                    }
                }
            } else if (uiState.screenState.isLoading && hasValidFrame) {
                CircularProgressIndicator(
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(14.dp)
                        .size(18.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }

        // Minimal corner reveal pill when floating toolbar is hidden
        AnimatedVisibility(
            visible = !controlsVisible,
            enter = fadeIn(),
            exit = fadeOut(),
            modifier = Modifier
                .align(Alignment.TopEnd)
                .padding(10.dp)
        ) {
            Surface(
                onClick = { touchControls(true) },
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.80f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.7f)),
                modifier = Modifier.testTag("desktop_reveal_controls_button")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Icon(
                        imageVector = NexusIcons.Tune,
                        contentDescription = "Show remote desktop controls",
                        tint = nexusAccentColor(),
                        modifier = Modifier.size(16.dp)
                    )
                    Text(
                        text = "Controls",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }

        // Auto-Hiding Floating Overlay Control Bar
        AnimatedVisibility(
            visible = controlsVisible,
            enter = fadeIn(),
            exit = fadeOut(),
            modifier = Modifier
                .align(Alignment.TopCenter)
                .padding(horizontal = 10.dp, vertical = 8.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.94f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                modifier = Modifier.testTag("desktop_floating_toolbar")
            ) {
                Row(
                    modifier = Modifier
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 6.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            onReleaseAllInputs()
                            onExitDesktop()
                        },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier.testTag("desktop_exit_button")
                    ) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Exit full-screen desktop",
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(4.dp))
                        Text("Exit", style = MaterialTheme.typography.labelMedium)
                    }

                    Spacer(Modifier.width(4.dp))
                    val liveW = videoState?.widthPx?.takeIf { it > 0 } ?: monitor?.widthPx
                    val liveH = videoState?.heightPx?.takeIf { it > 0 } ?: monitor?.heightPx
                    val liveFpsSuffix = videoState?.takeIf { it.renderedFps >= 1.0 }?.let {
                        " • ${it.renderedFps.roundToInt()} FPS"
                    }.orEmpty()
                    val statusPillLabel = when {
                        isReconnecting -> "Reconnecting"
                        !uiState.isSessionActive -> "Disconnected"
                        liveW != null && liveH != null -> "Live • ${liveW}×${liveH}${liveFpsSuffix} • ${String.format("%.1fx", zoom)}"
                        else -> "Live • Waiting for screen"
                    }
                    val statusPillTone = when {
                        isReconnecting -> BadgeTone.WARNING
                        uiState.isSessionActive -> BadgeTone.SUCCESS
                        else -> BadgeTone.ERROR
                    }
                    StatusPill(
                        label = statusPillLabel,
                        tone = statusPillTone,
                        modifier = Modifier.testTag("desktop_connection_indicator")
                    )

                    OutlinedButton(
                        onClick = {
                            val all = ScreenshotQuality.entries
                            val next = all[(uiState.settings.screenshotQuality.ordinal + 1) % all.size]
                            onSetScreenshotQuality(next)
                            touchControls()
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        modifier = Modifier.testTag("desktop_quality_button")
                    ) {
                        Text(
                            text = uiState.settings.screenshotQuality.label,
                            style = MaterialTheme.typography.labelSmall,
                            color = nexusAccentColor()
                        )
                    }

                    IconButton(
                        onClick = {
                            panMode = !panMode
                            touchControls()
                        },
                        modifier = Modifier.testTag("desktop_mouse_mode_toggle")
                    ) {
                        Icon(
                            imageVector = if (panMode) NexusIcons.PanTool else NexusIcons.Mouse,
                            contentDescription = if (panMode) "Switch to cursor mode" else "Switch to pan mode",
                            tint = if (panMode) nexusAccentColor() else MaterialTheme.colorScheme.onSurface
                        )
                    }

                    OutlinedButton(
                        onClick = {
                            onClickAt("left", false, null, null)
                            touchControls()
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        modifier = Modifier.testTag("desktop_left_click")
                    ) {
                        Text("L-Click", style = MaterialTheme.typography.labelSmall)
                    }

                    OutlinedButton(
                        onClick = {
                            onClickAt("right", false, null, null)
                            touchControls()
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        modifier = Modifier.testTag("desktop_right_click")
                    ) {
                        Icon(
                            NexusIcons.TouchApp,
                            contentDescription = "Right click",
                            tint = nexusAccentColor(),
                            modifier = Modifier.size(14.dp)
                        )
                        Spacer(Modifier.width(3.dp))
                        Text("R-Click", style = MaterialTheme.typography.labelSmall, color = nexusAccentColor())
                    }

                    IconButton(
                        onClick = {
                            showScrollPad = !showScrollPad
                            touchControls()
                        },
                        modifier = Modifier.testTag("desktop_scroll_toggle")
                    ) {
                        Icon(
                            NexusIcons.SwapVert,
                            contentDescription = "Toggle scroll control",
                            tint = if (showScrollPad) nexusAccentColor() else MaterialTheme.colorScheme.onSurface
                        )
                    }

                    IconButton(
                        onClick = {
                            zoom = (zoom + 0.5f).coerceAtMost(4f)
                            touchControls()
                        },
                        modifier = Modifier.testTag("desktop_zoom_in")
                    ) {
                        Icon(NexusIcons.ZoomIn, contentDescription = "Zoom in")
                    }

                    IconButton(
                        onClick = {
                            zoom = (zoom - 0.5f).coerceAtLeast(1f)
                            val c = DesktopCoordinateMapper.clampPan(
                                panX, panY, viewportSize.width.toFloat(), viewportSize.height.toFloat(), zoom
                            )
                            panX = c.first
                            panY = c.second
                            touchControls()
                        },
                        modifier = Modifier.testTag("desktop_zoom_out")
                    ) {
                        Icon(NexusIcons.ZoomOut, contentDescription = "Zoom out")
                    }

                    IconButton(
                        onClick = {
                            zoom = 1f
                            panX = 0f
                            panY = 0f
                            touchControls()
                        },
                        modifier = Modifier.testTag("desktop_fit_screen")
                    ) {
                        Icon(NexusIcons.FitScreen, contentDescription = "Fit to screen")
                    }

                    IconButton(
                        onClick = {
                            val allModes = LiveDesktopOrientationMode.entries
                            orientationMode = allModes[(orientationMode.ordinal + 1) % allModes.size]
                            touchControls()
                        },
                        modifier = Modifier.testTag("desktop_orientation_toggle")
                    ) {
                        val orientIcon = when (orientationMode) {
                            LiveDesktopOrientationMode.AUTO -> NexusIcons.ScreenRotation
                            LiveDesktopOrientationMode.LANDSCAPE -> NexusIcons.StayCurrentLandscape
                            LiveDesktopOrientationMode.PORTRAIT -> NexusIcons.StayCurrentPortrait
                        }
                        Icon(
                            imageVector = orientIcon,
                            contentDescription = "Orientation: ${orientationMode.label}",
                            tint = if (orientationMode == LiveDesktopOrientationMode.AUTO) {
                                MaterialTheme.colorScheme.onSurface
                            } else {
                                nexusAccentColor()
                            }
                        )
                    }

                    IconButton(
                        onClick = {
                            showKeyboardBar = !showKeyboardBar
                            if (!showKeyboardBar) {
                                showFunctionKeys = false
                                onReleaseAllInputs()
                            }
                            touchControls()
                        },
                        modifier = Modifier.testTag("desktop_keyboard_toggle")
                    ) {
                        Icon(
                            NexusIcons.Keyboard,
                            contentDescription = "Toggle keyboard",
                            tint = if (showKeyboardBar) nexusAccentColor() else MaterialTheme.colorScheme.onSurface
                        )
                    }

                    IconButton(
                        onClick = {
                            onRequestRefresh()
                            touchControls()
                        },
                        modifier = Modifier.testTag("desktop_refresh_button")
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh screen")
                    }

                    IconButton(
                        onClick = {
                            showScrollPad = false
                            showKeyboardBar = false
                            showFunctionKeys = false
                            onReleaseAllInputs()
                            controlsVisible = false
                        },
                        modifier = Modifier.testTag("desktop_hide_controls_button")
                    ) {
                        Icon(
                            NexusIcons.VisibilityOff,
                            contentDescription = "Hide controls",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }

                    if (uiState.monitors.size > 1) {
                        uiState.monitors.forEach { mon ->
                            FilterChip(
                                selected = mon.monitorId == monitor?.monitorId,
                                onClick = {
                                    onSelectMonitor(mon.monitorId)
                                    touchControls()
                                },
                                label = { Text(mon.name) }
                            )
                        }
                    }

                    Spacer(Modifier.width(4.dp))
                    Button(
                        onClick = {
                            onReleaseAllInputs()
                            onEmergencyDisconnect()
                            onExitDesktop()
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.error,
                            contentColor = MaterialTheme.colorScheme.onError
                        ),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier.testTag("desktop_emergency_disconnect")
                    ) {
                        Icon(
                            NexusIcons.PowerSettingsNew,
                            contentDescription = "Disconnect",
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(4.dp))
                        Text("Disconnect", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
        }

        // Compact Floating Vertical Scroll Strip (on right edge when toggled)
        AnimatedVisibility(
            visible = showScrollPad,
            enter = fadeIn(),
            exit = fadeOut(),
            modifier = Modifier
                .align(Alignment.CenterEnd)
                .padding(end = 10.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.92f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.4f)),
                modifier = Modifier.testTag("desktop_scroll_pad")
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    modifier = Modifier
                        .padding(6.dp)
                        .pointerInput(Unit) {
                            detectVerticalDragGestures { _, dragAmount ->
                                onScroll(0f, dragAmount * 2.5f)
                            }
                        }
                ) {
                    IconButton(
                        onClick = { onScrollNotches(ProtocolConfig.DEFAULT_BUTTON_SCROLL_NOTCHES, 0) },
                        modifier = Modifier.testTag("desktop_scroll_up")
                    ) {
                        Icon(Icons.Default.KeyboardArrowUp, contentDescription = "Scroll up", tint = nexusAccentColor())
                    }
                    Text("Scroll", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(12.dp))
                    IconButton(
                        onClick = { onScrollNotches(-ProtocolConfig.DEFAULT_BUTTON_SCROLL_NOTCHES, 0) },
                        modifier = Modifier.testTag("desktop_scroll_down")
                    ) {
                        Icon(Icons.Default.KeyboardArrowDown, contentDescription = "Scroll down", tint = nexusAccentColor())
                    }
                }
            }
        }

        // Compact Bottom On-Screen Keyboard & Shortcut Drawer
        if (showKeyboardBar) {
            var suppressNextImeSend by remember { mutableStateOf(false) }
            val sendLandscapeImeAction = {
                val payload = textBuffer
                if (payload.isNotEmpty()) {
                    textBuffer = ""
                    onTextInput(payload)
                } else {
                    onKeyPress("Enter")
                }
            }
            Surface(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .padding(8.dp)
                    .testTag("desktop_keyboard_drawer"),
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.96f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.4f))
            ) {
                Column(
                    modifier = Modifier.padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = textBuffer,
                            onValueChange = { updated ->
                                suppressNextImeSend = false
                                textBuffer = updated
                            },
                            placeholder = { Text("Type text for computer...") },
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
                                    } else {
                                        sendLandscapeImeAction()
                                    }
                                }
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .onPreviewKeyEvent { event ->
                                    if (event.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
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
                                            sendLandscapeImeAction()
                                            true
                                        }
                                        else -> false
                                    }
                                }
                                .testTag("desktop_text_input")
                        )
                        Button(
                            onClick = {
                                val payload = textBuffer
                                if (payload.isNotEmpty()) {
                                    textBuffer = ""
                                    onTextInput(payload)
                                }
                            },
                            modifier = Modifier.testTag("desktop_send_text_button")
                        ) {
                            Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Send text", modifier = Modifier.size(18.dp))
                        }
                        IconButton(
                            onClick = {
                                textBuffer = ""
                                showKeyboardBar = false
                                showFunctionKeys = false
                                onReleaseAllInputs()
                                touchControls()
                            },
                            modifier = Modifier.testTag("desktop_close_keyboard_button")
                        ) {
                            Icon(Icons.Default.Close, contentDescription = "Close keyboard")
                        }
                    }

                    // Row 1: Modifiers + Essential navigation keys + Fn toggle
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        listOf("Ctrl", "Alt", "Shift", "Win").forEach { mod ->
                            FilterChip(
                                selected = uiState.heldModifiers.any { it.equals(mod, ignoreCase = true) },
                                onClick = { onToggleModifier(mod) },
                                label = { Text(mod) },
                                modifier = Modifier.testTag("desktop_mod_${mod.lowercase()}")
                            )
                        }
                        FilterChip(
                            selected = showFunctionKeys,
                            onClick = { showFunctionKeys = !showFunctionKeys },
                            label = { Text("Fn") },
                            modifier = Modifier.testTag("desktop_fn_toggle")
                        )
                        listOf(
                            Triple("Esc", "esc", "desktop_key_esc"),
                            Triple("Tab", "tab", "desktop_key_tab"),
                            Triple("Bksp", "backspace", "desktop_key_backspace"),
                            Triple("Del", "delete", "desktop_key_delete"),
                            Triple("Enter", "Enter", "desktop_key_enter"),
                            Triple("Left", "left", "desktop_key_left"),
                            Triple("Up", "up", "desktop_key_up"),
                            Triple("Down", "down", "desktop_key_down"),
                            Triple("Right", "right", "desktop_key_right")
                        ).forEach { (label, protocolKey, tag) ->
                            OutlinedButton(
                                onClick = {
                                    if (label == "Enter") {
                                        val payload = textBuffer
                                        if (payload.isNotEmpty()) {
                                            textBuffer = ""
                                            onTextInput(payload)
                                        }
                                        onKeyPress("Enter")
                                    } else {
                                        onKeyPress(protocolKey)
                                    }
                                },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.testTag(tag)
                            ) { Text(label, style = MaterialTheme.typography.labelMedium) }
                        }
                    }

                    // Optional Function keys F1-F12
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
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                ) { Text(fKey, style = MaterialTheme.typography.labelMedium) }
                            }
                        }
                    }

                    // Row 2: Compact Shortcut Row (all 8 essential shortcuts)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(
                            "Ctrl+C", "Ctrl+V", "Ctrl+A", "Ctrl+Z",
                            "Ctrl+S", "Alt+Tab", "Win+D", "Ctrl+Shift+Esc"
                        ).forEach { sc ->
                            AssistChip(
                                onClick = { onShortcut(sc) },
                                label = { Text(sc) },
                                modifier = Modifier.testTag("desktop_shortcut_${sc.lowercase().replace("+", "_")}")
                            )
                        }
                    }
                }
            }
        }
    }
}
