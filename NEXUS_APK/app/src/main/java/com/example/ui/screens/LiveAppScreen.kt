package com.example.ui.screens

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.ActivityInfo
import android.graphics.BitmapFactory
import android.view.Surface
import androidx.activity.compose.BackHandler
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
import androidx.compose.foundation.gestures.calculateCentroidSize
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.PlayArrow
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.control.DecodedDesktopFrame
import com.example.control.DesktopCoordinateMapper
import com.example.control.FramePipelineMetrics
import com.example.control.LiveVideoStreamState
import com.example.control.WindowTouchMapping
import com.example.data.AppOutputViewerState
import com.example.data.WindowInputResult
import com.example.ui.components.BadgeTone
import com.example.ui.components.H264VideoSurface
import com.example.ui.components.StatusPill
import com.example.ui.theme.MonoFontFamily
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import kotlin.math.abs
import kotlin.math.roundToInt

enum class LiveAppOrientationMode(val label: String, val activityFlag: Int) {
    AUTO("Auto", ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED),
    PORTRAIT("Port", ActivityInfo.SCREEN_ORIENTATION_SENSOR_PORTRAIT),
    LANDSCAPE("Land", ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE);

    fun next(): LiveAppOrientationMode = when (this) {
        AUTO -> PORTRAIT
        PORTRAIT -> LANDSCAPE
        LANDSCAPE -> AUTO
    }
}

private tailrec fun Context.findLiveAppActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findLiveAppActivity()
    else -> null
}

/**
 * NEXUS 296 Dedicated Fullscreen Live Application Screen.
 *
 * - Portrait: Balanced 50%/50% split keeping the live window cleanly visible above the remote keyboard dock.
 * - Landscape: Maximized full-height app canvas on the left with a docked side keyboard panel on the right.
 * - Supports Auto / Portrait / Landscape orientation toggle, pinch/button zoom (1x–4x), 1-finger pan
 *   when zoomed, accurate zoomed/letterboxed tap-to-focus mapping, and 2-finger vertical/horizontal scroll.
 * - Strictly preserves unsent text on failed keyboard delivery and clears ONLY after PC Agent ack.
 */
@Composable
fun LiveAppScreen(
    outputState: AppOutputViewerState?,
    isSessionActive: Boolean,
    renderedFrameFlow: StateFlow<DecodedDesktopFrame?>?,
    onEnterLiveApp: () -> Unit,
    onExitLiveApp: (stopStream: Boolean) -> Unit,
    onRefreshSnapshot: () -> Unit,
    onTouchWindow: (hwnd: Long, appId: String?, mapping: WindowTouchMapping, doubleClick: Boolean, onResult: (WindowInputResult) -> Unit) -> Unit,
    onSendWindowText: (hwnd: Long, appId: String?, text: String, onResult: (WindowInputResult) -> Unit) -> Unit,
    onSendWindowKeyPress: (hwnd: Long, appId: String?, key: String, hold: Boolean, onResult: (WindowInputResult) -> Unit) -> Unit,
    onSendWindowKeyRelease: (hwnd: Long, appId: String?, key: String, onResult: (WindowInputResult) -> Unit) -> Unit,
    onSendWindowShortcut: (hwnd: Long, appId: String?, combo: String, onResult: (WindowInputResult) -> Unit) -> Unit,
    onScrollWindow: (hwnd: Long, appId: String?, deltaYNotches: Int, deltaXNotches: Int, onResult: (WindowInputResult) -> Unit) -> Unit = { _, _, _, _, _ -> },
    windowMetricsFlow: StateFlow<FramePipelineMetrics>? = null,
    onClearInputError: () -> Unit = {},
    onBackToApps: () -> Unit = {},
    onRelaunchApp: (appId: String) -> Unit = {},
    videoStateFlow: StateFlow<LiveVideoStreamState>? = null,
    onAttachVideoSurface: ((Surface) -> Unit)? = null,
    onDetachVideoSurface: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val targetHwnd = outputState?.hwnd?.takeIf { it > 0L && !outputState.isWindowClosed }
    val targetAppId = outputState?.appId
    val rawLiveFrame = if (renderedFrameFlow != null) {
        renderedFrameFlow.collectAsStateWithLifecycle().value
    } else {
        null
    }
    val liveFrame = rawLiveFrame?.takeIf { frame ->
        val fHwnd = frame.targetHwnd
        fHwnd == null || targetHwnd == null || fHwnd == targetHwnd
    }
    val windowMetrics = windowMetricsFlow?.collectAsStateWithLifecycle()?.value
    val rawVideoState = videoStateFlow?.collectAsStateWithLifecycle()?.value
    val windowVideoState = rawVideoState?.takeIf { state ->
        state.streamMode.equals("window", ignoreCase = true) &&
            (state.hwnd == null || targetHwnd == null || state.hwnd == targetHwnd)
    }

    val staticBitmap by produceState<ImageBitmap?>(
        initialValue = null,
        key1 = outputState?.hwnd,
        key2 = outputState?.screenshotBytes
    ) {
        val bytes = outputState?.screenshotBytes
        value = if (bytes == null || bytes.isEmpty()) {
            null
        } else {
            withContext(Dispatchers.Default) {
                runCatching { BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap() }.getOrNull()
            }
        }
    }
    val activeBitmap = when {
        outputState == null || outputState.isWindowClosed -> null
        liveFrame != null -> liveFrame.bitmap
        else -> staticBitmap
    }
    val hasLiveVideoRendered = isSessionActive &&
        outputState != null &&
        !outputState.isWindowClosed &&
        targetHwnd != null &&
        windowVideoState?.hasRenderedVideoFrame == true
    val showLiveVideoSurface = isSessionActive &&
        outputState != null &&
        !outputState.isWindowClosed &&
        targetHwnd != null &&
        onAttachVideoSurface != null

    var showKeyboard by remember { mutableStateOf(false) }
    var shortcutsExpanded by remember { mutableStateOf(true) }
    var orientationMode by remember { mutableStateOf(LiveAppOrientationMode.AUTO) }
    var textBuffer by remember(outputState?.appId, outputState?.hwnd) { mutableStateOf("") }
    var isSubmittingText by remember(outputState?.appId, outputState?.hwnd) { mutableStateOf(false) }
    var suppressNextImeSend by remember { mutableStateOf(false) }
    var localErrorMessage by remember(outputState?.appId, outputState?.hwnd) { mutableStateOf<String?>(null) }
    var heldModifiers by remember(outputState?.appId, outputState?.hwnd) { mutableStateOf(setOf<String>()) }

    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    var zoom by remember(outputState?.hwnd) { mutableFloatStateOf(1f) }
    var panX by remember(outputState?.hwnd) { mutableFloatStateOf(0f) }
    var panY by remember(outputState?.hwnd) { mutableFloatStateOf(0f) }
    var tapMarkerOffset by remember { mutableStateOf<Offset?>(null) }
    var exitedExplicitly by remember { mutableStateOf(false) }

    val activeError = localErrorMessage ?: outputState?.lastInputError

    LaunchedEffect(Unit) {
        onEnterLiveApp()
    }

    LaunchedEffect(orientationMode) {
        context.findLiveAppActivity()?.requestedOrientation = orientationMode.activityFlag
    }

    LaunchedEffect(tapMarkerOffset) {
        if (tapMarkerOffset != null) {
            delay(450L)
            tapMarkerOffset = null
        }
    }

    LaunchedEffect(outputState?.isWindowClosed, targetHwnd) {
        if (outputState?.isWindowClosed == true || targetHwnd == null) {
            showKeyboard = false
            isSubmittingText = false
        }
    }

    fun updateZoomAndClamp(newZoom: Float, nextPanX: Float = panX, nextPanY: Float = panY) {
        val clampedZoom = newZoom.coerceIn(1f, 4f)
        zoom = clampedZoom
        if (clampedZoom <= 1.01f) {
            zoom = 1f
            panX = 0f
            panY = 0f
        } else if (viewportSize.width > 0 && viewportSize.height > 0) {
            val (cx, cy) = DesktopCoordinateMapper.clampPan(
                panX = nextPanX,
                panY = nextPanY,
                viewportWidth = viewportSize.width.toFloat(),
                viewportHeight = viewportSize.height.toFloat(),
                zoom = clampedZoom
            )
            panX = cx
            panY = cy
        }
    }

    fun releaseHeldModifiers() {
        val hwnd = targetHwnd ?: return
        val active = heldModifiers
        if (active.isEmpty()) return
        heldModifiers = emptySet()
        active.forEach { mod ->
            onSendWindowKeyRelease(hwnd, targetAppId, mod) { }
        }
    }

    fun handleStopAndExit() {
        if (exitedExplicitly) return
        exitedExplicitly = true
        context.findLiveAppActivity()?.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
        releaseHeldModifiers()
        onExitLiveApp(true)
    }

    BackHandler {
        handleStopAndExit()
    }

    DisposableEffect(Unit) {
        onDispose {
            context.findLiveAppActivity()?.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
            if (!exitedExplicitly) {
                releaseHeldModifiers()
                onExitLiveApp(true)
            }
        }
    }

    fun submitTextBuffer() {
        val hwnd = targetHwnd ?: return
        if (!isSessionActive || isSubmittingText || outputState.isSendingInput) return
        val payload = textBuffer
        if (payload.isEmpty()) return
        isSubmittingText = true
        localErrorMessage = null
        onClearInputError()
        onSendWindowText(hwnd, targetAppId, payload) { result ->
            isSubmittingText = false
            if (result.ok) {
                // Clear ONLY after PC Agent acknowledgement succeeds; preserve any newer characters typed while in-flight
                textBuffer = if (textBuffer == payload) "" else textBuffer.removePrefix(payload)
                localErrorMessage = null
            } else {
                localErrorMessage = result.errorMessage ?: "Failed to deliver text to target window."
            }
        }
    }

    fun dispatchKeyOrCombo(protocolKey: String) {
        val hwnd = targetHwnd ?: return
        if (!isSessionActive) return
        localErrorMessage = null
        onClearInputError()
        if (heldModifiers.isNotEmpty()) {
            val combo = (heldModifiers.toList() + protocolKey).joinToString("+")
            onSendWindowShortcut(hwnd, targetAppId, combo) { res ->
                if (!res.ok) {
                    localErrorMessage = res.errorMessage ?: "Failed to send $combo."
                }
            }
            releaseHeldModifiers()
        } else {
            onSendWindowKeyPress(hwnd, targetAppId, protocolKey, false) { res ->
                if (!res.ok) {
                    localErrorMessage = res.errorMessage ?: "Failed to send $protocolKey."
                }
            }
        }
    }

    fun toggleModifier(modKey: String) {
        val hwnd = targetHwnd ?: return
        if (!isSessionActive) return
        localErrorMessage = null
        onClearInputError()
        val currentlyHeld = modKey in heldModifiers
        if (currentlyHeld) {
            heldModifiers = heldModifiers - modKey
            onSendWindowKeyRelease(hwnd, targetAppId, modKey) { res ->
                if (!res.ok) {
                    localErrorMessage = res.errorMessage ?: "Failed to release $modKey."
                }
            }
        } else {
            heldModifiers = heldModifiers + modKey
            onSendWindowKeyPress(hwnd, targetAppId, modKey, true) { res ->
                if (!res.ok) {
                    heldModifiers = heldModifiers - modKey
                    localErrorMessage = res.errorMessage ?: "Failed to hold $modKey."
                }
            }
        }
    }

    val imageW = windowVideoState?.widthPx?.takeIf { it > 0 }
        ?: liveFrame?.widthPx?.takeIf { it > 0 }
        ?: activeBitmap?.width
        ?: outputState?.screenshotWidthPx
        ?: 0
    val imageH = windowVideoState?.heightPx?.takeIf { it > 0 }
        ?: liveFrame?.heightPx?.takeIf { it > 0 }
        ?: activeBitmap?.height
        ?: outputState?.screenshotHeightPx
        ?: 0
    val winLeft = liveFrame?.windowLeft ?: outputState?.windowLeft
    val winTop = liveFrame?.windowTop ?: outputState?.windowTop
    val winWidth = liveFrame?.windowWidth ?: outputState?.windowWidth
    val winHeight = liveFrame?.windowHeight ?: outputState?.windowHeight

    @Composable
    fun LiveViewportPane(viewportModifier: Modifier) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = viewportModifier
                .background(Color(0xFF0A0D12))
                .clipToBounds()
                .onSizeChanged { newSize ->
                    viewportSize = newSize
                    if (zoom > 1.01f && newSize.width > 0 && newSize.height > 0) {
                        val (cx, cy) = DesktopCoordinateMapper.clampPan(
                            panX = panX,
                            panY = panY,
                            viewportWidth = newSize.width.toFloat(),
                            viewportHeight = newSize.height.toFloat(),
                            zoom = zoom
                        )
                        panX = cx
                        panY = cy
                    }
                }
                .pointerInput(targetHwnd, targetAppId, imageW, imageH, winLeft, winTop, winWidth, winHeight, isSessionActive) {
                    detectTapGestures(
                        onTap = { offset ->
                            val hwnd = targetHwnd ?: return@detectTapGestures
                            if (!isSessionActive || viewportSize.width <= 0 || viewportSize.height <= 0) {
                                return@detectTapGestures
                            }
                            val mapping = DesktopCoordinateMapper.mapTouchToWindow(
                                touchX = offset.x,
                                touchY = offset.y,
                                viewportWidth = viewportSize.width.toFloat(),
                                viewportHeight = viewportSize.height.toFloat(),
                                imageWidth = imageW,
                                imageHeight = imageH,
                                windowLeft = winLeft,
                                windowTop = winTop,
                                windowWidth = winWidth,
                                windowHeight = winHeight,
                                zoom = zoom,
                                panX = panX,
                                panY = panY
                            ) ?: return@detectTapGestures
                            tapMarkerOffset = offset
                            localErrorMessage = null
                            onClearInputError()
                            onTouchWindow(hwnd, targetAppId, mapping, false) { res ->
                                if (!res.ok) {
                                    localErrorMessage = res.errorMessage ?: "Touch-to-focus click failed."
                                }
                            }
                        },
                        onDoubleTap = { offset ->
                            val hwnd = targetHwnd ?: return@detectTapGestures
                            if (!isSessionActive || viewportSize.width <= 0 || viewportSize.height <= 0) {
                                return@detectTapGestures
                            }
                            val mapping = DesktopCoordinateMapper.mapTouchToWindow(
                                touchX = offset.x,
                                touchY = offset.y,
                                viewportWidth = viewportSize.width.toFloat(),
                                viewportHeight = viewportSize.height.toFloat(),
                                imageWidth = imageW,
                                imageHeight = imageH,
                                windowLeft = winLeft,
                                windowTop = winTop,
                                windowWidth = winWidth,
                                windowHeight = winHeight,
                                zoom = zoom,
                                panX = panX,
                                panY = panY
                            ) ?: return@detectTapGestures
                            tapMarkerOffset = offset
                            localErrorMessage = null
                            onClearInputError()
                            onTouchWindow(hwnd, targetAppId, mapping, true) { res ->
                                if (!res.ok) {
                                    localErrorMessage = res.errorMessage ?: "Double-click failed."
                                }
                            }
                        }
                    )
                }
                .pointerInput(targetHwnd, targetAppId, isSessionActive) {
                    awaitEachGesture {
                        awaitFirstDown(requireUnconsumed = false)
                        var scrollAccumX = 0f
                        var scrollAccumY = 0f
                        val touchSlop = viewConfiguration.touchSlop
                        var dragStarted = false
                        var totalSingleDelta = 0f

                        while (true) {
                            val event = awaitPointerEvent()
                            val activeChanges = event.changes.filter { it.pressed }
                            if (activeChanges.isEmpty()) break

                            if (activeChanges.size >= 2) {
                                val zoomChange = event.calculateZoom()
                                val panChange = event.calculatePan()
                                val pinchDelta = abs(zoomChange - 1f) * event.calculateCentroidSize(useCurrent = true)
                                if (abs(zoomChange - 1f) > 0.02f || pinchDelta > 4f) {
                                    updateZoomAndClamp(zoom * zoomChange, panX + panChange.x, panY + panChange.y)
                                    activeChanges.forEach { it.consume() }
                                } else if (panChange != Offset.Zero) {
                                    // 2-finger parallel drag scrolls the active PC window cleanly
                                    scrollAccumX += panChange.x
                                    scrollAccumY += panChange.y
                                    val notchesX = (scrollAccumX / 28f).toInt()
                                    val notchesY = (scrollAccumY / 28f).toInt()
                                    if ((notchesX != 0 || notchesY != 0) && isSessionActive && targetHwnd != null) {
                                        scrollAccumX -= notchesX * 28f
                                        scrollAccumY -= notchesY * 28f
                                        onScrollWindow(targetHwnd, targetAppId, notchesY, notchesX) { res ->
                                            if (!res.ok) {
                                                localErrorMessage = res.errorMessage
                                            }
                                        }
                                    }
                                    activeChanges.forEach { it.consume() }
                                }
                            } else if (zoom > 1.01f) {
                                val panChange = event.calculatePan()
                                totalSingleDelta += panChange.getDistance()
                                if (dragStarted || totalSingleDelta > touchSlop) {
                                    dragStarted = true
                                    updateZoomAndClamp(zoom, panX + panChange.x, panY + panChange.y)
                                    activeChanges.forEach { it.consume() }
                                }
                            }
                        }
                    }
                }
                .testTag("live_app_viewport")
        ) {
            when {
                outputState == null -> {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(20.dp)
                    ) {
                        Text(
                            text = "No Application Selected",
                            style = MaterialTheme.typography.titleMedium,
                            color = Color.White
                        )
                        OutlinedButton(onClick = { handleStopAndExit() }) {
                            Text("Exit")
                        }
                    }
                }

                outputState.isWindowClosed -> {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier
                            .padding(20.dp)
                            .testTag("live_app_closed_state")
                    ) {
                        Icon(
                            imageVector = NexusIcons.ErrorOutline,
                            contentDescription = "Window closed",
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(36.dp)
                        )
                        Text(
                            text = "Application Window Closed",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = Color.White
                        )
                        Text(
                            text = outputState.windowUnavailableReason
                                ?: "This window closed on the PC. Return to Apps or relaunch it.",
                            style = MaterialTheme.typography.bodySmall,
                            color = Color.White.copy(alpha = 0.80f)
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(
                                onClick = {
                                    exitedExplicitly = true
                                    onExitLiveApp(true)
                                    onBackToApps()
                                },
                                modifier = Modifier.heightIn(min = 48.dp)
                            ) {
                                Text("Back to Apps")
                            }
                            if (!outputState.appId.isNullOrBlank()) {
                                Button(
                                    onClick = { onRelaunchApp(outputState.appId) },
                                    enabled = isSessionActive,
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Relaunch")
                                }
                            }
                        }
                    }
                }

                showLiveVideoSurface || activeBitmap != null -> {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier.fillMaxSize()
                    ) {
                        if (showLiveVideoSurface) {
                            val surfaceW = windowVideoState?.widthPx?.takeIf { it > 0 }
                                ?: imageW.takeIf { it > 0 }
                                ?: 1280
                            val surfaceH = windowVideoState?.heightPx?.takeIf { it > 0 }
                                ?: imageH.takeIf { it > 0 }
                                ?: 720
                            H264VideoSurface(
                                videoWidth = surfaceW,
                                videoHeight = surfaceH,
                                zoom = zoom,
                                panX = panX,
                                panY = panY,
                                onSurfaceAvailable = onAttachVideoSurface!!,
                                onSurfaceDestroyed = { onDetachVideoSurface?.invoke() },
                                testTag = "live_app_h264_video_surface"
                            )
                        }
                        if (!hasLiveVideoRendered && activeBitmap != null) {
                            Image(
                                bitmap = activeBitmap,
                                contentDescription = "Live stream of ${outputState.appName}",
                                contentScale = ContentScale.Fit,
                                modifier = Modifier
                                    .fillMaxSize()
                                    .graphicsLayer {
                                        scaleX = zoom
                                        scaleY = zoom
                                        translationX = panX
                                        translationY = panY
                                    }
                                    .testTag("live_app_image")
                            )
                        } else if (!hasLiveVideoRendered && activeBitmap == null) {
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                                modifier = Modifier.padding(20.dp)
                            ) {
                                CircularProgressIndicator(
                                    color = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(32.dp)
                                )
                                Text(
                                    text = "Streaming ${outputState.appName.ifBlank { "application" }}...",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = Color.White
                                )
                            }
                        }
                    }
                }

                else -> {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.padding(20.dp)
                    ) {
                        CircularProgressIndicator(
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(32.dp)
                        )
                        Text(
                            text = "Streaming ${outputState.appName.ifBlank { "application" }}...",
                            style = MaterialTheme.typography.bodyMedium,
                            color = Color.White
                        )
                    }
                }
            }

            // Compact Zoom HUD when window stream is visible
            if ((hasLiveVideoRendered || activeBitmap != null) && outputState?.isWindowClosed != true) {
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.82f),
                    border = BorderStroke(0.5.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(8.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 2.dp)
                    ) {
                        IconButton(
                            onClick = { updateZoomAndClamp(zoom - 0.5f) },
                            enabled = zoom > 1.01f,
                            modifier = Modifier
                                .size(34.dp)
                                .testTag("live_app_zoom_out")
                        ) {
                            Icon(NexusIcons.Remove, contentDescription = "Zoom out", modifier = Modifier.size(16.dp))
                        }
                        OutlinedButton(
                            onClick = { updateZoomAndClamp(1f, 0f, 0f) },
                            border = null,
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp),
                            modifier = Modifier
                                .heightIn(min = 32.dp)
                                .testTag("live_app_zoom_reset")
                        ) {
                            Text(
                                text = "${"%.1f".format(zoom)}x",
                                fontFamily = MonoFontFamily,
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                        IconButton(
                            onClick = { updateZoomAndClamp(zoom + 0.5f) },
                            enabled = zoom < 4f,
                            modifier = Modifier
                                .size(34.dp)
                                .testTag("live_app_zoom_in")
                        ) {
                            Icon(Icons.Default.Add, contentDescription = "Zoom in", modifier = Modifier.size(16.dp))
                        }
                    }
                }
            }

            // Subtle tap-to-focus feedback ring
            tapMarkerOffset?.let { pt ->
                val ringColor = MaterialTheme.colorScheme.primary
                Canvas(modifier = Modifier.fillMaxSize()) {
                    drawCircle(
                        color = ringColor.copy(alpha = 0.85f),
                        radius = 18.dp.toPx(),
                        center = pt,
                        style = Stroke(width = 2.5.dp.toPx())
                    )
                    drawCircle(
                        color = ringColor.copy(alpha = 0.25f),
                        radius = 10.dp.toPx(),
                        center = pt
                    )
                }
            }
        }
    }

    @Composable
    fun RemoteKeyboardDockPane(dockModifier: Modifier, allowVerticalScroll: Boolean) {
        Surface(
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 4.dp,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            modifier = dockModifier.testTag("live_app_keyboard_dock")
        ) {
            val contentColModifier = if (allowVerticalScroll) {
                Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 10.dp, vertical = 8.dp)
            } else {
                Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 10.dp, vertical = 8.dp)
            }
            Column(
                modifier = contentColModifier,
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                // 1. Text input + ack-gated Send + Close
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = textBuffer,
                        onValueChange = { updated -> textBuffer = updated },
                        enabled = isSessionActive,
                        placeholder = {
                            Text(
                                "Type into ${outputState?.appName?.ifBlank { "app" } ?: "app"}...",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        },
                        singleLine = false,
                        maxLines = 2,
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
                                } else if (textBuffer.isNotEmpty()) {
                                    submitTextBuffer()
                                } else {
                                    dispatchKeyOrCombo("enter")
                                }
                            }
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .onPreviewKeyEvent { event ->
                                if (!isSessionActive || event.type != KeyEventType.KeyDown) {
                                    return@onPreviewKeyEvent false
                                }
                                when (event.key) {
                                    Key.Backspace -> if (textBuffer.isEmpty()) {
                                        dispatchKeyOrCombo("backspace")
                                        true
                                    } else false
                                    Key.Delete -> if (textBuffer.isEmpty()) {
                                        dispatchKeyOrCombo("delete")
                                        true
                                    } else false
                                    Key.Enter, Key.NumPadEnter -> {
                                        suppressNextImeSend = true
                                        if (textBuffer.isNotEmpty()) {
                                            submitTextBuffer()
                                        } else {
                                            dispatchKeyOrCombo("enter")
                                        }
                                        true
                                    }
                                    else -> false
                                }
                            }
                            .testTag("live_app_text_input")
                    )

                    val busySending = isSubmittingText || outputState?.isSendingInput == true
                    Button(
                        onClick = { submitTextBuffer() },
                        enabled = isSessionActive && textBuffer.isNotEmpty() && !busySending,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("live_app_send_button")
                    ) {
                        if (busySending) {
                            CircularProgressIndicator(
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.size(18.dp)
                            )
                        } else {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.Send,
                                contentDescription = "Send text to application window",
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }

                    IconButton(
                        onClick = { showKeyboard = false },
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("live_app_keyboard_close")
                    ) {
                        Icon(
                            imageVector = Icons.Default.Close,
                            contentDescription = "Close keyboard panel"
                        )
                    }
                }

                // 2. Essential Keys Row (Enter, Bksp, Tab, Esc + Modifiers + Shortcuts Collapse Toggle)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    listOf(
                        Triple("Enter", "enter", "live_app_key_enter"),
                        Triple("Bksp", "backspace", "live_app_key_backspace"),
                        Triple("Del", "delete", "live_app_key_delete"),
                        Triple("Tab", "tab", "live_app_key_tab"),
                        Triple("Esc", "esc", "live_app_key_esc")
                    ).forEach { (label, protocolKey, tag) ->
                        OutlinedButton(
                            onClick = { dispatchKeyOrCombo(protocolKey) },
                            enabled = isSessionActive,
                            shape = RoundedCornerShape(8.dp),
                            contentPadding = PaddingValues(horizontal = 11.dp, vertical = 6.dp),
                            modifier = Modifier
                                .heightIn(min = 42.dp)
                                .testTag(tag)
                        ) {
                            Text(label, maxLines = 1, style = MaterialTheme.typography.labelMedium)
                        }
                    }

                    listOf(
                        Triple("Ctrl", "ctrl", "live_app_mod_ctrl"),
                        Triple("Alt", "alt", "live_app_mod_alt"),
                        Triple("Shift", "shift", "live_app_mod_shift"),
                        Triple("Win", "win", "live_app_mod_win")
                    ).forEach { (label, key, tag) ->
                        val isHeld = key in heldModifiers
                        FilterChip(
                            selected = isHeld,
                            onClick = { toggleModifier(key) },
                            enabled = isSessionActive,
                            label = { Text(label, maxLines = 1) },
                            modifier = Modifier.testTag(tag)
                        )
                    }

                    FilterChip(
                        selected = shortcutsExpanded,
                        onClick = { shortcutsExpanded = !shortcutsExpanded },
                        label = { Text("Shortcuts", maxLines = 1) },
                        trailingIcon = {
                            Icon(
                                imageVector = if (shortcutsExpanded) NexusIcons.ExpandLess else NexusIcons.ExpandMore,
                                contentDescription = if (shortcutsExpanded) "Collapse shortcuts" else "Expand shortcuts",
                                modifier = Modifier.size(16.dp)
                            )
                        },
                        modifier = Modifier.testTag("live_app_shortcuts_toggle")
                    )
                }

                // 3. Collapsible Shortcuts & Navigation Keys (Ctrl+A/C/V/X/Z/S + Del + Arrows)
                AnimatedVisibility(
                    visible = shortcutsExpanded,
                    enter = expandVertically() + fadeIn(),
                    exit = shrinkVertically() + fadeOut()
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            listOf(
                                "Ctrl+A" to "live_app_shortcut_ctrl_a",
                                "Ctrl+C" to "live_app_shortcut_ctrl_c",
                                "Ctrl+V" to "live_app_shortcut_ctrl_v",
                                "Ctrl+X" to "live_app_shortcut_ctrl_x",
                                "Ctrl+Z" to "live_app_shortcut_ctrl_z",
                                "Ctrl+S" to "live_app_shortcut_ctrl_s"
                            ).forEach { (combo, tag) ->
                                AssistChip(
                                    onClick = {
                                        val hwnd = targetHwnd ?: return@AssistChip
                                        localErrorMessage = null
                                        onClearInputError()
                                        onSendWindowShortcut(hwnd, targetAppId, combo) { res ->
                                            if (!res.ok) {
                                                localErrorMessage = res.errorMessage ?: "Failed to send $combo."
                                            }
                                        }
                                    },
                                    enabled = isSessionActive,
                                    label = { Text(combo, maxLines = 1) },
                                    modifier = Modifier.testTag(tag)
                                )
                            }
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            listOf(
                                Triple("←", "left", "live_app_key_left"),
                                Triple("↑", "up", "live_app_key_up"),
                                Triple("↓", "down", "live_app_key_down"),
                                Triple("→", "right", "live_app_key_right")
                            ).forEach { (label, protocolKey, tag) ->
                                OutlinedButton(
                                    onClick = { dispatchKeyOrCombo(protocolKey) },
                                    enabled = isSessionActive,
                                    shape = RoundedCornerShape(8.dp),
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                    modifier = Modifier
                                        .heightIn(min = 42.dp)
                                        .testTag(tag)
                                ) {
                                    Text(label, maxLines = 1, style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(Color(0xFF0A0D12))
            .windowInsetsPadding(WindowInsets.safeDrawing)
            .imePadding()
            .testTag("live_app_screen")
    ) {
        // Compact Fullscreen Top Control Bar
        Surface(
            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.96f),
            tonalElevation = 2.dp,
            border = BorderStroke(0.5.dp, MaterialTheme.colorScheme.outlineVariant),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("live_app_top_bar")
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 10.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = outputState?.appName?.ifBlank { "Live App" } ?: "Live App",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.testTag("live_app_title")
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        StatusPill(
                            label = when {
                                outputState?.isWindowClosed == true -> "CLOSED"
                                outputState?.isLiveStreaming == true -> "LIVE"
                                else -> "CONNECTING"
                            },
                            tone = when {
                                outputState?.isWindowClosed == true -> BadgeTone.ERROR
                                outputState?.isLiveStreaming == true -> BadgeTone.SUCCESS
                                else -> BadgeTone.INFO
                            }
                        )
                        targetHwnd?.let { hwnd ->
                            val effectiveFps = windowVideoState?.takeIf { it.isStreaming || it.hasRenderedVideoFrame }
                                ?.renderedFps
                                ?: windowMetrics?.renderedFps
                                ?: 0.0
                            val metricsSuffix = buildString {
                                if (windowVideoState != null && (windowVideoState.isStreaming || windowVideoState.hasRenderedVideoFrame)) {
                                    append(" • H.264")
                                }
                                if (effectiveFps >= 1.0) {
                                    append(" • ${effectiveFps.roundToInt()} FPS")
                                }
                                if (windowVideoState == null && windowMetrics != null && windowMetrics.avgEndToEndPipelineMs > 0.0) {
                                    append(" • ${windowMetrics.avgEndToEndPipelineMs.roundToInt()} ms")
                                }
                            }
                            Text(
                                text = "HWND $hwnd$metricsSuffix",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = MonoFontFamily,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.testTag("live_app_metrics_pill")
                            )
                        }
                    }
                }

                // Orientation lock cycle (Auto -> Port -> Land)
                OutlinedButton(
                    onClick = { orientationMode = orientationMode.next() },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .testTag("live_app_orientation_toggle")
                ) {
                    Icon(
                        imageVector = NexusIcons.ScreenRotation,
                        contentDescription = "Cycle orientation mode",
                        modifier = Modifier.size(15.dp)
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = orientationMode.label,
                        style = MaterialTheme.typography.labelSmall,
                        maxLines = 1
                    )
                }

                // In-screen Keyboard Toggle (opens/closes without stopping live stream)
                IconButton(
                    onClick = { showKeyboard = !showKeyboard },
                    enabled = isSessionActive && targetHwnd != null,
                    modifier = Modifier
                        .size(48.dp)
                        .testTag("live_app_keyboard_toggle")
                ) {
                    Icon(
                        imageVector = if (showKeyboard) NexusIcons.KeyboardHide else NexusIcons.Keyboard,
                        contentDescription = if (showKeyboard) "Hide remote keyboard" else "Show remote keyboard",
                        tint = if (showKeyboard) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface
                    )
                }

                IconButton(
                    onClick = onRefreshSnapshot,
                    enabled = isSessionActive && targetHwnd != null,
                    modifier = Modifier
                        .size(48.dp)
                        .testTag("live_app_refresh_button")
                ) {
                    Icon(
                        imageVector = Icons.Default.Refresh,
                        contentDescription = "Refresh live app frame",
                        tint = MaterialTheme.colorScheme.onSurface
                    )
                }

                Button(
                    onClick = { handleStopAndExit() },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    ),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .testTag("live_app_stop_exit_button")
                ) {
                    Icon(
                        imageVector = NexusIcons.Stop,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(4.dp))
                    Text("Stop Live", maxLines = 1)
                }
            }
        }

        // Inline delivery error banner (visible even when keyboard dock is collapsed)
        if (!activeError.isNullOrBlank()) {
            Surface(
                color = MaterialTheme.colorScheme.errorContainer,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("live_app_keyboard_error")
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = NexusIcons.ErrorOutline,
                        contentDescription = "Input delivery error",
                        tint = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = activeError,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(
                        onClick = {
                            localErrorMessage = null
                            onClearInputError()
                        },
                        modifier = Modifier.size(36.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.Close,
                            contentDescription = "Dismiss error",
                            tint = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }
        }

        // Responsive Split: Portrait (50% app / 50% keyboard below) vs Landscape (maximized app + docked side panel)
        BoxWithConstraints(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
        ) {
            val availableWidth = maxWidth
            val isLandscapeLayout = availableWidth > maxHeight
            val keyboardVisible = showKeyboard && targetHwnd != null
            if (isLandscapeLayout) {
                Row(modifier = Modifier.fillMaxSize()) {
                    LiveViewportPane(
                        viewportModifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                    )
                    if (keyboardVisible) {
                        val sideWidth = (availableWidth * 0.40f).coerceIn(270.dp, 370.dp)
                        RemoteKeyboardDockPane(
                            dockModifier = Modifier
                                .width(sideWidth)
                                .fillMaxHeight(),
                            allowVerticalScroll = true
                        )
                    }
                }
            } else {
                Column(modifier = Modifier.fillMaxSize()) {
                    if (keyboardVisible) {
                        LiveViewportPane(
                            viewportModifier = Modifier
                                .weight(0.52f)
                                .fillMaxWidth()
                        )
                        RemoteKeyboardDockPane(
                            dockModifier = Modifier
                                .weight(0.48f)
                                .fillMaxWidth(),
                            allowVerticalScroll = true
                        )
                    } else {
                        LiveViewportPane(
                            viewportModifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                        )
                    }
                }
            }
        }
    }
}
