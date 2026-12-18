package com.example.ui.screens

import android.graphics.BitmapFactory
import android.view.Surface
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import com.example.ui.theme.NexusIcons
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.foundation.horizontalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.control.DecodedDesktopFrame
import com.example.control.DesktopCoordinateMapper
import com.example.control.FramePipelineMetrics
import com.example.control.LiveVideoStreamState
import com.example.control.WindowTouchMapping
import com.example.data.AppOutputMode
import com.example.data.AppOutputViewerState
import com.example.data.RemoteWindowInfo
import com.example.ui.components.BadgeTone
import com.example.ui.components.H264VideoSurface
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatTimestamp
import com.example.ui.theme.MonoFontFamily
import com.example.ui.theme.nexusSuccessColor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import kotlin.math.roundToInt

/**
 * NEXUS 296 Dual-Mode Application Output Viewer.
 *
 * Strictly reflects the actual output mode reported by the PC Agent:
 * - TEXT mode: Incremental stdout & stderr, execution status, exit code, and task cancellation.
 * - SCREENSHOT mode: On-demand static window snapshot with Refresh button, capture timestamp,
 *   live window stream metrics, and multi-window switching. Never falls back to full desktop.
 */
@Composable
fun AppOutputViewerScreen(
    outputState: AppOutputViewerState?,
    isSessionActive: Boolean,
    onRefreshScreenshot: () -> Unit,
    onCancelTask: () -> Unit,
    onCloseViewer: () -> Unit,
    modifier: Modifier = Modifier,
    renderedFrameFlow: StateFlow<DecodedDesktopFrame?>? = null,
    windowMetricsFlow: StateFlow<FramePipelineMetrics>? = null,
    matchingWindows: List<RemoteWindowInfo> = emptyList(),
    onSwitchWindow: (RemoteWindowInfo) -> Unit = {},
    onOpenLiveApp: () -> Unit = {},
    onTouchWindow: (hwnd: Long, appId: String?, mapping: WindowTouchMapping, doubleClick: Boolean) -> Unit = { _, _, _, _ -> },
    @Suppress("UNUSED_PARAMETER") onToggleLiveStream: () -> Unit = {},
    @Suppress("UNUSED_PARAMETER") onSendWindowText: (hwnd: Long, appId: String?, text: String) -> Unit = { _, _, _ -> },
    @Suppress("UNUSED_PARAMETER") onSendWindowKeyPress: (hwnd: Long, appId: String?, key: String) -> Unit = { _, _, _ -> },
    @Suppress("UNUSED_PARAMETER") onSendWindowShortcut: (hwnd: Long, appId: String?, combo: String) -> Unit = { _, _, _ -> },
    onBackToApps: () -> Unit = {},
    onRelaunchApp: (appId: String) -> Unit = {},
    @Suppress("UNUSED_PARAMETER") onOpenLiveDesktop: () -> Unit = {},
    videoStateFlow: StateFlow<LiveVideoStreamState>? = null,
    onAttachVideoSurface: ((Surface) -> Unit)? = null,
    onDetachVideoSurface: (() -> Unit)? = null
) {
    val clipboardManager = LocalClipboardManager.current
    var copiedOutput by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose { onCloseViewer() }
    }

    if (outputState == null) {
        Box(
            modifier = modifier
                .fillMaxSize()
                .padding(16.dp)
                .testTag("app_output_empty_screen"),
            contentAlignment = Alignment.Center
        ) {
            TechCard {
                Text(
                    text = "No Application Selected",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Open or launch an application from the Apps screen to inspect its text output or window screenshot.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        return
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp)
            .testTag("app_output_viewer_screen"),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Header with App Name, Mode Pill, and Status
        SectionHeader(
            title = outputState.appName.ifBlank { outputState.appId ?: "Application Output" },
            subtitle = buildString {
                outputState.appId?.let { append("app_id: $it") }
                outputState.hwnd?.let {
                    if (isNotEmpty()) append(" • ")
                    append("HWND $it")
                }
                outputState.taskId?.let {
                    if (isNotEmpty()) append(" • ")
                    append("Task $it")
                }
            }.ifBlank { "PC Application Output Viewer" },
            trailing = {
                val modeLabel = when {
                    outputState.isWindowClosed -> "CLOSED"
                    outputState.mode == AppOutputMode.TEXT -> "TEXT"
                    outputState.mode == AppOutputMode.SCREENSHOT && outputState.isLiveStreaming -> "APP STREAM"
                    outputState.mode == AppOutputMode.SCREENSHOT -> "APP WINDOW"
                    else -> "PENDING"
                }
                StatusPill(
                    label = modeLabel,
                    tone = when {
                        outputState.isWindowClosed -> BadgeTone.WARNING
                        outputState.mode == AppOutputMode.TEXT -> BadgeTone.INFO
                        outputState.mode == AppOutputMode.SCREENSHOT -> BadgeTone.SUCCESS
                        else -> BadgeTone.NEUTRAL
                    },
                    modifier = Modifier.testTag("app_output_mode_pill")
                )
            }
        )

        // Error Banner (if any)
        if (!outputState.errorMessage.isNullOrBlank()) {
            Surface(
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.errorContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.55f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("app_output_error_banner")
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = NexusIcons.ErrorOutline,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.size(20.dp)
                    )
                    Text(
                        text = outputState.errorMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        when (outputState.mode) {
            AppOutputMode.TEXT -> {
                val isRunning = outputState.executionStatus.equals("RUNNING", ignoreCase = true)
                val statusTone = when (outputState.executionStatus.uppercase()) {
                    "COMPLETED", "SUCCESS" -> if (outputState.exitCode == null || outputState.exitCode == 0) BadgeTone.SUCCESS else BadgeTone.WARNING
                    "RUNNING" -> BadgeTone.INFO
                    "CANCELLED" -> BadgeTone.WARNING
                    "FAILED", "ERROR", "TIMEOUT" -> BadgeTone.ERROR
                    else -> BadgeTone.NEUTRAL
                }

                // Execution Status & Exit Code Summary Card
                TechCard(modifier = Modifier.testTag("app_output_text_status_card")) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = NexusIcons.Terminal,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp)
                            )
                            Text(
                                text = "Execution Status",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            StatusPill(
                                label = outputState.executionStatus,
                                tone = statusTone,
                                modifier = Modifier.testTag("app_output_exec_status_pill")
                            )
                            outputState.exitCode?.let { code ->
                                StatusPill(
                                    label = "Exit $code",
                                    tone = if (code == 0) BadgeTone.SUCCESS else BadgeTone.ERROR,
                                    showDot = false,
                                    modifier = Modifier.testTag("app_output_exit_code_pill")
                                )
                            }
                        }
                    }

                    if (isRunning) {
                        Spacer(modifier = Modifier.height(10.dp))
                        LinearProgressIndicator(
                            modifier = Modifier.fillMaxWidth(),
                            color = MaterialTheme.colorScheme.primary
                        )
                    }

                    if (!outputState.statusNote.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = outputState.statusNote,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (isRunning && !outputState.taskId.isNullOrBlank()) {
                            Button(
                                onClick = onCancelTask,
                                enabled = isSessionActive,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.error,
                                    contentColor = MaterialTheme.colorScheme.onError
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("app_output_cancel_button")
                            ) {
                                Icon(NexusIcons.Stop, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Cancel Execution")
                            }
                        }

                        val combinedText = remember(outputState.stdout, outputState.stderr) {
                            buildString {
                                if (outputState.stdout.isNotBlank()) append(outputState.stdout)
                                if (outputState.stderr.isNotBlank()) {
                                    if (isNotEmpty()) append("\n")
                                    append(outputState.stderr)
                                }
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                if (combinedText.isNotBlank()) {
                                    clipboardManager.setText(AnnotatedString(combinedText))
                                    copiedOutput = true
                                }
                            },
                            enabled = combinedText.isNotBlank(),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("app_output_copy_button")
                        ) {
                            Icon(
                                NexusIcons.ContentCopy,
                                contentDescription = null,
                                tint = if (copiedOutput) nexusSuccessColor() else MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(if (copiedOutput) "Copied" else "Copy Output")
                        }
                    }
                }

                // STDOUT Stream Card
                TechCard(contentPadding = PaddingValues(12.dp)) {
                    Text(
                        text = "STDOUT",
                        fontFamily = MonoFontFamily,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Surface(
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        SelectionContainer {
                            Text(
                                text = outputState.stdout.ifBlank {
                                    if (isRunning) "Waiting for stdout..." else "(no stdout output)"
                                },
                                fontFamily = MonoFontFamily,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (outputState.stdout.isNotBlank()) {
                                    MaterialTheme.colorScheme.onSurface
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                modifier = Modifier
                                    .padding(12.dp)
                                    .testTag("app_output_stdout_text")
                            )
                        }
                    }
                }

                // STDERR Stream Card
                TechCard(
                    borderColor = if (outputState.stderr.isNotBlank()) {
                        MaterialTheme.colorScheme.error.copy(alpha = 0.55f)
                    } else {
                        MaterialTheme.colorScheme.outline
                    },
                    contentPadding = PaddingValues(12.dp)
                ) {
                    Text(
                        text = "STDERR",
                        fontFamily = MonoFontFamily,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.error
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Surface(
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        SelectionContainer {
                            Text(
                                text = outputState.stderr.ifBlank { "(no stderr output)" },
                                fontFamily = MonoFontFamily,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (outputState.stderr.isNotBlank()) {
                                    MaterialTheme.colorScheme.error
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                modifier = Modifier
                                    .padding(12.dp)
                                    .testTag("app_output_stderr_text")
                            )
                        }
                    }
                }
            }

            AppOutputMode.SCREENSHOT -> {
                val hasValidWindow = !outputState.isWindowClosed && (outputState.hwnd ?: 0L) > 0L
                val targetHwnd = outputState.hwnd?.takeIf { it > 0L && !outputState.isWindowClosed }
                val rawLiveFrame = renderedFrameFlow?.collectAsStateWithLifecycle()?.value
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
                val liveImageBitmap = liveFrame?.bitmap
                val decodedScreenshot by produceState<ImageBitmap?>(
                    initialValue = null,
                    key1 = outputState.hwnd,
                    key2 = outputState.screenshotBytes,
                    key3 = outputState.lastCapturedAtMs
                ) {
                    val bytes = outputState.screenshotBytes
                    value = if (bytes == null || bytes.isEmpty()) {
                        null
                    } else {
                        withContext(Dispatchers.Default) {
                            runCatching { BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap() }.getOrNull()
                        }
                    }
                }
                val isLaunching = !outputState.isWindowClosed &&
                    !hasValidWindow &&
                    outputState.executionStatus.equals("LAUNCHING", ignoreCase = true)
                val activeBitmap = when {
                    outputState.isWindowClosed -> null
                    outputState.isLiveStreaming -> liveImageBitmap ?: decodedScreenshot
                    else -> decodedScreenshot
                }
                val hasLiveVideoRendered = isSessionActive &&
                    outputState.isLiveStreaming &&
                    hasValidWindow &&
                    windowVideoState?.hasRenderedVideoFrame == true
                val showLiveVideoSurface = isSessionActive &&
                    outputState.isLiveStreaming &&
                    hasValidWindow &&
                    onAttachVideoSurface != null
                val canToggleLive = isSessionActive && (hasValidWindow || outputState.isLiveStreaming)

                // Window Snapshot & Live Stream Controls
                TechCard(modifier = Modifier.testTag("app_output_screenshot_card")) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = when {
                                    outputState.isWindowClosed -> "Application Window Closed"
                                    isLaunching -> "Launching Application..."
                                    outputState.isLiveStreaming -> "Live Application Window"
                                    !hasValidWindow -> "Application Window Unavailable"
                                    else -> "Application Window Snapshot"
                                },
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = buildString {
                                    when {
                                        outputState.isWindowClosed -> append("Window stream stopped • Stale frames cleared")
                                        isLaunching -> append(outputState.statusNote ?: "Waiting for PC window handle (HWND)...")
                                        outputState.isLiveStreaming && windowVideoState?.hasRenderedVideoFrame == true -> {
                                            val w = windowVideoState.widthPx.takeIf { it > 0 } ?: outputState.screenshotWidthPx
                                            val h = windowVideoState.heightPx.takeIf { it > 0 } ?: outputState.screenshotHeightPx
                                            append("H.264 • ${w}×${h}")
                                            if (windowVideoState.renderedFps >= 1.0) {
                                                append(" • ${windowVideoState.renderedFps.roundToInt()} FPS")
                                            }
                                        }
                                        outputState.isLiveStreaming && liveFrame != null -> {
                                            append("Streaming • ${liveFrame.widthPx}×${liveFrame.heightPx}")
                                            if (windowMetrics != null && windowMetrics.renderedFps >= 1.0) {
                                                append(" • ${windowMetrics.renderedFps.roundToInt()} FPS")
                                            }
                                            if (windowMetrics != null && windowMetrics.avgEndToEndPipelineMs > 0.0) {
                                                append(" • ${windowMetrics.avgEndToEndPipelineMs.roundToInt()} ms")
                                            }
                                        }
                                        outputState.isLiveStreaming ->
                                            append("Waiting for app window frames (HWND ${outputState.hwnd})...")
                                        !hasValidWindow ->
                                            append("No valid window handle (HWND)")
                                        else -> {
                                            append("Last capture: ")
                                            append(formatTimestamp(outputState.lastCapturedAtMs))
                                            if (outputState.screenshotWidthPx > 0 && outputState.screenshotHeightPx > 0) {
                                                append(" • ${outputState.screenshotWidthPx}×${outputState.screenshotHeightPx}")
                                            }
                                        }
                                    }
                                },
                                fontFamily = MonoFontFamily,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.testTag("app_output_last_capture_time")
                            )
                        }
                        StatusPill(
                            label = when {
                                outputState.isWindowClosed -> "CLOSED"
                                isLaunching -> "LAUNCHING"
                                outputState.isLiveStreaming -> "LIVE"
                                !hasValidWindow -> "UNAVAILABLE"
                                else -> "Snapshot"
                            },
                            tone = when {
                                outputState.isWindowClosed -> BadgeTone.WARNING
                                isLaunching -> BadgeTone.INFO
                                outputState.isLiveStreaming -> BadgeTone.SUCCESS
                                !hasValidWindow -> BadgeTone.ERROR
                                else -> BadgeTone.NEUTRAL
                            },
                            showDot = outputState.isLiveStreaming || isLaunching
                        )
                    }

                    if (matchingWindows.size > 1 && !outputState.isWindowClosed) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState())
                                .testTag("app_output_window_switcher"),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            matchingWindows.forEach { candidate ->
                                val isCurrent = candidate.hwnd != null && candidate.hwnd == outputState.hwnd
                                OutlinedButton(
                                    onClick = { if (!isCurrent) onSwitchWindow(candidate) },
                                    border = BorderStroke(
                                        1.dp,
                                        if (isCurrent) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline
                                    ),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                    modifier = Modifier.heightIn(min = 38.dp)
                                ) {
                                    Text(
                                        text = candidate.title.ifBlank { "HWND ${candidate.hwnd}" }.take(26),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (isCurrent) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    var previewSize by remember { mutableStateOf(IntSize.Zero) }
                    val previewTargetHwnd = outputState.hwnd?.takeIf { it > 0L && !outputState.isWindowClosed }
                    val previewImgW = windowVideoState?.widthPx?.takeIf { it > 0 }
                        ?: liveFrame?.widthPx?.takeIf { it > 0 }
                        ?: activeBitmap?.width
                        ?: outputState.screenshotWidthPx
                    val previewImgH = windowVideoState?.heightPx?.takeIf { it > 0 }
                        ?: liveFrame?.heightPx?.takeIf { it > 0 }
                        ?: activeBitmap?.height
                        ?: outputState.screenshotHeightPx
                    val previewWinLeft = liveFrame?.windowLeft ?: outputState.windowLeft
                    val previewWinTop = liveFrame?.windowTop ?: outputState.windowTop
                    val previewWinWidth = liveFrame?.windowWidth ?: outputState.windowWidth
                    val previewWinHeight = liveFrame?.windowHeight ?: outputState.windowHeight

                    // Window preview frame (strictly app-window only; NEVER displays full desktop fallback)
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = Color.Black,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                        modifier = Modifier
                            .fillMaxWidth()
                            .aspectRatio(16f / 10f)
                            .clip(MaterialTheme.shapes.medium)
                            .onSizeChanged { previewSize = it }
                            .pointerInput(
                                previewTargetHwnd,
                                outputState.appId,
                                previewImgW,
                                previewImgH,
                                previewWinLeft,
                                previewWinTop,
                                previewWinWidth,
                                previewWinHeight,
                                isSessionActive
                            ) {
                                detectTapGestures(
                                    onTap = { offset ->
                                        val hwnd = previewTargetHwnd ?: return@detectTapGestures
                                        if (!isSessionActive || previewSize.width <= 0 || previewSize.height <= 0) {
                                            return@detectTapGestures
                                        }
                                        val mapping = DesktopCoordinateMapper.mapTouchToWindow(
                                            touchX = offset.x,
                                            touchY = offset.y,
                                            viewportWidth = previewSize.width.toFloat(),
                                            viewportHeight = previewSize.height.toFloat(),
                                            imageWidth = previewImgW,
                                            imageHeight = previewImgH,
                                            windowLeft = previewWinLeft,
                                            windowTop = previewWinTop,
                                            windowWidth = previewWinWidth,
                                            windowHeight = previewWinHeight
                                        ) ?: return@detectTapGestures
                                        onTouchWindow(hwnd, outputState.appId, mapping, false)
                                    }
                                )
                            }
                            .testTag("app_output_screenshot_frame")
                    ) {
                        Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize()) {
                            if (outputState.isWindowClosed) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                    modifier = Modifier
                                        .padding(16.dp)
                                        .testTag("app_output_window_closed_state")
                                ) {
                                    Icon(
                                        imageVector = NexusIcons.Stop,
                                        contentDescription = "Application window closed",
                                        tint = MaterialTheme.colorScheme.error,
                                        modifier = Modifier.size(32.dp)
                                    )
                                    Text(
                                        text = "Application Window Closed",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = Color.White
                                    )
                                    Text(
                                        text = outputState.windowUnavailableReason
                                            ?: "This application window closed on your PC. The app stream was stopped without switching to desktop.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = Color.White.copy(alpha = 0.80f)
                                    )
                                }
                            } else if (showLiveVideoSurface) {
                                val surfaceW = previewImgW.takeIf { it > 0 } ?: 1280
                                val surfaceH = previewImgH.takeIf { it > 0 } ?: 720
                                H264VideoSurface(
                                    videoWidth = surfaceW,
                                    videoHeight = surfaceH,
                                    zoom = 1f,
                                    panX = 0f,
                                    panY = 0f,
                                    onSurfaceAvailable = onAttachVideoSurface!!,
                                    onSurfaceDestroyed = { onDetachVideoSurface?.invoke() },
                                    testTag = "app_output_h264_video_surface"
                                )
                                if (!hasLiveVideoRendered && activeBitmap != null) {
                                    Image(
                                        bitmap = activeBitmap,
                                        contentDescription = "Live window stream of ${outputState.appName}",
                                        contentScale = ContentScale.Fit,
                                        modifier = Modifier.fillMaxSize()
                                    )
                                } else if (!hasLiveVideoRendered) {
                                    Column(
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                        verticalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(28.dp),
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                        Text(
                                            text = "Starting live application window stream...",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = Color.White
                                        )
                                    }
                                }
                            } else if (activeBitmap != null) {
                                Image(
                                    bitmap = activeBitmap,
                                    contentDescription = if (outputState.isLiveStreaming) {
                                        "Live window stream of ${outputState.appName}"
                                    } else {
                                        "Static screenshot of ${outputState.appName}"
                                    },
                                    contentScale = ContentScale.Fit,
                                    modifier = Modifier.fillMaxSize()
                                )
                            } else if (isLaunching) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                    modifier = Modifier
                                        .padding(16.dp)
                                        .testTag("app_output_launching_state")
                                ) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(30.dp),
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Text(
                                        text = "Waiting for ${outputState.appName.ifBlank { "application" }} window...",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = Color.White
                                    )
                                    Text(
                                        text = outputState.statusNote ?: "Detecting new window handle (HWND) on PC...",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = Color.White.copy(alpha = 0.80f)
                                    )
                                }
                            } else if (!hasValidWindow) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                    modifier = Modifier
                                        .padding(16.dp)
                                        .testTag("app_output_unavailable_state")
                                ) {
                                    Icon(
                                        imageVector = NexusIcons.ErrorOutline,
                                        contentDescription = "Window unavailable",
                                        tint = MaterialTheme.colorScheme.error,
                                        modifier = Modifier.size(32.dp)
                                    )
                                    Text(
                                        text = "Application Window Unavailable",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = Color.White
                                    )
                                    Text(
                                        text = outputState.windowUnavailableReason
                                            ?: "No valid window handle (HWND) was reported for this application.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = Color.White.copy(alpha = 0.80f)
                                    )
                                }
                            } else if (outputState.isLiveStreaming) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(28.dp),
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Text(
                                        text = "Starting live application window stream...",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = Color.White
                                    )
                                }
                            } else if (outputState.isCapturingScreenshot) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(28.dp),
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Text(
                                        text = "Capturing window snapshot...",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = Color.White
                                    )
                                }
                            } else {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                    modifier = Modifier.padding(16.dp)
                                ) {
                                    Icon(
                                        imageVector = NexusIcons.Image,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(32.dp)
                                    )
                                    Text(
                                        text = "No window frame received yet",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = Color.White
                                    )
                                }
                            }

                            if (outputState.isCapturingScreenshot && activeBitmap != null) {
                                CircularProgressIndicator(
                                    modifier = Modifier
                                        .align(Alignment.BottomEnd)
                                        .padding(12.dp)
                                        .size(20.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = when {
                            outputState.isWindowClosed ->
                                "Application window closed on the PC. Return to Applications or relaunch this app."
                            outputState.isLiveStreaming ->
                                "Application Mode: tap Live App to open fullscreen interactive streaming and keyboard controls."
                            !hasValidWindow ->
                                "Application Mode streams only the selected application window and never falls back to the full desktop."
                            else ->
                                "Application Mode preview. Tap Live App for fullscreen streaming and keyboard input, or Refresh for a snapshot."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Spacer(modifier = Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onOpenLiveApp,
                            enabled = canToggleLive,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("app_output_open_live_app")
                        ) {
                            Icon(
                                imageVector = NexusIcons.Fullscreen,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text("Live App")
                        }
                        OutlinedButton(
                            onClick = onRefreshScreenshot,
                            enabled = isSessionActive && hasValidWindow && !outputState.isCapturingScreenshot,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("app_output_refresh_screenshot")
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(if (outputState.isCapturingScreenshot) "Capturing..." else "Refresh")
                        }
                    }

                    if (outputState.isWindowClosed) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("app_output_closed_actions"),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = onBackToApps,
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("app_output_back_to_apps_button")
                            ) {
                                Text("Back to Apps")
                            }
                            Button(
                                onClick = {
                                    outputState.appId?.takeIf { it.isNotBlank() }?.let { onRelaunchApp(it) }
                                },
                                enabled = isSessionActive && !outputState.appId.isNullOrBlank(),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("app_output_relaunch_button")
                            ) {
                                Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Relaunch")
                            }
                        }
                    }
                }
            }

            AppOutputMode.UNKNOWN -> {
                TechCard(modifier = Modifier.testTag("app_output_unknown_card")) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.Info,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(22.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Output Mode Not Reported by PC Agent",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = outputState.statusNote
                                    ?: "The PC agent did not specify whether this application uses TEXT or SCREENSHOT output.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = onRefreshScreenshot,
                        enabled = isSessionActive,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("app_output_capture_fallback_button")
                    ) {
                        Icon(NexusIcons.Image, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Capture Snapshot")
                    }
                }
            }
        }
    }
}
