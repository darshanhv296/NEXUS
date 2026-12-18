package com.example.control

import android.graphics.BitmapFactory
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import com.example.protocol.ProtocolConfig
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

data class DecodedDesktopFrame(
    val frameId: String,
    val bitmap: ImageBitmap,
    val widthPx: Int,
    val heightPx: Int,
    val monitorId: String,
    val sequenceOrder: Long,
    val isDelta: Boolean,
    val decodeTimeMs: Long,
    val payloadBytes: Int,
    val updatedAtMs: Long,
    val cursorX: Int? = null,
    val cursorY: Int? = null,
    val cursorVisible: Boolean = false,
    val renderVersion: Long = 0L,
    val windowLeft: Int? = null,
    val windowTop: Int? = null,
    val windowWidth: Int? = null,
    val windowHeight: Int? = null,
    val targetHwnd: Long? = null
)

data class FramePipelineMetrics(
    val receivedFrames: Long = 0L,
    val decodedFrames: Long = 0L,
    val renderedFrames: Long = 0L,
    val droppedSupersededFrames: Long = 0L,
    val skippedDuplicateFrames: Long = 0L,
    val decodeFailedFrames: Long = 0L,
    val receivedFps: Double = 0.0,
    val renderedFps: Double = 0.0,
    val avgDecodeTimeMs: Double = 0.0,
    val avgAssemblyTimeMs: Double = 0.0,
    val avgQueueWaitMs: Double = 0.0,
    val avgDecryptValidationMs: Double = 0.0,
    val avgEndToEndPipelineMs: Double = 0.0,
    val lastChunkCount: Int = 0,
    val lastFrameBytes: Int = 0
)

/**
 * Off-Main-thread desktop frame decoder & latest-frame coalescer.
 *
 * - Runs bitmap decoding on [decodeDispatcher] (`Dispatchers.Default`), never Main.
 * - Uses a 1-slot conflated pending frame buffer so intermediate frames arriving during
 *   slow decodes are dropped *before* decoding rather than building a lag queue.
 * - Skips redundant decoding when [AssembledScreenFrame.isDuplicateOfPrevious] is true and a valid
 *   rendered frame already exists.
 * - Never drops partial chunks (only operates on complete, SHA-256-verified frames from [ScreenFrameAssembler]).
 * - Tracks received, rendered, superseded, duplicate-skipped, and failed frames separately.
 * - Stamps every emitted [DecodedDesktopFrame] with a monotonic [DecodedDesktopFrame.renderVersion]
 *   so [StateFlow] equality never suppresses Compose UI redraws.
 */
class ScreenFramePipeline(
    private val scope: CoroutineScope,
    private val decodeDispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val onDecodeFailed: (() -> Unit)? = null,
    private val decodeBitmap: (ByteArray) -> ImageBitmap? = { bytes ->
        if (!hasValidImageSignature(bytes)) {
            null
        } else {
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
        }
    }
) {
    private val pendingSlot = AtomicReference<AssembledScreenFrame?>(null)
    private val wakeChannel = Channel<Unit>(Channel.CONFLATED)

    private val _renderedFrame = MutableStateFlow<DecodedDesktopFrame?>(null)
    val renderedFrame: StateFlow<DecodedDesktopFrame?> = _renderedFrame.asStateFlow()

    private val _metrics = MutableStateFlow(FramePipelineMetrics())
    val metrics: StateFlow<FramePipelineMetrics> = _metrics.asStateFlow()

    private val receivedCount = AtomicLong(0L)
    private val decodedCount = AtomicLong(0L)
    private val renderedCount = AtomicLong(0L)
    private val renderVersionCounter = AtomicLong(0L)
    private val droppedSupersededCount = AtomicLong(0L)
    private val skippedDuplicateCount = AtomicLong(0L)
    private val decodeFailedCount = AtomicLong(0L)

    @Volatile private var lastFrameBytes: Int = 0
    @Volatile private var lastChunkCount: Int = 0
    @Volatile private var avgDecodeTimeMs: Double = 0.0
    @Volatile private var avgAssemblyTimeMs: Double = 0.0
    @Volatile private var avgQueueWaitMs: Double = 0.0
    @Volatile private var avgDecryptValidationMs: Double = 0.0
    @Volatile private var avgEndToEndPipelineMs: Double = 0.0
    @Volatile private var recvWindowStartNs: Long = System.nanoTime()
    @Volatile private var recvWindowCount: Long = 0L
    @Volatile private var currentReceivedFps: Double = 0.0
    @Volatile private var renderWindowStartNs: Long = System.nanoTime()
    @Volatile private var renderWindowCount: Long = 0L
    @Volatile private var currentRenderedFps: Double = 0.0

    fun recordDecryptValidationDurationNs(durationNs: Long) {
        val ms = durationNs.coerceAtLeast(0L) / 1_000_000.0
        avgDecryptValidationMs = if (avgDecryptValidationMs <= 0.0) ms else (avgDecryptValidationMs * 0.85 + ms * 0.15)
    }

    private val workerJob: Job = scope.launch(decodeDispatcher) {
        for (signal in wakeChannel) {
            if (!isActive) break
            drainPendingFrames()
        }
    }

    fun submitAssembledFrame(frame: AssembledScreenFrame) {
        val nowNs = System.nanoTime()
        receivedCount.incrementAndGet()
        lastFrameBytes = frame.imageBytes.size
        lastChunkCount = frame.chunkCount.coerceAtLeast(1)
        val assemblyMs = frame.assemblyDurationNs.coerceAtLeast(0L) / 1_000_000.0
        avgAssemblyTimeMs = if (avgAssemblyTimeMs <= 0.0) assemblyMs else (avgAssemblyTimeMs * 0.8 + assemblyMs * 0.2)
        updateReceivedFps(nowNs)

        val existing = _renderedFrame.value
        if (frame.isDuplicateOfPrevious && existing != null && pendingSlot.get() == null) {
            skippedDuplicateCount.incrementAndGet()
            if (frame.cursorX != existing.cursorX || frame.cursorY != existing.cursorY || frame.cursorVisible != existing.cursorVisible) {
                _renderedFrame.value = existing.copy(
                    frameId = frame.frameId,
                    sequenceOrder = frame.sequenceOrder,
                    updatedAtMs = clockMs(),
                    cursorX = frame.cursorX,
                    cursorY = frame.cursorY,
                    cursorVisible = frame.cursorVisible,
                    renderVersion = renderVersionCounter.incrementAndGet()
                )
            }
            publishMetrics()
            return
        }

        val displaced = pendingSlot.getAndSet(frame)
        if (displaced != null) {
            droppedSupersededCount.incrementAndGet()
        }
        publishMetrics()
        wakeChannel.trySend(Unit)
    }

    private fun drainPendingFrames() {
        while (true) {
            val candidate = pendingSlot.getAndSet(null) ?: break
            val t0Ns = System.nanoTime()
            val queueWaitMs = ((t0Ns - candidate.assembledAtNs).coerceAtLeast(0L)) / 1_000_000.0
            avgQueueWaitMs = if (avgQueueWaitMs <= 0.0) queueWaitMs else (avgQueueWaitMs * 0.8 + queueWaitMs * 0.2)
            val decoded = runCatching { decodeBitmap(candidate.imageBytes) }.getOrNull()
            val afterDecodeNs = System.nanoTime()
            val decodeMs = ((afterDecodeNs - t0Ns).coerceAtLeast(0L)) / 1_000_000.0

            if (decoded == null) {
                decodeFailedCount.incrementAndGet()
                runCatching { onDecodeFailed?.invoke() }
                publishMetrics()
                continue
            }

            decodedCount.incrementAndGet()
            avgDecodeTimeMs = if (avgDecodeTimeMs <= 0.0) decodeMs else (avgDecodeTimeMs * 0.8 + decodeMs * 0.2)
            val endToEndMs = (candidate.assemblyDurationNs.coerceAtLeast(0L) / 1_000_000.0) + queueWaitMs + decodeMs
            avgEndToEndPipelineMs = if (avgEndToEndPipelineMs <= 0.0) endToEndMs else (avgEndToEndPipelineMs * 0.8 + endToEndMs * 0.2)

            // If a newer valid frame already arrived while we decoded this one, discard obsolete bitmap
            if (pendingSlot.get() != null) {
                droppedSupersededCount.incrementAndGet()
                publishMetrics()
                continue
            }

            val resolvedW = candidate.widthPx.takeIf { it > 0 } ?: decoded.width
            val resolvedH = candidate.heightPx.takeIf { it > 0 } ?: decoded.height
            _renderedFrame.value = DecodedDesktopFrame(
                frameId = candidate.frameId,
                bitmap = decoded,
                widthPx = resolvedW,
                heightPx = resolvedH,
                monitorId = candidate.monitorId,
                sequenceOrder = candidate.sequenceOrder,
                isDelta = candidate.isDelta,
                decodeTimeMs = decodeMs.toLong(),
                payloadBytes = candidate.imageBytes.size,
                updatedAtMs = clockMs(),
                cursorX = candidate.cursorX,
                cursorY = candidate.cursorY,
                cursorVisible = candidate.cursorVisible,
                renderVersion = renderVersionCounter.incrementAndGet(),
                windowLeft = candidate.windowLeft,
                windowTop = candidate.windowTop,
                windowWidth = candidate.windowWidth,
                windowHeight = candidate.windowHeight,
                targetHwnd = candidate.targetHwnd
            )
            renderedCount.incrementAndGet()
            updateRenderedFps(System.nanoTime())
            publishMetrics()
        }
    }

    @Synchronized
    private fun updateReceivedFps(nowNs: Long) {
        recvWindowCount++
        val elapsedNs = nowNs - recvWindowStartNs
        if (elapsedNs >= 500_000_000L && recvWindowCount >= 1L) {
            currentReceivedFps = (recvWindowCount * 1_000_000_000.0) / elapsedNs.toDouble()
            recvWindowStartNs = nowNs
            recvWindowCount = 0L
        }
    }

    @Synchronized
    private fun updateRenderedFps(nowNs: Long) {
        renderWindowCount++
        val elapsedNs = nowNs - renderWindowStartNs
        if (elapsedNs >= 500_000_000L && renderWindowCount >= 1L) {
            currentRenderedFps = (renderWindowCount * 1_000_000_000.0) / elapsedNs.toDouble()
            renderWindowStartNs = nowNs
            renderWindowCount = 0L
        }
    }

    private fun publishMetrics() {
        _metrics.value = FramePipelineMetrics(
            receivedFrames = receivedCount.get(),
            decodedFrames = decodedCount.get(),
            renderedFrames = renderedCount.get(),
            droppedSupersededFrames = droppedSupersededCount.get(),
            skippedDuplicateFrames = skippedDuplicateCount.get(),
            decodeFailedFrames = decodeFailedCount.get(),
            receivedFps = currentReceivedFps,
            renderedFps = currentRenderedFps,
            avgDecodeTimeMs = avgDecodeTimeMs,
            avgAssemblyTimeMs = avgAssemblyTimeMs,
            avgQueueWaitMs = avgQueueWaitMs,
            avgDecryptValidationMs = avgDecryptValidationMs,
            avgEndToEndPipelineMs = avgEndToEndPipelineMs,
            lastChunkCount = lastChunkCount,
            lastFrameBytes = lastFrameBytes
        )
    }

    fun recommendAdaptiveFps(
        configuredFps: Int,
        queuedBytes: Long,
        recentDroppedSinceCheck: Long = 0L
    ): Int {
        val target = configuredFps.coerceIn(ProtocolConfig.MIN_STREAM_TARGET_FPS, ProtocolConfig.MAX_STREAM_TARGET_FPS)
        val frameBudgetMs = 1000.0 / target.toDouble()
        val congestedQueue = queuedBytes > ProtocolConfig.NON_CRITICAL_QUEUE_HIGH_WATER_BYTES
        val effectivePipelineMs = maxOf(avgDecodeTimeMs, avgEndToEndPipelineMs)
        val slowPipeline = effectivePipelineMs > frameBudgetMs * 1.15
        val highDrops = recentDroppedSinceCheck >= 4L
        return when {
            congestedQueue || highDrops -> (target / 2).coerceAtLeast(5).coerceAtMost(target)
            slowPipeline && effectivePipelineMs > 0.0 -> (1000.0 / (effectivePipelineMs * 1.25)).toInt()
                .coerceIn(5, target)
            else -> target
        }
    }

    fun clearFrame() {
        pendingSlot.set(null)
        _renderedFrame.value = null
    }

    fun reset() {
        pendingSlot.set(null)
        _renderedFrame.value = null
        receivedCount.set(0L)
        decodedCount.set(0L)
        renderedCount.set(0L)
        droppedSupersededCount.set(0L)
        skippedDuplicateCount.set(0L)
        decodeFailedCount.set(0L)
        lastFrameBytes = 0
        lastChunkCount = 0
        avgDecodeTimeMs = 0.0
        avgAssemblyTimeMs = 0.0
        avgQueueWaitMs = 0.0
        avgDecryptValidationMs = 0.0
        avgEndToEndPipelineMs = 0.0
        recvWindowStartNs = System.nanoTime()
        recvWindowCount = 0L
        currentReceivedFps = 0.0
        renderWindowStartNs = System.nanoTime()
        renderWindowCount = 0L
        currentRenderedFps = 0.0
        _metrics.value = FramePipelineMetrics()
    }

    fun close() {
        workerJob.cancel()
        wakeChannel.close()
        pendingSlot.set(null)
    }

    companion object {
        /**
         * Fast O(1) header check rejecting corrupt/truncated/non-image payloads
         * before invoking native BitmapFactory decoding.
         */
        internal fun hasValidImageSignature(bytes: ByteArray): Boolean {
            if (bytes.size < 4) return false
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            val b2 = bytes[2].toInt() and 0xFF
            val b3 = bytes[3].toInt() and 0xFF
            // JPEG: FF D8 FF
            if (b0 == 0xFF && b1 == 0xD8 && b2 == 0xFF) return true
            // PNG: 89 50 4E 47 0D 0A 1A 0A
            if (bytes.size >= 8 && b0 == 0x89 && b1 == 0x50 && b2 == 0x4E && b3 == 0x47 &&
                (bytes[4].toInt() and 0xFF) == 0x0D && (bytes[5].toInt() and 0xFF) == 0x0A &&
                (bytes[6].toInt() and 0xFF) == 0x1A && (bytes[7].toInt() and 0xFF) == 0x0A
            ) return true
            // WebP: RIFF....WEBP
            if (bytes.size >= 12 && b0 == 0x52 && b1 == 0x49 && b2 == 0x46 && b3 == 0x46 &&
                bytes[8].toInt() == 'W'.code && bytes[9].toInt() == 'E'.code &&
                bytes[10].toInt() == 'B'.code && bytes[11].toInt() == 'P'.code
            ) return true
            // BMP: 42 4D
            if (b0 == 0x42 && b1 == 0x4D) return true
            return false
        }
    }
}
