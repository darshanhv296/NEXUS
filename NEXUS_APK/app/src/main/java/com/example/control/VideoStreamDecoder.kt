package com.example.control

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import com.example.protocol.ProtocolConfig
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.nio.ByteBuffer
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

data class CodecOutputResult(
    val indexOrStatus: Int,
    val outputWidth: Int = 0,
    val outputHeight: Int = 0
)

/**
 * Thin hardware-codec abstraction wrapping `android.media.MediaCodec` so both production
 * decoding and deterministic JVM/Robolectric tests exercise identical configuration, queuing,
 * output draining, format-change handling, error recovery, and release paths.
 */
interface H264CodecAdapter {
    fun configure(config: H264ConfigPacket, surface: Surface)
    fun start()
    fun dequeueInputBuffer(timeoutUs: Long): Int
    fun getInputBuffer(index: Int): ByteBuffer?
    fun queueInputBuffer(index: Int, offset: Int, size: Int, presentationTimeUs: Long, flags: Int)
    fun dequeueOutputBuffer(timeoutUs: Long): CodecOutputResult
    fun releaseOutputBuffer(index: Int, render: Boolean)
    fun stop()
    fun release()
}

class AndroidMediaCodecAdapter(
    private val mimeType: String = ProtocolConfig.VIDEO_MIME_AVC
) : H264CodecAdapter {
    private var codec: MediaCodec? = null
    private val bufferInfo = MediaCodec.BufferInfo()

    override fun configure(config: H264ConfigPacket, surface: Surface) {
        val c = MediaCodec.createDecoderByType(mimeType)
        codec = c
        val format = MediaFormat.createVideoFormat(
            mimeType,
            config.width.coerceAtLeast(2),
            config.height.coerceAtLeast(2)
        ).apply {
            setByteBuffer("csd-0", ByteBuffer.wrap(H264AnnexBParser.ensureAnnexBStartCode(config.spsBytes)))
            setByteBuffer("csd-1", ByteBuffer.wrap(H264AnnexBParser.ensureAnnexBStartCode(config.ppsBytes)))
            setInteger(
                MediaFormat.KEY_MAX_INPUT_SIZE,
                (config.width * config.height * 3 / 2).coerceAtLeast(256 * 1024)
            )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                setInteger(MediaFormat.KEY_PRIORITY, 0) // Real-time playback priority
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
        }
        c.configure(format, surface, null, 0)
    }

    override fun start() {
        codec?.start()
    }

    override fun dequeueInputBuffer(timeoutUs: Long): Int =
        codec?.dequeueInputBuffer(timeoutUs) ?: -1

    override fun getInputBuffer(index: Int): ByteBuffer? =
        codec?.getInputBuffer(index)

    override fun queueInputBuffer(index: Int, offset: Int, size: Int, presentationTimeUs: Long, flags: Int) {
        codec?.queueInputBuffer(index, offset, size, presentationTimeUs, flags)
    }

    override fun dequeueOutputBuffer(timeoutUs: Long): CodecOutputResult {
        val c = codec ?: return CodecOutputResult(MediaCodec.INFO_TRY_AGAIN_LATER)
        val res = c.dequeueOutputBuffer(bufferInfo, timeoutUs)
        if (res == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
            val outFmt = c.outputFormat
            val w = if (outFmt.containsKey(MediaFormat.KEY_WIDTH)) outFmt.getInteger(MediaFormat.KEY_WIDTH) else 0
            val h = if (outFmt.containsKey(MediaFormat.KEY_HEIGHT)) outFmt.getInteger(MediaFormat.KEY_HEIGHT) else 0
            return CodecOutputResult(res, outputWidth = w, outputHeight = h)
        }
        return CodecOutputResult(res)
    }

    override fun releaseOutputBuffer(index: Int, render: Boolean) {
        codec?.releaseOutputBuffer(index, render)
    }

    override fun stop() {
        runCatching { codec?.stop() }
    }

    override fun release() {
        runCatching { codec?.release() }
        codec = null
    }
}

/**
 * Low-latency H.264/AVC live video stream decoder rendering hardware-decoded frames directly
 * onto an attached Android `Surface` (`TextureView` or `SurfaceView` surface).
 *
 * Thread safety: All `MediaCodec` lifecycle and buffer operations execute strictly on a single
 * dedicated worker thread (never the UI main thread or WebSocket decrypt thread).
 */
class VideoStreamDecoder(
    private val streamMode: String,
    private val onRequestKeyframe: (streamId: String?) -> Unit,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val codecFactory: () -> H264CodecAdapter = { AndroidMediaCodecAdapter() },
    private val surfaceValidityChecker: (Surface) -> Boolean = { it.isValid },
    private val synchronousForTests: Boolean = false,
    private val outputDrainIntervalMs: Long = DEFAULT_OUTPUT_DRAIN_INTERVAL_MS,
    private val staleFrameAgeThresholdMs: Long = MAX_STALE_FRAME_AGE_MS
) {
    private val workerLock = Any()
    @Volatile
    private var released = false

    private val executor: ScheduledExecutorService? = if (synchronousForTests) {
        null
    } else {
        Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "NexusH264Decoder-$streamMode").apply { isDaemon = true }
        }
    }

    private val _state = MutableStateFlow(LiveVideoStreamState(streamMode = streamMode))
    val state: StateFlow<LiveVideoStreamState> = _state.asStateFlow()

    // Worker-confined state (accessed under workerLock when inline or on worker thread)
    private var attachedSurface: Surface? = null
    private var activeSurfaceOwner: String? = null
    private var activeConfig: H264ConfigPacket? = null
    private var codec: H264CodecAdapter? = null
    private var codecConfigured = false
    private var expectingKeyframe = true
    private var isStreamExpected = false
    private var expectedHwnd: Long? = null
    private var expectedStreamId: String? = null

    private val pendingFrames = ArrayDeque<H264VideoFrame>(MAX_PENDING_QUEUE)
    private var outputDrainFuture: ScheduledFuture<*>? = null
    private var inputRetryFuture: ScheduledFuture<*>? = null
    private var consecutiveInputRetryCount = 0
    private var renderedCount = 0L
    private var droppedCount = 0L
    private var staleDroppedCount = 0L
    private var gapCount = 0L
    private var errorCount = 0L
    private var lastSequence = 0L
    private var lastFrameAtMs: Long? = null
    private var fpsWindowStartMs = 0L
    private var fpsWindowFrames = 0L
    private var currentRenderedFps = 0.0
    private var lastPeriodicStatePublishMs = 0L
    private var lastKeyframeRequestAtMs = 0L

    fun markStreamStarting(
        hwnd: Long? = null,
        width: Int = 0,
        height: Int = 0,
        fps: Int = ProtocolConfig.VIDEO_DEFAULT_FPS,
        bitrateKbps: Int = ProtocolConfig.VIDEO_DEFAULT_BITRATE_KBPS
    ) {
        val clampedFps = ProtocolConfig.clampIncomingVideoFps(fps)
        submitWork {
            synchronized(workerLock) {
                isStreamExpected = true
                expectedHwnd = hwnd?.takeIf { it > 0L }
                expectingKeyframe = true
                pendingFrames.clear()
                consecutiveInputRetryCount = 0
                cancelScheduledTasksLocked()
                lastSequence = 0L
                renderedCount = 0L
                droppedCount = 0L
                staleDroppedCount = 0L
                gapCount = 0L
                errorCount = 0L
                fpsWindowStartMs = 0L
                fpsWindowFrames = 0L
                currentRenderedFps = 0.0
                lastFrameAtMs = null
                publishStateLocked(
                    force = true,
                    widthOverride = width,
                    heightOverride = height,
                    fpsOverride = clampedFps,
                    bitrateOverride = bitrateKbps,
                    note = "Starting H.264 stream..."
                )
            }
        }
    }

    fun updateStreamHandshakeAck(
        streamId: String?,
        hwnd: Long?,
        width: Int,
        height: Int,
        fps: Int,
        bitrateKbps: Int,
        encoder: String
    ) {
        val clampedFps = ProtocolConfig.clampIncomingVideoFps(fps)
        submitWork {
            synchronized(workerLock) {
                val sid = streamId?.takeIf { it.isNotBlank() }
                if (sid != null) expectedStreamId = sid
                if (hwnd != null && hwnd > 0L) expectedHwnd = hwnd
                isStreamExpected = true
                publishStateLocked(
                    force = true,
                    widthOverride = width,
                    heightOverride = height,
                    fpsOverride = clampedFps,
                    bitrateOverride = bitrateKbps,
                    encoderOverride = encoder,
                    note = "H.264 stream active (${width}×$height @ ${clampedFps}fps)"
                )
            }
        }
    }

    fun attachSurface(ownerId: String, surface: Surface?) {
        submitWork {
            synchronized(workerLock) {
                if (released) return@synchronized
                if (surface == null || !surfaceValidityChecker(surface)) {
                    if (activeSurfaceOwner == ownerId) {
                        detachSurfaceLocked()
                    }
                    return@synchronized
                }
                val sameSurface = attachedSurface === surface
                activeSurfaceOwner = ownerId
                if (sameSurface && codecConfigured) return@synchronized
                attachedSurface = surface
                teardownCodecLocked(keepConfig = true)
                expectingKeyframe = true
                if (activeConfig != null) {
                    configureCodecLocked(activeConfig!!, surface)
                    if (isStreamExpected) {
                        requestKeyframeThrottledLocked(activeConfig?.streamId ?: expectedStreamId)
                    }
                }
                publishStateLocked(force = true)
            }
        }
    }

    fun detachSurface(ownerId: String) {
        submitWork {
            synchronized(workerLock) {
                if (activeSurfaceOwner != ownerId) return@synchronized
                activeSurfaceOwner = null
                detachSurfaceLocked()
                publishStateLocked(force = true)
            }
        }
    }

    fun applyConfig(config: H264ConfigPacket) {
        if (!H264AnnexBParser.isValidConfigNal(config.spsBytes, H264AnnexBParser.NAL_TYPE_SPS) ||
            !H264AnnexBParser.isValidConfigNal(config.ppsBytes, H264AnnexBParser.NAL_TYPE_PPS) ||
            config.width <= 0 || config.height <= 0
        ) {
            return
        }
        val clampedFps = ProtocolConfig.clampIncomingVideoFps(config.fps)
        val normalizedConfig = if (clampedFps == config.fps) config else config.copy(fps = clampedFps)
        submitWork {
            synchronized(workerLock) {
                if (released) return@synchronized
                if (expectedHwnd != null && normalizedConfig.hwnd != null && normalizedConfig.hwnd != expectedHwnd) {
                    return@synchronized
                }
                val unchanged = normalizedConfig.hasSameDecoderParams(activeConfig) && codecConfigured
                val streamChanged = activeConfig?.streamId != null && activeConfig?.streamId != normalizedConfig.streamId
                activeConfig = normalizedConfig
                expectedStreamId = normalizedConfig.streamId
                isStreamExpected = true
                if (unchanged) {
                    // Repeated identical video.config MUST preserve codec & keyframe sync state
                    ensureScheduledOutputDrainLocked()
                    publishStateLocked(
                        force = true,
                        note = "H.264 ${normalizedConfig.width}×${normalizedConfig.height} (${normalizedConfig.encoder})"
                    )
                    return@synchronized
                }
                if (streamChanged) {
                    pendingFrames.clear()
                    consecutiveInputRetryCount = 0
                    lastSequence = 0L
                }
                teardownCodecLocked(keepConfig = true)
                expectingKeyframe = true
                val surface = attachedSurface
                if (surface != null && surfaceValidityChecker(surface)) {
                    configureCodecLocked(normalizedConfig, surface)
                }
                drainPendingFramesLocked()
                publishStateLocked(force = true, note = "H.264 configured ${normalizedConfig.width}×${normalizedConfig.height}")
            }
        }
    }

    fun submitFrame(frame: H264VideoFrame) {
        submitWork {
            synchronized(workerLock) {
                if (released) return@synchronized
                val activeSid = activeConfig?.streamId ?: expectedStreamId
                if (activeSid != null && frame.streamId != activeSid) {
                    droppedCount++
                    return@synchronized
                }
                if (expectedHwnd != null && frame.hwnd != null && frame.hwnd != expectedHwnd) {
                    droppedCount++
                    return@synchronized
                }
                enqueueBoundedFrameLocked(frame)
                drainPendingFramesLocked()
            }
        }
    }

    fun recordSequenceGap(streamId: String?, requestKeyframe: Boolean) {
        submitWork {
            synchronized(workerLock) {
                gapCount++
                expectingKeyframe = true
                if (requestKeyframe) {
                    requestKeyframeThrottledLocked(streamId ?: activeConfig?.streamId ?: expectedStreamId)
                }
                publishStateLocked(force = true, note = "Packet gap — waiting for IDR keyframe")
            }
        }
    }

    fun recordDroppedFrame(count: Long = 1L) {
        submitWork {
            synchronized(workerLock) {
                droppedCount += count.coerceAtLeast(0L)
                publishStateLocked(force = false)
            }
        }
    }

    fun stopStream(note: String = "Stream stopped") {
        submitWork {
            synchronized(workerLock) {
                isStreamExpected = false
                expectedStreamId = null
                expectedHwnd = null
                activeConfig = null
                expectingKeyframe = true
                pendingFrames.clear()
                lastSequence = 0L
                renderedCount = 0L
                fpsWindowStartMs = 0L
                fpsWindowFrames = 0L
                currentRenderedFps = 0.0
                lastFrameAtMs = null
                teardownCodecLocked(keepConfig = false)
                _state.value = LiveVideoStreamState(
                    streamMode = streamMode,
                    isStreaming = false,
                    statusNote = note
                )
            }
        }
    }

    fun release() {
        val exec = executor
        val releaseAction = Runnable {
            synchronized(workerLock) {
                released = true
                isStreamExpected = false
                activeSurfaceOwner = null
                attachedSurface = null
                activeConfig = null
                pendingFrames.clear()
                teardownCodecLocked(keepConfig = false)
                _state.value = LiveVideoStreamState(streamMode = streamMode, isStreaming = false)
            }
        }
        if (exec == null) {
            releaseAction.run()
        } else {
            runCatching {
                exec.execute(releaseAction)
                exec.shutdown()
                exec.awaitTermination(1_500L, TimeUnit.MILLISECONDS)
            }
        }
    }

    /**
     * Test helper: blocks until all currently queued decoder tasks on the worker thread finish.
     */
    internal fun awaitIdleForTests() {
        val exec = executor ?: return
        val latch = java.util.concurrent.CountDownLatch(1)
        runCatching {
            exec.execute { latch.countDown() }
            latch.await(3, TimeUnit.SECONDS)
        }
    }

    /**
     * Test helper: executes a single non-frame-driven output drain pass cleanly under workerLock.
     */
    internal fun drainOutputsNowForTests() {
        if (released) return
        submitWork {
            synchronized(workerLock) {
                val activeCodec = codec ?: return@synchronized
                val cfg = activeConfig ?: return@synchronized
                drainCodecOutputsLocked(activeCodec, cfg)
            }
        }
        awaitIdleForTests()
    }

    private fun submitWork(block: () -> Unit) {
        if (released) return
        val exec = executor
        if (exec == null) {
            block()
        } else {
            runCatching {
                if (!exec.isShutdown) {
                    exec.execute(block)
                }
            }
        }
    }

    private fun detachSurfaceLocked() {
        attachedSurface = null
        teardownCodecLocked(keepConfig = true)
        expectingKeyframe = true
    }

    private fun resolvePcFrameAgeMs(frame: H264VideoFrame): Long? {
        val explicitAge = frame.frameAgeMs
        if (explicitAge != null && explicitAge >= 0L) {
            return explicitAge
        }
        // Fallback ONLY using PC-originated monotonic clocks (never compare PC clock to Android clock)
        if (frame.captureStartMonoMs > 0L && frame.encodeDoneMonoMs >= frame.captureStartMonoMs) {
            return frame.encodeDoneMonoMs - frame.captureStartMonoMs
        }
        return null
    }

    private fun triggerStrictGopRecoveryLocked(
        streamId: String?,
        note: String,
        incrementStaleCount: Boolean = false
    ) {
        val removedPending = pendingFrames.size
        pendingFrames.clear()
        droppedCount += removedPending + 1L
        if (incrementStaleCount) {
            staleDroppedCount++
        }
        expectingKeyframe = true
        consecutiveInputRetryCount = 0
        inputRetryFuture?.cancel(false)
        inputRetryFuture = null
        requestKeyframeThrottledLocked(streamId)
        publishStateLocked(force = true, note = note)
    }

    private fun enqueueBoundedFrameLocked(frame: H264VideoFrame) {
        val pcAgeMs = resolvePcFrameAgeMs(frame)
        if (pcAgeMs != null && staleFrameAgeThresholdMs > 0L && pcAgeMs > staleFrameAgeThresholdMs) {
            if (!frame.isKeyframe) {
                // Stale P-frame: discard queued dependent frames + stale P-frame and demand IDR
                triggerStrictGopRecoveryLocked(
                    streamId = frame.streamId,
                    note = "Dropped stale video frame — awaiting IDR keyframe",
                    incrementStaleCount = true
                )
                return
            } else if (pcAgeMs > staleFrameAgeThresholdMs * 2L) {
                // Severely delayed IDR: discard and request an immediate fresh IDR
                triggerStrictGopRecoveryLocked(
                    streamId = frame.streamId,
                    note = "Dropped stale keyframe — requesting fresh IDR",
                    incrementStaleCount = true
                )
                return
            }
        }

        if (frame.isKeyframe) {
            // An IDR keyframe supersedes any queued stale P-frames / older frames
            val removed = pendingFrames.size
            if (removed > 0) {
                pendingFrames.clear()
                droppedCount += removed
            }
            consecutiveInputRetryCount = 0
            pendingFrames.addLast(frame)
            return
        }
        if (expectingKeyframe && pendingFrames.none { it.isKeyframe }) {
            droppedCount++
            requestKeyframeThrottledLocked(frame.streamId)
            publishStateLocked(force = false)
            return
        }
        if (pendingFrames.size >= MAX_PENDING_QUEUE) {
            // Strict GOP Recovery Rule:
            // Do not skip a single P-frame and continue decoding orphaned dependent P-frames.
            // Discard pending dependent chain + overflowing P-frame, require a fresh IDR,
            // and request a throttled keyframe.
            triggerStrictGopRecoveryLocked(
                streamId = frame.streamId,
                note = "Pending queue overflow — awaiting IDR keyframe"
            )
            return
        }
        pendingFrames.addLast(frame)
    }

    private fun configureCodecLocked(config: H264ConfigPacket, surface: Surface) {
        if (!surfaceValidityChecker(surface)) return
        try {
            val instance = codecFactory()
            instance.configure(config, surface)
            instance.start()
            codec = instance
            codecConfigured = true
            expectingKeyframe = true
            consecutiveInputRetryCount = 0
            ensureScheduledOutputDrainLocked()
        } catch (_: Exception) {
            errorCount++
            teardownCodecLocked(keepConfig = true)
            expectingKeyframe = true
            requestKeyframeThrottledLocked(config.streamId)
        }
    }

    private fun ensureScheduledOutputDrainLocked() {
        val exec = executor ?: return
        if (released || !isStreamExpected || !codecConfigured || codec == null) return
        if (outputDrainFuture?.let { !it.isCancelled && !it.isDone } == true) return
        runCatching {
            if (!exec.isShutdown) {
                outputDrainFuture = exec.scheduleWithFixedDelay(
                    {
                        synchronized(workerLock) {
                            if (released || !isStreamExpected || !codecConfigured) return@synchronized
                            val activeCodec = codec ?: return@synchronized
                            val cfg = activeConfig ?: return@synchronized
                            runCatching { drainCodecOutputsLocked(activeCodec, cfg) }
                        }
                    },
                    outputDrainIntervalMs,
                    outputDrainIntervalMs,
                    TimeUnit.MILLISECONDS
                )
            }
        }
    }

    private fun scheduleInputRetryLocked() {
        val exec = executor ?: return
        if (released || !isStreamExpected || !codecConfigured || pendingFrames.isEmpty()) return
        if (inputRetryFuture?.let { !it.isCancelled && !it.isDone } == true) return
        runCatching {
            if (!exec.isShutdown) {
                inputRetryFuture = exec.schedule(
                    {
                        synchronized(workerLock) {
                            inputRetryFuture = null
                            if (!released && isStreamExpected && codecConfigured && pendingFrames.isNotEmpty()) {
                                drainPendingFramesLocked()
                            }
                        }
                    },
                    INPUT_RETRY_DELAY_MS,
                    TimeUnit.MILLISECONDS
                )
            }
        }
    }

    private fun cancelScheduledTasksLocked() {
        outputDrainFuture?.cancel(false)
        outputDrainFuture = null
        inputRetryFuture?.cancel(false)
        inputRetryFuture = null
    }

    private fun drainPendingFramesLocked() {
        val cfg = activeConfig ?: return
        val surface = attachedSurface
        if (surface == null || !surfaceValidityChecker(surface)) {
            return
        }
        if (!codecConfigured || codec == null) {
            configureCodecLocked(cfg, surface)
        }
        val activeCodec = codec ?: return

        while (pendingFrames.isNotEmpty()) {
            val frame = pendingFrames.first()
            if (expectingKeyframe && !frame.isKeyframe) {
                pendingFrames.removeFirst()
                droppedCount++
                continue
            }

            val accessUnit = H264AnnexBParser.prepareAccessUnit(
                nalBytes = frame.nalBytes,
                isKeyframe = frame.isKeyframe,
                spsBytes = cfg.spsBytes,
                ppsBytes = cfg.ppsBytes
            )
            if (accessUnit.isEmpty()) {
                pendingFrames.removeFirst()
                droppedCount++
                continue
            }

            try {
                var inputIdx = activeCodec.dequeueInputBuffer(INPUT_DEQUEUE_TIMEOUT_US)
                var inlineRetries = 0
                while (inputIdx < 0 && inlineRetries < MAX_INLINE_INPUT_RETRIES) {
                    inlineRetries++
                    drainCodecOutputsLocked(activeCodec, cfg)
                    inputIdx = activeCodec.dequeueInputBuffer(INPUT_DEQUEUE_TIMEOUT_US)
                }
                if (inputIdx < 0) {
                    consecutiveInputRetryCount++
                    if (consecutiveInputRetryCount >= MAX_TOTAL_INPUT_RETRIES) {
                        val droppedPending = pendingFrames.size
                        pendingFrames.clear()
                        droppedCount += droppedPending
                        consecutiveInputRetryCount = 0
                        expectingKeyframe = true
                        requestKeyframeThrottledLocked(cfg.streamId)
                        publishStateLocked(force = true, note = "Decoder input congested — awaiting IDR keyframe")
                    } else {
                        scheduleInputRetryLocked()
                    }
                    break
                }
                consecutiveInputRetryCount = 0
                inputRetryFuture?.cancel(false)
                inputRetryFuture = null
                pendingFrames.removeFirst()
                val inputBuffer = activeCodec.getInputBuffer(inputIdx)
                if (inputBuffer == null) {
                    droppedCount++
                    continue
                }
                if (accessUnit.size > inputBuffer.capacity()) {
                    errorCount++
                    teardownCodecLocked(keepConfig = true)
                    expectingKeyframe = true
                    requestKeyframeThrottledLocked(cfg.streamId)
                    break
                }
                inputBuffer.clear()
                inputBuffer.put(accessUnit)
                val flags = if (frame.isKeyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                activeCodec.queueInputBuffer(
                    index = inputIdx,
                    offset = 0,
                    size = accessUnit.size,
                    presentationTimeUs = frame.ptsUs.coerceAtLeast(0L),
                    flags = flags
                )
                val resolvedAwaitingKeyframe = expectingKeyframe && frame.isKeyframe
                lastSequence = frame.sequence
                if (frame.isKeyframe) {
                    expectingKeyframe = false
                }
                drainCodecOutputsLocked(activeCodec, cfg, forcePublishOnRender = resolvedAwaitingKeyframe)
            } catch (_: Exception) {
                errorCount++
                teardownCodecLocked(keepConfig = true)
                expectingKeyframe = true
                pendingFrames.clear()
                consecutiveInputRetryCount = 0
                requestKeyframeThrottledLocked(cfg.streamId)
                publishStateLocked(force = true, note = "Decoder recovery — requesting IDR keyframe")
                break
            }
        }
    }

    private fun drainCodecOutputsLocked(
        activeCodec: H264CodecAdapter,
        cfg: H264ConfigPacket,
        forcePublishOnRender: Boolean = false
    ) {
        var iterations = 0
        while (iterations < MAX_OUTPUT_DRAIN_PER_FRAME) {
            iterations++
            val result = activeCodec.dequeueOutputBuffer(OUTPUT_DEQUEUE_TIMEOUT_US)
            val status = result.indexOrStatus
            when {
                status == MediaCodec.INFO_TRY_AGAIN_LATER -> break
                status == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                    if (result.outputWidth > 0 && result.outputHeight > 0 &&
                        (result.outputWidth != cfg.width || result.outputHeight != cfg.height)
                    ) {
                        activeConfig = cfg.copy(width = result.outputWidth, height = result.outputHeight)
                        publishStateLocked(force = true)
                    }
                }
                status < 0 -> {
                    // INFO_OUTPUT_BUFFERS_CHANGED or informational status — continue draining
                }
                else -> {
                    val wasFirstFrame = renderedCount == 0L
                    activeCodec.releaseOutputBuffer(status, true)
                    renderedCount++
                    val nowMs = clockMs()
                    lastFrameAtMs = nowMs
                    updateRenderedFpsLocked(nowMs)
                    publishStateLocked(force = wasFirstFrame || forcePublishOnRender)
                }
            }
        }
    }

    private fun updateRenderedFpsLocked(nowMs: Long) {
        if (fpsWindowStartMs == 0L) {
            fpsWindowStartMs = nowMs
            fpsWindowFrames = 1L
            return
        }
        fpsWindowFrames++
        val elapsedMs = nowMs - fpsWindowStartMs
        if (elapsedMs >= 1_000L) {
            currentRenderedFps = (fpsWindowFrames * 1000.0) / elapsedMs.toDouble()
            fpsWindowStartMs = nowMs
            fpsWindowFrames = 0L
        }
    }

    private fun teardownCodecLocked(keepConfig: Boolean) {
        cancelScheduledTasksLocked()
        consecutiveInputRetryCount = 0
        val c = codec
        codec = null
        codecConfigured = false
        if (c != null) {
            runCatching { c.stop() }
            runCatching { c.release() }
        }
        if (!keepConfig) {
            activeConfig = null
        }
    }

    private fun requestKeyframeThrottledLocked(streamId: String?) {
        val nowMs = clockMs()
        if (lastKeyframeRequestAtMs == 0L ||
            (nowMs - lastKeyframeRequestAtMs) >= ProtocolConfig.VIDEO_KEYFRAME_REQUEST_COOLDOWN_MS
        ) {
            lastKeyframeRequestAtMs = nowMs
            onRequestKeyframe(streamId)
        }
    }

    private fun publishStateLocked(
        force: Boolean,
        widthOverride: Int? = null,
        heightOverride: Int? = null,
        fpsOverride: Int? = null,
        bitrateOverride: Int? = null,
        encoderOverride: String? = null,
        note: String? = null
    ) {
        val nowMs = clockMs()
        if (!force && (nowMs - lastPeriodicStatePublishMs) < STATE_PUBLISH_THROTTLE_MS) {
            return
        }
        lastPeriodicStatePublishMs = nowMs
        val prev = _state.value
        val cfg = activeConfig
        val w = widthOverride?.takeIf { it > 0 } ?: cfg?.width ?: prev.widthPx
        val h = heightOverride?.takeIf { it > 0 } ?: cfg?.height ?: prev.heightPx
        val fps = fpsOverride?.takeIf { it > 0 } ?: cfg?.fps ?: prev.fps
        val enc = encoderOverride?.takeIf { it.isNotBlank() } ?: cfg?.encoder ?: prev.encoder
        _state.value = LiveVideoStreamState(
            isStreaming = isStreamExpected,
            isConfigured = codecConfigured && cfg != null,
            hasRenderedVideoFrame = renderedCount > 0L,
            awaitingKeyframe = expectingKeyframe,
            streamId = cfg?.streamId ?: expectedStreamId ?: prev.streamId,
            streamMode = streamMode,
            hwnd = cfg?.hwnd ?: expectedHwnd ?: prev.hwnd,
            codec = cfg?.codec ?: prev.codec,
            encoder = enc,
            widthPx = w,
            heightPx = h,
            fps = fps,
            bitrateKbps = bitrateOverride ?: prev.bitrateKbps,
            lastSequence = lastSequence,
            renderedFrameCount = renderedCount,
            renderedFps = currentRenderedFps,
            droppedFrames = droppedCount,
            sequenceGapCount = gapCount,
            decodeErrorCount = errorCount,
            lastFrameAtMs = lastFrameAtMs,
            statusNote = note ?: prev.statusNote,
            staleFramesDropped = staleDroppedCount
        )
    }

    companion object {
        internal const val MAX_PENDING_QUEUE = 4
        internal const val MAX_STALE_FRAME_AGE_MS = 1_500L
        private const val INPUT_DEQUEUE_TIMEOUT_US = 8_000L
        private const val OUTPUT_DEQUEUE_TIMEOUT_US = 2_000L
        private const val MAX_OUTPUT_DRAIN_PER_FRAME = 12
        private const val MAX_INLINE_INPUT_RETRIES = 2
        private const val MAX_TOTAL_INPUT_RETRIES = 8
        private const val INPUT_RETRY_DELAY_MS = 6L
        private const val DEFAULT_OUTPUT_DRAIN_INTERVAL_MS = 12L
        private const val STATE_PUBLISH_THROTTLE_MS = 250L
    }
}
