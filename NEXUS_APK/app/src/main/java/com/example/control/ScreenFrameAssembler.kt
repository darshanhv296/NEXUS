package com.example.control

import com.example.protocol.ProtocolConfig
import org.bouncycastle.util.encoders.Base64
import java.security.MessageDigest

data class AssembledScreenFrame(
    val frameId: String,
    val imageBytes: ByteArray,
    val widthPx: Int,
    val heightPx: Int,
    val monitorId: String,
    val isDelta: Boolean,
    val sequenceOrder: Long,
    val isDuplicateOfPrevious: Boolean,
    val cursorX: Int? = null,
    val cursorY: Int? = null,
    val cursorVisible: Boolean = false,
    val chunkCount: Int = 1,
    val assemblyDurationNs: Long = 0L,
    val assembledAtNs: Long = System.nanoTime(),
    val windowLeft: Int? = null,
    val windowTop: Int? = null,
    val windowWidth: Int? = null,
    val windowHeight: Int? = null,
    val targetHwnd: Long? = null
)

sealed class FrameAssemblyResult {
    data object PendingMoreChunks : FrameAssemblyResult()
    data class Completed(val frame: AssembledScreenFrame) : FrameAssemblyResult()
    data class Rejected(val reason: String, val frameId: String? = null) : FrameAssemblyResult()
}

/**
 * Bounded screen-frame chunk validator & reassembler respecting Render's 65,536-byte limit.
 *
 * Security & reliability rules:
 * - Validates `frameId`, `chunkIndex`, `totalChunks`, `totalBytes`, and per-chunk size.
 * - Supports bounded per-`frameId` out-of-order chunk reassembly into indexed slots without ever
 *   combining chunks from different frames.
 * - Rejects frames exceeding [ProtocolConfig.MAX_SCREEN_FRAME_TOTAL_BYTES].
 * - Verifies per-chunk SHA-256 and full-frame SHA-256 before delivering completed frames.
 * - Isolates malformed/conflicting chunks to the offending `frameId` without destroying other valid
 *   in-progress frames, evicts timed-out/oldest frames when full, and preempts older incomplete
 *   frames when a newer frame finishes.
 */
class ScreenFrameAssembler(
    private val clockNs: () -> Long = { System.nanoTime() },
    private val maxPendingFrames: Int = DEFAULT_MAX_PENDING_FRAMES,
    private val pendingTimeoutNs: Long = DEFAULT_PENDING_TIMEOUT_NS
) {

    private data class PendingFrameAssembly(
        val frameId: String,
        val totalChunks: Int,
        val expectedTotalBytes: Int,
        var widthPx: Int,
        var heightPx: Int,
        val monitorId: String,
        val isDelta: Boolean,
        val order: Long,
        val hasExplicitSequence: Boolean,
        var frameSha256: String?,
        var cursorX: Int?,
        var cursorY: Int?,
        var cursorVisible: Boolean,
        var windowLeft: Int?,
        var windowTop: Int?,
        var windowWidth: Int?,
        var windowHeight: Int?,
        var targetHwnd: Long?,
        val startNs: Long,
        var lastUpdatedNs: Long,
        val chunks: Array<ByteArray?> = arrayOfNulls(totalChunks),
        var receivedChunkCount: Int = 0,
        var accumulatedBytes: Int = 0
    )

    private val pendingFrames = LinkedHashMap<String, PendingFrameAssembly>()

    private var lastCompletedOrder: Long = -1L
    private var lastCompletedTimestampOrder: Long = -1L
    private var lastCompletedDigest: ByteArray? = null

    /**
     * Full stream reset called on stream start/stop/switch/reconnect/teardown.
     * Clears all in-flight chunk buffers AND historical ordering/duplicate state
     * so a newly started stream is never rejected as stale or falsely deduplicated.
     */
    @Synchronized
    fun reset() {
        pendingFrames.clear()
        lastCompletedOrder = -1L
        lastCompletedTimestampOrder = -1L
        lastCompletedDigest = null
    }

    /**
     * Resets sequence/timestamp ordering for a restarted stream (e.g., adaptive quality/FPS
     * renegotiation) while keeping the duplicate-frame cache intact.
     */
    @Synchronized
    fun resetStreamOrdering() {
        pendingFrames.clear()
        lastCompletedOrder = -1L
        lastCompletedTimestampOrder = -1L
    }

    /**
     * Clears the duplicate-frame digest cache (e.g., after a decode failure or frame clear)
     * so the next valid frame is guaranteed to decode and render.
     */
    @Synchronized
    fun clearDuplicateCache() {
        lastCompletedDigest = null
    }

    @Synchronized
    internal fun pendingFrameCount(): Int = pendingFrames.size

    private fun pruneExpiredAndStalePendingFrames(nowNs: Long) {
        val iterator = pendingFrames.entries.iterator()
        while (iterator.hasNext()) {
            val slot = iterator.next().value
            val expired = (nowNs - slot.lastUpdatedNs) > pendingTimeoutNs
            val stale = isOrderStale(slot.order, slot.hasExplicitSequence).first
            if (expired || stale) {
                iterator.remove()
            }
        }
    }

    private fun evictOnePendingFrameIfFull() {
        while (pendingFrames.size >= maxPendingFrames) {
            val victimKey = pendingFrames.values
                .minWithOrNull(compareBy<PendingFrameAssembly> { it.order }.thenBy { it.lastUpdatedNs })
                ?.frameId
                ?: pendingFrames.keys.firstOrNull()
                ?: break
            pendingFrames.remove(victimKey)
        }
    }

    private fun preemptOlderPendingFrames(completed: PendingFrameAssembly) {
        val iterator = pendingFrames.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next().value
            val olderByOrder = if (completed.order > 0L && entry.order > 0L && entry.hasExplicitSequence == completed.hasExplicitSequence) {
                entry.order <= completed.order
            } else {
                entry.startNs < completed.startNs
            }
            if (olderByOrder) {
                iterator.remove()
            }
        }
    }

    private fun isOrderStale(order: Long, hasExplicitSequence: Boolean): Pair<Boolean, Long> {
        if (order <= 0L) return false to -1L
        return if (hasExplicitSequence) {
            if (lastCompletedOrder >= EPOCH_ORDER_THRESHOLD && order < EPOCH_ORDER_THRESHOLD) {
                lastCompletedOrder = -1L
                false to -1L
            } else {
                (order < lastCompletedOrder) to lastCompletedOrder
            }
        } else {
            (order < lastCompletedTimestampOrder) to lastCompletedTimestampOrder
        }
    }

    @Synchronized
    fun ingestSingleFrame(
        frameId: String,
        imageBase64: String,
        widthPx: Int,
        heightPx: Int,
        monitorId: String = "primary",
        isDelta: Boolean = false,
        order: Long = 0L,
        format: String? = null,
        cursorX: Int? = null,
        cursorY: Int? = null,
        cursorVisible: Boolean = false,
        hasExplicitSequence: Boolean = true,
        windowLeft: Int? = null,
        windowTop: Int? = null,
        windowWidth: Int? = null,
        windowHeight: Int? = null,
        targetHwnd: Long? = null
    ): FrameAssemblyResult {
        val startNs = clockNs()
        pruneExpiredAndStalePendingFrames(startNs)
        if (frameId.isBlank()) return FrameAssemblyResult.Rejected("Missing frame_id.")
        if (imageBase64.isBlank()) return FrameAssemblyResult.Rejected("Empty base64 image payload.", frameId)
        if (!format.isNullOrBlank() && format.trim().uppercase() !in ProtocolConfig.SUPPORTED_SCREEN_FORMATS) {
            return FrameAssemblyResult.Rejected("Unsupported screen frame format '$format'.", frameId)
        }
        if (order < 0L) {
            return FrameAssemblyResult.Rejected("Invalid negative frame sequence ($order).", frameId)
        }
        val (stale, previousOrder) = isOrderStale(order, hasExplicitSequence)
        if (stale) {
            return FrameAssemblyResult.Rejected("Out-of-order screen frame ($order < $previousOrder) discarded.", frameId)
        }
        val cleanB64 = imageBase64.trim()
        if (!isValidBase64Payload(cleanB64)) {
            return FrameAssemblyResult.Rejected("Malformed base64 image payload.", frameId)
        }
        val decoded = try {
            Base64.decode(cleanB64)
        } catch (_: Exception) {
            return FrameAssemblyResult.Rejected("Malformed base64 image payload.", frameId)
        }
        if (decoded.isEmpty() || decoded.size > ProtocolConfig.MAX_SCREEN_FRAME_TOTAL_BYTES) {
            return FrameAssemblyResult.Rejected("Invalid screen frame size (${decoded.size} bytes).", frameId)
        }
        pendingFrames.remove(frameId)
        return finalizeFrame(
            frameId = frameId,
            bytes = decoded,
            widthPx = widthPx,
            heightPx = heightPx,
            monitorId = monitorId,
            isDelta = isDelta,
            order = order,
            hasExplicitSequence = hasExplicitSequence,
            cursorX = cursorX,
            cursorY = cursorY,
            cursorVisible = cursorVisible,
            chunkCount = 1,
            assemblyStartNs = startNs,
            windowLeft = windowLeft,
            windowTop = windowTop,
            windowWidth = windowWidth,
            windowHeight = windowHeight,
            targetHwnd = targetHwnd
        )
    }

    @Synchronized
    fun ingestChunk(
        frameId: String,
        chunkIndex: Int,
        totalChunks: Int,
        totalBytes: Int,
        chunkBase64: String,
        widthPx: Int = 0,
        heightPx: Int = 0,
        monitorId: String = "primary",
        isDelta: Boolean = false,
        order: Long = 0L,
        chunkSha256: String? = null,
        frameSha256: String? = null,
        format: String? = null,
        cursorX: Int? = null,
        cursorY: Int? = null,
        cursorVisible: Boolean = false,
        hasExplicitSequence: Boolean = true,
        windowLeft: Int? = null,
        windowTop: Int? = null,
        windowWidth: Int? = null,
        windowHeight: Int? = null,
        targetHwnd: Long? = null
    ): FrameAssemblyResult {
        val nowNs = clockNs()
        pruneExpiredAndStalePendingFrames(nowNs)

        if (frameId.isBlank()) {
            return FrameAssemblyResult.Rejected("Chunk missing frame_id.")
        }
        if (chunkBase64.isBlank()) {
            return FrameAssemblyResult.Rejected("Empty base64 chunk payload.", frameId)
        }
        if (order < 0L) {
            pendingFrames.remove(frameId)
            return FrameAssemblyResult.Rejected("Invalid negative chunk sequence ($order).", frameId)
        }
        if (!format.isNullOrBlank() && format.trim().uppercase() !in ProtocolConfig.SUPPORTED_SCREEN_FORMATS) {
            pendingFrames.remove(frameId)
            return FrameAssemblyResult.Rejected("Unsupported screen frame chunk format '$format'.", frameId)
        }
        if (totalChunks <= 0 || totalChunks > 256) {
            return FrameAssemblyResult.Rejected("Invalid total_chunks: $totalChunks.", frameId)
        }
        if (chunkIndex < 0 || chunkIndex >= totalChunks) {
            return FrameAssemblyResult.Rejected("Chunk index $chunkIndex out of bounds (total=$totalChunks).", frameId)
        }
        if (totalBytes != -1 && (totalBytes <= 0 || totalBytes > ProtocolConfig.MAX_SCREEN_FRAME_TOTAL_BYTES)) {
            return FrameAssemblyResult.Rejected("Declared frame size $totalBytes exceeds allowed limit.", frameId)
        }
        if (chunkBase64.length > ProtocolConfig.MAX_RELAY_MESSAGE_BYTES) {
            return FrameAssemblyResult.Rejected("Chunk payload exceeds Render 65,536-byte ceiling.", frameId)
        }

        val (stale, _) = isOrderStale(order, hasExplicitSequence)
        if (stale) {
            pendingFrames.remove(frameId)
            return FrameAssemblyResult.Rejected("Stale chunked frame order $order discarded.", frameId)
        }

        val cleanChunkB64 = chunkBase64.trim()
        if (!isValidBase64Payload(cleanChunkB64)) {
            return FrameAssemblyResult.Rejected("Corrupt base64 in chunk $chunkIndex of frame '$frameId'.", frameId)
        }
        val decodedChunk = try {
            Base64.decode(cleanChunkB64)
        } catch (_: Exception) {
            return FrameAssemblyResult.Rejected("Corrupt base64 in chunk $chunkIndex of frame '$frameId'.", frameId)
        }
        if (decodedChunk.isEmpty()) {
            return FrameAssemblyResult.Rejected("Empty decoded bytes in chunk $chunkIndex of frame '$frameId'.", frameId)
        }

        if (!chunkSha256.isNullOrBlank()) {
            val actualChunkHash = sha256Hex(decodedChunk)
            if (!actualChunkHash.equals(chunkSha256.trim(), ignoreCase = true)) {
                return FrameAssemblyResult.Rejected("Chunk $chunkIndex SHA-256 mismatch for frame '$frameId'.", frameId)
            }
        }

        val normalizedFrameHash = frameSha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        val existingSlot = pendingFrames[frameId]
        val slot = if (existingSlot == null) {
            evictOnePendingFrameIfFull()
            PendingFrameAssembly(
                frameId = frameId,
                totalChunks = totalChunks,
                expectedTotalBytes = totalBytes,
                widthPx = widthPx,
                heightPx = heightPx,
                monitorId = monitorId,
                isDelta = isDelta,
                order = order,
                hasExplicitSequence = hasExplicitSequence,
                frameSha256 = normalizedFrameHash,
                cursorX = cursorX,
                cursorY = cursorY,
                cursorVisible = cursorVisible || (cursorX != null && cursorY != null),
                windowLeft = windowLeft,
                windowTop = windowTop,
                windowWidth = windowWidth,
                windowHeight = windowHeight,
                targetHwnd = targetHwnd,
                startNs = nowNs,
                lastUpdatedNs = nowNs
            ).also { pendingFrames[frameId] = it }
        } else {
            if (totalChunks != existingSlot.totalChunks ||
                (existingSlot.expectedTotalBytes > 0 && totalBytes > 0 && totalBytes != existingSlot.expectedTotalBytes)
            ) {
                pendingFrames.remove(frameId)
                return FrameAssemblyResult.Rejected("Inconsistent chunk metadata for frame '$frameId'.", frameId)
            }
            if (normalizedFrameHash != null) {
                if (existingSlot.frameSha256 != null && existingSlot.frameSha256 != normalizedFrameHash) {
                    pendingFrames.remove(frameId)
                    return FrameAssemblyResult.Rejected("Inconsistent frame_sha256 metadata for frame '$frameId'.", frameId)
                }
                existingSlot.frameSha256 = normalizedFrameHash
            }
            if (targetHwnd != null && existingSlot.targetHwnd != null && targetHwnd != existingSlot.targetHwnd) {
                pendingFrames.remove(frameId)
                return FrameAssemblyResult.Rejected("Conflicting target HWND metadata for frame '$frameId'.", frameId)
            }
            existingSlot
        }

        val existingChunk = slot.chunks[chunkIndex]
        if (existingChunk != null) {
            return if (existingChunk.contentEquals(decodedChunk)) {
                slot.lastUpdatedNs = nowNs
                FrameAssemblyResult.PendingMoreChunks
            } else {
                pendingFrames.remove(frameId)
                FrameAssemblyResult.Rejected("Conflicting duplicate chunk $chunkIndex for frame '$frameId'.", frameId)
            }
        }

        val maxAllowed = if (slot.expectedTotalBytes > 0) slot.expectedTotalBytes else ProtocolConfig.MAX_SCREEN_FRAME_TOTAL_BYTES
        if (slot.accumulatedBytes + decodedChunk.size > maxAllowed) {
            pendingFrames.remove(frameId)
            return FrameAssemblyResult.Rejected("Reassembled bytes exceeded allowed limit ($maxAllowed).", frameId)
        }

        slot.chunks[chunkIndex] = decodedChunk
        slot.receivedChunkCount++
        slot.accumulatedBytes += decodedChunk.size
        slot.lastUpdatedNs = nowNs

        if (widthPx > 0 && slot.widthPx <= 0) slot.widthPx = widthPx
        if (heightPx > 0 && slot.heightPx <= 0) slot.heightPx = heightPx
        if (cursorX != null && cursorY != null) {
            slot.cursorX = cursorX
            slot.cursorY = cursorY
            slot.cursorVisible = cursorVisible || true
        }
        if (windowLeft != null && slot.windowLeft == null) slot.windowLeft = windowLeft
        if (windowTop != null && slot.windowTop == null) slot.windowTop = windowTop
        if (windowWidth != null && slot.windowWidth == null) slot.windowWidth = windowWidth
        if (windowHeight != null && slot.windowHeight == null) slot.windowHeight = windowHeight
        if (targetHwnd != null && slot.targetHwnd == null) slot.targetHwnd = targetHwnd

        if (slot.receivedChunkCount < slot.totalChunks) {
            return FrameAssemblyResult.PendingMoreChunks
        }

        pendingFrames.remove(frameId)

        if (slot.accumulatedBytes <= 0) {
            return FrameAssemblyResult.Rejected("Incomplete frame '${slot.frameId}': empty frame payload.", slot.frameId)
        }
        if (slot.expectedTotalBytes > 0 && slot.accumulatedBytes != slot.expectedTotalBytes) {
            return FrameAssemblyResult.Rejected(
                "Incomplete frame '${slot.frameId}': received ${slot.accumulatedBytes} bytes, expected ${slot.expectedTotalBytes}.",
                slot.frameId
            )
        }

        val assembled = ByteArray(slot.accumulatedBytes)
        var offset = 0
        for (idx in 0 until slot.totalChunks) {
            val part = slot.chunks[idx]
                ?: return FrameAssemblyResult.Rejected("Missing chunk $idx during assembly of '${slot.frameId}'.", slot.frameId)
            System.arraycopy(part, 0, assembled, offset, part.size)
            offset += part.size
        }

        val frameDigest = MessageDigest.getInstance("SHA-256").digest(assembled)
        val expectedHash = slot.frameSha256
        if (!expectedHash.isNullOrBlank()) {
            val actualFrameHash = bytesToHex(frameDigest)
            if (!actualFrameHash.equals(expectedHash, ignoreCase = true)) {
                return FrameAssemblyResult.Rejected("Reassembled frame '${slot.frameId}' SHA-256 mismatch.", slot.frameId)
            }
        }

        preemptOlderPendingFrames(slot)

        return finalizeFrame(
            frameId = slot.frameId,
            bytes = assembled,
            widthPx = slot.widthPx,
            heightPx = slot.heightPx,
            monitorId = slot.monitorId,
            isDelta = slot.isDelta,
            order = slot.order,
            hasExplicitSequence = slot.hasExplicitSequence,
            cursorX = slot.cursorX,
            cursorY = slot.cursorY,
            cursorVisible = slot.cursorVisible,
            chunkCount = slot.totalChunks.coerceAtLeast(1),
            assemblyStartNs = slot.startNs,
            precomputedDigest = frameDigest,
            windowLeft = slot.windowLeft,
            windowTop = slot.windowTop,
            windowWidth = slot.windowWidth,
            windowHeight = slot.windowHeight,
            targetHwnd = slot.targetHwnd
        )
    }

    private fun isValidBase64Payload(value: String): Boolean {
        if (value.isEmpty() || value.length % 4 == 1) return false
        var padSeen = false
        for (i in value.indices) {
            val c = value[i]
            if (c == '=') {
                padSeen = true
                if (i < value.length - 2) return false
            } else if (padSeen) {
                return false
            } else {
                val ok = (c in 'A'..'Z') || (c in 'a'..'z') || (c in '0'..'9') || c == '+' || c == '/' || c == '-' || c == '_'
                if (!ok) return false
            }
        }
        return true
    }

    private fun bytesToHex(digest: ByteArray): String {
        val hexChars = CharArray(digest.size * 2)
        for (i in digest.indices) {
            val v = digest[i].toInt() and 0xFF
            hexChars[i * 2] = HEX_ARRAY[v ushr 4]
            hexChars[i * 2 + 1] = HEX_ARRAY[v and 0x0F]
        }
        return String(hexChars)
    }

    private fun sha256Hex(bytes: ByteArray): String =
        bytesToHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    private fun finalizeFrame(
        frameId: String,
        bytes: ByteArray,
        widthPx: Int,
        heightPx: Int,
        monitorId: String,
        isDelta: Boolean,
        order: Long,
        hasExplicitSequence: Boolean,
        cursorX: Int? = null,
        cursorY: Int? = null,
        cursorVisible: Boolean = false,
        chunkCount: Int = 1,
        assemblyStartNs: Long = clockNs(),
        precomputedDigest: ByteArray? = null,
        windowLeft: Int? = null,
        windowTop: Int? = null,
        windowWidth: Int? = null,
        windowHeight: Int? = null,
        targetHwnd: Long? = null
    ): FrameAssemblyResult {
        val digest = precomputedDigest ?: MessageDigest.getInstance("SHA-256").digest(bytes)
        val duplicate = lastCompletedDigest != null && MessageDigest.isEqual(lastCompletedDigest, digest)
        lastCompletedDigest = digest
        if (order > 0L) {
            if (hasExplicitSequence) {
                if (order > lastCompletedOrder) {
                    lastCompletedOrder = order
                }
            } else {
                if (order > lastCompletedTimestampOrder) {
                    lastCompletedTimestampOrder = order
                }
            }
        }
        val completedNs = clockNs()
        return FrameAssemblyResult.Completed(
            AssembledScreenFrame(
                frameId = frameId,
                imageBytes = bytes,
                widthPx = widthPx,
                heightPx = heightPx,
                monitorId = monitorId,
                isDelta = isDelta,
                sequenceOrder = order,
                isDuplicateOfPrevious = duplicate,
                cursorX = cursorX,
                cursorY = cursorY,
                cursorVisible = cursorVisible,
                chunkCount = chunkCount,
                assemblyDurationNs = (completedNs - assemblyStartNs).coerceAtLeast(0L),
                assembledAtNs = completedNs,
                windowLeft = windowLeft,
                windowTop = windowTop,
                windowWidth = windowWidth,
                windowHeight = windowHeight,
                targetHwnd = targetHwnd
            )
        )
    }

    companion object {
        private const val DEFAULT_MAX_PENDING_FRAMES = 4
        private const val DEFAULT_PENDING_TIMEOUT_NS = 5_000_000_000L
        private const val EPOCH_ORDER_THRESHOLD = 1_000_000_000L
        private val HEX_ARRAY = "0123456789abcdef".toCharArray()
    }
}
