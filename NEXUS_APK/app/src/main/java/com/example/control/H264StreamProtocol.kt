package com.example.control

import com.example.crypto.toLowerHex
import com.example.protocol.ProtocolConfig
import org.bouncycastle.util.encoders.Base64
import java.security.MessageDigest

/**
 * H.264 stream configuration parsed from encrypted `video.config` event.
 */
data class H264ConfigPacket(
    val streamId: String,
    val streamMode: String,
    val hwnd: Long? = null,
    val codec: String = ProtocolConfig.VIDEO_CODEC_H264,
    val encoder: String = "",
    val width: Int,
    val height: Int,
    val fps: Int = ProtocolConfig.VIDEO_DEFAULT_FPS,
    val spsBytes: ByteArray,
    val ppsBytes: ByteArray,
    val timestampMonoMs: Long = 0L
) {
    fun hasSameDecoderParams(other: H264ConfigPacket?): Boolean {
        if (other == null) return false
        return streamId == other.streamId &&
            streamMode == other.streamMode &&
            hwnd == other.hwnd &&
            width == other.width &&
            height == other.height &&
            spsBytes.contentEquals(other.spsBytes) &&
            ppsBytes.contentEquals(other.ppsBytes)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is H264ConfigPacket) return false
        return streamId == other.streamId &&
            streamMode == other.streamMode &&
            hwnd == other.hwnd &&
            codec == other.codec &&
            encoder == other.encoder &&
            width == other.width &&
            height == other.height &&
            fps == other.fps &&
            spsBytes.contentEquals(other.spsBytes) &&
            ppsBytes.contentEquals(other.ppsBytes) &&
            timestampMonoMs == other.timestampMonoMs
    }

    override fun hashCode(): Int {
        var result = streamId.hashCode()
        result = 31 * result + streamMode.hashCode()
        result = 31 * result + (hwnd?.hashCode() ?: 0)
        result = 31 * result + width
        result = 31 * result + height
        result = 31 * result + spsBytes.contentHashCode()
        result = 31 * result + ppsBytes.contentHashCode()
        return result
    }
}

/**
 * Verified, assembled H.264 Annex-B access unit ready for sequence checks & MediaCodec submission.
 */
data class H264VideoFrame(
    val streamId: String,
    val streamMode: String,
    val hwnd: Long? = null,
    val frameId: String,
    val sequence: Long,
    val ptsUs: Long,
    val encodeDoneMonoMs: Long,
    val isKeyframe: Boolean,
    val codec: String = ProtocolConfig.VIDEO_CODEC_H264,
    val width: Int,
    val height: Int,
    val nalBytes: ByteArray,
    val chunkCount: Int = 1,
    val receivedAtMs: Long = 0L,
    val captureStartMonoMs: Long = 0L,
    val frameAgeMs: Long? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is H264VideoFrame) return false
        return streamId == other.streamId &&
            streamMode == other.streamMode &&
            hwnd == other.hwnd &&
            frameId == other.frameId &&
            sequence == other.sequence &&
            ptsUs == other.ptsUs &&
            isKeyframe == other.isKeyframe &&
            width == other.width &&
            height == other.height &&
            nalBytes.contentEquals(other.nalBytes) &&
            chunkCount == other.chunkCount
    }

    override fun hashCode(): Int {
        var result = streamId.hashCode()
        result = 31 * result + frameId.hashCode()
        result = 31 * result + sequence.hashCode()
        result = 31 * result + nalBytes.contentHashCode()
        return result
    }
}

/**
 * Public StateFlow snapshot of live H.264 desktop or application window video decoding.
 */
data class LiveVideoStreamState(
    val isStreaming: Boolean = false,
    val isConfigured: Boolean = false,
    val hasRenderedVideoFrame: Boolean = false,
    val awaitingKeyframe: Boolean = false,
    val streamId: String? = null,
    val streamMode: String = "desktop",
    val hwnd: Long? = null,
    val codec: String = ProtocolConfig.VIDEO_CODEC_H264,
    val encoder: String = "",
    val widthPx: Int = 0,
    val heightPx: Int = 0,
    val fps: Int = ProtocolConfig.VIDEO_DEFAULT_FPS,
    val bitrateKbps: Int = ProtocolConfig.VIDEO_DEFAULT_BITRATE_KBPS,
    val lastSequence: Long = 0L,
    val renderedFrameCount: Long = 0L,
    val renderedFps: Double = 0.0,
    val droppedFrames: Long = 0L,
    val sequenceGapCount: Long = 0L,
    val decodeErrorCount: Long = 0L,
    val lastFrameAtMs: Long? = null,
    val statusNote: String = "",
    val staleFramesDropped: Long = 0L
)

sealed class H264ChunkIngestResult {
    data class Completed(val frame: H264VideoFrame) : H264ChunkIngestResult()
    data class PendingMoreChunks(val frameId: String, val receivedChunks: Int, val totalChunks: Int) : H264ChunkIngestResult()
    data class Rejected(val reason: String, val needsKeyframe: Boolean = false) : H264ChunkIngestResult()
}

/**
 * Pure-JVM Annex-B H.264 NAL unit parser supporting both 3-byte (00 00 01) and 4-byte (00 00 00 01)
 * start codes, SPS/PPS/IDR/slice identification, and safe access unit preparation for MediaCodec.
 */
object H264AnnexBParser {
    const val NAL_TYPE_NON_IDR = 1
    const val NAL_TYPE_IDR = 5
    const val NAL_TYPE_SEI = 6
    const val NAL_TYPE_SPS = 7
    const val NAL_TYPE_PPS = 8
    const val NAL_TYPE_AUD = 9

    private val START_CODE_4 = byteArrayOf(0x00, 0x00, 0x00, 0x01)

    fun startCodeLengthAt(data: ByteArray, index: Int): Int {
        if (index < 0 || index + 3 > data.size) return 0
        if (data[index] == 0.toByte() && data[index + 1] == 0.toByte()) {
            if (index + 4 <= data.size && data[index + 2] == 0.toByte() && data[index + 3] == 1.toByte()) {
                return 4
            }
            if (data[index + 2] == 1.toByte()) {
                return 3
            }
        }
        return 0
    }

    /**
     * Splits an Annex-B stream into raw NAL units WITHOUT start codes.
     * If the input contains no start code at all and is non-empty, returns it as a single raw NALU.
     */
    fun splitNalPayloads(annexB: ByteArray): List<ByteArray> {
        if (annexB.isEmpty()) return emptyList()
        val boundaries = ArrayList<Pair<Int, Int>>()
        var i = 0
        while (i <= annexB.size - 3) {
            val scLen = startCodeLengthAt(annexB, i)
            if (scLen > 0) {
                boundaries.add(i to scLen)
                i += scLen
            } else {
                i++
            }
        }
        if (boundaries.isEmpty()) {
            return listOf(annexB.copyOf())
        }
        val out = ArrayList<ByteArray>(boundaries.size)
        for (idx in boundaries.indices) {
            val (startIdx, scLen) = boundaries[idx]
            val payloadStart = startIdx + scLen
            val payloadEnd = if (idx + 1 < boundaries.size) boundaries[idx + 1].first else annexB.size
            if (payloadEnd > payloadStart) {
                out.add(annexB.copyOfRange(payloadStart, payloadEnd))
            }
        }
        return out
    }

    /**
     * Normalizes an Annex-B byte buffer (3-byte or 4-byte start codes, or raw single NALU)
     * so every NALU begins with the canonical 4-byte `00 00 00 01` start code.
     */
    fun normalizeTo4ByteAnnexB(data: ByteArray): ByteArray {
        val payloads = splitNalPayloads(data)
        if (payloads.isEmpty()) return ByteArray(0)
        var totalSize = 0
        payloads.forEach { totalSize += 4 + it.size }
        val out = ByteArray(totalSize)
        var offset = 0
        for (p in payloads) {
            System.arraycopy(START_CODE_4, 0, out, offset, 4)
            offset += 4
            System.arraycopy(p, 0, out, offset, p.size)
            offset += p.size
        }
        return out
    }

    fun ensureAnnexBStartCode(raw: ByteArray): ByteArray {
        if (raw.isEmpty()) return ByteArray(0)
        if (startCodeLengthAt(raw, 0) == 4) return raw
        if (startCodeLengthAt(raw, 0) == 3) {
            return byteArrayOf(0x00) + raw
        }
        return START_CODE_4 + raw
    }

    fun nalUnitTypeFromPayload(payloadWithoutStartCode: ByteArray): Int {
        if (payloadWithoutStartCode.isEmpty()) return -1
        return payloadWithoutStartCode[0].toInt() and 0x1F
    }

    fun nalTypes(annexB: ByteArray): List<Int> =
        splitNalPayloads(annexB).map { nalUnitTypeFromPayload(it) }

    fun containsNalType(annexB: ByteArray, targetType: Int): Boolean =
        splitNalPayloads(annexB).any { nalUnitTypeFromPayload(it) == targetType }

    fun isIdrFrame(annexB: ByteArray): Boolean =
        containsNalType(annexB, NAL_TYPE_IDR)

    fun extractSpsPps(annexB: ByteArray): Pair<ByteArray?, ByteArray?> {
        var sps: ByteArray? = null
        var pps: ByteArray? = null
        for (payload in splitNalPayloads(annexB)) {
            when (nalUnitTypeFromPayload(payload)) {
                NAL_TYPE_SPS -> if (sps == null) sps = START_CODE_4 + payload
                NAL_TYPE_PPS -> if (pps == null) pps = START_CODE_4 + payload
            }
        }
        return sps to pps
    }

    fun isValidConfigNal(bytes: ByteArray, expectedNalType: Int): Boolean {
        if (bytes.size < 2) return false
        val payloads = splitNalPayloads(bytes)
        if (payloads.isEmpty()) return false
        return payloads.any { nalUnitTypeFromPayload(it) == expectedNalType && it.size >= 2 }
    }

    /**
     * Prepares a single Annex-B Access Unit for MediaCodec submission.
     * If `isKeyframe == true` and the AU does not already contain SPS+PPS, prepends cached SPS and PPS.
     */
    fun prepareAccessUnit(
        nalBytes: ByteArray,
        isKeyframe: Boolean,
        spsBytes: ByteArray?,
        ppsBytes: ByteArray?
    ): ByteArray {
        val normalized = normalizeTo4ByteAnnexB(nalBytes)
        if (normalized.isEmpty()) return normalized
        if (!isKeyframe) return normalized
        val hasSps = containsNalType(normalized, NAL_TYPE_SPS)
        val hasPps = containsNalType(normalized, NAL_TYPE_PPS)
        if (hasSps && hasPps) return normalized
        val sps = spsBytes?.let { ensureAnnexBStartCode(it) }.takeIf { it != null && it.isNotEmpty() }
        val pps = ppsBytes?.let { ensureAnnexBStartCode(it) }.takeIf { it != null && it.isNotEmpty() }
        if (sps == null && pps == null) return normalized
        val prefixSize = (if (!hasSps && sps != null) sps.size else 0) +
            (if (!hasPps && pps != null) pps.size else 0)
        if (prefixSize == 0) return normalized
        val combined = ByteArray(prefixSize + normalized.size)
        var offset = 0
        if (!hasSps && sps != null) {
            System.arraycopy(sps, 0, combined, offset, sps.size)
            offset += sps.size
        }
        if (!hasPps && pps != null) {
            System.arraycopy(pps, 0, combined, offset, pps.size)
            offset += pps.size
        }
        System.arraycopy(normalized, 0, combined, offset, normalized.size)
        return combined
    }
}

/**
 * Reassembles chunked (`video.frame_chunk`) and unchunked (`video.frame`) H.264 Annex-B frames.
 * Enforces SHA-256 verification on reassembled chunked payloads, strict bounds, stream isolation,
 * and timeout expiry for incomplete frames.
 */
class VideoFrameChunkReassembler(
    private val nanoClock: () -> Long = { System.nanoTime() },
    private val maxPendingFrames: Int = 4,
    private val pendingTimeoutNs: Long = 2_500_000_000L,
    private val maxTotalPendingBytes: Int = DEFAULT_MAX_TOTAL_PENDING_BYTES
) {
    private data class PendingAssembly(
        val frameId: String,
        val streamId: String,
        val streamMode: String,
        val hwnd: Long?,
        val sequence: Long,
        val ptsUs: Long,
        val encodeDoneMonoMs: Long,
        val isKeyframe: Boolean,
        val codec: String,
        val width: Int,
        val height: Int,
        val totalChunks: Int,
        val totalBytes: Int,
        val frameSha256: String,
        val createdAtNs: Long,
        val timeoutNs: Long,
        val receivedAtMs: Long,
        val captureStartMonoMs: Long = 0L,
        val frameAgeMs: Long? = null,
        val chunks: Array<ByteArray?> = arrayOfNulls(totalChunks)
    ) {
        var receivedCount: Int = 0
    }

    private val pending = LinkedHashMap<String, PendingAssembly>()
    private var completedCount: Long = 0L
    private var rejectedCount: Long = 0L
    private var expiredCount: Long = 0L

    @Synchronized
    fun reset() {
        pending.clear()
    }

    @Synchronized
    fun pendingAssemblyCount(): Int = pending.size

    @Synchronized
    fun completedFrameCount(): Long = completedCount

    @Synchronized
    fun rejectedFrameCount(): Long = rejectedCount

    @Synchronized
    fun expiredFrameCount(): Long = expiredCount

    @Synchronized
    fun pendingTotalBytes(): Int = pending.values.sumOf { it.totalBytes.coerceAtLeast(0) }

    @Synchronized
    fun ingestSingleFrame(
        streamId: String,
        streamMode: String,
        hwnd: Long?,
        frameId: String,
        sequence: Long,
        ptsUs: Long,
        encodeDoneMonoMs: Long,
        isKeyframe: Boolean,
        codec: String,
        width: Int,
        height: Int,
        declaredBytes: Int?,
        nalB64: String,
        receivedAtMs: Long,
        captureStartMonoMs: Long = 0L,
        frameAgeMs: Long? = null
    ): H264ChunkIngestResult {
        expireStaleAssembliesLocked(nanoClock())
        if (streamId.isBlank() || frameId.isBlank() || sequence <= 0L) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Invalid single video.frame metadata", needsKeyframe = isKeyframe)
        }
        if (nalB64.isBlank()) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Empty nal_b64 in video.frame", needsKeyframe = isKeyframe)
        }
        val decoded = try {
            Base64.decode(nalB64.trim())
        } catch (_: Exception) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Invalid base64 in video.frame", needsKeyframe = isKeyframe)
        }
        if (decoded.isEmpty() || decoded.size > ProtocolConfig.MAX_VIDEO_FRAME_TOTAL_BYTES) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Decoded video.frame size out of bounds", needsKeyframe = isKeyframe)
        }
        if (declaredBytes != null && declaredBytes > 0 && decoded.size != declaredBytes) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected(
                "video.frame byte length mismatch (expected=$declaredBytes actual=${decoded.size})",
                needsKeyframe = isKeyframe
            )
        }
        val frame = H264VideoFrame(
            streamId = streamId,
            streamMode = streamMode,
            hwnd = hwnd,
            frameId = frameId,
            sequence = sequence,
            ptsUs = ptsUs.coerceAtLeast(0L),
            encodeDoneMonoMs = encodeDoneMonoMs,
            isKeyframe = isKeyframe || H264AnnexBParser.isIdrFrame(decoded),
            codec = codec.ifBlank { ProtocolConfig.VIDEO_CODEC_H264 },
            width = width.coerceAtLeast(0),
            height = height.coerceAtLeast(0),
            nalBytes = decoded,
            chunkCount = 1,
            receivedAtMs = receivedAtMs,
            captureStartMonoMs = captureStartMonoMs,
            frameAgeMs = frameAgeMs
        )
        completedCount++
        return H264ChunkIngestResult.Completed(frame)
    }

    @Synchronized
    fun ingestChunk(
        streamId: String,
        streamMode: String,
        hwnd: Long?,
        frameId: String,
        sequence: Long,
        ptsUs: Long,
        encodeDoneMonoMs: Long,
        isKeyframe: Boolean,
        codec: String,
        width: Int,
        height: Int,
        totalBytes: Int,
        frameSha256: String,
        chunkIndex: Int,
        totalChunks: Int,
        chunkB64: String,
        receivedAtMs: Long,
        captureStartMonoMs: Long = 0L,
        frameAgeMs: Long? = null
    ): H264ChunkIngestResult {
        val nowNs = nanoClock()
        expireStaleAssembliesLocked(nowNs)

        if (streamId.isBlank() || frameId.isBlank() || sequence <= 0L) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Invalid video.frame_chunk metadata", needsKeyframe = isKeyframe)
        }
        if (totalChunks !in 1..ProtocolConfig.MAX_VIDEO_CHUNKS_PER_FRAME || chunkIndex !in 0 until totalChunks) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected(
                "Invalid chunk bounds ($chunkIndex/$totalChunks)",
                needsKeyframe = isKeyframe
            )
        }
        if (totalBytes <= 0 || totalBytes > ProtocolConfig.MAX_VIDEO_FRAME_TOTAL_BYTES) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Invalid total_bytes=$totalBytes", needsKeyframe = isKeyframe)
        }
        val expectedHash = frameSha256.trim().lowercase()
        if (expectedHash.length != 64 || !expectedHash.all { it in '0'..'9' || it in 'a'..'f' }) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Invalid or missing frame_sha256", needsKeyframe = isKeyframe)
        }
        if (chunkB64.isBlank()) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Empty chunk_b64", needsKeyframe = isKeyframe)
        }
        val decodedChunk = try {
            Base64.decode(chunkB64.trim())
        } catch (_: Exception) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Invalid base64 in video.frame_chunk", needsKeyframe = isKeyframe)
        }
        if (decodedChunk.isEmpty() || decodedChunk.size > totalBytes) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected("Invalid decoded chunk size", needsKeyframe = isKeyframe)
        }

        val existing = pending[frameId]
        val assembly = if (existing != null) {
            val metadataMismatch = existing.streamId != streamId ||
                existing.totalChunks != totalChunks ||
                existing.totalBytes != totalBytes ||
                existing.frameSha256 != expectedHash ||
                existing.hwnd != hwnd ||
                existing.sequence != sequence
            if (metadataMismatch) {
                pending.remove(frameId)
                rejectedCount++
                return H264ChunkIngestResult.Rejected(
                    "Conflicting metadata for pending frame_id=$frameId",
                    needsKeyframe = existing.isKeyframe || isKeyframe
                )
            }
            existing
        } else {
            var currentPendingBytes = pending.values.sumOf { it.totalBytes.coerceAtLeast(0) }
            while (pending.isNotEmpty() &&
                (pending.size >= maxPendingFrames || currentPendingBytes + totalBytes > maxTotalPendingBytes)
            ) {
                val oldestKey = pending.keys.firstOrNull() ?: break
                val evicted = pending.remove(oldestKey)
                currentPendingBytes -= evicted?.totalBytes?.coerceAtLeast(0) ?: 0
                expiredCount++
            }
            PendingAssembly(
                frameId = frameId,
                streamId = streamId,
                streamMode = streamMode,
                hwnd = hwnd,
                sequence = sequence,
                ptsUs = ptsUs.coerceAtLeast(0L),
                encodeDoneMonoMs = encodeDoneMonoMs,
                isKeyframe = isKeyframe,
                codec = codec.ifBlank { ProtocolConfig.VIDEO_CODEC_H264 },
                width = width.coerceAtLeast(0),
                height = height.coerceAtLeast(0),
                totalChunks = totalChunks,
                totalBytes = totalBytes,
                frameSha256 = expectedHash,
                createdAtNs = nowNs,
                timeoutNs = computeAdaptiveTimeoutNs(totalBytes, totalChunks),
                receivedAtMs = receivedAtMs,
                captureStartMonoMs = captureStartMonoMs,
                frameAgeMs = frameAgeMs
            ).also { pending[frameId] = it }
        }

        val priorChunk = assembly.chunks[chunkIndex]
        if (priorChunk != null) {
            return if (priorChunk.contentEquals(decodedChunk)) {
                H264ChunkIngestResult.PendingMoreChunks(frameId, assembly.receivedCount, totalChunks)
            } else {
                pending.remove(frameId)
                rejectedCount++
                H264ChunkIngestResult.Rejected(
                    "Conflicting duplicate chunk #$chunkIndex for $frameId",
                    needsKeyframe = assembly.isKeyframe || isKeyframe
                )
            }
        }

        assembly.chunks[chunkIndex] = decodedChunk
        assembly.receivedCount += 1

        if (assembly.receivedCount < assembly.totalChunks) {
            return H264ChunkIngestResult.PendingMoreChunks(frameId, assembly.receivedCount, totalChunks)
        }

        pending.remove(frameId)
        val combinedSize = assembly.chunks.sumOf { it?.size ?: 0 }
        if (combinedSize != assembly.totalBytes) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected(
                "Assembled byte length mismatch (expected=${assembly.totalBytes} actual=$combinedSize)",
                needsKeyframe = assembly.isKeyframe
            )
        }
        val combined = ByteArray(combinedSize)
        var offset = 0
        for (chunk in assembly.chunks) {
            if (chunk == null) {
                rejectedCount++
                return H264ChunkIngestResult.Rejected("Missing chunk during assembly", needsKeyframe = assembly.isKeyframe)
            }
            System.arraycopy(chunk, 0, combined, offset, chunk.size)
            offset += chunk.size
        }

        val actualSha = MessageDigest.getInstance("SHA-256").digest(combined).toLowerHex()
        if (actualSha != assembly.frameSha256) {
            rejectedCount++
            return H264ChunkIngestResult.Rejected(
                "frame_sha256 mismatch on $frameId",
                needsKeyframe = assembly.isKeyframe
            )
        }

        val resolvedKeyframe = assembly.isKeyframe || H264AnnexBParser.isIdrFrame(combined)
        val frame = H264VideoFrame(
            streamId = assembly.streamId,
            streamMode = assembly.streamMode,
            hwnd = assembly.hwnd,
            frameId = assembly.frameId,
            sequence = assembly.sequence,
            ptsUs = assembly.ptsUs,
            encodeDoneMonoMs = assembly.encodeDoneMonoMs,
            isKeyframe = resolvedKeyframe,
            codec = assembly.codec,
            width = assembly.width,
            height = assembly.height,
            nalBytes = combined,
            chunkCount = assembly.totalChunks,
            receivedAtMs = assembly.receivedAtMs,
            captureStartMonoMs = assembly.captureStartMonoMs,
            frameAgeMs = assembly.frameAgeMs
        )
        completedCount++
        return H264ChunkIngestResult.Completed(frame)
    }

    internal fun computeAdaptiveTimeoutNs(totalBytes: Int, totalChunks: Int): Long {
        val extraForBytesNs = (totalBytes.coerceAtLeast(0).toLong() / 65_536L) * 450_000_000L
        val extraForChunksNs = (totalChunks - 1).coerceAtLeast(0).toLong() * 40_000_000L
        val maxAdaptiveNs = maxOf(pendingTimeoutNs, 8_000_000_000L)
        return (pendingTimeoutNs + extraForBytesNs + extraForChunksNs).coerceIn(pendingTimeoutNs, maxAdaptiveNs)
    }

    private fun expireStaleAssembliesLocked(nowNs: Long) {
        val it = pending.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if ((nowNs - entry.value.createdAtNs) >= entry.value.timeoutNs) {
                it.remove()
                expiredCount++
            }
        }
    }

    companion object {
        internal const val DEFAULT_MAX_TOTAL_PENDING_BYTES = 4 * 1024 * 1024
    }
}

sealed class VideoSequenceDecision {
    data class Accept(
        val recoveredFromGap: Boolean,
        val gapDetected: Boolean
    ) : VideoSequenceDecision()

    data class Drop(
        val reason: String,
        val shouldRequestKeyframe: Boolean,
        val isGap: Boolean = false
    ) : VideoSequenceDecision()
}

/**
 * Per-stream H.264 video frame sequence & keyframe-recovery tracker.
 * Completely independent from `SessionCryptoChannel` monotonic AES-256-GCM sequence numbers:
 * dropped P-frames on the PC priority queue create gaps in `video.frame.sequence`, which this
 * tracker detects so dependent P-frames are held back until a clean IDR keyframe arrives.
 */
class VideoSequenceTracker(
    private val keyframeCooldownMs: Long = ProtocolConfig.VIDEO_KEYFRAME_REQUEST_COOLDOWN_MS
) {
    private var activeStreamId: String? = null
    private var lastAcceptedSequence: Long = 0L
    private var awaitingKeyframe: Boolean = true
    private var lastKeyframeRequestAtMs: Long = 0L

    @Synchronized
    fun reset(streamId: String? = null) {
        activeStreamId = streamId?.takeIf { it.isNotBlank() }
        lastAcceptedSequence = 0L
        awaitingKeyframe = true
        lastKeyframeRequestAtMs = 0L
    }

    @Synchronized
    fun markAwaitingKeyframe() {
        awaitingKeyframe = true
    }

    @Synchronized
    fun isAwaitingKeyframe(): Boolean = awaitingKeyframe

    @Synchronized
    fun currentStreamId(): String? = activeStreamId

    @Synchronized
    fun lastSequence(): Long = lastAcceptedSequence

    @Synchronized
    fun canSendKeyframeRequest(nowMs: Long): Boolean {
        if (lastKeyframeRequestAtMs == 0L || (nowMs - lastKeyframeRequestAtMs) >= keyframeCooldownMs) {
            lastKeyframeRequestAtMs = nowMs
            return true
        }
        return false
    }

    @Synchronized
    fun evaluateFrame(
        streamId: String,
        sequence: Long,
        isKeyframe: Boolean,
        nowMs: Long
    ): VideoSequenceDecision {
        if (streamId.isBlank() || sequence <= 0L) {
            return VideoSequenceDecision.Drop("invalid_stream_or_sequence", shouldRequestKeyframe = false)
        }
        if (activeStreamId != null && activeStreamId != streamId) {
            // Stream restarted with a new stream_id; reset sequence state for the new stream
            activeStreamId = streamId
            lastAcceptedSequence = 0L
            awaitingKeyframe = true
        } else if (activeStreamId == null) {
            activeStreamId = streamId
            awaitingKeyframe = true
        }

        if (lastAcceptedSequence > 0L && sequence <= lastAcceptedSequence) {
            return VideoSequenceDecision.Drop("stale_or_duplicate_sequence", shouldRequestKeyframe = false)
        }

        val hadGap = lastAcceptedSequence > 0L && sequence > lastAcceptedSequence + 1L
        if (hadGap && !isKeyframe) {
            awaitingKeyframe = true
            return VideoSequenceDecision.Drop(
                reason = "sequence_gap_${lastAcceptedSequence}_to_$sequence",
                shouldRequestKeyframe = canSendKeyframeRequest(nowMs),
                isGap = true
            )
        }

        if (awaitingKeyframe && !isKeyframe) {
            return VideoSequenceDecision.Drop(
                reason = "awaiting_idr_keyframe",
                shouldRequestKeyframe = canSendKeyframeRequest(nowMs),
                isGap = hadGap
            )
        }

        val wasAwaiting = awaitingKeyframe
        lastAcceptedSequence = sequence
        awaitingKeyframe = false
        return VideoSequenceDecision.Accept(
            recoveredFromGap = wasAwaiting && isKeyframe,
            gapDetected = hadGap
        )
    }
}
