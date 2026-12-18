package com.example

import android.content.Context
import android.graphics.SurfaceTexture
import android.media.MediaCodec
import android.view.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.CodecOutputResult
import com.example.control.H264AnnexBParser
import com.example.control.H264ChunkIngestResult
import com.example.control.H264CodecAdapter
import com.example.control.H264ConfigPacket
import com.example.control.H264VideoFrame
import com.example.control.LiveVideoStreamState
import com.example.control.VideoFrameChunkReassembler
import com.example.control.VideoSequenceDecision
import com.example.control.VideoSequenceTracker
import com.example.control.VideoStreamDecoder
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.InMemorySecretVault
import com.example.data.AppOutputMode
import com.example.data.AppOutputViewerState
import com.example.data.Remote296Repository
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteWindowInfo
import com.example.data.SessionCryptoStatus
import com.example.data.WindowInputResult
import com.example.data.db.Remote296Database
import com.example.network.RelayWebSocketClient
import com.example.protocol.ProtocolConfig
import com.example.ui.screens.LiveAppScreen
import com.example.ui.screens.RemoteControlScreen
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.bouncycastle.util.encoders.Base64
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusH264VideoStreamingTest {

    @get:Rule
    val composeRule = createComposeRule()

    // Synthetic Annex-B H.264 NAL test vectors (SPS=7, PPS=8, IDR=5, non-IDR=1)
    private val sampleSpsPayload = byteArrayOf(0x67, 0x42, 0xC0.toByte(), 0x1F, 0xD9.toByte(), 0x01, 0x40, 0x16, 0xE4.toByte())
    private val samplePpsPayload = byteArrayOf(0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
    private val sampleIdrPayload = byteArrayOf(0x65, 0x88.toByte(), 0x84.toByte(), 0x21, 0xA0.toByte(), 0x55)
    private val samplePFramePayload = byteArrayOf(0x41, 0x9A.toByte(), 0x24, 0x6C, 0x10)

    private val start4 = byteArrayOf(0x00, 0x00, 0x00, 0x01)
    private val start3 = byteArrayOf(0x00, 0x00, 0x01)

    private val sampleSpsAnnexB = start4 + sampleSpsPayload
    private val samplePpsAnnexB = start4 + samplePpsPayload
    private val sampleIdrAnnexB = start4 + sampleIdrPayload
    private val samplePFrameAnnexB = start4 + samplePFramePayload

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /**
     * Deterministic fake `H264CodecAdapter` capturing every `configure()`, `queueInputBuffer()`,
     * `INFO_OUTPUT_FORMAT_CHANGED`, `releaseOutputBuffer(render=true)`, and `release()` call,
     * with programmable exception injection to verify error recovery.
     */
    private class FakeH264CodecAdapter(
        private val emitFormatChangedWidth: Int = 0,
        private val emitFormatChangedHeight: Int = 0,
        private val throwOnQueueCallNumber: Int = -1
    ) : H264CodecAdapter {
        var configuredConfig: H264ConfigPacket? = null
        var configuredSurface: Surface? = null
        var started = false
        var stopped = false
        var released = false
        val queuedFrames = mutableListOf<Triple<ByteArray, Long, Int>>()
        var renderedOutputCount = 0
        private var pendingOutputAvailable = false
        private var emitFormatChangeOnce = emitFormatChangedWidth > 0 && emitFormatChangedHeight > 0
        private val inputBuf = ByteBuffer.allocate(256 * 1024)
        private var queueCalls = 0

        override fun configure(config: H264ConfigPacket, surface: Surface) {
            configuredConfig = config
            configuredSurface = surface
        }

        override fun start() {
            started = true
        }

        override fun dequeueInputBuffer(timeoutUs: Long): Int = 0

        override fun getInputBuffer(index: Int): ByteBuffer = inputBuf

        override fun queueInputBuffer(index: Int, offset: Int, size: Int, presentationTimeUs: Long, flags: Int) {
            queueCalls++
            if (throwOnQueueCallNumber > 0 && queueCalls == throwOnQueueCallNumber) {
                throw IllegalStateException("Injected MediaCodec queueInputBuffer failure")
            }
            val copy = ByteArray(size)
            inputBuf.position(offset)
            inputBuf.get(copy, 0, size)
            queuedFrames.add(Triple(copy, presentationTimeUs, flags))
            pendingOutputAvailable = true
        }

        override fun dequeueOutputBuffer(timeoutUs: Long): CodecOutputResult {
            if (emitFormatChangeOnce) {
                emitFormatChangeOnce = false
                return CodecOutputResult(
                    indexOrStatus = MediaCodec.INFO_OUTPUT_FORMAT_CHANGED,
                    outputWidth = emitFormatChangedWidth,
                    outputHeight = emitFormatChangedHeight
                )
            }
            if (pendingOutputAvailable) {
                pendingOutputAvailable = false
                return CodecOutputResult(indexOrStatus = 0)
            }
            return CodecOutputResult(indexOrStatus = MediaCodec.INFO_TRY_AGAIN_LATER)
        }

        override fun releaseOutputBuffer(index: Int, render: Boolean) {
            if (render) renderedOutputCount++
        }

        override fun stop() {
            stopped = true
        }

        override fun release() {
            released = true
        }
    }

    private class H264RepoHarness(
        context: Context,
        private val clockNowMs: AtomicLong = AtomicLong(10_000L),
        private val createdCodecs: CopyOnWriteArrayList<FakeH264CodecAdapter> = CopyOnWriteArrayList(),
        private val nextCodecFactory: (Int) -> FakeH264CodecAdapter = { FakeH264CodecAdapter() }
    ) {
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val sentFrames = CopyOnWriteArrayList<String>()
        private val codecCreateCount = AtomicInteger(0)

        private var activeListener: okhttp3.WebSocketListener? = null
        private var fakeWs: okhttp3.WebSocket? = null

        val relayClient = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                activeListener = listener
                object : okhttp3.WebSocket {
                    override fun request() = req
                    override fun queueSize() = 0L
                    override fun send(text: String): Boolean {
                        sentFrames.add(text)
                        return true
                    }
                    override fun send(bytes: okio.ByteString) = true
                    override fun close(code: Int, reason: String?) = true
                    override fun cancel() {}
                }.also { fakeWs = it }
            }
        )
        val prefsHandle = createIsolatedTestPreferences("nexus_h264_${System.nanoTime()}")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x3A }
        val pcEdPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEdSeed))

        val repo = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relayClient,
            vault = vault,
            identityManager = identityMgr,
            scope = scope,
            clockMs = { clockNowMs.get() },
            videoCodecAdapterFactory = {
                nextCodecFactory(codecCreateCount.incrementAndGet()).also { createdCodecs.add(it) }
            },
            synchronousVideoDecoderForTests = true
        )

        lateinit var pcKeys: DirectionalSessionKeys
        lateinit var pcChannel: com.example.crypto.SessionCryptoChannel

        suspend fun establishV2Session() {
            prefs.clearAuthCooldown()
            prefs.pinPcPublicKey("pc-h264-1", pcEdPubB64)
            prefs.setHasRegisteredWithRelay(true)

            relayClient.connectSuspending(
                ProtocolConfig.DEFAULT_RELAY_URL,
                repo.identity.value.deviceId,
                autoReconnect = false
            )
            val listener = activeListener!!
            val ws = fakeWs!!
            listener.onOpen(
                ws,
                okhttp3.Response.Builder()
                    .request(ws.request())
                    .protocol(okhttp3.Protocol.HTTP_1_1)
                    .code(101)
                    .message("Switching Protocols")
                    .build()
            )
            listener.onMessage(
                ws,
                """{"type":"auth_challenge","nonce":"nonce-h264-296-valid","connection_id":"c-h264","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )
            listener.onMessage(
                ws,
                """{"type":"register_apk","status":"authenticated","device_id":"${repo.identity.value.deviceId}"}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
            }
            listener.onMessage(
                ws,
                """{"type":"device_list","devices":[{"device_id":"pc-h264-1","device_name":"Studio-H264","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
            )
            withTimeout(3_000L) {
                repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-h264-1" && it.isOnline } }
            }

            assertTrue(repo.connectToComputer("pc-h264-1", "H264Pass!296".toCharArray()).isSuccess)
            listener.onMessage(
                ws,
                """{"type":"connect_accepted","pc_id":"pc-h264-1","pc_name":"Studio-H264","pc_public_key":"$pcEdPubB64"}"""
            )
            val initWire = withTimeout(3_000L) {
                while (sentFrames.none { it.contains("auth.handshake.initiate") }) delay(10L)
                JSONObject(sentFrames.last { it.contains("auth.handshake.initiate") })
            }
            val initReqId = initWire.getJSONObject("payload").getString("request_id")
            val cliNonce = initWire.getJSONObject("payload").getString("client_nonce")

            val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val pcSig = Base64.toBase64String(
                AuthCryptoEngine.ed25519SignWithSeed(
                    pcEdSeed,
                    AuthCryptoEngine.pcHandshakeSignatureTranscript(
                        "sess-h264", "pc-h264-1", repo.identity.value.deviceId,
                        pcKex.publicKeyBase64, "srv-h264", cliNonce
                    )
                )
            )
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-h264-1","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"sess-h264","pc_device_id":"pc-h264-1","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"srv-h264","pc_signature_b64":"$pcSig"},"error":null}}"""
            )

            val compWire = withTimeout(3_000L) {
                while (sentFrames.none { it.contains("auth.handshake.complete") }) delay(10L)
                JSONObject(sentFrames.last { it.contains("auth.handshake.complete") })
            }
            val compPayload = compWire.getJSONObject("payload")
            val compReqId = compPayload.getString("request_id")
            val clientX25519PubB64 = compPayload.getString("client_x25519_pub_b64")
            val pcShared = pcKex.computeSharedSecret(Base64.decode(clientX25519PubB64))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
                sharedSecret = pcShared,
                sessionId = "sess-h264",
                pcDeviceId = "pc-h264-1",
                apkId = repo.identity.value.deviceId,
                pcX25519PubB64 = pcKex.publicKeyBase64,
                clientX25519PubB64 = clientX25519PubB64,
                serverNonce = "srv-h264",
                clientNonce = cliNonce
            )
            pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, "sess-h264")

            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-h264-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"sess-h264","session_token":"tok-h264","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED }
            }
        }

        fun sendFromPc(innerJson: String) {
            val env = pcChannel.encrypt(innerJson.toByteArray(StandardCharsets.UTF_8))
            val incoming = JSONObject().apply {
                put("type", "encrypted_message")
                put("sender_id", "pc-h264-1")
                put("payload", env.toJson())
            }.toString()
            activeListener!!.onMessage(fakeWs!!, incoming)
        }

        fun decryptC2pAction(wireFrameJson: String): JSONObject {
            val env = com.example.crypto.EncryptedEnvelopeData.fromJson(
                JSONObject(wireFrameJson).getJSONObject("payload")
            )!!
            val nonce = Base64.decode(env.nonceBase64)
            val ct = Base64.decode(env.ciphertextBase64)
            val aad = AuthCryptoEngine.buildAad(env.sessionId, env.direction, env.epoch, env.seq)
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                javax.crypto.Cipher.DECRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(pcKeys.c2pKey, "AES"),
                javax.crypto.spec.GCMParameterSpec(128, nonce)
            )
            cipher.updateAAD(aad.toByteArray(StandardCharsets.UTF_8))
            return JSONObject(String(cipher.doFinal(ct), StandardCharsets.UTF_8))
        }

        fun allSentActions(): List<JSONObject> = sentFrames.mapNotNull {
            runCatching { decryptC2pAction(it) }.getOrNull()
        }

        fun close() {
            runCatching { pcKeys.zeroSensitiveMaterial() }
            runCatching { pcChannel.destroy() }
            relayClient.shutdown()
            repo.shutdown()
            prefsHandle.close()
            scope.cancel()
            db.close()
        }
    }

    @Test
    fun `test1 - SPS PPS video_config validation accepts valid Annex-B and rejects malformed configs`() {
        assertTrue(H264AnnexBParser.isValidConfigNal(sampleSpsAnnexB, H264AnnexBParser.NAL_TYPE_SPS))
        assertTrue(H264AnnexBParser.isValidConfigNal(samplePpsAnnexB, H264AnnexBParser.NAL_TYPE_PPS))
        // 3-byte start code & raw NAL without start code also validate cleanly
        assertTrue(H264AnnexBParser.isValidConfigNal(start3 + sampleSpsPayload, H264AnnexBParser.NAL_TYPE_SPS))
        assertTrue(H264AnnexBParser.isValidConfigNal(samplePpsPayload, H264AnnexBParser.NAL_TYPE_PPS))

        // Swapped types, truncated/empty arrays, or IDR bytes must be rejected
        assertFalse(H264AnnexBParser.isValidConfigNal(samplePpsAnnexB, H264AnnexBParser.NAL_TYPE_SPS))
        assertFalse(H264AnnexBParser.isValidConfigNal(sampleSpsAnnexB, H264AnnexBParser.NAL_TYPE_PPS))
        assertFalse(H264AnnexBParser.isValidConfigNal(ByteArray(0), H264AnnexBParser.NAL_TYPE_SPS))
        assertFalse(H264AnnexBParser.isValidConfigNal(start4 + byteArrayOf(0x67), H264AnnexBParser.NAL_TYPE_SPS))
        assertFalse(H264AnnexBParser.isValidConfigNal(sampleIdrAnnexB, H264AnnexBParser.NAL_TYPE_SPS))

        // Decoder applyConfig refuses invalid config packets before instantiating any codec
        val codecsCreated = mutableListOf<FakeH264CodecAdapter>()
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            val decoder = VideoStreamDecoder(
                streamMode = "desktop",
                onRequestKeyframe = {},
                codecFactory = { FakeH264CodecAdapter().also { codecsCreated.add(it) } },
                surfaceValidityChecker = { true },
                synchronousForTests = true
            )
            decoder.attachSurface("owner", surface)

            // Invalid: zero dimensions & swapped SPS/PPS
            decoder.applyConfig(
                H264ConfigPacket("s-bad", "desktop", width = 0, height = 720, spsBytes = sampleSpsAnnexB, ppsBytes = samplePpsAnnexB)
            )
            decoder.applyConfig(
                H264ConfigPacket("s-bad2", "desktop", width = 1280, height = 720, spsBytes = samplePpsAnnexB, ppsBytes = sampleSpsAnnexB)
            )
            assertTrue(codecsCreated.isEmpty())
            assertFalse(decoder.state.value.isConfigured)

            // Valid config configures codec immediately
            decoder.applyConfig(
                H264ConfigPacket("s-good", "desktop", width = 1280, height = 720, encoder = "libx264", spsBytes = sampleSpsAnnexB, ppsBytes = samplePpsAnnexB)
            )
            assertEquals(1, codecsCreated.size)
            assertTrue(decoder.state.value.isConfigured)
            assertEquals(1280, decoder.state.value.widthPx)
            assertEquals(720, decoder.state.value.heightPx)
            decoder.release()
        } finally {
            surface.release()
            st.release()
        }
    }

    @Test
    fun `test2 - Annex-B NALU parser handles mixed 3-byte and 4-byte start codes and normalizes to 4-byte`() {
        val mixed = start3 + sampleSpsPayload + start3 + samplePpsPayload + start4 + sampleIdrPayload
        val payloads = H264AnnexBParser.splitNalPayloads(mixed)
        assertEquals(3, payloads.size)
        assertArrayEquals(sampleSpsPayload, payloads[0])
        assertArrayEquals(samplePpsPayload, payloads[1])
        assertArrayEquals(sampleIdrPayload, payloads[2])

        assertEquals(listOf(7, 8, 5), H264AnnexBParser.nalTypes(mixed))
        assertTrue(H264AnnexBParser.isIdrFrame(mixed))

        val (sps, pps) = H264AnnexBParser.extractSpsPps(mixed)
        assertArrayEquals(sampleSpsAnnexB, sps)
        assertArrayEquals(samplePpsAnnexB, pps)

        val normalized = H264AnnexBParser.normalizeTo4ByteAnnexB(mixed)
        val expected = sampleSpsAnnexB + samplePpsAnnexB + sampleIdrAnnexB
        assertArrayEquals(expected, normalized)
    }

    @Test
    fun `test3 - IDR vs non-IDR identification and SPS PPS prepending on keyframes when missing`() {
        assertTrue(H264AnnexBParser.isIdrFrame(sampleIdrAnnexB))
        assertFalse(H264AnnexBParser.isIdrFrame(samplePFrameAnnexB))

        // 1) IDR without inline SPS/PPS gets SPS+PPS prepended in 4-byte Annex-B format
        val preparedIdr = H264AnnexBParser.prepareAccessUnit(
            nalBytes = start3 + sampleIdrPayload,
            isKeyframe = true,
            spsBytes = sampleSpsPayload, // even without start code -> normalized
            ppsBytes = samplePpsAnnexB
        )
        assertEquals(listOf(7, 8, 5), H264AnnexBParser.nalTypes(preparedIdr))
        assertArrayEquals(sampleSpsAnnexB + samplePpsAnnexB + sampleIdrAnnexB, preparedIdr)

        // 2) IDR that already contains inline SPS+PPS is NOT duplicated
        val inlineIdr = sampleSpsAnnexB + samplePpsAnnexB + sampleIdrAnnexB
        val preparedInlineIdr = H264AnnexBParser.prepareAccessUnit(
            nalBytes = inlineIdr,
            isKeyframe = true,
            spsBytes = sampleSpsAnnexB,
            ppsBytes = samplePpsAnnexB
        )
        assertEquals(listOf(7, 8, 5), H264AnnexBParser.nalTypes(preparedInlineIdr))

        // 3) P-frame does NOT get SPS/PPS prepended
        val preparedP = H264AnnexBParser.prepareAccessUnit(
            nalBytes = start3 + samplePFramePayload,
            isKeyframe = false,
            spsBytes = sampleSpsAnnexB,
            ppsBytes = samplePpsAnnexB
        )
        assertEquals(listOf(1), H264AnnexBParser.nalTypes(preparedP))
        assertArrayEquals(samplePFrameAnnexB, preparedP)
    }

    @Test
    fun `test4 - single video_frame ingestion and out-of-order multi-chunk video_frame_chunk reassembly`() {
        val reassembler = VideoFrameChunkReassembler()

        // Single frame
        val singleRes = reassembler.ingestSingleFrame(
            streamId = "str-1",
            streamMode = "desktop",
            hwnd = null,
            frameId = "vf-1",
            sequence = 1L,
            ptsUs = 0L,
            encodeDoneMonoMs = 100L,
            isKeyframe = true,
            codec = "h264",
            width = 1280,
            height = 720,
            declaredBytes = sampleIdrAnnexB.size,
            nalB64 = Base64.toBase64String(sampleIdrAnnexB),
            receivedAtMs = 1_000L
        )
        assertTrue(singleRes is H264ChunkIngestResult.Completed)
        assertArrayEquals(sampleIdrAnnexB, (singleRes as H264ChunkIngestResult.Completed).frame.nalBytes)

        // Multi-chunk 3-part frame arriving out of order: chunk 2 -> chunk 0 -> chunk 1
        val fullAccessUnit = ByteArray(1500) { ((it * 7) % 251).toByte() }.also {
            System.arraycopy(sampleIdrAnnexB, 0, it, 0, sampleIdrAnnexB.size)
        }
        val sha = sha256Hex(fullAccessUnit)
        val c0 = fullAccessUnit.copyOfRange(0, 500)
        val c1 = fullAccessUnit.copyOfRange(500, 1000)
        val c2 = fullAccessUnit.copyOfRange(1000, 1500)

        val r2 = reassembler.ingestChunk(
            "str-1", "desktop", null, "vf-2", 2L, 33_333L, 133L, true, "h264", 1280, 720,
            fullAccessUnit.size, sha, chunkIndex = 2, totalChunks = 3, chunkB64 = Base64.toBase64String(c2), receivedAtMs = 1_033L
        )
        assertTrue(r2 is H264ChunkIngestResult.PendingMoreChunks)
        assertEquals(1, (r2 as H264ChunkIngestResult.PendingMoreChunks).receivedChunks)

        val r0 = reassembler.ingestChunk(
            "str-1", "desktop", null, "vf-2", 2L, 33_333L, 133L, true, "h264", 1280, 720,
            fullAccessUnit.size, sha, chunkIndex = 0, totalChunks = 3, chunkB64 = Base64.toBase64String(c0), receivedAtMs = 1_034L
        )
        assertTrue(r0 is H264ChunkIngestResult.PendingMoreChunks)
        assertEquals(2, (r0 as H264ChunkIngestResult.PendingMoreChunks).receivedChunks)

        val r1 = reassembler.ingestChunk(
            "str-1", "desktop", null, "vf-2", 2L, 33_333L, 133L, true, "h264", 1280, 720,
            fullAccessUnit.size, sha, chunkIndex = 1, totalChunks = 3, chunkB64 = Base64.toBase64String(c1), receivedAtMs = 1_035L
        )
        assertTrue(r1 is H264ChunkIngestResult.Completed)
        val assembled = (r1 as H264ChunkIngestResult.Completed).frame
        assertArrayEquals(fullAccessUnit, assembled.nalBytes)
        assertEquals(3, assembled.chunkCount)
        assertEquals(0, reassembler.pendingAssemblyCount())
    }

    @Test
    fun `test5 - SHA-256 verification on reassembled chunked frames rejects corrupted payloads`() {
        val reassembler = VideoFrameChunkReassembler()
        val payload = ByteArray(1000) { (it % 200).toByte() }
        val wrongSha = "0".repeat(64)
        val c0 = payload.copyOfRange(0, 500)
        val c1 = payload.copyOfRange(500, 1000)

        val p0 = reassembler.ingestChunk(
            "str-1", "desktop", null, "vf-bad-sha", 5L, 166_666L, 200L, true, "h264", 1280, 720,
            payload.size, wrongSha, 0, 2, Base64.toBase64String(c0), 2_000L
        )
        assertTrue(p0 is H264ChunkIngestResult.PendingMoreChunks)

        val p1 = reassembler.ingestChunk(
            "str-1", "desktop", null, "vf-bad-sha", 5L, 166_666L, 200L, true, "h264", 1280, 720,
            payload.size, wrongSha, 1, 2, Base64.toBase64String(c1), 2_001L
        )
        assertTrue(p1 is H264ChunkIngestResult.Rejected)
        val rejected = p1 as H264ChunkIngestResult.Rejected
        assertTrue(rejected.reason.contains("sha256", ignoreCase = true))
        assertTrue(rejected.needsKeyframe)
        assertEquals(1L, reassembler.rejectedFrameCount())
        assertEquals(0, reassembler.pendingAssemblyCount())
    }

    @Test
    fun `test6 - duplicate chunks (idempotent vs conflicting) and invalid chunk bounds base64 size checks`() {
        val reassembler = VideoFrameChunkReassembler()
        val full = ByteArray(600) { ((it + 9) % 250).toByte() }
        val sha = sha256Hex(full)
        val c0 = full.copyOfRange(0, 300)
        val c1 = full.copyOfRange(300, 600)

        // Identical duplicate of chunk 0 is idempotent
        reassembler.ingestChunk(
            "str-1", "desktop", null, "vf-dup", 1L, 0L, 10L, false, "h264", 1280, 720,
            full.size, sha, 0, 2, Base64.toBase64String(c0), 100L
        )
        val dupSame = reassembler.ingestChunk(
            "str-1", "desktop", null, "vf-dup", 1L, 0L, 10L, false, "h264", 1280, 720,
            full.size, sha, 0, 2, Base64.toBase64String(c0), 101L
        )
        assertTrue(dupSame is H264ChunkIngestResult.PendingMoreChunks)
        assertEquals(1, (dupSame as H264ChunkIngestResult.PendingMoreChunks).receivedChunks)

        // Conflicting duplicate of chunk 0 aborts and rejects assembly
        val alteredC0 = c0.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        val dupConflict = reassembler.ingestChunk(
            "str-1", "desktop", null, "vf-dup", 1L, 0L, 10L, false, "h264", 1280, 720,
            full.size, sha, 0, 2, Base64.toBase64String(alteredC0), 102L
        )
        assertTrue(dupConflict is H264ChunkIngestResult.Rejected)
        assertEquals(0, reassembler.pendingAssemblyCount())

        // Invalid chunk index / total chunks / base64 / total_bytes > max
        assertTrue(
            reassembler.ingestChunk(
                "str-1", "desktop", null, "vf-oob", 2L, 0L, 10L, false, "h264", 1280, 720,
                600, sha, chunkIndex = 2, totalChunks = 2, chunkB64 = Base64.toBase64String(c1), receivedAtMs = 103L
            ) is H264ChunkIngestResult.Rejected
        )
        assertTrue(
            reassembler.ingestChunk(
                "str-1", "desktop", null, "vf-toomany", 3L, 0L, 10L, false, "h264", 1280, 720,
                600, sha, chunkIndex = 0, totalChunks = ProtocolConfig.MAX_VIDEO_CHUNKS_PER_FRAME + 1,
                chunkB64 = Base64.toBase64String(c0), receivedAtMs = 104L
            ) is H264ChunkIngestResult.Rejected
        )
        assertTrue(
            reassembler.ingestChunk(
                "str-1", "desktop", null, "vf-badb64", 4L, 0L, 10L, false, "h264", 1280, 720,
                600, sha, chunkIndex = 0, totalChunks = 2, chunkB64 = "!!!not-base64!!!", receivedAtMs = 105L
            ) is H264ChunkIngestResult.Rejected
        )
        assertTrue(
            reassembler.ingestSingleFrame(
                "str-1", "desktop", null, "vf-len-mismatch", 5L, 0L, 10L, false, "h264", 1280, 720,
                declaredBytes = 999, nalB64 = Base64.toBase64String(samplePFrameAnnexB), receivedAtMs = 106L
            ) is H264ChunkIngestResult.Rejected
        )
    }

    @Test
    fun `test7 - incomplete assembly adaptive timeout expiry, max pending cap, and non-preemption`() {
        var fakeNano = 1_000_000_000L
        val reassembler = VideoFrameChunkReassembler(
            nanoClock = { fakeNano },
            maxPendingFrames = 4,
            pendingTimeoutNs = 2_500_000_000L
        )
        val dummyChunk = ByteArray(100) { 0x11 }
        val dummySha = sha256Hex(ByteArray(200) { 0x11 })

        // Verify adaptive timeout scales upward for larger payloads and multi-chunk frames
        val smallTimeoutNs = reassembler.computeAdaptiveTimeoutNs(totalBytes = 16 * 1024, totalChunks = 1)
        val largeTimeoutNs = reassembler.computeAdaptiveTimeoutNs(totalBytes = 512 * 1024, totalChunks = 16)
        assertTrue("Large multi-chunk frame timeout ($largeTimeoutNs) must exceed small frame ($smallTimeoutNs)", largeTimeoutNs > smallTimeoutNs)

        // Fill maxPendingFrames = 4
        for (seq in 1..4) {
            reassembler.ingestChunk(
                "str-1", "desktop", null, "pending-$seq", seq.toLong(), seq * 33_000L, 10L,
                false, "h264", 1280, 720, 200, dummySha, 0, 2, Base64.toBase64String(dummyChunk), 100L + seq
            )
        }
        assertEquals(4, reassembler.pendingAssemblyCount())

        // 5th pending evicts oldest (expiredCount == 1)
        reassembler.ingestChunk(
            "str-1", "desktop", null, "pending-5", 5L, 165_000L, 10L,
            false, "h264", 1280, 720, 200, dummySha, 0, 2, Base64.toBase64String(dummyChunk), 105L
        )
        assertEquals(4, reassembler.pendingAssemblyCount())
        assertEquals(1L, reassembler.expiredFrameCount())

        // Advance clock >= adaptive timeout -> remaining 4 incomplete assemblies expire automatically on next ingest
        fakeNano += 3_000_000_000L
        reassembler.ingestChunk(
            "str-1", "desktop", null, "pending-6", 6L, 198_000L, 10L,
            false, "h264", 1280, 720, 200, dummySha, 0, 2, Base64.toBase64String(dummyChunk), 3_100L
        )
        assertEquals(1, reassembler.pendingAssemblyCount())
        assertEquals(5L, reassembler.expiredFrameCount())

        // Completing another single frame (seq 10) MUST NOT arbitrarily preempt valid incomplete pending seq 6
        val done = reassembler.ingestSingleFrame(
            "str-1", "desktop", null, "done-10", 10L, 330_000L, 20L,
            true, "h264", 1280, 720, sampleIdrAnnexB.size, Base64.toBase64String(sampleIdrAnnexB), 3_110L
        )
        assertTrue(done is H264ChunkIngestResult.Completed)
        assertEquals(1, reassembler.pendingAssemblyCount())
        assertEquals(5L, reassembler.expiredFrameCount())

        // Finishing chunk 1 of pending-6 still succeeds without premature discard
        val donePending6 = reassembler.ingestChunk(
            "str-1", "desktop", null, "pending-6", 6L, 198_000L, 10L,
            false, "h264", 1280, 720, 200, dummySha, 1, 2, Base64.toBase64String(dummyChunk), 3_120L
        )
        assertTrue(donePending6 is H264ChunkIngestResult.Completed)
        assertEquals(0, reassembler.pendingAssemblyCount())
    }

    @Test
    fun `test8 - stale stream_id and mismatched hwnd isolation drops non-matching video events`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = H264RepoHarness(context)
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            harness.establishV2Session()
            harness.repo.attachDesktopVideoSurface("portrait", surface)
            harness.repo.attachWindowVideoSurface("live_app", surface)

            // Start Desktop stream
            harness.repo.onDesktopViewerAttached("portrait")
            delay(50L)

            // Window event while desktop is active -> dropped
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"win-1","stream_mode":"window","hwnd":9999,"codec":"h264","width":1024,"height":768,"fps":30,"sps_b64":"${Base64.toBase64String(sampleSpsAnnexB)}","pps_b64":"${Base64.toBase64String(samplePpsAnnexB)}"}}"""
            )
            delay(30L)
            assertFalse(harness.repo.windowVideoState.value.isConfigured)

            // Configure Desktop stream with str-desk-1
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"str-desk-1","stream_mode":"desktop","codec":"h264","width":1280,"height":720,"fps":30,"sps_b64":"${Base64.toBase64String(sampleSpsAnnexB)}","pps_b64":"${Base64.toBase64String(samplePpsAnnexB)}"}}"""
            )
            delay(30L)
            assertEquals("str-desk-1", harness.repo.desktopVideoState.value.streamId)

            // Stale stream_id desktop frame -> ignored, renderedFrameCount stays 0
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"stale-stream","stream_mode":"desktop","frame_id":"f-stale","sequence":1,"pts_us":0,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${sampleIdrAnnexB.size},"nal_b64":"${Base64.toBase64String(sampleIdrAnnexB)}"}}"""
            )
            delay(30L)
            assertEquals(0L, harness.repo.desktopVideoState.value.renderedFrameCount)

            // Switch to App window HWND 5555 -> mismatched HWND 7777 and desktop frames are rejected
            val app = RemoteRegisteredApp("calc", "Calculator", isRunning = true, outputType = AppOutputMode.SCREENSHOT, hwnd = 5555L)
            harness.repo.openAppOutput(app = app)
            delay(50L)

            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"str-win-wrong","stream_mode":"window","hwnd":7777,"codec":"h264","width":800,"height":600,"fps":30,"sps_b64":"${Base64.toBase64String(sampleSpsAnnexB)}","pps_b64":"${Base64.toBase64String(samplePpsAnnexB)}"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-desk-1","stream_mode":"desktop","frame_id":"f-cross","sequence":1,"pts_us":0,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${sampleIdrAnnexB.size},"nal_b64":"${Base64.toBase64String(sampleIdrAnnexB)}"}}"""
            )
            delay(30L)
            assertNull(harness.repo.windowVideoState.value.streamId)
            assertEquals(0L, harness.repo.windowVideoState.value.renderedFrameCount)
        } finally {
            surface.release()
            st.release()
            harness.close()
        }
    }

    @Test
    fun `test9 - sequence gap detection drops dependent P-frames and triggers keyframe request`() {
        val tracker = VideoSequenceTracker(keyframeCooldownMs = 1_000L)

        // Initial non-IDR before IDR must be dropped and request keyframe
        val initP = tracker.evaluateFrame("str-1", sequence = 1L, isKeyframe = false, nowMs = 1_000L)
        assertTrue(initP is VideoSequenceDecision.Drop)
        assertTrue((initP as VideoSequenceDecision.Drop).shouldRequestKeyframe)
        assertTrue(tracker.isAwaitingKeyframe())

        // Seq 1 IDR accepted
        val firstIdr = tracker.evaluateFrame("str-1", sequence = 1L, isKeyframe = true, nowMs = 1_500L)
        assertTrue(firstIdr is VideoSequenceDecision.Accept)
        assertFalse(tracker.isAwaitingKeyframe())

        // Seq 2 P-frame contiguous -> accepted
        val seq2 = tracker.evaluateFrame("str-1", sequence = 2L, isKeyframe = false, nowMs = 2_000L)
        assertTrue(seq2 is VideoSequenceDecision.Accept)

        // Seq 3 dropped -> Seq 4 P-frame arrives -> gap detected, dropped, awaitingKeyframe=true, requests keyframe
        val seq4Gap = tracker.evaluateFrame("str-1", sequence = 4L, isKeyframe = false, nowMs = 3_000L)
        assertTrue(seq4Gap is VideoSequenceDecision.Drop)
        val drop = seq4Gap as VideoSequenceDecision.Drop
        assertTrue(drop.isGap)
        assertTrue(drop.shouldRequestKeyframe)
        assertTrue(tracker.isAwaitingKeyframe())

        // Seq 5 P-frame still held back while awaitingKeyframe=true
        val seq5StillLocked = tracker.evaluateFrame("str-1", sequence = 5L, isKeyframe = false, nowMs = 3_100L)
        assertTrue(seq5StillLocked is VideoSequenceDecision.Drop)
        assertEquals(2L, tracker.lastSequence())
    }

    @Test
    fun `test10 - IDR recovery clears gap lockout and keyframe request cooldown is throttled`() {
        val tracker = VideoSequenceTracker(keyframeCooldownMs = 1_000L)

        assertTrue(tracker.evaluateFrame("str-1", 1L, isKeyframe = true, nowMs = 1_000L) is VideoSequenceDecision.Accept)
        // Gap at seq 3 (1 -> 3): first keyframe request allowed at t=2000ms
        val gap1 = tracker.evaluateFrame("str-1", 3L, isKeyframe = false, nowMs = 2_000L) as VideoSequenceDecision.Drop
        assertTrue(gap1.shouldRequestKeyframe)

        // Dependent frame at t=2400ms (400ms < 1000ms cooldown): keyframe request throttled
        val gap2 = tracker.evaluateFrame("str-1", 4L, isKeyframe = false, nowMs = 2_400L) as VideoSequenceDecision.Drop
        assertFalse(gap2.shouldRequestKeyframe)

        // After cooldown at t=3050ms: keyframe request allowed again
        val gap3 = tracker.evaluateFrame("str-1", 5L, isKeyframe = false, nowMs = 3_050L) as VideoSequenceDecision.Drop
        assertTrue(gap3.shouldRequestKeyframe)

        // IDR arrives at seq 6 -> recovers cleanly and subsequent P-frame seq 7 is accepted
        val idr6 = tracker.evaluateFrame("str-1", 6L, isKeyframe = true, nowMs = 3_100L)
        assertTrue(idr6 is VideoSequenceDecision.Accept)
        assertTrue((idr6 as VideoSequenceDecision.Accept).recoveredFromGap)
        assertFalse(tracker.isAwaitingKeyframe())

        val p7 = tracker.evaluateFrame("str-1", 7L, isKeyframe = false, nowMs = 3_133L)
        assertTrue(p7 is VideoSequenceDecision.Accept)
        assertEquals(7L, tracker.lastSequence())
    }

    @Test
    fun `test11 - SessionCryptoChannel AES-256-GCM stays contiguous across video_frame sequence gaps`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val createdCodecs = CopyOnWriteArrayList<FakeH264CodecAdapter>()
        val fakeClock = AtomicLong(20_000L)
        val harness = H264RepoHarness(context, clockNowMs = fakeClock, createdCodecs = createdCodecs)
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            harness.establishV2Session()
            harness.repo.attachDesktopVideoSurface("portrait", surface)
            harness.repo.onDesktopViewerAttached("portrait")
            delay(40L)

            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"str-crypto","stream_mode":"desktop","codec":"h264","width":1280,"height":720,"fps":30,"sps_b64":"${Base64.toBase64String(sampleSpsAnnexB)}","pps_b64":"${Base64.toBase64String(samplePpsAnnexB)}"}}"""
            )
            // Send IDR seq=1, skip video seq=2 (simulating PC priority-queue P-frame drop while crypto seq stays +1),
            // send P-frame seq=3 (dropped cleanly), then IDR seq=4 (recovers cleanly)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-crypto","stream_mode":"desktop","frame_id":"c-1","sequence":1,"pts_us":0,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${sampleIdrAnnexB.size},"nal_b64":"${Base64.toBase64String(sampleIdrAnnexB)}"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-crypto","stream_mode":"desktop","frame_id":"c-3","sequence":3,"pts_us":66666,"is_keyframe":false,"codec":"h264","width":1280,"height":720,"bytes":${samplePFrameAnnexB.size},"nal_b64":"${Base64.toBase64String(samplePFrameAnnexB)}"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-crypto","stream_mode":"desktop","frame_id":"c-4","sequence":4,"pts_us":99999,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${sampleIdrAnnexB.size},"nal_b64":"${Base64.toBase64String(sampleIdrAnnexB)}"}}"""
            )
            delay(50L)

            // Encrypted session remains ESTABLISHED (zero replay/gap security invalidation)
            assertEquals(SessionCryptoStatus.ESTABLISHED, harness.repo.securityState.value.sessionStatus)
            val vState = harness.repo.desktopVideoState.value
            assertEquals(1L, vState.droppedFrames)
            assertEquals(1L, vState.sequenceGapCount)
            assertEquals(2L, vState.renderedFrameCount)
            assertEquals(4L, vState.lastSequence)
            // Android dispatched video.request_keyframe for the gap
            assertTrue(harness.allSentActions().any { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_REQUEST_KEYFRAME })
        } finally {
            surface.release()
            st.release()
            harness.close()
        }
    }

    @Test
    fun `test12 - VideoStreamDecoder lifecycle format change error recovery owner tracking and release`() {
        val fakeClock = AtomicLong(1_000L)
        val keyframeRequests = mutableListOf<String?>()
        val createdCodecs = mutableListOf<FakeH264CodecAdapter>()
        var codecCounter = 0
        val decoder = VideoStreamDecoder(
            streamMode = "desktop",
            onRequestKeyframe = { keyframeRequests.add(it) },
            clockMs = { fakeClock.get() },
            codecFactory = {
                codecCounter++
                when (codecCounter) {
                    1 -> FakeH264CodecAdapter(
                        emitFormatChangedWidth = 1920,
                        emitFormatChangedHeight = 1080,
                        throwOnQueueCallNumber = 2 // 2nd frame triggers codec exception recovery
                    )
                    else -> FakeH264CodecAdapter()
                }.also { createdCodecs.add(it) }
            },
            surfaceValidityChecker = { true },
            synchronousForTests = true
        )

        val st1 = SurfaceTexture(0)
        val st2 = SurfaceTexture(1)
        val s1 = Surface(st1)
        val s2 = Surface(st2)
        try {
            val cfg = H264ConfigPacket("str-1", "desktop", width = 1280, height = 720, encoder = "nvenc", spsBytes = sampleSpsAnnexB, ppsBytes = samplePpsAnnexB)
            // Config before surface does not configure codec yet
            decoder.applyConfig(cfg)
            assertTrue(createdCodecs.isEmpty())

            // Attach portrait surface -> configures codec #1 immediately
            decoder.attachSurface("portrait_desktop", s1)
            assertEquals(1, createdCodecs.size)
            assertTrue(decoder.state.value.isConfigured)

            // Submit IDR -> queued with SPS+PPS, INFO_OUTPUT_FORMAT_CHANGED updates width/height to 1920x1080, rendered=1
            decoder.submitFrame(H264VideoFrame("str-1", "desktop", null, "f1", 1L, 0L, 10L, true, "h264", 1280, 720, sampleIdrAnnexB))
            assertEquals(1, createdCodecs[0].queuedFrames.size)
            assertEquals(1920, decoder.state.value.widthPx)
            assertEquals(1080, decoder.state.value.heightPx)
            assertEquals(1L, decoder.state.value.renderedFrameCount)

            // Surface handoff portrait -> landscape, then portrait onDispose calls detachSurface("portrait_desktop") -> MUST NOT detach landscape!
            decoder.attachSurface("landscape_desktop", s2)
            assertEquals(2, createdCodecs.size)
            decoder.detachSurface("portrait_desktop")
            assertTrue("Landscape surface must stay configured", decoder.state.value.isConfigured)

            // Also verify codec error recovery on a fresh error-injecting decoder
            val errKeyframes = mutableListOf<String?>()
            val errCodecs = mutableListOf<FakeH264CodecAdapter>()
            val errDecoder = VideoStreamDecoder(
                streamMode = "desktop",
                onRequestKeyframe = { errKeyframes.add(it) },
                clockMs = { fakeClock.get() },
                codecFactory = {
                    val idx = errCodecs.size + 1
                    FakeH264CodecAdapter(throwOnQueueCallNumber = if (idx == 1) 2 else -1).also { errCodecs.add(it) }
                },
                surfaceValidityChecker = { true },
                synchronousForTests = true
            )
            errDecoder.attachSurface("owner", s1)
            errDecoder.applyConfig(cfg)
            errDecoder.submitFrame(H264VideoFrame("str-1", "desktop", null, "e1", 1L, 0L, 10L, true, "h264", 1280, 720, sampleIdrAnnexB))
            // 2nd frame throws inside queueInputBuffer -> tears down codec #1 and requests keyframe
            errDecoder.submitFrame(H264VideoFrame("str-1", "desktop", null, "e2", 2L, 33_333L, 43L, false, "h264", 1280, 720, samplePFrameAnnexB))
            assertTrue(errCodecs[0].released)
            assertEquals(1L, errDecoder.state.value.decodeErrorCount)
            assertTrue(errDecoder.state.value.awaitingKeyframe)
            assertTrue(errKeyframes.isNotEmpty())

            // Recovery IDR reconfigures codec #2 and renders cleanly
            errDecoder.submitFrame(H264VideoFrame("str-1", "desktop", null, "e3", 3L, 66_666L, 76L, true, "h264", 1280, 720, sampleIdrAnnexB))
            assertEquals(2, errCodecs.size)
            assertEquals(2L, errDecoder.state.value.renderedFrameCount)

            decoder.release()
            errDecoder.release()
            assertTrue(errCodecs.all { it.released })
            assertFalse(decoder.state.value.isStreaming)
        } finally {
            s1.release()
            s2.release()
            st1.release()
            st2.release()
        }
    }

    @Test
    fun `test13 - stream restart with changed resolution and FPS reconfigures codec and resets sequence cleanly`() {
        val createdCodecs = mutableListOf<FakeH264CodecAdapter>()
        val decoder = VideoStreamDecoder(
            streamMode = "desktop",
            onRequestKeyframe = {},
            codecFactory = { FakeH264CodecAdapter().also { createdCodecs.add(it) } },
            surfaceValidityChecker = { true },
            synchronousForTests = true
        )
        val tracker = VideoSequenceTracker()
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            decoder.attachSurface("portrait", surface)
            val cfg720 = H264ConfigPacket("str-1", "desktop", width = 1280, height = 720, fps = 30, spsBytes = sampleSpsAnnexB, ppsBytes = samplePpsAnnexB)
            decoder.applyConfig(cfg720)
            assertTrue(tracker.evaluateFrame("str-1", 10L, true, 100L) is VideoSequenceDecision.Accept)
            decoder.submitFrame(H264VideoFrame("str-1", "desktop", null, "f10", 10L, 0L, 10L, true, "h264", 1280, 720, sampleIdrAnnexB))
            assertEquals(1, createdCodecs.size)
            assertEquals(1280, decoder.state.value.widthPx)

            // Stream restarts with new stream_id and 1920x1080 @ 60fps -> clamped to 30fps cap, seq resets cleanly to 1
            val cfg1080 = H264ConfigPacket("str-2", "desktop", width = 1920, height = 1080, fps = 60, spsBytes = sampleSpsAnnexB, ppsBytes = samplePpsAnnexB)
            decoder.applyConfig(cfg1080)
            val newStreamFirst = tracker.evaluateFrame("str-2", 1L, true, 200L)
            assertTrue(newStreamFirst is VideoSequenceDecision.Accept)
            decoder.submitFrame(H264VideoFrame("str-2", "desktop", null, "f1-new", 1L, 0L, 20L, true, "h264", 1920, 1080, sampleIdrAnnexB))

            assertEquals(2, createdCodecs.size)
            assertTrue(createdCodecs[0].released)
            assertEquals(1920, decoder.state.value.widthPx)
            assertEquals(1080, decoder.state.value.heightPx)
            assertEquals(30, decoder.state.value.fps)
            assertEquals(1L, decoder.state.value.lastSequence)

            // Lower PC-supplied FPS (e.g. 18 FPS) must be honored without raising
            val cfgLowFps = H264ConfigPacket("str-3", "desktop", width = 1280, height = 720, fps = 18, spsBytes = sampleSpsAnnexB, ppsBytes = samplePpsAnnexB)
            decoder.applyConfig(cfgLowFps)
            assertEquals(18, decoder.state.value.fps)
            decoder.release()
        } finally {
            surface.release()
            st.release()
        }
    }

    @Test
    fun `test14 - full Live Desktop repository integration starts H264 decodes frames handles desktop_changed and sends no JPEG polling`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val createdCodecs = CopyOnWriteArrayList<FakeH264CodecAdapter>()
        val fakeClock = AtomicLong(30_000L)
        val harness = H264RepoHarness(context, clockNowMs = fakeClock, createdCodecs = createdCodecs)
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            harness.establishV2Session()
            harness.sentFrames.clear()

            harness.repo.attachDesktopVideoSurface("portrait_desktop", surface)
            harness.repo.onDesktopViewerAttached("portrait_desktop")

            val startCmd = withTimeout(2_000L) {
                while (true) {
                    val m = harness.allSentActions().lastOrNull { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_START }
                    if (m != null) return@withTimeout m
                    delay(10L)
                }
                error("unreachable")
            }
            assertEquals("desktop", startCmd.getJSONObject("payload").getString("stream_mode"))

            // Receive desktop video.config + IDR + P-frame (advance clock past 250ms periodic UI publish interval)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"str-live-1","stream_mode":"desktop","codec":"h264","encoder":"h264_nvenc","width":1280,"height":720,"fps":30,"sps_b64":"${Base64.toBase64String(sampleSpsAnnexB)}","pps_b64":"${Base64.toBase64String(samplePpsAnnexB)}"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-live-1","stream_mode":"desktop","frame_id":"d-1","sequence":1,"pts_us":0,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${sampleIdrAnnexB.size},"nal_b64":"${Base64.toBase64String(sampleIdrAnnexB)}"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.desktopVideoState.first { it.renderedFrameCount >= 1L }
            }
            fakeClock.addAndGet(300L)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-live-1","stream_mode":"desktop","frame_id":"d-2","sequence":2,"pts_us":33333,"is_keyframe":false,"codec":"h264","width":1280,"height":720,"bytes":${samplePFrameAnnexB.size},"nal_b64":"${Base64.toBase64String(samplePFrameAnnexB)}"}}"""
            )
            val vs = withTimeout(2_000L) {
                harness.repo.desktopVideoState.first { it.renderedFrameCount >= 2L }
            }
            assertTrue(vs.isStreaming)
            assertTrue(vs.isConfigured)
            assertTrue(vs.hasRenderedVideoFrame)
            assertEquals(2L, vs.renderedFrameCount)
            assertEquals(1280, vs.widthPx)
            assertEquals(720, vs.heightPx)
            assertEquals(1, createdCodecs.size)
            assertEquals(2, createdCodecs[0].queuedFrames.size)

            // Handle desktop.changed event cleanly without breaking stream
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"desktop.changed","data":{"desktop_available":false,"reason":"secure_desktop"}}"""
            )
            delay(30L)
            assertTrue(harness.repo.screenState.value.statusNote.contains("Waiting for active PC desktop", ignoreCase = true))

            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"desktop.changed","data":{"desktop_available":true}}"""
            )

            // Verify no desktop.capture JPEG fallback polling was emitted during H.264 streaming
            delay(100L)
            val sentActions = harness.allSentActions().map { it.optString("action") }
            assertFalse(ProtocolConfig.InnerAction.DESKTOP_CAPTURE in sentActions)
            assertFalse("desktop.stream_start" in sentActions)
        } finally {
            surface.release()
            st.release()
            harness.close()
        }
    }

    @Test
    fun `test15 - Live App repository and Compose UI integration preserve H264 window isolation, controls, and static Refresh`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val createdCodecs = CopyOnWriteArrayList<FakeH264CodecAdapter>()
        val harness = H264RepoHarness(context, createdCodecs = createdCodecs)
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            harness.establishV2Session()
            harness.sentFrames.clear()

            val app = RemoteRegisteredApp(
                appId = "notepad",
                name = "Notepad",
                isRunning = true,
                outputType = AppOutputMode.SCREENSHOT,
                hwnd = 4242L
            )
            harness.repo.attachWindowVideoSurface("live_app", surface)
            harness.repo.openAppOutput(app = app)
            harness.repo.enterLiveAppMode()

            val winStartCmd = withTimeout(2_000L) {
                while (true) {
                    val m = harness.allSentActions().lastOrNull {
                        it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_START &&
                            it.optJSONObject("payload")?.optString("stream_mode") == "window"
                    }
                    if (m != null) return@withTimeout m
                    delay(10L)
                }
                error("unreachable")
            }
            assertEquals(4242L, winStartCmd.getJSONObject("payload").getLong("hwnd"))

            // Deliver window H.264 config + IDR
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"str-win-42","stream_mode":"window","hwnd":4242,"codec":"h264","width":960,"height":640,"fps":30,"sps_b64":"${Base64.toBase64String(sampleSpsAnnexB)}","pps_b64":"${Base64.toBase64String(samplePpsAnnexB)}"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-win-42","stream_mode":"window","hwnd":4242,"frame_id":"w-1","sequence":1,"pts_us":0,"is_keyframe":true,"codec":"h264","width":960,"height":640,"bytes":${sampleIdrAnnexB.size},"nal_b64":"${Base64.toBase64String(sampleIdrAnnexB)}"}}"""
            )
            // Desktop frame during active window stream MUST be dropped without touching window decoder
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-desk-rogue","stream_mode":"desktop","frame_id":"d-rogue","sequence":1,"pts_us":0,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${sampleIdrAnnexB.size},"nal_b64":"${Base64.toBase64String(sampleIdrAnnexB)}"}}"""
            )
            delay(50L)

            val ws = harness.repo.windowVideoState.value
            assertTrue(ws.isStreaming)
            assertTrue(ws.isConfigured)
            assertTrue(ws.hasRenderedVideoFrame)
            assertEquals(1L, ws.renderedFrameCount)
            assertEquals(4242L, ws.hwnd)

            // Verify exitLiveAppMode(stopStream=true) sends video.stream_stop and static Refresh still uses app.capture_window
            harness.sentFrames.clear()
            harness.repo.exitLiveAppMode(stopStream = true)
            delay(40L)
            assertTrue(harness.allSentActions().any { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_STOP })

            harness.repo.refreshAppScreenshot()
            val shotCmd = withTimeout(2_000L) {
                while (true) {
                    val m = harness.allSentActions().lastOrNull { it.optString("action") == ProtocolConfig.InnerAction.APP_CAPTURE_WINDOW }
                    if (m != null) return@withTimeout m
                    delay(10L)
                }
                error("unreachable")
            }
            assertEquals(4242L, shotCmd.getJSONObject("payload").getLong("hwnd"))

            // Verify both RemoteControlScreen and LiveAppScreen render cleanly with H.264 TextureView surfaces & Compose tags
            val desktopFlow = MutableStateFlow(
                LiveVideoStreamState(
                    isStreaming = true,
                    isConfigured = true,
                    hasRenderedVideoFrame = true,
                    streamMode = "desktop",
                    widthPx = 1280,
                    heightPx = 720
                )
            )
            val windowFlow = MutableStateFlow(
                LiveVideoStreamState(
                    isStreaming = true,
                    isConfigured = true,
                    hasRenderedVideoFrame = true,
                    streamMode = "window",
                    hwnd = 4242L,
                    widthPx = 960,
                    heightPx = 640
                )
            )
            val liveAppOut = AppOutputViewerState(
                appId = "notepad",
                appName = "Notepad",
                hwnd = 4242L,
                mode = AppOutputMode.SCREENSHOT,
                isLiveStreaming = true,
                screenshotWidthPx = 960,
                screenshotHeightPx = 640
            )
            val activeUiState = Remote296UiState(
                relayState = com.example.network.RelayConnectionState.CONNECTED,
                settings = com.example.data.prefs.AppSettings(selectedDeviceId = "pc-h264-1"),
                devices = listOf(
                    com.example.data.db.DeviceEntity(
                        deviceId = "pc-h264-1",
                        name = "Studio-H264",
                        platform = "windows",
                        isOnline = true,
                        isPaired = true,
                        lastSeenMs = 1L
                    )
                ),
                security = com.example.data.SecuritySessionState(
                    authStatus = com.example.data.AuthStatus.AUTHENTICATED,
                    sessionStatus = SessionCryptoStatus.ESTABLISHED,
                    sessionId = "sess-h264"
                )
            )
            var showLiveApp by mutableStateOf(false)
            composeRule.setContent {
                Remote296Theme {
                    if (!showLiveApp) {
                        RemoteControlScreen(
                            uiState = activeUiState,
                            onDesktopVisible = {},
                            onDesktopHidden = {},
                            onMouseMove = { _, _ -> },
                            onAbsoluteMove = { _, _, _ -> },
                            onMouseClick = { _, _ -> },
                            onClickAt = { _, _, _, _ -> },
                            onMouseScroll = { _, _ -> },
                            onMouseButtonDown = { _, _ -> },
                            onMouseButtonDownAt = { _, _, _, _ -> },
                            onToggleModifier = {},
                            onReleaseAllInputs = {},
                            onKeyPress = {},
                            onTextInput = {},
                            onShortcut = {},
                            onSelectMonitor = {},
                            onSystemPowerAction = {},
                            onRequestScreenRefresh = {},
                            onLaunchLandscapeDesktop = {},
                            onDisconnectComputer = {},
                            onOpenApplications = {},
                            onOpenTerminal = {},
                            onNavigateToDevices = {},
                            videoStateFlow = desktopFlow,
                            onAttachVideoSurface = {},
                            onDetachVideoSurface = {}
                        )
                    } else {
                        LiveAppScreen(
                            outputState = liveAppOut,
                            isSessionActive = true,
                            renderedFrameFlow = null,
                            onEnterLiveApp = {},
                            onExitLiveApp = {},
                            onRefreshSnapshot = {},
                            onTouchWindow = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                            onSendWindowText = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                            onSendWindowKeyPress = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                            onSendWindowKeyRelease = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                            onSendWindowShortcut = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                            videoStateFlow = windowFlow,
                            onAttachVideoSurface = {},
                            onDetachVideoSurface = {}
                        )
                    }
                }
            }
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("desktop_h264_video_surface").assertIsDisplayed()

            showLiveApp = true
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("live_app_h264_video_surface").assertIsDisplayed()
            composeRule.onNodeWithTag("live_app_keyboard_toggle").performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("live_app_keyboard_dock").assertIsDisplayed()
            Unit
        } finally {
            surface.release()
            st.release()
            harness.close()
        }
    }
}
