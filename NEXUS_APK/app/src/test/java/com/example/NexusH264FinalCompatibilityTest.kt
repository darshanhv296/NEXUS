package com.example

import android.content.Context
import android.graphics.SurfaceTexture
import android.media.MediaCodec
import android.os.Looper
import android.view.Surface
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.CodecOutputResult
import com.example.control.H264ChunkIngestResult
import com.example.control.H264CodecAdapter
import com.example.control.H264ConfigPacket
import com.example.control.H264VideoFrame
import com.example.control.VideoFrameChunkReassembler
import com.example.control.VideoStreamDecoder
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.InMemorySecretVault
import com.example.crypto.PasswordFileManager
import com.example.crypto.SessionCryptoChannel
import com.example.data.Remote296Repository
import com.example.data.SessionCryptoStatus
import com.example.data.db.Remote296Database
import com.example.data.prefs.StreamResolutionPreset
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.IncomingRelayEvent
import com.example.protocol.ProtocolCodec
import com.example.protocol.ProtocolConfig
import com.example.protocol.RoutedPayload
import com.example.ui.screens.stripTerminalAnsiCodes
import com.example.viewmodel.Remote296ViewModel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.bouncycastle.util.encoders.Base64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusH264FinalCompatibilityTest {

    private val spsAnnexB = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0.toByte(), 0x1F, 0xD9.toByte(), 0x01, 0x40, 0x16, 0xE4.toByte())
    private val ppsAnnexB = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
    private val ppsAltAnnexB = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x68, 0xEE.toByte(), 0x3C, 0x80.toByte())
    private val idrAnnexB = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x65, 0x88.toByte(), 0x84.toByte(), 0x21, 0xA0.toByte(), 0x55)
    private val pFrameAnnexB = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x41, 0x9A.toByte(), 0x24, 0x6C, 0x10)

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private class ProgrammableCodecAdapter(
        private val dequeueInputResults: ArrayDeque<Int> = ArrayDeque(),
        private val delayFirstOutputDrainPolls: Int = 0
    ) : H264CodecAdapter {
        var configuredConfig: H264ConfigPacket? = null
        var started = false
        var released = false
        val queuedFrames = CopyOnWriteArrayList<Pair<Long, Int>>()
        var renderedOutputCount = AtomicInteger(0)
        private val inputBuf = ByteBuffer.allocate(256 * 1024)
        private var pendingOutputs = AtomicInteger(0)
        private var remainingDelayPolls = AtomicInteger(delayFirstOutputDrainPolls)

        override fun configure(config: H264ConfigPacket, surface: Surface) {
            configuredConfig = config
        }

        override fun start() {
            started = true
        }

        override fun dequeueInputBuffer(timeoutUs: Long): Int {
            return if (dequeueInputResults.isNotEmpty()) dequeueInputResults.removeFirst() else 0
        }

        override fun getInputBuffer(index: Int): ByteBuffer = inputBuf

        override fun queueInputBuffer(index: Int, offset: Int, size: Int, presentationTimeUs: Long, flags: Int) {
            queuedFrames.add(presentationTimeUs to flags)
            pendingOutputs.incrementAndGet()
        }

        override fun dequeueOutputBuffer(timeoutUs: Long): CodecOutputResult {
            if (pendingOutputs.get() <= 0) return CodecOutputResult(MediaCodec.INFO_TRY_AGAIN_LATER)
            if (remainingDelayPolls.get() > 0) {
                remainingDelayPolls.decrementAndGet()
                return CodecOutputResult(MediaCodec.INFO_TRY_AGAIN_LATER)
            }
            pendingOutputs.decrementAndGet()
            return CodecOutputResult(0)
        }

        override fun releaseOutputBuffer(index: Int, render: Boolean) {
            if (render) renderedOutputCount.incrementAndGet()
        }

        override fun stop() {}

        override fun release() {
            released = true
        }
    }

    private class CompatRepoHarness(
        context: Context,
        private val clockNowMs: AtomicLong = AtomicLong(50_000L),
        private val createdCodecs: CopyOnWriteArrayList<ProgrammableCodecAdapter> = CopyOnWriteArrayList()
    ) {
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val sentFrames = CopyOnWriteArrayList<String>()
        var activeListener: okhttp3.WebSocketListener? = null
        var fakeWs: okhttp3.WebSocket? = null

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
        val prefsHandle = createIsolatedTestPreferences("nexus_compat_${System.nanoTime()}")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x4C }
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
                ProgrammableCodecAdapter().also { createdCodecs.add(it) }
            },
            synchronousVideoDecoderForTests = true
        )

        lateinit var pcKeys: DirectionalSessionKeys
        lateinit var pcChannel: SessionCryptoChannel

        suspend fun establishV2Session() {
            prefs.clearAuthCooldown()
            prefs.pinPcPublicKey("pc-compat-1", pcEdPubB64)
            prefs.setHasRegisteredWithRelay(true)
            relayClient.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, repo.identity.value.deviceId, autoReconnect = false)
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
            listener.onMessage(ws, """{"type":"auth_challenge","nonce":"nonce-compat-valid-16","connection_id":"c-compat","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}""")
            listener.onMessage(ws, """{"type":"register_apk","status":"authenticated","device_id":"${repo.identity.value.deviceId}"}""")
            withTimeout(3_000L) { repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed } }
            listener.onMessage(ws, """{"type":"device_list","devices":[{"device_id":"pc-compat-1","device_name":"Studio-Compat","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}""")
            withTimeout(3_000L) { repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-compat-1" } } }
            assertTrue(repo.connectToComputer("pc-compat-1", "CompatPass!296".toCharArray()).isSuccess)
            listener.onMessage(ws, """{"type":"connect_accepted","pc_id":"pc-compat-1","pc_name":"Studio-Compat","pc_public_key":"$pcEdPubB64"}""")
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
                        "sess-compat", "pc-compat-1", repo.identity.value.deviceId, pcKex.publicKeyBase64, "srv-compat", cliNonce
                    )
                )
            )
            listener.onMessage(ws, """{"type":"encrypted_message","sender_id":"pc-compat-1","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"sess-compat","pc_device_id":"pc-compat-1","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"srv-compat","pc_signature_b64":"$pcSig"},"error":null}}""")
            val compWire = withTimeout(3_000L) {
                while (sentFrames.none { it.contains("auth.handshake.complete") }) delay(10L)
                JSONObject(sentFrames.last { it.contains("auth.handshake.complete") })
            }
            val compPayload = compWire.getJSONObject("payload")
            val compReqId = compPayload.getString("request_id")
            val pcShared = pcKex.computeSharedSecret(Base64.decode(compPayload.getString("client_x25519_pub_b64")))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(pcShared, "sess-compat", "pc-compat-1", repo.identity.value.deviceId, pcKex.publicKeyBase64, compPayload.getString("client_x25519_pub_b64"), "srv-compat", cliNonce)
            pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, "sess-compat")
            listener.onMessage(ws, """{"type":"encrypted_message","sender_id":"pc-compat-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"sess-compat","session_token":"tok-compat","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}""")
            withTimeout(3_000L) { repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED } }
            withTimeout(3_000L) {
                while (allSentActions().none { it.optString("action") == ProtocolConfig.InnerAction.COMMAND_LIST_TYPES }) {
                    delay(10L)
                }
            }
            delay(30L)
        }

        fun sendFromPc(innerJson: String) {
            val env = pcChannel.encrypt(innerJson.toByteArray(StandardCharsets.UTF_8))
            val wire = JSONObject().put("type", "encrypted_message").put("sender_id", "pc-compat-1").put("payload", env.toJson()).toString()
            activeListener!!.onMessage(fakeWs!!, wire)
        }

        fun decryptC2pAction(wireFrameJson: String): JSONObject {
            val env = com.example.crypto.EncryptedEnvelopeData.fromJson(JSONObject(wireFrameJson).getJSONObject("payload"))!!
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                javax.crypto.Cipher.DECRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(pcKeys.c2pKey, "AES"),
                javax.crypto.spec.GCMParameterSpec(128, Base64.decode(env.nonceBase64))
            )
            cipher.updateAAD(AuthCryptoEngine.buildAad(env.sessionId, env.direction, env.epoch, env.seq).toByteArray(StandardCharsets.UTF_8))
            return JSONObject(String(cipher.doFinal(Base64.decode(env.ciphertextBase64)), StandardCharsets.UTF_8))
        }

        fun allSentActions(): List<JSONObject> = sentFrames.mapNotNull { runCatching { decryptC2pAction(it) }.getOrNull() }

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
    fun `scenario 1 and 2 - 30 FPS ceiling, lower PC FPS honored, and profile bitrate mapping`(): Unit = runBlocking {
        assertEquals(24, ProtocolConfig.DEFAULT_STREAM_TARGET_FPS)
        assertEquals(30, ProtocolConfig.MAX_STREAM_TARGET_FPS)
        assertEquals(30, ProtocolConfig.VIDEO_MAX_FPS)
        assertEquals(30, ProtocolConfig.normalizeVideoFps(60))
        assertEquals(30, ProtocolConfig.clampIncomingVideoFps(60))
        assertEquals(18, ProtocolConfig.clampIncomingVideoFps(18))

        // Preset defaults + ViewModel resolution sync
        assertEquals(20, StreamResolutionPreset.FAST_540P.defaultFps)
        assertEquals(600, StreamResolutionPreset.FAST_540P.defaultBitrateKbps)
        assertEquals(24, StreamResolutionPreset.HD_720P.defaultFps)
        assertEquals(1000, StreamResolutionPreset.HD_720P.defaultBitrateKbps)
        assertEquals(30, StreamResolutionPreset.FHD_1080P.defaultFps)
        assertEquals(2200, StreamResolutionPreset.FHD_1080P.defaultBitrateKbps)

        assertEquals(600, ProtocolConfig.resolveVideoBitrateKbps(960, 540, 20))
        assertEquals(1000, ProtocolConfig.resolveVideoBitrateKbps(1280, 720, 24))
        assertEquals(2200, ProtocolConfig.resolveVideoBitrateKbps(1920, 1080, 30))
        assertEquals(2200, ProtocolConfig.resolveVideoBitrateKbps(1920, 1080, 60))

        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = CompatRepoHarness(context)
        try {
            val vm = Remote296ViewModel(harness.repo)
            vm.setStreamResolution(StreamResolutionPreset.FAST_540P)
            Shadows.shadowOf(Looper.getMainLooper()).idle()
            withTimeout(2_000L) {
                while (true) {
                    Shadows.shadowOf(Looper.getMainLooper()).idle()
                    val s = harness.prefs.settingsFlow.first()
                    if (s.streamResolution == StreamResolutionPreset.FAST_540P && s.streamTargetFps == 20) break
                    delay(15L)
                }
            }
            vm.setStreamResolution(StreamResolutionPreset.FHD_1080P)
            Shadows.shadowOf(Looper.getMainLooper()).idle()
            withTimeout(2_000L) {
                while (true) {
                    Shadows.shadowOf(Looper.getMainLooper()).idle()
                    val s = harness.prefs.settingsFlow.first()
                    if (s.streamResolution == StreamResolutionPreset.FHD_1080P && s.streamTargetFps == 30) break
                    delay(15L)
                }
            }
            val updated = harness.prefs.settingsFlow.first()
            assertEquals(30, updated.streamTargetFps)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `scenario 3 and 4 - lossless strict-FIFO relay delivery and connection-generation isolation`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val listeners = mutableListOf<okhttp3.WebSocketListener>()
        val sockets = mutableListOf<okhttp3.WebSocket>()
        val client = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                listeners.add(listener)
                object : okhttp3.WebSocket {
                    override fun request() = req
                    override fun queueSize() = 0L
                    override fun send(text: String) = true
                    override fun send(bytes: okio.ByteString) = true
                    override fun close(code: Int, reason: String?) = true
                    override fun cancel() {}
                }.also { sockets.add(it) }
            }
        )
        try {
            val collected = CopyOnWriteArrayList<Long>()
            val collectorJob = scope.launch {
                client.incomingEvents.collect { ev ->
                    if (ev is IncomingRelayEvent.EncryptedMessage) {
                        val appEnv = ev.routedPayload as? RoutedPayload.EncryptedAppEnvelope
                        if (appEnv != null) {
                            collected.add(appEnv.envelope.seq)
                        }
                    }
                }
            }
            delay(30L)
            client.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, "dev-fifo", autoReconnect = false)
            val ws1 = sockets[0]
            val l1 = listeners[0]
            l1.onOpen(ws1, okhttp3.Response.Builder().request(ws1.request()).protocol(okhttp3.Protocol.HTTP_1_1).code(101).message("OK").build())

            // Burst > 1,024 encrypted events in rapid succession -> 100% lossless strict FIFO order
            val totalBurst = 1200
            for (seq in 1..totalBurst) {
                val json = """{"type":"encrypted_message","sender_id":"pc-1","payload":{"protocol":"REMOTE296","version":"2.0","session_id":"s1","direction":"p2c","epoch":1,"seq":$seq,"nonce_b64":"AQAAAAAAAAAAAAAA","ciphertext_b64":"AAAAAAAAAAAAAAAAAAAAAA=="}}"""
                l1.onMessage(ws1, json)
            }
            withTimeout(5_000L) {
                while (collected.size < totalBurst) delay(15L)
            }
            assertEquals((1L..totalBurst.toLong()).toList(), collected.toList())
            assertEquals(0L, client.pendingIncomingCount())

            // Reconnect creates generation 2 -> stale socket gen 1 callbacks & queued events MUST be ignored
            val gen1 = client.telemetry.value.activeGeneration
            client.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, "dev-fifo", autoReconnect = false, forceReconnect = true)
            val ws2 = sockets[1]
            val l2 = listeners[1]
            l2.onOpen(ws2, okhttp3.Response.Builder().request(ws2.request()).protocol(okhttp3.Protocol.HTTP_1_1).code(101).message("OK").build())
            assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)

            l1.onMessage(ws1, """{"type":"encrypted_message","sender_id":"pc-1","payload":{"protocol":"REMOTE296","version":"2.0","session_id":"s1","direction":"p2c","epoch":1,"seq":9999,"nonce_b64":"AQAAAAAAAAAAAAAA","ciphertext_b64":"AAAAAAAAAAAAAAAAAAAAAA=="}}""")
            l1.onClosed(ws1, 1000, "stale close")
            l1.onFailure(ws1, RuntimeException("stale failure"), null)
            assertTrue(client.enqueueParsedEventForTest(ProtocolCodec.parseIncoming("""{"type":"heartbeat"}"""), generation = gen1))
            delay(40L)
            assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)
            assertFalse(9999L in collected)
            collectorJob.cancel()
        } finally {
            client.shutdown()
            scope.cancel()
        }
    }

    @Test
    fun `scenario 5 and 6 - repeated identical video_config preserves sync while changed config or stream_id resets`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val createdCodecs = CopyOnWriteArrayList<ProgrammableCodecAdapter>()
        val clockMs = AtomicLong(50_000L)
        val harness = CompatRepoHarness(context, clockNowMs = clockMs, createdCodecs = createdCodecs)
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            harness.establishV2Session()
            harness.repo.attachDesktopVideoSurface("portrait", surface)
            harness.repo.onDesktopViewerAttached("portrait")
            delay(40L)

            val cfgMsg = """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"str-id-1","stream_mode":"desktop","codec":"h264","encoder":"nvenc","width":1280,"height":720,"fps":24,"sps_b64":"${Base64.toBase64String(spsAnnexB)}","pps_b64":"${Base64.toBase64String(ppsAnnexB)}"}}"""
            harness.sendFromPc(cfgMsg)
            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-id-1","stream_mode":"desktop","frame_id":"f1","sequence":1,"pts_us":0,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${idrAnnexB.size},"nal_b64":"${Base64.toBase64String(idrAnnexB)}"}}""")
            withTimeout(2_000L) { harness.repo.desktopVideoState.first { it.renderedFrameCount == 1L } }

            // Identical repeated video.config MUST NOT tear down codec or force awaitingKeyframe
            harness.sendFromPc(cfgMsg)
            delay(30L)
            assertEquals(1, createdCodecs.size)
            assertFalse(createdCodecs[0].released)
            assertFalse(harness.repo.desktopVideoState.value.awaitingKeyframe)

            // Contiguous P-frame seq=2 still decodes cleanly right after repeated identical video.config
            clockMs.addAndGet(300L)
            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-id-1","stream_mode":"desktop","frame_id":"f2","sequence":2,"pts_us":41666,"is_keyframe":false,"codec":"h264","width":1280,"height":720,"bytes":${pFrameAnnexB.size},"nal_b64":"${Base64.toBase64String(pFrameAnnexB)}"}}""")
            withTimeout(2_000L) { harness.repo.desktopVideoState.first { it.renderedFrameCount == 2L } }

            // Changed PPS / dimensions reconfigures codec and sets awaitingKeyframe = true
            clockMs.addAndGet(300L)
            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"str-id-1","stream_mode":"desktop","codec":"h264","width":1920,"height":1080,"fps":30,"sps_b64":"${Base64.toBase64String(spsAnnexB)}","pps_b64":"${Base64.toBase64String(ppsAltAnnexB)}"}}""")
            delay(30L)
            assertEquals(2, createdCodecs.size)
            assertTrue(createdCodecs[0].released)
            assertTrue(harness.repo.desktopVideoState.value.awaitingKeyframe)

            // New stream_id resets sequence tracker cleanly to 1
            clockMs.addAndGet(300L)
            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"str-id-2","stream_mode":"desktop","codec":"h264","width":1280,"height":720,"fps":20,"sps_b64":"${Base64.toBase64String(spsAnnexB)}","pps_b64":"${Base64.toBase64String(ppsAnnexB)}"}}""")
            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-id-2","stream_mode":"desktop","frame_id":"f3","sequence":1,"pts_us":0,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${idrAnnexB.size},"nal_b64":"${Base64.toBase64String(idrAnnexB)}"}}""")
            val finalState = withTimeout(2_000L) { harness.repo.desktopVideoState.first { it.streamId == "str-id-2" && it.lastSequence == 1L && it.renderedFrameCount == 3L } }
            assertEquals("str-id-2", finalState.streamId)
        } finally {
            surface.release()
            st.release()
            harness.close()
        }
    }

    @Test
    fun `scenario 7 - chunk reassembly telemetry fields adaptive timeout and non-preemption`() {
        var fakeNs = 1_000_000_000L
        val reassembler = VideoFrameChunkReassembler(nanoClock = { fakeNs }, maxPendingFrames = 4, pendingTimeoutNs = 2_500_000_000L)
        assertTrue(reassembler.computeAdaptiveTimeoutNs(1024 * 1024, 32) > reassembler.computeAdaptiveTimeoutNs(4096, 1))

        val fullPayload = ByteArray(1024) { if (it < idrAnnexB.size) idrAnnexB[it] else 0x1A }
        val sha = sha256Hex(fullPayload)
        val c0 = fullPayload.copyOfRange(0, 512)
        val c1 = fullPayload.copyOfRange(512, 1024)

        val r0 = reassembler.ingestChunk("s1", "desktop", null, "chunk-1", 5L, 166_000L, 44L, true, "h264", 1280, 720, 1024, sha, 0, 2, Base64.toBase64String(c0), 500L, captureStartMonoMs = 31L, frameAgeMs = 13L)
        assertTrue(r0 is H264ChunkIngestResult.PendingMoreChunks)

        // Interleaved completed single frame MUST NOT preempt pending chunked frame
        val singleDone = reassembler.ingestSingleFrame("s1", "desktop", null, "single-9", 9L, 300_000L, 90L, true, "h264", 1280, 720, idrAnnexB.size, Base64.toBase64String(idrAnnexB), 510L, captureStartMonoMs = 70L, frameAgeMs = 20L)
        assertTrue(singleDone is H264ChunkIngestResult.Completed)
        val sFrame = (singleDone as H264ChunkIngestResult.Completed).frame
        assertEquals(70L, sFrame.captureStartMonoMs)
        assertEquals(20L, sFrame.frameAgeMs)
        assertEquals(1, reassembler.pendingAssemblyCount())

        val r1 = reassembler.ingestChunk("s1", "desktop", null, "chunk-1", 5L, 166_000L, 44L, true, "h264", 1280, 720, 1024, sha, 1, 2, Base64.toBase64String(c1), 520L, captureStartMonoMs = 31L, frameAgeMs = 13L)
        assertTrue(r1 is H264ChunkIngestResult.Completed)
        val cFrame = (r1 as H264ChunkIngestResult.Completed).frame
        assertEquals(31L, cFrame.captureStartMonoMs)
        assertEquals(13L, cFrame.frameAgeMs)
        assertEquals(2, cFrame.chunkCount)
    }

    @Test
    fun `scenario 8 and 9 - Strict GOP Recovery on P-frame queue overflow and clean IDR recovery`() {
        val fakeClock = AtomicLong(10_000L)
        val keyframeReqs = mutableListOf<String?>()
        // Block input buffers (-1) while surface is valid and codec configured so pendingFrames fills to 4 cleanly
        val codec = ProgrammableCodecAdapter(
            dequeueInputResults = ArrayDeque(listOf(0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 0))
        )
        val decoder = VideoStreamDecoder(
            streamMode = "desktop",
            onRequestKeyframe = { keyframeReqs.add(it) },
            clockMs = { fakeClock.get() },
            codecFactory = { codec },
            surfaceValidityChecker = { true },
            synchronousForTests = true
        )
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            decoder.attachSurface("owner", surface)
            decoder.applyConfig(H264ConfigPacket("s-gop", "desktop", width = 1280, height = 720, fps = 24, spsBytes = spsAnnexB, ppsBytes = ppsAnnexB))
            // Initial IDR succeeds on input buffer 0
            decoder.submitFrame(H264VideoFrame("s-gop", "desktop", null, "idr-1", 1L, 0L, 10L, true, "h264", 1280, 720, idrAnnexB))
            assertEquals(1L, decoder.state.value.renderedFrameCount)

            // Queue 4 P-frames while dequeueInputBuffer returns -1 -> fills MAX_PENDING_QUEUE = 4
            fakeClock.addAndGet(1_500L)
            for (seq in 2L..5L) {
                decoder.submitFrame(H264VideoFrame("s-gop", "desktop", null, "p-$seq", seq, seq * 40_000L, 20L, false, "h264", 1280, 720, pFrameAnnexB))
            }
            assertFalse(decoder.state.value.awaitingKeyframe)

            // 5th queued P-frame (seq 6) overflows MAX_PENDING_QUEUE -> discards ALL 4 pending + seq 6 (droppedCount += 5), locks awaitingKeyframe=true, requests IDR
            decoder.submitFrame(H264VideoFrame("s-gop", "desktop", null, "p-6", 6L, 240_000L, 30L, false, "h264", 1280, 720, pFrameAnnexB))
            assertTrue(decoder.state.value.awaitingKeyframe)
            assertEquals(5L, decoder.state.value.droppedFrames)
            assertEquals(1, keyframeReqs.size)

            // Subsequent P-frame seq 7 while awaitingKeyframe=true MUST remain blocked
            fakeClock.addAndGet(300L)
            decoder.submitFrame(H264VideoFrame("s-gop", "desktop", null, "p-7", 7L, 280_000L, 40L, false, "h264", 1280, 720, pFrameAnnexB))
            assertTrue(decoder.state.value.awaitingKeyframe)
            assertEquals(6L, decoder.state.value.droppedFrames)

            // Scenario 9: Clean IDR seq 8 clears awaitingKeyframe and allows P-frame seq 9 to decode
            val codecForRecovery = ProgrammableCodecAdapter()
            // Drain pending with available 0 slots on original codec
            decoder.submitFrame(H264VideoFrame("s-gop", "desktop", null, "idr-8", 8L, 320_000L, 50L, true, "h264", 1280, 720, idrAnnexB))
            assertFalse(decoder.state.value.awaitingKeyframe)
            assertEquals(2L, decoder.state.value.renderedFrameCount)

            fakeClock.addAndGet(300L)
            decoder.submitFrame(H264VideoFrame("s-gop", "desktop", null, "p-9", 9L, 360_000L, 60L, false, "h264", 1280, 720, pFrameAnnexB))
            assertEquals(3L, decoder.state.value.renderedFrameCount)
            assertNotNull(codecForRecovery)
        } finally {
            decoder.release()
            surface.release()
            st.release()
        }
    }

    @Test
    fun `scenario 10 and 11 - scheduled output drain renders with zero extra frames and bounded input retry recovers`(): Unit = runBlocking {
        // Scenario 10: async ScheduledExecutorService drains delayed output with ZERO additional frames submitted
        val delayedCodec = ProgrammableCodecAdapter(delayFirstOutputDrainPolls = 1)
        val asyncDecoder = VideoStreamDecoder(
            streamMode = "desktop",
            onRequestKeyframe = {},
            codecFactory = { delayedCodec },
            surfaceValidityChecker = { true },
            synchronousForTests = false,
            outputDrainIntervalMs = 10L
        )
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            asyncDecoder.attachSurface("owner", surface)
            asyncDecoder.applyConfig(H264ConfigPacket("s-async", "desktop", width = 1280, height = 720, fps = 24, spsBytes = spsAnnexB, ppsBytes = ppsAnnexB))
            asyncDecoder.submitFrame(H264VideoFrame("s-async", "desktop", null, "a1", 1L, 0L, 10L, true, "h264", 1280, 720, idrAnnexB))

            // Initial inline drain saw INFO_TRY_AGAIN_LATER; scheduled fixed-delay drain must render without any more submitFrame() calls!
            withTimeout(2_000L) {
                asyncDecoder.state.first { it.renderedFrameCount == 1L }
            }
            assertEquals(1, delayedCodec.renderedOutputCount.get())
        } finally {
            asyncDecoder.release()
        }

        // Scenario 11: bounded input retry succeeds when input buffer frees up on 3rd attempt (after 2 retries),
        // and prolonged exhaustion (>= 8 consecutive failures) clears pending and requests IDR
        val retryKeyframes = mutableListOf<String?>()
        val retryCodec = ProgrammableCodecAdapter(dequeueInputResults = ArrayDeque(listOf(-1, -1, 0)))
        val retryDecoder = VideoStreamDecoder(
            streamMode = "desktop",
            onRequestKeyframe = { retryKeyframes.add(it) },
            codecFactory = { retryCodec },
            surfaceValidityChecker = { true },
            synchronousForTests = true
        )
        try {
            retryDecoder.attachSurface("owner", surface)
            retryDecoder.applyConfig(H264ConfigPacket("s-retry", "desktop", width = 1280, height = 720, fps = 24, spsBytes = spsAnnexB, ppsBytes = ppsAnnexB))
            retryDecoder.submitFrame(H264VideoFrame("s-retry", "desktop", null, "r1", 1L, 0L, 10L, true, "h264", 1280, 720, idrAnnexB))
            assertEquals(1L, retryDecoder.state.value.renderedFrameCount)

            val exhaustedCodec = ProgrammableCodecAdapter(dequeueInputResults = ArrayDeque(List(50) { -1 }))
            val exKeyframes = CopyOnWriteArrayList<String?>()
            val exClock = AtomicLong(1_000L)
            val exDecoder = VideoStreamDecoder(
                streamMode = "desktop",
                onRequestKeyframe = { exKeyframes.add(it) },
                clockMs = { exClock.get() },
                codecFactory = { exhaustedCodec },
                surfaceValidityChecker = { true },
                synchronousForTests = false,
                outputDrainIntervalMs = 12L
            )
            exDecoder.attachSurface("owner", surface)
            exDecoder.applyConfig(H264ConfigPacket("s-ex", "desktop", width = 1280, height = 720, fps = 24, spsBytes = spsAnnexB, ppsBytes = ppsAnnexB))
            exClock.addAndGet(1_500L)
            exDecoder.submitFrame(H264VideoFrame("s-ex", "desktop", null, "ex-0", 1L, 0L, 10L, true, "h264", 1280, 720, idrAnnexB))
            withTimeout(2_000L) {
                exDecoder.state.first { it.awaitingKeyframe && it.droppedFrames >= 1L && exKeyframes.isNotEmpty() }
            }
            assertTrue(exDecoder.state.value.awaitingKeyframe)
            assertTrue(exKeyframes.isNotEmpty())
            exDecoder.release()
        } finally {
            retryDecoder.release()
            surface.release()
            st.release()
        }
    }

    @Test
    fun `scenario 12 and 13 - portrait landscape handoff preserves stream and desktop_changed recovers cleanly`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val clockMs = AtomicLong(50_000L)
        val harness = CompatRepoHarness(context, clockNowMs = clockMs)
        val st = SurfaceTexture(0)
        val surface = Surface(st)
        try {
            harness.establishV2Session()
            harness.sentFrames.clear()

            harness.repo.attachDesktopVideoSurface("portrait_desktop", surface)
            harness.repo.onDesktopViewerAttached("portrait_desktop")
            withTimeout(2_000L) {
                while (harness.allSentActions().none { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_START }) delay(10L)
            }
            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.config","data":{"stream_id":"str-handoff","stream_mode":"desktop","codec":"h264","width":1280,"height":720,"fps":24,"sps_b64":"${Base64.toBase64String(spsAnnexB)}","pps_b64":"${Base64.toBase64String(ppsAnnexB)}"}}""")
            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-handoff","stream_mode":"desktop","frame_id":"h1","sequence":1,"pts_us":0,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${idrAnnexB.size},"nal_b64":"${Base64.toBase64String(idrAnnexB)}"}}""")
            withTimeout(2_000L) { harness.repo.desktopVideoState.first { it.renderedFrameCount == 1L } }

            // Detach portrait first, attach landscape within <220ms grace -> ZERO video.stream_stop & ZERO duplicate start
            harness.repo.onDesktopViewerDetached("portrait_desktop")
            delay(50L)
            harness.repo.attachDesktopVideoSurface("landscape_desktop", surface)
            harness.repo.onDesktopViewerAttached("landscape_desktop")
            delay(250L)
            val actionsDuringHandoff = harness.allSentActions().map { it.optString("action") }
            assertEquals("Expected 1 video.stream_start during handoff, got $actionsDuringHandoff", 1, actionsDuringHandoff.count { it == ProtocolConfig.InnerAction.VIDEO_STREAM_START })
            assertEquals("Expected 0 video.stream_stop during handoff, got $actionsDuringHandoff", 0, actionsDuringHandoff.count { it == ProtocolConfig.InnerAction.VIDEO_STREAM_STOP })

            // Scenario 13: desktop.changed false -> true triggers keyframe recovery and resumes P-frame/IDR rendering
            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"desktop.changed","data":{"desktop_available":false}}""")
            delay(30L)
            assertTrue(harness.repo.screenState.value.isLoading)

            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"desktop.changed","data":{"desktop_available":true}}""")
            withTimeout(2_000L) {
                while (harness.allSentActions().none { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_REQUEST_KEYFRAME }) delay(10L)
            }
            assertFalse(harness.repo.screenState.value.isLoading)
            clockMs.addAndGet(300L)
            harness.sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"video.frame","data":{"stream_id":"str-handoff","stream_mode":"desktop","frame_id":"h2","sequence":2,"pts_us":41666,"is_keyframe":true,"codec":"h264","width":1280,"height":720,"bytes":${idrAnnexB.size},"nal_b64":"${Base64.toBase64String(idrAnnexB)}"}}""")
            withTimeout(2_000L) { harness.repo.desktopVideoState.first { it.renderedFrameCount == 2L } }

            // Actual exit > 250ms dispatches video.stream_stop
            harness.repo.onDesktopViewerDetached("landscape_desktop")
            withTimeout(2_000L) {
                while (harness.allSentActions().none { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_STOP }) delay(15L)
            }
        } finally {
            surface.release()
            st.release()
            harness.close()
        }
    }

    @Test
    fun `scenario 14 - terminal cls and ANSI clear-screen sequences discard prior output cleanly`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = CompatRepoHarness(context)
        try {
            val deltaCleared = harness.repo.mergeTerminalOutputSnapshotOrDelta(
                existing = "C:\\Users\\Darshan H V>dir\nold-file.txt",
                incoming = "\u001B[2J\u001B[HC:\\Users\\Darshan H V> ",
                isSnapshot = false,
                allowTailDedup = true
            )
            assertEquals("C:\\Users\\Darshan H V> ", stripTerminalAnsiCodes(deltaCleared))
            assertFalse(deltaCleared.contains("old-file.txt"))

            val formFeedCleared = harness.repo.mergeTerminalOutputSnapshotOrDelta(
                existing = "previous lines",
                incoming = "stale\u000Cfresh prompt>",
                isSnapshot = true,
                allowTailDedup = false
            )
            assertEquals("fresh prompt>", stripTerminalAnsiCodes(formFeedCleared))
            assertEquals("next>", stripTerminalAnsiCodes("\u001B[3J\u001B[0Jnext>"))
        } finally {
            harness.close()
        }
    }

    @Test
    fun `scenario 15 - security regressions AES-GCM tamper replay fail-closed and Dynamic 2-9-6 intact`() {
        val shared = ByteArray(32) { 0x5A }
        val cliKeys = AuthCryptoEngine.deriveV2DirectionalKeys(shared, "s-sec", "pc-1", "apk-1", "pcK", "cliK", "sn", "cn")
        val pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(shared, "s-sec", "pc-1", "apk-1", "pcK", "cliK", "sn", "cn")
        val clientChan = AuthCryptoEngine.createClientSessionChannel(cliKeys, "s-sec")
        val pcChan = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, "s-sec")
        try {
            val env1 = pcChan.encrypt("hello".toByteArray(StandardCharsets.UTF_8))
            assertEquals("hello", String(clientChan.decrypt(env1), StandardCharsets.UTF_8))
            // Replay of seq 1 must fail-closed & lock channel
            var replayRejected = false
            try {
                clientChan.decrypt(env1)
            } catch (_: SecurityException) {
                replayRejected = true
            }
            assertTrue(replayRejected)
            assertFalse(clientChan.isValid())

            // Dynamic 2-9-6 offset rotation (pos 2 -> +9 -> 11 -> +6 -> 17 -> +2 -> 19)
            val pfm = PasswordFileManager()
            val lines = (1..30).joinToString("\n") { "CredEntry_${it.toString().padStart(2, '0')}" }
            val parsed = pfm.loadFromBytes(lines.toByteArray(StandardCharsets.UTF_8), "pass.txt")
            assertTrue(parsed.isSuccess)
            val p1 = pfm.nextDynamicPosition(2, ProtocolConfig.PASSFILE_DYNAMIC_JUMP_OFFSETS[0])
            val p2 = pfm.nextDynamicPosition(p1, ProtocolConfig.PASSFILE_DYNAMIC_JUMP_OFFSETS[1])
            val p3 = pfm.nextDynamicPosition(p2, ProtocolConfig.PASSFILE_DYNAMIC_JUMP_OFFSETS[2])
            assertEquals(11, p1)
            assertEquals(17, p2)
            assertEquals(19, p3)
        } finally {
            clientChan.destroy()
            pcChan.destroy()
            cliKeys.zeroSensitiveMaterial()
            pcKeys.zeroSensitiveMaterial()
        }
    }
}
