package com.example

import android.content.Context
import android.graphics.SurfaceTexture
import android.media.MediaCodec
import android.os.Looper
import android.view.Surface
import androidx.compose.ui.test.junit4.createComposeRule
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
import com.example.crypto.SessionCryptoChannel
import com.example.data.Remote296Repository
import com.example.data.SessionCryptoStatus
import com.example.data.db.Remote296Database
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.AuthDiagnosticsLogger
import com.example.protocol.IncomingRelayEvent
import com.example.protocol.ProtocolCodec
import com.example.protocol.ProtocolConfig
import com.example.protocol.UrlValidationResult
import com.example.protocol.UrlValidator
import com.example.ui.components.H264VideoSurface
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296ViewModel
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.withTimeout
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.bouncycastle.util.encoders.Base64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.InputStreamReader
import java.math.BigInteger
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusFinalUpgradeReliabilityAndSecurityTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val spsAnnexB = byteArrayOf(
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0.toByte(), 0x1F,
        0xD9.toByte(), 0x01, 0x40, 0x16, 0xE4.toByte()
    )
    private val ppsAnnexB = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
    private val idrAnnexB = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x65, 0x88.toByte(), 0x84.toByte(), 0x21, 0xA0.toByte(), 0x55)
    private val pFrameAnnexB = byteArrayOf(0x00, 0x00, 0x00, 0x01, 0x41, 0x9A.toByte(), 0x24, 0x6C, 0x10)

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private class TrackingCodecAdapter : H264CodecAdapter {
        var configuredConfig: H264ConfigPacket? = null
        var started = false
        var stopped = false
        var released = false
        val queuedFrames = CopyOnWriteArrayList<Pair<Long, Int>>()
        private val inputBuf = ByteBuffer.allocate(256 * 1024)
        private val pendingOutputs = AtomicInteger(0)

        override fun configure(config: H264ConfigPacket, surface: Surface) {
            configuredConfig = config
        }

        override fun start() {
            started = true
        }

        override fun dequeueInputBuffer(timeoutUs: Long): Int = 0

        override fun getInputBuffer(index: Int): ByteBuffer = inputBuf

        override fun queueInputBuffer(
            index: Int,
            offset: Int,
            size: Int,
            presentationTimeUs: Long,
            flags: Int
        ) {
            queuedFrames.add(presentationTimeUs to flags)
            pendingOutputs.incrementAndGet()
        }

        override fun dequeueOutputBuffer(timeoutUs: Long): CodecOutputResult {
            return if (pendingOutputs.getAndUpdate { cur -> if (cur > 0) cur - 1 else 0 } > 0) {
                CodecOutputResult(0)
            } else {
                CodecOutputResult(MediaCodec.INFO_TRY_AGAIN_LATER)
            }
        }

        override fun releaseOutputBuffer(index: Int, render: Boolean) = Unit

        override fun stop() {
            stopped = true
        }

        override fun release() {
            released = true
        }
    }

    private class UpgradeRepoHarness(
        context: Context,
        private val clockNowMs: AtomicLong = AtomicLong(100_000L),
        private val createdCodecs: CopyOnWriteArrayList<TrackingCodecAdapter> = CopyOnWriteArrayList(),
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO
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
        val prefsHandle = createIsolatedTestPreferences("nexus_final_upgrade_${System.nanoTime()}")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x5A }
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
                TrackingCodecAdapter().also { createdCodecs.add(it) }
            },
            synchronousVideoDecoderForTests = true,
            ioDispatcher = ioDispatcher
        )

        lateinit var pcKeys: DirectionalSessionKeys
        lateinit var pcChannel: SessionCryptoChannel

        suspend fun establishV2Session() {
            prefs.clearAuthCooldown()
            prefs.pinPcPublicKey("pc-upg-1", pcEdPubB64)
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
                """{"type":"auth_challenge","nonce":"nonce-upg-valid-16","connection_id":"c-upg","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
                """{"type":"device_list","devices":[{"device_id":"pc-upg-1","device_name":"Studio-Upgrade","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
            )
            withTimeout(3_000L) {
                repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-upg-1" } }
            }
            assertTrue(repo.connectToComputer("pc-upg-1", "UpgradePass!296".toCharArray()).isSuccess)
            listener.onMessage(
                ws,
                """{"type":"connect_accepted","pc_id":"pc-upg-1","pc_name":"Studio-Upgrade","pc_public_key":"$pcEdPubB64"}"""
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
                        "sess-upg",
                        "pc-upg-1",
                        repo.identity.value.deviceId,
                        pcKex.publicKeyBase64,
                        "srv-upg",
                        cliNonce
                    )
                )
            )
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-upg-1","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"sess-upg","pc_device_id":"pc-upg-1","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"srv-upg","pc_signature_b64":"$pcSig"},"error":null}}"""
            )
            val compWire = withTimeout(3_000L) {
                while (sentFrames.none { it.contains("auth.handshake.complete") }) delay(10L)
                JSONObject(sentFrames.last { it.contains("auth.handshake.complete") })
            }
            val compPayload = compWire.getJSONObject("payload")
            val compReqId = compPayload.getString("request_id")
            val pcShared = pcKex.computeSharedSecret(Base64.decode(compPayload.getString("client_x25519_pub_b64")))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
                pcShared,
                "sess-upg",
                "pc-upg-1",
                repo.identity.value.deviceId,
                pcKex.publicKeyBase64,
                compPayload.getString("client_x25519_pub_b64"),
                "srv-upg",
                cliNonce
            )
            pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, "sess-upg")
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-upg-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"sess-upg","session_token":"tok-upg","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED }
            }
            delay(40L)
        }

        fun sendFromPcEvent(eventType: String, dataJson: String) {
            val inner = """{"protocol":"${ProtocolConfig.PROTOCOL_NAME}","version":"${ProtocolConfig.PROTOCOL_VERSION}","type":"event","session_id":"sess-upg","event_type":"$eventType","data":$dataJson}"""
            sendFromPc(inner)
        }

        fun sendFromPc(innerJson: String) {
            val env = pcChannel.encrypt(innerJson.toByteArray(StandardCharsets.UTF_8))
            val wire = JSONObject()
                .put("type", "encrypted_message")
                .put("sender_id", "pc-upg-1")
                .put("payload", env.toJson())
                .toString()
            activeListener!!.onMessage(fakeWs!!, wire)
        }

        fun decryptC2pActions(): List<JSONObject> = sentFrames.mapNotNull { raw ->
            val outer = runCatching { JSONObject(raw) }.getOrNull() ?: return@mapNotNull null
            if (outer.optString("type") != "encrypted_message") return@mapNotNull null
            val payload = outer.optJSONObject("payload") ?: return@mapNotNull null
            if (!payload.has("ciphertext_b64")) return@mapNotNull null
            val env = com.example.crypto.EncryptedEnvelopeData.fromJson(payload) ?: return@mapNotNull null
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                javax.crypto.Cipher.DECRYPT_MODE,
                javax.crypto.spec.SecretKeySpec(pcKeys.c2pKey, "AES"),
                javax.crypto.spec.GCMParameterSpec(128, Base64.decode(env.nonceBase64))
            )
            cipher.updateAAD(
                AuthCryptoEngine.buildAad(
                    env.sessionId,
                    env.direction,
                    env.epoch,
                    env.seq
                ).toByteArray(StandardCharsets.UTF_8)
            )
            val plain = cipher.doFinal(Base64.decode(env.ciphertextBase64))
            JSONObject(String(plain, StandardCharsets.UTF_8))
        }

        fun cleanup() {
            repo.shutdown()
            runCatching { db.close() }
            scope.cancel()
            prefsHandle.close()
        }
    }

    // -------------------------------------------------------------------------
    // Phase 1: Room DB teardown safety & decoder release on shutdown
    // -------------------------------------------------------------------------

    @Test
    fun phase1_rapidShutdownAndDbCloseNeverThrowsAndReleasesDecoders() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val uncaughtErrors = CopyOnWriteArrayList<Throwable>()

        repeat(4) { iteration ->
            val codecs = CopyOnWriteArrayList<TrackingCodecAdapter>()
            val harness = UpgradeRepoHarness(context, createdCodecs = codecs)
            try {
                harness.establishV2Session()
                val st = SurfaceTexture(iteration + 10)
                val surf = Surface(st)
                try {
                    harness.repo.attachDesktopVideoSurface("portrait_desktop", surf)
                    harness.repo.onDesktopViewerAttached("portrait_desktop")
                    harness.sendFromPcEvent(
                        "video.config",
                        """{"stream_id":"vs-shut-$iteration","stream_mode":"desktop","codec":"h264","encoder":"openh264","width":1280,"height":720,"fps":24,"sps_b64":"${Base64.toBase64String(spsAnnexB)}","pps_b64":"${Base64.toBase64String(ppsAnnexB)}"}"""
                    )
                    delay(40L)
                    // Trigger concurrent DB log writes immediately before coordinated shutdown + db.close()
                    harness.repo.logRemoteDesktopOpened()
                    harness.repo.shutdownAndAwait(timeoutMs = 1_500L)
                    harness.db.close()

                    assertFalse(harness.db.isOpen)
                    assertTrue(codecs.isNotEmpty())
                    assertTrue("MediaCodec adapter must be released on shutdown", codecs.all { it.released })
                    // Calling logging/attach after shutdown must remain safe no-ops
                    harness.repo.logRemoteDesktopOpened()
                    assertFalse(harness.repo.onDesktopViewerAttached("portrait_desktop"))
                } finally {
                    surf.release()
                    st.release()
                }
            } catch (t: Throwable) {
                uncaughtErrors.add(t)
            } finally {
                harness.cleanup()
            }
        }
        assertTrue("Unexpected teardown errors: $uncaughtErrors", uncaughtErrors.isEmpty())
    }

    // -------------------------------------------------------------------------
    // Phase 2: Bounded WebSocket queue FIFO ordering & fail-closed overflow eviction
    // -------------------------------------------------------------------------

    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun phase2_boundedWebSocketQueueEnforcesFifoAndEvictsOnOverflow() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val testDispatcher = StandardTestDispatcher()
        val testScope = CoroutineScope(SupervisorJob() + testDispatcher)
        var capturedListener: okhttp3.WebSocketListener? = null
        val closedCodes = CopyOnWriteArrayList<Int>()
        var fakeWs: okhttp3.WebSocket? = null

        val client = RelayWebSocketClient(
            context = context,
            scope = testScope,
            clockMs = { testDispatcher.scheduler.currentTime.coerceAtLeast(1_000L) },
            customSocketFactory = { req, listener ->
                capturedListener = listener
                object : okhttp3.WebSocket {
                    override fun request() = req
                    override fun queueSize() = 0L
                    override fun send(text: String) = true
                    override fun send(bytes: okio.ByteString) = true
                    override fun close(code: Int, reason: String?): Boolean {
                        closedCodes.add(code)
                        return true
                    }
                    override fun cancel() {}
                }.also { fakeWs = it }
            }
        )

        val fifoObserved = CopyOnWriteArrayList<String>()
        val collectorJob = testScope.launch {
            client.incomingEvents.collect { ev ->
                if (ev is IncomingRelayEvent.RelayError) {
                    fifoObserved.add(ev.message)
                }
            }
        }

        // First verify strict FIFO preservation for queued bursts without spinning virtual heartbeat timers
        client.connect(ProtocolConfig.DEFAULT_RELAY_URL, "apk-fifo-test", autoReconnect = false)
        testDispatcher.scheduler.runCurrent()
        val ws = fakeWs!!
        val listener = capturedListener!!
        listener.onOpen(
            ws,
            okhttp3.Response.Builder()
                .request(ws.request())
                .protocol(okhttp3.Protocol.HTTP_1_1)
                .code(101)
                .message("Switching Protocols")
                .build()
        )
        testDispatcher.scheduler.runCurrent()
        repeat(40) { idx ->
            listener.onMessage(ws, """{"type":"error","message":"fifo-$idx"}""")
        }
        testDispatcher.scheduler.runCurrent()
        assertEquals((0 until 40).map { "fifo-$it" }, fifoObserved)
        assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)

        // Now saturate the bounded 2048-capacity channel before the dispatcher coroutine can run
        var sentBeforeOverflow = 0
        for (idx in 0 until (RelayWebSocketClient.BOUNDED_INCOMING_QUEUE_CAPACITY + 64)) {
            listener.onMessage(ws, """{"type":"error","message":"fill-$idx"}""")
            if (client.overflowCount() > 0L) break
            sentBeforeOverflow++
        }
        assertTrue(
            "Expected saturation at bounded capacity (${RelayWebSocketClient.BOUNDED_INCOMING_QUEUE_CAPACITY}), sentBeforeOverflow=$sentBeforeOverflow, pending=${client.pendingIncomingCount()}, state=${client.connectionState.value}",
            client.overflowCount() == 1L && sentBeforeOverflow >= RelayWebSocketClient.BOUNDED_INCOMING_QUEUE_CAPACITY
        )
        assertEquals(1L, client.telemetry.value.overflowCount)
        assertTrue(closedCodes.contains(1001))
        assertTrue(client.lastError.value.orEmpty().contains("saturated", ignoreCase = true))

        collectorJob.cancel()
        client.shutdown()
        assertFalse(testScope.coroutineContext[kotlinx.coroutines.Job]!!.children.any { it.isActive })
        testScope.cancel()
    }

    // -------------------------------------------------------------------------
    // Phase 3: Reassembler 4 MB pending byte budget, PC frame_age_ms, GOP recovery
    // -------------------------------------------------------------------------

    @Test
    fun phase3_chunkReassemblerEnforcesPendingByteBudget() {
        var nowNs = 1_000L
        val reassembler = VideoFrameChunkReassembler(
            nanoClock = { nowNs },
            maxPendingFrames = 16,
            maxTotalPendingBytes = 1024
        )
        val chunkPayload = ByteArray(400) { 0x11 }
        val chunkB64 = Base64.toBase64String(chunkPayload)
        val hashA = sha256Hex(chunkPayload + chunkPayload)

        // Frame 1 declares 600 bytes total (< 1024)
        val r1 = reassembler.ingestChunk(
            streamId = "s1",
            streamMode = "desktop",
            hwnd = null,
            frameId = "f1",
            sequence = 1L,
            ptsUs = 0L,
            encodeDoneMonoMs = 100L,
            isKeyframe = true,
            codec = "h264",
            width = 1280,
            height = 720,
            totalBytes = 600,
            frameSha256 = hashA,
            chunkIndex = 0,
            totalChunks = 2,
            chunkB64 = chunkB64,
            receivedAtMs = 1_000L
        )
        assertTrue(r1 is H264ChunkIngestResult.PendingMoreChunks)
        assertEquals(600, reassembler.pendingTotalBytes())

        // Frame 2 declares 600 bytes total -> 600 + 600 > 1024 -> evicts Frame 1
        nowNs += 5_000_000L
        val r2 = reassembler.ingestChunk(
            streamId = "s1",
            streamMode = "desktop",
            hwnd = null,
            frameId = "f2",
            sequence = 2L,
            ptsUs = 33_333L,
            encodeDoneMonoMs = 133L,
            isKeyframe = false,
            codec = "h264",
            width = 1280,
            height = 720,
            totalBytes = 600,
            frameSha256 = hashA,
            chunkIndex = 0,
            totalChunks = 2,
            chunkB64 = chunkB64,
            receivedAtMs = 1_033L
        )
        assertTrue(r2 is H264ChunkIngestResult.PendingMoreChunks)
        assertTrue(reassembler.pendingTotalBytes() <= 1024)
        assertEquals(1, reassembler.pendingAssemblyCount())
        assertEquals(1L, reassembler.expiredFrameCount())
    }

    @Test
    fun phase3_stalePcAgeTriggersStrictGopRecoveryWithoutComparingClocks() {
        val androidClockMs = AtomicLong(9_000_000L) // Deliberately vastly different from PC monotonic clock
        val keyframeRequests = CopyOnWriteArrayList<String?>()
        val adapter = TrackingCodecAdapter()
        val decoder = VideoStreamDecoder(
            streamMode = "desktop",
            onRequestKeyframe = { sid -> keyframeRequests.add(sid) },
            clockMs = { androidClockMs.get() },
            codecFactory = { adapter },
            surfaceValidityChecker = { true },
            synchronousForTests = true,
            staleFrameAgeThresholdMs = 1_500L
        )
        val st = SurfaceTexture(22)
        val surf = Surface(st)
        try {
            decoder.attachSurface("owner", surf)
            decoder.applyConfig(
                H264ConfigPacket(
                    streamId = "s-pc-age",
                    streamMode = "desktop",
                    width = 1280,
                    height = 720,
                    fps = 24,
                    spsBytes = spsAnnexB,
                    ppsBytes = ppsAnnexB
                )
            )

            // Valid IDR whose PC encodeDoneMonoMs (42ms) differs wildly from Android clock (9_000_000ms),
            // but PC-originated frameAgeMs = 18ms -> MUST NOT be considered stale!
            decoder.submitFrame(
                H264VideoFrame(
                    streamId = "s-pc-age",
                    streamMode = "desktop",
                    frameId = "idr-1",
                    sequence = 1L,
                    ptsUs = 0L,
                    encodeDoneMonoMs = 42L,
                    isKeyframe = true,
                    width = 1280,
                    height = 720,
                    nalBytes = idrAnnexB,
                    receivedAtMs = androidClockMs.get(),
                    captureStartMonoMs = 24L,
                    frameAgeMs = 18L
                )
            )
            assertEquals(1, adapter.queuedFrames.size)
            assertEquals(0L, decoder.state.value.staleFramesDropped)

            // Fresh P-frame using captureStartMonoMs -> encodeDoneMonoMs diff = 20ms (< 1500ms) -> decoded
            decoder.submitFrame(
                H264VideoFrame(
                    streamId = "s-pc-age",
                    streamMode = "desktop",
                    frameId = "p-2",
                    sequence = 2L,
                    ptsUs = 41_000L,
                    encodeDoneMonoMs = 62L,
                    isKeyframe = false,
                    width = 1280,
                    height = 720,
                    nalBytes = pFrameAnnexB,
                    receivedAtMs = androidClockMs.get(),
                    captureStartMonoMs = 42L,
                    frameAgeMs = null
                )
            )
            assertEquals(2, adapter.queuedFrames.size)

            // Stale P-frame (PC frameAgeMs = 1900ms > 1500ms) -> drops stale frame, enforces strict GOP recovery
            keyframeRequests.clear()
            decoder.submitFrame(
                H264VideoFrame(
                    streamId = "s-pc-age",
                    streamMode = "desktop",
                    frameId = "p-3-stale",
                    sequence = 3L,
                    ptsUs = 82_000L,
                    encodeDoneMonoMs = 2_000L,
                    isKeyframe = false,
                    width = 1280,
                    height = 720,
                    nalBytes = pFrameAnnexB,
                    receivedAtMs = androidClockMs.get(),
                    captureStartMonoMs = 100L,
                    frameAgeMs = 1_900L
                )
            )
            assertEquals(1L, decoder.state.value.staleFramesDropped)
            assertTrue(decoder.state.value.awaitingKeyframe)
            assertTrue(keyframeRequests.isNotEmpty())
            assertEquals(2, adapter.queuedFrames.size)

            // Subsequent P-frame MUST wait until next IDR arrives
            decoder.submitFrame(
                H264VideoFrame(
                    streamId = "s-pc-age",
                    streamMode = "desktop",
                    frameId = "p-4-wait",
                    sequence = 4L,
                    ptsUs = 123_000L,
                    encodeDoneMonoMs = 2_041L,
                    isKeyframe = false,
                    width = 1280,
                    height = 720,
                    nalBytes = pFrameAnnexB,
                    receivedAtMs = androidClockMs.get(),
                    captureStartMonoMs = 2_020L,
                    frameAgeMs = 21L
                )
            )
            assertEquals(2, adapter.queuedFrames.size)

            // Fresh IDR resumes GOP cleanly
            decoder.submitFrame(
                H264VideoFrame(
                    streamId = "s-pc-age",
                    streamMode = "desktop",
                    frameId = "idr-5",
                    sequence = 5L,
                    ptsUs = 166_000L,
                    encodeDoneMonoMs = 2_083L,
                    isKeyframe = true,
                    width = 1280,
                    height = 720,
                    nalBytes = idrAnnexB,
                    receivedAtMs = androidClockMs.get(),
                    captureStartMonoMs = 2_060L,
                    frameAgeMs = 23L
                )
            )
            assertFalse(decoder.state.value.awaitingKeyframe)
            assertEquals(3, adapter.queuedFrames.size)
        } finally {
            decoder.release()
            surf.release()
            st.release()
        }
    }

    // -------------------------------------------------------------------------
    // Phase 4: Desktop viewer lifecycle dedup, detach generation & H264VideoSurface
    // -------------------------------------------------------------------------

    @Test
    fun phase4_desktopViewerHandoffAndGenerationTokenPreventDuplicateStartsAndStaleStops() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = UpgradeRepoHarness(context)
        try {
            harness.establishV2Session()
            val vm = Remote296ViewModel(harness.repo)

            // Repeated visibility notifications for same viewer ID only log & start once
            vm.onDesktopViewerVisible("portrait_desktop")
            vm.onDesktopViewerVisible("portrait_desktop")
            delay(50L)

            val startsInitial = harness.decryptC2pActions()
                .count { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_START }
            assertEquals("Expected single video.stream_start on duplicate attach", 1, startsInitial)

            // Orientation handoff: landscape attaches before portrait detaches
            vm.onDesktopViewerVisible("landscape_desktop")
            vm.onDesktopViewerHidden("portrait_desktop")
            delay(350L)
            val stopsAfterHandoff = harness.decryptC2pActions()
                .count { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_STOP }
            assertEquals("Orientation handoff must NOT stop active stream", 0, stopsAfterHandoff)

            // Delayed detach race: detach last viewer, then immediately re-attach before 220ms grace expires
            vm.onDesktopViewerHidden("landscape_desktop")
            delay(40L)
            vm.onDesktopViewerVisible("landscape_desktop")
            delay(320L)

            val stopsAfterRace = harness.decryptC2pActions()
                .count { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_STOP }
            assertEquals("Stale detach generation token must NOT kill re-attached stream", 0, stopsAfterRace)

            // Final genuine exit stops stream after grace period
            vm.onDesktopViewerHidden("landscape_desktop")
            delay(320L)
            val finalStops = harness.decryptC2pActions()
                .count { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_STOP }
            assertEquals("Final detach must send exactly one video.stream_stop", 1, finalStops)
        } finally {
            harness.cleanup()
        }
    }

    @Test
    fun phase4_h264VideoSurfaceDispatchesDestroyOnceAndReportsNoDuplicateWhenDisposedWithoutSurface() {
        val destroyCount = AtomicInteger(0)
        var showSurface = androidx.compose.runtime.mutableStateOf(true)

        composeRule.setContent {
            Remote296Theme {
                if (showSurface.value) {
                    H264VideoSurface(
                        videoWidth = 1280,
                        videoHeight = 720,
                        zoom = 1f,
                        panX = 0f,
                        panY = 0f,
                        onSurfaceAvailable = {},
                        onSurfaceDestroyed = { destroyCount.incrementAndGet() }
                    )
                }
            }
        }
        composeRule.waitForIdle()
        Shadows.shadowOf(Looper.getMainLooper()).idle()

        // Disposing before any SurfaceTexture became available must NOT dispatch spurious destroy
        showSurface.value = false
        composeRule.waitForIdle()
        assertEquals(0, destroyCount.get())
    }

    // -------------------------------------------------------------------------
    // Phase 5: Terminal stale session filtering & reconnect cleanup
    // -------------------------------------------------------------------------

    @Test
    fun phase5_terminalRejectsClosedAndMismatchedSessionsAndPreservesClearScreen() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = UpgradeRepoHarness(context)
        try {
            harness.establishV2Session()

            // Start session term-1
            val startRes = harness.repo.startInteractiveTerminal(shell = "powershell")
            assertTrue(startRes.isSuccess)
            val reqId = startRes.getOrThrow()

            // Simulated PC terminal.session_start response
            val startRespInner = JSONObject()
                .put("protocol", ProtocolConfig.PROTOCOL_NAME)
                .put("version", ProtocolConfig.PROTOCOL_VERSION)
                .put("session_id", "sess-upg")
                .put("request_id", reqId)
                .put("action", ProtocolConfig.InnerAction.TERMINAL_SESSION_START)
                .put("ok", true)
                .put(
                    "data",
                    JSONObject()
                        .put("terminal_id", "term-1")
                        .put("shell", "powershell.exe")
                        .put("cwd", "C:\\Users\\Darshan H V")
                        .put("status", "RUNNING")
                        .put("pid", 1234)
                )
            harness.sendFromPc(startRespInner.toString())
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.sessionId == "term-1" && it.isRunning }
            }

            // Valid output for term-1 is accepted and cls/VT clear-screen clears previous output cleanly
            harness.sendFromPcEvent(
                "terminal.output",
                """{"terminal_id":"term-1","chunk":"line-before-clear\n\u001B[2Jfresh-prompt>"}"""
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.output.contains("fresh-prompt>") }
            }
            assertFalse(harness.repo.interactiveTerminalState.value.output.contains("line-before-clear"))

            // Mismatched terminal ID event MUST be ignored
            harness.sendFromPcEvent(
                "terminal.output",
                """{"terminal_id":"term-other-stale","chunk":"STALE_INJECTION"}"""
            )
            delay(50L)
            assertFalse(harness.repo.interactiveTerminalState.value.output.contains("STALE_INJECTION"))

            // Close term-1 locally, then deliver late TERMINAL_OUTPUT for closed term-1 -> MUST stay ignored
            val closedId = "term-1"
            harness.sendFromPcEvent(
                "terminal.state_changed",
                """{"terminal_id":"$closedId","status":"CLOSED","exit_code":0,"is_running":false}"""
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.status == "CLOSED" }
            }
            val beforeLate = harness.repo.interactiveTerminalState.value.output
            harness.sendFromPcEvent(
                "terminal.output",
                """{"terminal_id":"$closedId","chunk":"LATE_AFTER_CLOSE"}"""
            )
            harness.sendFromPcEvent(
                "terminal.state_changed",
                """{"terminal_id":"$closedId","status":"RUNNING","is_running":true}"""
            )
            delay(60L)
            assertEquals(beforeLate, harness.repo.interactiveTerminalState.value.output)
            assertEquals("CLOSED", harness.repo.interactiveTerminalState.value.status)
        } finally {
            harness.cleanup()
        }
    }

    // -------------------------------------------------------------------------
    // Phase 6: Real TLS handshakes (valid, expired, untrusted CA, wrong host),
    // HTTP redirect block, release ws:// block, and AuthDiagnosticsLogger redaction
    // -------------------------------------------------------------------------

    @Test
    fun phase6_urlValidatorRejectsReleaseCleartextQueryFragmentsAndCredentials() {
        // Release build strictly rejects ws:// even with local opt-in enabled
        val releaseWs = UrlValidator.validateRelayUrl(
            rawUrl = "ws://127.0.0.1:8080/ws",
            allowLocalInsecureWs = true,
            allowCleartextBuild = false
        )
        assertTrue(releaseWs is UrlValidationResult.Invalid)

        // Query parameters, fragments, and userInfo must be rejected on both wss:// and ws://
        val queryUrl = UrlValidator.validateRelayUrl(
            rawUrl = "wss://arc-link-kwkq.onrender.com/ws?token=leak123",
            allowLocalInsecureWs = false,
            allowCleartextBuild = false
        )
        assertTrue(queryUrl is UrlValidationResult.Invalid)

        val fragmentUrl = UrlValidator.validateRelayUrl(
            rawUrl = "wss://arc-link-kwkq.onrender.com/ws#secret",
            allowLocalInsecureWs = false,
            allowCleartextBuild = false
        )
        assertTrue(fragmentUrl is UrlValidationResult.Invalid)

        val userInfoUrl = UrlValidator.validateRelayUrl(
            rawUrl = "wss://user:pass@arc-link-kwkq.onrender.com/ws",
            allowLocalInsecureWs = false,
            allowCleartextBuild = false
        )
        assertTrue(userInfoUrl is UrlValidationResult.Invalid)

        // Authoritative production Render URL passes release validation cleanly
        val prodValid = UrlValidator.validateRelayUrl(
            rawUrl = ProtocolConfig.DEFAULT_RELAY_URL,
            allowLocalInsecureWs = false,
            allowCleartextBuild = false
        )
        assertTrue(prodValid is UrlValidationResult.Valid)
        assertFalse((prodValid as UrlValidationResult.Valid).isLocalCleartext)

        // Log sanitizer strips queries, credentials, and fragments
        assertEquals(
            "wss://arc-link-kwkq.onrender.com/ws",
            UrlValidator.sanitizeUrlForLog("wss://u:p@arc-link-kwkq.onrender.com/ws?token=abc#frag")
        )
    }

    @Test
    fun phase6_authDiagnosticsLoggerRedactsExpandedKeysAndUrlsInThrowables() {
        val formatted = AuthDiagnosticsLogger.formatMessage(
            event = "diag_test",
            fields = mapOf(
                "ed25519_sig" to "abc",
                "hmac_tag" to "def",
                "nonce" to "ghi",
                "stdout" to "sensitive output",
                "payload" to "secret json",
                "command" to "whoami",
                "safe_field" to "ok"
            )
        )
        assertFalse(formatted.contains("abc"))
        assertFalse(formatted.contains("def"))
        assertFalse(formatted.contains("ghi"))
        assertFalse(formatted.contains("sensitive output"))
        assertFalse(formatted.contains("secret json"))
        assertFalse(formatted.contains("whoami"))
        assertTrue(formatted.contains("safe_field=ok"))

        val reasonWithUrl = AuthDiagnosticsLogger.safeThrowableReason(
            RuntimeException("Failed connecting to wss://arc-link-kwkq.onrender.com/ws?token=xyz")
        )
        assertEquals("RuntimeException", reasonWithUrl)

        val benignReason = AuthDiagnosticsLogger.safeThrowableReason(
            IllegalStateException("Handshake timed out")
        )
        assertEquals("IllegalStateException: Handshake timed out", benignReason)
    }

    @Test
    fun phase6_realTlsValidCertPassesWhileExpiredUntrustedAndWrongHostFail() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val trustedCaKp = generateRsaKeyPair()
            val trustedCaCert = buildX509Cert(
                issuerDn = "CN=NexusTestCA",
                subjectDn = "CN=NexusTestCA",
                subjectPubKey = trustedCaKp.public,
                signerPrivKey = trustedCaKp.private,
                notBefore = Date(System.currentTimeMillis() - 86_400_000L),
                notAfter = Date(System.currentTimeMillis() + 30L * 86_400_000L),
                isCa = true,
                sanIp = null,
                sanDns = null
            )

            val untrustedCaKp = generateRsaKeyPair()
            val untrustedCaCert = buildX509Cert(
                issuerDn = "CN=EvilCA",
                subjectDn = "CN=EvilCA",
                subjectPubKey = untrustedCaKp.public,
                signerPrivKey = untrustedCaKp.private,
                notBefore = Date(System.currentTimeMillis() - 86_400_000L),
                notAfter = Date(System.currentTimeMillis() + 30L * 86_400_000L),
                isCa = true,
                sanIp = null,
                sanDns = null
            )

            val validLeafKp = generateRsaKeyPair()
            val validLeafCert = buildX509Cert(
                issuerDn = "CN=NexusTestCA",
                subjectDn = "CN=127.0.0.1",
                subjectPubKey = validLeafKp.public,
                signerPrivKey = trustedCaKp.private,
                notBefore = Date(System.currentTimeMillis() - 86_400_000L),
                notAfter = Date(System.currentTimeMillis() + 30L * 86_400_000L),
                isCa = false,
                sanIp = "127.0.0.1",
                sanDns = null
            )

            val expiredLeafKp = generateRsaKeyPair()
            val expiredLeafCert = buildX509Cert(
                issuerDn = "CN=NexusTestCA",
                subjectDn = "CN=127.0.0.1",
                subjectPubKey = expiredLeafKp.public,
                signerPrivKey = trustedCaKp.private,
                notBefore = Date(System.currentTimeMillis() - 30L * 86_400_000L),
                notAfter = Date(System.currentTimeMillis() - 86_400_000L),
                isCa = false,
                sanIp = "127.0.0.1",
                sanDns = null
            )

            val wrongHostLeafKp = generateRsaKeyPair()
            val wrongHostLeafCert = buildX509Cert(
                issuerDn = "CN=NexusTestCA",
                subjectDn = "CN=wrong.example.invalid",
                subjectPubKey = wrongHostLeafKp.public,
                signerPrivKey = trustedCaKp.private,
                notBefore = Date(System.currentTimeMillis() - 86_400_000L),
                notAfter = Date(System.currentTimeMillis() + 30L * 86_400_000L),
                isCa = false,
                sanIp = null,
                sanDns = "wrong.example.invalid"
            )

            val clientSslPair = buildClientSslPair(trustedCaCert)
            val client = RelayWebSocketClient(
                context = context,
                scope = scope,
                allowCleartextBuild = false,
                tlsSocketFactoryOverride = clientSslPair
            )

            // 1. Valid CA-signed cert matching SAN 127.0.0.1 succeeds real TLS + WS + auth_challenge
            withTlsWebSocketServer(
                serverSslContext = buildServerSslContext(validLeafKp.private, arrayOf(validLeafCert, trustedCaCert))
            ) { port, serverErr ->
                val res = client.testConnection("wss://127.0.0.1:$port/ws")
                assertTrue(
                    "Valid TLS WebSocket must pass: ${res.summary}; serverErr=${serverErr.get()?.stackTraceToString()}",
                    res.success
                )
                assertEquals("tls-valid-nonce-0001", res.challengeReceived?.nonce)
            }

            // 2. Expired certificate MUST fail TLS verification
            withTlsWebSocketServer(
                serverSslContext = buildServerSslContext(expiredLeafKp.private, arrayOf(expiredLeafCert, trustedCaCert))
            ) { port, _ ->
                val res = client.testConnection("wss://127.0.0.1:$port/ws")
                assertFalse("Expired certificate must fail TLS handshake", res.success)
            }

            // 3. Untrusted CA certificate MUST fail trust verification
            val untrustedLeafKp = generateRsaKeyPair()
            val untrustedLeafCert = buildX509Cert(
                issuerDn = "CN=EvilCA",
                subjectDn = "CN=127.0.0.1",
                subjectPubKey = untrustedLeafKp.public,
                signerPrivKey = untrustedCaKp.private,
                notBefore = Date(System.currentTimeMillis() - 86_400_000L),
                notAfter = Date(System.currentTimeMillis() + 30L * 86_400_000L),
                isCa = false,
                sanIp = "127.0.0.1",
                sanDns = null
            )
            withTlsWebSocketServer(
                serverSslContext = buildServerSslContext(untrustedLeafKp.private, arrayOf(untrustedLeafCert, untrustedCaCert))
            ) { port, _ ->
                val res = client.testConnection("wss://127.0.0.1:$port/ws")
                assertFalse("Untrusted CA cert must fail TLS handshake", res.success)
            }

            // 4. Hostname mismatch MUST fail OkHttp hostname verification
            withTlsWebSocketServer(
                serverSslContext = buildServerSslContext(wrongHostLeafKp.private, arrayOf(wrongHostLeafCert, trustedCaCert))
            ) { port, _ ->
                val res = client.testConnection("wss://127.0.0.1:$port/ws")
                assertFalse("Hostname mismatch must fail TLS verification", res.success)
            }

            client.shutdown()
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun phase6_httpRedirectIsStrictlyBlockedAndNeverFollowed() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val targetHit = AtomicBoolean(false)
        val targetServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val redirectServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val targetThread = thread(isDaemon = true) {
            runCatching {
                targetServer.accept().use {
                    targetHit.set(true)
                }
            }
        }
        val redirectThread = thread(isDaemon = true) {
            runCatching {
                redirectServer.accept().use { sock ->
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                    }
                    val resp = "HTTP/1.1 302 Found\r\n" +
                        "Location: http://127.0.0.1:${targetServer.localPort}/ws\r\n" +
                        "Content-Length: 0\r\n" +
                        "Connection: close\r\n\r\n"
                    sock.getOutputStream().write(resp.toByteArray(StandardCharsets.US_ASCII))
                    sock.getOutputStream().flush()
                }
            }
        }

        try {
            val client = RelayWebSocketClient(
                context = context,
                scope = scope,
                allowCleartextBuild = true
            )
            val res = client.testConnection("ws://127.0.0.1:${redirectServer.localPort}/ws")
            assertFalse("HTTP 302 redirect must be rejected", res.success)
            assertTrue("Expected redirect block summary, got: ${res.summary}", res.summary.contains("302"))
            assertFalse("Client must NEVER follow redirect target", targetHit.get())
            client.shutdown()
        } finally {
            runCatching { redirectServer.close() }
            runCatching { targetServer.close() }
            redirectThread.join(500)
            targetThread.join(500)
            scope.cancel()
        }
    }

    // -------------------------------------------------------------------------
    // Pure bcprov X.509 & RFC 6455 test server helpers (offline deterministic)
    // -------------------------------------------------------------------------

    private fun generateRsaKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    private fun buildX509Cert(
        issuerDn: String,
        subjectDn: String,
        subjectPubKey: java.security.PublicKey,
        signerPrivKey: PrivateKey,
        notBefore: Date,
        notAfter: Date,
        isCa: Boolean,
        sanIp: String?,
        sanDns: String?
    ): X509Certificate {
        val sigAlgId = AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE)
        val extGen = ExtensionsGenerator()
        extGen.addExtension(Extension.basicConstraints, true, BasicConstraints(isCa))
        extGen.addExtension(
            Extension.keyUsage,
            true,
            KeyUsage(if (isCa) (KeyUsage.keyCertSign or KeyUsage.cRLSign) else (KeyUsage.digitalSignature or KeyUsage.keyEncipherment))
        )
        if (!isCa) {
            extGen.addExtension(
                Extension.extendedKeyUsage,
                false,
                ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth)
            )
        }
        if (sanIp != null || sanDns != null) {
            val names = buildList {
                if (sanIp != null) {
                    add(GeneralName(GeneralName.iPAddress, DEROctetString(InetAddress.getByName(sanIp).address)))
                }
                if (sanDns != null) {
                    add(GeneralName(GeneralName.dNSName, sanDns))
                }
            }.toTypedArray()
            extGen.addExtension(Extension.subjectAlternativeName, false, GeneralNames(names))
        }
        val tbsGen = V3TBSCertificateGenerator()
        tbsGen.setSerialNumber(ASN1Integer(BigInteger.valueOf(System.nanoTime().and(0x7FFFFFFFL).coerceAtLeast(1L))))
        tbsGen.setIssuer(X500Name(issuerDn))
        tbsGen.setSubject(X500Name(subjectDn))
        tbsGen.setStartDate(Time(notBefore))
        tbsGen.setEndDate(Time(notAfter))
        tbsGen.setSignature(sigAlgId)
        tbsGen.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(subjectPubKey.encoded))
        tbsGen.setExtensions(extGen.generate())
        val tbsCert = tbsGen.generateTBSCertificate()

        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(signerPrivKey)
        sig.update(tbsCert.encoded)
        val signatureBytes = sig.sign()

        val fullCertVec = ASN1EncodableVector()
        fullCertVec.add(tbsCert)
        fullCertVec.add(sigAlgId)
        fullCertVec.add(DERBitString(signatureBytes))
        val certDer = DERSequence(fullCertVec).encoded
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
    }

    private fun buildServerSslContext(
        leafKey: PrivateKey,
        chain: Array<X509Certificate>
    ): SSLContext {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("server", leafKey, CharArray(0), chain)
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(ks, CharArray(0))
        }
        return SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, null, null)
        }
    }

    private fun buildClientSslPair(
        trustedCa: X509Certificate
    ): Pair<javax.net.ssl.SSLSocketFactory, X509TrustManager> {
        val ts = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("test_ca", trustedCa)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(ts)
        }
        val tm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val ctx = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(tm), null)
        }
        return ctx.socketFactory to tm
    }

    private suspend fun withTlsWebSocketServer(
        serverSslContext: SSLContext,
        block: suspend (port: Int, serverError: AtomicReference<Throwable?>) -> Unit
    ) {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val clientDone = CountDownLatch(1)
        val serverError = AtomicReference<Throwable?>(null)
        val worker = thread(isDaemon = true) {
            try {
                server.accept().use { rawSock ->
                    rawSock.soTimeout = 4_000
                    val engine = serverSslContext.createSSLEngine().apply {
                        useClientMode = false
                    }
                    engine.beginHandshake()
                    val rawIn = rawSock.getInputStream()
                    val rawOut = rawSock.getOutputStream()
                    val appBufSize = engine.session.applicationBufferSize.coerceAtLeast(32 * 1024)
                    val netBufSize = engine.session.packetBufferSize.coerceAtLeast(32 * 1024)
                    var myApp = ByteBuffer.allocate(appBufSize)
                    var peerApp = ByteBuffer.allocate(appBufSize)
                    var myNet = ByteBuffer.allocate(netBufSize)
                    var peerNet = ByteBuffer.allocate(netBufSize)

                    fun flushNetOut() {
                        myNet.flip()
                        if (myNet.hasRemaining()) {
                            val outBytes = ByteArray(myNet.remaining())
                            myNet.get(outBytes)
                            rawOut.write(outBytes)
                            rawOut.flush()
                        }
                        myNet.compact()
                    }

                    fun readMorePeerNet(): Int {
                        if (peerNet.remaining() == 0) {
                            val bigger = ByteBuffer.allocate(peerNet.capacity() * 2)
                            peerNet.flip()
                            bigger.put(peerNet)
                            peerNet = bigger
                        }
                        val tmp = ByteArray(peerNet.remaining().coerceAtMost(8192))
                        val read = rawIn.read(tmp)
                        if (read > 0) peerNet.put(tmp, 0, read)
                        return read
                    }

                    var hs = engine.handshakeStatus
                    while (hs != javax.net.ssl.SSLEngineResult.HandshakeStatus.FINISHED &&
                        hs != javax.net.ssl.SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING
                    ) {
                        when (hs) {
                            javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                                while (true) {
                                    val task = engine.delegatedTask ?: break
                                    task.run()
                                }
                                hs = engine.handshakeStatus
                            }
                            javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                                myApp.flip()
                                val res = engine.wrap(myApp, myNet)
                                myApp.compact()
                                hs = res.handshakeStatus
                                flushNetOut()
                            }
                            javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> {
                                peerNet.flip()
                                val res = engine.unwrap(peerNet, peerApp)
                                peerNet.compact()
                                hs = res.handshakeStatus
                                if (res.status == javax.net.ssl.SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                                    val read = readMorePeerNet()
                                    if (read < 0) throw java.io.EOFException("EOF during TLS handshake")
                                }
                            }
                            else -> hs = engine.handshakeStatus
                        }
                    }

                    // Read decrypted HTTP/1.1 WebSocket upgrade request until \r\n\r\n
                    val reqSb = StringBuilder()
                    while (!reqSb.contains("\r\n\r\n")) {
                        peerApp.flip()
                        if (peerApp.hasRemaining()) {
                            val bytes = ByteArray(peerApp.remaining())
                            peerApp.get(bytes)
                            reqSb.append(String(bytes, StandardCharsets.US_ASCII))
                            peerApp.compact()
                            if (reqSb.contains("\r\n\r\n")) break
                        } else {
                            peerApp.compact()
                        }
                        peerNet.flip()
                        val res = engine.unwrap(peerNet, peerApp)
                        peerNet.compact()
                        if (res.status == javax.net.ssl.SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                            val read = readMorePeerNet()
                            if (read < 0) break
                        } else if (res.status == javax.net.ssl.SSLEngineResult.Status.CLOSED) {
                            break
                        }
                    }

                    val wsKey = reqSb.toString()
                        .lineSequence()
                        .firstOrNull { it.startsWith("Sec-WebSocket-Key:", ignoreCase = true) }
                        ?.substringAfter(":")
                        ?.trim()
                    if (wsKey.isNullOrBlank()) {
                        throw IllegalStateException("Missing Sec-WebSocket-Key; req='$reqSb', hs=${engine.handshakeStatus}")
                    }
                    val acceptDigest = MessageDigest.getInstance("SHA-1").digest(
                        (wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(StandardCharsets.US_ASCII)
                    )
                    val acceptB64 = Base64.toBase64String(acceptDigest)
                    val handshakeResp = "HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        "Sec-WebSocket-Accept: $acceptB64\r\n\r\n"
                    val challengeJson = """{"type":"auth_challenge","nonce":"tls-valid-nonce-0001","connection_id":"tls-c1","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
                    val outPayload = handshakeResp.toByteArray(StandardCharsets.US_ASCII) +
                        encodeWsTextFrame(challengeJson)
                    myApp = ByteBuffer.wrap(outPayload)
                    while (myApp.hasRemaining()) {
                        val wrapRes = engine.wrap(myApp, myNet)
                        flushNetOut()
                        if (wrapRes.status == javax.net.ssl.SSLEngineResult.Status.CLOSED) {
                            throw IllegalStateException("SSLEngine closed while wrapping response")
                        }
                    }
                    clientDone.await(4, TimeUnit.SECONDS)
                }
            } catch (t: Throwable) {
                serverError.set(t)
            }
        }
        try {
            block(server.localPort, serverError)
        } finally {
            clientDone.countDown()
            runCatching { server.close() }
            worker.join(800)
        }
    }

    private fun encodeWsTextFrame(text: String): ByteArray {
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        val header = if (payload.size <= 125) {
            byteArrayOf(0x81.toByte(), payload.size.toByte())
        } else {
            byteArrayOf(
                0x81.toByte(),
                126.toByte(),
                ((payload.size shr 8) and 0xFF).toByte(),
                (payload.size and 0xFF).toByte()
            )
        }
        return header + payload
    }
}
