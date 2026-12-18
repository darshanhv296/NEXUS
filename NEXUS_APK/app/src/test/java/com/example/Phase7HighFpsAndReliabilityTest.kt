package com.example

import android.content.Context
import android.graphics.Bitmap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.AssembledScreenFrame
import com.example.control.RemoteInputController
import com.example.control.ScreenFrameAssembler
import com.example.control.ScreenFramePipeline
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.data.AuthStatus
import com.example.data.Remote296Repository
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.data.prefs.StreamResolutionPreset
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.AgentProtocolRouter
import com.example.protocol.ProtocolConfig
import com.example.protocol.RemoteFileEntry
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SettingsSection
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296UiState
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
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Phase7HighFpsAndReliabilityTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class TestSessionHarness(
        context: Context,
        listRequestTimeoutMs: Long = ProtocolConfig.LIST_REQUEST_TIMEOUT_MS,
        val downloadDir: File? = null
    ) {
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val sentFrames = CopyOnWriteArrayList<String>()
        val simulatedQueueBytes = AtomicLong(0L)
        val socketAcceptsSends = AtomicBoolean(true)

        private var activeListener: okhttp3.WebSocketListener? = null
        private var fakeWs: okhttp3.WebSocket? = null

        val relayClient = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                activeListener = listener
                object : okhttp3.WebSocket {
                    override fun request() = req
                    override fun queueSize() = simulatedQueueBytes.get()
                    override fun send(text: String): Boolean {
                        if (!socketAcceptsSends.get()) return false
                        sentFrames.add(text)
                        return true
                    }
                    override fun send(bytes: okio.ByteString) = true
                    override fun close(code: Int, reason: String?) = true
                    override fun cancel() {}
                }.also { fakeWs = it }
            }
        )
        val prefsHandle = createIsolatedTestPreferences("phase7_fps")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x19 }
        val pcEdPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEdSeed))

        val repo = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relayClient,
            vault = vault,
            identityManager = identityMgr,
            scope = scope,
            downloadDir = downloadDir,
            listRequestTimeoutMs = listRequestTimeoutMs
        )

        lateinit var pcKeys: DirectionalSessionKeys
        lateinit var pcChannel: com.example.crypto.SessionCryptoChannel

        suspend fun establishV2Session() {
            prefs.clearAuthCooldown()
            prefs.pinPcPublicKey("pc-win-7", pcEdPubB64)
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
            listener.onMessage(
                ws,
                """{"type":"auth_challenge","nonce":"nonce-p7-valid-296","connection_id":"c-7","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
                """{"type":"device_list","devices":[{"device_id":"pc-win-7","device_name":"Studio-7","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
            )
            withTimeout(3_000L) {
                repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-win-7" && it.isOnline } }
            }

            assertTrue(repo.connectToComputer("pc-win-7", "StrongPass7!".toCharArray()).isSuccess)
            listener.onMessage(ws, """{"type":"connect_accepted","pc_id":"pc-win-7","pc_name":"Studio-7","pc_public_key":"$pcEdPubB64"}""")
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
                        "sess-p7", "pc-win-7", repo.identity.value.deviceId, pcKex.publicKeyBase64, "srv-p7", cliNonce
                    )
                )
            )
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-win-7","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"sess-p7","pc_device_id":"pc-win-7","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"srv-p7","pc_signature_b64":"$pcSig"},"error":null}}"""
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
                sessionId = "sess-p7",
                pcDeviceId = "pc-win-7",
                apkId = repo.identity.value.deviceId,
                pcX25519PubB64 = pcKex.publicKeyBase64,
                clientX25519PubB64 = clientX25519PubB64,
                serverNonce = "srv-p7",
                clientNonce = cliNonce
            )
            pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, "sess-p7")

            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-win-7","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"sess-p7","session_token":"t7","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED }
                // Wait for the 3 post-handshake discovery requests (DESKTOP_DISPLAY_INFO, PROJECT_LIST, COMMAND_LIST_TYPES)
                while (true) {
                    val actions = sentFrames.mapNotNull { runCatching { decryptC2pAction(it).optString("action") }.getOrNull() }
                    if (ProtocolConfig.InnerAction.COMMAND_LIST_TYPES in actions &&
                        ProtocolConfig.InnerAction.DESKTOP_DISPLAY_INFO in actions &&
                        ProtocolConfig.InnerAction.PROJECT_LIST in actions
                    ) {
                        break
                    }
                    delay(10L)
                }
            }
        }

        fun sendFromPc(innerJson: String) {
            val env = pcChannel.encrypt(innerJson.toByteArray(StandardCharsets.UTF_8))
            val incoming = JSONObject().apply {
                put("type", "encrypted_message")
                put("sender_id", "pc-win-7")
                put("payload", env.toJson())
            }.toString()
            activeListener!!.onMessage(fakeWs!!, incoming)
        }

        fun decryptC2pAction(wireFrameJson: String): JSONObject {
            val env = EncryptedEnvelopeData.fromJson(JSONObject(wireFrameJson).getJSONObject("payload"))!!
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

        fun decryptC2pEnvelope(wireFrameJson: String): EncryptedEnvelopeData =
            EncryptedEnvelopeData.fromJson(JSONObject(wireFrameJson).getJSONObject("payload"))!!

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
    fun `test1 - 60Hz input coalescing delivers monotonic cadence and preserves motion`() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dispatched = CopyOnWriteArrayList<Pair<String, Map<String, Any?>>>()
        val controller = RemoteInputController(scope) { action, params ->
            dispatched.add(action to params)
            true
        }
        controller.setUpdateRateHz(60)
        assertEquals(60, controller.getMetricsSnapshot().configuredHz)
        controller.startMoveCoalescer()

        var totalDx = 0f
        var totalDy = 0f
        // Stream ~200 Hz gestures over ~600 ms; coalescer should flush steadily near 60 Hz
        repeat(120) {
            val dx = 1.25f
            val dy = 0.75f
            totalDx += dx
            totalDy += dy
            controller.enqueueRelativeMove(dx, dy)
            delay(5L)
        }
        delay(50L)
        controller.flushPendingMove()

        val relMoves = dispatched.filter { it.first == ProtocolConfig.InnerAction.MOUSE_MOVE_RELATIVE }
        val metrics = controller.getMetricsSnapshot()
        println("[PHASE7-INPUT-METRICS] configuredHz=${metrics.configuredHz}, measuredFlushHz=${metrics.measuredFlushHz}, enqueued=${metrics.enqueuedMoves}, flushed=${metrics.flushedMoves}, dispatches=${relMoves.size}")
        assertTrue("Expected coalesced moves under 60 Hz, got ${relMoves.size}", relMoves.size in 20..50)
        val sumSentDx = relMoves.sumOf { (it.second["dx"] as Number).toInt() }
        val sumSentDy = relMoves.sumOf { (it.second["dy"] as Number).toInt() }
        assertEquals(totalDx.toInt(), sumSentDx)
        assertEquals(totalDy.toInt(), sumSentDy)
        assertTrue("Measured flush Hz=${metrics.measuredFlushHz}", metrics.flushedMoves >= 20 && metrics.measuredFlushHz > 0.0)

        controller.stopMoveCoalescer()
        scope.cancel()
    }

    @Test
    fun `test2 - backpressure defers moves before consuming seq, critical events bypass, and send failure invalidates session`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = TestSessionHarness(context)
        try {
            harness.establishV2Session()
            harness.sentFrames.clear()
            val seqBefore = harness.repo.securityState.value.txSequence

            // Saturate above non-critical watermark (256 KB) but well below critical (4 MB)
            harness.simulatedQueueBytes.set(ProtocolConfig.NON_CRITICAL_QUEUE_HIGH_WATER_BYTES + 8_192L)
            harness.repo.inputController.enqueueRelativeMove(15f, 10f)
            harness.repo.inputController.flushPendingMove()

            // Move must be deferred BEFORE encryption so sendSeq does NOT increment
            assertEquals(seqBefore, harness.repo.securityState.value.txSequence)
            assertEquals(0, harness.sentFrames.size)
            assertTrue(harness.repo.getOutboundReliabilityMetrics().preEncryptBackpressureDeferred >= 1L)

            // Critical mouse.click still encrypts and transmits cleanly at contiguous seqBefore + 1
            harness.repo.inputController.sendClick("left", doubleClick = false)
            assertEquals(1, harness.sentFrames.size)
            val clickEnv = harness.decryptC2pEnvelope(harness.sentFrames.last())
            assertEquals(seqBefore + 1L, clickEnv.seq)
            assertEquals(ProtocolConfig.InnerAction.MOUSE_CLICK, harness.decryptC2pAction(harness.sentFrames.last()).getString("action"))

            // Post-encrypt WebSocket send failure must invalidate session fail-closed (no seq gap / no nonce reuse)
            harness.simulatedQueueBytes.set(0L)
            harness.socketAcceptsSends.set(false)
            val failRes = harness.repo.sendEncryptedAction(ProtocolConfig.InnerAction.POWER_REQUEST, mapOf("action" to "lock"))
            assertTrue(failRes.isFailure)
            assertEquals(SessionCryptoStatus.EXPIRED, harness.repo.securityState.value.sessionStatus)
            assertTrue(harness.repo.getOutboundReliabilityMetrics().criticalSendFailures >= 1L)
            // Further sends remain blocked rather than risking sequence gap
            assertTrue(harness.repo.sendEncryptedAction(ProtocolConfig.InnerAction.APP_LIST_WINDOWS).isFailure)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `test3 - pre-event move flush orders movement strictly before clicks, scrolls, and keystrokes`() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val events = mutableListOf<Pair<String, Map<String, Any?>>>()
        val controller = RemoteInputController(scope) { action, params ->
            events.add(action to params)
            true
        }
        controller.enqueueRelativeMove(18f, -12f)
        controller.sendClick("left", doubleClick = false)
        controller.enqueueRelativeMove(6f, 4f)
        controller.sendKeyPress("Enter")
        controller.enqueueRelativeMove(-5f, 9f)
        controller.sendTouchpadScroll(0f, -48f, naturalScroll = true)
        controller.setModifierState("ctrl", true)
        controller.sendKeyPress("c")
        controller.setModifierState("ctrl", false)

        assertEquals(
            listOf(
                ProtocolConfig.InnerAction.MOUSE_MOVE_RELATIVE,
                ProtocolConfig.InnerAction.MOUSE_CLICK,
                ProtocolConfig.InnerAction.MOUSE_MOVE_RELATIVE,
                ProtocolConfig.InnerAction.KEYBOARD_PRESS,
                ProtocolConfig.InnerAction.MOUSE_MOVE_RELATIVE,
                ProtocolConfig.InnerAction.MOUSE_SCROLL,
                ProtocolConfig.InnerAction.KEYBOARD_PRESS,
                ProtocolConfig.InnerAction.KEYBOARD_SHORTCUT,
                ProtocolConfig.InnerAction.KEYBOARD_RELEASE
            ),
            events.map { it.first }
        )
        assertEquals(false, events[3].second["hold"])
        assertEquals(true, events[6].second["hold"])
        assertEquals(listOf("ctrl", "c"), events[7].second["keys"])
        assertEquals("ctrl", events[8].second["key"])
        scope.cancel()
    }

    @Test
    fun `test4 - high-FPS chunked assembly and off-Main ScreenFramePipeline decode and adaptive FPS settings`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = TestSessionHarness(context)
        try {
            harness.prefs.setStreamTargetFps(60)
            harness.prefs.setStreamResolution(StreamResolutionPreset.FHD_1080P)
            harness.establishV2Session()
            delay(50L)
            harness.sentFrames.clear()

            harness.repo.startScreenStreaming()
            val streamCmd = withTimeout(2_000L) {
                while (true) {
                    val match = harness.sentFrames.asSequence()
                        .mapNotNull { runCatching { harness.decryptC2pAction(it) }.getOrNull() }
                        .lastOrNull { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_START }
                    if (match != null) return@withTimeout match
                    delay(10L)
                }
                error("Unreachable")
            }
            val payload = streamCmd.getJSONObject("payload")
            assertEquals("desktop", payload.getString("stream_mode"))
            assertEquals(30, payload.getInt("fps"))
            assertEquals(1920, payload.getInt("width"))
            assertEquals(1080, payload.getInt("height"))
            assertTrue(payload.getInt("bitrate_kbps") in 250..8000)
            harness.repo.stopScreenStreaming()

            // Verify off-Main ScreenFramePipeline drops superseded frames cleanly and skips duplicate SHA-256 frames
            val assembler = ScreenFrameAssembler()
            val pipelineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            val pipeline = ScreenFramePipeline(
                scope = pipelineScope,
                decodeBitmap = { bytes ->
                    if (bytes.firstOrNull() == 0x7F.toByte()) {
                        Thread.sleep(25L)
                    }
                    Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888).asImageBitmap()
                }
            )
            // Submit burst while first frame takes 25 ms to decode -> intermediate frames are superseded pre-decode
            val f0Bytes = ByteArray(1024) { 0x7F }
            val r0 = assembler.ingestSingleFrame("f-0", Base64.toBase64String(f0Bytes), 1920, 1080, "0", false, 1L, "JPEG")
            assertTrue(r0 is com.example.control.FrameAssemblyResult.Completed)
            pipeline.submitAssembledFrame((r0 as com.example.control.FrameAssemblyResult.Completed).frame)
            delay(5L)

            for (i in 1..10) {
                val fb = ByteArray(1024) { (i + 10).toByte() }
                val res = assembler.ingestSingleFrame("f-$i", Base64.toBase64String(fb), 1920, 1080, "0", false, i + 1L, "JPEG")
                pipeline.submitAssembledFrame((res as com.example.control.FrameAssemblyResult.Completed).frame)
            }
            withTimeout(2_000L) {
                while (pipeline.renderedFrame.value?.frameId != "f-10") delay(10L)
            }
            // Also verify 2-chunk SHA-256 verified frame assembly feeds cleanly into ScreenFramePipeline
            val chunkedPayload = ByteArray(2048) { ((it + 3) % 240).toByte() }
            val chunk0 = chunkedPayload.copyOfRange(0, 1024)
            val chunk1 = chunkedPayload.copyOfRange(1024, 2048)
            val fullChunkSha = AuthCryptoEngine.sha256(chunkedPayload).joinToString("") { "%02x".format(it) }
            val c0Sha = AuthCryptoEngine.sha256(chunk0).joinToString("") { "%02x".format(it) }
            val c1Sha = AuthCryptoEngine.sha256(chunk1).joinToString("") { "%02x".format(it) }
            assertEquals(
                com.example.control.FrameAssemblyResult.PendingMoreChunks,
                assembler.ingestChunk("f-chunked", 0, 2, chunkedPayload.size, Base64.toBase64String(chunk0), 1920, 1080, "0", false, 12L, c0Sha, fullChunkSha, "JPEG")
            )
            val c1Res = assembler.ingestChunk("f-chunked", 1, 2, chunkedPayload.size, Base64.toBase64String(chunk1), 1920, 1080, "0", false, 12L, c1Sha, fullChunkSha, "JPEG")
            assertTrue(c1Res is com.example.control.FrameAssemblyResult.Completed)
            pipeline.submitAssembledFrame((c1Res as com.example.control.FrameAssemblyResult.Completed).frame)
            withTimeout(2_000L) {
                while (pipeline.renderedFrame.value?.frameId != "f-chunked") delay(10L)
            }

            // Submit duplicate of f-chunked -> must skip redundant bitmap decode
            val dupRes = assembler.ingestSingleFrame("f-chunked-dup", Base64.toBase64String(chunkedPayload), 1920, 1080, "0", true, 13L, "JPEG")
            assertTrue((dupRes as com.example.control.FrameAssemblyResult.Completed).frame.isDuplicateOfPrevious)
            pipeline.submitAssembledFrame(dupRes.frame)
            delay(20L)

            val m = pipeline.metrics.value
            println("[PHASE7-FRAME-BURST] received=${m.receivedFrames}, rendered=${m.renderedFrames}, superseded=${m.droppedSupersededFrames}, dupSkipped=${m.skippedDuplicateFrames}, decodeFailed=${m.decodeFailedFrames}")
            assertEquals(13L, m.receivedFrames)
            assertEquals(0L, m.decodeFailedFrames)
            assertTrue("Expected superseded frames > 0, got ${m.droppedSupersededFrames}", m.droppedSupersededFrames > 0L)
            assertEquals(1L, m.skippedDuplicateFrames)
            assertTrue("Rendered frames=${m.renderedFrames}", m.renderedFrames < m.receivedFrames)

            // Steady 60 FPS stream window over ~600ms to measure rolling receivedFps & renderedFps
            pipeline.reset()
            val fastScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            val fastPipeline = ScreenFramePipeline(
                scope = fastScope,
                decodeBitmap = { Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888).asImageBitmap() }
            )
            val fastAssembler = ScreenFrameAssembler()
            repeat(36) { idx ->
                val fb = ByteArray(1024) { ((idx + 40) % 250).toByte() }
                val res = fastAssembler.ingestSingleFrame("s-$idx", Base64.toBase64String(fb), 1280, 720, "0", false, 100L + idx, "JPEG")
                fastPipeline.submitAssembledFrame((res as com.example.control.FrameAssemblyResult.Completed).frame)
                delay(16L)
            }
            delay(40L)
            val fm = fastPipeline.metrics.value
            println("[PHASE7-60FPS-WINDOW] received=${fm.receivedFrames}, rendered=${fm.renderedFrames}, receivedFps=${fm.receivedFps}, renderedFps=${fm.renderedFps}, superseded=${fm.droppedSupersededFrames}")
            assertEquals(36L, fm.receivedFrames)
            assertTrue("Expected receivedFps > 30, got ${fm.receivedFps}", fm.receivedFps > 30.0)
            assertTrue("Expected renderedFps > 30, got ${fm.renderedFps}", fm.renderedFps > 30.0)
            fastPipeline.close()
            fastScope.cancel()

            pipeline.close()
            pipelineScope.cancel()
        } finally {
            harness.close()
        }
    }

    @Test
    fun `test5 - Remote296ViewModel uiState is isolated from high-frequency sequence and frame updates`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = TestSessionHarness(context)
        try {
            val viewModel = Remote296ViewModel(harness.repo)
            val uiEmissions = CopyOnWriteArrayList<Remote296UiState>()
            val collectJob = harness.scope.launch {
                viewModel.uiState.collect { uiEmissions.add(it) }
            }
            harness.establishV2Session()
            delay(150L)
            val baselineEmissions = uiEmissions.size

            // Push 30 desktop screen frames at high rate -> must NOT churn Remote296ViewModel.uiState
            for (i in 1..30) {
                val img = ByteArray(1024) { ((i * 7) % 250).toByte() }
                val b64 = Base64.toBase64String(img)
                harness.sendFromPc(
                    """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"iso-$i","image_base64":"$b64","width":1280,"height":720,"screen_id":"0","timestamp":${1000 + i},"format":"JPEG"}}"""
                )
            }
            delay(150L)

            val extraEmissions = uiEmissions.size - baselineEmissions
            assertTrue("Expected zero or <=1 uiState emissions during 30 frames, got $extraEmissions", extraEmissions <= 1)
            assertEquals(30L, viewModel.frameMetrics.value.receivedFrames)

            collectJob.cancel()
        } finally {
            harness.close()
        }
    }

    @Test
    fun `test6 - streaming file download uses part file and atomic rename, handles 0-byte files, and cleans up on cancel`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val tempDir = File(context.cacheDir, "p7_downloads_${System.nanoTime()}").apply { mkdirs() }
        val harness = TestSessionHarness(context, downloadDir = tempDir)
        try {
            harness.establishV2Session()
            harness.sentFrames.clear()

            // A) 75 KB 3-chunk download -> .part file streamed -> SHA-256 verified -> atomic final file
            val payload = ByteArray(75_000) { ((it * 13) % 251).toByte() }
            val fullSha = AuthCryptoEngine.sha256(payload).let { bytes ->
                bytes.joinToString("") { "%02x".format(it) }
            }
            harness.repo.requestFileDownload(
                RemoteFileEntry("big_test.bin", "big_test.bin", false, payload.size.toLong(), 0L),
                projectName = "demo_proj"
            )
            val dlInitReq = withTimeout(2_000L) {
                while (true) {
                    val match = harness.sentFrames.asSequence()
                        .mapNotNull { runCatching { harness.decryptC2pAction(it) }.getOrNull() }
                        .lastOrNull { it.optString("action") == ProtocolConfig.InnerAction.FILE_TRANSFER_INIT }
                    if (match != null) return@withTimeout match.getString("request_id")
                    delay(10L)
                }
                error("Unreachable")
            }
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"$dlInitReq","ok":true,"action":"file.transfer_init","data":{"transfer_id":"dl-remote-1","file_size":${payload.size},"total_chunks":3,"sha256":"$fullSha"},"error":null}"""
            )
            // Send 3 chunks as Android requests them
            for (idx in 0 until 3) {
                val chunkReqId = withTimeout(2_000L) {
                    while (true) {
                        val match = harness.sentFrames.asSequence()
                            .mapNotNull { runCatching { harness.decryptC2pAction(it) }.getOrNull() }
                            .lastOrNull {
                                it.optString("action") == ProtocolConfig.InnerAction.FILE_TRANSFER_CHUNK &&
                                    it.optJSONObject("payload")?.optString("transfer_id") == "dl-remote-1" &&
                                    it.optJSONObject("payload")?.optInt("chunk_index", -1) == idx
                            }
                        if (match != null) return@withTimeout match.getString("request_id")
                        delay(10L)
                    }
                    error("Unreachable")
                }
                val start = idx * ProtocolConfig.MAX_FILE_CHUNK_BYTES
                val end = minOf(start + ProtocolConfig.MAX_FILE_CHUNK_BYTES, payload.size)
                val slice = payload.copyOfRange(start, end)
                val chunkSha = AuthCryptoEngine.sha256(slice).joinToString("") { "%02x".format(it) }
                if (idx == 0) {
                    // Confirm .part temp file exists while transfer is active
                    assertTrue(tempDir.listFiles()?.any { it.name.endsWith(".part") } == true)
                }
                harness.sendFromPc(
                    """{"protocol":"REMOTE296","version":"2.0","request_id":"$chunkReqId","ok":true,"action":"file.transfer_chunk","data":{"transfer_id":"dl-remote-1","chunk_index":$idx,"chunk_sha256":"$chunkSha","data_b64":"${Base64.toBase64String(slice)}","is_last":${idx == 2}},"error":null}"""
                )
            }
            val completeReqId = withTimeout(2_000L) {
                while (true) {
                    val match = harness.sentFrames.asSequence()
                        .mapNotNull { runCatching { harness.decryptC2pAction(it) }.getOrNull() }
                        .lastOrNull {
                            it.optString("action") == ProtocolConfig.InnerAction.FILE_TRANSFER_COMPLETE &&
                                it.optJSONObject("payload")?.optString("transfer_id") == "dl-remote-1"
                        }
                    if (match != null) return@withTimeout match.getString("request_id")
                    delay(10L)
                }
                error("Unreachable")
            }
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"$completeReqId","ok":true,"action":"file.transfer_complete","data":{"transfer_id":"dl-remote-1"},"error":null}"""
            )
            withTimeout(2_000L) {
                harness.repo.fileTransfersFlow.first { list -> list.any { it.fileName == "big_test.bin" && it.status == "COMPLETED" } }
            }
            val finalFile = File(tempDir, "big_test.bin")
            assertTrue(finalFile.exists())
            assertArrayEquals(payload, finalFile.readBytes())
            assertFalse("No orphan .part files may remain", tempDir.listFiles()?.any { it.name.endsWith(".part") } == true)

            // B) 0-byte upload & 0-byte download
            harness.sentFrames.clear()
            assertTrue(harness.repo.requestFileUpload("empty.txt", ByteArray(0)).isSuccess)
            val emptyUpInit = withTimeout(2_000L) {
                while (true) {
                    val match = harness.sentFrames.asSequence()
                        .mapNotNull { runCatching { harness.decryptC2pAction(it) }.getOrNull() }
                        .lastOrNull {
                            it.optString("action") == ProtocolConfig.InnerAction.FILE_TRANSFER_INIT &&
                                it.optJSONObject("payload")?.optString("direction") == "upload"
                        }
                    if (match != null) return@withTimeout match
                    delay(10L)
                }
                error("Unreachable")
            }
            assertEquals(0L, emptyUpInit.getJSONObject("payload").getLong("file_size"))
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${emptyUpInit.getString("request_id")}","ok":true,"action":"file.transfer_init","data":{"transfer_id":"up-empty-1"},"error":null}"""
            )
            val emptyCompleteReq = withTimeout(2_000L) {
                while (true) {
                    val match = harness.sentFrames.asSequence()
                        .mapNotNull { runCatching { harness.decryptC2pAction(it) }.getOrNull() }
                        .lastOrNull {
                            it.optString("action") == ProtocolConfig.InnerAction.FILE_TRANSFER_COMPLETE &&
                                it.optJSONObject("payload")?.optString("transfer_id") == "up-empty-1"
                        }
                    if (match != null) return@withTimeout match
                    delay(10L)
                }
                error("Unreachable")
            }
            assertEquals(ProtocolConfig.InnerAction.FILE_TRANSFER_COMPLETE, emptyCompleteReq.getString("action"))

            // C) Cancelled download cleans up .part file
            harness.sentFrames.clear()
            harness.repo.requestFileDownload(
                RemoteFileEntry("cancel_me.bin", "cancel_me.bin", false, 50_000L, 0L),
                projectName = "demo_proj"
            )
            val cancelDlInitReq = withTimeout(2_000L) {
                while (true) {
                    val match = harness.sentFrames.asSequence()
                        .mapNotNull { runCatching { harness.decryptC2pAction(it) }.getOrNull() }
                        .lastOrNull {
                            it.optString("action") == ProtocolConfig.InnerAction.FILE_TRANSFER_INIT &&
                                it.optJSONObject("payload")?.optString("direction") == "download"
                        }
                    if (match != null) return@withTimeout match.getString("request_id")
                    delay(10L)
                }
                error("Unreachable")
            }
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"$cancelDlInitReq","ok":true,"action":"file.transfer_init","data":{"transfer_id":"dl-cancel-1","file_size":50000,"total_chunks":2},"error":null}"""
            )
            val row = withTimeout(2_000L) {
                harness.repo.fileTransfersFlow.first { list -> list.any { it.fileName == "cancel_me.bin" } }
            }.first { it.fileName == "cancel_me.bin" }
            withTimeout(2_000L) {
                while (tempDir.listFiles()?.any { it.name.endsWith(".part") } != true) delay(10L)
            }
            harness.repo.cancelFileTransfer(row.transferId)
            assertFalse(tempDir.listFiles()?.any { it.name.endsWith(".part") } == true)
        } finally {
            harness.close()
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `test7 - loading timeouts recover cleanly, quote-aware parser preserves args, and UI states behave cleanly`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = TestSessionHarness(context, listRequestTimeoutMs = 120L)
        try {
            harness.establishV2Session()

            // A) Quote-aware command argument parsing
            val parsed = harness.repo.tokenizeCommandArguments("""git commit -m "fix auth bug" --author='O'\''Connor' a\ b""").getOrThrow()
            assertEquals(listOf("git", "commit", "-m", "fix auth bug", "--author=O'Connor", "a b"), parsed)
            assertTrue(harness.repo.tokenizeCommandArguments("""echo "unterminated""").isFailure)

            // B) app.list_windows and file.list loading timeouts clear spinners cleanly
            assertTrue(harness.repo.refreshRemoteWindows().isSuccess)
            assertTrue(harness.repo.isLoadingWindows.value)
            withTimeout(1_500L) {
                harness.repo.isLoadingWindows.first { !it }
            }
            assertNotNull(harness.repo.windowsStatusNote.value)

            harness.repo.selectProject("workspace_main")
            harness.repo.browseDirectory(".")
            assertTrue(harness.repo.isLoadingFiles.value)
            withTimeout(1_500L) {
                harness.repo.isLoadingFiles.first { !it }
            }
            assertNotNull(harness.repo.filesStatusNote.value)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `test8a - SettingsScreen consumes one-shot deep link without sticking`() {
        val activePc = DeviceEntity("pc-1", "Studio-PC", "windows", isOnline = true, isPaired = true, lastSeenMs = 1L)
        val connectedState = Remote296UiState(
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(activePc),
            settings = com.example.data.prefs.AppSettings(selectedDeviceId = "pc-1"),
            security = com.example.data.SecuritySessionState(
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED,
                sessionId = "sess-ui"
            )
        )

        var reqSection by mutableStateOf<SettingsSection?>(SettingsSection.SECURE_ACCESS)
        var reqToken by mutableIntStateOf(1)
        var consumedCount = 0

        composeRule.setContent {
            Remote296Theme {
                SettingsScreen(
                    uiState = connectedState,
                    initialSection = SettingsSection.CONNECTION,
                    requestedSection = reqSection,
                    sectionRequestToken = reqToken,
                    onConsumeSectionRequest = {
                        consumedCount++
                        reqSection = null
                    },
                    isTestingRelay = false,
                    relayTestResult = null,
                    onConnectService = {},
                    onDisconnectService = {},
                    onTestRelayUrl = { _, _ -> },
                    onSaveRelayUrl = { _, _, _ -> },
                    onImportCredentialsFile = { _, _ -> },
                    onReloadCredentials = {},
                    onRemoveCredentials = {},
                    onRemovePairing = {},
                    onRotateIdentity = {},
                    onClearActivityLogs = {},
                    onOpenDiagnostics = {},
                    onSetThemeStyle = {},
                    onSetAutoReconnect = {},
                    onSetNotifications = {},
                    onSetDeviceName = {},
                    onSetMouseSensitivity = {},
                    onSetMouseUpdateHz = {},
                    onSetDefaultZoom = {},
                    onSetTapToClick = {},
                    onSetNaturalScroll = {},
                    onSetKeyboardAutoShow = {},
                    onSelectMonitor = {},
                    onSetScreenshotQuality = {},
                    onSetAutoRefresh = {},
                    onSetPreferDelta = {}
                )
            }
        }
        composeRule.waitForIdle()
        // Deep-link selected SECURE_ACCESS once and consumed the request
        assertEquals(1, consumedCount)
        composeRule.onNodeWithTag("secure_access_card").assertIsDisplayed()

        // User switches to CONNECTION; it must NOT snap back to SECURE_ACCESS
        composeRule.onNodeWithTag("settings_tab_connection").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("settings_connect_service_button").assertIsDisplayed()
    }
}
