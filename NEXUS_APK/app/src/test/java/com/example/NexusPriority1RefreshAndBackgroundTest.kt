package com.example

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performScrollToNode
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.DecodedDesktopFrame
import com.example.control.FrameAssemblyResult
import com.example.control.ScreenFrameAssembler
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.crypto.SessionCryptoChannel
import com.example.data.AuthStatus
import com.example.data.Remote296Repository
import com.example.data.RemoteWindowInfo
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppSettings
import com.example.data.prefs.ScreenOffBehavior
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.MonitorInfo
import com.example.protocol.ProtocolConfig
import com.example.protocol.SessionConnectionStatus
import com.example.service.BackgroundConnectionBridge
import com.example.service.NexusConnectionService
import com.example.ui.screens.RemoteControlScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SettingsSection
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
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import org.bouncycastle.util.encoders.Base64
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusPriority1RefreshAndBackgroundTest {

    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        NexusConnectionService.resetStateForTests()
    }

    @After
    fun tearDown() {
        NexusConnectionService.resetStateForTests()
    }

    private class RecordingBackgroundBridge : BackgroundConnectionBridge {
        data class StartUpdateEvent(val pcName: String, val statusText: String, val holdWakeLock: Boolean)

        val startOrUpdateEvents = CopyOnWriteArrayList<StartUpdateEvent>()
        val wakeLockRefreshes = AtomicInteger(0)
        val stopCalls = AtomicInteger(0)
        @Volatile
        var running: Boolean = false
        @Volatile
        private var wakeLockRequested: Boolean = false
        @Volatile
        private var currentStatus: String? = null
        @Volatile
        var lastStopTrace: String = ""

        override val isBackgroundServiceActive: Boolean
            get() = running

        override val isPartialWakeLockRequested: Boolean
            get() = wakeLockRequested

        override val activeNotificationStatus: String?
            get() = currentStatus

        override fun ensureActiveForSession(pcName: String, statusText: String) {
            running = true
            wakeLockRequested = true
            currentStatus = statusText
            startOrUpdateEvents.add(StartUpdateEvent(pcName, statusText, true))
        }

        override fun updateReconnecting(pcName: String, statusText: String) {
            running = true
            wakeLockRequested = true
            currentStatus = statusText
            startOrUpdateEvents.add(StartUpdateEvent(pcName, statusText, true))
        }

        override fun refreshWakeLockLease() {
            if (running) {
                wakeLockRefreshes.incrementAndGet()
            }
        }

        override fun stopService() {
            running = false
            wakeLockRequested = false
            currentStatus = null
            stopCalls.incrementAndGet()
            lastStopTrace = Thread.currentThread().stackTrace.take(8).joinToString(" <- ") { "${it.methodName}:${it.lineNumber}" }
        }
    }

    private class Priority1Harness(
        context: Context,
        val autoReconnect: Boolean = false
    ) {
        val db: Remote296Database = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val sentFrames = CopyOnWriteArrayList<String>()
        val createdSockets = CopyOnWriteArrayList<Pair<WebSocket, WebSocketListener>>()
        val bgBridge = RecordingBackgroundBridge()
        val downloadsDir = File(context.cacheDir, "nexus_p1_${System.nanoTime()}").apply { mkdirs() }

        var activeListener: WebSocketListener? = null
        var fakeWs: WebSocket? = null

        val relayClient = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                activeListener = listener
                object : WebSocket {
                    override fun request() = req
                    override fun queueSize() = 0L
                    override fun send(text: String): Boolean {
                        sentFrames.add(text)
                        return true
                    }

                    override fun send(bytes: ByteString) = true
                    override fun close(code: Int, reason: String?) = true
                    override fun cancel() {}
                }.also {
                    fakeWs = it
                    createdSockets.add(it to listener)
                }
            }
        )

        val prefsHandle = createIsolatedTestPreferences("nexus_p1")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x37 }
        val pcEdPubB64: String = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEdSeed))

        val repo: Remote296Repository
        lateinit var pcKeys: DirectionalSessionKeys
        lateinit var pcChannel: SessionCryptoChannel
        var activeSessionId: String = ""

        init {
            runBlocking {
                prefs.clearAuthCooldown()
                prefs.pinPcPublicKey("pc-p1-1", pcEdPubB64)
                prefs.setHasRegisteredWithRelay(true)
                prefs.setAutoReconnect(autoReconnect)
            }
            repo = Remote296Repository(
                prefs = prefs,
                db = db,
                relayClient = relayClient,
                vault = vault,
                identityManager = identityMgr,
                downloadDir = downloadsDir,
                listRequestTimeoutMs = 1_500L,
                scope = scope,
                appContext = context,
                backgroundBridge = bgBridge
            )
        }

        suspend fun openAndRegisterRelay(autoReconnectOverride: Boolean = autoReconnect) {
            relayClient.connectSuspending(
                ProtocolConfig.DEFAULT_RELAY_URL,
                repo.identity.value.deviceId,
                autoReconnect = autoReconnectOverride
            )
            completeRelayRegistrationOnActiveSocket()
        }

        suspend fun completeRelayRegistrationOnActiveSocket() {
            val listener = activeListener!!
            val ws = fakeWs!!
            listener.onOpen(
                ws,
                Response.Builder()
                    .request(ws.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(101)
                    .message("Switching Protocols")
                    .build()
            )
            listener.onMessage(
                ws,
                """{"type":"auth_challenge","nonce":"nonce-p1-${System.nanoTime()}","connection_id":"c-p1","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
                """{"type":"device_list","devices":[{"device_id":"pc-p1-1","device_name":"WORKSTATION-296","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
            )
            withTimeout(3_000L) {
                repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-p1-1" && it.isOnline } }
            }
        }

        suspend fun establishSession(
            sessionId: String = "sess-p1-${System.nanoTime()}",
            clearFramesAfterHandshake: Boolean = true
        ) {
            activeSessionId = sessionId
            if (activeListener == null) {
                openAndRegisterRelay()
            }
            val listener = activeListener!!
            val ws = fakeWs!!
            assertTrue(repo.connectToComputer("pc-p1-1", "PriorityOnePass296!".toCharArray()).isSuccess)
            listener.onMessage(
                ws,
                """{"type":"connect_accepted","pc_id":"pc-p1-1","pc_name":"WORKSTATION-296","pc_public_key":"$pcEdPubB64"}"""
            )
            val initWire = JSONObject(sentFrames.last { it.contains("auth.handshake.initiate") })
            val initReqId = initWire.getJSONObject("payload").getString("request_id")
            val cliNonce = initWire.getJSONObject("payload").getString("client_nonce")

            val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val srvNonce = "srv-p1-${System.nanoTime()}"
            val pcSig = Base64.toBase64String(
                AuthCryptoEngine.ed25519SignWithSeed(
                    pcEdSeed,
                    AuthCryptoEngine.pcHandshakeSignatureTranscript(
                        sessionId,
                        "pc-p1-1",
                        repo.identity.value.deviceId,
                        pcKex.publicKeyBase64,
                        srvNonce,
                        cliNonce
                    )
                )
            )
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-p1-1","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"$sessionId","pc_device_id":"pc-p1-1","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"$srvNonce","pc_signature_b64":"$pcSig"},"error":null}}"""
            )

            val compWire = JSONObject(sentFrames.last { it.contains("auth.handshake.complete") })
            val compPayload = compWire.getJSONObject("payload")
            val compReqId = compPayload.getString("request_id")
            val clientX25519PubB64 = compPayload.getString("client_x25519_pub_b64")
            val pcShared = pcKex.computeSharedSecret(Base64.decode(clientX25519PubB64))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
                sharedSecret = pcShared,
                sessionId = sessionId,
                pcDeviceId = "pc-p1-1",
                apkId = repo.identity.value.deviceId,
                pcX25519PubB64 = pcKex.publicKeyBase64,
                clientX25519PubB64 = clientX25519PubB64,
                serverNonce = srvNonce,
                clientNonce = cliNonce
            )
            pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, sessionId)

            sentFrames.clear()
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-p1-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"$sessionId","session_token":"tok-p1","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED }
            }
            if (clearFramesAfterHandshake) {
                sentFrames.clear()
            }
        }

        fun sendFromPc(innerJson: String) {
            val env = pcChannel.encrypt(innerJson.toByteArray(StandardCharsets.UTF_8))
            val incoming = JSONObject().apply {
                put("type", "encrypted_message")
                put("sender_id", "pc-p1-1")
                put("payload", env.toJson())
            }.toString()
            activeListener!!.onMessage(fakeWs!!, incoming)
        }

        fun decryptC2pAction(wireText: String): JSONObject {
            val outer = JSONObject(wireText)
            val env = EncryptedEnvelopeData.fromJson(outer.getJSONObject("payload"))!!
            val nonce = Base64.decode(env.nonceBase64)
            val ct = Base64.decode(env.ciphertextBase64)
            val aad = AuthCryptoEngine.buildAad(env.sessionId, env.direction, env.epoch, env.seq)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(pcKeys.c2pKey, "AES"),
                GCMParameterSpec(128, nonce)
            )
            cipher.updateAAD(aad.toByteArray(StandardCharsets.UTF_8))
            return JSONObject(String(cipher.doFinal(ct), StandardCharsets.UTF_8))
        }

        fun outgoingActions(action: String): List<JSONObject> =
            sentFrames.mapNotNull { frame ->
                runCatching {
                    val outer = JSONObject(frame)
                    if (outer.optString("type") != "encrypted_message") return@mapNotNull null
                    val inner = decryptC2pAction(frame)
                    if (inner.optString("action") == action) inner else null
                }.getOrNull()
            }

        suspend fun awaitOutgoingAction(action: String, index: Int = 0, timeoutMs: Long = 3_000L): JSONObject =
            withTimeout(timeoutMs) {
                while (true) {
                    val list = outgoingActions(action)
                    if (list.size > index) return@withTimeout list[index]
                    delay(15L)
                }
                @Suppress("UNREACHABLE_CODE")
                error("Unreachable")
            }

        fun close() {
            repo.shutdown()
            relayClient.shutdown()
            db.close()
            prefsHandle.close()
            scope.cancel()
            downloadsDir.deleteRecursively()
        }
    }

    private fun makePngBytes(color: Int, width: Int = 24, height: Int = 16): ByteArray {
        val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bmp.eraseColor(color)
        val out = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 100, out)
        bmp.recycle()
        return out.toByteArray()
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    // =========================================================================
    // ISSUE 1 — LIVE REMOTE SCREEN REFRESH TESTS
    // =========================================================================

    @Test
    fun `initial timestamp snapshot followed by sequenced stream frames continuously replaces rendered frames`(): Unit = runBlocking {
        val h = Priority1Harness(context)
        try {
            h.establishSession()
            h.repo.onDesktopViewerAttached("portrait_desktop")
            h.awaitOutgoingAction("video.stream_start")

            // 1. Initial un-sequenced desktop.capture snapshot (epoch timestamp, NO sequence field).
            // Previously this poisoned ScreenFrameAssembler.lastCompletedOrder with ~1.76e12 and broke all subsequent frames!
            val captureBytes = makePngBytes(Color.RED)
            h.sendFromPc(
                JSONObject().apply {
                    put("protocol", "REMOTE296")
                    put("version", "2.0")
                    put("request_id", "cap-req-1")
                    put("action", "desktop.capture")
                    put("ok", true)
                    put(
                        "data",
                        JSONObject().apply {
                            put("frame_id", "cap-init-1")
                            put("capture_mode", "desktop")
                            put("frame_base64", Base64.toBase64String(captureBytes))
                            put("width", 1920)
                            put("height", 1080)
                            put("timestamp", 1_765_000_000_000L)
                        }
                    )
                    put("error", JSONObject.NULL)
                }.toString()
            )

            val rendered0 = withTimeout(3_000L) {
                h.repo.renderedDesktopFrame.first { it != null && it.frameId == "cap-init-1" }
            }!!
            val v0 = rendered0.renderVersion

            // 2. Now consecutive live stream frames arrive starting at sequence = 1, 2, 3, 4.
            val colors = listOf(Color.GREEN, Color.BLUE, Color.YELLOW, Color.CYAN)
            var lastVersion = v0
            colors.forEachIndexed { idx, color ->
                val seq = idx + 1L
                val frameId = "stream-frame-$seq"
                val png = makePngBytes(color)
                h.sendFromPc(
                    JSONObject().apply {
                        put("protocol", "REMOTE296")
                        put("version", "2.0")
                        put("type", "event")
                        put("event_type", "screen.frame")
                        put(
                            "data",
                            JSONObject().apply {
                                put("stream_id", "str-live-1")
                                put("frame_id", frameId)
                                put("sequence", seq)
                                put("capture_mode", "desktop")
                                put("frame_base64", Base64.toBase64String(png))
                                put("width", 1920)
                                put("height", 1080)
                            }
                        )
                    }.toString()
                )

                val rendered = withTimeout(3_000L) {
                    h.repo.renderedDesktopFrame.first { it != null && it.frameId == frameId }
                }!!
                assertTrue("renderVersion must monotonically increment on every frame", rendered.renderVersion > lastVersion)
                lastVersion = rendered.renderVersion
            }
        } finally {
            h.close()
        }
    }

    @Test
    fun `portrait to landscape viewer handoff preserves stream and stream restart accepts sequence 1 again`(): Unit = runBlocking {
        val h = Priority1Harness(context)
        try {
            h.establishSession()
            h.repo.onDesktopViewerAttached("portrait_desktop")
            h.awaitOutgoingAction("video.stream_start")

            // Deliver frames 1..3 on initial stream
            for (seq in 1L..3L) {
                val png = makePngBytes(Color.rgb((seq * 50).toInt(), 80, 120))
                h.sendFromPc(
                    """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"stream_id":"str-a","frame_id":"a-$seq","sequence":$seq,"capture_mode":"desktop","frame_base64":"${Base64.toBase64String(png)}","width":1280,"height":720}}"""
                )
            }
            withTimeout(3_000L) {
                h.repo.renderedDesktopFrame.first { it?.frameId == "a-3" }
            }

            // Navigate Portrait -> Landscape: Landscape attaches BEFORE Portrait's onDispose detaches.
            h.repo.onDesktopViewerAttached("landscape_desktop")
            h.repo.onDesktopViewerDetached("portrait_desktop")
            delay(80L)

            // Must NOT have sent video.stream_stop while landscape_desktop is still attached!
            assertEquals(0, h.outgoingActions("video.stream_stop").size)
            assertTrue(h.repo.screenState.value.isStreaming)

            // Force stream restart (e.g. quality/FPS renegotiation) -> new stream resets sequence to 1
            h.repo.startScreenStreaming(forceRestart = true)
            h.awaitOutgoingAction("video.stream_start", index = 1)

            val restartedPng = makePngBytes(Color.MAGENTA)
            h.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"stream_id":"str-b","frame_id":"b-1","sequence":1,"capture_mode":"desktop","frame_base64":"${Base64.toBase64String(restartedPng)}","width":1280,"height":720}}"""
            )
            val afterRestart = withTimeout(3_000L) {
                h.repo.renderedDesktopFrame.first { it?.frameId == "b-1" }
            }
            assertNotNull("Restarted stream frame sequence=1 MUST NOT be dropped", afterRestart)
        } finally {
            h.close()
        }
    }

    @Test
    fun `chunked frame reconstruction rejects corrupt payloads and continues updating after remote input`(): Unit = runBlocking {
        val h = Priority1Harness(context)
        try {
            h.establishSession()
            h.repo.onDesktopViewerAttached("portrait_desktop")
            h.awaitOutgoingAction("video.stream_start")

            // 1. Deliver a valid 3-chunk frame (raw byte slices individually base64-encoded with SHA-256 verification)
            val validPng1 = makePngBytes(Color.rgb(20, 140, 220), 48, 32)
            val third = (validPng1.size + 2) / 3
            val slices = listOf(
                validPng1.copyOfRange(0, third),
                validPng1.copyOfRange(third, (third * 2).coerceAtMost(validPng1.size)),
                validPng1.copyOfRange((third * 2).coerceAtMost(validPng1.size), validPng1.size)
            )
            val hash1 = sha256Hex(validPng1)
            slices.forEachIndexed { idx, slice ->
                h.sendFromPc(
                    JSONObject().apply {
                        put("protocol", "REMOTE296")
                        put("version", "2.0")
                        put("type", "event")
                        put("event_type", "screen.frame_chunk")
                        put(
                            "data",
                            JSONObject().apply {
                                put("frame_id", "chunk-frame-1")
                                put("sequence", 1)
                                put("capture_mode", "desktop")
                                put("chunk_index", idx)
                                put("total_chunks", slices.size)
                                put("total_bytes", validPng1.size)
                                put("chunk_b64", Base64.toBase64String(slice))
                                put("chunk_sha256", sha256Hex(slice))
                                put("frame_sha256", hash1)
                                put("width", 1920)
                                put("height", 1080)
                            }
                        )
                    }.toString()
                )
            }
            val firstRendered = withTimeout(3_000L) {
                h.repo.renderedDesktopFrame.first { it?.frameId == "chunk-frame-1" }
            }!!

            // 2. Inject corrupt frame (invalid image bytes) + negative sequence -> must NOT crash or erase valid frame
            h.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"corrupt-2","sequence":2,"capture_mode":"desktop","frame_base64":"${Base64.toBase64String("not-a-valid-png".toByteArray())}","width":1920,"height":1080}}"""
            )
            h.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"bad-seq","sequence":-5,"capture_mode":"desktop","frame_base64":"${Base64.toBase64String(makePngBytes(Color.BLACK))}","width":1920,"height":1080}}"""
            )
            delay(150L)
            assertEquals("Last valid frame must remain visible after corrupt frame", "chunk-frame-1", h.repo.renderedDesktopFrame.value?.frameId)

            // 3. Simulate real user mouse move, click, scroll, and keyboard events
            h.repo.inputController.enqueueAbsoluteMove(640, 360, "0")
            h.repo.inputController.sendClick("left", false, 640, 360)
            h.repo.inputController.sendScrollNotches(-3, 0, true)
            h.repo.inputController.sendKeyPress("Enter")
            h.awaitOutgoingAction(ProtocolConfig.InnerAction.MOUSE_CLICK)

            // 4. Subsequent frame from PC after input MUST render immediately
            val validPng2 = makePngBytes(Color.rgb(240, 120, 40), 48, 32)
            h.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"after-input-3","sequence":3,"capture_mode":"desktop","frame_base64":"${Base64.toBase64String(validPng2)}","width":1920,"height":1080,"cursor":{"x":640,"y":360,"visible":true}}}"""
            )
            val afterInputRendered = withTimeout(3_000L) {
                h.repo.renderedDesktopFrame.first { it?.frameId == "after-input-3" }
            }!!
            assertTrue(afterInputRendered.renderVersion > firstRendered.renderVersion)
            assertEquals(640, afterInputRendered.cursorX)
            assertEquals(360, afterInputRendered.cursorY)
        } finally {
            h.close()
        }
    }

    @Test
    fun `desktop mode and application window mode remain strictly isolated during continuous refresh`(): Unit = runBlocking {
        val h = Priority1Harness(context)
        try {
            h.establishSession()
            h.repo.onDesktopViewerAttached("portrait_desktop")
            h.awaitOutgoingAction("video.stream_start")

            // While in Desktop Mode, an app_window frame must NEVER render into desktop
            h.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"leaked-app-1","sequence":1,"capture_mode":"app_window","hwnd":9991,"frame_base64":"${Base64.toBase64String(makePngBytes(Color.RED))}","width":800,"height":600}}"""
            )
            delay(120L)
            assertNull("App window frame must never leak into desktop renderer", h.repo.renderedDesktopFrame.value)

            // Switch to Application Window Mode for HWND 7777 (openAppOutput automatically starts window live stream)
            h.repo.onDesktopViewerDetached("portrait_desktop")
            h.repo.openAppOutput(
                app = null,
                window = RemoteWindowInfo(
                    id = "win-7777",
                    title = "Visual Studio Code",
                    processName = "Code.exe",
                    hwnd = 7777L,
                    appId = "vscode"
                )
            )
            h.awaitOutgoingAction("video.stream_start", index = 1)

            // A full desktop frame must NEVER appear in Application Mode
            h.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"leaked-desk-1","sequence":1,"capture_mode":"desktop","frame_base64":"${Base64.toBase64String(makePngBytes(Color.BLUE))}","width":1920,"height":1080}}"""
            )
            delay(120L)
            assertNull("Desktop frame must never leak into App Window viewer", h.repo.renderedWindowFrame.value)

            // Matching HWND app_window frame DOES update Application Mode
            h.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"app-win-2","sequence":2,"capture_mode":"app_window","hwnd":7777,"frame_base64":"${Base64.toBase64String(makePngBytes(Color.GREEN))}","width":1280,"height":800}}"""
            )
            val appRendered = withTimeout(3_000L) {
                h.repo.renderedWindowFrame.first { it?.frameId == "app-win-2" }
            }
            assertNotNull(appRendered)
            assertNull("App window frame must still not contaminate desktop", h.repo.renderedDesktopFrame.value)
        } finally {
            h.close()
        }
    }

    @Test
    fun `compose RemoteControlScreen recomposes live desktop image on consecutive renderVersion updates`() {
        val frameFlow = MutableStateFlow<DecodedDesktopFrame?>(null)
        val bmp1 = Bitmap.createBitmap(32, 18, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.RED) }.asImageBitmap()
        val bmp2 = Bitmap.createBitmap(32, 18, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.GREEN) }.asImageBitmap()

        val activeDevice = DeviceEntity(
            deviceId = "pc-ui-1",
            name = "NEXUS-PC",
            platform = "windows",
            isOnline = true,
            isPaired = true,
            lastSeenMs = 1_760_000_000_000L
        )
        val uiState = Remote296UiState(
            settings = AppSettings(selectedDeviceId = "pc-ui-1"),
            relayState = RelayConnectionState.CONNECTED,
            security = SecuritySessionState(
                isRegisteredWithRelay = true,
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED
            ),
            devices = listOf(activeDevice),
            monitors = listOf(MonitorInfo("0", "Primary", 1920, 1080, 0, 0, true))
        )

        composeRule.setContent {
            Remote296Theme {
                RemoteControlScreen(
                    uiState = uiState,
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
                    renderedFrameFlow = frameFlow
                )
            }
        }

        frameFlow.value = DecodedDesktopFrame(
            frameId = "ui-f1",
            bitmap = bmp1,
            widthPx = 1920,
            heightPx = 1080,
            monitorId = "0",
            sequenceOrder = 1L,
            isDelta = false,
            decodeTimeMs = 4L,
            payloadBytes = 1024,
            updatedAtMs = 1000L,
            renderVersion = 1L
        )
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_live_frame_image")
            .assertIsDisplayed()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "Frame #1"))

        frameFlow.value = DecodedDesktopFrame(
            frameId = "ui-f2",
            bitmap = bmp2,
            widthPx = 1920,
            heightPx = 1080,
            monitorId = "0",
            sequenceOrder = 2L,
            isDelta = false,
            decodeTimeMs = 4L,
            payloadBytes = 1024,
            updatedAtMs = 1033L,
            renderVersion = 2L
        )
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_live_frame_image")
            .assertIsDisplayed()
            .assert(SemanticsMatcher.expectValue(SemanticsProperties.StateDescription, "Frame #2"))
    }

    @Test
    fun `ScreenFrameAssembler reset clears ordering state and epoch-only snapshot never blocks sequence 1`() {
        val assembler = ScreenFrameAssembler()
        val png1 = makePngBytes(Color.RED)
        val png2 = makePngBytes(Color.BLUE)

        // Epoch timestamp snapshot (hasExplicitSequence = false)
        val first = assembler.ingestSingleFrame(
            frameId = "snap-1",
            imageBase64 = Base64.toBase64String(png1),
            widthPx = 24,
            heightPx = 16,
            order = 1_765_123_456_789L,
            hasExplicitSequence = false
        )
        assertTrue(first is FrameAssemblyResult.Completed)

        // Sequenced stream frame sequence = 1 MUST be accepted
        val second = assembler.ingestSingleFrame(
            frameId = "seq-1",
            imageBase64 = Base64.toBase64String(png2),
            widthPx = 24,
            heightPx = 16,
            order = 1L,
            hasExplicitSequence = true
        )
        assertTrue(second is FrameAssemblyResult.Completed)

        // After reset(), sequence = 1 must be accepted again
        assembler.reset()
        val third = assembler.ingestSingleFrame(
            frameId = "seq-1-restarted",
            imageBase64 = Base64.toBase64String(png1),
            widthPx = 24,
            heightPx = 16,
            order = 1L,
            hasExplicitSequence = true
        )
        assertTrue(third is FrameAssemblyResult.Completed)
    }

    // =========================================================================
    // ISSUE 2 — BACKGROUND / SCREEN-OFF CONNECTION STABILITY TESTS
    // =========================================================================

    @Test
    fun `NexusConnectionService starts foreground with bounded partial wakelock and releases cleanly on stop`() {
        val controller = Robolectric.buildService(NexusConnectionService::class.java).create()
        val service = controller.get()

        val startIntent = Intent(context, NexusConnectionService::class.java).apply {
            action = NexusConnectionService.ACTION_START_OR_UPDATE
            putExtra(NexusConnectionService.EXTRA_PC_NAME, "WORKSTATION-296")
            putExtra(NexusConnectionService.EXTRA_STATUS_TEXT, "Connected • Encrypted session active")
            putExtra(NexusConnectionService.EXTRA_HOLD_WAKELOCK, true)
        }
        service.onStartCommand(startIntent, 0, 1)

        assertTrue(NexusConnectionService.isServiceRunning())
        assertTrue("PARTIAL_WAKE_LOCK should be held while active session is running", NexusConnectionService.isWakeLockHeld())
        assertEquals("WORKSTATION-296", NexusConnectionService.currentPcName)
        val shadowService = Shadows.shadowOf(service)
        assertNotNull("Foreground notification must be active", shadowService.lastForegroundNotification)

        // Idempotent status update (reconnecting) keeps single service without leak
        val updateIntent = Intent(context, NexusConnectionService::class.java).apply {
            action = NexusConnectionService.ACTION_START_OR_UPDATE
            putExtra(NexusConnectionService.EXTRA_PC_NAME, "WORKSTATION-296")
            putExtra(NexusConnectionService.EXTRA_STATUS_TEXT, "Reconnecting...")
            putExtra(NexusConnectionService.EXTRA_HOLD_WAKELOCK, true)
        }
        service.onStartCommand(updateIntent, 0, 2)
        assertEquals("Reconnecting...", NexusConnectionService.currentStatusText)
        assertTrue(NexusConnectionService.isWakeLockHeld())

        // Explicit STOP must immediately stop foreground and release wake lock
        val stopIntent = Intent(context, NexusConnectionService::class.java).apply {
            action = NexusConnectionService.ACTION_STOP
        }
        service.onStartCommand(stopIntent, 0, 3)
        controller.destroy()

        assertFalse("Foreground service must stop cleanly", NexusConnectionService.isServiceRunning())
        assertFalse("Wake lock must NEVER leak after disconnect/destroy", NexusConnectionService.isWakeLockHeld())
    }

    @Test
    fun `repository starts foreground service on active session and stops immediately on explicit disconnect`(): Unit = runBlocking {
        val h = Priority1Harness(context)
        try {
            assertFalse(h.bgBridge.running)
            h.establishSession()

            assertTrue("Foreground service must start when encrypted session establishes", h.bgBridge.running)
            assertEquals("WORKSTATION-296", h.bgBridge.startOrUpdateEvents.last().pcName)
            assertTrue(h.bgBridge.startOrUpdateEvents.last().holdWakeLock)
            assertEquals(SessionConnectionStatus.CONNECTED, h.repo.currentSessionConnectionStatus())

            // Explicit PC disconnect must stop foreground service & wake lock immediately
            h.repo.disconnectFromComputer("user_clicked_disconnect")
            assertFalse("Foreground service must stop on explicit disconnect", h.bgBridge.running)
            assertTrue(h.bgBridge.stopCalls.get() >= 1)
            assertNotEquals(SessionConnectionStatus.CONNECTED, h.repo.currentSessionConnectionStatus())
        } finally {
            h.close()
        }
    }

    @Test
    fun `screen off PAUSE_STREAM keeps session alive and onAppForegrounded resumes paused desktop stream`(): Unit = runBlocking {
        val h = Priority1Harness(context)
        try {
            h.prefs.setScreenOffBehavior(ScreenOffBehavior.PAUSE_STREAM)
            h.establishSession()
            h.repo.onDesktopViewerAttached("portrait_desktop")
            h.awaitOutgoingAction("video.stream_start")
            assertTrue(h.repo.screenState.value.isStreaming)

            // App goes to background / screen turns off
            h.repo.onAppBackgrounded()
            h.awaitOutgoingAction("video.stream_stop")

            // Session and foreground service MUST stay alive; stream is paused
            assertEquals(SessionConnectionStatus.CONNECTED, h.repo.currentSessionConnectionStatus())
            assertTrue(h.bgBridge.running)
            assertFalse(h.repo.screenState.value.isStreaming)

            // App returns to foreground -> paused stream automatically resumes!
            h.repo.onAppForegrounded()
            h.awaitOutgoingAction("video.stream_start", index = 1)
            assertTrue("Desktop stream must resume automatically when returning to foreground", h.repo.screenState.value.isStreaming)
        } finally {
            h.close()
        }
    }

    @Test
    fun `screen off KEEP_CONNECTED preserves both session and active desktop stream`(): Unit = runBlocking {
        val h = Priority1Harness(context)
        try {
            h.prefs.setScreenOffBehavior(ScreenOffBehavior.KEEP_CONNECTED)
            h.establishSession()
            h.repo.onDesktopViewerAttached("portrait_desktop")
            h.awaitOutgoingAction("video.stream_start")
            assertTrue(h.repo.screenState.value.isStreaming)

            h.repo.onAppBackgrounded()
            delay(80L)

            assertEquals(SessionConnectionStatus.CONNECTED, h.repo.currentSessionConnectionStatus())
            assertTrue(h.bgBridge.running)
            assertTrue("KEEP_CONNECTED must not stop the active stream", h.repo.screenState.value.isStreaming)
            assertEquals(0, h.outgoingActions("video.stream_stop").size)
        } finally {
            h.close()
        }
    }

    @Test
    fun `relay reconnect uses jittered bounded exponential backoff, single-flight guard, and stability reset`(): Unit = runBlocking {
        val clock = AtomicLong(1_000_000L)
        val createdSockets = CopyOnWriteArrayList<WebSocket>()
        val listeners = CopyOnWriteArrayList<WebSocketListener>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

        // 1. Verify jittered bounded exponential backoff math
        val minJitterClient = RelayWebSocketClient(
            context = context,
            scope = scope,
            clockMs = { clock.get() },
            jitterProvider = { 0.75 } // -25%
        )
        val maxJitterClient = RelayWebSocketClient(
            context = context,
            scope = scope,
            clockMs = { clock.get() },
            jitterProvider = { 1.25 } // +25%
        )
        val a1Min = minJitterClient.computeReconnectDelayMs(1)
        val a1Max = maxJitterClient.computeReconnectDelayMs(1)
        val a3Min = minJitterClient.computeReconnectDelayMs(3)
        val a3Max = maxJitterClient.computeReconnectDelayMs(3)
        val capMax = maxJitterClient.computeReconnectDelayMs(12)

        assertTrue("Attempt 1 jitter range must be [1500..2500], was [$a1Min..$a1Max]", a1Min == 1_500L && a1Max == 2_500L)
        assertTrue("Attempt 3 jitter range must be [6000..10000], was [$a3Min..$a3Max]", a3Min == 6_000L && a3Max == 10_000L)
        assertTrue("Backoff delay must be capped at MAX_BACKOFF_MS (30s)", capMax <= 30_000L)
        minJitterClient.shutdown()
        maxJitterClient.shutdown()

        // 2. Verify single-flight reconnect guard prevents duplicate reconnect sockets & preserves backoff progression
        val client = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                listeners.add(listener)
                object : WebSocket {
                    override fun request(): Request = req
                    override fun queueSize() = 0L
                    override fun send(text: String) = true
                    override fun send(bytes: ByteString) = true
                    override fun close(code: Int, reason: String?) = true
                    override fun cancel() {}
                }.also { createdSockets.add(it) }
            },
            clockMs = { clock.get() },
            jitterProvider = { 1.0 }
        )

        client.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, "apk-backoff-test", autoReconnect = true)
        listeners[0].onOpen(
            createdSockets[0],
            Response.Builder().request(createdSockets[0].request()).protocol(Protocol.HTTP_1_1).code(101).message("OK").build()
        )
        assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)

        // Drop socket -> enters RECONNECTING with attempt 1
        listeners[0].onFailure(createdSockets[0], IOException("network lost"), null)
        assertEquals(RelayConnectionState.RECONNECTING, client.connectionState.value)
        assertEquals(1, client.currentReconnectAttempt())

        // Calling triggerImmediateReconnectIfNeeded while reconnect already scheduled must NOT spawn extra sockets
        val countBefore = createdSockets.size
        client.triggerImmediateReconnectIfNeeded(resetBackoff = false)
        assertTrue("Single-flight reconnect must open at most one replacement socket", createdSockets.size <= countBefore + 1)

        // Once connected and notified stable, backoff resets cleanly to 0
        val latestIdx = createdSockets.lastIndex
        listeners[latestIdx].onOpen(
            createdSockets[latestIdx],
            Response.Builder().request(createdSockets[latestIdx].request()).protocol(Protocol.HTTP_1_1).code(101).message("OK").build()
        )
        client.notifySessionStable()
        assertEquals(0, client.currentReconnectAttempt())

        client.shutdown()
        scope.cancel()
    }

    @Test
    fun `heartbeat probe-before-evict distinguishes delayed wakeup from dead connection`(): Unit = runBlocking {
        val clock = AtomicLong(2_000_000L)
        val sentPayloads = CopyOnWriteArrayList<String>()
        var closedCode: Int? = null
        var activeListener: WebSocketListener? = null
        var activeSocket: WebSocket? = null
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

        val client = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                activeListener = listener
                object : WebSocket {
                    override fun request(): Request = req
                    override fun queueSize() = 0L
                    override fun send(text: String): Boolean {
                        sentPayloads.add(text)
                        return true
                    }

                    override fun send(bytes: ByteString) = true
                    override fun close(code: Int, reason: String?): Boolean {
                        closedCode = code
                        return true
                    }

                    override fun cancel() {}
                }.also { activeSocket = it }
            },
            clockMs = { clock.get() }
        )

        client.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, "apk-hb-test", autoReconnect = true)
        val listener = requireNotNull(activeListener)
        val socket = requireNotNull(activeSocket)
        listener.onOpen(
            socket,
            Response.Builder().request(socket.request()).protocol(Protocol.HTTP_1_1).code(101).message("OK").build()
        )

        // Simulate Doze wakeup delay: clock jumps beyond timeoutSec (60s)
        clock.addAndGet(65_000L)
        assertTrue("evaluateHeartbeatTimeout reports overdue traffic", client.evaluateHeartbeatTimeout(clock.get(), timeoutSec = 60))

        // Send probe and receive live heartbeat reply -> socket stays CONNECTED and is NOT closed
        assertTrue(client.sendHeartbeatProbeIfConnected())
        assertTrue(sentPayloads.any { it.contains("heartbeat") })
        listener.onMessage(socket, """{"type":"heartbeat","server_time":1760000065}""")
        assertFalse("Fresh heartbeat reply clears timeout immediately", client.evaluateHeartbeatTimeout(clock.get(), timeoutSec = 60))
        assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)
        assertNull("Live socket must not be closed after probe reply", closedCode)

        client.shutdown()
        scope.cancel()
    }

    @Test
    fun `network drop shows RECONNECTING then AUTHENTICATION_REQUIRED and resumes desktop stream after re-auth`(): Unit = runBlocking {
        val h = Priority1Harness(context, autoReconnect = true)
        try {
            h.establishSession(sessionId = "sess-before-drop")
            h.repo.onDesktopViewerAttached("portrait_desktop")
            h.awaitOutgoingAction("video.stream_start")
            assertEquals(SessionConnectionStatus.CONNECTED, h.repo.currentSessionConnectionStatus())

            // Simulate sudden network drop on the active socket
            h.activeListener!!.onFailure(h.fakeWs!!, IOException("ETIMEDOUT"), null)

            // MUST transition to RECONNECTING and NEVER claim CONNECTED while socket is dead!
            withTimeout(3_000L) {
                h.repo.relayConnectionState.first { it == RelayConnectionState.RECONNECTING }
                while (h.bgBridge.startOrUpdateEvents.lastOrNull()?.statusText?.contains("Reconnecting", ignoreCase = true) != true) {
                    delay(15L)
                }
            }
            assertEquals(SessionConnectionStatus.RECONNECTING, h.repo.currentSessionConnectionStatus())
            assertTrue(
                "Foreground service should stay alive during transient reconnect",
                h.bgBridge.running
            )
            assertTrue(
                "Expected Reconnecting status in foreground notification",
                h.bgBridge.startOrUpdateEvents.last().statusText.contains("Reconnecting", ignoreCase = true)
            )

            // Trigger immediate reconnect and simulate relay re-open + re-registration
            h.relayClient.triggerImmediateReconnectIfNeeded(resetBackoff = false)
            h.completeRelayRegistrationOnActiveSocket()

            // After transport returns, old session keys MUST NOT be reused; status must require secure re-authentication!
            assertEquals(SessionConnectionStatus.AUTHENTICATION_REQUIRED, h.repo.currentSessionConnectionStatus())
            assertFalse("Foreground service must stop while awaiting manual re-authentication", h.bgBridge.running)
            assertEquals(SessionCryptoStatus.NONE, h.repo.securityState.value.sessionStatus)

            // User re-authenticates with fresh handshake -> interrupted desktop stream resumes automatically!
            h.establishSession(sessionId = "sess-after-reauth", clearFramesAfterHandshake = false)
            assertEquals(SessionConnectionStatus.CONNECTED, h.repo.currentSessionConnectionStatus())
            assertTrue("Foreground service restarts after fresh authentication", h.bgBridge.running)
            h.awaitOutgoingAction("video.stream_start")
        } finally {
            h.close()
        }
    }

    @Test
    fun `SettingsScreen displays user-controlled Background Battery Optimization option`() {
        val uiState = Remote296UiState(
            settings = AppSettings(screenOffBehavior = ScreenOffBehavior.PAUSE_STREAM),
            relayState = RelayConnectionState.CONNECTED
        )

        composeRule.setContent {
            Remote296Theme {
                SettingsScreen(
                    uiState = uiState,
                    initialSection = SettingsSection.CONNECTION,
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

        composeRule.onNodeWithTag("settings_screen").performScrollToNode(hasTestTag("settings_battery_optimization_button"))
        composeRule.onNodeWithTag("settings_battery_optimization_button")
            .assertIsDisplayed()
            .assertIsEnabled()
    }
}
