package com.example

import android.content.Context
import android.graphics.Bitmap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.DesktopCoordinateMapper
import com.example.control.DecodedDesktopFrame
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.crypto.SessionCryptoChannel
import com.example.data.AppCatalogValidation
import com.example.data.AppOutputMode
import com.example.data.AppOutputViewerState
import com.example.data.AuthStatus
import com.example.data.InteractiveTerminalState
import com.example.data.Remote296Repository
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteWindowInfo
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.WindowInputResult
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppSettings
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.ProtocolConfig
import com.example.ui.screens.AppOutputViewerScreen
import com.example.ui.screens.LiveAppScreen
import com.example.ui.screens.TerminalScreen
import com.example.ui.screens.stripTerminalAnsiCodes
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import org.bouncycastle.util.encoders.Base64
import org.json.JSONArray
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
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusFinalStabilityAndUiTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class FinalTestHarness(
        context: Context,
        val clock: AtomicLong = AtomicLong(1_760_000_000_000L),
        postLaunchWindowWaitTimeoutMs: Long = 1_200L
    ) {
        val db: Remote296Database = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val sentFrames = CopyOnWriteArrayList<String>()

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
                }.also { fakeWs = it }
            }
        )

        val prefsHandle = createIsolatedTestPreferences("nexus_final_stability")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x4C }
        val pcEdPubB64: String = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEdSeed))

        val repo: Remote296Repository
        lateinit var pcKeys: DirectionalSessionKeys
        lateinit var pcChannel: SessionCryptoChannel
        var activeSessionId: String = ""

        init {
            runBlocking {
                prefs.clearAuthCooldown()
                prefs.pinPcPublicKey("pc-nexus-1", pcEdPubB64)
                prefs.setHasRegisteredWithRelay(true)
            }
            repo = Remote296Repository(
                prefs = prefs,
                db = db,
                relayClient = relayClient,
                vault = vault,
                identityManager = identityMgr,
                scope = scope,
                clockMs = { clock.get() },
                listRequestTimeoutMs = 2_000L,
                postLaunchWindowWaitTimeoutMs = postLaunchWindowWaitTimeoutMs
            )
        }

        suspend fun establishSession(clearFrames: Boolean = true) {
            val sessionId = "sess-final-${System.nanoTime()}"
            activeSessionId = sessionId
            if (activeListener == null) {
                relayClient.connectSuspending(
                    ProtocolConfig.DEFAULT_RELAY_URL,
                    repo.identity.value.deviceId,
                    autoReconnect = false
                )
                delay(40L)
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
                    """{"type":"auth_challenge","nonce":"nonce-final-valid-16","connection_id":"c-final","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
                    """{"type":"device_list","devices":[{"device_id":"pc-nexus-1","device_name":"NEXUS-WORKSTATION","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
                )
                withTimeout(3_000L) {
                    repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-nexus-1" && it.isOnline } }
                }
            }

            val listener = activeListener!!
            val ws = fakeWs!!
            assertTrue(repo.connectToComputer("pc-nexus-1", "NexusStrongPass296!".toCharArray()).isSuccess)
            listener.onMessage(
                ws,
                """{"type":"connect_accepted","pc_id":"pc-nexus-1","pc_name":"NEXUS-WORKSTATION","pc_public_key":"$pcEdPubB64"}"""
            )
            val initWire = withTimeout(3_000L) {
                var found: JSONObject? = null
                while (found == null) {
                    found = sentFrames.lastOrNull { it.contains("auth.handshake.initiate") }?.let { JSONObject(it) }
                    if (found == null) delay(10L)
                }
                found
            }
            val initReqId = initWire.getJSONObject("payload").getString("request_id")
            val cliNonce = initWire.getJSONObject("payload").getString("client_nonce")

            val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val srvNonce = "srv-final-${System.nanoTime()}"
            val pcSig = Base64.toBase64String(
                AuthCryptoEngine.ed25519SignWithSeed(
                    pcEdSeed,
                    AuthCryptoEngine.pcHandshakeSignatureTranscript(
                        sessionId,
                        "pc-nexus-1",
                        repo.identity.value.deviceId,
                        pcKex.publicKeyBase64,
                        srvNonce,
                        cliNonce
                    )
                )
            )
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-nexus-1","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"$sessionId","pc_device_id":"pc-nexus-1","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"$srvNonce","pc_signature_b64":"$pcSig"},"error":null}}"""
            )
            val compWire = withTimeout(3_000L) {
                var found: JSONObject? = null
                while (found == null) {
                    found = sentFrames.lastOrNull { it.contains("auth.handshake.complete") }?.let { JSONObject(it) }
                    if (found == null) delay(10L)
                }
                found
            }
            val compPayload = compWire.getJSONObject("payload")
            val compReqId = compPayload.getString("request_id")
            val clientX25519Pub = compPayload.getString("client_x25519_pub_b64")
            val shared = pcKex.computeSharedSecret(Base64.decode(clientX25519Pub))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
                sharedSecret = shared,
                sessionId = sessionId,
                pcDeviceId = "pc-nexus-1",
                apkId = repo.identity.value.deviceId,
                pcX25519PubB64 = pcKex.publicKeyBase64,
                clientX25519PubB64 = clientX25519Pub,
                serverNonce = srvNonce,
                clientNonce = cliNonce
            )
            pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, sessionId)

            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-nexus-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"$sessionId","session_token":"tok-final","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED && it.sessionId == sessionId }
            }
            delay(80L)
            if (clearFrames) sentFrames.clear()
        }

        fun decryptAllOutgoingActions(): List<Pair<Long, JSONObject>> {
            val results = mutableListOf<Pair<Long, JSONObject>>()
            val c2pKey = SecretKeySpec(pcKeys.c2pKey, "AES")
            for (raw in sentFrames.toList()) {
                val obj = runCatching { JSONObject(raw) }.getOrNull() ?: continue
                if (obj.optString("type") != ProtocolConfig.MessageType.ENCRYPTED_MESSAGE) continue
                val envJson = obj.optJSONObject("payload") ?: continue
                val env = EncryptedEnvelopeData.fromJson(envJson) ?: continue
                if (env.sessionId != activeSessionId) continue
                val nonce = Base64.decode(env.nonceBase64)
                val ct = Base64.decode(env.ciphertextBase64)
                val aad = AuthCryptoEngine.buildAad(env.sessionId, env.direction, env.epoch, env.seq)
                    .toByteArray(StandardCharsets.UTF_8)
                val plain = runCatching {
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, c2pKey, GCMParameterSpec(128, nonce))
                    cipher.updateAAD(aad)
                    String(cipher.doFinal(ct), StandardCharsets.UTF_8)
                }.getOrNull() ?: continue
                results.add(env.seq to JSONObject(plain))
            }
            return results
        }

        fun deliverPcResponse(
            action: String,
            requestId: String,
            ok: Boolean,
            data: JSONObject = JSONObject(),
            errorCode: String? = null,
            errorMsg: String? = null
        ) {
            val inner = JSONObject().apply {
                put("protocol", ProtocolConfig.PROTOCOL_NAME)
                put("version", ProtocolConfig.PROTOCOL_VERSION)
                put("request_id", requestId)
                put("session_id", activeSessionId)
                put("action", action)
                put("ok", ok)
                if (ok) {
                    put("data", data)
                    put("error", JSONObject.NULL)
                } else {
                    put("data", JSONObject.NULL)
                    put("error", JSONObject().apply {
                        put("code", errorCode ?: "AGENT_ERROR")
                        put("message", errorMsg ?: "error")
                    })
                }
            }.toString()
            val env = pcChannel.encrypt(inner.toByteArray(StandardCharsets.UTF_8))
            val wire = JSONObject().apply {
                put("type", ProtocolConfig.MessageType.ENCRYPTED_MESSAGE)
                put("sender_id", "pc-nexus-1")
                put("payload", env.toJson())
            }.toString()
            activeListener!!.onMessage(fakeWs!!, wire)
        }

        fun deliverPcEvent(eventType: String, data: JSONObject) {
            val inner = JSONObject().apply {
                put("protocol", ProtocolConfig.PROTOCOL_NAME)
                put("version", ProtocolConfig.PROTOCOL_VERSION)
                put("type", "event")
                put("session_id", activeSessionId)
                put("event_type", eventType)
                put("data", data)
            }.toString()
            val env = pcChannel.encrypt(inner.toByteArray(StandardCharsets.UTF_8))
            val wire = JSONObject().apply {
                put("type", ProtocolConfig.MessageType.ENCRYPTED_MESSAGE)
                put("sender_id", "pc-nexus-1")
                put("payload", env.toJson())
            }.toString()
            activeListener!!.onMessage(fakeWs!!, wire)
        }

        fun close() {
            repo.shutdown()
            scope.cancel()
            db.close()
            prefsHandle.close()
        }
    }

    private fun buildSampleJpegBytes(width: Int = 80, height: Int = 60): ByteArray {
        val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bmp.eraseColor(android.graphics.Color.CYAN)
        val out = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.JPEG, 80, out)
        return out.toByteArray()
    }

    @Test
    fun appDiscovery_filtersNonRunningNoiseAndDeduplicatesDuplicatesWithoutHidingRunningApps() {
        val rawApps = listOf(
            RemoteRegisteredApp(
                appId = "unins000",
                name = "Uninstall App",
                path = """C:\Program Files\App\unins000.exe""",
                isAvailable = true,
                isRunning = false
            ),
            RemoteRegisteredApp(
                appId = "crashpad",
                name = "Crashpad Handler",
                path = """C:\App\crashpad_handler.exe""",
                isAvailable = true,
                isRunning = false
            ),
            RemoteRegisteredApp(
                appId = "temp_setup",
                name = "Temp Installer",
                path = """C:\Users\Darshan\AppData\Local\Temp\setup.exe""",
                isAvailable = true,
                isRunning = false
            ),
            // Running app matching noise keyword must NEVER be hidden
            RemoteRegisteredApp(
                appId = "running_updater",
                name = "Active Updater",
                path = """C:\Program Files\Tool\updater.exe""",
                isAvailable = true,
                isRunning = true,
                hwnd = 99911L
            ),
            // Duplicate shortcut pointing to the exact same clean exe + name
            RemoteRegisteredApp(
                appId = "vscode_user",
                name = "Visual Studio Code",
                path = """C:\Users\Darshan\AppData\Local\Programs\Microsoft VS Code\Code.exe""",
                isAvailable = true,
                isRunning = true,
                hwnd = 55110L
            ),
            RemoteRegisteredApp(
                appId = "vscode_machine",
                name = "Visual Studio Code",
                path = """C:\Users\Darshan\AppData\Local\Programs\Microsoft VS Code\Code.exe""",
                isAvailable = true,
                isRunning = false
            ),
            // Shared host executables (cmd / powershell) with distinct names MUST NOT collapse
            RemoteRegisteredApp(
                appId = "ps_dev",
                name = "Developer PowerShell",
                path = """C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe""",
                isAvailable = true,
                isRunning = false
            ),
            RemoteRegisteredApp(
                appId = "ps_admin",
                name = "Admin Console",
                path = """C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe""",
                isAvailable = true,
                isRunning = false
            )
        )

        val cleaned = AppCatalogValidation.deduplicateApps(
            AppCatalogValidation.filterNoiseApps(rawApps)
        )
        val ids = cleaned.map { it.appId }.toSet()

        assertFalse("unins000" in ids)
        assertFalse("crashpad" in ids)
        assertFalse("temp_setup" in ids)
        assertTrue("running_updater" in ids)
        assertTrue("ps_dev" in ids)
        assertTrue("ps_admin" in ids)
        assertEquals(1, cleaned.count { it.name == "Visual Studio Code" })
        assertTrue(cleaned.first { it.name == "Visual Studio Code" }.isRunning)
    }

    @Test
    fun launchRemoteApp_discoversDelayedHwndAndAutoStartsLiveStream() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val h = FinalTestHarness(ctx, postLaunchWindowWaitTimeoutMs = 2_000L)
        try {
            h.establishSession()

            val launchRes = h.repo.launchRemoteApp("notepad", openInViewer = true)
            assertTrue(launchRes.isSuccess)
            val launchReq = h.decryptAllOutgoingActions()
                .first { it.second.optString("action") == ProtocolConfig.InnerAction.APP_LAUNCH }
                .second.getString("request_id")

            // PC Agent replies initially without an HWND (window still initializing)
            h.deliverPcResponse(
                action = ProtocolConfig.InnerAction.APP_LAUNCH,
                requestId = launchReq,
                ok = true,
                data = JSONObject().apply {
                    put("app_id", "notepad")
                    put("app_name", "Notepad")
                    put("output_mode", "screenshot")
                    put("pid", 8412)
                }
            )

            withTimeout(2_000L) {
                h.repo.appOutputState.first { it?.executionStatus == "LAUNCHING" }
            }

            // Delayed app.state_changed delivers the newly created HWND
            h.deliverPcEvent(
                eventType = ProtocolConfig.EventType.APP_STATE_CHANGED,
                data = JSONObject().apply {
                    put("app_id", "notepad")
                    put("app_name", "Notepad")
                    put("is_running", true)
                    put("hwnd", 772200L)
                    put("pid", 8412)
                }
            )

            val attached = withTimeout(2_000L) {
                h.repo.appOutputState.first { it?.hwnd == 772200L && it.isLiveStreaming }
            }
            assertEquals("STREAMING", attached?.executionStatus)

            val streamStartAction = withTimeout(2_000L) {
                var found: JSONObject? = null
                while (found == null) {
                    found = h.decryptAllOutgoingActions()
                        .map { it.second }
                        .firstOrNull {
                            it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_START &&
                                it.optJSONObject("payload")?.optString("stream_mode") == "window" &&
                                it.optJSONObject("payload")?.optLong("hwnd") == 772200L
                        }
                    if (found == null) delay(15L)
                }
                found
            }
            assertNotNull(streamStartAction)
            val actions = h.decryptAllOutgoingActions().map { it.second }
            assertTrue(actions.any {
                it.optString("action") == ProtocolConfig.InnerAction.APP_FOCUS &&
                    it.optJSONObject("payload")?.optLong("hwnd") == 772200L
            })
        } finally {
            h.close()
        }
    }

    @Test
    fun launchRemoteApp_timeoutWithoutWindowReportsUnavailableHonesty() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val h = FinalTestHarness(ctx, postLaunchWindowWaitTimeoutMs = 500L)
        try {
            h.establishSession()
            h.repo.launchRemoteApp("calc", openInViewer = true)
            val launchReq = h.decryptAllOutgoingActions()
                .first { it.second.optString("action") == ProtocolConfig.InnerAction.APP_LAUNCH }
                .second.getString("request_id")

            h.deliverPcResponse(
                action = ProtocolConfig.InnerAction.APP_LAUNCH,
                requestId = launchReq,
                ok = true,
                data = JSONObject().apply {
                    put("app_id", "calc")
                    put("app_name", "Calculator")
                    put("output_mode", "screenshot")
                }
            )

            // Wait for 500ms timeout to expire cleanly
            val finalState = withTimeout(3_000L) {
                h.repo.appOutputState.first { it?.executionStatus == "UNAVAILABLE" }
            }
            assertFalse(finalState!!.isLiveStreaming)
            assertNull(finalState.hwnd)
            assertNotNull(finalState.windowUnavailableReason)
        } finally {
            h.close()
        }
    }

    @Test
    fun executeProjectCommand_blocksPcSentinelForCommandRun_andGuidesShellCommands() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val h = FinalTestHarness(ctx)
        try {
            h.establishSession()
            h.repo.selectProject(ProtocolConfig.DEFAULT_PC_PROJECT)

            val runRes = h.repo.executeProjectCommand("git_status")
            assertTrue(runRes.isFailure)
            assertTrue(runRes.exceptionOrNull()?.message.orEmpty().contains("Project not registered", ignoreCase = true))

            // Ensure ZERO command.run packets were transmitted with __pc__
            val outgoing = h.decryptAllOutgoingActions().map { it.second.optString("action") }
            assertFalse(ProtocolConfig.InnerAction.COMMAND_RUN in outgoing)

            // Verify shell commands give clear Interactive PowerShell/CMD guidance
            val shellRes = h.repo.resolveCommandCategoryAndArgs("ls -la")
            assertTrue(shellRes.isFailure)
            val shellMsg = shellRes.exceptionOrNull()?.message.orEmpty()
            assertTrue(shellMsg.contains("Invalid command", ignoreCase = true))
            assertTrue(shellMsg.contains("Interactive", ignoreCase = true))

            // Verify file operations still accept __pc__
            h.repo.browseDirectory(".")
            val fileListReq = withTimeout(2_000L) {
                var found: JSONObject? = null
                while (found == null) {
                    found = h.decryptAllOutgoingActions()
                        .lastOrNull { it.second.optString("action") == ProtocolConfig.InnerAction.FILE_LIST }
                        ?.second
                    if (found == null) delay(10L)
                }
                found
            }
            assertEquals(ProtocolConfig.DEFAULT_PC_PROJECT, fileListReq.getJSONObject("payload").getString("project_name"))
        } finally {
            h.close()
        }
    }

    @Test
    fun windowStreamMetricsAndScrollAction_routeThroughWindowPipelineAndHwnd() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val h = FinalTestHarness(ctx)
        try {
            h.establishSession()
            h.repo.openAppOutput(
                app = RemoteRegisteredApp(
                    appId = "vscode",
                    name = "VS Code",
                    outputType = AppOutputMode.SCREENSHOT,
                    isAvailable = true,
                    isRunning = true,
                    hwnd = 334455L
                ),
                window = RemoteWindowInfo(
                    id = "334455",
                    hwnd = 334455L,
                    title = "VS Code",
                    processName = "Code.exe",
                    left = 100,
                    top = 50,
                    width = 1280,
                    height = 800
                )
            )
            withTimeout(2_000L) {
                h.repo.appOutputState.first { it?.isLiveStreaming == true && it.hwnd == 334455L }
            }

            // Deliver encrypted screen.frame targeting window stream
            val jpegB64 = Base64.toBase64String(buildSampleJpegBytes(120, 80))
            h.deliverPcEvent(
                eventType = ProtocolConfig.EventType.SCREEN_FRAME,
                data = JSONObject().apply {
                    put("frame_id", "win-frame-1")
                    put("stream_mode", "window")
                    put("hwnd", 334455L)
                    put("width", 120)
                    put("height", 80)
                    put("sequence", 1L)
                    put("format", "JPEG")
                    put("frame_base64", jpegB64)
                }
            )

            val metrics = withTimeout(2_000L) {
                h.repo.windowFramePipelineMetrics.first { it.renderedFrames >= 1L }
            }
            assertTrue(metrics.renderedFrames >= 1L)
            assertTrue(metrics.avgDecryptValidationMs > 0.0)

            // Send window scroll and ack
            var scrollRes: WindowInputResult? = null
            coroutineScope {
                val job = launch(Dispatchers.IO) {
                    scrollRes = h.repo.sendAppWindowScroll(334455L, "vscode", deltaYNotches = -4, deltaXNotches = 1)
                }
                val scrollReq = withTimeout(2_000L) {
                    var found: JSONObject? = null
                    while (found == null) {
                        found = h.decryptAllOutgoingActions()
                            .lastOrNull { it.second.optString("action") == ProtocolConfig.InnerAction.MOUSE_SCROLL }
                            ?.second
                        if (found == null) delay(10L)
                    }
                    found
                }
                val p = scrollReq.getJSONObject("payload")
                assertEquals(334455L, p.getLong("expected_hwnd"))
                assertEquals(-4, p.getInt("delta_y"))
                assertEquals(1, p.getInt("delta_x"))
                h.deliverPcResponse(ProtocolConfig.InnerAction.MOUSE_SCROLL, scrollReq.getString("request_id"), ok = true)
                job.join()
            }
            assertTrue(scrollRes?.ok == true)
        } finally {
            h.close()
        }
    }

    @Test
    fun zoomedCoordinateMapping_andAnsiStripper_workAccurately() {
        val mapping = DesktopCoordinateMapper.mapTouchToWindow(
            touchX = 500f,
            touchY = 500f,
            viewportWidth = 1000f,
            viewportHeight = 1000f,
            imageWidth = 1000,
            imageHeight = 1000,
            windowLeft = 200,
            windowTop = 100,
            windowWidth = 1000,
            windowHeight = 1000,
            zoom = 2.0f,
            panX = 0f,
            panY = 0f
        )
        assertNotNull(mapping)
        assertEquals(500, mapping!!.windowX)
        assertEquals(500, mapping.windowY)
        assertEquals(700, mapping.screenX)
        assertEquals(600, mapping.screenY)

        val cleaned = stripTerminalAnsiCodes("\u001B[32mPASS\u001B[0m\r\n\u001B]0;PowerShell\u0007C:\\Users\\Darshan H V>")
        assertEquals("PASS\nC:\\Users\\Darshan H V>", cleaned)
    }

    @Test
    fun terminalScreen_disablesRunButtonForPcSentinel_andQuickShellChipsWork() {
        val sentShellInputs = mutableListOf<String>()
        var activeInteractive by mutableStateOf(false)

        composeRule.setContent {
            Remote296Theme {
                TerminalScreen(
                    uiState = Remote296UiState(
                        settings = AppSettings(selectedDeviceId = "pc-nexus-1"),
                        relayState = RelayConnectionState.CONNECTED,
                        security = SecuritySessionState(
                            isRegisteredWithRelay = true,
                            authStatus = AuthStatus.AUTHENTICATED,
                            sessionStatus = SessionCryptoStatus.ESTABLISHED,
                            sessionId = "sess-term-ui"
                        ),
                        devices = listOf(
                            DeviceEntity(
                                deviceId = "pc-nexus-1",
                                name = "NEXUS-WORKSTATION",
                                platform = "windows",
                                isOnline = true,
                                isPaired = true,
                                lastSeenMs = 1_760_000_000_000L,
                                remoteEnabled = true,
                                availabilityStatus = "available"
                            )
                        ),
                        selectedProjectName = ProtocolConfig.DEFAULT_PC_PROJECT,
                        projects = emptyList(),
                        interactiveTerminalState = InteractiveTerminalState(
                            sessionId = if (activeInteractive) "term-1" else null,
                            shell = "powershell",
                            cwd = if (activeInteractive) ProtocolConfig.DEFAULT_TERMINAL_CWD else "",
                            status = if (activeInteractive) "RUNNING" else "IDLE"
                        )
                    ),
                    onRunCommand = {},
                    onCancelCommand = {},
                    onClearHistory = {},
                    onNavigateToDashboard = {},
                    onSendInteractiveTerminalInput = { sentShellInputs.add(it) }
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("terminal_no_project_banner").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_run_button").assertIsNotEnabled()

        composeRule.runOnUiThread { activeInteractive = true }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("terminal_interactive_quick_ls").performScrollTo().performClick()
        assertEquals(listOf("ls"), sentShellInputs)
    }

    @Test
    fun liveAppScreen_supportsOrientationCycleZoomResetAndCollapsibleShortcuts() {
        val bmp = Bitmap.createBitmap(800, 600, Bitmap.Config.ARGB_8888).asImageBitmap()
        val frameFlow = MutableStateFlow<DecodedDesktopFrame?>(
            DecodedDesktopFrame(
                frameId = "f-1",
                bitmap = bmp,
                widthPx = 800,
                heightPx = 600,
                monitorId = "0",
                sequenceOrder = 1L,
                isDelta = false,
                decodeTimeMs = 4L,
                payloadBytes = 4096,
                updatedAtMs = 1L,
                targetHwnd = 9001L
            )
        )
        var textShouldSucceed = false
        val sentTexts = mutableListOf<String>()

        composeRule.setContent {
            Remote296Theme {
                LiveAppScreen(
                    outputState = AppOutputViewerState(
                        appId = "vscode",
                        appName = "Visual Studio Code",
                        hwnd = 9001L,
                        mode = AppOutputMode.SCREENSHOT,
                        isLiveStreaming = true,
                        screenshotWidthPx = 800,
                        screenshotHeightPx = 600
                    ),
                    isSessionActive = true,
                    renderedFrameFlow = frameFlow,
                    onEnterLiveApp = {},
                    onExitLiveApp = {},
                    onRefreshSnapshot = {},
                    onTouchWindow = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowText = { _, _, txt, cb ->
                        sentTexts.add(txt)
                        if (textShouldSucceed) {
                            cb(WindowInputResult(ok = true))
                        } else {
                            cb(WindowInputResult(ok = false, errorMessage = "Focus lost"))
                        }
                    },
                    onSendWindowKeyPress = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowKeyRelease = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowShortcut = { _, _, _, cb -> cb(WindowInputResult(ok = true)) }
                )
            }
        }

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_orientation_toggle").assertTextContains("Auto")
        composeRule.onNodeWithTag("live_app_orientation_toggle").performClick()
        composeRule.onNodeWithTag("live_app_orientation_toggle").assertTextContains("Port")
        composeRule.onNodeWithTag("live_app_orientation_toggle").performClick()
        composeRule.onNodeWithTag("live_app_orientation_toggle").assertTextContains("Land")

        composeRule.onNodeWithTag("live_app_zoom_reset").assertTextContains("1.0x")
        composeRule.onNodeWithTag("live_app_zoom_in").performClick()
        composeRule.onNodeWithTag("live_app_zoom_reset").assertTextContains("1.5x")
        composeRule.onNodeWithTag("live_app_zoom_reset").performClick()
        composeRule.onNodeWithTag("live_app_zoom_reset").assertTextContains("1.0x")

        composeRule.onNodeWithTag("live_app_keyboard_toggle").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_shortcuts_toggle").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_shortcut_ctrl_a").performScrollTo().assertIsDisplayed()

        // Collapse shortcuts -> Ctrl+A hides, Essential Enter stays visible
        composeRule.onNodeWithTag("live_app_shortcuts_toggle").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_key_enter").performScrollTo().assertIsDisplayed()

        // Preserve text on failure, clear ONLY on success
        composeRule.onNodeWithTag("live_app_text_input").performTextInput("npm test")
        composeRule.onNodeWithTag("live_app_send_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_keyboard_error").assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_text_input").assertTextContains("npm test")

        textShouldSucceed = true
        composeRule.onNodeWithTag("live_app_send_button").performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("npm test", "npm test"), sentTexts)
    }

    @Test
    fun appOutputViewerScreen_rendersLaunchingStateAndWindowSwitcher() {
        composeRule.setContent {
            Remote296Theme {
                AppOutputViewerScreen(
                    outputState = AppOutputViewerState(
                        appId = "vscode",
                        appName = "Visual Studio Code",
                        hwnd = null,
                        mode = AppOutputMode.SCREENSHOT,
                        executionStatus = "LAUNCHING",
                        statusNote = "Waiting for Visual Studio Code window on PC..."
                    ),
                    isSessionActive = true,
                    onRefreshScreenshot = {},
                    onCancelTask = {},
                    onCloseViewer = {},
                    matchingWindows = listOf(
                        RemoteWindowInfo(id = "1", hwnd = 101L, title = "Workspace A"),
                        RemoteWindowInfo(id = "2", hwnd = 202L, title = "Workspace B")
                    )
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("app_output_launching_state").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("app_output_window_switcher").performScrollTo().assertIsDisplayed()
    }
}
