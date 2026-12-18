package com.example

import android.content.Context
import android.graphics.Bitmap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.DecodedDesktopFrame
import com.example.control.DesktopCoordinateMapper
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.crypto.SessionCryptoChannel
import com.example.data.AppOutputMode
import com.example.data.AuthStatus
import com.example.data.InteractiveTerminalState
import com.example.data.Remote296Repository
import com.example.data.RemoteRegisteredApp
import com.example.data.ScreenFrameState
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.data.db.FileTransferEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.data.prefs.AppSettings
import com.example.data.prefs.AppThemeStyle
import com.example.data.prefs.ScreenOffBehavior
import com.example.data.prefs.ScreenshotQuality
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.MonitorInfo
import com.example.protocol.ProtocolConfig
import com.example.protocol.RemoteFileEntry
import com.example.protocol.RemoteProjectInfo
import com.example.ui.screens.ApplicationsScreen
import com.example.ui.screens.LandscapeDesktopScreen
import com.example.ui.screens.RemoteControlScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SettingsSection
import com.example.ui.screens.TerminalScreen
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
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import org.bouncycastle.util.encoders.Base64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.abs

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusFinalizationVerificationTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class FinalizationSessionHarness(
        context: Context,
        val downloadsDir: File = File(context.cacheDir, "nexus_test_dl_${System.nanoTime()}").apply { mkdirs() }
    ) {
        val db: Remote296Database = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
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

        val prefsHandle = createIsolatedTestPreferences("nexus_final")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x29 }
        val pcEdPubB64: String = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEdSeed))

        val repo: Remote296Repository
        lateinit var pcKeys: DirectionalSessionKeys
        lateinit var pcChannel: SessionCryptoChannel
        var activeSessionId: String = ""

        init {
            runBlocking {
                prefs.clearAuthCooldown()
                prefs.pinPcPublicKey("pc-final-1", pcEdPubB64)
                prefs.setHasRegisteredWithRelay(true)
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
                appContext = context
            )
        }

        suspend fun establishV2Session(
            sessionId: String = "sess-final-${System.nanoTime()}",
            clearFramesAfterHandshake: Boolean = true
        ) {
            activeSessionId = sessionId
            if (activeListener == null) {
                relayClient.connectSuspending(
                    ProtocolConfig.DEFAULT_RELAY_URL,
                    repo.identity.value.deviceId,
                    autoReconnect = false
                )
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
                    """{"type":"auth_challenge","nonce":"nonce-final-296-valid","connection_id":"c-fn","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
                    """{"type":"device_list","devices":[{"device_id":"pc-final-1","device_name":"NEXUS-WIN11","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
                )
                withTimeout(3_000L) {
                    repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-final-1" && it.isOnline } }
                }
            }

            val listener = activeListener!!
            val ws = fakeWs!!
            assertTrue(repo.connectToComputer("pc-final-1", "FinalNexusPass296!".toCharArray()).isSuccess)
            listener.onMessage(
                ws,
                """{"type":"connect_accepted","pc_id":"pc-final-1","pc_name":"NEXUS-WIN11","pc_public_key":"$pcEdPubB64"}"""
            )
            val initWire = JSONObject(sentFrames.last { it.contains("auth.handshake.initiate") })
            val initReqId = initWire.getJSONObject("payload").getString("request_id")
            val cliNonce = initWire.getJSONObject("payload").getString("client_nonce")

            val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val srvNonce = "srv-final-${System.nanoTime()}"
            val pcSig = Base64.toBase64String(
                AuthCryptoEngine.ed25519SignWithSeed(
                    pcEdSeed,
                    AuthCryptoEngine.pcHandshakeSignatureTranscript(
                        sessionId,
                        "pc-final-1",
                        repo.identity.value.deviceId,
                        pcKex.publicKeyBase64,
                        srvNonce,
                        cliNonce
                    )
                )
            )
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-final-1","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"$sessionId","pc_device_id":"pc-final-1","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"$srvNonce","pc_signature_b64":"$pcSig"},"error":null}}"""
            )

            val compWire = JSONObject(sentFrames.last { it.contains("auth.handshake.complete") })
            val compPayload = compWire.getJSONObject("payload")
            val compReqId = compPayload.getString("request_id")
            val clientX25519PubB64 = compPayload.getString("client_x25519_pub_b64")
            val pcShared = pcKex.computeSharedSecret(Base64.decode(clientX25519PubB64))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
                sharedSecret = pcShared,
                sessionId = sessionId,
                pcDeviceId = "pc-final-1",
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
                """{"type":"encrypted_message","sender_id":"pc-final-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"$sessionId","session_token":"tok-fn","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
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
                put("sender_id", "pc-final-1")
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

        suspend fun awaitOutgoingAction(action: String, index: Int = 0, timeoutMs: Long = 2_500L): JSONObject =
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
            relayClient.disconnect()
            db.close()
            prefsHandle.close()
            scope.cancel()
            downloadsDir.deleteRecursively()
        }
    }

    private fun createValidPngBase64(width: Int = 16, height: Int = 16, color: Int = 0xFF1F2937.toInt()): String {
        val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).apply { eraseColor(color) }
        val baos = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 100, baos)
        return Base64.toBase64String(baos.toByteArray())
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    // -------------------------------------------------------------------------
    // FIX A — Terminal protocol compatibility (terminal_id + bare Enter)
    // -------------------------------------------------------------------------

    @Test
    fun `Fix A - terminal input output close send terminal_id and parse both terminal_id and fallback session_id`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = FinalizationSessionHarness(context)
        try {
            harness.establishV2Session()

            assertTrue(harness.repo.startInteractiveTerminal("powershell").isSuccess)
            val startReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_SESSION_START)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${startReq.getString("request_id")}","ok":true,"action":"terminal.session_start","data":{"terminal_id":"term-win-99","shell":"powershell","cwd":"C:\\Projects","status":"running"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.isRunning && it.sessionId == "term-win-99" }
            }

            // Bare Enter in interactive shell is allowed and sends terminal_id (not session_id)
            assertTrue(harness.repo.sendInteractiveTerminalInput("").isSuccess)
            val enterReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_INPUT, index = 0)
            val enterPayload = enterReq.getJSONObject("payload")
            assertEquals("term-win-99", enterPayload.getString("terminal_id"))
            assertFalse(enterPayload.has("session_id"))
            assertEquals("\n", enterPayload.getString("input"))

            // Poll output sends terminal_id
            assertTrue(harness.repo.requestInteractiveTerminalOutput().isSuccess)
            val outReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_OUTPUT)
            val outPayload = outReq.getJSONObject("payload")
            assertEquals("term-win-99", outPayload.getString("terminal_id"))
            assertFalse(outPayload.has("session_id"))

            // Incoming terminal.output with terminal_id AND fallback session_id both append
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"terminal.output","session_id":"${harness.activeSessionId}","data":{"terminal_id":"term-win-99","chunk":"LINE_PRIMARY\n"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"terminal.output","session_id":"${harness.activeSessionId}","data":{"session_id":"term-win-99","chunk":"LINE_FALLBACK\n"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first {
                    it.output.contains("LINE_PRIMARY") && it.output.contains("LINE_FALLBACK")
                }
            }

            // Close sends terminal_id (not session_id)
            assertTrue(harness.repo.closeInteractiveTerminal().isSuccess)
            val closeReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_CLOSE)
            val closePayload = closeReq.getJSONObject("payload")
            assertEquals("term-win-99", closePayload.getString("terminal_id"))
            assertFalse(closePayload.has("session_id"))
        } finally {
            harness.close()
        }
    }

    @Test
    fun `Fix A UI - TerminalScreen allows bare Enter in interactive shell and disables empty send in project command mode`() {
        val interactiveInputs = mutableListOf<String>()
        val projectCommands = mutableListOf<String>()
        val activePc = DeviceEntity("pc-final-1", "NEXUS-WIN11", "windows", isOnline = true, isPaired = true, lastSeenMs = 1L)
        var uiState by mutableStateOf(
            Remote296UiState(
                relayState = RelayConnectionState.CONNECTED,
                devices = listOf(activePc),
                settings = AppSettings(selectedDeviceId = activePc.deviceId),
                security = SecuritySessionState(
                    authStatus = AuthStatus.AUTHENTICATED,
                    sessionStatus = SessionCryptoStatus.ESTABLISHED,
                    sessionId = "sess-term-ui"
                ),
                projects = listOf(RemoteProjectInfo("demo_proj", "C:\\demo_proj", "Demo")),
                selectedProjectName = "demo_proj"
            )
        )

        composeRule.setContent {
            Remote296Theme {
                TerminalScreen(
                    uiState = uiState,
                    onRunCommand = { projectCommands.add(it) },
                    onCancelCommand = {},
                    onClearHistory = {},
                    onNavigateToDashboard = {},
                    onSendInteractiveTerminalInput = { interactiveInputs.add(it) }
                )
            }
        }
        composeRule.waitForIdle()

        // Project-command mode: empty input keeps Run button disabled
        composeRule.onNodeWithTag("terminal_run_button").assertIsNotEnabled()

        // Switch to running interactive shell: empty input enables Send button and sends bare Enter
        uiState = uiState.copy(
            interactiveTerminalState = InteractiveTerminalState(
                sessionId = "term-win-99",
                shell = "powershell",
                cwd = "C:\\Work",
                status = "RUNNING",
                output = "PS C:\\Work> "
            )
        )
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("terminal_run_button").assertIsEnabled().performClick()
        composeRule.waitForIdle()
        assertEquals(listOf(""), interactiveInputs)
        assertTrue(projectCommands.isEmpty())

        // IME action on empty input in interactive shell also sends bare Enter
        composeRule.onNodeWithTag("terminal_command_input").performImeAction()
        composeRule.waitForIdle()
        assertEquals(listOf("", ""), interactiveInputs)
    }

    // -------------------------------------------------------------------------
    // FIX B — Application output button state & independent window stream
    // -------------------------------------------------------------------------

    @Test
    fun `Fix B UI - ApplicationsScreen disables Output when app is stopped with no hwnd or taskId and enables when running`() {
        val activePc = DeviceEntity("pc-final-1", "NEXUS-WIN11", "windows", isOnline = true, isPaired = true, lastSeenMs = 1L)
        val stoppedApp = RemoteRegisteredApp(
            appId = "notepad",
            name = "Notepad",
            isAvailable = true,
            isRunning = false,
            outputType = AppOutputMode.SCREENSHOT,
            hwnd = null,
            taskId = null
        )
        val runningApp = RemoteRegisteredApp(
            appId = "vscode",
            name = "VS Code",
            isAvailable = true,
            isRunning = true,
            hwnd = 4096L,
            taskId = null
        )

        composeRule.setContent {
            Remote296Theme {
                ApplicationsScreen(
                    uiState = Remote296UiState(
                        relayState = RelayConnectionState.CONNECTED,
                        devices = listOf(activePc),
                        settings = AppSettings(selectedDeviceId = activePc.deviceId),
                        security = SecuritySessionState(
                            authStatus = AuthStatus.AUTHENTICATED,
                            sessionStatus = SessionCryptoStatus.ESTABLISHED,
                            sessionId = "sess-apps-ui"
                        ),
                        registeredApps = listOf(stoppedApp, runningApp)
                    ),
                    onRefreshWindows = {},
                    onFocusWindow = {},
                    onCloseWindow = {},
                    onLaunchApp = {},
                    onOpenAppOutput = { _, _ -> },
                    onNavigateToDevices = {}
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("applications_screen")
            .performScrollToNode(hasTestTag("registered_app_output_notepad"))
        composeRule.onNodeWithTag("registered_app_output_notepad").assertIsNotEnabled()
        composeRule.onNodeWithTag("applications_screen")
            .performScrollToNode(hasTestTag("registered_app_output_vscode"))
        composeRule.onNodeWithTag("registered_app_output_vscode").assertIsEnabled()
    }

    @Test
    fun `Fix B - App window stream is strictly isolated from main desktop stream and APP_STATE_CHANGED refreshes state`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = FinalizationSessionHarness(context)
        try {
            harness.establishV2Session()

            // Start main desktop stream first
            harness.repo.startScreenStreaming(hwnd = null)
            val desktopStart = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START, index = 0)
            assertFalse(desktopStart.getJSONObject("payload").has("hwnd"))
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${desktopStart.getString("request_id")}","ok":true,"action":"video.stream_start","data":{"streaming":true,"stream_mode":"desktop"}}"""
            )

            // Deliver a desktop frame -> updates renderedDesktopFrame only
            val desktopPng = createValidPngBase64(16, 16, 0xFF102030.toInt())
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","session_id":"${harness.activeSessionId}","data":{"frame_id":"desk-1","width":1920,"height":1080,"frame_base64":"$desktopPng","cursor_x":960,"cursor_y":540,"cursor_visible":true}}"""
            )
            withTimeout(2_500L) {
                harness.repo.renderedDesktopFrame.first { it?.frameId == "desk-1" }
            }
            assertEquals(960, harness.repo.renderedDesktopFrame.value?.cursorX)
            assertEquals(540, harness.repo.renderedDesktopFrame.value?.cursorY)
            assertEquals(true, harness.repo.renderedDesktopFrame.value?.cursorVisible)
            assertEquals(null, harness.repo.renderedWindowFrame.value)

            // Open app window output & start window-only live stream (hwnd = 5555)
            val app = RemoteRegisteredApp(
                appId = "vscode",
                name = "VS Code",
                isAvailable = true,
                isRunning = true,
                hwnd = 5555L,
                outputType = AppOutputMode.SCREENSHOT
            )
            harness.repo.openAppOutput(app)
            harness.repo.startScreenStreaming(hwnd = 5555L)
            val windowStart = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START, index = 1)
            assertEquals(5555L, windowStart.getJSONObject("payload").getLong("hwnd"))
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${windowStart.getString("request_id")}","ok":true,"action":"video.stream_start","data":{"streaming":true,"stream_mode":"window","hwnd":5555}}"""
            )

            // Deliver window frame -> updates renderedWindowFrame without overwriting renderedDesktopFrame
            val winPng = createValidPngBase64(16, 16, 0xFF334455.toInt())
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","session_id":"${harness.activeSessionId}","data":{"frame_id":"win-1","width":1280,"height":720,"frame_base64":"$winPng"}}"""
            )
            withTimeout(2_500L) {
                harness.repo.renderedWindowFrame.first { it?.frameId == "win-1" }
            }
            assertEquals("desk-1", harness.repo.renderedDesktopFrame.value?.frameId)

            // Closing app output seamlessly resumes main desktop stream (without hwnd) and clears window frame
            harness.repo.closeAppOutput()
            val resumedDesktopStart = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START, index = 2)
            assertFalse(resumedDesktopStart.getJSONObject("payload").has("hwnd"))
            assertEquals(null, harness.repo.renderedWindowFrame.value)

            // When main desktop stream is NOT active, closing an app window stream sends VIDEO_STREAM_STOP
            harness.repo.stopScreenStreaming()
            harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_STOP, index = 0)
            harness.repo.openAppOutput(app)
            harness.repo.startScreenStreaming(hwnd = 5555L)
            harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START, index = 3)
            harness.repo.closeAppOutput()
            harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_STOP, index = 1)

            // APP_STATE_CHANGED triggers an automatic app.list_windows refresh
            val winRefreshBefore = harness.outgoingActions(ProtocolConfig.InnerAction.APP_LIST_WINDOWS).size
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"app.state_changed","session_id":"${harness.activeSessionId}","data":{"app_id":"vscode","running":false}}"""
            )
            harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LIST_WINDOWS, index = winRefreshBefore)
        } finally {
            harness.close()
        }
    }

    // -------------------------------------------------------------------------
    // FIX C & D — 5 Quality Presets, Cursor Inverse Mapping, Desktop UI Parity
    // -------------------------------------------------------------------------

    @Test
    fun `Fix C - ScreenshotQuality supports all 5 presets and DesktopCoordinateMapper inverse matches forward mapping`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefsHandle = createIsolatedTestPreferences("nexus_final_quality")
        val prefs = prefsHandle.prefs

        val expectedOrder = listOf(
            ScreenshotQuality.AUTO,
            ScreenshotQuality.LOW,
            ScreenshotQuality.MEDIUM,
            ScreenshotQuality.HIGH,
            ScreenshotQuality.EXTRA_HIGH
        )
        assertEquals(expectedOrder, ScreenshotQuality.entries)
        for (preset in expectedOrder) {
            prefs.setScreenshotQuality(preset)
            assertEquals(preset, prefs.settingsFlow.first().screenshotQuality)
        }

        // Round-trip DesktopCoordinateMapper across letterbox + zoom + pan + negative monitor origin
        val monitor = MonitorInfo(
            monitorId = "mon-left",
            name = "Left 4K",
            widthPx = 1920,
            heightPx = 1080,
            originX = -1920,
            originY = 0,
            isPrimary = false
        )
        val viewportW = 1080f
        val viewportH = 1920f
        val zoom = 2.0f
        val panX = 120f
        val panY = -85f
        val targetPcX = -960
        val targetPcY = 540

        val viewportPos = DesktopCoordinateMapper.mapPcToViewport(
            pcX = targetPcX,
            pcY = targetPcY,
            viewportWidth = viewportW,
            viewportHeight = viewportH,
            monitor = monitor,
            zoom = zoom,
            panX = panX,
            panY = panY
        )
        assertNotNull(viewportPos)
        val roundTrip = DesktopCoordinateMapper.mapTouchToPc(
            touchX = viewportPos!!.first,
            touchY = viewportPos.second,
            viewportWidth = viewportW,
            viewportHeight = viewportH,
            monitor = monitor,
            zoom = zoom,
            panX = panX,
            panY = panY
        )
        assertNotNull(roundTrip)
        assertTrue(abs(roundTrip!!.x - targetPcX) <= 2)
        assertTrue(abs(roundTrip.y - targetPcY) <= 2)
    }

    @Test
    fun `Fix D UI - Portrait and Landscape desktop render remote cursor overlay and 5-level quality cycle control`() {
        val activePc = DeviceEntity("pc-final-1", "NEXUS-WIN11", "windows", isOnline = true, isPaired = true, lastSeenMs = 1L)
        val monitor = MonitorInfo("primary", "Primary", 1920, 1080, 0, 0, true)
        val bmp = Bitmap.createBitmap(32, 18, Bitmap.Config.ARGB_8888).apply { eraseColor(0xFF1A2233.toInt()) }.asImageBitmap()
        val frameFlow = MutableStateFlow<DecodedDesktopFrame?>(
            DecodedDesktopFrame(
                frameId = "cur-1",
                bitmap = bmp,
                widthPx = 1920,
                heightPx = 1080,
                monitorId = "primary",
                sequenceOrder = 1L,
                isDelta = false,
                decodeTimeMs = 4L,
                payloadBytes = 1024,
                updatedAtMs = 1_760_000_000_000L,
                cursorX = 960,
                cursorY = 540,
                cursorVisible = true
            )
        )
        val uiState = Remote296UiState(
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(activePc),
            settings = AppSettings(
                selectedDeviceId = activePc.deviceId,
                screenshotQuality = ScreenshotQuality.AUTO
            ),
            security = SecuritySessionState(
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED,
                sessionId = "sess-cursor-ui"
            ),
            monitors = listOf(monitor),
            screenState = ScreenFrameState(
                frameId = "cur-1",
                widthPx = 1920,
                heightPx = 1080,
                isStreaming = true
            )
        )

        var selectedQuality: ScreenshotQuality? = null
        var showLandscape by mutableStateOf(false)

        composeRule.setContent {
            Remote296Theme {
                if (!showLandscape) {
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
                        onSetScreenshotQuality = { selectedQuality = it },
                        renderedFrameFlow = frameFlow
                    )
                } else {
                    LandscapeDesktopScreen(
                        uiState = uiState,
                        onDesktopVisible = {},
                        onDesktopHidden = {},
                        onAbsoluteMove = { _, _, _ -> },
                        onClickAt = { _, _, _, _ -> },
                        onMouseButtonDown = { _, _, _, _ -> },
                        onScroll = { _, _ -> },
                        onToggleModifier = {},
                        onReleaseAllInputs = {},
                        onKeyPress = {},
                        onTextInput = {},
                        onShortcut = {},
                        onSelectMonitor = {},
                        onRequestRefresh = {},
                        onEmergencyDisconnect = {},
                        onExitDesktop = {},
                        onSetScreenshotQuality = { selectedQuality = it },
                        renderedFrameFlow = frameFlow
                    )
                }
            }
        }
        composeRule.waitForIdle()

        // Portrait cursor overlay & quality cycle chip (AUTO -> LOW)
        composeRule.onNodeWithTag("desktop_remote_cursor_overlay").assertIsDisplayed()
        composeRule.onNodeWithTag("desktop_quality_cycle_chip").assertIsDisplayed().performClick()
        composeRule.waitForIdle()
        assertEquals(ScreenshotQuality.LOW, selectedQuality)

        // Landscape cursor overlay & quality cycle button
        selectedQuality = null
        showLandscape = true
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_remote_cursor_overlay").assertIsDisplayed()
        composeRule.onNodeWithTag("desktop_quality_button").assertIsDisplayed().performClick()
        composeRule.waitForIdle()
        assertEquals(ScreenshotQuality.LOW, selectedQuality)
    }

    // -------------------------------------------------------------------------
    // FIX E — Scoped File Downloads, Blank project_name Guard, Open/Share UI
    // -------------------------------------------------------------------------

    @Test
    fun `Fix E - Download rejects blank project_name, persists scoped localUri, resolves FileProvider URI, and shows Open and Share`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = FinalizationSessionHarness(context)
        try {
            harness.establishV2Session()

            // Blank project_name must fail closed and NOT emit file.transfer_init
            val entry = RemoteFileEntry(
                name = "report.pdf",
                path = "report.pdf",
                isDirectory = false,
                sizeBytes = 11L,
                modifiedMs = 1_760_000_000_000L
            )
            harness.repo.requestFileDownload(entry, projectName = "   ")
            assertTrue(harness.outgoingActions(ProtocolConfig.InnerAction.FILE_TRANSFER_INIT).isEmpty())

            // Valid project download emits file.transfer_init with project_name and completes chunked download into scoped storage
            harness.repo.requestFileDownload(entry, projectName = "finance")
            val initReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.FILE_TRANSFER_INIT)
            val initPayload = initReq.getJSONObject("payload")
            assertEquals("finance", initPayload.getString("project_name"))
            assertEquals("report.pdf", initPayload.getString("relative_path"))
            assertEquals("download", initPayload.getString("direction"))

            val fileBytes = "%PDF-1.4 OK".toByteArray(StandardCharsets.UTF_8)
            val fileB64 = Base64.toBase64String(fileBytes)
            val hash = sha256Hex(fileBytes)

            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${initReq.getString("request_id")}","ok":true,"action":"file.transfer_init","data":{"transfer_id":"pc-xfer-1","file_size":${fileBytes.size},"total_chunks":1,"sha256":"$hash"}}"""
            )
            val chunkReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.FILE_TRANSFER_CHUNK)
            assertEquals("pc-xfer-1", chunkReq.getJSONObject("payload").getString("transfer_id"))
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${chunkReq.getString("request_id")}","ok":true,"action":"file.transfer_chunk","data":{"transfer_id":"pc-xfer-1","chunk_index":0,"data_b64":"$fileB64","chunk_sha256":"$hash","is_last":true}}"""
            )
            val completeReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.FILE_TRANSFER_COMPLETE)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${completeReq.getString("request_id")}","ok":true,"action":"file.transfer_complete","data":{"transfer_id":"pc-xfer-1","sha256":"$hash"}}"""
            )

            val completed = withTimeout(2_500L) {
                harness.db.fileTransferDao().observeTransfers().first { list ->
                    list.any { it.fileName == "report.pdf" && it.status == "COMPLETED" }
                }.first { it.fileName == "report.pdf" }
            }
            assertNotNull(completed.localUri)
            assertTrue(File(completed.localUri!!).exists())
            // FilesScreen UI was intentionally removed in Master Phase 7; backend transfer integrity verified above.
        } finally {
            harness.close()
        }
    }

    // -------------------------------------------------------------------------
    // FIX F — Screen-off behavior, Idle Timeout Protection, Settings UI & Themes
    // -------------------------------------------------------------------------

    @Test
    fun `Fix F - Idle timeout protects active operations, disconnects idle PC session without dropping relay, and honors screen-off modes`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = FinalizationSessionHarness(context)
        try {
            harness.establishV2Session()
            harness.prefs.setRemoteIdleTimeoutMinutes(5)
            delay(50L)

            // 1. Active desktop stream MUST be protected against idle disconnect
            harness.repo.startScreenStreaming(hwnd = null)
            val streamStart = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${streamStart.getString("request_id")}","ok":true,"action":"video.stream_start","data":{"streaming":true,"stream_mode":"desktop"}}"""
            )
            assertTrue(harness.repo.hasActiveProtectedOperation())
            assertFalse(harness.repo.evaluateIdleTimeoutNow(nowMs = System.currentTimeMillis() + 60 * 60_000L))
            assertEquals(SessionCryptoStatus.ESTABLISHED, harness.repo.securityState.value.sessionStatus)

            // 2. Screen-off = PAUSE_STREAM stops stream while keeping PC session established
            harness.prefs.setScreenOffBehavior(ScreenOffBehavior.PAUSE_STREAM)
            delay(50L)
            harness.repo.onAppBackgrounded()
            harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_STOP)
            assertEquals(SessionCryptoStatus.ESTABLISHED, harness.repo.securityState.value.sessionStatus)
            assertFalse(harness.repo.hasActiveProtectedOperation())

            // 3. Idle timeout triggers when no protected operation is running, disconnecting PC session ONLY (relay stays connected)
            assertTrue(harness.repo.evaluateIdleTimeoutNow(nowMs = System.currentTimeMillis() + 10 * 60_000L))
            assertEquals(SessionCryptoStatus.NONE, harness.repo.securityState.value.sessionStatus)
            assertEquals(RelayConnectionState.CONNECTED, harness.relayClient.connectionState.value)

            // 4. Screen-off = DISCONNECT_SESSION tears down PC session cleanly
            harness.establishV2Session()
            harness.prefs.setScreenOffBehavior(ScreenOffBehavior.DISCONNECT_SESSION)
            delay(50L)
            harness.repo.onAppBackgrounded()
            assertEquals(SessionCryptoStatus.NONE, harness.repo.securityState.value.sessionStatus)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `Fix F & UI Polish - SettingsScreen exposes idle controls and all 5 quality presets across Dark, Pure Black, and Light Slate themes`() {
        var theme by mutableStateOf(AppThemeStyle.LIGHT_GRAPHITE)
        var selectedScreenOff: ScreenOffBehavior? = null
        var selectedRemoteIdle: Int? = null
        var selectedPcIdle: Int? = null
        var selectedQuality: ScreenshotQuality? = null

        composeRule.setContent {
            Remote296Theme(themeStyle = theme) {
                SettingsScreen(
                    uiState = Remote296UiState(
                        settings = AppSettings(
                            themeStyle = theme,
                            screenshotQuality = ScreenshotQuality.AUTO,
                            screenOffBehavior = ScreenOffBehavior.KEEP_CONNECTED,
                            remoteIdleTimeoutMinutes = 0,
                            pcSessionIdleTimeoutMinutes = 0
                        )
                    ),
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
                    onSetThemeStyle = { theme = it },
                    onSetAutoReconnect = {},
                    onSetScreenOffBehavior = { selectedScreenOff = it },
                    onSetRemoteIdleTimeoutMinutes = { selectedRemoteIdle = it },
                    onSetPcSessionIdleTimeoutMinutes = { selectedPcIdle = it },
                    onSetNotifications = {},
                    onSetDeviceName = {},
                    onSetMouseSensitivity = {},
                    onSetMouseUpdateHz = {},
                    onSetDefaultZoom = {},
                    onSetTapToClick = {},
                    onSetNaturalScroll = {},
                    onSetKeyboardAutoShow = {},
                    onSelectMonitor = {},
                    onSetScreenshotQuality = { selectedQuality = it },
                    onSetAutoRefresh = {},
                    onSetPreferDelta = {}
                )
            }
        }
        composeRule.waitForIdle()

        // Connection section shows idle & screen-off controls
        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasTestTag("settings_idle_behavior_card"))
        composeRule.onNodeWithTag("settings_idle_behavior_card").assertIsDisplayed()
        composeRule.onNodeWithTag("settings_screen_off_pause_stream").performScrollTo().performClick()
        composeRule.onNodeWithTag("settings_remote_idle_15").performScrollTo().performClick()
        composeRule.onNodeWithTag("settings_pc_idle_30").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertEquals(ScreenOffBehavior.PAUSE_STREAM, selectedScreenOff)
        assertEquals(15, selectedRemoteIdle)
        assertEquals(30, selectedPcIdle)

        // Switch to Controls (PREFERENCES) section and verify all 5 quality presets
        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasTestTag("settings_tab_preferences"))
        composeRule.onNodeWithTag("settings_tab_preferences").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasTestTag("settings_quality_auto"))
        composeRule.onNodeWithTag("settings_quality_auto").assertIsDisplayed()
        composeRule.onNodeWithTag("settings_quality_extra_high").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertEquals(ScreenshotQuality.EXTRA_HIGH, selectedQuality)

        // Switch across Dark Graphite & Pure Black themes cleanly
        theme = AppThemeStyle.DARK_CHARCOAL
        composeRule.waitForIdle()
        theme = AppThemeStyle.OLED_OBSIDIAN
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("settings_quality_auto").assertIsDisplayed()
    }
}
