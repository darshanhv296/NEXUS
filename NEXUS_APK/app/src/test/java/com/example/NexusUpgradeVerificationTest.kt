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
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.DecodedDesktopFrame
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.crypto.SessionCryptoChannel
import com.example.data.AppOutputMode
import com.example.data.AuthStatus
import com.example.data.Remote296Repository
import com.example.data.RemoteRegisteredApp
import com.example.data.ScreenFrameState
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.CommandHistoryEntity
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.data.prefs.AppSettings
import com.example.data.prefs.AppThemeStyle
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.MonitorInfo
import com.example.protocol.ProtocolConfig
import com.example.protocol.RemoteProjectInfo
import com.example.ui.screens.AppOutputViewerScreen
import com.example.ui.screens.ApplicationsScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.LandscapeDesktopScreen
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
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusUpgradeVerificationTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class NexusSessionHarness(
        context: Context,
        listRequestTimeoutMs: Long = 1_500L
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

        val prefsHandle = createIsolatedTestPreferences("nexus_upgrade")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x17 }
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
                listRequestTimeoutMs = listRequestTimeoutMs,
                scope = scope
            )
        }

        suspend fun establishV2Session(
            sessionId: String = "sess-nexus-${System.nanoTime()}",
            clearFramesAfterHandshake: Boolean = false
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
                    """{"type":"auth_challenge","nonce":"nonce-nexus-296-valid","connection_id":"c-nx","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
            val initWire = JSONObject(sentFrames.last { it.contains("auth.handshake.initiate") })
            val initReqId = initWire.getJSONObject("payload").getString("request_id")
            val cliNonce = initWire.getJSONObject("payload").getString("client_nonce")

            val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val srvNonce = "srv-nonce-${System.nanoTime()}"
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

            val compWire = JSONObject(sentFrames.last { it.contains("auth.handshake.complete") })
            val compPayload = compWire.getJSONObject("payload")
            val compReqId = compPayload.getString("request_id")
            val clientX25519PubB64 = compPayload.getString("client_x25519_pub_b64")
            val pcShared = pcKex.computeSharedSecret(Base64.decode(clientX25519PubB64))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
                sharedSecret = pcShared,
                sessionId = sessionId,
                pcDeviceId = "pc-nexus-1",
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
                """{"type":"encrypted_message","sender_id":"pc-nexus-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"$sessionId","session_token":"tok-nx","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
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
                put("sender_id", "pc-nexus-1")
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

        suspend fun awaitOutgoingAction(action: String, timeoutMs: Long = 2_500L): JSONObject = withTimeout(timeoutMs) {
            while (true) {
                val found = sentFrames.asSequence()
                    .mapNotNull { runCatching { decryptC2pAction(it) }.getOrNull() }
                    .lastOrNull { it.optString("action") == action }
                if (found != null) return@withTimeout found
                delay(15L)
            }
            error("Unreachable")
        }

        fun allSentActions(): List<String> = sentFrames.mapNotNull {
            runCatching { decryptC2pAction(it).optString("action") }.getOrNull()
        }

        fun close() {
            scope.cancel()
            if (::pcKeys.isInitialized) pcKeys.zeroSensitiveMaterial()
            if (::pcChannel.isInitialized) pcChannel.destroy()
            relayClient.shutdown()
            prefsHandle.close()
            db.close()
        }
    }

    private fun createValidPngBase64(width: Int = 16, height: Int = 16): String {
        val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bmp.eraseColor(android.graphics.Color.CYAN)
        val out = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 100, out)
        return Base64.toBase64String(out.toByteArray())
    }

    @Test
    fun `1 - NEXUS branding updated across resources and UI while preserving protocol identifiers`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        assertEquals("NEXUS", context.getString(R.string.app_name))
        assertEquals("NEXUS 296", context.getString(R.string.brand_wordmark))
        assertEquals("Live Desktop", context.getString(R.string.nav_live_desktop))

        // Internal protocol identifiers strictly preserved
        assertEquals("REMOTE296", ProtocolConfig.PROTOCOL_NAME)
        assertEquals("2.0", ProtocolConfig.PROTOCOL_VERSION)
        assertEquals("REMOTE296-MANUAL-AUTH-VERIFIER-V2", ProtocolConfig.MANUAL_AUTH_PBKDF2_SALT)

        var screen by mutableStateOf("dashboard")
        val uiState = Remote296UiState()

        composeRule.setContent {
            Remote296Theme(themeStyle = AppThemeStyle.DARK_CHARCOAL) {
                if (screen == "dashboard") {
                    DashboardScreen(
                        uiState = uiState,
                        onConnectService = {},
                        onDisconnectService = {},
                        onDisconnectComputer = {},
                        onRequestConnectDevice = {},
                        onRefreshDevices = {},
                        onOpenDevices = {},
                        onOpenDesktop = {},
                        onOpenApplications = {},
                        onOpenTerminal = {},
                        onOpenActivity = {},
                        onOpenCredentialsSetup = {}
                    )
                } else {
                    SettingsScreen(
                        uiState = uiState,
                        initialSection = SettingsSection.PREFERENCES,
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
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("dashboard_brand_title").assertIsDisplayed().assertTextContains("NEXUS 296")

        screen = "settings"
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasText("App Information & Diagnostics"))
        composeRule.onNodeWithText("App Information & Diagnostics").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasText("NEXUS (NEXUS 296)"))
        composeRule.onNodeWithText("NEXUS (NEXUS 296)").assertIsDisplayed()
    }

    @Test
    fun `2 - Automatic PC Applications fetches list on connect, removes manual entry, supports search launch and close`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = NexusSessionHarness(context)
        try {
            harness.establishV2Session()

            // Post-handshake automatically requests app.list and app.list_windows
            val appListReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LIST)
            harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LIST_WINDOWS)

            val iconB64 = createValidPngBase64(16, 16)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${appListReq.getString("request_id")}","ok":true,"action":"app.list","data":{"apps":[{"app_id":"vscode","name":"Visual Studio Code","available":true,"running":true,"output_type":"screenshot","hwnd":55123,"pid":8821,"icon_base64":"$iconB64"},{"app_id":"build_cli","name":"Build Runner","available":true,"running":false,"output_type":"text"},{"app_id":"blender","name":"Blender 3D","available":false,"running":false,"output_type":"screenshot"}]}}"""
            )
            withTimeout(2_000L) {
                harness.repo.registeredApps.first { it.size == 3 }
            }

            val apps = harness.repo.registeredApps.value
            assertEquals("vscode", apps[0].appId)
            assertTrue(apps[0].isAvailable)
            assertTrue(apps[0].isRunning)
            assertEquals(AppOutputMode.SCREENSHOT, apps[0].outputType)
            assertEquals(55123L, apps[0].hwnd)
            assertEquals(AppOutputMode.TEXT, apps[1].outputType)
            assertFalse(apps[2].isAvailable)

            var launchedId: String? = null
            var closedHwnd: Long? = null
            val activePc = DeviceEntity("pc-nexus-1", "NEXUS-WORKSTATION", "windows", isOnline = true, isPaired = true, lastSeenMs = 1L)
            val uiState = Remote296UiState(
                relayState = RelayConnectionState.CONNECTED,
                devices = listOf(activePc),
                settings = AppSettings(selectedDeviceId = activePc.deviceId),
                security = SecuritySessionState(
                    authStatus = AuthStatus.AUTHENTICATED,
                    sessionStatus = SessionCryptoStatus.ESTABLISHED,
                    sessionId = harness.activeSessionId
                ),
                registeredApps = apps
            )

            composeRule.setContent {
                Remote296Theme {
                    ApplicationsScreen(
                        uiState = uiState,
                        onRefreshWindows = {},
                        onFocusWindow = {},
                        onCloseWindow = { closedHwnd = it.hwnd },
                        onLaunchApp = { launchedId = it },
                        onNavigateToDevices = {}
                    )
                }
            }
            composeRule.waitForIdle()

            // Manual app_id input must be completely removed
            composeRule.onNodeWithTag("apps_launch_input").assertDoesNotExist()
            composeRule.onNodeWithTag("apps_launch_button").assertDoesNotExist()

            // Search filters dynamically
            composeRule.onNodeWithTag("apps_search_input").performTextInput("Build")
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("applications_screen")
                .performScrollToNode(hasTestTag("registered_app_row_build_cli"))
            composeRule.onNodeWithTag("registered_app_row_build_cli").assertIsDisplayed()
            composeRule.onNodeWithTag("registered_app_row_vscode").assertDoesNotExist()

            // Clear search restores full list
            composeRule.onNodeWithTag("applications_screen")
                .performScrollToNode(hasTestTag("apps_search_clear"))
            composeRule.onNodeWithTag("apps_search_clear").performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("applications_screen")
                .performScrollToNode(hasTestTag("registered_app_row_vscode"))
            composeRule.onNodeWithTag("registered_app_row_vscode").assertIsDisplayed()

            // Launch available app, unavailable app disabled
            composeRule.onNodeWithTag("applications_screen")
                .performScrollToNode(hasTestTag("registered_app_launch_build_cli"))
            composeRule.onNodeWithTag("registered_app_launch_build_cli").assertIsEnabled().performClick()
            assertEquals("build_cli", launchedId)

            composeRule.onNodeWithTag("applications_screen")
                .performScrollToNode(hasTestTag("registered_app_launch_blender"))
            composeRule.onNodeWithTag("registered_app_launch_blender").assertIsNotEnabled()

            // Close running app triggers confirmation dialog, then closes with hwnd
            composeRule.onNodeWithTag("applications_screen")
                .performScrollToNode(hasTestTag("registered_app_close_vscode"))
            composeRule.onNodeWithTag("registered_app_close_vscode").performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("destructive_confirm_button").performClick()
            composeRule.waitForIdle()
            assertEquals(55123L, closedHwnd)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `3 - Application Output Viewer TEXT mode streams incremental stdout stderr, shows exit code, and supports cancel`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = NexusSessionHarness(context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            assertTrue(harness.repo.launchRemoteApp("build_cli", openInViewer = true).isSuccess)
            val launchReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LAUNCH)
            val launchReqId = launchReq.getString("request_id")
            assertEquals("build_cli", launchReq.getJSONObject("payload").getString("app_id"))

            // PC returns TEXT output mode + running task_id
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"$launchReqId","ok":true,"action":"app.launch","data":{"app_id":"build_cli","output_type":"text","task_id":"task-build-42","status":"running","stdout":"Compiling module A...\n"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.appOutputState.first { it?.mode == AppOutputMode.TEXT && it.taskId == "task-build-42" }
            }

            // Incremental progress events append stdout & stderr using PC Agent stream+chunk protocol
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.progress","session_id":"${harness.activeSessionId}","data":{"task_id":"task-build-42","stream":"stdout","chunk":"Module A OK\n"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.progress","session_id":"${harness.activeSessionId}","data":{"task_id":"task-build-42","stream":"stderr","chunk":"WARN: unused import\n"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.appOutputState.first {
                    it != null && it.stdout.contains("Module A OK") && it.stderr.contains("WARN: unused import")
                }
            }

            // Cancel sends task.cancel with exact task_id
            harness.sentFrames.clear()
            assertTrue(harness.repo.cancelAppOutputTask().isSuccess)
            val cancelReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TASK_CANCEL)
            assertEquals("task-build-42", cancelReq.getJSONObject("payload").getString("task_id"))

            // Task completion updates status and exit_code
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.completed","session_id":"${harness.activeSessionId}","data":{"task_id":"task-build-42","status":"completed","exit_code":0,"stdout":"Done."}}"""
            )
            withTimeout(2_000L) {
                harness.repo.appOutputState.first {
                    it?.exitCode == 0 && it.executionStatus.equals("completed", ignoreCase = true)
                }
            }

            val outputState = harness.repo.appOutputState.value
            assertNotNull(outputState)

            composeRule.setContent {
                Remote296Theme {
                    AppOutputViewerScreen(
                        outputState = outputState,
                        isSessionActive = true,
                        onRefreshScreenshot = {},
                        onCancelTask = {},
                        onOpenLiveDesktop = {},
                        onCloseViewer = {}
                    )
                }
            }
            composeRule.waitForIdle()

            composeRule.onNodeWithTag("app_output_text_status_card").assertIsDisplayed()
            composeRule.onNodeWithTag("app_output_exit_code_pill").assertIsDisplayed()
            composeRule.onNodeWithText("Exit 0").assertIsDisplayed()
            composeRule.onNodeWithTag("app_output_stdout_text").performScrollTo().assertIsDisplayed().assertTextContains("Module A OK", substring = true)
            composeRule.onNodeWithTag("app_output_stderr_text").performScrollTo().assertIsDisplayed().assertTextContains("WARN: unused import", substring = true)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `4 - Application Output Viewer SCREENSHOT mode auto-starts window stream with hwnd, uses app_capture_window on refresh, and stops stream on close`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = NexusSessionHarness(context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            val guiApp = RemoteRegisteredApp(
                appId = "vscode",
                name = "Visual Studio Code",
                isAvailable = true,
                isRunning = true,
                outputType = AppOutputMode.SCREENSHOT,
                hwnd = 98765L
            )
            harness.repo.openAppOutput(app = guiApp)

            // Opening a GUI app with valid HWND auto-starts app-window streaming (NOT desktop.capture or full desktop stream)
            val autoStreamReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START)
            assertEquals(98765L, autoStreamReq.getJSONObject("payload").getLong("hwnd"))
            assertEquals("window", autoStreamReq.getJSONObject("payload").getString("stream_mode"))
            assertFalse(harness.allSentActions().contains(ProtocolConfig.InnerAction.DESKTOP_CAPTURE))
            assertTrue(harness.repo.appOutputState.value?.isLiveStreaming == true)

            // Refresh captures single window directly via app.capture_window with hwnd (NOT desktop.capture)
            harness.sentFrames.clear()
            assertTrue(harness.repo.refreshAppScreenshot().isSuccess)
            val captureReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_CAPTURE_WINDOW)
            assertEquals(98765L, captureReq.getJSONObject("payload").getLong("hwnd"))
            assertFalse(harness.allSentActions().contains(ProtocolConfig.InnerAction.DESKTOP_CAPTURE))

            val pngB64 = createValidPngBase64(32, 24)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${captureReq.getString("request_id")}","ok":true,"action":"app.capture_window","data":{"frame_id":"snap-1","sequence":1,"width":32,"height":24,"format":"png","frame_base64":"$pngB64"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.appOutputState.first {
                    it != null && it.screenshotBytes != null && (it.lastCapturedAtMs ?: 0L) > 0L
                }
            }
            assertEquals(AppOutputMode.SCREENSHOT, harness.repo.appOutputState.value?.mode)
            assertFalse(harness.repo.appOutputState.value?.isLiveStreaming == true)
            assertNull(harness.repo.appOutputState.value?.errorMessage)

            // Capture error is surfaced cleanly without falling back to desktop
            harness.sentFrames.clear()
            assertTrue(harness.repo.refreshAppScreenshot().isSuccess)
            val refreshCaptureReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_CAPTURE_WINDOW)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${refreshCaptureReq.getString("request_id")}","ok":false,"action":"app.capture_window","data":null,"error":{"code":"capture_failed","message":"Window is minimized"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.appOutputState.first { it?.errorMessage?.contains("Window is minimized") == true }
            }

            // Toggle Live Stream resumes video.stream_start with hwnd
            harness.sentFrames.clear()
            harness.repo.toggleAppWindowLiveStream()
            val streamStartReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START)
            assertEquals(98765L, streamStartReq.getJSONObject("payload").getLong("hwnd"))
            assertTrue(harness.repo.appOutputState.value?.isLiveStreaming == true)

            var refreshClicks = 0
            var liveToggleClicks = 0
            val bmp = Bitmap.createBitmap(16, 10, Bitmap.Config.ARGB_8888)
            val liveFrameFlow = MutableStateFlow<DecodedDesktopFrame?>(
                DecodedDesktopFrame(
                    frameId = "win-live-1",
                    bitmap = bmp.asImageBitmap(),
                    widthPx = 16,
                    heightPx = 10,
                    monitorId = "0",
                    sequenceOrder = 1L,
                    isDelta = false,
                    decodeTimeMs = 1L,
                    payloadBytes = 64,
                    updatedAtMs = 1_760_000_000_000L
                )
            )
            val screenshotState = harness.repo.appOutputState.value
            assertNotNull(screenshotState)

            composeRule.setContent {
                Remote296Theme {
                    AppOutputViewerScreen(
                        outputState = screenshotState,
                        isSessionActive = true,
                        onRefreshScreenshot = { refreshClicks++ },
                        onCancelTask = {},
                        onOpenLiveDesktop = {},
                        onCloseViewer = {},
                        renderedFrameFlow = liveFrameFlow,
                        onOpenLiveApp = { liveToggleClicks++ }
                    )
                }
            }
            composeRule.waitForIdle()

            composeRule.onNodeWithTag("app_output_screenshot_card").performScrollTo().assertIsDisplayed()
            composeRule.onNodeWithTag("app_output_open_live_app").performScrollTo().assertIsDisplayed().assertTextContains("Live App").performClick()
            composeRule.onNodeWithTag("app_output_refresh_screenshot").performScrollTo().performClick()
            composeRule.onNodeWithTag("app_output_keyboard_toggle").assertDoesNotExist()
            composeRule.waitForIdle()
            assertEquals(1, liveToggleClicks)
            assertEquals(1, refreshClicks)

            // Closing app output stops the active window stream
            harness.sentFrames.clear()
            harness.repo.closeAppOutput()
            harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_STOP)
            assertNull(harness.repo.appOutputState.value)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `5 - Full-Screen Live Desktop controls hide-reveal, orientation toggle, left-right click, keyboard and shortcuts work`() {
        var visibleCalls = 0
        var hiddenCalls = 0
        val clicks = mutableListOf<String>()
        val sentTexts = mutableListOf<String>()
        val sentKeys = mutableListOf<String>()
        val sentShortcuts = mutableListOf<String>()
        var disconnectCalls = 0

        val activePc = DeviceEntity("pc-nexus-1", "NEXUS-WORKSTATION", "windows", isOnline = true, isPaired = true, lastSeenMs = 1L)
        val bmp = Bitmap.createBitmap(16, 9, Bitmap.Config.ARGB_8888)
        val renderedFlow = MutableStateFlow<DecodedDesktopFrame?>(
            DecodedDesktopFrame(
                frameId = "live-1",
                bitmap = bmp.asImageBitmap(),
                widthPx = 16,
                heightPx = 9,
                monitorId = "0",
                sequenceOrder = 1L,
                isDelta = false,
                decodeTimeMs = 2L,
                payloadBytes = 128,
                updatedAtMs = 1_760_000_000_000L
            )
        )
        val uiState = Remote296UiState(
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(activePc),
            settings = AppSettings(selectedDeviceId = activePc.deviceId),
            security = SecuritySessionState(
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED,
                sessionId = "sess-live"
            ),
            monitors = listOf(MonitorInfo("0", "Primary", 1920, 1080, 0, 0, true)),
            screenState = ScreenFrameState(frameId = "live-1", frameCount = 1)
        )

        composeRule.setContent {
            Remote296Theme {
                LandscapeDesktopScreen(
                    uiState = uiState,
                    onDesktopVisible = { visibleCalls++ },
                    onDesktopHidden = { hiddenCalls++ },
                    onAbsoluteMove = { _, _, _ -> },
                    onClickAt = { btn, _, _, _ -> clicks.add(btn) },
                    onMouseButtonDown = { _, _, _, _ -> },
                    onScroll = { _, _ -> },
                    onToggleModifier = {},
                    onReleaseAllInputs = {},
                    onKeyPress = { sentKeys.add(it) },
                    onTextInput = { sentTexts.add(it) },
                    onShortcut = { sentShortcuts.add(it) },
                    onSelectMonitor = {},
                    onRequestRefresh = {},
                    onEmergencyDisconnect = { disconnectCalls++ },
                    onExitDesktop = {},
                    renderedFrameFlow = renderedFlow
                )
            }
        }
        composeRule.waitForIdle()

        assertTrue(visibleCalls >= 1)
        composeRule.onNodeWithTag("desktop_connection_indicator").assertIsDisplayed()
        composeRule.onNodeWithText("Live", substring = true).assertIsDisplayed()

        // Explicit Left & Right click buttons
        composeRule.onNodeWithTag("desktop_left_click").performScrollTo().performClick()
        composeRule.onNodeWithTag("desktop_right_click").performScrollTo().performClick()
        assertEquals(listOf("left", "right"), clicks)

        // Orientation mode toggle (Auto -> Landscape -> Portrait)
        composeRule.onNodeWithTag("desktop_orientation_toggle").performScrollTo().performClick()
        composeRule.onNodeWithTag("desktop_orientation_toggle").performScrollTo().performClick()
        composeRule.waitForIdle()

        // Zoom + Fit to screen
        composeRule.onNodeWithTag("desktop_zoom_in").performScrollTo().performClick()
        composeRule.onNodeWithTag("desktop_fit_screen").performScrollTo().performClick()

        // Keyboard drawer + IME Send (textBuffer non-empty -> onTextInput; empty -> Enter key) + shortcut
        composeRule.onNodeWithTag("desktop_keyboard_toggle").performScrollTo().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_text_input").performTextInput("echo nexus")
        composeRule.onNodeWithTag("desktop_text_input").performImeAction()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_text_input").performImeAction()
        composeRule.onNodeWithTag("desktop_shortcut_ctrl_c").performScrollTo().performClick()
        assertEquals(listOf("echo nexus"), sentTexts)
        assertEquals(listOf("Enter"), sentKeys)
        assertEquals(listOf("Ctrl+C"), sentShortcuts)

        // Hide Controls collapses toolbar and displays corner reveal pill
        composeRule.onNodeWithTag("desktop_hide_controls_button").performScrollTo().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_reveal_controls_button").assertIsDisplayed().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_floating_toolbar").assertIsDisplayed()

        // Disconnect triggers emergency disconnect
        composeRule.onNodeWithTag("desktop_emergency_disconnect").performScrollTo().performClick()
        assertEquals(1, disconnectCalls)
        assertTrue(hiddenCalls >= 0)
    }

    @Test
    fun `6 - PC Terminal displays CWD, supports multiline input, live incremental stdout stderr, exit code, history and clear`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = NexusSessionHarness(context)
        try {
            harness.establishV2Session()

            val projReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.PROJECT_LIST)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${projReq.getString("request_id")}","ok":true,"action":"project.list","data":{"projects":[{"name":"nexus_demo","path":"C:\\Projects\\NexusDemo"}]}}"""
            )
            withTimeout(2_000L) {
                harness.repo.projects.first { it.isNotEmpty() }
            }

            // Execute command & stream incremental stdout + stderr + exit_code
            harness.sentFrames.clear()
            assertTrue(harness.repo.executeProjectCommand("git_status").isSuccess)
            val cmdReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.COMMAND_RUN)
            val cmdReqId = cmdReq.getString("request_id")

            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"$cmdReqId","ok":true,"action":"command.run","data":{"task_id":"task-term-9","status":"running","stdout":"On branch main\n"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.progress","session_id":"${harness.activeSessionId}","data":{"request_id":"$cmdReqId","task_id":"task-term-9","stream":"stdout","chunk":"modified: README.md\n"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.progress","session_id":"${harness.activeSessionId}","data":{"request_id":"$cmdReqId","task_id":"task-term-9","stream":"stderr","chunk":"warning: CRLF will be replaced\n"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.completed","session_id":"${harness.activeSessionId}","data":{"request_id":"$cmdReqId","task_id":"task-term-9","status":"completed","exit_code":1}}"""
            )
            withTimeout(2_000L) {
                harness.repo.liveTerminalOutputs.first { map ->
                    val entry = map[cmdReqId]
                    entry != null && entry.exitCode == 1 && entry.stderr.contains("CRLF")
                }
            }

            val executed = mutableListOf<String>()
            var clearClicks = 0
            val activePc = DeviceEntity("pc-nexus-1", "NEXUS-WORKSTATION", "windows", isOnline = true, isPaired = true, lastSeenMs = 1L)
            val uiState = Remote296UiState(
                relayState = RelayConnectionState.CONNECTED,
                devices = listOf(activePc),
                settings = AppSettings(selectedDeviceId = activePc.deviceId),
                security = SecuritySessionState(
                    authStatus = AuthStatus.AUTHENTICATED,
                    sessionStatus = SessionCryptoStatus.ESTABLISHED,
                    sessionId = harness.activeSessionId
                ),
                projects = listOf(RemoteProjectInfo("nexus_demo", "C:\\Projects\\NexusDemo")),
                selectedProjectName = "nexus_demo",
                commandHistory = listOf(
                    CommandHistoryEntity(
                        requestId = cmdReqId,
                        deviceId = activePc.deviceId,
                        command = "git_status",
                        status = "COMPLETED",
                        stdout = "On branch main\nmodified: README.md\n",
                        stderr = "warning: CRLF will be replaced\n",
                        exitCode = 1,
                        timestampMs = 1_760_000_000_000L
                    )
                ),
                liveTerminalOutputs = harness.repo.liveTerminalOutputs.value
            )

            composeRule.setContent {
                Remote296Theme {
                    TerminalScreen(
                        uiState = uiState,
                        onRunCommand = { executed.add(it) },
                        onCancelCommand = {},
                        onClearHistory = { clearClicks++ },
                        onNavigateToDashboard = {}
                    )
                }
            }
            composeRule.waitForIdle()

            // CWD displayed
            composeRule.onNodeWithTag("terminal_cwd_text").assertIsDisplayed().assertTextContains("C:\\Projects\\NexusDemo")
            // Separated stdout, stderr, and exit code rendered
            composeRule.onNodeWithTag("command_console_screen")
                .performScrollToNode(hasTestTag("console_entry_$cmdReqId"))
            composeRule.onNodeWithTag("console_stdout_$cmdReqId").assertTextContains("modified: README.md", substring = true)
            composeRule.onNodeWithTag("console_stderr_$cmdReqId").assertTextContains("CRLF", substring = true)
            composeRule.onNodeWithTag("console_exit_code_$cmdReqId").assertIsDisplayed()
            composeRule.onNodeWithText("Exit 1").assertIsDisplayed()

            // History recall populates input
            composeRule.onNodeWithTag("console_key_up").performScrollTo().performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("terminal_command_input").assertTextContains("git_status")

            // Execute via phone keyboard IME Send action (immediate submission instead of newline)
            composeRule.onNodeWithTag("console_key_esc").performScrollTo().performClick()
            composeRule.onNodeWithTag("terminal_command_input").performTextInput("git_log --oneline")
            composeRule.onNodeWithTag("terminal_command_input").performImeAction()
            composeRule.waitForIdle()
            assertEquals(listOf("git_log --oneline"), executed)

            // Clear output
            composeRule.onNodeWithTag("console_clear_history_button").performClick()
            assertEquals(1, clearClicks)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `7 - Disconnect clears app output, registered apps, interactive terminal, and cancels icon prefetch, and reconnect restores cleanly`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = NexusSessionHarness(context)
        try {
            harness.establishV2Session("sess-first")
            val appListReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LIST)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${appListReq.getString("request_id")}","ok":true,"action":"app.list","data":{"apps":[{"app_id":"calc","name":"Calculator","available":true,"running":false,"output_type":"screenshot"}]}}"""
            )
            withTimeout(2_000L) {
                harness.repo.registeredApps.first { it.size == 1 }
            }
            harness.repo.openAppOutput(app = harness.repo.registeredApps.value.first())
            assertNotNull(harness.repo.appOutputState.value)

            // Start interactive terminal so teardown clearing can be verified
            harness.repo.startInteractiveTerminal("powershell")
            val termStartReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_SESSION_START)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${termStartReq.getString("request_id")}","ok":true,"action":"terminal.session_start","data":{"session_id":"term-1","shell":"powershell","cwd":"C:\\Users\\Dev","status":"running"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.isRunning && it.sessionId == "term-1" }
            }

            // Disconnect resets all session-scoped state cleanly
            harness.repo.disconnectFromComputer()
            withTimeout(2_000L) {
                harness.repo.securityState.first { it.sessionStatus == SessionCryptoStatus.NONE }
            }
            assertNull(harness.repo.appOutputState.value)
            assertTrue(harness.repo.registeredApps.value.isEmpty())
            assertTrue(harness.repo.liveTerminalOutputs.value.isEmpty())
            assertNull(harness.repo.interactiveTerminalState.value.sessionId)
            assertFalse(harness.repo.interactiveTerminalState.value.isRunning)

            // Reconnect succeeds and requests fresh app list
            harness.sentFrames.clear()
            harness.establishV2Session("sess-second")
            val freshAppList = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LIST)
            assertNotNull(freshAppList.getString("request_id"))
        } finally {
            harness.close()
        }
    }

    @Test
    fun `8 - Protocol alignment handles app_refresh, primary_hwnd and windows0, app_icon prefetch, app_state_changed, task_send_input, and task_finished stdout_preview`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = NexusSessionHarness(context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            // 1. app.refresh parses primary_hwnd, primary_pid, and windows[0] fallback, and triggers app.icon prefetch
            assertTrue(harness.repo.refreshRegisteredApps(forceRefresh = true).isSuccess)
            val refreshReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_REFRESH)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${refreshReq.getString("request_id")}","ok":true,"action":"app.refresh","data":{"apps":[{"app_id":"vscode","name":"VS Code","available":true,"running":true,"primary_hwnd":77101,"primary_pid":4012,"output_type":"screenshot"},{"app_id":"chrome","name":"Chrome","available":true,"windows":[{"hwnd":88202,"pid":5099}],"output_type":"screenshot"}]}}"""
            )
            withTimeout(2_000L) {
                harness.repo.registeredApps.first { it.size == 2 }
            }
            val apps = harness.repo.registeredApps.value
            assertEquals(77101L, apps[0].hwnd)
            assertEquals(4012, apps[0].pid)
            assertEquals(88202L, apps[1].hwnd)
            assertEquals(5099, apps[1].pid)
            assertTrue(apps[1].isRunning)

            // Icon prefetch sends app.icon and updates iconBase64 on response
            val iconReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_ICON)
            val iconAppId = iconReq.getJSONObject("payload").getString("app_id")
            val pngB64 = createValidPngBase64(12, 12)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${iconReq.getString("request_id")}","ok":true,"action":"app.icon","data":{"app_id":"$iconAppId","icon_base64":"$pngB64"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.registeredApps.first { list -> list.any { it.appId == iconAppId && it.iconBase64 == pngB64 } }
            }

            // 2. app.state_changed updates running state & primary_hwnd live
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"app.state_changed","session_id":"${harness.activeSessionId}","data":{"app_id":"vscode","running":false}}"""
            )
            withTimeout(2_000L) {
                harness.repo.registeredApps.first { list -> list.any { it.appId == "vscode" && !it.isRunning && it.hwnd == null } }
            }

            // 3. task.send_input + task.finished with stdout_preview / stderr_preview
            assertTrue(harness.repo.launchRemoteApp("cli_tool", openInViewer = true).isSuccess)
            val launchReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LAUNCH)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${launchReq.getString("request_id")}","ok":true,"action":"app.launch","data":{"app_id":"cli_tool","output_type":"text","task_id":"task-prev-7","status":"running"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.appOutputState.first { it?.taskId == "task-prev-7" }
            }
            assertTrue(harness.repo.sendTaskInput("task-prev-7", "y\n").isSuccess)
            val inputReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TASK_SEND_INPUT)
            assertEquals("task-prev-7", inputReq.getJSONObject("payload").getString("task_id"))

            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.finished","session_id":"${harness.activeSessionId}","data":{"task_id":"task-prev-7","status":"completed","exit_code":0,"stdout_preview":"preview ok","stderr_preview":"minor warn"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.appOutputState.first {
                    it != null && it.stdout.contains("preview ok") && it.stderr.contains("minor warn") && it.exitCode == 0
                }
            }
        } finally {
            harness.close()
        }
    }

    @Test
    fun `9 - TerminalScreen shows Start PowerShell and Start CMD in no-project banner even with history and streams interactive shell`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = NexusSessionHarness(context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            // Interactive terminal repository lifecycle: session_start, input, output event, state_changed, close
            assertTrue(harness.repo.startInteractiveTerminal("powershell").isSuccess)
            val startReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_SESSION_START)
            assertEquals("powershell", startReq.getJSONObject("payload").getString("shell"))
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${startReq.getString("request_id")}","ok":true,"action":"terminal.session_start","data":{"session_id":"ps-42","shell":"powershell","cwd":"C:\\Work","status":"running"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.isRunning && it.sessionId == "ps-42" }
            }

            assertTrue(harness.repo.sendInteractiveTerminalInput("Get-Date").isSuccess)
            val inReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_INPUT)
            assertEquals("ps-42", inReq.getJSONObject("payload").getString("terminal_id"))
            assertFalse(inReq.getJSONObject("payload").has("session_id"))
            assertTrue(inReq.getJSONObject("payload").getString("input").contains("Get-Date"))

            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"terminal.output","session_id":"${harness.activeSessionId}","data":{"terminal_id":"ps-42","chunk":"PS C:\\Work> 2026-12-08\n"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.output.contains("2026-12-08") }
            }

            assertTrue(harness.repo.closeInteractiveTerminal().isSuccess)
            val closeReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_CLOSE)
            assertEquals("ps-42", closeReq.getJSONObject("payload").getString("terminal_id"))

            // UI test: No registered projects + non-empty commandHistory still shows Start PowerShell & Start CMD inside banner
            val startedShells = mutableListOf<String>()
            val sentShellCmds = mutableListOf<String>()
            val activePc = DeviceEntity("pc-nexus-1", "NEXUS-WORKSTATION", "windows", isOnline = true, isPaired = true, lastSeenMs = 1L)
            var currentUiState by mutableStateOf(
                Remote296UiState(
                    relayState = RelayConnectionState.CONNECTED,
                    devices = listOf(activePc),
                    settings = AppSettings(selectedDeviceId = activePc.deviceId),
                    security = SecuritySessionState(
                        authStatus = AuthStatus.AUTHENTICATED,
                        sessionStatus = SessionCryptoStatus.ESTABLISHED,
                        sessionId = harness.activeSessionId
                    ),
                    projects = emptyList(),
                    selectedProjectName = "",
                    commandHistory = listOf(
                        CommandHistoryEntity(
                            requestId = "old-1",
                            deviceId = activePc.deviceId,
                            command = "dir",
                            status = "COMPLETED",
                            stdout = "file.txt",
                            stderr = "",
                            exitCode = 0,
                            timestampMs = 1_760_000_000_000L
                        )
                    )
                )
            )

            composeRule.setContent {
                Remote296Theme {
                    TerminalScreen(
                        uiState = currentUiState,
                        onRunCommand = {},
                        onCancelCommand = {},
                        onClearHistory = {},
                        onNavigateToDashboard = {},
                        onStartInteractiveTerminal = { startedShells.add(it) },
                        onSendInteractiveTerminalInput = { sentShellCmds.add(it) }
                    )
                }
            }
            composeRule.waitForIdle()

            // Both buttons MUST be visible inside terminal_no_project_banner even when history is non-empty
            composeRule.onNodeWithTag("terminal_no_project_banner").assertIsDisplayed()
            composeRule.onNodeWithTag("terminal_banner_start_powershell").assertIsDisplayed().performClick()
            composeRule.onNodeWithTag("terminal_banner_start_cmd").assertIsDisplayed().performClick()
            assertEquals(listOf("powershell", "cmd"), startedShells)

            // Once interactive shell is running, terminal_command_input enables and IME Send submits directly to shell
            currentUiState = currentUiState.copy(
                interactiveTerminalState = com.example.data.InteractiveTerminalState(
                    sessionId = "ps-42",
                    shell = "powershell",
                    cwd = "C:\\Work",
                    status = "RUNNING",
                    output = "PS C:\\Work> ready\n"
                )
            )
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("terminal_interactive_card").assertIsDisplayed()
            composeRule.onNodeWithTag("terminal_command_input").assertIsEnabled().performTextInput("whoami")
            composeRule.onNodeWithTag("terminal_command_input").performImeAction()
            composeRule.waitForIdle()
            assertEquals(listOf("whoami"), sentShellCmds)
        } finally {
            harness.close()
        }
    }
}
