package com.example

import android.content.Context
import android.graphics.Bitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.crypto.PasswordFileManager
import com.example.crypto.SessionCryptoChannel
import com.example.data.AppOutputMode
import com.example.data.AppOutputViewerState
import com.example.data.AuthStatus
import com.example.data.InteractiveTerminalState
import com.example.data.Remote296Repository
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteWindowInfo
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.data.prefs.AppSettings
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.ProtocolConfig
import com.example.protocol.RemoteFileEntry
import com.example.ui.screens.AppOutputViewerScreen
import com.example.ui.screens.TerminalScreen
import com.example.ui.screens.stripTerminalAnsiCodes
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.Request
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

/**
 * NEXUS 296 Cross-Project Contract & Regression Verification Suite.
 *
 * Verifies every stabilized requirement across the Android APK:
 * 1. Consistent registered PC identity shared by file operations and desktop/app viewing.
 * 2. Strict separation of registration, online, pairing, and authentication states.
 * 3. Default PC project `__pc__` for file browse/upload/download + fail-closed validation.
 * 4. Strict Desktop Mode vs Application Mode stream & frame routing isolation (no desktop fallback).
 * 5. Automatic app-window stream start on app selection with valid HWND.
 * 6. Closed-window cleanup without attaching to unrelated windows or switching to desktop mode.
 * 7. Existing browser window reuse and multi-window selection by HWND.
 * 8. PowerShell terminal ANSI sanitization, bounded scrolling output panel, and keyboard-safe input.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusCrossProjectContractTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class ContractSessionHarness(
        val context: Context,
        val pcId: String = "pc-contract-01",
        val pcName: String = "NEXUS-WORKSTATION"
    ) {
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val prefsHandle = createIsolatedTestPreferences("nexus_contract")
        val prefs = prefsHandle.prefs
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val sentFrames = CopyOnWriteArrayList<String>()

        lateinit var listener: WebSocketListener
        lateinit var ws: WebSocket
        var fakeNowMs = 1_760_000_000_000L
        lateinit var pcKeys: DirectionalSessionKeys
        var pcChannel: SessionCryptoChannel? = null
        var sessionId: String = "sess-contract-296"

        val relay = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req: Request, l: WebSocketListener ->
                listener = l
                ws = object : WebSocket {
                    override fun request(): Request = req
                    override fun queueSize(): Long = 0L
                    override fun send(text: String): Boolean {
                        sentFrames.add(text)
                        return true
                    }
                    override fun send(bytes: ByteString): Boolean = true
                    override fun close(code: Int, reason: String?): Boolean = true
                    override fun cancel() = Unit
                }
                ws
            }
        )

        val repo = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relay,
            vault = vault,
            identityManager = identityMgr,
            passwordFileManager = PasswordFileManager(),
            scope = scope,
            clockMs = { fakeNowMs },
            appContext = context
        )

        private fun passFileBytes(): ByteArray = buildString {
            appendLine("# REMOTE296-PASSFILE-2.0")
            for (i in 1..20) appendLine("ContractPass296_Entry_$i")
        }.toByteArray(StandardCharsets.UTF_8)

        suspend fun establishV2Session(clearFramesAfterHandshake: Boolean = true) {
            prefs.clearAuthCooldown()
            prefs.clearPersistedDynamicRotationState()
            prefs.saveRelayConfig("wss://arc-link-kwkq.onrender.com/ws", allowLocalWs = false)
            prefs.setHasRegisteredWithRelay(false)
            prefs.setSelectedDeviceId(pcId)
            assertTrue(repo.importPasswordFileBytes(passFileBytes(), "pass.txt").isSuccess)

            val pcEdSeed = ByteArray(32) { (0x51 + it).toByte() }
            val pcPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEdSeed))
            val manualPassword = "ContractPassword#296!"

            repo.connectToRelay(forceReconnect = true)
            listener.onOpen(
                ws,
                Response.Builder()
                    .request(Request.Builder().url("https://arc-link-kwkq.onrender.com/ws").build())
                    .protocol(okhttp3.Protocol.HTTP_1_1)
                    .code(101)
                    .message("Switching Protocols")
                    .build()
            )

            val nowSec = fakeNowMs / 1000L
            listener.onMessage(
                ws,
                """{"type":"auth_challenge","nonce":"contract_challenge_nonce_296_valid","connection_id":"conn-contract-1","connection_expires_at":${nowSec + 300},"server_time":$nowSec,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )
            listener.onMessage(
                ws,
                """{"type":"register_apk","status":"authenticated","device_id":"${repo.identity.value.deviceId}"}"""
            )
            withTimeout(2_000L) {
                repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
            }
            listener.onMessage(
                ws,
                """{"type":"device_list","devices":[{"device_id":"$pcId","device_name":"$pcName","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":false,"last_seen":$nowSec}]}"""
            )
            withTimeout(2_000L) { repo.devicesFlow.first { it.any { d -> d.deviceId == pcId } } }

            val pairReqId = repo.requestPairDevice(pcId).getOrThrow()
            listener.onMessage(
                ws,
                """{"type":"first_connection_pairing_authorized","request_id":"$pairReqId","apk_id":"${repo.identity.value.deviceId}","pc_device_id":"$pcId","pc_public_key":"$pcPubB64","status":"authorized"}"""
            )
            withTimeout(2_000L) {
                repo.devicesFlow.first { list -> list.any { it.deviceId == pcId && it.isPaired } }
            }

            sentFrames.clear()
            assertTrue(repo.connectToComputer(pcId, manualPassword.toCharArray()).isSuccess)
            listener.onMessage(
                ws,
                """{"type":"connect_accepted","pc_id":"$pcId","pc_name":"$pcName","pc_public_key":"$pcPubB64"}"""
            )

            val initWire = JSONObject(awaitRawFrame { it.contains("auth.handshake.initiate") })
            val initPayload = initWire.getJSONObject("payload")
            val initReqId = initPayload.getString("request_id")
            val clientNonce = initPayload.getString("client_nonce")
            val apkId = repo.identity.value.deviceId

            val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val serverNonce = "pc_contract_server_nonce_296"
            val pcTranscript = AuthCryptoEngine.pcHandshakeSignatureTranscript(
                sessionId = sessionId,
                pcDeviceId = pcId,
                apkId = apkId,
                pcX25519PubB64 = pcKex.publicKeyBase64,
                serverNonce = serverNonce,
                clientNonce = clientNonce
            )
            val pcSig = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(pcEdSeed, pcTranscript))
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"$pcId","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"$sessionId","pc_device_id":"$pcId","pc_ed25519_public_key_b64":"$pcPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"$serverNonce","pc_signature_b64":"$pcSig"},"error":null}}"""
            )

            val completeWire = JSONObject(awaitRawFrame { it.contains("auth.handshake.complete") })
            val completePayload = completeWire.getJSONObject("payload")
            val completeReqId = completePayload.getString("request_id")
            val clientX25519Pub = completePayload.getString("client_x25519_pub_b64")
            val sharedSecret = pcKex.computeSharedSecret(Base64.decode(clientX25519Pub))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
                sharedSecret = sharedSecret,
                sessionId = sessionId,
                pcDeviceId = pcId,
                apkId = apkId,
                pcX25519PubB64 = pcKex.publicKeyBase64,
                clientX25519PubB64 = clientX25519Pub,
                serverNonce = serverNonce,
                clientNonce = clientNonce
            )
            pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, sessionId)
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"$pcId","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$completeReqId","ok":true,"data":{"session_id":"$sessionId","session_token":"tok-contract","device_id":"$apkId","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(2_000L) {
                repo.securityState.first {
                    it.authStatus == AuthStatus.AUTHENTICATED &&
                        it.sessionStatus == SessionCryptoStatus.ESTABLISHED
                }
            }
            if (clearFramesAfterHandshake) {
                sentFrames.clear()
            }
        }

        suspend fun awaitRawFrame(predicate: (String) -> Boolean): String = withTimeout(2_000L) {
            while (true) {
                val found = sentFrames.lastOrNull(predicate)
                if (found != null) return@withTimeout found
                delay(15L)
            }
            @Suppress("UNREACHABLE_CODE")
            ""
        }

        private fun decryptC2pAction(wireText: String): JSONObject? {
            val wire = runCatching { JSONObject(wireText) }.getOrNull() ?: return null
            if (wire.optString("type") != "encrypted_message") return null
            val envObj = wire.optJSONObject("payload") ?: return null
            if (!envObj.has("ciphertext_b64")) return null
            val env = EncryptedEnvelopeData.fromJson(envObj) ?: return null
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

        fun drainDecryptedActions(): List<JSONObject> =
            sentFrames.mapNotNull { decryptC2pAction(it) }

        fun clearCapturedActions() {
            sentFrames.clear()
        }

        suspend fun awaitOutgoingAction(action: String): JSONObject = withTimeout(2_000L) {
            while (true) {
                val found = drainDecryptedActions().lastOrNull { it.optString("action") == action }
                if (found != null) return@withTimeout found
                delay(15L)
            }
            @Suppress("UNREACHABLE_CODE")
            JSONObject()
        }

        fun sendFromPc(innerJson: String) {
            val env = pcChannel!!.encrypt(innerJson.toByteArray(StandardCharsets.UTF_8))
            val wire = JSONObject()
                .put("type", "encrypted_message")
                .put("sender_id", pcId)
                .put("payload", env.toJson())
                .toString()
            listener.onMessage(ws, wire)
        }

        fun close() {
            repo.shutdown()
            prefsHandle.close()
            db.close()
            scope.cancel()
        }
    }

    private fun createValidPngBase64(width: Int = 24, height: Int = 16, color: Int = 0xFF1565C0.toInt()): String {
        val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bmp.eraseColor(color)
        val out = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 100, out)
        return Base64.toBase64String(out.toByteArray())
    }

    // -------------------------------------------------------------------------
    // 1 & 2. PC Registration Identity Consistency + State Isolation
    // -------------------------------------------------------------------------

    @Test
    fun `1 - Authenticated PC identity is shared across file ops and viewing, and errors or offline transitions never clear valid registration`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ContractSessionHarness(context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            // Active authenticated PC ID matches the paired session peer consistently
            assertEquals(harness.pcId, harness.repo.activeAuthenticatedPcId())
            assertTrue(harness.prefs.settingsFlow.first().hasRegisteredWithRelay)
            assertTrue(harness.prefs.settingsFlow.first().pinnedPcPublicKeys.containsKey(harness.pcId))

            // Even if selectedDeviceId momentarily drifts, file operations and desktop viewing use the authenticated peer consistently
            harness.prefs.setSelectedDeviceId("stale-other-pc")
            delay(50L)
            assertEquals(harness.pcId, harness.repo.activeAuthenticatedPcId())
            assertNull(harness.repo.checkFailClosedGuardsFast())

            // File browse and desktop stream both dispatch to the authenticated peer
            harness.repo.browseDirectory(".")
            val fileReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.FILE_LIST)
            assertEquals(ProtocolConfig.DEFAULT_PC_PROJECT, fileReq.getJSONObject("payload").getString("project_name"))

            // Simulate file operation error and stream error — MUST NEVER wipe relay registration or pinned PC key
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${fileReq.getString("request_id")}","ok":false,"action":"file.list","data":null,"error":{"code":"PERMISSION_DENIED","message":"Access denied"}}"""
            )
            delay(60L)
            assertTrue(harness.prefs.settingsFlow.first().hasRegisteredWithRelay)
            assertTrue(harness.repo.securityState.value.isRegisteredWithRelay)
            assertTrue(harness.prefs.settingsFlow.first().pinnedPcPublicKeys.containsKey(harness.pcId))

            // Transient unauthenticated relay error retries signed register_apk once without wiping hasRegisteredWithRelay
            harness.sentFrames.clear()
            harness.listener.onMessage(
                harness.ws,
                """{"type":"error","code":"unauthenticated","message":"Transient auth check"}"""
            )
            val reRegister = harness.awaitRawFrame { it.contains(""""type":"register_apk"""") }
            assertTrue(reRegister.contains(harness.repo.identity.value.deviceId))
            assertTrue(harness.prefs.settingsFlow.first().hasRegisteredWithRelay)
        } finally {
            harness.close()
        }
    }

    // -------------------------------------------------------------------------
    // 3. Default PC Project "__pc__" for File Browse, Upload, Download
    // -------------------------------------------------------------------------

    @Test
    fun `2 - File browse, upload, and download default to __pc__ when no custom project is registered while rejecting explicit blank or traversal`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ContractSessionHarness(context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            // PC reports zero custom projects -> selectedProjectName defaults to "__pc__"
            val projReqId = harness.repo.refreshProjects().getOrThrow()
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"$projReqId","ok":true,"action":"project.list","data":{"projects":[]}}"""
            )
            withTimeout(2_000L) {
                harness.repo.selectedProjectName.first { it == ProtocolConfig.DEFAULT_PC_PROJECT }
            }

            // Browse defaults cleanly to "__pc__"
            harness.clearCapturedActions()
            harness.repo.browseDirectory(".")
            val browseReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.FILE_LIST)
            assertEquals("__pc__", browseReq.getJSONObject("payload").getString("project_name"))
            assertEquals(".", browseReq.getJSONObject("payload").getString("relative_dir"))

            // Upload defaults cleanly to "__pc__"
            harness.clearCapturedActions()
            val uploadRes = harness.repo.requestFileUpload("notes.txt", "Hello NEXUS".toByteArray())
            assertTrue(uploadRes.isSuccess)
            val upInit = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.FILE_TRANSFER_INIT)
            assertEquals("__pc__", upInit.getJSONObject("payload").getString("project_name"))
            assertEquals("upload", upInit.getJSONObject("payload").getString("direction"))

            // Download defaults cleanly to "__pc__"
            harness.clearCapturedActions()
            val entry = RemoteFileEntry("readme.txt", "readme.txt", isDirectory = false, sizeBytes = 10L, modifiedMs = 1L)
            harness.repo.requestFileDownload(entry)
            val dlInit = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.FILE_TRANSFER_INIT)
            assertEquals("__pc__", dlInit.getJSONObject("payload").getString("project_name"))
            assertEquals("download", dlInit.getJSONObject("payload").getString("direction"))

            // Explicit whitespace projectName and path traversal STILL fail closed!
            harness.clearCapturedActions()
            harness.repo.requestFileDownload(entry, projectName = "   ")
            assertTrue(harness.repo.resolveEffectiveFileProject("../evil").isFailure)
            assertTrue(harness.drainDecryptedActions().none { it.optString("action") == ProtocolConfig.InnerAction.FILE_TRANSFER_INIT })
        } finally {
            harness.close()
        }
    }

    // -------------------------------------------------------------------------
    // 4 & 5. Desktop Mode vs Application Mode Strict Isolation & No Fallback
    // -------------------------------------------------------------------------

    @Test
    fun `3 - Desktop frames never leak into app viewer, app frames never leak into desktop viewer, and missing HWND never falls back to desktop capture`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ContractSessionHarness(context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            // 1. Open GUI app with valid HWND -> auto-starts app-window stream ONLY
            val app = RemoteRegisteredApp(
                appId = "notepad",
                name = "Notepad",
                isAvailable = true,
                isRunning = true,
                outputType = AppOutputMode.SCREENSHOT,
                hwnd = 445566L
            )
            harness.repo.openAppOutput(app = app)
            val startReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START)
            assertEquals(445566L, startReq.getJSONObject("payload").getLong("hwnd"))
            assertEquals("window", startReq.getJSONObject("payload").getString("stream_mode"))
            assertFalse(harness.repo.screenState.value.isStreaming)

            val desktopPng = createValidPngBase64(64, 48, 0xFFD32F2F.toInt())
            val wrongWinPng = createValidPngBase64(32, 32, 0xFF7B1FA2.toInt())
            val rightWinPng = createValidPngBase64(40, 30, 0xFF2E7D32.toInt())

            // In-flight desktop frame arriving during Application Mode MUST BE DROPPED
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","session_id":"${harness.sessionId}","data":{"frame_id":"desk-bleed-1","sequence":1,"stream_mode":"desktop","width":64,"height":48,"format":"png","frame_base64":"$desktopPng"}}"""
            )
            // Frame from an unrelated window HWND MUST BE DROPPED
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","session_id":"${harness.sessionId}","data":{"frame_id":"wrong-win-1","sequence":2,"stream_mode":"window","hwnd":999999,"width":32,"height":32,"format":"png","frame_base64":"$wrongWinPng"}}"""
            )
            delay(150L)
            assertNull(harness.repo.renderedWindowFrame.value)
            assertNull(harness.repo.renderedDesktopFrame.value)

            // Matching app-window frame routes ONLY to renderedWindowFrame (NEVER renderedDesktopFrame)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","session_id":"${harness.sessionId}","data":{"frame_id":"app-win-1","sequence":3,"stream_mode":"window","hwnd":445566,"width":40,"height":30,"format":"png","frame_base64":"$rightWinPng"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.renderedWindowFrame.first { it != null && it.frameId == "app-win-1" }
            }
            assertEquals(40, harness.repo.renderedWindowFrame.value?.widthPx)
            assertNull(harness.repo.renderedDesktopFrame.value)

            // 2. App with NO valid HWND MUST NEVER fall back to desktop.capture or full desktop stream
            harness.clearCapturedActions()
            val noHwndApp = RemoteRegisteredApp(
                appId = "calc",
                name = "Calculator",
                isAvailable = true,
                isRunning = false,
                outputType = AppOutputMode.SCREENSHOT,
                hwnd = null
            )
            harness.repo.openAppOutput(app = noHwndApp)
            assertFalse(harness.repo.appOutputState.value?.isLiveStreaming == true)
            assertNotNull(harness.repo.appOutputState.value?.windowUnavailableReason)
            assertTrue(harness.repo.refreshAppScreenshot().isFailure)
            assertFalse(harness.drainDecryptedActions().any { it.optString("action") == ProtocolConfig.InnerAction.DESKTOP_CAPTURE })
            assertFalse(harness.drainDecryptedActions().any { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_START })
        } finally {
            harness.close()
        }
    }

    // -------------------------------------------------------------------------
    // 6. Closed Application Window Handling
    // -------------------------------------------------------------------------

    @Test
    fun `4 - Closing selected application window stops only app stream, clears stale frames, shows closed state, and never switches to desktop`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ContractSessionHarness(context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            val app = RemoteRegisteredApp(
                appId = "vscode",
                name = "VS Code",
                isAvailable = true,
                isRunning = true,
                outputType = AppOutputMode.SCREENSHOT,
                hwnd = 778899L
            )
            harness.repo.openAppOutput(app = app)
            harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START)

            val winPng = createValidPngBase64(36, 24)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","session_id":"${harness.sessionId}","data":{"frame_id":"vscode-1","sequence":1,"stream_mode":"window","hwnd":778899,"width":36,"height":24,"format":"png","frame_base64":"$winPng"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.renderedWindowFrame.first { it?.frameId == "vscode-1" }
            }

            // PC signals app closed via app.state_changed(running=false)
            harness.clearCapturedActions()
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"app.state_changed","session_id":"${harness.sessionId}","data":{"app_id":"vscode","running":false}}"""
            )
            val stopReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_STOP)
            assertEquals("client_stopped", stopReq.getJSONObject("payload").getString("reason"))

            val outState = harness.repo.appOutputState.value
            assertNotNull(outState)
            assertTrue(outState!!.isWindowClosed)
            assertFalse(outState.isLiveStreaming)
            assertEquals("CLOSED", outState.executionStatus)
            assertNull(outState.hwnd)
            assertNull(outState.screenshotBytes)
            assertNull(harness.repo.renderedWindowFrame.value)
            // MUST NOT auto-switch to desktop mode!
            assertFalse(harness.repo.screenState.value.isStreaming)
            assertFalse(harness.drainDecryptedActions().any { it.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_START })

            // Verify AppOutputViewerScreen renders explicit closed-window UI
            composeRule.setContent {
                Remote296Theme {
                    AppOutputViewerScreen(
                        outputState = outState,
                        isSessionActive = true,
                        onRefreshScreenshot = {},
                        onCancelTask = {},
                        onOpenLiveDesktop = {},
                        onCloseViewer = {}
                    )
                }
            }
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("app_output_window_closed_state").assertIsDisplayed()
        } finally {
            harness.close()
        }
    }

    // -------------------------------------------------------------------------
    // 7. Existing Browser Reuse & Multi-Window Selection by HWND
    // -------------------------------------------------------------------------

    @Test
    fun `5 - Already-running browser reuses existing window by HWND instead of spawning duplicate windows`(): Unit = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ContractSessionHarness(context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            // Populate catalog with Chrome + two open Chrome windows
            val appsReq = harness.repo.refreshRegisteredApps().getOrThrow()
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"$appsReq","ok":true,"action":"app.list","data":{"apps":[{"app_id":"chrome","name":"Google Chrome","available":true,"running":true,"output_type":"screenshot","primary_hwnd":10101}]}}"""
            )
            val winsReq = harness.repo.refreshRemoteWindows().getOrThrow()
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"$winsReq","ok":true,"action":"app.list_windows","data":{"windows":[{"hwnd":10101,"title":"Docs - Google Chrome","process_name":"chrome.exe","app_id":"chrome","is_active":false},{"hwnd":20202,"title":"GitHub - Google Chrome","process_name":"chrome.exe","app_id":"chrome","is_active":true}]}}"""
            )
            withTimeout(2_000L) {
                harness.repo.remoteWindows.first { it.size == 2 }
            }

            // Launching already-running Chrome with preferredHwnd=10101 focuses HWND 10101 and starts window stream — NO duplicate app.launch!
            harness.clearCapturedActions()
            val reuseRes = harness.repo.launchRemoteApp("chrome", openInViewer = true, preferredHwnd = 10101L, reuseExisting = true)
            assertTrue(reuseRes.isSuccess)

            val focusReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_FOCUS)
            assertEquals(10101L, focusReq.getJSONObject("payload").getLong("hwnd"))
            val streamReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.VIDEO_STREAM_START)
            assertEquals(10101L, streamReq.getJSONObject("payload").getLong("hwnd"))
            assertFalse(harness.drainDecryptedActions().any { it.optString("action") == ProtocolConfig.InnerAction.APP_LAUNCH })
        } finally {
            harness.close()
        }
    }

    // -------------------------------------------------------------------------
    // 8. PowerShell Terminal UI: ANSI Sanitization, Bounded Output & Input
    // -------------------------------------------------------------------------

    @Test
    fun `6 - PowerShell terminal strips ANSI safely, keeps bounded scrollable output panel, and keeps input accessible`() {
        // Verify ANSI CSI & OSC stripping while preserving Unicode & newlines
        val rawAnsi = "\u001B[32mPS C:\\Users\\Dev>\u001B[0m Get-ChildItem\r\n\u001B[1;34msrc\u001B[0m  ✓ ready\n"
        val clean = stripTerminalAnsiCodes(rawAnsi)
        assertEquals("PS C:\\Users\\Dev> Get-ChildItem\nsrc  ✓ ready\n", clean)

        val largeMultilineOutput = (1..250).joinToString("\n") { idx ->
            "\u001B[36m[line-$idx]\u001B[0m PowerShell output line #$idx with long path C:\\Projects\\NEXUS\\module_$idx"
        }
        val activePc = DeviceEntity(
            deviceId = "pc-term-01",
            name = "NEXUS-WORKSTATION",
            platform = "windows",
            isOnline = true,
            isPaired = true,
            lastSeenMs = 1L
        )
        val uiState = Remote296UiState(
            settings = AppSettings(selectedDeviceId = "pc-term-01"),
            relayState = RelayConnectionState.CONNECTED,
            security = SecuritySessionState(
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED,
                isRegisteredWithRelay = true
            ),
            devices = listOf(activePc),
            selectedProjectName = ProtocolConfig.DEFAULT_PC_PROJECT,
            interactiveTerminalState = InteractiveTerminalState(
                sessionId = "term-ps-99",
                shell = "powershell",
                cwd = "C:\\Users\\Dev",
                status = "RUNNING",
                output = largeMultilineOutput
            )
        )

        val submittedInputs = mutableListOf<String>()
        composeRule.setContent {
            Remote296Theme {
                TerminalScreen(
                    uiState = uiState,
                    onRunCommand = {},
                    onCancelCommand = {},
                    onClearHistory = {},
                    onNavigateToDashboard = {},
                    onSendInteractiveTerminalInput = { submittedInputs.add(it) }
                )
            }
        }
        composeRule.waitForIdle()

        // Bounded scrollable output panel & list exist AND bottom input + execute button stay visible & enabled
        composeRule.onNodeWithTag("terminal_output_panel").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_output_list").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_command_input").assertIsDisplayed().assertIsEnabled()
        composeRule.onNodeWithTag("terminal_run_button").assertIsDisplayed().assertIsEnabled()

        // Typing and submitting sends cleanly to interactive PowerShell session
        composeRule.onNodeWithTag("terminal_command_input").performTextInput("Get-Date")
        composeRule.onNodeWithTag("terminal_run_button").performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("Get-Date"), submittedInputs)

        // Ctrl+C toolbar shortcut sends raw ETX (\u0003) interrupt to active interactive PowerShell session
        composeRule.onNodeWithTag("console_shortcut_ctrl_c").performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("Get-Date", "\u0003"), submittedInputs)
    }
}
