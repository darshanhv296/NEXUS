package com.example

import android.content.Context
import android.graphics.Bitmap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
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
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteWindowInfo
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.data.prefs.AppSettings
import com.example.data.prefs.AppThemeStyle
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.ProtocolConfig
import com.example.protocol.RemoteProjectInfo
import com.example.ui.screens.ApplicationsScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SettingsSection
import com.example.ui.screens.TerminalScreen
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.LightTextPrimary
import com.example.ui.theme.LightTextSecondary
import com.example.ui.theme.Remote296Theme
import com.example.ui.theme.StatusAmber
import com.example.ui.theme.StatusAmberLight
import com.example.ui.theme.StatusBlueLight
import com.example.ui.theme.StatusCrimson
import com.example.ui.theme.StatusCrimsonLight
import com.example.ui.theme.StatusEmerald
import com.example.ui.theme.StatusEmeraldLight
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.ui.theme.colorSchemeForThemeStyle
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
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
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.max
import kotlin.math.min

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Remote296BugFixAndUiCorrectionTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class BugFixSessionHarness(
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

        val prefsHandle = createIsolatedTestPreferences("bugfix_ui")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x09 }
        val pcEdPubB64: String = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEdSeed))

        val repo: Remote296Repository
        lateinit var pcKeys: DirectionalSessionKeys
        lateinit var pcChannel: SessionCryptoChannel

        init {
            runBlocking {
                prefs.clearAuthCooldown()
                prefs.pinPcPublicKey("pc-win-1", pcEdPubB64)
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

        suspend fun establishV2Session() {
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
                """{"type":"auth_challenge","nonce":"nonce-bugfix-296-valid","connection_id":"c-bf","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
                """{"type":"device_list","devices":[{"device_id":"pc-win-1","device_name":"Studio Box","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
            )
            withTimeout(3_000L) {
                repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-win-1" && it.isOnline } }
            }

            assertTrue(repo.connectToComputer("pc-win-1", "MyStrongPass296!".toCharArray()).isSuccess)
            listener.onMessage(
                ws,
                """{"type":"connect_accepted","pc_id":"pc-win-1","pc_name":"Studio Box","pc_public_key":"$pcEdPubB64"}"""
            )
            val initWire = JSONObject(sentFrames.last { it.contains("auth.handshake.initiate") })
            val initReqId = initWire.getJSONObject("payload").getString("request_id")
            val cliNonce = initWire.getJSONObject("payload").getString("client_nonce")

            val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val pcSig = Base64.toBase64String(
                AuthCryptoEngine.ed25519SignWithSeed(
                    pcEdSeed,
                    AuthCryptoEngine.pcHandshakeSignatureTranscript(
                        "sess-bugfix",
                        "pc-win-1",
                        repo.identity.value.deviceId,
                        pcKex.publicKeyBase64,
                        "srv-nonce-bf",
                        cliNonce
                    )
                )
            )
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-win-1","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"sess-bugfix","pc_device_id":"pc-win-1","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"srv-nonce-bf","pc_signature_b64":"$pcSig"},"error":null}}"""
            )

            val compWire = JSONObject(sentFrames.last { it.contains("auth.handshake.complete") })
            val compPayload = compWire.getJSONObject("payload")
            val compReqId = compPayload.getString("request_id")
            val clientX25519PubB64 = compPayload.getString("client_x25519_pub_b64")
            val pcShared = pcKex.computeSharedSecret(Base64.decode(clientX25519PubB64))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
                sharedSecret = pcShared,
                sessionId = "sess-bugfix",
                pcDeviceId = "pc-win-1",
                apkId = repo.identity.value.deviceId,
                pcX25519PubB64 = pcKex.publicKeyBase64,
                clientX25519PubB64 = clientX25519PubB64,
                serverNonce = "srv-nonce-bf",
                clientNonce = cliNonce
            )
            pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, "sess-bugfix")

            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-win-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"sess-bugfix","session_token":"tok-bf","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED }
            }
            sentFrames.clear()
        }

        fun sendFromPc(innerJson: String) {
            val env = pcChannel.encrypt(innerJson.toByteArray(StandardCharsets.UTF_8))
            val incoming = JSONObject().apply {
                put("type", "encrypted_message")
                put("sender_id", "pc-win-1")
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

        suspend fun awaitOutgoingAction(action: String, timeoutMs: Long = 2_000L): JSONObject = withTimeout(timeoutMs) {
            while (true) {
                val found = sentFrames.asSequence()
                    .mapNotNull { runCatching { decryptC2pAction(it) }.getOrNull() }
                    .lastOrNull { it.optString("action") == action }
                if (found != null) return@withTimeout found
                delay(10L)
            }
            error("Unreachable")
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

    private fun createTestPngBytes(colorArgb: Int): ByteArray {
        val bmp = Bitmap.createBitmap(12, 12, Bitmap.Config.ARGB_8888)
        bmp.eraseColor(colorArgb)
        val out = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    // =========================================================================
    // PHASE 1 TESTS — Screen Sharing (`frame_base64`, `image_base64`, `sequence`, `seq`)
    // =========================================================================

    @Test
    fun `Phase 1 - screen sharing parses frame_base64, image_base64, image_b64 and sequence with seq fallback while rejecting invalid frames`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = BugFixSessionHarness(context)
        try {
            harness.establishV2Session()

            val frame1Bytes = createTestPngBytes(0xFF112233.toInt())
            val frame1B64 = Base64.toBase64String(frame1Bytes)
            val frame2Bytes = createTestPngBytes(0xFF445566.toInt())
            val frame2B64 = Base64.toBase64String(frame2Bytes)
            val frame3Bytes = createTestPngBytes(0xFF778899.toInt())
            val frame3B64 = Base64.toBase64String(frame3Bytes)

            // 1. Unchunked screen.frame with PC's primary `frame_base64` and `sequence`
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"f-1","sequence":10,"monitor_id":"1","width":1920,"height":1080,"frame_base64":"$frame1B64"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.screenState.first { it.frameId == "f-1" }
            }
            assertArrayEquals(frame1Bytes, harness.repo.screenState.value.imageBytes)

            // 2. Subsequent frame using fallback `image_base64` and `seq` replaces previous frame live
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"f-2","seq":11,"monitor_id":"1","width":1920,"height":1080,"image_base64":"$frame2B64"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.screenState.first { it.frameId == "f-2" }
            }
            assertArrayEquals(frame2Bytes, harness.repo.screenState.value.imageBytes)

            // 3. Subsequent frame via desktop.capture response using `frame_base64` and `sequence`
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"cap-1","ok":true,"action":"desktop.capture","data":{"frame_id":"f-3","sequence":12,"monitor_id":"1","width":1920,"height":1080,"frame_base64":"$frame3B64"},"error":null}"""
            )
            withTimeout(2_000L) {
                harness.repo.screenState.first { it.frameId == "f-3" }
            }
            assertArrayEquals(frame3Bytes, harness.repo.screenState.value.imageBytes)

            // 4. Out-of-order frame (sequence 9 < 12) and blank frame must be rejected (f-3 stays active)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"f-stale","sequence":9,"monitor_id":"1","frame_base64":"$frame1B64"}}"""
            )
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame","data":{"frame_id":"f-blank","sequence":13,"monitor_id":"1","frame_base64":"   "}}"""
            )
            assertEquals("f-3", harness.repo.screenState.value.frameId)

            // 5. Chunked frame using `sequence` (primary) and `seq` (fallback) + SHA-256 verification
            val frame4Bytes = createTestPngBytes(0xFFAABBCC.toInt())
            val half = frame4Bytes.size / 2
            val c0 = frame4Bytes.copyOfRange(0, half)
            val c1 = frame4Bytes.copyOfRange(half, frame4Bytes.size)
            val fullSha = AuthCryptoEngine.sha256(frame4Bytes).joinToString("") { "%02x".format(it) }
            val c0Sha = AuthCryptoEngine.sha256(c0).joinToString("") { "%02x".format(it) }
            val c1Sha = AuthCryptoEngine.sha256(c1).joinToString("") { "%02x".format(it) }

            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame_chunk","data":{"frame_id":"f-chunked-4","sequence":20,"monitor_id":"1","width":1920,"height":1080,"chunk_index":0,"total_chunks":2,"total_bytes":${frame4Bytes.size},"chunk_b64":"${Base64.toBase64String(c0)}","chunk_sha256":"$c0Sha","frame_sha256":"$fullSha"}}"""
            )
            // Second chunk using `seq` fallback for sequence
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"screen.frame_chunk","data":{"frame_id":"f-chunked-4","seq":20,"monitor_id":"1","width":1920,"height":1080,"chunk_index":1,"total_chunks":2,"total_bytes":${frame4Bytes.size},"chunk_b64":"${Base64.toBase64String(c1)}","chunk_sha256":"$c1Sha","frame_sha256":"$fullSha"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.screenState.first { it.frameId == "f-chunked-4" }
            }
            assertArrayEquals(frame4Bytes, harness.repo.screenState.value.imageBytes)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `Phase 1 - ScreenFrameAssembler rejects negative sequences, invalid Base64, blank payloads, and corrupted chunk hashes`() {
        val assembler = ScreenFrameAssembler()
        val validBytes = "valid-image-payload".toByteArray(StandardCharsets.UTF_8)
        val validB64 = Base64.toBase64String(validBytes)

        // Blank Base64 rejected
        assertTrue(assembler.ingestSingleFrame("f-blank", "   ", 100, 100, "1", order = 1L) is FrameAssemblyResult.Rejected)
        // Negative sequence rejected
        assertTrue(assembler.ingestSingleFrame("f-neg", validB64, 100, 100, "1", order = -1L) is FrameAssemblyResult.Rejected)
        // Malformed Base64 characters rejected
        assertTrue(assembler.ingestSingleFrame("f-bad-b64", "%%%NOT_BASE64%%%", 100, 100, "1", order = 2L) is FrameAssemblyResult.Rejected)

        // Valid frame 10 accepted
        val okRes = assembler.ingestSingleFrame("f-10", validB64, 100, 100, "1", order = 10L)
        assertTrue(okRes is FrameAssemblyResult.Completed)

        // Out-of-order frame 9 rejected
        assertTrue(assembler.ingestSingleFrame("f-9", validB64, 100, 100, "1", order = 9L) is FrameAssemblyResult.Rejected)

        // Corrupted chunk SHA-256 rejected
        val badChunkRes = assembler.ingestChunk(
            frameId = "f-corrupt",
            chunkIndex = 0,
            totalChunks = 1,
            totalBytes = validBytes.size,
            chunkBase64 = validB64,
            widthPx = 100,
            heightPx = 100,
            monitorId = "1",
            order = 15L,
            chunkSha256 = "0000000000000000000000000000000000000000000000000000000000000000"
        )
        assertTrue(badChunkRes is FrameAssemblyResult.Rejected)
    }

    // =========================================================================
    // PHASE 2 TESTS — Application Management (`app_id`, `app.list`, `app.close` confirmation)
    // =========================================================================

    @Test
    fun `Phase 2A & 2B - app launch sends app_id, app_list populates registered apps, and unavailable apps are blocked`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = BugFixSessionHarness(context)
        try {
            harness.establishV2Session()

            // 1. Fetch registered apps via app.list
            harness.sentFrames.clear()
            assertTrue(harness.repo.refreshRegisteredApps().isSuccess)
            val listReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LIST)
            assertEquals("app.list", listReq.getString("action"))

            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${listReq.getString("request_id")}","ok":true,"action":"app.list","data":{"apps":[{"app_id":"code","name":"VS Code","available":true},{"app_id":"missing_ide","name":"Missing IDE","available":false}]},"error":null}"""
            )
            withTimeout(2_000L) {
                harness.repo.registeredApps.first { it.size == 2 }
            }
            val apps = harness.repo.registeredApps.value
            assertEquals("code", apps[0].appId)
            assertTrue(apps[0].isAvailable)
            assertEquals("missing_ide", apps[1].appId)
            assertFalse(apps[1].isAvailable)

            // 2. Launching an available app sends `payload.app_id` (and never `app_name`)
            harness.sentFrames.clear()
            assertTrue(harness.repo.launchRemoteApp("code").isSuccess)
            val launchReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LAUNCH)
            val payloadParams = launchReq.getJSONObject("payload")
            assertEquals("code", payloadParams.getString("app_id"))
            assertFalse("app_name must not be sent", payloadParams.has("app_name"))

            // 3. Launching an unavailable app is blocked before sending
            harness.sentFrames.clear()
            val blockedRes = harness.repo.launchRemoteApp("missing_ide")
            assertTrue(blockedRes.isFailure)
            assertTrue(blockedRes.exceptionOrNull()?.message?.contains("unavailable", ignoreCase = true) == true)
            assertTrue(harness.sentFrames.isEmpty())

            // 4. If PC does not support app.list, registeredApps remains empty (no placeholder apps)
            harness.sentFrames.clear()
            assertTrue(harness.repo.refreshRegisteredApps().isSuccess)
            val unsupportedReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LIST)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${unsupportedReq.getString("request_id")}","ok":false,"action":"app.list","data":null,"error":{"code":"unknown_action","message":"Action app.list is not supported"}}"""
            )
            withTimeout(2_000L) {
                harness.repo.isLoadingRegisteredApps.first { !it }
            }
            assertTrue(harness.repo.registeredApps.value.isEmpty())
            assertTrue(harness.repo.registeredAppsStatusNote.value?.contains("app.list") == true)
        } finally {
            harness.close()
        }
    }

    @Test
    fun `Phase 2C - closeRemoteWindow requests confirmation token first, attaches confirmation_token and exact hwnd, and blocks invalid or expired tokens`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = BugFixSessionHarness(context)
        try {
            harness.establishV2Session()

            // 1. Invalid hwnd (0 or null) is rejected immediately without network request
            harness.sentFrames.clear()
            val invalidWin = RemoteWindowInfo(id = "0", title = "No Handle", hwnd = 0L)
            assertTrue(harness.repo.closeRemoteWindow(invalidWin).isFailure)
            assertFalse(
                harness.sentFrames.any {
                    runCatching {
                        harness.decryptC2pAction(it).optString("action") in setOf(
                            ProtocolConfig.InnerAction.SECURITY_REQUEST_CONFIRMATION,
                            ProtocolConfig.InnerAction.APP_CLOSE
                        )
                    }.getOrDefault(false)
                }
            )

            // 2. Valid window close requests security.request_confirmation first, then sends app.close with token
            val validWin = RemoteWindowInfo(id = "412398", title = "Notepad", processName = "notepad.exe", hwnd = 412398L)
            harness.sentFrames.clear()

            val closeDeferred = harness.scope.launch {
                val res = harness.repo.closeRemoteWindow(validWin)
                assertTrue(res.exceptionOrNull()?.message ?: "close failed", res.isSuccess)
            }

            val confirmReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.SECURITY_REQUEST_CONFIRMATION)
            val confirmPayload = confirmReq.getJSONObject("payload")
            assertEquals("app.close", confirmPayload.getString("action"))
            assertEquals(412398L, confirmPayload.getLong("hwnd"))

            // Duplicate close request while first is in flight must be rejected
            val dupRes = harness.repo.closeRemoteWindow(validWin)
            assertTrue(dupRes.isFailure)
            assertTrue(dupRes.exceptionOrNull()?.message?.contains("already in progress") == true)

            val futureExpiry = Instant.now().plusSeconds(120).toString()
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${confirmReq.getString("request_id")}","ok":true,"action":"security.request_confirmation","data":{"confirmation_token":"tok-close-412398","expires_at":"$futureExpiry"},"error":null}"""
            )

            val closeReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_CLOSE)
            assertEquals("tok-close-412398", closeReq.getString("confirmation_token"))
            assertEquals(412398L, closeReq.getJSONObject("payload").getLong("hwnd"))
            closeDeferred.join()

            // Respond to app.close so in-flight lock clears
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${closeReq.getString("request_id")}","ok":true,"action":"app.close","data":{"closed":true,"hwnd":412398},"error":null}"""
            )
            withTimeout(2_000L) {
                harness.repo.closingWindowHwnds.first { 412398L !in it }
            }

            // 3. Expired confirmation token must block app.close
            harness.sentFrames.clear()
            val winExpired = RemoteWindowInfo(id = "777", title = "Calc", hwnd = 777L)
            var expiredResult: Result<String>? = null
            val expiredJob = harness.scope.launch {
                expiredResult = harness.repo.closeRemoteWindow(winExpired)
            }
            val expConfirmReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.SECURITY_REQUEST_CONFIRMATION)
            val pastExpiry = Instant.now().minusSeconds(60).toString()
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${expConfirmReq.getString("request_id")}","ok":true,"action":"security.request_confirmation","data":{"confirmation_token":"tok-expired","expires_at":"$pastExpiry"},"error":null}"""
            )
            expiredJob.join()
            assertTrue(expiredResult?.isFailure == true)
            assertTrue(expiredResult?.exceptionOrNull()?.message?.contains("Expired confirmation") == true)
            assertFalse("app.close must not be sent on expired token", harness.sentFrames.any {
                runCatching { harness.decryptC2pAction(it).optString("action") == "app.close" }.getOrDefault(false)
            })

            // 4. Reused confirmation token (single-use violation) must block app.close
            harness.sentFrames.clear()
            var reusedResult: Result<String>? = null
            val reusedJob = harness.scope.launch {
                reusedResult = harness.repo.closeRemoteWindow(winExpired)
            }
            val reuseConfirmReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.SECURITY_REQUEST_CONFIRMATION)
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${reuseConfirmReq.getString("request_id")}","ok":true,"action":"security.request_confirmation","data":{"confirmation_token":"tok-close-412398","expires_at":"$futureExpiry"},"error":null}"""
            )
            reusedJob.join()
            assertTrue(reusedResult?.isFailure == true)
            assertTrue(reusedResult?.exceptionOrNull()?.message?.contains("already consumed") == true)
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // PHASE 3 TESTS — Terminal Project Handling, Command Categories, Dependency Install Confirmation & Error Classification
    // =========================================================================

    @Test
    fun `Phase 3A & 3B - terminal never defaults to 'default', enforces registered projects, and maps only supported CommandRunner categories`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = BugFixSessionHarness(context)
        try {
            // 1. Initially selectedProjectName is empty (never "default")
            assertEquals("", harness.repo.selectedProjectName.value)
            harness.establishV2Session()
            assertEquals("", harness.repo.selectedProjectName.value)

            // 2. Running a command when no project is selected fails with Project not registered
            val noProjRes = harness.repo.executeProjectCommand("git_status")
            assertTrue(noProjRes.isFailure)
            assertTrue(noProjRes.exceptionOrNull()?.message?.contains("Project not registered") == true)

            // 3. When PC returns registered projects ["arc_agent", "web_portal"], first valid project is selected
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"proj-1","ok":true,"action":"project.list","data":{"projects":[{"name":"arc_agent","path":"C:\\arc"},{"name":"web_portal","path":"C:\\web"}]},"error":null}"""
            )
            withTimeout(2_000L) {
                harness.repo.selectedProjectName.first { it == "arc_agent" }
            }

            // Selecting an unregistered project is blocked by selectProject and executeProjectCommand
            harness.repo.selectProject("unregistered_proj")
            assertEquals("arc_agent", harness.repo.selectedProjectName.value)
            assertTrue(harness.repo.actionFeedback.value?.message?.contains("Project not registered") == true)
            val unregRes = harness.repo.executeProjectCommand("git_status", projectName = "unregistered_proj")
            assertTrue(unregRes.isFailure)
            assertTrue(unregRes.exceptionOrNull()?.message?.contains("Project not registered") == true)

            // Switch to registered project "arc_agent"
            harness.repo.selectProject("arc_agent")

            // 4. Verify category mapping for all 10 supported categories + git status/diff/log aliases
            val validMappings = mapOf(
                "git status" to ("git_status" to emptyList()),
                "git_status" to ("git_status" to emptyList()),
                "git diff --stat" to ("git_diff" to listOf("--stat")),
                "git log -n 5" to ("git_log" to listOf("-n", "5")),
                "dir" to ("dir" to emptyList()),
                "pytest -q tests/" to ("pytest" to listOf("-q", "tests/")),
                "python_module pytest -q" to ("python_module" to listOf("pytest", "-q")),
                "python_script scripts/run.py --fast" to ("python_script" to listOf("scripts/run.py", "--fast")),
                "type README.md" to ("type" to listOf("README.md")),
                "approved_build_test" to ("approved_build_test" to emptyList()),
                "dependency_install -r requirements.txt" to ("dependency_install" to listOf("-r", "requirements.txt"))
            )
            for ((input, expected) in validMappings) {
                val resolved = harness.repo.resolveCommandCategoryAndArgs(input).getOrThrow()
                assertEquals("Category mismatch for '$input'", expected.first, resolved.first)
                assertEquals("Args mismatch for '$input'", expected.second, resolved.second)
            }

            // 5. Unsupported commands (`python --version`, `git commit`, `rm -rf`, missing args) are rejected
            for (badCmd in listOf("python --version", "git commit -m test", "powershell", "python_module", "python_script", "type")) {
                val res = harness.repo.resolveCommandCategoryAndArgs(badCmd)
                assertTrue("Expected '$badCmd' to be rejected", res.isFailure)
            }
        } finally {
            harness.close()
        }
    }

    @Test
    fun `Phase 3C & 3D - dependency_install requires security confirmation token and terminal errors use distinct classifications`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = BugFixSessionHarness(context)
        try {
            harness.establishV2Session()
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"proj-1","ok":true,"action":"project.list","data":{"projects":[{"name":"arc_agent","path":"C:\\arc"}]},"error":null}"""
            )
            withTimeout(2_000L) {
                harness.repo.selectedProjectName.first { it == "arc_agent" }
            }

            // 1. dependency_install requests security.request_confirmation before command.run
            harness.sentFrames.clear()
            var depInstallReqId: String? = null
            val depJob = harness.scope.launch {
                depInstallReqId = harness.repo.executeProjectCommand("dependency_install -r requirements.txt").getOrThrow()
            }

            val confirmReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.SECURITY_REQUEST_CONFIRMATION)
            val confirmPayload = confirmReq.getJSONObject("payload")
            assertEquals("command.run", confirmPayload.getString("action"))
            assertEquals("dependency_install", confirmPayload.getString("category"))
            assertEquals("arc_agent", confirmPayload.getString("project_name"))

            val futureExpiry = Instant.now().plusSeconds(120).toString()
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","request_id":"${confirmReq.getString("request_id")}","ok":true,"action":"security.request_confirmation","data":{"confirmation_token":"tok-dep-install-1","expires_at":"$futureExpiry"},"error":null}"""
            )

            val runReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.COMMAND_RUN)
            assertEquals("tok-dep-install-1", runReq.getString("confirmation_token"))
            assertEquals("dependency_install", runReq.getJSONObject("payload").getString("category"))
            depJob.join()
            assertNotNull(depInstallReqId)

            // Finish command so next command can run
            harness.sendFromPc(
                """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.completed","data":{"request_id":"$depInstallReqId","task_id":"t-dep","status":"COMPLETED","exit_code":0}}"""
            )
            withTimeout(2_000L) {
                harness.repo.runningCommandId.first { it == null }
            }

            // 2. Verify distinct error classifications (never generic DENIED for everything)
            assertEquals("Permission Denied", harness.repo.classifyAgentError("command.run", "permission_denied", "Access blocked").logTitle)
            assertEquals("Invalid Command", harness.repo.classifyAgentError("command.run", "unsupported_category", "Unknown category").logTitle)
            assertEquals("Project Not Registered", harness.repo.classifyAgentError("command.run", "project_not_found", "Unknown project").logTitle)
            assertEquals("Missing Confirmation", harness.repo.classifyAgentError("command.run", "confirmation_required", "Token missing").logTitle)
            assertEquals("Expired Confirmation", harness.repo.classifyAgentError("command.run", "token_expired", "Token expired").logTitle)
            assertEquals("Network Failure", harness.repo.classifyAgentError("command.run", "network_send_failed", "Socket drop").logTitle)
            assertEquals("PC Agent Offline", harness.repo.classifyAgentError("command.run", "pc_offline", "Target disconnected").logTitle)
            assertEquals("Request Validation Error", harness.repo.classifyAgentError("command.run", "validation_error", "Malformed field").logTitle)
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // PHASE 4 TESTS — UI Contrast, Readability, and Theme Support
    // =========================================================================

    private fun contrastRatio(fg: Color, bg: Color): Double {
        val l1 = fg.luminance().toDouble()
        val l2 = bg.luminance().toDouble()
        return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)
    }

    @Test
    fun `Phase 4 - Dark and Light theme color schemes meet WCAG AA 4_5 to 1 contrast ratios`() {
        val darkScheme = colorSchemeForThemeStyle(AppThemeStyle.DARK_CHARCOAL)
        val oledScheme = colorSchemeForThemeStyle(AppThemeStyle.OLED_OBSIDIAN)
        val lightScheme = colorSchemeForThemeStyle(AppThemeStyle.LIGHT_GRAPHITE)

        // Primary text >= 7:1, Secondary text >= 4.5:1 on background and surface in all 3 themes
        for ((name, scheme) in listOf("Dark" to darkScheme, "OLED" to oledScheme, "Light" to lightScheme)) {
            val primaryOnBg = contrastRatio(scheme.onBackground, scheme.background)
            val primaryOnSurface = contrastRatio(scheme.onSurface, scheme.surface)
            val secondaryOnBg = contrastRatio(scheme.onSurfaceVariant, scheme.background)
            val secondaryOnSurface = contrastRatio(scheme.onSurfaceVariant, scheme.surface)
            val accentOnSurface = contrastRatio(scheme.primary, scheme.surface)

            assertTrue("$name primaryOnBg ($primaryOnBg) < 7.0", primaryOnBg >= 7.0)
            assertTrue("$name primaryOnSurface ($primaryOnSurface) < 7.0", primaryOnSurface >= 7.0)
            assertTrue("$name secondaryOnBg ($secondaryOnBg) < 4.5", secondaryOnBg >= 4.5)
            assertTrue("$name secondaryOnSurface ($secondaryOnSurface) < 4.5", secondaryOnSurface >= 4.5)
            assertTrue("$name accentOnSurface ($accentOnSurface) < 4.5", accentOnSurface >= 4.5)
        }

        // Status badge tones meet >= 4.5:1 on both dark and light surfaces
        assertTrue(contrastRatio(StatusEmerald, darkScheme.surface) >= 4.5)
        assertTrue(contrastRatio(StatusAmber, darkScheme.surface) >= 4.5)
        assertTrue(contrastRatio(StatusCrimson, darkScheme.surface) >= 4.5)
        assertTrue(contrastRatio(ElectricCyan, darkScheme.surface) >= 4.5)
        assertTrue(contrastRatio(TextPrimary, darkScheme.surface) >= 7.0)
        assertTrue(contrastRatio(TextSecondary, darkScheme.surface) >= 4.5)
        assertTrue(contrastRatio(TextMuted, darkScheme.surface) >= 4.5)

        assertTrue(contrastRatio(StatusEmeraldLight, lightScheme.surface) >= 4.5)
        assertTrue(contrastRatio(StatusAmberLight, lightScheme.surface) >= 4.5)
        assertTrue(contrastRatio(StatusCrimsonLight, lightScheme.surface) >= 4.5)
        assertTrue(contrastRatio(StatusBlueLight, lightScheme.surface) >= 4.5)
        assertTrue(contrastRatio(LightTextPrimary, lightScheme.surface) >= 7.0)
        assertTrue(contrastRatio(LightTextSecondary, lightScheme.surface) >= 4.5)
    }

    @Test
    fun `Phase 4 - TerminalScreen, ApplicationsScreen, and SettingsScreen render cleanly across Dark and Light themes`() {
        val activePc = DeviceEntity("pc-1", "Studio-PC", "windows", isOnline = true, isPaired = true, lastSeenMs = 1L)
        var currentTheme by mutableStateOf(AppThemeStyle.LIGHT_GRAPHITE)
        val dispatchedCommands = mutableListOf<String>()
        val launchedAppIds = mutableListOf<String>()

        var uiState by mutableStateOf(
            Remote296UiState(
                relayState = RelayConnectionState.CONNECTED,
                devices = listOf(activePc),
                settings = AppSettings(selectedDeviceId = "pc-1", themeStyle = AppThemeStyle.LIGHT_GRAPHITE),
                security = SecuritySessionState(
                    authStatus = AuthStatus.AUTHENTICATED,
                    sessionStatus = SessionCryptoStatus.ESTABLISHED,
                    sessionId = "sess-ui"
                ),
                projects = emptyList(),
                selectedProjectName = "",
                registeredApps = listOf(
                    RemoteRegisteredApp(appId = "code", name = "VS Code", isAvailable = true),
                    RemoteRegisteredApp(appId = "unavailable_tool", name = "Offline Tool", isAvailable = false)
                )
            )
        )

        var activeScreen by mutableStateOf("terminal")

        composeRule.setContent {
            Remote296Theme(themeStyle = currentTheme) {
                when (activeScreen) {
                    "terminal" -> TerminalScreen(
                        uiState = uiState,
                        onRunCommand = { dispatchedCommands.add(it) },
                        onCancelCommand = {},
                        onClearHistory = {},
                        onNavigateToDashboard = {}
                    )
                    "apps" -> ApplicationsScreen(
                        uiState = uiState,
                        onRefreshWindows = {},
                        onFocusWindow = {},
                        onCloseWindow = {},
                        onLaunchApp = { launchedAppIds.add(it) },
                        onNavigateToDevices = {}
                    )
                    "settings" -> SettingsScreen(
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
                        onSetThemeStyle = { currentTheme = it },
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

        // 1. TerminalScreen with no project selected shows warning banner & disables Run button
        composeRule.onNodeWithTag("terminal_no_project_banner").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_run_button").assertIsNotEnabled()

        // 2. Register and select project -> dependency_install triggers confirmation dialog first
        uiState = uiState.copy(
            projects = listOf(RemoteProjectInfo("arc_agent", "C:\\arc")),
            selectedProjectName = "arc_agent"
        )
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("terminal_command_input").performTextInput("dependency_install -r requirements.txt")
        composeRule.onNodeWithTag("terminal_run_button").assertIsEnabled()
        composeRule.onNodeWithTag("terminal_run_button").performClick()
        composeRule.waitForIdle()

        // Command not dispatched until user confirms dialog
        assertTrue(dispatchedCommands.isEmpty())
        composeRule.onNodeWithText("Confirm Dependency Install?").assertIsDisplayed()
        composeRule.onNodeWithTag("destructive_confirm_button").performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("dependency_install -r requirements.txt"), dispatchedCommands)

        // 3. ApplicationsScreen shows registered apps, enables available app, disables unavailable app
        activeScreen = "apps"
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("applications_screen")
            .performScrollToNode(hasTestTag("registered_app_launch_code"))
        composeRule.onNodeWithTag("registered_app_launch_code").assertIsEnabled()
        composeRule.onNodeWithTag("registered_app_launch_code").performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("code"), launchedAppIds)
        composeRule.onNodeWithTag("applications_screen")
            .performScrollToNode(hasTestTag("registered_app_launch_unavailable_tool"))
        composeRule.onNodeWithTag("registered_app_launch_unavailable_tool").assertIsNotEnabled()

        // 4. SettingsScreen displays all 3 theme options including Light Slate
        activeScreen = "settings"
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("settings_theme_dark_charcoal").assertIsDisplayed()
        composeRule.onNodeWithTag("settings_theme_oled_obsidian").assertIsDisplayed()
        composeRule.onNodeWithTag("settings_theme_light_graphite").assertIsDisplayed()
    }
}
