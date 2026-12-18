package com.example

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertTextContains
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
import com.example.crypto.SessionCryptoChannel
import com.example.data.AuthStatus
import com.example.data.InteractiveTerminalState
import com.example.data.Remote296Repository
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppSettings
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.ProtocolConfig
import com.example.ui.screens.TerminalScreen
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
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * NEXUS 296 — Android Terminal Default Directory & Session Lifecycle Test Suite.
 *
 * Covers:
 * 1. Default directory selection (`C:\Users\Darshan H V`)
 * 2. Encrypted `terminal.session_start` request structure (never replaced with `command.run`)
 * 3. `__pc__` sentinel handling (never sent as `cwd`, never leaked in CWD bar, shell chips accessible)
 * 4. Successful session creation & PC-confirmed working directory display
 * 5. Directory persistence across commands in the same session + fresh default on new session
 * 6. Reconnection & duplicate-session prevention (single-flight, already-running guard, `terminal.list` reattach)
 * 7. Invalid / inaccessible directory error surfacing & clean retry
 * 8. Whitespace preservation (leading, internal, trailing spaces in terminal input)
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h1600dp")
class NexusTerminalDefaultDirectoryTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class TerminalHarness(context: Context) {
        val clock = AtomicLong(1_760_000_000_000L)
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

        val prefsHandle = createIsolatedTestPreferences("nexus_terminal_cwd")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x5D }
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
                sessionHeartbeatIntervalMs = 60_000L
            )
        }

        suspend fun establishV2Session(sessionId: String = "sess-term-${System.nanoTime()}") {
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
                    """{"type":"auth_challenge","nonce":"nonce-term-296-valid","connection_id":"c-term","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
            val srvNonce = "srv-term-${System.nanoTime()}"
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
                """{"type":"encrypted_message","sender_id":"pc-nexus-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"$sessionId","session_token":"tok-term","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED && it.sessionId == sessionId }
            }
            delay(80L)
            sentFrames.clear()
        }

        fun decryptAllOutgoingActions(): List<JSONObject> {
            val results = mutableListOf<JSONObject>()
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
                results.add(JSONObject(plain))
            }
            return results
        }

        suspend fun awaitOutgoingAction(
            action: String,
            timeoutMs: Long = 3_000L
        ): JSONObject = withTimeout(timeoutMs) {
            while (true) {
                val match = decryptAllOutgoingActions().lastOrNull { it.optString("action") == action }
                if (match != null) return@withTimeout match
                delay(15L)
            }
            @Suppress("UNREACHABLE_CODE")
            error("unreachable")
        }

        fun sendPcResponse(
            requestId: String,
            action: String,
            ok: Boolean,
            data: JSONObject? = JSONObject(),
            errorCode: String? = null,
            errorMessage: String? = null
        ) {
            val resp = JSONObject().apply {
                put("protocol", ProtocolConfig.PROTOCOL_NAME)
                put("version", ProtocolConfig.PROTOCOL_VERSION)
                put("request_id", requestId)
                put("session_id", activeSessionId)
                put("action", action)
                put("ok", ok)
                if (ok) {
                    put("data", data ?: JSONObject())
                    put("error", JSONObject.NULL)
                } else {
                    put("data", JSONObject.NULL)
                    put("error", JSONObject().apply {
                        put("code", errorCode ?: "AGENT_ERROR")
                        put("message", errorMessage ?: "Failed")
                    })
                }
            }
            val env = pcChannel.encrypt(resp.toString().toByteArray(StandardCharsets.UTF_8))
            val wire = JSONObject().apply {
                put("type", ProtocolConfig.MessageType.ENCRYPTED_MESSAGE)
                put("sender_id", "pc-nexus-1")
                put("payload", env.toJson())
            }
            activeListener!!.onMessage(fakeWs!!, wire.toString())
        }

        fun sendPcEvent(eventType: String, data: JSONObject) {
            val ev = JSONObject().apply {
                put("protocol", ProtocolConfig.PROTOCOL_NAME)
                put("version", ProtocolConfig.PROTOCOL_VERSION)
                put("type", "event")
                put("session_id", activeSessionId)
                put("event_type", eventType)
                put("data", data)
            }
            val env = pcChannel.encrypt(ev.toString().toByteArray(StandardCharsets.UTF_8))
            val wire = JSONObject().apply {
                put("type", ProtocolConfig.MessageType.ENCRYPTED_MESSAGE)
                put("sender_id", "pc-nexus-1")
                put("payload", env.toJson())
            }
            activeListener!!.onMessage(fakeWs!!, wire.toString())
        }

        fun close() {
            repo.shutdown()
            db.close()
            scope.cancel()
            prefsHandle.close()
        }
    }

    private fun activeUiState(
        selectedProjectName: String = ProtocolConfig.DEFAULT_PC_PROJECT,
        interactiveTerminalState: InteractiveTerminalState = InteractiveTerminalState(),
        isSessionActive: Boolean = true
    ): Remote296UiState {
        return Remote296UiState(
            settings = AppSettings(selectedDeviceId = "pc-nexus-1"),
            relayState = if (isSessionActive) RelayConnectionState.CONNECTED else RelayConnectionState.DISCONNECTED,
            security = SecuritySessionState(
                isRegisteredWithRelay = isSessionActive,
                authStatus = if (isSessionActive) AuthStatus.AUTHENTICATED else AuthStatus.UNAUTHENTICATED,
                sessionStatus = if (isSessionActive) SessionCryptoStatus.ESTABLISHED else SessionCryptoStatus.NONE,
                sessionId = if (isSessionActive) "sess-ui-term" else null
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
            projects = emptyList(),
            selectedProjectName = selectedProjectName,
            interactiveTerminalState = interactiveTerminalState
        )
    }

    // =========================================================================
    // 1, 2, 3. DEFAULT DIRECTORY SELECTION, SESSION_START REQUEST, AND `__pc__`
    // =========================================================================

    @Test
    fun defaultDirectorySelection_resolvesDefaultWindowsPath_andNeverSendsPcSentinel() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = TerminalHarness(context)
        try {
            assertEquals("""C:\Users\Darshan H V""", ProtocolConfig.DEFAULT_TERMINAL_CWD)
            assertEquals("""C:\Users\Darshan H V""", harness.repo.resolveTerminalStartCwd(null))
            assertEquals("""C:\Users\Darshan H V""", harness.repo.resolveTerminalStartCwd(""))
            assertEquals("""C:\Users\Darshan H V""", harness.repo.resolveTerminalStartCwd("   "))
            assertEquals("""C:\Users\Darshan H V""", harness.repo.resolveTerminalStartCwd("__pc__"))
            assertEquals("""C:\Users\Darshan H V""", harness.repo.resolveTerminalStartCwd(" __PC__ "))
            assertEquals("""D:\Workspace\App""", harness.repo.resolveTerminalStartCwd("  D:\\Workspace\\App  "))
        } finally {
            harness.close()
        }
    }

    @Test
    fun startInteractiveTerminal_sendsDefaultDirectory_confirmsPcCwd_andPersistsDirectoryChanges() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = TerminalHarness(context)
        try {
            harness.establishV2Session()

            // Start new PowerShell session without explicit cwd -> sends default C:\Users\Darshan H V
            assertTrue(harness.repo.startInteractiveTerminal("powershell").isSuccess)
            // Before PC confirms, cwd is NOT hardcoded/fabricated
            assertEquals("", harness.repo.interactiveTerminalState.value.cwd)
            assertTrue(harness.repo.interactiveTerminalState.value.isStarting)

            val startReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_SESSION_START)
            assertEquals("REMOTE296", startReq.getString("protocol"))
            assertEquals("2.0", startReq.getString("version"))
            assertEquals("terminal.session_start", startReq.getString("action"))
            val startPayload = startReq.getJSONObject("payload")
            assertEquals("powershell", startPayload.getString("shell"))
            assertEquals("""C:\Users\Darshan H V""", startPayload.getString("cwd"))

            // PC confirms session creation with actual Windows directory
            harness.sendPcResponse(
                requestId = startReq.getString("request_id"),
                action = ProtocolConfig.InnerAction.TERMINAL_SESSION_START,
                ok = true,
                data = JSONObject().apply {
                    put("terminal_id", "term-darshan-1")
                    put("shell", "powershell")
                    put("cwd", """C:\Users\Darshan H V""")
                    put("status", "running")
                    put("output", """PS C:\Users\Darshan H V> """)
                }
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first {
                    it.isRunning && it.sessionId == "term-darshan-1" && it.cwd == """C:\Users\Darshan H V"""
                }
            }

            // Command #1 output chunk without explicit cwd preserves confirmed directory
            assertTrue(harness.repo.sendInteractiveTerminalInput("dir").isSuccess)
            harness.sendPcEvent(
                ProtocolConfig.EventType.TERMINAL_OUTPUT,
                JSONObject().apply {
                    put("terminal_id", "term-darshan-1")
                    put("chunk", "Desktop\nDocuments\n")
                }
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.output.contains("Documents") }
            }
            assertEquals("""C:\Users\Darshan H V""", harness.repo.interactiveTerminalState.value.cwd)

            // Command #2 changes directory; PC confirms updated working directory and it persists
            harness.sentFrames.clear()
            assertTrue(harness.repo.sendInteractiveTerminalInput("""cd "C:\Users\Darshan H V\Documents"""").isSuccess)
            val cdReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_INPUT)
            assertEquals(
                """cd "C:\Users\Darshan H V\Documents"""" + "\n",
                cdReq.getJSONObject("payload").getString("input")
            )
            harness.sendPcResponse(
                requestId = cdReq.getString("request_id"),
                action = ProtocolConfig.InnerAction.TERMINAL_INPUT,
                ok = true,
                data = JSONObject().apply {
                    put("terminal_id", "term-darshan-1")
                    put("cwd", """C:\Users\Darshan H V\Documents""")
                }
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.cwd == """C:\Users\Darshan H V\Documents""" }
            }

            // Subsequent output event without cwd keeps the persisted subdirectory
            harness.sendPcEvent(
                ProtocolConfig.EventType.TERMINAL_OUTPUT,
                JSONObject().apply {
                    put("terminal_id", "term-darshan-1")
                    put("chunk", "notes.txt\n")
                }
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.output.contains("notes.txt") }
            }
            assertEquals("""C:\Users\Darshan H V\Documents""", harness.repo.interactiveTerminalState.value.cwd)

            // Closing session and opening a brand-new session starts back in default C:\Users\Darshan H V
            assertTrue(harness.repo.closeInteractiveTerminal().isSuccess)
            harness.sentFrames.clear()
            assertTrue(harness.repo.startInteractiveTerminal("cmd", cwd = ProtocolConfig.DEFAULT_PC_PROJECT).isSuccess)
            val newStartReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_SESSION_START)
            assertEquals("cmd", newStartReq.getJSONObject("payload").getString("shell"))
            assertEquals("""C:\Users\Darshan H V""", newStartReq.getJSONObject("payload").getString("cwd"))
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // 6. DUPLICATE SESSION PREVENTION & RECONNECTION RE-ATTACH
    // =========================================================================

    @Test
    fun duplicateStartRequestsAndReconnectSync_preventDuplicateTerminalSessions() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = TerminalHarness(context)
        try {
            harness.establishV2Session()

            // Rapid duplicate calls while STARTING must send ONLY ONE terminal.session_start
            assertTrue(harness.repo.startInteractiveTerminal("powershell").isSuccess)
            assertTrue(harness.repo.startInteractiveTerminal("powershell").isSuccess)
            assertTrue(harness.repo.startInteractiveTerminal("cmd").isSuccess)
            delay(50L)

            val startRequests = harness.decryptAllOutgoingActions().filter {
                it.optString("action") == ProtocolConfig.InnerAction.TERMINAL_SESSION_START
            }
            assertEquals("Concurrent/rapid starts must not spawn duplicate sessions", 1, startRequests.size)

            harness.sendPcResponse(
                requestId = startRequests.single().getString("request_id"),
                action = ProtocolConfig.InnerAction.TERMINAL_SESSION_START,
                ok = true,
                data = JSONObject().apply {
                    put("terminal_id", "term-single-1")
                    put("shell", "powershell")
                    put("cwd", """C:\Users\Darshan H V""")
                    put("status", "running")
                }
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.isRunning && it.sessionId == "term-single-1" }
            }

            // Calling startInteractiveTerminal while already RUNNING must NOT send another session_start
            assertTrue(harness.repo.startInteractiveTerminal("powershell").isSuccess)
            delay(40L)
            val startsAfterRunning = harness.decryptAllOutgoingActions().filter {
                it.optString("action") == ProtocolConfig.InnerAction.TERMINAL_SESSION_START
            }
            assertEquals("Active session must prevent duplicate session_start", 1, startsAfterRunning.size)

            // Simulate disconnect + reconnect, then syncInteractiveTerminalsIfNeeded() -> queries terminal.list
            harness.repo.disconnectFromComputer()
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.sessionId == null && !it.isRunning }
            }

            harness.establishV2Session(sessionId = "sess-term-reconnected")
            assertTrue(harness.repo.syncInteractiveTerminalsIfNeeded(force = true).isSuccess)
            val listReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_LIST)

            // PC reports existing running terminal session -> Android re-attaches without calling session_start
            harness.sendPcResponse(
                requestId = listReq.getString("request_id"),
                action = ProtocolConfig.InnerAction.TERMINAL_LIST,
                ok = true,
                data = JSONObject().put(
                    "terminals",
                    JSONArray().put(
                        JSONObject().apply {
                            put("terminal_id", "term-single-1")
                            put("shell", "powershell")
                            put("working_dir", """C:\Users\Darshan H V\Projects""")
                            put("status", "running")
                        }
                    )
                )
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first {
                    it.isRunning &&
                        it.sessionId == "term-single-1" &&
                        it.cwd == """C:\Users\Darshan H V\Projects"""
                }
            }

            val startsAfterReconnect = harness.decryptAllOutgoingActions().filter {
                it.optString("action") == ProtocolConfig.InnerAction.TERMINAL_SESSION_START
            }
            assertEquals("Reconnecting and reattaching must not spawn a duplicate session", 0, startsAfterReconnect.size)
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // 7. INVALID OR INACCESSIBLE DIRECTORY ERRORS + CLEAN RETRY
    // =========================================================================

    @Test
    fun invalidOrInaccessibleDirectoryError_surfacesActualPcError_clearsStaleCwd_andAllowsRetry() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = TerminalHarness(context)
        try {
            harness.establishV2Session()

            assertTrue(harness.repo.startInteractiveTerminal("powershell", cwd = """Z:\NonExistent\Dir""").isSuccess)
            val badStartReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_SESSION_START)
            assertEquals("""Z:\NonExistent\Dir""", badStartReq.getJSONObject("payload").getString("cwd"))

            harness.sendPcResponse(
                requestId = badStartReq.getString("request_id"),
                action = ProtocolConfig.InnerAction.TERMINAL_SESSION_START,
                ok = false,
                errorCode = "INVALID_DIRECTORY",
                errorMessage = "Working directory does not exist or is inaccessible: Z:\\NonExistent\\Dir"
            )
            val errState = withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.status == "ERROR" && !it.isStarting }
            }
            assertNull(errState.sessionId)
            assertEquals("", errState.cwd)
            assertTrue(
                "Actual PC directory validation error must be preserved",
                errState.errorMessage.orEmpty().contains("Z:\\NonExistent\\Dir")
            )

            // Retry with default directory succeeds because pending request was cleared on failure
            harness.sentFrames.clear()
            assertTrue(harness.repo.startInteractiveTerminal("powershell").isSuccess)
            val retryReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_SESSION_START)
            assertEquals("""C:\Users\Darshan H V""", retryReq.getJSONObject("payload").getString("cwd"))
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // 8. WHITESPACE PRESERVATION IN REPOSITORY TERMINAL INPUT
    // =========================================================================

    @Test
    fun sendInteractiveTerminalInput_preservesLeadingInternalAndTrailingSpaces() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = TerminalHarness(context)
        try {
            harness.establishV2Session()
            assertTrue(harness.repo.startInteractiveTerminal("powershell").isSuccess)
            val startReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_SESSION_START)
            harness.sendPcResponse(
                requestId = startReq.getString("request_id"),
                action = ProtocolConfig.InnerAction.TERMINAL_SESSION_START,
                ok = true,
                data = JSONObject().apply {
                    put("terminal_id", "term-ws-1")
                    put("shell", "powershell")
                    put("cwd", """C:\Users\Darshan H V""")
                    put("status", "running")
                }
            )
            withTimeout(2_000L) {
                harness.repo.interactiveTerminalState.first { it.isRunning }
            }

            val spacedInput = """  cd "C:\Users\Darshan H V"  """
            assertTrue(harness.repo.sendInteractiveTerminalInput(spacedInput).isSuccess)
            val inReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.TERMINAL_INPUT)
            assertEquals("$spacedInput\n", inReq.getJSONObject("payload").getString("input"))
            assertEquals("$spacedInput\n", inReq.getJSONObject("payload").getString("data"))
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // 3, 4, 6, 7, 8. COMPOSE UI VERIFICATION ON TerminalScreen
    // =========================================================================

    @Test
    fun terminalScreen_handlesPcSentinel_displaysConfirmedCwd_preservesSpaces_surfacesErrors_andSyncsOnReconnect() {
        val startedShells = mutableListOf<String>()
        val sentInputs = mutableListOf<String>()
        var consoleVisibleCount = 0

        var uiState by mutableStateOf(
            activeUiState(
                selectedProjectName = ProtocolConfig.DEFAULT_PC_PROJECT,
                interactiveTerminalState = InteractiveTerminalState(),
                isSessionActive = true
            )
        )

        // currentWorkingDirectory must NEVER expose "__pc__" sentinel
        assertEquals("", uiState.currentWorkingDirectory)

        composeRule.setContent {
            Remote296Theme {
                TerminalScreen(
                    uiState = uiState,
                    onRunCommand = {},
                    onCancelCommand = {},
                    onClearHistory = {},
                    onNavigateToDashboard = {},
                    onConsoleVisible = { consoleVisibleCount++ },
                    onStartInteractiveTerminal = { startedShells.add(it) },
                    onSendInteractiveTerminalInput = { sentInputs.add(it) }
                )
            }
        }
        composeRule.waitForIdle()

        // Initial mount fires onConsoleVisible exactly once
        assertEquals(1, consoleVisibleCount)

        // With "__pc__" and 0 custom projects, PowerShell & CMD header chips are visible and "__pc__" is NOT leaked
        composeRule.onNodeWithTag("terminal_cwd_text")
            .assertIsDisplayed()
            .assertTextContains("No active terminal session", substring = true)
        composeRule.onNodeWithTag("console_selected_project_label")
            .assertIsDisplayed()
            .assertTextContains("PC Workspace", substring = true)
        composeRule.onNodeWithTag("terminal_header_start_powershell")
            .assertIsDisplayed()
            .assertIsEnabled()
            .performClick()
        assertEquals(listOf("powershell"), startedShells)

        // PC returns directory validation error -> actual error shown clearly
        composeRule.runOnUiThread {
            uiState = uiState.copy(
                interactiveTerminalState = InteractiveTerminalState(
                    sessionId = null,
                    shell = "powershell",
                    cwd = "",
                    status = "ERROR",
                    isStarting = false,
                    errorMessage = "INVALID_DIRECTORY: Access denied to C:\\Protected"
                )
            )
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("terminal_interactive_error")
            .assertIsDisplayed()
            .assertTextContains("INVALID_DIRECTORY: Access denied to C:\\Protected")

        // PC confirms active session in C:\Users\Darshan H V -> CWD bar shows real PC-confirmed directory
        composeRule.runOnUiThread {
            uiState = uiState.copy(
                interactiveTerminalState = InteractiveTerminalState(
                    sessionId = "term-ui-42",
                    shell = "powershell",
                    cwd = """C:\Users\Darshan H V""",
                    status = "RUNNING",
                    output = """PS C:\Users\Darshan H V> """
                )
            )
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("terminal_cwd_text")
            .assertIsDisplayed()
            .assertTextContains("""C:\Users\Darshan H V""")

        // Whitespace preservation in user-entered interactive shell input (leading, internal, trailing spaces)
        val spacedCommand = """  echo   "Darshan H V"  """
        composeRule.onNodeWithTag("terminal_command_input").performTextInput(spacedCommand)
        composeRule.onNodeWithTag("terminal_run_button").assertIsEnabled().performClick()
        composeRule.waitForIdle()
        assertEquals(listOf(spacedCommand), sentInputs)

        // Disconnect and reconnect while screen remains open -> onConsoleVisible triggers once on reconnect
        composeRule.runOnUiThread {
            uiState = activeUiState(isSessionActive = false)
        }
        composeRule.waitForIdle()
        assertEquals(1, consoleVisibleCount)

        composeRule.runOnUiThread {
            uiState = activeUiState(isSessionActive = true)
        }
        composeRule.waitForIdle()
        assertEquals(2, consoleVisibleCount)
    }
}
