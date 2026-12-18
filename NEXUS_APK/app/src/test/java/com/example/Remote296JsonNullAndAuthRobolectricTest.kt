package com.example

import android.content.Context
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DynamicRotationState
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.crypto.toLowerHex
import com.example.data.AuthStatus
import com.example.data.Remote296Repository
import com.example.data.SessionCryptoStatus
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.network.RelayWebSocketClient
import com.example.protocol.AuthDiagnosticsLogger
import com.example.protocol.IncomingRelayEvent
import com.example.protocol.ProtocolCodec
import com.example.protocol.ProtocolConfig
import com.example.protocol.RoutedPayload
import com.example.viewmodel.Remote296ViewModel
import kotlinx.coroutines.CancellationException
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
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLooper
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android org.json.JSONObject + Robolectric verification suite covering all 14 P0/P1
 * authentication reliability requirements:
 * 1. connect_accepted with explicit JSON null pc_public_key (plus missing, empty, valid)
 * 2. encrypted_message with explicit JSON null and missing relay_type
 * 3. auth.handshake.complete.response with null device_id and expires_at
 * 4. Missing vs explicit JSON null required fields failing validation
 * 5. Unknown relay_type surfacing visible error instead of silent return
 * 6. Mismatched request_id surfacing visible error instead of silent return
 * 7. Incoming collector resilience to throwing/malformed events + CancellationException + fail-closed crypto errors
 * 8. Multiple sequential encrypted frames preserving strict FIFO order via onMessage
 * 9. Handshake timeout cleaning up pending state and sending Render disconnect (+ auth.disconnect)
 * 10. Failed handshake followed by successful retry
 * 11. Pairing timeout and pairing rejection handling
 * 12. Registration gate preventing premature connect_request
 * 13. Password retry behavior and ViewModel synchronous password copy/zeroing
 * 14. PBKDF2-HMAC-SHA256 BouncyCastle fallback parity under Android runtime
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Remote296JsonNullAndAuthRobolectricTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val pcEd25519Seed = ByteArray(32) { 0x02 }
    private val dummyManualPassword = "DummyManualPass99!"

    private data class TestHarness(
        val context: Context,
        val db: Remote296Database,
        val prefs: AppPreferencesRepository,
        val scope: CoroutineScope,
        val relayClient: RelayWebSocketClient,
        val repo: Remote296Repository,
        val sentFrames: CopyOnWriteArrayList<String>,
        val pcPubB64: String,
        val getListener: () -> WebSocketListener,
        val getSocket: () -> WebSocket
    ) {
        fun close() {
            relayClient.shutdown()
            scope.cancel()
            db.close()
        }
    }

    @After
    fun tearDown() {
        AuthDiagnosticsLogger.testSink = null
    }

    private suspend fun createHarness(
        pinPc: Boolean = true,
        markRegistered: Boolean = true,
        authTimeoutMs: Long = ProtocolConfig.AUTH_TIMEOUT_MS,
        pairingTimeoutMs: Long = ProtocolConfig.PAIRING_TIMEOUT_MS,
        registrationWaitTimeoutMs: Long = ProtocolConfig.REGISTRATION_WAIT_TIMEOUT_MS
    ): TestHarness {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val dsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val dsFile = File(tempFolder.newFolder("ds_${UUID.randomUUID().toString().take(8)}"), "prefs.preferences_pb")
        val prefs = AppPreferencesRepository(PreferenceDataStoreFactory.create(scope = dsScope, produceFile = { dsFile }))
        prefs.clearAuthCooldown()
        val pcPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEd25519Seed))
        if (pinPc) {
            prefs.pinPcPublicKey("pc_demo_001", pcPubB64)
        }
        prefs.setHasRegisteredWithRelay(markRegistered)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        var activeListener: WebSocketListener? = null
        var fakeWs: WebSocket? = null
        val sentFrames = CopyOnWriteArrayList<String>()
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
        val repo = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relayClient,
            vault = vault,
            identityManager = identityMgr,
            scope = scope,
            authTimeoutMs = authTimeoutMs,
            pairingTimeoutMs = pairingTimeoutMs,
            registrationWaitTimeoutMs = registrationWaitTimeoutMs
        )
        return TestHarness(
            context = context,
            db = db,
            prefs = prefs,
            scope = scope,
            relayClient = relayClient,
            repo = repo,
            sentFrames = sentFrames,
            pcPubB64 = pcPubB64,
            getListener = { activeListener!! },
            getSocket = { fakeWs!! }
        )
    }

    private suspend fun openAndRegister(
        harness: TestHarness,
        paired: Boolean = true,
        completeRegistration: Boolean = true
    ) {
        harness.relayClient.connectSuspending(
            ProtocolConfig.DEFAULT_RELAY_URL,
            harness.repo.identity.value.deviceId,
            autoReconnect = false
        )
        val listener = harness.getListener()
        val ws = harness.getSocket()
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
            """{"type":"auth_challenge","nonce":"chg_nonce_0123456789abcdef","connection_id":"conn-test-1","connection_expires_at":1760000600,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
        )
        if (completeRegistration) {
            listener.onMessage(
                ws,
                """{"type":"register_apk","status":"authenticated","device_id":"${harness.repo.identity.value.deviceId}"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
            }
        }
        listener.onMessage(
            ws,
            """{"type":"device_list","devices":[{"device_id":"pc_demo_001","device_name":"Primary PC","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":$paired}]}"""
        )
        withTimeout(3_000L) {
            harness.repo.devicesFlow.first { list -> list.any { it.deviceId == "pc_demo_001" && it.isOnline } }
        }
    }

    // 1. connect_accepted with JSON null, missing, empty, and valid pc_public_key using org.json.JSONObject
    @Test
    fun `test01 connect_accepted handles explicit JSON null, missing, empty, and valid pc_public_key`() {
        val withNull = ProtocolCodec.parseIncoming(
            """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":null,"payload":null}"""
        )
        assertTrue(withNull is IncomingRelayEvent.ConnectAccepted)
        withNull as IncomingRelayEvent.ConnectAccepted
        assertNull("JSON null pc_public_key must map to Kotlin null, never \"null\"", withNull.pcPublicKeyB64)
        assertNull(withNull.payload)
        assertEquals("Primary PC", withNull.pcName)

        val withMissing = ProtocolCodec.parseIncoming(
            """{"type":"connect_accepted","pc_id":"pc_demo_001"}"""
        ) as IncomingRelayEvent.ConnectAccepted
        assertNull(withMissing.pcPublicKeyB64)
        assertNull(withMissing.payload)
        assertEquals("", withMissing.pcName)

        val withEmpty = ProtocolCodec.parseIncoming(
            """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_public_key":""}"""
        ) as IncomingRelayEvent.ConnectAccepted
        assertNull(withEmpty.pcPublicKeyB64)

        val validKey = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEd25519Seed))
        val withValid = ProtocolCodec.parseIncoming(
            """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_public_key":"$validKey","payload":{"note":"ok"}}"""
        ) as IncomingRelayEvent.ConnectAccepted
        assertEquals(validKey, withValid.pcPublicKeyB64)
        assertNotNull(withValid.payload)
        assertEquals("ok", withValid.payload!!.optString("note"))
    }

    // 2. encrypted_message with JSON null and missing relay_type
    @Test
    fun `test02 encrypted_message handles explicit JSON null and missing relay_type`() {
        val envWithNullRelayType = ProtocolCodec.parseIncoming(
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":null,"protocol":"REMOTE296","version":"2.0","session_id":"sess_1","epoch":1,"direction":"p2c","seq":1,"nonce_b64":"AAAAAAAAAAAAAAAA","ciphertext_b64":"BBBBBBBBBBBBBBBBBBBBBB=="}}"""
        )
        assertTrue(envWithNullRelayType is IncomingRelayEvent.EncryptedMessage)
        val routedNull = (envWithNullRelayType as IncomingRelayEvent.EncryptedMessage).routedPayload
        assertTrue("Envelope with relay_type:null should route as EncryptedAppEnvelope", routedNull is RoutedPayload.EncryptedAppEnvelope)

        val envWithMissingRelayType = ProtocolCodec.parseIncoming(
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"protocol":"REMOTE296","version":"2.0","session_id":"sess_1","epoch":1,"direction":"p2c","seq":2,"nonce_b64":"AAAAAAAAAAAAAAAA","ciphertext_b64":"BBBBBBBBBBBBBBBBBBBBBB=="}}"""
        ) as IncomingRelayEvent.EncryptedMessage
        assertTrue(envWithMissingRelayType.routedPayload is RoutedPayload.EncryptedAppEnvelope)

        val nonEnvelopeNullRelayType = ProtocolCodec.parseIncoming(
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":null,"foo":"bar"}}"""
        ) as IncomingRelayEvent.EncryptedMessage
        val unknown = nonEnvelopeNullRelayType.routedPayload as RoutedPayload.Unknown
        assertEquals("unknown", unknown.rawType)
    }

    // 3. auth.handshake.complete.response with optional null device_id and expires_at
    @Test
    fun `test03 handshake complete response handles explicit JSON null optional device_id and expires_at`() {
        val parsed = ProtocolCodec.parseIncoming(
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.complete.response","request_id":"req_1","ok":true,"data":{"session_id":"sess_1","device_id":null,"expires_at":null,"app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
        ) as IncomingRelayEvent.EncryptedMessage
        val resp = parsed.routedPayload as RoutedPayload.HandshakeCompleteResponse
        assertTrue(resp.ok)
        assertEquals("sess_1", resp.sessionId)
        assertNull("JSON null device_id must be Kotlin null, never \"null\"", resp.deviceId)
        assertNull("JSON null expires_at must be Kotlin null, never \"null\"", resp.expiresAtIso)
        assertNull(resp.errorCode)
        assertNull(resp.errorMessage)
        assertTrue(resp.appEncryptionEnabled)
        assertFalse(resp.outerEncryptionEnabled)
    }

    // 4. Missing vs explicit JSON null required fields fail validation
    @Test
    fun `test04 missing and explicit JSON null required fields fail validation`() {
        val invalidFrames = listOf(
            """{"type":null}""",
            """{}""",
            """{"type":"auth_challenge","nonce":null,"connection_id":"c1","server_time":1760000000,"connection_expires_at":1760000600}""",
            """{"type":"auth_challenge","nonce":"valid_nonce_123456","connection_id":null,"server_time":1760000000,"connection_expires_at":1760000600}""",
            """{"type":"register_apk","status":null,"device_id":"apk_1"}""",
            """{"type":"connect_accepted","pc_id":null}""",
            """{"type":"connect_accepted"}""",
            """{"type":"connect_rejected","pc_id":null,"reason":"busy"}""",
            """{"type":"encrypted_message","sender_id":null,"payload":{"relay_type":"auth.disconnect"}}""",
            """{"type":"encrypted_message","sender_id":"pc_1","payload":null}""",
            """{"type":"first_connection_pairing_authorized","request_id":"r1","pc_device_id":"pc_1","apk_id":"apk_1","pc_public_key":null,"status":"authorized"}""",
            """{"type":"first_connection_pairing_authorized","request_id":null,"pc_device_id":"pc_1","apk_id":"apk_1","pc_public_key":"abc","status":"authorized"}"""
        )
        invalidFrames.forEach { raw ->
            val ev = ProtocolCodec.parseIncoming(raw)
            assertTrue("Expected RelayError for invalid frame $raw, got $ev", ev is IncomingRelayEvent.RelayError)
        }

        // Optional reason=null on connect_rejected must default cleanly, never "null"
        val rejectedNullReason = ProtocolCodec.parseIncoming(
            """{"type":"connect_rejected","pc_id":"pc_1","reason":null}"""
        ) as IncomingRelayEvent.ConnectRejected
        assertEquals("connect_rejected", rejectedNullReason.reason)

        // EncryptedEnvelopeData.fromJson must also reject null/missing required fields
        assertNull(
            EncryptedEnvelopeData.fromJson(
                JSONObject("""{"v":2,"session_id":null,"epoch":1,"direction":"p2c","seq":1,"nonce_b64":"AAAA","ciphertext_b64":"BBBB"}""")
            )
        )
        assertNull(
            EncryptedEnvelopeData.fromJson(
                JSONObject("""{"v":2,"session_id":"s1","epoch":1,"direction":"p2c","seq":1,"nonce_b64":null,"ciphertext_b64":"BBBB"}""")
            )
        )
    }

    // 5. Unknown relay_type becomes visible error rather than silent
    @Test
    fun `test05 unknown relay_type during handshake produces visible error and Render disconnect`() = runBlocking {
        val harness = createHarness()
        val logs = CopyOnWriteArrayList<String>()
        AuthDiagnosticsLogger.testSink = { _, _, msg -> logs.add(msg) }

        openAndRegister(harness)
        assertTrue(harness.repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray()).isSuccess)
        harness.getListener().onMessage(
            harness.getSocket(),
            """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":null}"""
        )
        assertTrue(harness.sentFrames.any { it.contains("auth.handshake.initiate") })

        harness.sentFrames.clear()
        harness.getListener().onMessage(
            harness.getSocket(),
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.unknown.future","ok":false}}"""
        )
        withTimeout(3_000L) {
            harness.repo.computerProgress.first { !it.isConnecting && it.errorMessage != null }
        }
        assertTrue(harness.repo.computerProgress.value.errorMessage!!.contains("auth.unknown.future"))
        assertTrue(harness.sentFrames.any { JSONObject(it).optString("type") == "disconnect" })
        assertTrue(logs.any { it.contains("event=unknown_routed_payload") })
        harness.close()
    }

    // 6. Mismatched request_id becomes visible rather than silent
    @Test
    fun `test06 mismatched request_id on handshake initiate response produces visible error and disconnect`() = runBlocking {
        val harness = createHarness()
        val logs = CopyOnWriteArrayList<String>()
        AuthDiagnosticsLogger.testSink = { _, _, msg -> logs.add(msg) }

        openAndRegister(harness)
        assertTrue(harness.repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray()).isSuccess)
        harness.getListener().onMessage(
            harness.getSocket(),
            """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":"${harness.pcPubB64}"}"""
        )
        harness.sentFrames.clear()
        harness.getListener().onMessage(
            harness.getSocket(),
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"wrong_req_999","ok":true,"data":{}}}"""
        )
        withTimeout(3_000L) {
            harness.repo.computerProgress.first { !it.isConnecting && it.errorMessage != null }
        }
        assertTrue(harness.repo.computerProgress.value.errorMessage!!.contains("mismatched", ignoreCase = true))
        assertTrue(harness.sentFrames.any { JSONObject(it).optString("type") == "disconnect" })
        assertTrue(logs.any { it.contains("event=handshake_initiate_correlation_mismatch") })
        harness.close()
    }

    // 7. Collector survives malformed or throwing event and still processes next valid event
    @Test
    fun `test07 incoming collector survives throwing event, rethrows CancellationException, and fails closed on SecurityException`() = runBlocking {
        val harness = createHarness()
        val logs = CopyOnWriteArrayList<String>()
        AuthDiagnosticsLogger.testSink = { _, _, msg -> logs.add(msg) }

        val processed = AtomicInteger(0)
        // Throwing non-crypto exception must be caught and NOT kill subsequent handling
        harness.repo.processIncomingEventSafely(IncomingRelayEvent.Heartbeat(1L)) {
            throw IllegalStateException("simulated malformed event crash")
        }
        harness.repo.processIncomingEventSafely(IncomingRelayEvent.Heartbeat(2L)) {
            processed.incrementAndGet()
        }
        assertEquals(1, processed.get())
        assertTrue(logs.any { it.contains("event=incoming_event_handler_error") })

        // CancellationException MUST be rethrown
        var cancellationRethrown = false
        try {
            harness.repo.processIncomingEventSafely(IncomingRelayEvent.Heartbeat(3L)) {
                throw CancellationException("expected cancel")
            }
        } catch (_: CancellationException) {
            cancellationRethrown = true
        }
        assertTrue("CancellationException must propagate", cancellationRethrown)

        // GeneralSecurityException / SecurityException must fail closed
        harness.repo.processIncomingEventSafely(IncomingRelayEvent.Heartbeat(4L)) {
            throw GeneralSecurityException("tampered tag")
        }
        assertEquals(SessionCryptoStatus.EXPIRED, harness.repo.securityState.value.sessionStatus)
        harness.close()
    }

    // 8. Multiple sequential encrypted frames preserve strict FIFO order via onMessage
    @Test
    fun `test08 sequential encrypted frames preserve strict FIFO order through WebSocket onMessage`() = runBlocking {
        val harness = createHarness()
        openAndRegister(harness)
        assertTrue(harness.repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray()).isSuccess)
        val listener = harness.getListener()
        val ws = harness.getSocket()

        // Complete full handshake with pc_public_key: null (real Render behavior!)
        listener.onMessage(ws, """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":null}""")
        val initWire = JSONObject(harness.sentFrames.last { it.contains("auth.handshake.initiate") })
        val initReqId = initWire.getJSONObject("payload").getString("request_id")
        val clientNonce = initWire.getJSONObject("payload").getString("client_nonce")

        val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val pcSig = Base64.toBase64String(
            AuthCryptoEngine.ed25519SignWithSeed(
                pcEd25519Seed,
                AuthCryptoEngine.pcHandshakeSignatureTranscript(
                    "sess_fifo_1", "pc_demo_001", harness.repo.identity.value.deviceId, pcKex.publicKeyBase64, "srv_fifo_1", clientNonce
                )
            )
        )
        listener.onMessage(
            ws,
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"sess_fifo_1","pc_device_id":"pc_demo_001","pc_ed25519_public_key_b64":"${harness.pcPubB64}","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"srv_fifo_1","pc_signature_b64":"$pcSig"},"error":null}}"""
        )
        val compWire = JSONObject(harness.sentFrames.last { it.contains("auth.handshake.complete") })
        val compPayload = compWire.getJSONObject("payload")
        val compReqId = compPayload.getString("request_id")
        val clientX25519PubB64 = compPayload.getString("client_x25519_pub_b64")
        val shared = pcKex.computeSharedSecret(Base64.decode(clientX25519PubB64))
        val pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = shared,
            sessionId = "sess_fifo_1",
            pcDeviceId = "pc_demo_001",
            apkId = harness.repo.identity.value.deviceId,
            pcX25519PubB64 = pcKex.publicKeyBase64,
            clientX25519PubB64 = clientX25519PubB64,
            serverNonce = "srv_fifo_1",
            clientNonce = clientNonce,
            epoch = 1
        )
        val pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, "sess_fifo_1", epoch = 1)
        pcKeys.zeroSensitiveMaterial()
        shared.fill(0)

        listener.onMessage(
            ws,
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"sess_fifo_1","device_id":null,"expires_at":null,"app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
        )
        withTimeout(3_000L) {
            harness.repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED }
        }

        // Blast 20 sequential p2c encrypted frames (seq=1..20) back-to-back into onMessage
        for (i in 1..20) {
            val eventJson = """{"kind":"event","session_id":"sess_fifo_1","event":"task.output","payload":{"task_id":"t1","stream":"stdout","chunk":"line_$i"}}"""
            val env = pcChannel.encrypt(eventJson.toByteArray(StandardCharsets.UTF_8))
            assertEquals(i.toLong(), env.seq)
            listener.onMessage(
                ws,
                ProtocolCodec.encodeEncryptedMessage("pc_demo_001", env.toJson())
                    .replace(""""target_id":"pc_demo_001"""", """"sender_id":"pc_demo_001"""")
            )
        }
        withTimeout(3_000L) {
            harness.repo.securityState.first { it.rxSequence == 20L }
        }
        assertEquals(SessionCryptoStatus.ESTABLISHED, harness.repo.securityState.value.sessionStatus)
        assertEquals(20L, harness.repo.securityState.value.rxSequence)

        pcChannel.destroy()
        harness.close()
    }

    // 9. Handshake timeout cleans up pending state and sends Render disconnect
    @Test
    fun `test09 handshake timeout cleans up pending state and sends Render disconnect`() = runBlocking {
        val harness = createHarness(authTimeoutMs = 150L)
        val logs = CopyOnWriteArrayList<String>()
        AuthDiagnosticsLogger.testSink = { _, _, msg -> logs.add(msg) }

        openAndRegister(harness)
        assertTrue(harness.repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray()).isSuccess)
        harness.getListener().onMessage(
            harness.getSocket(),
            """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":null}"""
        )
        harness.sentFrames.clear()

        // Wait for bounded authTimeoutMs to fire
        withTimeout(3_000L) {
            harness.repo.computerProgress.first { !it.isConnecting && it.errorMessage != null }
        }
        assertTrue(harness.repo.computerProgress.value.errorMessage!!.contains("No response", ignoreCase = true))
        assertTrue(harness.repo.computerProgress.value.passwordReentryRequired)
        assertTrue(harness.sentFrames.any { JSONObject(it).optString("type") == "disconnect" })
        assertTrue(harness.repo.securityState.value.isRegisteredWithRelay)
        assertTrue(harness.repo.securityState.value.isDiscoverySubscribed)
        assertTrue(logs.any { it.contains("event=auth_timeout") })
        harness.close()
    }

    // 10. Failed handshake followed by successful retry
    @Test
    fun `test10 failed handshake sends disconnect and allows immediate successful retry`() = runBlocking {
        val harness = createHarness()
        openAndRegister(harness)
        val listener = harness.getListener()
        val ws = harness.getSocket()

        // First attempt: wrong password -> PC rejects with ManualAuthError
        assertTrue(harness.repo.connectToComputer("pc_demo_001", "WrongPass!".toCharArray()).isSuccess)
        listener.onMessage(ws, """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":null}""")
        val init1 = JSONObject(harness.sentFrames.last { it.contains("auth.handshake.initiate") })
        val initReq1 = init1.getJSONObject("payload").getString("request_id")
        val cliNonce1 = init1.getJSONObject("payload").getString("client_nonce")
        val pcKex1 = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val sig1 = Base64.toBase64String(
            AuthCryptoEngine.ed25519SignWithSeed(
                pcEd25519Seed,
                AuthCryptoEngine.pcHandshakeSignatureTranscript("sess_fail_1", "pc_demo_001", harness.repo.identity.value.deviceId, pcKex1.publicKeyBase64, "srv_fail_1", cliNonce1)
            )
        )
        listener.onMessage(
            ws,
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReq1","ok":true,"data":{"session_id":"sess_fail_1","pc_device_id":"pc_demo_001","pc_ed25519_public_key_b64":"${harness.pcPubB64}","pc_x25519_pub_b64":"${pcKex1.publicKeyBase64}","server_nonce":"srv_fail_1","pc_signature_b64":"$sig1"},"error":null}}"""
        )
        val comp1 = JSONObject(harness.sentFrames.last { it.contains("auth.handshake.complete") })
        val compReq1 = comp1.getJSONObject("payload").getString("request_id")
        harness.sentFrames.clear()

        listener.onMessage(
            ws,
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReq1","ok":false,"data":null,"error":{"code":"ManualAuthError","message":"Invalid password"}}}"""
        )
        withTimeout(3_000L) {
            harness.repo.computerProgress.first { !it.isConnecting && it.errorMessage != null }
        }
        assertTrue(harness.repo.computerProgress.value.passwordReentryRequired)
        assertTrue(harness.sentFrames.any { it.contains(""""relay_type":"auth.disconnect"""") })
        assertTrue(harness.sentFrames.any { JSONObject(it).optString("type") == "disconnect" })

        // Second attempt (retry with newly entered password) succeeds immediately without re-registering!
        harness.sentFrames.clear()
        assertTrue(harness.repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray()).isSuccess)
        assertTrue(harness.sentFrames.any { JSONObject(it).optString("type") == "connect_request" })
        listener.onMessage(ws, """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":null}""")
        val init2 = JSONObject(harness.sentFrames.last { it.contains("auth.handshake.initiate") })
        val initReq2 = init2.getJSONObject("payload").getString("request_id")
        val cliNonce2 = init2.getJSONObject("payload").getString("client_nonce")
        val pcKex2 = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val sig2 = Base64.toBase64String(
            AuthCryptoEngine.ed25519SignWithSeed(
                pcEd25519Seed,
                AuthCryptoEngine.pcHandshakeSignatureTranscript("sess_ok_2", "pc_demo_001", harness.repo.identity.value.deviceId, pcKex2.publicKeyBase64, "srv_ok_2", cliNonce2)
            )
        )
        listener.onMessage(
            ws,
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReq2","ok":true,"data":{"session_id":"sess_ok_2","pc_device_id":"pc_demo_001","pc_ed25519_public_key_b64":"${harness.pcPubB64}","pc_x25519_pub_b64":"${pcKex2.publicKeyBase64}","server_nonce":"srv_ok_2","pc_signature_b64":"$sig2"},"error":null}}"""
        )
        val comp2 = JSONObject(harness.sentFrames.last { it.contains("auth.handshake.complete") })
        val compReq2 = comp2.getJSONObject("payload").getString("request_id")
        listener.onMessage(
            ws,
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReq2","ok":true,"data":{"session_id":"sess_ok_2","device_id":null,"expires_at":null,"app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
        )
        withTimeout(3_000L) {
            harness.repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED }
        }
        assertEquals(AuthStatus.AUTHENTICATED, harness.repo.securityState.value.authStatus)
        assertFalse(harness.repo.computerProgress.value.passwordReentryRequired)
        harness.close()
    }

    // 11. Pairing timeout and pairing rejection handling
    @Test
    fun `test11 pairing timeout and pairing rejection surface visible feedback without advancing rotation`() = runBlocking {
        val harness = createHarness(pinPc = false, markRegistered = false, pairingTimeoutMs = 150L)
        val passBytes = (1..20).joinToString("\n") { i -> "DUMMY-CRED-%04d".format(i) }.toByteArray(StandardCharsets.UTF_8)
        assertTrue(harness.repo.importPasswordFileBytes(passBytes, "pass.txt").isSuccess)
        openAndRegister(harness, paired = false, completeRegistration = false)

        // Pairing timeout
        val reqRes = harness.repo.connectToComputer("pc_demo_001", null)
        assertTrue(reqRes.isSuccess)
        withTimeout(3_000L) {
            harness.repo.computerProgress.first { !it.isConnecting && it.errorMessage != null }
        }
        assertTrue(harness.repo.computerProgress.value.errorMessage!!.contains("timed out", ignoreCase = true))
        assertEquals(DynamicRotationState.initial(20), harness.repo.dynamicRotationState.value)

        // Pairing rejection (use a second unpaired PC so rate-limit doesn't block)
        harness.getListener().onMessage(
            harness.getSocket(),
            """{"type":"device_list","devices":[{"device_id":"pc_demo_002","device_name":"Second PC","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":false}]}"""
        )
        withTimeout(3_000L) {
            harness.repo.devicesFlow.first { list -> list.any { it.deviceId == "pc_demo_002" } }
        }
        val pairId = harness.repo.requestPairDevice("pc_demo_002").getOrThrow()
        harness.getListener().onMessage(
            harness.getSocket(),
            """{"type":"first_connection_pairing_rejected","request_id":"$pairId","pc_device_id":"pc_demo_002","apk_id":"${harness.repo.identity.value.deviceId}","reason":"user_declined"}"""
        )
        withTimeout(3_000L) {
            harness.repo.computerProgress.first { it.errorMessage?.contains("declined", ignoreCase = true) == true }
        }
        assertEquals(DynamicRotationState.initial(20), harness.repo.dynamicRotationState.value)
        harness.close()
    }

    // 12. Registration gate prevents premature connect_request
    @Test
    fun `test12 registration gate blocks premature connect_request until register_apk authenticated`() = runBlocking {
        val harness = createHarness(registrationWaitTimeoutMs = 200L)
        // Open socket + challenge + device_list, but DO NOT send register_apk authenticated yet
        openAndRegister(harness, paired = true, completeRegistration = false)
        harness.sentFrames.clear()

        val blocked = harness.repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray())
        assertTrue("connect_request must be blocked while unregistered", blocked.isFailure)
        assertFalse(harness.sentFrames.any { JSONObject(it).optString("type") == "connect_request" })
        assertTrue(harness.repo.computerProgress.value.errorMessage!!.contains("registration", ignoreCase = true))

        // Now deliver register_apk authenticated -> subsequent connect_request succeeds
        harness.getListener().onMessage(
            harness.getSocket(),
            """{"type":"register_apk","status":"authenticated","device_id":"${harness.repo.identity.value.deviceId}"}"""
        )
        withTimeout(3_000L) {
            harness.repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
        }
        harness.sentFrames.clear()
        val allowed = harness.repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray())
        assertTrue(allowed.isSuccess)
        assertTrue(harness.sentFrames.any { JSONObject(it).optString("type") == "connect_request" })
        harness.close()
    }

    // 13. Password retry behavior & ViewModel synchronous password buffer copy/zeroing
    @Test
    fun `test13 password retry requires newly entered password and ViewModel copies buffer synchronously`() = runBlocking {
        val harness = createHarness()
        openAndRegister(harness)

        // Trigger a failure so passwordReentryRequired becomes true
        assertTrue(harness.repo.connectToComputer("pc_demo_001", "InitialPass!".toCharArray()).isSuccess)
        harness.getListener().onMessage(
            harness.getSocket(),
            """{"type":"connect_rejected","pc_id":"pc_demo_001","reason":"pc_busy"}"""
        )
        withTimeout(3_000L) {
            harness.repo.computerProgress.first { it.passwordReentryRequired }
        }
        harness.sentFrames.clear()

        // Retry with empty/null password MUST NOT send connect_request and MUST explain re-entry clearly
        val emptyRetry = harness.repo.connectToComputer("pc_demo_001", null)
        assertTrue(emptyRetry.isFailure)
        assertFalse(harness.sentFrames.any { JSONObject(it).optString("type") == "connect_request" })
        assertTrue(harness.repo.computerProgress.value.errorMessage!!.contains("previous password was cleared", ignoreCase = true))

        // ViewModel copies & zeroes caller CharArray synchronously before returning
        val vm = Remote296ViewModel(harness.repo)
        val callerChars = dummyManualPassword.toCharArray()
        vm.connectToComputer("pc_demo_001", callerChars)
        assertTrue("Caller buffer must be zeroed immediately", callerChars.all { it == '\u0000' })
        withTimeout(3_000L) {
            while (!harness.repo.computerProgress.value.isConnecting) {
                ShadowLooper.idleMainLooper()
                delay(15)
            }
        }
        ShadowLooper.idleMainLooper()
        assertTrue(harness.sentFrames.any { JSONObject(it).optString("type") == "connect_request" })
        harness.close()
    }

    // 14. PBKDF2-HMAC-SHA256 BouncyCastle fallback parity under Android runtime
    @Test
    fun `test14 PBKDF2 BouncyCastle fallback matches Section 17 vector under Android runtime`() {
        val salt = ProtocolConfig.MANUAL_AUTH_PBKDF2_SALT.toByteArray(StandardCharsets.UTF_8)
        val bc = AuthCryptoEngine.deriveAuthKeyPbkdf2BouncyCastle(dummyManualPassword.toCharArray(), salt)
        val jca = AuthCryptoEngine.deriveAuthKeyPbkdf2(dummyManualPassword.toCharArray(), salt)
        assertEquals(jca.toLowerHex(), bc.toLowerHex())
        val proof = AuthCryptoEngine.hmacSha256(
            bc,
            AuthCryptoEngine.manualPasswordTranscript("apk_demo_001", "sess_demo_001", "srv_nonce_001")
        ).toLowerHex()
        assertEquals("aff78c21df6f0924c36e27c1b7320ff25a464084d8f7a7a235e90293fe30d9c8", proof)
    }
}
