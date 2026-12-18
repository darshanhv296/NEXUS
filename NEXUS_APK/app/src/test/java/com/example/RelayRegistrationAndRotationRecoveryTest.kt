package com.example

import android.content.Context
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.InMemorySecretVault
import com.example.data.AuthStatus
import com.example.data.RelayRegistrationStatus
import com.example.data.Remote296Repository
import com.example.data.SessionCryptoStatus
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.AuthDiagnosticsLogger
import com.example.protocol.IncomingRelayEvent
import com.example.protocol.ProtocolCodec
import com.example.protocol.ProtocolConfig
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
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Verifies Android Render Relay registration, device discovery gating, identity rotation,
 * unauthenticated error recovery, revoked identity handling, and WebSocket generation scoping
 * (Cases A–F + safety invariants).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RelayRegistrationAndRotationRecoveryTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val pcEd25519Seed = ByteArray(32) { 0x05 }
    private val dummyManualPassword = "TestPcPassword99!"

    private data class SocketConnectionRecord(
        val index: Int,
        val ws: WebSocket,
        val listener: WebSocketListener,
        val sentFrames: CopyOnWriteArrayList<String> = CopyOnWriteArrayList()
    )

    private class Harness(
        val db: Remote296Database,
        val prefs: AppPreferencesRepository,
        val scope: CoroutineScope,
        val relayClient: RelayWebSocketClient,
        val repo: Remote296Repository,
        val connections: CopyOnWriteArrayList<SocketConnectionRecord>,
        val pcPubB64: String
    ) {
        fun currentConnection(): SocketConnectionRecord = connections.last()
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
        preRegistered: Boolean = false,
        pinPc: Boolean = false
    ): Harness {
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
        prefs.setHasRegisteredWithRelay(preRegistered)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val connections = CopyOnWriteArrayList<SocketConnectionRecord>()

        val relayClient = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                val idx = connections.size
                val recFrames = CopyOnWriteArrayList<String>()
                var createdWs: WebSocket? = null
                val ws = object : WebSocket {
                    override fun request() = req
                    override fun queueSize() = 0L
                    override fun send(text: String): Boolean {
                        recFrames.add(text)
                        return true
                    }
                    override fun send(bytes: ByteString) = true
                    override fun close(code: Int, reason: String?) = true
                    override fun cancel() {}
                }.also { createdWs = it }
                connections.add(SocketConnectionRecord(idx, createdWs!!, listener, recFrames))
                ws
            }
        )
        val repo = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relayClient,
            vault = vault,
            identityManager = identityMgr,
            scope = scope,
            registrationWaitTimeoutMs = 300L
        )
        return Harness(db, prefs, scope, relayClient, repo, connections, pcPubB64)
    }

    private suspend fun awaitFrame(
        frames: List<String>,
        timeoutMs: Long = 3_000L,
        predicate: (JSONObject) -> Boolean
    ): JSONObject {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            for (raw in frames) {
                val obj = runCatching { JSONObject(raw) }.getOrNull() ?: continue
                if (predicate(obj)) return obj
            }
            delay(15L)
        }
        throw AssertionError("Timed out awaiting expected frame; captured=$frames")
    }

    private fun openSocket(conn: SocketConnectionRecord) {
        conn.listener.onOpen(
            conn.ws,
            Response.Builder()
                .request(conn.ws.request())
                .protocol(Protocol.HTTP_1_1)
                .code(101)
                .message("Switching Protocols")
                .build()
        )
    }

    // Case A — Fresh installation
    @Test
    fun `case A fresh installation registers Ed25519 identity before sending subscribe_devices once`(): Unit = runBlocking {
        val harness = createHarness(preRegistered = false, pinPc = false)
        try {
            harness.repo.connectToRelay()
            val conn = harness.currentConnection()
            openSocket(conn)

            val nonce = "fresh_nonce_1234567890"
            conn.listener.onMessage(
                conn.ws,
                """{"type":"auth_challenge","nonce":"$nonce","connection_id":"conn-fresh-1","connection_expires_at":1760000600,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )

            val regFrame = awaitFrame(conn.sentFrames) { it.optString("type") == "register_apk" }
            assertEquals(harness.repo.identity.value.deviceId, regFrame.getString("device_id"))
            assertEquals(harness.repo.identity.value.publicKeyBase64, regFrame.getString("public_key"))
            assertEquals(nonce, regFrame.getString("nonce"))

            // Verify Ed25519 signature over register_apk transcript
            val transcript = AuthCryptoEngine.registerApkTranscript(
                deviceId = regFrame.getString("device_id"),
                nonce = nonce,
                timestampSec = regFrame.getLong("timestamp")
            )
            assertTrue(
                AuthCryptoEngine.ed25519VerifyBase64(
                    regFrame.getString("public_key"),
                    transcript,
                    regFrame.getString("signature")
                )
            )

            // Must NOT send unauthenticated subscribe_devices prior to register_apk authenticated
            assertFalse(conn.sentFrames.any { JSONObject(it).optString("type") == "subscribe_devices" })
            assertEquals(RelayRegistrationStatus.REGISTERING, harness.repo.securityState.value.registrationStatus)

            // calling requestDevicesRefresh while registering must NOT emit unauthenticated subscribe_devices
            harness.repo.requestDevicesRefreshSuspending(force = true)
            assertFalse(conn.sentFrames.any { JSONObject(it).optString("type") == "subscribe_devices" })

            conn.listener.onMessage(
                conn.ws,
                """{"type":"register_apk","status":"authenticated","device_id":"${harness.repo.identity.value.deviceId}"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first {
                    it.registrationStatus == RelayRegistrationStatus.REGISTERED &&
                        it.isRegisteredWithRelay &&
                        it.isDiscoverySubscribed
                }
            }
            awaitFrame(conn.sentFrames) { it.optString("type") == "subscribe_devices" }
            assertEquals(1, conn.sentFrames.count { JSONObject(it).optString("type") == "subscribe_devices" })
            assertTrue(harness.prefs.settingsFlow.first().hasRegisteredWithRelay)
        } finally {
            harness.close()
        }
    }

    // Case B — Existing registered device
    @Test
    fun `case B existing registered device authenticates with stored Ed25519 identity and subscribes`(): Unit = runBlocking {
        val harness = createHarness(preRegistered = true, pinPc = true)
        try {
            val storedId = harness.repo.identity.value.deviceId
            val storedPub = harness.repo.identity.value.publicKeyBase64

            harness.repo.connectToRelay()
            val conn = harness.currentConnection()
            openSocket(conn)

            conn.listener.onMessage(
                conn.ws,
                """{"type":"auth_challenge","nonce":"returning_nonce_123456","connection_id":"conn-ret-1","connection_expires_at":1760000600,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )

            val regFrame = awaitFrame(conn.sentFrames) { it.optString("type") == "register_apk" }
            assertEquals(storedId, regFrame.getString("device_id"))
            assertEquals(storedPub, regFrame.getString("public_key"))
            assertFalse(conn.sentFrames.any { JSONObject(it).optString("type") == "subscribe_devices" })

            conn.listener.onMessage(
                conn.ws,
                """{"type":"register_apk","status":"authenticated","device_id":"$storedId"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
            }
            conn.listener.onMessage(
                conn.ws,
                """{"type":"device_list","devices":[{"device_id":"pc_demo_001","device_name":"Office PC","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
            )
            withTimeout(3_000L) {
                harness.repo.devicesFlow.first { list -> list.any { it.deviceId == "pc_demo_001" && it.isOnline } }
            }
        } finally {
            harness.close()
        }
    }

    // Case C — Identity rotation with active session + reconnect + new registration
    @Test
    fun `case C identity rotation terminates session, preserves pinned keys, reconnects, and registers new identity`(): Unit = runBlocking {
        val harness = createHarness(preRegistered = true, pinPc = true)
        try {
            harness.repo.connectToRelay()
            val conn1 = harness.currentConnection()
            openSocket(conn1)
            val oldId = harness.repo.identity.value.deviceId
            val oldPub = harness.repo.identity.value.publicKeyBase64

            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"auth_challenge","nonce":"rot_nonce_1_12345678","connection_id":"conn-rot-1","connection_expires_at":1760000600,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )
            awaitFrame(conn1.sentFrames) { it.optString("type") == "register_apk" }
            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"register_apk","status":"authenticated","device_id":"$oldId"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
            }

            // Establish an active encrypted PC session before rotating
            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"device_list","devices":[{"device_id":"pc_demo_001","device_name":"Primary PC","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
            )
            withTimeout(3_000L) {
                harness.repo.devicesFlow.first { list -> list.any { it.deviceId == "pc_demo_001" && it.isOnline } }
            }
            assertTrue(harness.repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray()).isSuccess)
            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":"${harness.pcPubB64}"}"""
            )
            val initWire = awaitFrame(conn1.sentFrames) { it.optJSONObject("payload")?.optString("relay_type") == "auth.handshake.initiate" }
            val initReqId = initWire.getJSONObject("payload").getString("request_id")
            val cliNonce = initWire.getJSONObject("payload").getString("client_nonce")
            val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val pcSig = Base64.toBase64String(
                AuthCryptoEngine.ed25519SignWithSeed(
                    pcEd25519Seed,
                    AuthCryptoEngine.pcHandshakeSignatureTranscript("sess_rot_1", "pc_demo_001", oldId, pcKex.publicKeyBase64, "srv_nonce_rot", cliNonce)
                )
            )
            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"sess_rot_1","pc_device_id":"pc_demo_001","pc_ed25519_public_key_b64":"${harness.pcPubB64}","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"srv_nonce_rot","pc_signature_b64":"$pcSig"},"error":null}}"""
            )
            val compWire = awaitFrame(conn1.sentFrames) { it.optJSONObject("payload")?.optString("relay_type") == "auth.handshake.complete" }
            val compReqId = compWire.getJSONObject("payload").getString("request_id")
            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"sess_rot_1","session_token":"tok","device_id":"$oldId","expires_at":"2026-12-30T00:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED }
            }

            // Trigger identity rotation
            val newIdentity = harness.repo.rotateDeviceIdentitySuspending()
            assertNotEquals(oldId, newIdentity.deviceId)
            assertNotEquals(oldPub, newIdentity.publicKeyBase64)

            // Active PC session must have been cleanly terminated on old socket
            assertTrue(conn1.sentFrames.any { it.contains(""""relay_type":"auth.disconnect"""") })
            assertTrue(conn1.sentFrames.any { JSONObject(it).optString("type") == "disconnect" })
            assertEquals(SessionCryptoStatus.NONE, harness.repo.securityState.value.sessionStatus)

            // Pinned PC public key preserved; hasRegisteredWithRelay cleared until new identity registers
            val settingsAfterRotate = harness.prefs.settingsFlow.first()
            assertFalse(settingsAfterRotate.hasRegisteredWithRelay)
            assertEquals(harness.pcPubB64, settingsAfterRotate.pinnedPcPublicKeys["pc_demo_001"])

            // Reconnect opened a new WebSocket connection
            assertEquals(2, harness.connections.size)
            val conn2 = harness.currentConnection()
            openSocket(conn2)
            conn2.listener.onMessage(
                conn2.ws,
                """{"type":"auth_challenge","nonce":"rot_nonce_2_12345678","connection_id":"conn-rot-2","connection_expires_at":1760000900,"server_time":1760000300,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )

            val regFrame2 = awaitFrame(conn2.sentFrames) { it.optString("type") == "register_apk" }
            assertEquals(newIdentity.deviceId, regFrame2.getString("device_id"))
            assertEquals(newIdentity.publicKeyBase64, regFrame2.getString("public_key"))
            assertFalse(conn2.sentFrames.any { JSONObject(it).optString("type") == "subscribe_devices" })

            conn2.listener.onMessage(
                conn2.ws,
                """{"type":"register_apk","status":"authenticated","device_id":"${newIdentity.deviceId}"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
            }
            awaitFrame(conn2.sentFrames) { it.optString("type") == "subscribe_devices" }
            assertTrue(harness.prefs.settingsFlow.first().hasRegisteredWithRelay)
        } finally {
            harness.close()
        }
    }

    // Case D — unauthenticated error recovery (bounded single retry, no unauthenticated subscribe_devices, no loop)
    @Test
    fun `case D unauthenticated error retries signed register_apk once, never sends unauthenticated subscribe_devices, and does not loop`(): Unit = runBlocking {
        val harness = createHarness(preRegistered = false, pinPc = false)
        try {
            harness.repo.connectToRelay()
            val conn = harness.currentConnection()
            openSocket(conn)

            conn.listener.onMessage(
                conn.ws,
                """{"type":"auth_challenge","nonce":"err_nonce_1234567890","connection_id":"conn-err-1","connection_expires_at":1760000600,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )
            awaitFrame(conn.sentFrames) { it.optString("type") == "register_apk" }
            // Initial registration rejected -> now not in-flight
            conn.listener.onMessage(
                conn.ws,
                """{"type":"register_apk","status":"rejected","device_id":"${harness.repo.identity.value.deviceId}"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { it.registrationStatus == RelayRegistrationStatus.REJECTED }
            }

            conn.sentFrames.clear()
            // First unauthenticated error -> allowed at most one controlled retry
            conn.listener.onMessage(
                conn.ws,
                """{"type":"error","code":"unauthenticated","message":"Authentication required"}"""
            )
            awaitFrame(conn.sentFrames) { it.optString("type") == "register_apk" }
            assertEquals(1, conn.sentFrames.count { JSONObject(it).optString("type") == "register_apk" })
            assertFalse(conn.sentFrames.any { JSONObject(it).optString("type") == "subscribe_devices" })

            // Retry also rejected by unauthenticated error -> must NOT retry again or send subscribe_devices
            conn.listener.onMessage(
                conn.ws,
                """{"type":"register_apk","status":"rejected","device_id":"${harness.repo.identity.value.deviceId}"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { !it.isRegisteringWithRelay && it.registrationStatus == RelayRegistrationStatus.REJECTED }
            }
            conn.sentFrames.clear()
            conn.listener.onMessage(
                conn.ws,
                """{"type":"error","code":"unauthenticated","message":"Still unauthenticated"}"""
            )
            delay(100L)
            assertFalse(conn.sentFrames.any { JSONObject(it).optString("type") == "register_apk" })
            assertFalse(conn.sentFrames.any { JSONObject(it).optString("type") == "subscribe_devices" })
            assertEquals(RelayRegistrationStatus.REJECTED, harness.repo.securityState.value.registrationStatus)
            assertFalse(harness.repo.securityState.value.isRegisteredWithRelay)
        } finally {
            harness.close()
        }
    }

    // Case E — Revoked identity recovery (and non-looping if rotated identity is also rejected)
    @Test
    fun `case E revoked identity stops retries, ignores mismatched device revocation, and recovers cleanly on user reset`(): Unit = runBlocking {
        val harness = createHarness(preRegistered = true, pinPc = true)
        try {
            harness.repo.connectToRelay()
            val conn1 = harness.currentConnection()
            openSocket(conn1)
            val oldId = harness.repo.identity.value.deviceId

            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"auth_challenge","nonce":"rev_nonce_1_12345678","connection_id":"conn-rev-1","connection_expires_at":1760000600,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )
            awaitFrame(conn1.sentFrames) { it.optString("type") == "register_apk" }
            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"register_apk","status":"authenticated","device_id":"$oldId"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
            }

            // Revocation for a DIFFERENT device ID must NOT revoke local identity
            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"revoke_device","status":"revoked","device_id":"some_other_apk_999"}"""
            )
            delay(80L)
            assertTrue(harness.repo.securityState.value.isRegisteredWithRelay)
            assertEquals(RelayRegistrationStatus.REGISTERED, harness.repo.securityState.value.registrationStatus)

            // Now revoke the LOCAL device identity
            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"revoke_device","status":"revoked","device_id":"$oldId"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { it.registrationStatus == RelayRegistrationStatus.REVOKED }
            }
            withTimeout(3_000L) {
                harness.relayClient.connectionState.first { it == RelayConnectionState.DISCONNECTED }
            }
            assertEquals(oldId, harness.repo.securityState.value.revokedDeviceId)
            assertFalse(harness.repo.securityState.value.isRegisteredWithRelay)
            assertEquals(RelayConnectionState.DISCONNECTED, harness.relayClient.connectionState.value)

            // Identity must NOT auto-rotate and connectToRelay must refuse reconnecting with the revoked key
            assertEquals(oldId, harness.repo.identity.value.deviceId)
            harness.repo.connectToRelay()
            assertEquals(1, harness.connections.size)
            assertEquals(RelayRegistrationStatus.REVOKED, harness.repo.securityState.value.registrationStatus)

            // User triggers explicit revocation recovery -> new keypair + clean reconnect + register + subscribe
            harness.repo.recoverRevokedIdentity()
            withTimeout(3_000L) {
                harness.repo.identity.first { it.deviceId != oldId }
            }
            val newId = harness.repo.identity.value.deviceId
            val deadlineConn2 = System.currentTimeMillis() + 3_000L
            while (harness.connections.size < 2 && System.currentTimeMillis() < deadlineConn2) {
                delay(10L)
            }
            assertEquals(2, harness.connections.size)
            val conn2 = harness.currentConnection()
            openSocket(conn2)
            conn2.listener.onMessage(
                conn2.ws,
                """{"type":"auth_challenge","nonce":"rev_nonce_2_12345678","connection_id":"conn-rev-2","connection_expires_at":1760000900,"server_time":1760000300,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )
            val reg2 = awaitFrame(conn2.sentFrames) { it.optString("type") == "register_apk" }
            assertEquals(newId, reg2.getString("device_id"))
            assertFalse(conn2.sentFrames.any { JSONObject(it).optString("type") == "subscribe_devices" })

            conn2.listener.onMessage(
                conn2.ws,
                """{"type":"register_apk","status":"authenticated","device_id":"$newId"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first {
                    it.registrationStatus == RelayRegistrationStatus.REGISTERED &&
                        it.isRegisteredWithRelay &&
                        it.isDiscoverySubscribed
                }
            }
            assertEquals(1, conn2.sentFrames.count { JSONObject(it).optString("type") == "subscribe_devices" })

            // Verify error-code revocation (apk_revoked) also triggers revoked state and stops loops
            conn2.listener.onMessage(
                conn2.ws,
                """{"type":"error","code":"apk_revoked","message":"APK revoked"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first { it.registrationStatus == RelayRegistrationStatus.REVOKED }
            }
            assertEquals(newId, harness.repo.identity.value.deviceId)
            harness.repo.connectToRelay()
            assertEquals(2, harness.connections.size)
            assertEquals(newId, harness.repo.identity.value.deviceId)
            assertEquals(RelayRegistrationStatus.REVOKED, harness.repo.securityState.value.registrationStatus)
        } finally {
            harness.close()
        }
    }

    // Case F — Reconnect / generation race (stale socket responses ignored)
    @Test
    fun `case F stale register_apk result from superseded connection generation is ignored and does not corrupt new connection`(): Unit = runBlocking {
        val harness = createHarness(preRegistered = false, pinPc = false)
        try {
            harness.repo.connectToRelay()
            val conn1 = harness.currentConnection()
            openSocket(conn1)
            val gen1 = harness.relayClient.currentConnectionGeneration()

            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"auth_challenge","nonce":"gen_nonce_1_12345678","connection_id":"conn-gen-1","connection_expires_at":1760000600,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )
            awaitFrame(conn1.sentFrames) { it.optString("type") == "register_apk" }

            // Reconnect / rotate starts generation 2 before generation 1 finishes registering
            val oldId = harness.repo.identity.value.deviceId
            val newIdentity = harness.repo.rotateDeviceIdentitySuspending()
            val gen2 = harness.relayClient.currentConnectionGeneration()
            assertTrue(gen2 > gen1)
            val conn2 = harness.currentConnection()
            openSocket(conn2)

            // Inject a stale RegisterApkResult tagged with old gen1 directly into processIncomingEventSafely
            harness.repo.processIncomingEventSafely(
                event = IncomingRelayEvent.RegisterApkResult(
                    status = "authenticated",
                    deviceId = oldId,
                    deviceName = "Android"
                ),
                eventGeneration = gen1
            )
            // Also try delivering stale frame on old WebSocket listener
            conn1.listener.onMessage(
                conn1.ws,
                """{"type":"register_apk","status":"authenticated","device_id":"$oldId"}"""
            )
            delay(80L)

            // New connection MUST NOT be falsely marked registered or subscribe before gen2 registers!
            assertFalse(harness.repo.securityState.value.isRegisteredWithRelay)
            assertFalse(conn2.sentFrames.any { JSONObject(it).optString("type") == "subscribe_devices" })

            // Now deliver fresh challenge + register_apk authenticated for gen2
            conn2.listener.onMessage(
                conn2.ws,
                """{"type":"auth_challenge","nonce":"gen_nonce_2_12345678","connection_id":"conn-gen-2","connection_expires_at":1760000900,"server_time":1760000300,"heartbeat_interval":20,"heartbeat_timeout":60}"""
            )
            val reg2 = awaitFrame(conn2.sentFrames) { it.optString("type") == "register_apk" }
            assertEquals(newIdentity.deviceId, reg2.getString("device_id"))

            // Mismatched deviceId on gen2 must NOT mark device registered
            conn2.listener.onMessage(
                conn2.ws,
                """{"type":"register_apk","status":"authenticated","device_id":"spoofed_device_id"}"""
            )
            withTimeout(3_000L) {
                harness.repo.securityState.first {
                    it.registrationStatus == RelayRegistrationStatus.REJECTED && !it.isRegisteredWithRelay
                }
            }
            assertFalse(conn2.sentFrames.any { JSONObject(it).optString("type") == "subscribe_devices" })
        } finally {
            harness.close()
        }
    }
}
