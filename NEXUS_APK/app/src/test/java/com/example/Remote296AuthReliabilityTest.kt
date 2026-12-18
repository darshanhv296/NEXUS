package com.example

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DynamicRotationState
import com.example.crypto.PasswordFileManager
import com.example.crypto.RotatingAuthEngine
import com.example.crypto.toLowerHex
import com.example.data.ComputerConnectionProgress
import com.example.data.Phase1AuthStateCoordinator
import com.example.data.SecuritySessionState
import com.example.data.prefs.AppPreferencesRepository
import com.example.network.RelayWebSocketClient
import com.example.protocol.AuthDiagnosticsLogger
import com.example.protocol.IncomingRelayEvent
import com.example.protocol.ProtocolConfig
import com.example.protocol.RoutedPayload
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.bouncycastle.util.encoders.Base64
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Pure-JVM offline reliability test suite for REMOTE296 v2.0 Android authentication fixes.
 *
 * Runs with standard JUnit 4 (no Robolectric SDK download required) and verifies:
 * - BouncyCastle PBKDF2-HMAC-SHA256 fallback parity with JCA and Section 17 Vector 4
 * - Strict FIFO ordering in [RelayWebSocketClient] across multi-threaded dispatchers for sequential AES-256-GCM frames
 * - Stale-generation frame dropping inside the FIFO dispatcher
 * - Non-secret structured [AuthDiagnosticsLogger] redaction guarantees
 * - Section 17 deterministic vectors and Phase 1 per-PC rotation persistence integrity
 */
class Remote296AuthReliabilityTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @After
    fun tearDown() {
        AuthDiagnosticsLogger.testSink = null
    }

    // Exact Section 17 Dummy Test Inputs
    private val apkId = "apk_demo_001"
    private val pcId = "pc_demo_001"
    private val pcX25519Priv = ByteArray(32) { 0x11 }
    private val clientX25519Priv = ByteArray(32) { 0x22 }
    private val sessionId = "sess_demo_001"
    private val serverNonce = "srv_nonce_001"
    private val clientNonce = "cli_nonce_001"
    private val dummyManualPassword = "DummyManualPass99!"

    @Test
    fun `PBKDF2-HMAC-SHA256 BouncyCastle fallback matches JCA and Section 17 manual proof vector byte-for-byte`() {
        val salt = ProtocolConfig.MANUAL_AUTH_PBKDF2_SALT.toByteArray(StandardCharsets.UTF_8)
        val jcaKey = AuthCryptoEngine.deriveAuthKeyPbkdf2(
            password = dummyManualPassword.toCharArray(),
            salt = salt,
            iterations = ProtocolConfig.MANUAL_AUTH_PBKDF2_ITERATIONS,
            keyLengthBits = ProtocolConfig.PBKDF2_KEY_LENGTH_BITS
        )
        val bcKey = AuthCryptoEngine.deriveAuthKeyPbkdf2BouncyCastle(
            password = dummyManualPassword.toCharArray(),
            salt = salt,
            iterations = ProtocolConfig.MANUAL_AUTH_PBKDF2_ITERATIONS,
            keyLengthBits = ProtocolConfig.PBKDF2_KEY_LENGTH_BITS
        )
        assertArrayEquals(jcaKey, bcKey)
        assertEquals(32, bcKey.size)

        // Verify manual password proof computed from BouncyCastle PBKDF2 key matches Section 17 vector byte-for-byte
        val transcript = AuthCryptoEngine.manualPasswordTranscript(apkId, sessionId, serverNonce)
        val proofFromBc = AuthCryptoEngine.hmacSha256(bcKey, transcript).toLowerHex()
        val proofFromEngine = AuthCryptoEngine.computeManualPasswordProofHex(
            dummyManualPassword.toCharArray(),
            apkId,
            sessionId,
            serverNonce
        )
        assertEquals("aff78c21df6f0924c36e27c1b7320ff25a464084d8f7a7a235e90293fe30d9c8", proofFromBc)
        assertEquals(proofFromEngine, proofFromBc)

        // Also verify UTF-8 non-ASCII password parity between JCA and BouncyCastle fallback
        val utf8Pwd = "P@sswörd-296-日本語!"
        val jcaUtf8 = AuthCryptoEngine.deriveAuthKeyPbkdf2(utf8Pwd.toCharArray(), salt)
        val bcUtf8 = AuthCryptoEngine.deriveAuthKeyPbkdf2BouncyCastle(utf8Pwd.toCharArray(), salt)
        assertArrayEquals(jcaUtf8, bcUtf8)
    }

    @Test
    fun `RelayWebSocketClient preserves strict FIFO order for multiple sequential encrypted frames`() = runBlocking {
        // Multi-threaded Dispatchers.Default previously caused out-of-order SharedFlow emissions when
        // onMessage called scope.launch per frame. Single-consumer FIFO Channel guarantees strict order.
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val relayClient = RelayWebSocketClient(context = null, scope = scope)

        val pcX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(pcX25519Priv)
        val cliX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(clientX25519Priv)
        val shared = cliX25519.computeSharedSecret(pcX25519.publicKeyBytes)
        val keys = AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = shared,
            sessionId = sessionId,
            pcDeviceId = pcId,
            apkId = apkId,
            pcX25519PubB64 = pcX25519.publicKeyBase64,
            clientX25519PubB64 = cliX25519.publicKeyBase64,
            serverNonce = serverNonce,
            clientNonce = clientNonce,
            epoch = 1
        )
        val clientChannel = AuthCryptoEngine.createClientSessionChannel(keys, sessionId, epoch = 1)
        val pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(keys, sessionId, epoch = 1)
        keys.zeroSensitiveMaterial()
        shared.fill(0)

        val frameCount = 50
        val receivedEvents = mutableListOf<IncomingRelayEvent>()
        val collectorReady = kotlinx.coroutines.CompletableDeferred<Unit>()
        val collectorJob = scope.launch {
            collectorReady.complete(Unit)
            val collected = relayClient.incomingEvents.take(frameCount).toList()
            receivedEvents.addAll(collected)
        }
        collectorReady.await()
        // Yield briefly so SharedFlow subscription is active
        kotlinx.coroutines.delay(25)

        val currentGen = relayClient.telemetry.value.activeGeneration
        for (i in 1..frameCount) {
            val plaintext = """{"kind":"event","seq_marker":$i}""".toByteArray(StandardCharsets.UTF_8)
            val env = pcChannel.encrypt(plaintext)
            assertEquals(i.toLong(), env.seq)
            val enqueued = relayClient.enqueueParsedEventForTest(
                event = IncomingRelayEvent.EncryptedMessage(
                    senderId = pcId,
                    routedPayload = RoutedPayload.EncryptedAppEnvelope(env)
                ),
                generation = currentGen
            )
            assertTrue("Frame $i should enqueue into FIFO channel", enqueued)
        }

        withTimeout(5_000L) { collectorJob.join() }
        assertEquals(frameCount, receivedEvents.size)

        // Decrypt every received frame through strict sequential SessionCryptoChannel (rejects any out-of-order seq)
        receivedEvents.forEachIndexed { idx, event ->
            val enc = event as IncomingRelayEvent.EncryptedMessage
            val env = (enc.routedPayload as RoutedPayload.EncryptedAppEnvelope).envelope
            assertEquals("Expected strict FIFO seq at index $idx", (idx + 1).toLong(), env.seq)
            val decrypted = String(clientChannel.decrypt(env), StandardCharsets.UTF_8)
            assertEquals("""{"kind":"event","seq_marker":${idx + 1}}""", decrypted)
        }

        clientChannel.destroy()
        pcChannel.destroy()
        relayClient.shutdown()
        scope.cancel()
    }

    @Test
    fun `RelayWebSocketClient FIFO consumer drops stale-generation events while preserving active events`() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val relayClient = RelayWebSocketClient(context = null, scope = scope)

        val received = CopyOnWriteArrayList<IncomingRelayEvent>()
        val job = scope.launch {
            relayClient.incomingEvents.take(2).collect { received.add(it) }
        }
        kotlinx.coroutines.delay(25)

        val activeGen = relayClient.telemetry.value.activeGeneration
        assertTrue(relayClient.enqueueParsedEventForTest(IncomingRelayEvent.Heartbeat(1L), generation = activeGen + 99L))
        assertTrue(relayClient.enqueueParsedEventForTest(IncomingRelayEvent.Heartbeat(10L), generation = activeGen))
        assertTrue(relayClient.enqueueParsedEventForTest(IncomingRelayEvent.Heartbeat(20L), generation = activeGen))

        withTimeout(3_000L) { job.join() }
        assertEquals(2, received.size)
        assertEquals(10L, (received[0] as IncomingRelayEvent.Heartbeat).serverTimeSec)
        assertEquals(20L, (received[1] as IncomingRelayEvent.Heartbeat).serverTimeSec)

        relayClient.shutdown()
        scope.cancel()
    }

    @Test
    fun `AuthDiagnosticsLogger redacts all sensitive fields and keeps non-secret auth metadata`() {
        val captured = CopyOnWriteArrayList<Triple<String, String, String>>()
        AuthDiagnosticsLogger.testSink = { level, tag, msg -> captured.add(Triple(level, tag, msg)) }

        AuthDiagnosticsLogger.info(
            event = "handshake_complete_sent",
            fields = mapOf(
                "pc_id" to pcId,
                "request_id" to "req_hs_comp_123",
                "session_id" to sessionId,
                "manual_password" to "SuperSecretPass!",
                "rotating_credential_proof" to "deadbeefcafebabe",
                "private_key" to "privkey_material",
                "aes_key" to "aes256_material",
                "shared_secret" to "x25519_shared",
                "client_signature_b64" to "sig_b64_value",
                "ciphertext_b64" to "cipher_payload",
                "auth_token" to "tok_secret"
            )
        )

        assertEquals(1, captured.size)
        val (level, tag, line) = captured.single()
        assertEquals("INFO", level)
        assertEquals(AuthDiagnosticsLogger.TAG, tag)
        assertTrue(line.contains("event=handshake_complete_sent"))
        assertTrue(line.contains("pc_id=$pcId"))
        assertTrue(line.contains("request_id=req_hs_comp_123"))
        assertTrue(line.contains("session_id=$sessionId"))

        // Sensitive values MUST NEVER appear in any diagnostic log line
        val forbiddenValues = listOf(
            "SuperSecretPass!",
            "deadbeefcafebabe",
            "privkey_material",
            "aes256_material",
            "x25519_shared",
            "sig_b64_value",
            "cipher_payload",
            "tok_secret"
        )
        forbiddenValues.forEach { secret ->
            assertFalse("Log line leaked secret '$secret': $line", line.contains(secret))
        }
        assertTrue(line.contains("[REDACTED]"))
    }

    @Test
    fun `ProtocolConfig timeouts and state defaults are bounded and fail-closed`() {
        assertTrue(ProtocolConfig.AUTH_TIMEOUT_MS in 5_000L..60_000L)
        assertTrue(ProtocolConfig.PAIRING_TIMEOUT_MS in 5_000L..60_000L)
        assertTrue(ProtocolConfig.REGISTRATION_WAIT_TIMEOUT_MS in 1_000L..15_000L)

        val defaultSec = SecuritySessionState()
        assertFalse(defaultSec.isRegisteredWithRelay)
        assertFalse(defaultSec.isRegisteringWithRelay)
        assertFalse(defaultSec.isDiscoverySubscribed)

        val defaultProgress = ComputerConnectionProgress()
        assertFalse(defaultProgress.isConnecting)
        assertFalse(defaultProgress.passwordReentryRequired)
    }

    @Test
    fun `Phase 1 per-PC rotation persistence and Dynamic 2-9-6 jump sequence remain intact`() = runBlocking {
        val dsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val dsFile = File(tempFolder.newFolder("phase1_regression"), "settings.preferences_pb")
        val dataStore = PreferenceDataStoreFactory.create(scope = dsScope, produceFile = { dsFile })
        val prefs = AppPreferencesRepository(dataStore)
        val pfm = PasswordFileManager()
        val lines = (1..54).joinToString("\n") { i -> "DUMMY-CRED-%04d".format(i) }
        assertTrue(pfm.loadFromBytes(lines.toByteArray(StandardCharsets.UTF_8), "pass.txt").isSuccess)
        val engine = RotatingAuthEngine(pfm)

        val coordinator = Phase1AuthStateCoordinator(
            prefs = prefs,
            passwordFileManager = pfm,
            rotatingAuthEngine = engine,
            scope = dsScope
        )
        val hydrationJob = coordinator.startHydration()
        assertTrue(coordinator.awaitHydratedSettings().isSuccess)

        // PC A starts at pos 2 (Dynamic 2-9-6), jumps +9 -> pos 11, +6 -> pos 17, +2 -> pos 19
        val s0 = coordinator.resolveRotationStateForPc("pc_a").getOrThrow()
        assertEquals(DynamicRotationState(position = 2, nextJumpIndex = 0), s0)
        val (s1, adv1) = coordinator.commitConfirmedRotationForPc("pc_a", "c1", s0)
        assertTrue(adv1)
        assertEquals(DynamicRotationState(position = 11, nextJumpIndex = 1), s1)
        withTimeout(3_000L) {
            prefs.settingsFlow.first { it.rotationStateByPc["pc_a"]?.position == 11 }
        }
        val (s2, adv2) = coordinator.commitConfirmedRotationForPc("pc_a", "c2", s1)
        assertTrue(adv2)
        assertEquals(DynamicRotationState(position = 17, nextJumpIndex = 2), s2)
        withTimeout(3_000L) {
            prefs.settingsFlow.first { it.rotationStateByPc["pc_a"]?.position == 17 }
        }
        val (s3, adv3) = coordinator.commitConfirmedRotationForPc("pc_a", "c3", s2)
        assertTrue(adv3)
        assertEquals(DynamicRotationState(position = 19, nextJumpIndex = 0), s3)

        // PC B remains completely independent at initial position 2
        val pcB = coordinator.resolveRotationStateForPc("pc_b").getOrThrow()
        assertEquals(DynamicRotationState(position = 2, nextJumpIndex = 0), pcB)

        hydrationJob.cancel()
        dsScope.cancel()
    }
}
