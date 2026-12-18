package com.example

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import com.example.control.FrameAssemblyResult
import com.example.control.RemoteInputController
import com.example.control.ScreenFrameAssembler
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DynamicRotationState
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.PasswordFileManager
import com.example.crypto.RotatingAuthEngine
import com.example.crypto.toLowerHex
import com.example.data.Phase1AuthStateCoordinator
import com.example.data.prefs.AppPreferencesRepository
import com.example.protocol.AgentEventMessage
import com.example.protocol.AgentProtocolRouter
import com.example.protocol.AgentResponseMessage
import com.example.protocol.DecryptedAgentMessage
import com.example.protocol.JsonWire
import com.example.protocol.ProtocolConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.runBlocking
import org.bouncycastle.util.encoders.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets

/**
 * Pure-JVM offline verification suite covering all 17 mandatory REMOTE296 v2.0 protocol,
 * cryptographic, routing, screen assembly, persistence, reconnection, teardown, hydration,
 * and Phase C input/scroll correctness tests.
 */
class Remote296V2CompleteConnectionTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    // Exact Section 17 Dummy Test Inputs
    private val apkId = "apk_demo_001"
    private val apkEd25519Seed = ByteArray(32) { 0x01 }
    private val expectedApkPubB64 = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="

    private val pcId = "pc_demo_001"
    private val pcEd25519Seed = ByteArray(32) { 0x02 }
    private val expectedPcPubB64 = "gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q="

    private val pcX25519Priv = ByteArray(32) { 0x11 }
    private val expectedPcX25519PubB64 = "e06Qm75//kTEZaIgA31gjuNYl9Me+XLwf3SJLLD3PxM="

    private val clientX25519Priv = ByteArray(32) { 0x22 }
    private val expectedClientX25519PubB64 = "D6poTtKIZ7l/Smot7l34zpdOdrcBjj8iocTPJnhXDyA="

    private val sessionId = "sess_demo_001"
    private val serverNonce = "srv_nonce_001"
    private val clientNonce = "cli_nonce_001"
    private val dummyRotatingCred = "DUMMY-CRED-0002"
    private val dummyManualPassword = "DummyManualPass99!"

    private fun buildPassFileBytes(entryCount: Int = 54, prefix: String = "DUMMY-CRED"): ByteArray {
        val lines = (1..entryCount).joinToString("\n") { i ->
            "$prefix-${i.toString().padStart(4, '0')}"
        }
        return lines.toByteArray(StandardCharsets.UTF_8)
    }

    private fun createTestDataStore(file: File, scope: CoroutineScope): DataStore<Preferences> =
        PreferenceDataStoreFactory.create(scope = scope, produceFile = { file })

    private fun deriveVectorChannels(): Pair<com.example.crypto.SessionCryptoChannel, com.example.crypto.SessionCryptoChannel> {
        val pcX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(pcX25519Priv)
        val clientX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(clientX25519Priv)
        val shared = clientX25519.computeSharedSecret(pcX25519.publicKeyBytes)
        val keys = AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = shared,
            sessionId = sessionId,
            pcDeviceId = pcId,
            apkId = apkId,
            pcX25519PubB64 = pcX25519.publicKeyBase64,
            clientX25519PubB64 = clientX25519.publicKeyBase64,
            serverNonce = serverNonce,
            clientNonce = clientNonce,
            epoch = 1
        )
        val clientCh = AuthCryptoEngine.createClientSessionChannel(keys, sessionId, epoch = 1)
        val pcCh = AuthCryptoEngine.createPcSessionChannelForTest(keys, sessionId, epoch = 1)
        keys.zeroSensitiveMaterial()
        shared.fill(0)
        pcX25519.clearPrivateKey()
        clientX25519.clearPrivateKey()
        return clientCh to pcCh
    }

    // 1. Section 17 deterministic cryptographic vectors
    @Test
    fun test01_section17DeterministicCryptoVectors() {
        val apkPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(apkEd25519Seed))
        val pcPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEd25519Seed))
        val pcX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(pcX25519Priv)
        val clientX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(clientX25519Priv)

        assertEquals(expectedApkPubB64, apkPubB64)
        assertEquals(expectedPcPubB64, pcPubB64)
        assertEquals(expectedPcX25519PubB64, pcX25519.publicKeyBase64)
        assertEquals(expectedClientX25519PubB64, clientX25519.publicKeyBase64)

        val regTranscript = AuthCryptoEngine.registerApkTranscript(apkId, "nonce_challenge_12345678", 1700000000L)
        assertEquals(
            "Q+9N0cc4G2Zhe9NRXqVYg3CrA76J7UvqyLtNml2jrmZyCpVnJGJgkWXEhwL/bP+S4Zoy5nQfyTud37WYgn8dCw==",
            Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, regTranscript))
        )

        val pairTranscript = AuthCryptoEngine.pairAuthTranscript(pcId, apkId, "req_pair_001", "nonce_pair_1234", 1700000000L)
        assertEquals(
            "DNt5oesNEk5ZeRIIr/2LSDaG0yRTeEFuNOybraW3hOQsjiiV/R+MTVzeZWo8d92MzNCeoWKvOH+AVjjQ4srzAA==",
            Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, pairTranscript))
        )

        val rotProof = AuthCryptoEngine.computeDynamic296ProofHex(dummyRotatingCred.toCharArray(), apkId, "req_pair_001", "nonce_pair_1234")
        assertEquals("d1d07ce1c4211119987e42e61eae0322c924642c6b3ed4c2afa6b105ea86d52f", rotProof)

        val pcHsSig = Base64.toBase64String(
            AuthCryptoEngine.ed25519SignWithSeed(
                pcEd25519Seed,
                AuthCryptoEngine.pcHandshakeSignatureTranscript(sessionId, pcId, apkId, pcX25519.publicKeyBase64, serverNonce, clientNonce)
            )
        )
        assertEquals("OMmr7pvgnkD/IJLy6CZa8Moy8/RUmp1aybh9a2ASHDO4jhDjF9Crhovj+uCejvoMyBQaCrFgSoqzrFPDhMsOCA==", pcHsSig)

        val clientHsSig = Base64.toBase64String(
            AuthCryptoEngine.ed25519SignWithSeed(
                apkEd25519Seed,
                AuthCryptoEngine.clientHandshakeSignatureTranscript(sessionId, apkId, pcId, clientX25519.publicKeyBase64, serverNonce, clientNonce)
            )
        )
        assertEquals("hHp0MQHgySolnKCBgZcWjqQubgorB7aPLCdTbdz9QfWEa9RjFp+WRChsSoV6qenUMnYYxw51fj+PXxlsU/8mCw==", clientHsSig)

        val manualProof = AuthCryptoEngine.computeManualPasswordProofHex(dummyManualPassword.toCharArray(), apkId, sessionId, serverNonce)
        assertEquals("aff78c21df6f0924c36e27c1b7320ff25a464084d8f7a7a235e90293fe30d9c8", manualProof)

        val shared = clientX25519.computeSharedSecret(pcX25519.publicKeyBytes)
        assertEquals("9e004098efc091d4ec2663b4e9f5cfd4d7064571690b4bea97ab146ab9f35056", shared.toLowerHex())

        val keys = AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = shared,
            sessionId = sessionId,
            pcDeviceId = pcId,
            apkId = apkId,
            pcX25519PubB64 = pcX25519.publicKeyBase64,
            clientX25519PubB64 = clientX25519.publicKeyBase64,
            serverNonce = serverNonce,
            clientNonce = clientNonce,
            epoch = 1
        )
        assertEquals("a5161edd6cdb3cdfe9e1ea6905d30c15d5f793f707b6342fe1faa5a3b4b6a69f", keys.salt.toLowerHex())
        assertEquals("58a0d22e14449e02957d68bd643dc4e9da0d6e051fea13cc88cf2770397302b0", keys.transcriptHash.toLowerHex())
        assertEquals("50b6dfc0a0906b07dff0a6ac1cb4398162caa49c176e260fe09e35f750381ade", keys.c2pKey.toLowerHex())
        assertEquals("2eb70b3d9dc8454c602075e495d852ae4426f603fbff9e755225433a15083a3c", keys.p2cKey.toLowerHex())

        val credPt = AuthCryptoEngine.buildEncryptedCredentialsPlaintext(manualProof, null)
        val clientChannel = AuthCryptoEngine.createClientSessionChannel(keys, sessionId, epoch = 1)
        val env = clientChannel.encrypt(credPt)
        assertEquals("AAABAQAAAAAAAAAB", env.nonceBase64)
        assertEquals(
            "EAOH3JtZ995uZ5SVzLLv33L6dVIbPLF2lxAaE/On0R14HNfzT23u24q1DV+9QNpV+w53BC8b5m2yEZUVgTY4eZWW7ZVTFeX88uAAnKCbwWoLCZtTCxtHAuBWGFvOrAH7RjTnwr/Eho61G3VzyyCiTbiptnRm7l4E6jtMsVEL/l08xaFtL58uXMISeGX7",
            env.ciphertextBase64
        )
    }

    // 2. Registration signature verification
    @Test
    fun test02_registrationSignatureVerification() {
        val apkPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(apkEd25519Seed))
        val transcript = AuthCryptoEngine.registerApkTranscript(apkId, "challenge_nonce_9876543210", 1710000123L)
        val sigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, transcript))

        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, transcript, sigB64))
        val wrongNonce = AuthCryptoEngine.registerApkTranscript(apkId, "challenge_nonce_WRONG", 1710000123L)
        assertFalse(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, wrongNonce, sigB64))
        val wrongKey = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEd25519Seed))
        assertFalse(AuthCryptoEngine.ed25519VerifyBase64(wrongKey, transcript, sigB64))
    }

    // 3. Pairing signature verification
    @Test
    fun test03_pairingSignatureVerification() {
        val apkPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(apkEd25519Seed))
        val transcript = AuthCryptoEngine.pairAuthTranscript(pcId, apkId, "req_pair_777", "nonce_abc_123", 1710000500L)
        val sigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, transcript))

        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, transcript, sigB64))
        val wrongReq = AuthCryptoEngine.pairAuthTranscript(pcId, apkId, "req_pair_999", "nonce_abc_123", 1710000500L)
        assertFalse(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, wrongReq, sigB64))
        val wrongPc = AuthCryptoEngine.pairAuthTranscript("pc_other", apkId, "req_pair_777", "nonce_abc_123", 1710000500L)
        assertFalse(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, wrongPc, sigB64))
    }

    // 4. X25519 handshake + mutual Ed25519 verification + ISO-8601 expires_at
    @Test
    fun test04_x25519HandshakeAndMutualVerification() {
        val pcPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEd25519Seed))
        val apkPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(apkEd25519Seed))
        val pcEph = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val cliEph = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val sNonce = AuthCryptoEngine.randomHex(16)
        val cNonce = AuthCryptoEngine.randomHex(16)
        val sid = "sess_live_hs_01"

        val pcTranscript = AuthCryptoEngine.pcHandshakeSignatureTranscript(sid, pcId, apkId, pcEph.publicKeyBase64, sNonce, cNonce)
        val pcSig = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(pcEd25519Seed, pcTranscript))
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(pcPubB64, pcTranscript, pcSig))

        val cliTranscript = AuthCryptoEngine.clientHandshakeSignatureTranscript(sid, apkId, pcId, cliEph.publicKeyBase64, sNonce, cNonce)
        val cliSig = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, cliTranscript))
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, cliTranscript, cliSig))

        val cliShared = cliEph.computeSharedSecret(pcEph.publicKeyBytes)
        val pcShared = pcEph.computeSharedSecret(cliEph.publicKeyBytes)
        assertArrayEquals(cliShared, pcShared)

        val cliKeys = AuthCryptoEngine.deriveV2DirectionalKeys(cliShared, sid, pcId, apkId, pcEph.publicKeyBase64, cliEph.publicKeyBase64, sNonce, cNonce, 1)
        val pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(pcShared, sid, pcId, apkId, pcEph.publicKeyBase64, cliEph.publicKeyBase64, sNonce, cNonce, 1)
        assertArrayEquals(cliKeys.c2pKey, pcKeys.c2pKey)
        assertArrayEquals(cliKeys.p2cKey, pcKeys.p2cKey)

        val parsedExp = AuthCryptoEngine.parseIso8601UtcMillis("2027-01-15T12:30:45Z")
        assertNotNull(parsedExp)
        val channel = AuthCryptoEngine.createClientSessionChannel(cliKeys, sid, 1, nowMs = parsedExp!! - 60_000L)
        channel.updateExpiresAtMs(parsedExp)
        assertTrue(channel.isValid(parsedExp - 1_000L))
        assertFalse(channel.isValid(parsedExp + 1_000L))

        cliEph.clearPrivateKey()
        pcEph.clearPrivateKey()
        cliKeys.zeroSensitiveMaterial()
        pcKeys.zeroSensitiveMaterial()
    }

    // 5. Manual password success and failure
    @Test
    fun test05_manualPasswordSuccessAndFailure() {
        val (clientCh, pcCh) = deriveVectorChannels()
        val expectedProof = AuthCryptoEngine.computeManualPasswordProofHex(dummyManualPassword.toCharArray(), apkId, sessionId, serverNonce)

        // Success case: correct manual password encrypted inside seq=1
        val goodProof = AuthCryptoEngine.computeManualPasswordProofHex(dummyManualPassword.toCharArray(), apkId, sessionId, serverNonce)
        val goodEnv = clientCh.encrypt(AuthCryptoEngine.buildEncryptedCredentialsPlaintext(goodProof, null))
        val decryptedGood = JsonWire.parseObject(String(pcCh.decrypt(goodEnv), StandardCharsets.UTF_8))!!
        assertTrue(
            java.security.MessageDigest.isEqual(
                expectedProof.toByteArray(StandardCharsets.UTF_8),
                decryptedGood["manual_password_proof"].toString().toByteArray(StandardCharsets.UTF_8)
            )
        )

        // Failure case: wrong password produces different HMAC proof
        val wrongProof = AuthCryptoEngine.computeManualPasswordProofHex("WrongPass123!".toCharArray(), apkId, sessionId, serverNonce)
        assertFalse(
            java.security.MessageDigest.isEqual(
                expectedProof.toByteArray(StandardCharsets.UTF_8),
                wrongProof.toByteArray(StandardCharsets.UTF_8)
            )
        )
    }

    // 6. Rotating credential success and failure
    @Test
    fun test06_rotatingCredentialSuccessAndFailure() {
        val pfm = PasswordFileManager()
        assertTrue(pfm.loadFromBytes(buildPassFileBytes(54), "pass.txt").isSuccess)
        val engine = RotatingAuthEngine(pfm)

        val state0 = DynamicRotationState.initial(54) // pos=2, jumpIndex=0 (next jump=+9 -> pos=11)
        assertEquals(2, state0.position)
        val proofBundle = engine.buildV2RotatingProof(state0, apkId, sessionId, serverNonce).getOrThrow()
        val expectedPcProof = AuthCryptoEngine.computeDynamic296ProofHex("DUMMY-CRED-0002".toCharArray(), apkId, sessionId, serverNonce)
        assertEquals(expectedPcProof, proofBundle.proofHex)

        // Wrong position (pos=3 instead of pos=2) fails verification
        val wrongPosProof = engine.buildV2RotatingProof(DynamicRotationState(position = 3, nextJumpIndex = 0), apkId, sessionId, serverNonce).getOrThrow()
        assertNotEquals(expectedPcProof, wrongPosProof.proofHex)

        // Advancing uses exact [9, 6, 2] jump sequence
        val s1 = state0.nextStep(54)
        val s2 = s1.nextStep(54)
        val s3 = s2.nextStep(54)
        assertEquals(11, s1.position)
        assertEquals(17, s2.position)
        assertEquals(19, s3.position)
    }

    // 7. AES-GCM encrypt/decrypt roundtrip
    @Test
    fun test07_aesGcmEncryptDecryptRoundtrip() {
        val (clientCh, pcCh) = deriveVectorChannels()
        val msg1 = """{"protocol":"REMOTE296","version":"2.0","request_id":"req_1","session_id":"$sessionId","action":"desktop.display_info","payload":{},"confirmation_token":null}"""
        val env1 = clientCh.encrypt(msg1.toByteArray(StandardCharsets.UTF_8))
        assertEquals(msg1, String(pcCh.decrypt(env1), StandardCharsets.UTF_8))

        val resp1 = """{"protocol":"REMOTE296","version":"2.0","request_id":"req_1","ok":true,"action":"desktop.display_info","data":{"monitors":[]},"error":null,"timestamp":1700000001}"""
        val p2cEnv1 = pcCh.encrypt(resp1.toByteArray(StandardCharsets.UTF_8))
        assertEquals(resp1, String(clientCh.decrypt(p2cEnv1), StandardCharsets.UTF_8))

        val msg2 = """{"protocol":"REMOTE296","version":"2.0","request_id":"req_2","session_id":"$sessionId","action":"mouse.click","payload":{"button":"left"},"confirmation_token":null}"""
        val env2 = clientCh.encrypt(msg2.toByteArray(StandardCharsets.UTF_8))
        assertEquals(2L, env2.seq)
        assertEquals(msg2, String(pcCh.decrypt(env2), StandardCharsets.UTF_8))
    }

    // 8. Wrong AAD rejection
    @Test
    fun test08_wrongAadRejection() {
        val (clientCh, pcCh) = deriveVectorChannels()
        val env = clientCh.encrypt("secret-payload".toByteArray(StandardCharsets.UTF_8))

        // Tamper session_id in envelope (causes AAD mismatch)
        val wrongSessionEnv = env.copy(sessionId = "sess_wrong_999")
        try {
            pcCh.decrypt(wrongSessionEnv)
            fail("Expected SecurityException on wrong AAD / session_id")
        } catch (_: SecurityException) {
            // Expected
        }

        // Tamper ciphertext byte (GCM auth tag fails)
        val (_, pcCh2) = deriveVectorChannels()
        val rawCt = Base64.decode(env.ciphertextBase64)
        rawCt[0] = (rawCt[0].toInt() xor 0xFF).toByte()
        val tamperedCtEnv = env.copy(ciphertextBase64 = Base64.toBase64String(rawCt))
        try {
            pcCh2.decrypt(tamperedCtEnv)
            fail("Expected SecurityException on tampered ciphertext / GCM tag mismatch")
        } catch (_: SecurityException) {
            assertFalse("Channel must lock fail-closed after tag failure", pcCh2.isValid())
        }
    }

    // 9. Wrong nonce rejection
    @Test
    fun test09_wrongNonceRejection() {
        val (clientCh, pcCh) = deriveVectorChannels()
        val env = clientCh.encrypt("hello".toByteArray(StandardCharsets.UTF_8))
        val badNonce = Base64.decode(env.nonceBase64).also { it[11] = (it[11].toInt() xor 0x01).toByte() }
        val wrongNonceEnv = env.copy(nonceBase64 = Base64.toBase64String(badNonce))

        try {
            pcCh.decrypt(wrongNonceEnv)
            fail("Expected SecurityException on wrong nonce")
        } catch (_: SecurityException) {
            assertFalse("Channel must invalidate fail-closed on wrong nonce", pcCh.isValid())
        }
    }

    // 10. Duplicate and out-of-order sequence rejection (including gap rejection)
    @Test
    fun test10_duplicateAndOutOfOrderSequenceRejection() {
        // Part A: duplicate seq=1 replay
        val (clientA, pcA) = deriveVectorChannels()
        val env1 = clientA.encrypt("frame-1".toByteArray(StandardCharsets.UTF_8))
        assertEquals("frame-1", String(pcA.decrypt(env1), StandardCharsets.UTF_8))
        try {
            pcA.decrypt(env1)
            fail("Expected SecurityException on duplicate seq replay")
        } catch (_: SecurityException) {
            assertFalse("Channel must lock fail-closed on duplicate seq", pcA.isValid())
        }

        // Part B: out-of-order / gap seq (deliver seq=3 before seq=2)
        val (clientB, pcB) = deriveVectorChannels()
        val b1 = clientB.encrypt("m1".toByteArray(StandardCharsets.UTF_8))
        val _b2Skipped = clientB.encrypt("m2".toByteArray(StandardCharsets.UTF_8))
        val b3 = clientB.encrypt("m3".toByteArray(StandardCharsets.UTF_8))
        assertEquals("m1", String(pcB.decrypt(b1), StandardCharsets.UTF_8))
        assertEquals(2L, _b2Skipped.seq)
        assertEquals(3L, b3.seq)
        try {
            pcB.decrypt(b3)
            fail("Expected SecurityException on out-of-order gap seq=3 when expected seq=2")
        } catch (_: SecurityException) {
            assertFalse("Channel must lock fail-closed on sequence gap", pcB.isValid())
        }
    }

    // 11. Request/response correlation, timeout, and disconnect cancellation
    @Test
    fun test11_requestResponseCorrelationTimeoutAndDisconnectCancel() = runBlocking {
        val router = AgentProtocolRouter()

        // Verify exact 7-field v2.0 AgentRequest serialization
        val reqJson = AgentProtocolRouter.encodeAgentRequestJson(
            requestId = "req_file_1",
            sessionId = sessionId,
            action = ProtocolConfig.InnerAction.FILE_LIST,
            payload = mapOf("project_name" to "default", "relative_dir" to "."),
            confirmationToken = null
        )
        val parsedReq = JsonWire.parseObject(reqJson)!!
        assertEquals("REMOTE296", parsedReq["protocol"])
        assertEquals("2.0", parsedReq["version"])
        assertEquals("req_file_1", parsedReq["request_id"])
        assertEquals(sessionId, parsedReq["session_id"])
        assertEquals("file.list", parsedReq["action"])
        assertTrue(parsedReq.containsKey("confirmation_token"))
        assertNull(parsedReq["confirmation_token"])

        // Correlate two concurrent requests completed out of order
        val d1 = router.registerPendingRequest("req_a", ProtocolConfig.InnerAction.PROJECT_LIST)
        val d2 = router.registerPendingRequest("req_b", ProtocolConfig.InnerAction.COMMAND_LIST_TYPES)

        val wait1 = async { router.awaitPendingRequest("req_a", ProtocolConfig.InnerAction.PROJECT_LIST, d1, timeoutMs = 2_000L) }
        val wait2 = async { router.awaitPendingRequest("req_b", ProtocolConfig.InnerAction.COMMAND_LIST_TYPES, d2, timeoutMs = 2_000L) }

        val respB = """{"protocol":"REMOTE296","version":"2.0","request_id":"req_b","ok":true,"action":"command.list_types","data":{"command_types":["git","pytest"]},"error":null,"timestamp":1700000010}"""
        val respA = """{"protocol":"REMOTE296","version":"2.0","request_id":"req_a","ok":true,"action":"project.list","data":{"projects":[{"name":"default"}]},"error":null,"timestamp":1700000011}"""

        val deliveredActions = mutableListOf<String>()
        router.routeDecryptedPlaintext(respB.toByteArray(StandardCharsets.UTF_8), expectedSessionId = sessionId, onResponse = { deliveredActions += it.action }, onEvent = {})
        router.routeDecryptedPlaintext(respA.toByteArray(StandardCharsets.UTF_8), expectedSessionId = sessionId, onResponse = { deliveredActions += it.action }, onEvent = {})

        val res1 = wait1.await().getOrThrow()
        val res2 = wait2.await().getOrThrow()
        assertEquals("req_a", res1.requestId)
        assertEquals("project.list", res1.action)
        assertEquals("req_b", res2.requestId)
        assertEquals("command.list_types", res2.action)
        assertEquals(listOf("command.list_types", "project.list"), deliveredActions)

        // Timeout handling
        val dTimeout = router.registerPendingRequest("req_timeout", ProtocolConfig.InnerAction.TASK_STATUS)
        val timeoutResult = router.awaitPendingRequest("req_timeout", ProtocolConfig.InnerAction.TASK_STATUS, dTimeout, timeoutMs = 50L)
        assertTrue(timeoutResult.isFailure)

        // Disconnect cancellation
        val dDisc = router.registerPendingRequest("req_disc", ProtocolConfig.InnerAction.FILE_READ)
        val waitDisc = async { router.awaitPendingRequest("req_disc", ProtocolConfig.InnerAction.FILE_READ, dDisc, timeoutMs = 5_000L) }
        router.cancelAllPending("peer disconnected")
        val discResult = waitDisc.await()
        assertTrue(discResult.isFailure)
        assertEquals(0, router.pendingCount())
    }

    // 12. EventMessage routing
    @Test
    fun test12_eventMessageRouting() = runBlocking {
        val router = AgentProtocolRouter()
        val capturedEvents = mutableListOf<AgentEventMessage>()

        val taskProgressJson = """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.progress","session_id":"$sessionId","data":{"task_id":"t1","stream":"stdout","chunk":"ok\n"},"timestamp":1700000020}"""
        val transferProgressJson = """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"file.transfer_progress","session_id":"$sessionId","data":{"transfer_id":"x1","transferred_bytes":4096,"status":"IN_PROGRESS"},"timestamp":1700000021}"""
        val wrongSessionEvent = """{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.completed","session_id":"sess_OTHER","data":{"task_id":"t1","status":"COMPLETED"},"timestamp":1700000022}"""

        val r1 = router.routeDecryptedPlaintext(taskProgressJson.toByteArray(StandardCharsets.UTF_8), expectedSessionId = sessionId, onResponse = {}, onEvent = { capturedEvents += it })
        val r2 = router.routeDecryptedPlaintext(transferProgressJson.toByteArray(StandardCharsets.UTF_8), expectedSessionId = sessionId, onResponse = {}, onEvent = { capturedEvents += it })
        val r3 = router.routeDecryptedPlaintext(wrongSessionEvent.toByteArray(StandardCharsets.UTF_8), expectedSessionId = sessionId, onResponse = {}, onEvent = { capturedEvents += it })

        assertTrue(r1 is DecryptedAgentMessage.Event)
        assertTrue(r2 is DecryptedAgentMessage.Event)
        assertTrue(r3 is DecryptedAgentMessage.Invalid)
        assertEquals(listOf("task.progress", "file.transfer_progress"), capturedEvents.map { it.eventType })
    }

    // 13. Screen frame chunk assembly + SHA-256 + format validation
    @Test
    fun test13_screenFrameChunkAssemblyAndIntegrity() {
        val assembler = ScreenFrameAssembler()
        val fullPayload = ByteArray(1500) { ((it * 31) and 0xFF).toByte() }
        val c0 = fullPayload.copyOfRange(0, 500)
        val c1 = fullPayload.copyOfRange(500, 1000)
        val c2 = fullPayload.copyOfRange(1000, 1500)
        val frameSha = AuthCryptoEngine.sha256(fullPayload).toLowerHex()

        // Deliver ordered chunks 0 -> 1 -> 2 with per-chunk and full-frame SHA-256 verification
        val res0 = assembler.ingestChunk(
            frameId = "frame_01", chunkIndex = 0, totalChunks = 3, totalBytes = 1500,
            chunkBase64 = Base64.toBase64String(c0), widthPx = 1920, heightPx = 1080,
            monitorId = "0", isDelta = false, order = 1L,
            chunkSha256 = AuthCryptoEngine.sha256(c0).toLowerHex(), frameSha256 = frameSha, format = "JPEG"
        )
        assertTrue(res0 is FrameAssemblyResult.PendingMoreChunks)

        val res1 = assembler.ingestChunk(
            frameId = "frame_01", chunkIndex = 1, totalChunks = 3, totalBytes = 1500,
            chunkBase64 = Base64.toBase64String(c1), widthPx = 1920, heightPx = 1080,
            monitorId = "0", isDelta = false, order = 1L,
            chunkSha256 = AuthCryptoEngine.sha256(c1).toLowerHex(), frameSha256 = frameSha, format = "JPEG"
        )
        assertTrue(res1 is FrameAssemblyResult.PendingMoreChunks)

        val res2 = assembler.ingestChunk(
            frameId = "frame_01", chunkIndex = 2, totalChunks = 3, totalBytes = 1500,
            chunkBase64 = Base64.toBase64String(c2), widthPx = 1920, heightPx = 1080,
            monitorId = "0", isDelta = false, order = 1L,
            chunkSha256 = AuthCryptoEngine.sha256(c2).toLowerHex(), frameSha256 = frameSha, format = "JPEG"
        )
        assertTrue(res2 is FrameAssemblyResult.Completed)
        val assembled = (res2 as FrameAssemblyResult.Completed).frame
        assertArrayEquals(fullPayload, assembled.imageBytes)
        assertEquals(1920, assembled.widthPx)
        assertEquals(1080, assembled.heightPx)

        // Out-of-order chunk (chunk 1 before chunk 0) buffers cleanly and completes when chunk 0 arrives
        val oooRes = assembler.ingestChunk(
            frameId = "frame_ooo", chunkIndex = 1, totalChunks = 2, totalBytes = c0.size + c1.size,
            chunkBase64 = Base64.toBase64String(c1), widthPx = 1280, heightPx = 720,
            monitorId = "0", isDelta = false, order = 2L,
            chunkSha256 = AuthCryptoEngine.sha256(c1).toLowerHex(), frameSha256 = null, format = "JPEG"
        )
        assertTrue(oooRes is FrameAssemblyResult.PendingMoreChunks)
        val oooDone = assembler.ingestChunk(
            frameId = "frame_ooo", chunkIndex = 0, totalChunks = 2, totalBytes = c0.size + c1.size,
            chunkBase64 = Base64.toBase64String(c0), widthPx = 1280, heightPx = 720,
            monitorId = "0", isDelta = false, order = 2L,
            chunkSha256 = AuthCryptoEngine.sha256(c0).toLowerHex(), frameSha256 = null, format = "JPEG"
        )
        assertTrue(oooDone is FrameAssemblyResult.Completed)

        // Tampered chunk_sha256 rejected
        val badChunkRes = assembler.ingestChunk(
            frameId = "frame_02", chunkIndex = 0, totalChunks = 1, totalBytes = c0.size,
            chunkBase64 = Base64.toBase64String(c0), widthPx = 1280, heightPx = 720,
            monitorId = "0", isDelta = false, order = 2L,
            chunkSha256 = "00".repeat(32), frameSha256 = null, format = "JPEG"
        )
        assertTrue(badChunkRes is FrameAssemblyResult.Rejected)

        // Unsupported image format rejected
        val badFormatRes = assembler.ingestSingleFrame(
            frameId = "frame_03", imageBase64 = Base64.toBase64String(c0),
            widthPx = 1280, heightPx = 720, monitorId = "0", isDelta = false, order = 3L, format = "BMP"
        )
        assertTrue(badFormatRes is FrameAssemblyResult.Rejected)
    }

    // 14. Per-PC rotation persistence across restart
    @Test
    fun test14_perPcRotationPersistenceAcrossRestart() = runBlocking {
        val dsFile = File(tempFolder.newFolder("ds_restart"), "settings.preferences_pb")

        // Process 1: advance pc_A twice (2 -> 11 -> 17) and pc_B once (2 -> 11)
        val scope1 = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val prefs1 = AppPreferencesRepository(createTestDataStore(dsFile, scope1))
            val pfm1 = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt") }
            val coord1 = Phase1AuthStateCoordinator(prefs1, pfm1, RotatingAuthEngine(pfm1), scope1)
            coord1.startHydration()
            assertTrue(coord1.awaitHydratedSettings().isSuccess)

            val bA1 = coord1.buildRotatingProofForPc("pc_A", apkId, "pair_1", "n1").getOrThrow()
            val (nextA1, advA1) = coord1.commitConfirmedRotationForPc("pc_A", "pair:pc_A:pair_1", bA1.stateUsed)
            assertTrue(advA1)
            assertEquals(11, nextA1.position)

            // Duplicate confirmation ID does not double-advance
            val (dupA1, advDup) = coord1.commitConfirmedRotationForPc("pc_A", "pair:pc_A:pair_1", bA1.stateUsed)
            assertFalse(advDup)
            assertEquals(11, dupA1.position)

            val bA2 = coord1.buildRotatingProofForPc("pc_A", apkId, "hs_1", "n2").getOrThrow()
            val (nextA2, advA2) = coord1.commitConfirmedRotationForPc("pc_A", "hs:pc_A:hs_1", bA2.stateUsed)
            assertTrue(advA2)
            assertEquals(17, nextA2.position)

            val bB1 = coord1.buildRotatingProofForPc("pc_B", apkId, "pair_b1", "nb1").getOrThrow()
            val (nextB1, advB1) = coord1.commitConfirmedRotationForPc("pc_B", "pair:pc_B:pair_b1", bB1.stateUsed)
            assertTrue(advB1)
            assertEquals(11, nextB1.position)
        } finally {
            scope1.coroutineContext[Job]?.cancelAndJoin()
        }

        // Process 2 (simulated restart): reload from same DataStore file
        val scope2 = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val prefs2 = AppPreferencesRepository(createTestDataStore(dsFile, scope2))
            val pfm2 = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt") }
            val coord2 = Phase1AuthStateCoordinator(prefs2, pfm2, RotatingAuthEngine(pfm2), scope2)
            coord2.startHydration()
            assertTrue(coord2.awaitHydratedSettings().isSuccess)

            assertEquals(17, coord2.resolveRotationStateForPc("pc_A").getOrThrow().position)
            assertEquals(11, coord2.resolveRotationStateForPc("pc_B").getOrThrow().position)
        } finally {
            scope2.coroutineContext[Job]?.cancelAndJoin()
        }
    }

    // 15. Trusted PC reconnection with DataStore pinned key & fresh ephemeral X25519 keys
    @Test
    fun test15_trustedPcReconnectionWithFreshEphemeralKeys() = runBlocking {
        val dsFile = File(tempFolder.newFolder("ds_reconnect"), "settings.preferences_pb")
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val prefs = AppPreferencesRepository(createTestDataStore(dsFile, scope))
            val pfm = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt") }
            val coord = Phase1AuthStateCoordinator(prefs, pfm, RotatingAuthEngine(pfm), scope)
            coord.startHydration()
            assertTrue(coord.awaitHydratedSettings().isSuccess)

            // Unpaired PC has NO trusted pin (no TOFU)
            assertNull(coord.resolveTrustedPinnedPcKey(pcId, coord.latestSettings))

            // Pin trusted PC key after pairing
            prefs.pinPcPublicKey(pcId, expectedPcPubB64)
            val hydratedAfterPin = prefs.settingsFlow
            var updatedSettings = coord.latestSettings
            for (attempt in 0 until 20) {
                updatedSettings = coord.latestSettings
                if (updatedSettings.pinnedPcPublicKeys[pcId] == expectedPcPubB64) break
                kotlinx.coroutines.delay(25L)
            }
            assertEquals(expectedPcPubB64, coord.resolveTrustedPinnedPcKey(pcId, updatedSettings))
            assertTrue(coord.shouldRegisterWithRelay(updatedSettings))
            assertNotNull(hydratedAfterPin)

            // Session 1 and Session 2 use fresh ephemeral X25519 keys -> distinct session keys
            val s1Cli = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val s1Pc = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val s1Keys = AuthCryptoEngine.deriveV2DirectionalKeys(
                s1Cli.computeSharedSecret(s1Pc.publicKeyBytes), "sess_1", pcId, apkId,
                s1Pc.publicKeyBase64, s1Cli.publicKeyBase64, "sn1", "cn1", 1
            )

            val s2Cli = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val s2Pc = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val s2Keys = AuthCryptoEngine.deriveV2DirectionalKeys(
                s2Cli.computeSharedSecret(s2Pc.publicKeyBytes), "sess_2", pcId, apkId,
                s2Pc.publicKeyBase64, s2Cli.publicKeyBase64, "sn2", "cn2", 1
            )

            assertNotEquals(s1Keys.c2pKey.toLowerHex(), s2Keys.c2pKey.toLowerHex())
            assertNotEquals(s1Keys.p2cKey.toLowerHex(), s2Keys.p2cKey.toLowerHex())
            s1Cli.clearPrivateKey(); s1Pc.clearPrivateKey(); s1Keys.zeroSensitiveMaterial()
            s2Cli.clearPrivateKey(); s2Pc.clearPrivateKey(); s2Keys.zeroSensitiveMaterial()
        } finally {
            scope.cancel()
        }
    }

    // 16. Session key destruction on disconnect
    @Test
    fun test16_sessionKeyDestructionOnDisconnect() = runBlocking {
        val (clientCh, pcCh) = deriveVectorChannels()
        val router = AgentProtocolRouter()
        val dInflight = router.registerPendingRequest("req_inflight", ProtocolConfig.InnerAction.FILE_LIST)
        val pendingDeferred = async { router.awaitPendingRequest("req_inflight", ProtocolConfig.InnerAction.FILE_LIST, dInflight, timeoutMs = 5_000L) }

        val validEnv = pcCh.encrypt("ok".toByteArray(StandardCharsets.UTF_8))
        assertTrue(clientCh.isValid())

        // Disconnect teardown destroys session keys and cancels in-flight requests
        clientCh.destroy()
        router.cancelAllPending("client_disconnect")

        assertFalse(clientCh.isValid())
        try {
            clientCh.encrypt("after-destroy".toByteArray(StandardCharsets.UTF_8))
            fail("Expected SecurityException when encrypting after destroy()")
        } catch (_: SecurityException) {
            // Expected
        }
        try {
            clientCh.decrypt(validEnv)
            fail("Expected SecurityException when decrypting after destroy()")
        } catch (_: SecurityException) {
            // Expected
        }
        assertTrue(pendingDeferred.await().isFailure)
    }

    // 17. Failure handling when DataStore hydration is incomplete
    @Test
    fun test17_failureHandlingWhenDataStoreHydrationIsIncomplete() = runBlocking {
        // Case A: DataStore never emits (timeout fail-closed)
        val hangingStore = object : DataStore<Preferences> {
            private val never = CompletableDeferred<Preferences>()
            override val data: Flow<Preferences> = flow { emit(never.await()) }
            override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences {
                throw UnsupportedOperationException()
            }
        }
        val scopeA = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val prefsA = AppPreferencesRepository(hangingStore)
            val pfmA = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt") }
            val coordA = Phase1AuthStateCoordinator(prefsA, pfmA, RotatingAuthEngine(pfmA), scopeA, hydrationTimeoutMs = 100L)
            coordA.startHydration()
            val res = coordA.awaitHydratedSettings()
            assertTrue("Must fail closed when DataStore hydration times out", res.isFailure)
        } finally {
            scopeA.cancel()
        }

        // Case B: DataStore throws IOException (fail-closed)
        val failingStore = object : DataStore<Preferences> {
            override val data: Flow<Preferences> = flow { throw IOException("Corrupt DataStore") }
            override suspend fun updateData(transform: suspend (t: Preferences) -> Preferences): Preferences {
                throw IOException("Corrupt DataStore")
            }
        }
        val scopeB = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val prefsB = AppPreferencesRepository(failingStore)
            val pfmB = PasswordFileManager().apply { loadFromBytes(buildPassFileBytes(54), "pass.txt") }
            val coordB = Phase1AuthStateCoordinator(prefsB, pfmB, RotatingAuthEngine(pfmB), scopeB, hydrationTimeoutMs = 500L)
            coordB.startHydration()
            val res = coordB.awaitHydratedSettings()
            assertTrue("Must fail closed when DataStore throws IOException", res.isFailure)
        } finally {
            scopeB.cancel()
        }
    }

    // 18. Phase C scroll fractional accumulator, +/-50 notch clamping, and consistent dual-axis natural scroll
    @Test
    fun test18_phaseCScrollAccumulatorClampingAndNaturalScroll() {
        val dispatched = mutableListOf<Pair<String, Map<String, Any?>>>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            val controller = RemoteInputController(scope) { action, params ->
                dispatched += action to params
                true
            }

            // Small gestures (< 24px each) accumulate across events instead of truncating to 0
            assertFalse(controller.sendTouchpadScroll(dxPx = 10f, dyPx = 10f, naturalScroll = true))
            assertFalse(controller.sendTouchpadScroll(dxPx = 10f, dyPx = 10f, naturalScroll = true))
            assertTrue(controller.sendTouchpadScroll(dxPx = 10f, dyPx = 10f, naturalScroll = true)) // total 30px -> 1 notch each
            assertEquals(1, dispatched.size)
            assertEquals(ProtocolConfig.InnerAction.MOUSE_SCROLL, dispatched[0].first)
            assertEquals(1, dispatched[0].second["delta_x"])
            assertEquals(1, dispatched[0].second["delta_y"])

            // Consistent dual-axis inversion when naturalScroll = false
            dispatched.clear()
            controller.resetScrollAccumulator()
            assertTrue(controller.sendTouchpadScroll(dxPx = 48f, dyPx = 24f, naturalScroll = false))
            assertEquals(-2, dispatched[0].second["delta_x"])
            assertEquals(-1, dispatched[0].second["delta_y"])

            // Clamp huge gesture to +/- 50 notches (never raw 120 Windows wheel units)
            dispatched.clear()
            controller.resetScrollAccumulator()
            assertTrue(controller.sendTouchpadScroll(dxPx = -5000f, dyPx = 5000f, naturalScroll = true))
            assertEquals(-50, dispatched[0].second["delta_x"])
            assertEquals(50, dispatched[0].second["delta_y"])

            // Button scroll sends explicit notches (e.g., +3 / -3), never 120
            dispatched.clear()
            assertTrue(controller.sendScrollNotches(ProtocolConfig.DEFAULT_BUTTON_SCROLL_NOTCHES, 0, naturalScroll = true))
            assertEquals(3, dispatched[0].second["delta_y"])
            assertEquals(0, dispatched[0].second["delta_x"])
        } finally {
            scope.cancel()
        }
    }
}
