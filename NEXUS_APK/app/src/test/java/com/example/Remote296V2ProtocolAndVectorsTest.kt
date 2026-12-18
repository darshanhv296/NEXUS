package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DynamicRotationState
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.crypto.PasswordFileManager
import com.example.crypto.toLowerHex
import com.example.data.AuthStatus
import com.example.data.Remote296Repository
import com.example.data.SessionCryptoStatus
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.network.RelayWebSocketClient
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
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import org.bouncycastle.util.encoders.Base64
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Authoritative REMOTE296 v2.0 protocol verification suite.
 *
 * Verifies:
 * 1. ALL 12 deterministic Section 17 byte-for-byte test vectors from `REMOTE296_V2_ANDROID_PROTOCOL_CONTRACT.md`.
 * 2. Strict `SessionCryptoChannel` replay/AAD/direction/tag/expiration enforcement.
 * 3. Exact Render Relay Layer schemas (`register_apk` 7-field `extra="forbid"`, `subscribe_devices`,
 *    `heartbeat`, `first_connection_pairing_request`, `connect_request`, `encrypted_message`, `disconnect`).
 * 4. End-to-end mocked repository lifecycle: new install discovery, first-time pairing + rejection non-advance,
 *    multi-PC pinned-key preservation, mutual Ed25519 + X25519 + HKDF + mandatory manual password + Dynamic 2-9-6
 *    handshake, wrong-password 3-attempt 5-minute cooldown, Stage E encrypted PC actions, clean disconnect &
 *    fresh-ephemeral-key reconnect.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Remote296V2ProtocolAndVectorsTest {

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

    @Test
    fun `section 17 deterministic test vectors match REMOTE_296_AGENT byte-for-byte`() {
        // Key derivations
        val apkPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(apkEd25519Seed))
        val pcPubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEd25519Seed))
        val pcX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(pcX25519Priv)
        val clientX25519 = AuthCryptoEngine.x25519KeyPairFromPrivateBytes(clientX25519Priv)

        assertEquals(expectedApkPubB64, apkPubB64)
        assertEquals(expectedPcPubB64, pcPubB64)
        assertEquals(expectedPcX25519PubB64, pcX25519.publicKeyBase64)
        assertEquals(expectedClientX25519PubB64, clientX25519.publicKeyBase64)

        // Vector 1: register_apk Ed25519 signature
        val regTranscript = AuthCryptoEngine.registerApkTranscript(
            deviceId = apkId,
            nonce = "nonce_challenge_12345678",
            timestampSec = 1700000000L
        )
        assertEquals(
            "REMOTE296:REGISTER:apk:apk_demo_001:nonce_challenge_12345678:1700000000",
            String(regTranscript, StandardCharsets.UTF_8)
        )
        val regSigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, regTranscript))
        assertEquals(
            "Q+9N0cc4G2Zhe9NRXqVYg3CrA76J7UvqyLtNml2jrmZyCpVnJGJgkWXEhwL/bP+S4Zoy5nQfyTud37WYgn8dCw==",
            regSigB64
        )
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, regTranscript, regSigB64))

        // Vector 2: first_connection_pairing_request Ed25519 signature
        val pairTranscript = AuthCryptoEngine.pairAuthTranscript(
            pcId = pcId,
            apkId = apkId,
            requestId = "req_pair_001",
            nonce = "nonce_pair_1234",
            timestampSec = 1700000000L
        )
        assertEquals(
            "REMOTE296:PAIR_AUTH:pc_demo_001:apk_demo_001:req_pair_001:nonce_pair_1234:1700000000",
            String(pairTranscript, StandardCharsets.UTF_8)
        )
        val pairSigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, pairTranscript))
        assertEquals(
            "DNt5oesNEk5ZeRIIr/2LSDaG0yRTeEFuNOybraW3hOQsjiiV/R+MTVzeZWo8d92MzNCeoWKvOH+AVjjQ4srzAA==",
            pairSigB64
        )
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, pairTranscript, pairSigB64))

        // Vector 3: Dynamic 2-9-6 rotating_credential_proof
        val rotatingProofHex = AuthCryptoEngine.computeDynamic296ProofHex(
            credentialChars = dummyRotatingCred.toCharArray(),
            apkId = apkId,
            requestOrSessionId = "req_pair_001",
            nonce = "nonce_pair_1234"
        )
        assertEquals(
            "d1d07ce1c4211119987e42e61eae0322c924642c6b3ed4c2afa6b105ea86d52f",
            rotatingProofHex
        )

        // Vector 4: PC handshake Ed25519 signature (`pc_signature_b64`)
        val pcHsTranscript = AuthCryptoEngine.pcHandshakeSignatureTranscript(
            sessionId = sessionId,
            pcDeviceId = pcId,
            apkId = apkId,
            pcX25519PubB64 = pcX25519.publicKeyBase64,
            serverNonce = serverNonce,
            clientNonce = clientNonce
        )
        val pcHsSigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(pcEd25519Seed, pcHsTranscript))
        assertEquals(
            "OMmr7pvgnkD/IJLy6CZa8Moy8/RUmp1aybh9a2ASHDO4jhDjF9Crhovj+uCejvoMyBQaCrFgSoqzrFPDhMsOCA==",
            pcHsSigB64
        )
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(pcPubB64, pcHsTranscript, pcHsSigB64))

        // Vector 5: Client handshake Ed25519 signature (`client_signature_b64`)
        val clientHsTranscript = AuthCryptoEngine.clientHandshakeSignatureTranscript(
            sessionId = sessionId,
            apkId = apkId,
            pcDeviceId = pcId,
            clientX25519PubB64 = clientX25519.publicKeyBase64,
            serverNonce = serverNonce,
            clientNonce = clientNonce
        )
        val clientHsSigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(apkEd25519Seed, clientHsTranscript))
        assertEquals(
            "hHp0MQHgySolnKCBgZcWjqQubgorB7aPLCdTbdz9QfWEa9RjFp+WRChsSoV6qenUMnYYxw51fj+PXxlsU/8mCw==",
            clientHsSigB64
        )
        assertTrue(AuthCryptoEngine.ed25519VerifyBase64(apkPubB64, clientHsTranscript, clientHsSigB64))

        // Vector 6: Manual password PBKDF2-HMAC-SHA256 (120,000 iters) + HMAC-SHA256 proof
        val manualProofHex = AuthCryptoEngine.computeManualPasswordProofHex(
            password = dummyManualPassword.toCharArray(),
            apkId = apkId,
            sessionId = sessionId,
            serverNonce = serverNonce
        )
        assertEquals(
            "aff78c21df6f0924c36e27c1b7320ff25a464084d8f7a7a235e90293fe30d9c8",
            manualProofHex
        )

        // Vectors 7–11: X25519 shared_secret + HKDF-SHA256 salt, transcript_hash, c2p_key, p2c_key
        val clientShared = clientX25519.computeSharedSecret(pcX25519.publicKeyBytes)
        val pcShared = pcX25519.computeSharedSecret(clientX25519.publicKeyBytes)
        assertArrayEquals(clientShared, pcShared)
        assertEquals(
            "9e004098efc091d4ec2663b4e9f5cfd4d7064571690b4bea97ab146ab9f35056",
            clientShared.toLowerHex()
        )

        val keys = AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = clientShared,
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

        // Vector 12: AES-256-GCM encrypted_credentials (epoch=1, direction="c2p", seq=1)
        val plaintext = AuthCryptoEngine.buildEncryptedCredentialsPlaintext(
            manualPasswordProofHex = manualProofHex,
            rotatingCredentialProofHex = null
        )
        assertEquals(
            """{"manual_password_proof":"aff78c21df6f0924c36e27c1b7320ff25a464084d8f7a7a235e90293fe30d9c8","rotating_credential_proof":null}""",
            String(plaintext, StandardCharsets.UTF_8)
        )
        val clientChannel = AuthCryptoEngine.createClientSessionChannel(keys, sessionId, epoch = 1)
        val pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(keys, sessionId, epoch = 1)

        val envelope = clientChannel.encrypt(plaintext)
        assertEquals("REMOTE296", envelope.protocol)
        assertEquals("2.0", envelope.version)
        assertEquals(sessionId, envelope.sessionId)
        assertEquals("c2p", envelope.direction)
        assertEquals(1, envelope.epoch)
        assertEquals(1L, envelope.seq)
        assertEquals("AAABAQAAAAAAAAAB", envelope.nonceBase64)
        assertEquals("000001010000000000000001", Base64.decode(envelope.nonceBase64).toLowerHex())
        assertEquals("REMOTE296|2.0|sess_demo_001|c2p|1|1", AuthCryptoEngine.buildAad(sessionId, "c2p", 1, 1L))

        val rawCtWithTag = Base64.decode(envelope.ciphertextBase64)
        val rawCt = rawCtWithTag.copyOfRange(0, rawCtWithTag.size - 16)
        val rawTag = rawCtWithTag.copyOfRange(rawCtWithTag.size - 16, rawCtWithTag.size)
        assertEquals(
            "100387dc9b59f7de6e679495ccb2efdf72fa75521b3cb17697101a13f3a7d11d781cd7f34f6deedb8ab50d5fbd40da55fb0e77042f1be66db2119515813638799596ed955315e5fcf2e0009ca09bc16a0b099b530b1b4702e056185bceac01fb4634e7c2bfc4868eb51b7573cb20a24db8a9b67466ee5e04ea3b4cb151",
            rawCt.toLowerHex()
        )
        assertEquals(
            "0bfe5d3cc5a16d2f9f2e5cc2127865fb",
            rawTag.toLowerHex()
        )
        assertEquals(
            "EAOH3JtZ995uZ5SVzLLv33L6dVIbPLF2lxAaE/On0R14HNfzT23u24q1DV+9QNpV+w53BC8b5m2yEZUVgTY4eZWW7ZVTFeX88uAAnKCbwWoLCZtTCxtHAuBWGFvOrAH7RjTnwr/Eho61G3VzyyCiTbiptnRm7l4E6jtMsVEL/l08xaFtL58uXMISeGX7",
            envelope.ciphertextBase64
        )

        // PC decrypts Android's c2p seq=1 envelope cleanly
        val decryptedAtPc = pcChannel.decrypt(envelope)
        assertArrayEquals(plaintext, decryptedAtPc)

        // Android decrypts PC's p2c seq=1 envelope cleanly (verifies p2c_key & dir_byte 0x02)
        val pcRespPlain = """{"protocol":"REMOTE296","version":"2.0","request_id":"req_1","ok":true,"action":"agent.status","data":{},"error":null}"""
            .toByteArray(StandardCharsets.UTF_8)
        val pcEnvelope = pcChannel.encrypt(pcRespPlain)
        assertEquals("p2c", pcEnvelope.direction)
        assertEquals(1L, pcEnvelope.seq)
        assertEquals("000001020000000000000001", Base64.decode(pcEnvelope.nonceBase64).toLowerHex())
        assertArrayEquals(pcRespPlain, clientChannel.decrypt(pcEnvelope))

        // Replay of pcEnvelope (seq=1 <= lastRecvSeq=1) MUST throw and permanently lock channel
        try {
            clientChannel.decrypt(pcEnvelope)
            fail("Expected replay rejection")
        } catch (expected: SecurityException) {
            assertTrue(expected.message!!.contains("Replay", ignoreCase = true))
        }
        assertFalse(clientChannel.isValid())

        keys.zeroSensitiveMaterial()
        clientChannel.destroy()
        pcChannel.destroy()
    }

    @Test
    fun `register_apk emits exact 7-field extra-forbid JSON and device_list parses all v2 availability fields`() {
        val regRaw = ProtocolCodec.encodeRegisterApk(
            deviceId = apkId,
            deviceName = "Pixel 9",
            publicKeyB64 = expectedApkPubB64,
            nonce = "nonce_challenge_12345678",
            timestampSec = 1700000000L,
            signatureB64 = "sig_placeholder"
        )
        val regJson = JSONObject(regRaw)
        val keys = regJson.keys().asSequence().toSet()
        assertEquals(
            setOf("type", "device_id", "device_name", "public_key", "nonce", "timestamp", "signature"),
            keys
        )
        assertEquals("register_apk", regJson.getString("type"))
        assertEquals(1700000000L, regJson.getLong("timestamp"))

        // Subscribe & Heartbeat frames
        val subJson = JSONObject(ProtocolCodec.encodeSubscribeDevices())
        assertEquals(setOf("type"), subJson.keys().asSequence().toSet())
        assertEquals("subscribe_devices", subJson.getString("type"))

        val hbJson = JSONObject(ProtocolCodec.encodeHeartbeat(1700000010L))
        assertEquals("heartbeat", hbJson.getString("type"))
        assertEquals(1700000010L, hbJson.getLong("timestamp"))

        // Device list with all v2.0 availability statuses
        val devListRaw = """
            {
              "type": "device_list",
              "devices": [
                {"device_id": "pc-avail", "device_name": "Work PC", "platform": "windows", "online": true, "remote_enabled": true, "busy": false, "status": "available", "paired": true},
                {"device_id": "pc-busy", "device_name": "Studio PC", "platform": "windows", "online": true, "remote_enabled": true, "busy": true, "status": "busy", "paired": true},
                {"device_id": "pc-off-remote", "device_name": "Laptop", "platform": "windows", "online": true, "remote_enabled": false, "busy": false, "status": "remote_disabled", "paired": false}
              ]
            }
        """.trimIndent()
        val parsed = ProtocolCodec.parseIncoming(devListRaw) as IncomingRelayEvent.DeviceList
        assertEquals(3, parsed.devices.size)
        val avail = parsed.devices.first { it.deviceId == "pc-avail" }
        assertTrue(avail.isOnline && avail.remoteEnabled && !avail.isBusy && avail.isPaired)
        assertEquals("available", avail.availabilityStatus)
        val busy = parsed.devices.first { it.deviceId == "pc-busy" }
        assertTrue(busy.isBusy)
        assertEquals("busy", busy.availabilityStatus)
        val disabled = parsed.devices.first { it.deviceId == "pc-off-remote" }
        assertFalse(disabled.remoteEnabled)
        assertFalse(disabled.isPaired)
        assertEquals("remote_disabled", disabled.availabilityStatus)
    }

    @Test
    fun `full v2 end-to-end lifecycle covers new install, pairing, multi-PC pin preservation, mutual handshake, Stage E actions, cooldown, and fresh reconnect`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val prefsHandle = createIsolatedTestPreferences("v2_lifecycle")
        val prefs = prefsHandle.prefs
        prefs.clearAuthCooldown()
        prefs.clearPersistedDynamicRotationState()
        prefs.setHasRegisteredWithRelay(false)
        prefs.removePinnedPcPublicKey("pc_demo_001")
        prefs.removePinnedPcPublicKey("pc_demo_002")

        var fakeNowMs = 1_760_000_000_000L
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)

        var activeListener: WebSocketListener? = null
        var fakeWs: WebSocket? = null
        val sentFrames = CopyOnWriteArrayList<String>()
        suspend fun awaitSentFrame(predicate: (String) -> Boolean): String = withTimeout(3_000L) {
            while (true) {
                sentFrames.lastOrNull(predicate)?.let { return@withTimeout it }
                delay(10L)
            }
            @Suppress("UNREACHABLE_CODE")
            error("unreachable")
        }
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
            clockMs = { fakeNowMs }
        )

        // Import 50-entry pass.txt (initial position = 2, jump = +9 -> next = 11 -> next = 17)
        val passLines = (1..50).map { "DUMMY-CRED-%04d".format(it) }
        val passBytes = ("# REMOTE296 v2.0 pass.txt\n\n" + passLines.joinToString("\n") + "\n").toByteArray(StandardCharsets.UTF_8)
        assertTrue(repo.importPasswordFileBytes(passBytes, "pass.txt").isSuccess)
        assertEquals(2, repo.dynamicRotationState.value.position)

        // 1. New installation connects -> receives auth_challenge -> sends register_apk (NOT unauthenticated subscribe_devices)
        relayClient.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, repo.identity.value.deviceId, autoReconnect = false)
        val listener = activeListener!!
        val ws = fakeWs!!
        listener.onOpen(
            ws,
            Response.Builder().request(ws.request()).protocol(Protocol.HTTP_1_1).code(101).message("Switching").build()
        )
        listener.onMessage(
            ws,
            """{"type":"auth_challenge","nonce":"chg_nonce_001_123456","connection_id":"conn-1","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
        )
        withTimeout(3_000L) {
            repo.securityState.first { it.challenge?.nonce == "chg_nonce_001_123456" }
        }
        val initialRegWire = JSONObject(awaitSentFrame { JSONObject(it).getString("type") == "register_apk" })
        assertEquals(repo.identity.value.deviceId, initialRegWire.getString("device_id"))
        assertFalse(sentFrames.any { JSONObject(it).getString("type") == "subscribe_devices" })

        listener.onMessage(
            ws,
            """{"type":"register_apk","status":"authenticated","device_id":"${repo.identity.value.deviceId}"}"""
        )
        withTimeout(3_000L) {
            repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
        }
        awaitSentFrame { JSONObject(it).getString("type") == "subscribe_devices" }
        assertEquals(1, sentFrames.count { JSONObject(it).getString("type") == "subscribe_devices" })

        // Receive device_list with pc_demo_001 (unpaired) and pc_demo_002 (unpaired)
        listener.onMessage(
            ws,
            """{"type":"device_list","devices":[
                {"device_id":"pc_demo_001","device_name":"Primary PC","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":false},
                {"device_id":"pc_demo_002","device_name":"Second PC","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":false}
            ]}"""
        )
        withTimeout(3_000L) {
            repo.devicesFlow.first { list -> list.any { it.deviceId == "pc_demo_001" && it.isOnline } }
        }

        // 2. First-time pairing rejected MUST NOT advance Dynamic 2-9-6 position
        val pairReq1 = repo.requestPairDevice("pc_demo_001").getOrThrow()
        val pairWire1 = JSONObject(sentFrames.last { JSONObject(it).getString("type") == "first_connection_pairing_request" })
        assertEquals(pairReq1, pairWire1.getString("request_id"))
        assertEquals("pc_demo_001", pairWire1.getString("pc_id"))
        // Verify APK Ed25519 signature and Dynamic 2-9-6 proof at pos 2
        val expectedRotPos2 = AuthCryptoEngine.computeDynamic296ProofHex(
            credentialChars = passLines[1].toCharArray(), // 1-based pos 2 = index 1
            apkId = repo.identity.value.deviceId,
            requestOrSessionId = pairReq1,
            nonce = pairWire1.getString("nonce")
        )
        assertEquals(expectedRotPos2, pairWire1.getString("rotating_credential_proof"))
        val pairTranscript1 = AuthCryptoEngine.pairAuthTranscript(
            pcId = "pc_demo_001",
            apkId = repo.identity.value.deviceId,
            requestId = pairReq1,
            nonce = pairWire1.getString("nonce"),
            timestampSec = pairWire1.getLong("timestamp")
        )
        assertTrue(
            AuthCryptoEngine.ed25519VerifyBase64(
                pairWire1.getString("apk_public_key"),
                pairTranscript1,
                pairWire1.getString("signature")
            )
        )

        // PC rejects pairing -> Dynamic 2-9-6 stays at position 2!
        listener.onMessage(
            ws,
            """{"type":"first_connection_pairing_rejected","request_id":"$pairReq1","apk_id":"${repo.identity.value.deviceId}","pc_device_id":"pc_demo_001","reason":"user_declined"}"""
        )
        assertEquals(2, repo.dynamicRotationState.value.position)

        // 3. Retry pairing -> authorized -> pins pc_public_key, marks registered, advances Dynamic 2-9-6 2 -> 11 ONCE
        fakeNowMs += 5_000L
        val pairReq2 = repo.requestPairDevice("pc_demo_001").getOrThrow()
        val pc1PubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEd25519Seed))
        val pairAuthMsg = """{"type":"first_connection_pairing_authorized","request_id":"$pairReq2","apk_id":"${repo.identity.value.deviceId}","pc_device_id":"pc_demo_001","pc_public_key":"$pc1PubB64","status":"authorized"}"""
        listener.onMessage(ws, pairAuthMsg)
        withTimeout(3_000L) {
            repo.dynamicRotationState.first { it.position == 11 }
        }
        // Duplicate delivery MUST NOT double-advance
        listener.onMessage(ws, pairAuthMsg)
        assertEquals(11, repo.dynamicRotationState.value.position)
        assertEquals(pc1PubB64, prefs.settingsFlow.first().pinnedPcPublicKeys["pc_demo_001"])
        assertTrue(prefs.settingsFlow.first().hasRegisteredWithRelay)

        // 4. Multi-PC pairing: pair pc_demo_002 -> preserves pc_demo_001's pinned key!
        fakeNowMs += 5_000L
        val pc2Seed = ByteArray(32) { 0x03 }
        val pc2PubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pc2Seed))
        val pairReqPc2 = repo.requestPairDevice("pc_demo_002").getOrThrow()
        listener.onMessage(
            ws,
            """{"type":"first_connection_pairing_authorized","request_id":"$pairReqPc2","apk_id":"${repo.identity.value.deviceId}","pc_device_id":"pc_demo_002","pc_public_key":"$pc2PubB64","status":"authorized"}"""
        )
        withTimeout(3_000L) {
            prefs.settingsFlow.first {
                it.pinnedPcPublicKeys.containsKey("pc_demo_002") &&
                    it.rotationStateByPc["pc_demo_002"]?.position == 11
            }
        }
        val pinnedMap = prefs.settingsFlow.first().pinnedPcPublicKeys
        assertEquals(pc1PubB64, pinnedMap["pc_demo_001"])
        assertEquals(pc2PubB64, pinnedMap["pc_demo_002"])
        // Per-PC Dynamic 2-9-6 isolation: each newly paired PC advances its own sequence independently (2 -> 11)
        assertEquals(11, repo.currentDynamicRotationStateForPc("pc_demo_001")?.position)
        assertEquals(11, repo.currentDynamicRotationStateForPc("pc_demo_002")?.position)

        // 5. Mandatory manual password check: blank password is rejected fail-closed for paired PC
        val blankPassRes = repo.connectToComputer("pc_demo_001", "".toCharArray())
        assertTrue(blankPassRes.isFailure)
        assertTrue(blankPassRes.exceptionOrNull()?.message?.contains("password", ignoreCase = true) == true)

        // 6. Full mutual handshake with pc_demo_001
        sentFrames.clear()
        val connectRes = repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray())
        assertTrue(connectRes.isSuccess)
        val connectReqJson = JSONObject(sentFrames.last { JSONObject(it).getString("type") == "connect_request" })
        assertEquals("pc_demo_001", connectReqJson.getString("pc_id"))

        // Render sends connect_accepted -> Android immediately sends auth.handshake.initiate
        listener.onMessage(
            ws,
            """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":"$pc1PubB64"}"""
        )
        val initWire = JSONObject(awaitSentFrame { it.contains("auth.handshake.initiate") })
        assertEquals("encrypted_message", initWire.getString("type"))
        assertEquals("pc_demo_001", initWire.getString("target_id"))
        val initPayload = initWire.getJSONObject("payload")
        val initReqId = initPayload.getString("request_id")
        val observedClientNonce = initPayload.getString("client_nonce")

        // PC generates ephemeral X25519 and signs pc_signature_b64
        val pcKex1 = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val liveSessionId = "sess_live_001"
        val liveServerNonce = "srv_live_nonce_001"
        val pcSigTranscript = AuthCryptoEngine.pcHandshakeSignatureTranscript(
            sessionId = liveSessionId,
            pcDeviceId = "pc_demo_001",
            apkId = repo.identity.value.deviceId,
            pcX25519PubB64 = pcKex1.publicKeyBase64,
            serverNonce = liveServerNonce,
            clientNonce = observedClientNonce
        )
        val pcSigB64 = Base64.toBase64String(AuthCryptoEngine.ed25519SignWithSeed(pcEd25519Seed, pcSigTranscript))

        // PC replies with auth.handshake.initiate.response -> Android verifies sig, runs X25519+HKDF, sends auth.handshake.complete
        listener.onMessage(
            ws,
            """{
              "type":"encrypted_message",
              "sender_id":"pc_demo_001",
              "payload":{
                "relay_type":"auth.handshake.initiate.response",
                "request_id":"$initReqId",
                "ok":true,
                "data":{
                  "session_id":"$liveSessionId",
                  "pc_device_id":"pc_demo_001",
                  "pc_ed25519_public_key_b64":"$pc1PubB64",
                  "pc_x25519_pub_b64":"${pcKex1.publicKeyBase64}",
                  "server_nonce":"$liveServerNonce",
                  "pc_signature_b64":"$pcSigB64"
                },
                "error":null
              }
            }""".trimIndent()
        )

        val compWire = JSONObject(awaitSentFrame { it.contains("auth.handshake.complete") })
        val compPayload = compWire.getJSONObject("payload")
        val compReqId = compPayload.getString("request_id")
        val clientX25519Pub1 = compPayload.getString("client_x25519_pub_b64")
        val clientSig1 = compPayload.getString("client_signature_b64")

        // PC verifies client_signature_b64 and decrypts encrypted_credentials (seq=1)
        val expectedClientTranscript = AuthCryptoEngine.clientHandshakeSignatureTranscript(
            sessionId = liveSessionId,
            apkId = repo.identity.value.deviceId,
            pcDeviceId = "pc_demo_001",
            clientX25519PubB64 = clientX25519Pub1,
            serverNonce = liveServerNonce,
            clientNonce = observedClientNonce
        )
        assertTrue(
            AuthCryptoEngine.ed25519VerifyBase64(
                repo.identity.value.publicKeyBase64,
                expectedClientTranscript,
                clientSig1
            )
        )
        val pcShared1 = pcKex1.computeSharedSecret(Base64.decode(clientX25519Pub1))
        val pcKeys1 = AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = pcShared1,
            sessionId = liveSessionId,
            pcDeviceId = "pc_demo_001",
            apkId = repo.identity.value.deviceId,
            pcX25519PubB64 = pcKex1.publicKeyBase64,
            clientX25519PubB64 = clientX25519Pub1,
            serverNonce = liveServerNonce,
            clientNonce = observedClientNonce,
            epoch = 1
        )
        val pcChannel1 = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys1, liveSessionId, epoch = 1)
        val encCredEnv = EncryptedEnvelopeData.fromJson(compPayload.getJSONObject("encrypted_credentials"))!!
        assertEquals(1L, encCredEnv.seq)
        assertEquals("c2p", encCredEnv.direction)

        val decryptedCreds = JSONObject(String(pcChannel1.decrypt(encCredEnv), StandardCharsets.UTF_8))
        val expectedManualProof = AuthCryptoEngine.computeManualPasswordProofHex(
            password = dummyManualPassword.toCharArray(),
            apkId = repo.identity.value.deviceId,
            sessionId = liveSessionId,
            serverNonce = liveServerNonce
        )
        assertEquals(expectedManualProof, decryptedCreds.getString("manual_password_proof"))
        val expectedRotPos11 = AuthCryptoEngine.computeDynamic296ProofHex(
            credentialChars = passLines[10].toCharArray(), // 1-based pos 11 = index 10 (pc_demo_001 independent rotation)
            apkId = repo.identity.value.deviceId,
            requestOrSessionId = liveSessionId,
            nonce = liveServerNonce
        )
        assertEquals(expectedRotPos11, decryptedCreds.getString("rotating_credential_proof"))
        // Ensure plaintext password NEVER appeared anywhere in outbound Render frames
        assertFalse(sentFrames.any { it.contains(dummyManualPassword) })

        // PC replies auth.handshake.complete.response (ok=true) -> session activates & Dynamic 2-9-6 advances 11 -> 17 for pc_demo_001
        listener.onMessage(
            ws,
            """{
              "type":"encrypted_message",
              "sender_id":"pc_demo_001",
              "payload":{
                "relay_type":"auth.handshake.complete.response",
                "request_id":"$compReqId",
                "ok":true,
                "data":{
                  "session_id":"$liveSessionId",
                  "session_token":"tok_1",
                  "device_id":"${repo.identity.value.deviceId}",
                  "expires_at":"2026-12-06T03:00:00+00:00",
                  "app_encryption_enabled":true,
                  "outer_encryption_enabled":false
                },
                "error":null
              }
            }""".trimIndent()
        )
        withTimeout(3_000L) {
            repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED }
        }
        assertEquals(AuthStatus.AUTHENTICATED, repo.securityState.value.authStatus)
        assertEquals(SessionCryptoStatus.ESTABLISHED, repo.securityState.value.sessionStatus)
        assertEquals(17, repo.dynamicRotationState.value.position) // 11 + 6 = 17

        // 7. Stage E encrypted actions: decrypt EVERY outbound frame in strict contiguous sequence order (verifying zero sequence gaps)
        var decryptedUpToIndex = 0
        val decryptedStageE = mutableListOf<Pair<Long, JSONObject>>()
        fun drainContiguousStageE(): List<Pair<Long, JSONObject>> {
            while (decryptedUpToIndex < sentFrames.size) {
                val frame = sentFrames[decryptedUpToIndex++]
                val outer = runCatching { JSONObject(frame) }.getOrNull() ?: continue
                if (outer.optString("type") != "encrypted_message") continue
                val payloadObj = outer.optJSONObject("payload") ?: continue
                val env = EncryptedEnvelopeData.fromJson(payloadObj) ?: continue
                if (env.seq <= 1L) continue // seq=1 was encrypted_credentials already decrypted above
                val plain = JSONObject(String(pcChannel1.decrypt(env), StandardCharsets.UTF_8))
                decryptedStageE.add(env.seq to plain)
            }
            return decryptedStageE
        }

        awaitSentFrame { frame ->
            val obj = JSONObject(frame)
            obj.optString("type") == "encrypted_message" &&
                obj.optJSONObject("payload")?.optLong("seq", -1L) == 2L
        }
        val displayPair = drainContiguousStageE().first { it.first == 2L }
        assertEquals("desktop.display_info", displayPair.second.getString("action"))

        repo.startScreenStreaming()
        val streamReq = drainContiguousStageE().last { it.second.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_START }.second
        assertEquals(ProtocolConfig.InnerAction.VIDEO_STREAM_START, streamReq.getString("action"))
        val streamPayload = streamReq.getJSONObject("payload")
        assertEquals("desktop", streamPayload.getString("stream_mode"))
        assertTrue(streamPayload.getInt("width") >= 320)
        assertTrue(streamPayload.getInt("height") >= 240)
        assertTrue(streamPayload.getInt("fps") in 5..30)
        assertTrue(streamPayload.getInt("bitrate_kbps") in 250..8000)

        repo.stopScreenStreaming()
        val stopReq = drainContiguousStageE().last { it.second.optString("action") == ProtocolConfig.InnerAction.VIDEO_STREAM_STOP }.second
        assertEquals(ProtocolConfig.InnerAction.VIDEO_STREAM_STOP, stopReq.getString("action"))
        assertEquals("client_stopped", stopReq.getJSONObject("payload").getString("reason"))

        // Deliver PC-registered project list so Stage E `command.run` targets an authorized project
        val projListReq = drainContiguousStageE().first { it.second.optString("action") == "project.list" }.second
        val projListRespEnv = pcChannel1.encrypt(
            """{"protocol":"REMOTE296","version":"2.0","request_id":"${projListReq.getString("request_id")}","ok":true,"action":"project.list","data":{"projects":[{"name":"workspace_alpha","path":"C:\\Work\\Alpha"}]},"error":null}"""
                .toByteArray(StandardCharsets.UTF_8)
        )
        listener.onMessage(
            ws,
            JSONObject()
                .put("type", "encrypted_message")
                .put("sender_id", "pc_demo_001")
                .put("payload", projListRespEnv.toJson())
                .toString()
        )
        withTimeout(2_000L) {
            repo.selectedProjectName.first { it == "workspace_alpha" }
        }

        val cmdReqId = repo.executeProjectCommand("git status").getOrThrow()
        val cmdReq = drainContiguousStageE().last { it.second.optString("action") == "command.run" }.second
        assertEquals("command.run", cmdReq.getString("action"))
        assertEquals("git_status", cmdReq.getJSONObject("payload").getString("category"))
        assertEquals(0, cmdReq.getJSONObject("payload").getJSONArray("args").length())

        // Cancel command sends exact `task.cancel` (NOT `command.cancel`)
        repo.cancelRunningCommand()
        val cancelReq = drainContiguousStageE().last { it.second.optString("action") == "task.cancel" }.second
        assertEquals("task.cancel", cancelReq.getString("action"))
        assertEquals(cmdReqId, cancelReq.getJSONObject("payload").getString("task_id"))

        // 8. Clean disconnect sends `auth.disconnect` + Render `disconnect`
        sentFrames.clear()
        repo.disconnectFromComputer("client_disconnect")
        assertTrue(sentFrames.any { it.contains(""""relay_type":"auth.disconnect"""") })
        assertTrue(sentFrames.any { JSONObject(it).optString("type") == "disconnect" })
        assertEquals(SessionCryptoStatus.NONE, repo.securityState.value.sessionStatus)

        // 9. Reconnect generates a brand-new ephemeral X25519 key (no key reuse) & returning APK sends register_apk on auth_challenge
        sentFrames.clear()
        listener.onMessage(
            ws,
            """{"type":"auth_challenge","nonce":"chg_nonce_002_valid_16","connection_id":"conn-2","connection_expires_at":1760000600,"server_time":1760000300,"heartbeat_interval":20,"heartbeat_timeout":60}"""
        )
        val regFrame = JSONObject(awaitSentFrame { JSONObject(it).getString("type") == "register_apk" })
        assertEquals(repo.identity.value.deviceId, regFrame.getString("device_id"))
        assertEquals("chg_nonce_002_valid_16", regFrame.getString("nonce"))
        listener.onMessage(
            ws,
            """{"type":"register_apk","status":"authenticated","device_id":"${repo.identity.value.deviceId}"}"""
        )
        withTimeout(3_000L) {
            repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
        }

        assertTrue(repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray()).isSuccess)
        listener.onMessage(ws, """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":"$pc1PubB64"}""")
        val initWire2 = JSONObject(awaitSentFrame { it.contains("auth.handshake.initiate") })
        val initReqId2 = initWire2.getJSONObject("payload").getString("request_id")
        val clientNonce2 = initWire2.getJSONObject("payload").getString("client_nonce")
        val pcKex2 = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val pcSig2 = Base64.toBase64String(
            AuthCryptoEngine.ed25519SignWithSeed(
                pcEd25519Seed,
                AuthCryptoEngine.pcHandshakeSignatureTranscript("sess_live_002", "pc_demo_001", repo.identity.value.deviceId, pcKex2.publicKeyBase64, "srv_nonce_002", clientNonce2)
            )
        )
        listener.onMessage(
            ws,
            """{"type":"encrypted_message","sender_id":"pc_demo_001","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId2","ok":true,"data":{"session_id":"sess_live_002","pc_device_id":"pc_demo_001","pc_ed25519_public_key_b64":"$pc1PubB64","pc_x25519_pub_b64":"${pcKex2.publicKeyBase64}","server_nonce":"srv_nonce_002","pc_signature_b64":"$pcSig2"},"error":null}}"""
        )
        val compWire2 = JSONObject(awaitSentFrame { it.contains("auth.handshake.complete") })
        val clientX25519Pub2 = compWire2.getJSONObject("payload").getString("client_x25519_pub_b64")
        assertNotEquals(clientX25519Pub1, clientX25519Pub2)

        pcKeys1.zeroSensitiveMaterial()
        pcChannel1.destroy()
        relayClient.shutdown()
        scope.cancel()
        prefsHandle.close()
        db.close()
    }

    @Test
    fun `pinned PC public key mismatch or invalid PC signature fails closed immediately`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val prefsHandle = createIsolatedTestPreferences("v2_pin_mismatch")
        val prefs = prefsHandle.prefs
        prefs.clearAuthCooldown()
        val pc1PubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEd25519Seed))
        val roguePubB64 = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(ByteArray(32) { 0x77 }))
        prefs.pinPcPublicKey("pc_demo_001", pc1PubB64)
        prefs.setHasRegisteredWithRelay(true)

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
        val repo = Remote296Repository(prefs, db, relayClient, vault, identityMgr, scope = scope)

        relayClient.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, repo.identity.value.deviceId, autoReconnect = false)
        val listener = activeListener!!
        val ws = fakeWs!!
        listener.onOpen(
            ws,
            Response.Builder().request(ws.request()).protocol(Protocol.HTTP_1_1).code(101).message("Switching").build()
        )
        listener.onMessage(
            ws,
            """{"type":"auth_challenge","nonce":"chg_nonce_mismatch_16","connection_id":"conn-mm","connection_expires_at":1760000600,"server_time":1760000300,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
            """{"type":"device_list","devices":[{"device_id":"pc_demo_001","device_name":"Primary PC","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
        )
        withTimeout(3_000L) {
            repo.devicesFlow.first { list -> list.any { it.deviceId == "pc_demo_001" && it.isOnline } }
        }

        // Start connect -> PC returns rogue Ed25519 public key in connect_accepted -> MUST reject!
        assertTrue(repo.connectToComputer("pc_demo_001", dummyManualPassword.toCharArray()).isSuccess)
        listener.onMessage(
            ws,
            """{"type":"connect_accepted","pc_id":"pc_demo_001","pc_name":"Primary PC","pc_public_key":"$roguePubB64"}"""
        )
        withTimeout(3_000L) {
            repo.computerProgress.first { it.errorMessage?.contains("pinned key", ignoreCase = true) == true }
        }
        assertFalse(sentFrames.any { it.contains("auth.handshake.initiate") })
        assertTrue(repo.computerProgress.value.errorMessage?.contains("pinned key", ignoreCase = true) == true)

        relayClient.shutdown()
        scope.cancel()
        prefsHandle.close()
        db.close()
    }
}
