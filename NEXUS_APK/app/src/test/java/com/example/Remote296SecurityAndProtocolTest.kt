package com.example

import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.InMemorySecretVault
import com.example.protocol.IncomingRelayEvent
import com.example.protocol.PathSecurityValidator
import com.example.protocol.ProtocolCodec
import com.example.protocol.ProtocolConfig
import com.example.protocol.UrlValidationResult
import com.example.protocol.UrlValidator
import org.bouncycastle.util.encoders.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.charset.StandardCharsets

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Remote296SecurityAndProtocolTest {

    @Test
    fun `PBKDF2 120k and HMAC manual password proof accepts correct password and rejects wrong password`() {
        val apkId = "apk-0123456789abcdef"
        val sessionId = "sess-001"
        val serverNonce = "srv-nonce-998877"

        val expectedProof = AuthCryptoEngine.computeManualPasswordProofHex(
            "S3cur3!Pass296".toCharArray(), apkId, sessionId, serverNonce
        )
        val validProof = AuthCryptoEngine.computeManualPasswordProofHex(
            "S3cur3!Pass296".toCharArray(), apkId, sessionId, serverNonce
        )
        val invalidProof = AuthCryptoEngine.computeManualPasswordProofHex(
            "WrongPass296".toCharArray(), apkId, sessionId, serverNonce
        )

        assertTrue(AuthCryptoEngine.verifyProofConstantTime(expectedProof, validProof))
        assertFalse(AuthCryptoEngine.verifyProofConstantTime(expectedProof, invalidProof))
    }

    @Test
    fun `Ed25519 device identity signs and verifies messages and rejects tampered signatures`() {
        val vault = InMemorySecretVault()
        val manager = DeviceIdentityManager(vault)
        val identity = manager.getOrCreateIdentity()
        val pubBytes = Base64.decode(identity.publicKeyBase64)
        val message = AuthCryptoEngine.registerApkTranscript(identity.deviceId, "nonce-123", 1700000000L)

        val signature = manager.signMessage(message)
        assertTrue(manager.verifySignature(pubBytes, message, signature))

        val tampered = signature.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }
        assertFalse(manager.verifySignature(pubBytes, message, tampered))
        assertFalse(manager.verifySignature(pubBytes, "other-message".toByteArray(), signature))
    }

    @Test
    fun `X25519 key exchange HKDF and AES-256-GCM SessionCryptoChannel enforces integrity replay and expiration`() {
        val androidKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()

        val androidShared = androidKex.computeSharedSecret(pcKex.publicKeyBytes)
        val pcShared = pcKex.computeSharedSecret(androidKex.publicKeyBytes)
        assertArrayEquals(androidShared, pcShared)

        val now = 1_700_000_000_000L
        val keys = AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = androidShared,
            sessionId = "sess-296",
            pcDeviceId = "pc-1",
            apkId = "and-1",
            pcX25519PubB64 = pcKex.publicKeyBase64,
            clientX25519PubB64 = androidKex.publicKeyBase64,
            serverNonce = "srv-nonce",
            clientNonce = "cli-nonce"
        )
        val clientChannel = AuthCryptoEngine.createClientSessionChannel(keys, "sess-296", ttlMs = 60_000L, nowMs = now)
        val pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(keys, "sess-296", ttlMs = 60_000L, nowMs = now)

        val plaintext = """{"action":"mouse.click","button":"left"}""".toByteArray(StandardCharsets.UTF_8)
        val env1 = clientChannel.encrypt(plaintext, nowMs = now + 1000)

        // Valid decryption at PC
        val decrypted = pcChannel.decrypt(env1, nowMs = now + 2000)
        assertArrayEquals(plaintext, decrypted)

        // Replay of seq=1 MUST fail closed and lock channel (verify on an unlocked channel before tamper-lock test)
        val replayPcChannel = AuthCryptoEngine.createPcSessionChannelForTest(keys, "sess-296", ttlMs = 60_000L, nowMs = now)
        assertArrayEquals(plaintext, replayPcChannel.decrypt(env1, nowMs = now + 2000))
        try {
            replayPcChannel.decrypt(env1, nowMs = now + 3000)
            fail("Expected replay rejection")
        } catch (expected: SecurityException) {
            assertTrue(expected.message!!.contains("Replay", ignoreCase = true))
        }
        assertFalse(replayPcChannel.isValid(now + 3000))
        replayPcChannel.destroy()

        // Tampered AES-GCM tag MUST fail closed and lock the session channel
        val env2 = clientChannel.encrypt(plaintext, nowMs = now + 4000)
        val ctBytes = Base64.decode(env2.ciphertextBase64)
        ctBytes[ctBytes.lastIndex] = (ctBytes[ctBytes.lastIndex].toInt() xor 0x01).toByte()
        val tamperedEnv = env2.copy(ciphertextBase64 = Base64.toBase64String(ctBytes))
        try {
            pcChannel.decrypt(tamperedEnv, nowMs = now + 5000)
            fail("Expected AES-GCM tag rejection")
        } catch (expected: SecurityException) {
            assertTrue(expected.message!!.contains("tag"))
        }
        assertFalse(pcChannel.isValid(now + 6000))

        // Once locked by tamper failure, subsequent messages MUST remain rejected fail-closed
        try {
            pcChannel.decrypt(env1, nowMs = now + 6000)
            fail("Expected locked session rejection")
        } catch (expected: SecurityException) {
            assertTrue(expected.message!!.contains("invalidated", ignoreCase = true))
        }

        // Expired session MUST fail closed on encrypt
        try {
            clientChannel.encrypt(plaintext, nowMs = now + 120_000L)
            fail("Expected expiration rejection")
        } catch (expected: SecurityException) {
            assertTrue(expected.message!!.contains("expired"))
        }

        keys.zeroSensitiveMaterial()
        clientChannel.destroy()
        pcChannel.destroy()
    }

    @Test
    fun `URL validator enforces wss by default and restricts ws to local dev hosts`() {
        val prod = UrlValidator.validateRelayUrl(ProtocolConfig.DEFAULT_RELAY_URL, allowLocalInsecureWs = false)
        assertTrue(prod is UrlValidationResult.Valid)

        val blockedWs = UrlValidator.validateRelayUrl("ws://localhost:8080/ws", allowLocalInsecureWs = false)
        assertTrue(blockedWs is UrlValidationResult.Invalid)

        val allowedLocalWs = UrlValidator.validateRelayUrl("ws://127.0.0.1:8080/ws", allowLocalInsecureWs = true)
        assertTrue(allowedLocalWs is UrlValidationResult.Valid)

        val blockedRemoteWs = UrlValidator.validateRelayUrl("ws://arc-link-kwkq.onrender.com/ws", allowLocalInsecureWs = true)
        assertTrue(blockedRemoteWs is UrlValidationResult.Invalid)

        val blockedCreds = UrlValidator.validateRelayUrl("wss://user:pass@arc-link-kwkq.onrender.com/ws", allowLocalInsecureWs = false)
        assertTrue(blockedCreds is UrlValidationResult.Invalid)
    }

    @Test
    fun `Path security validator blocks traversal and illegal Windows filename characters`() {
        assertTrue(PathSecurityValidator.validateRemotePath("projects/remote296").isSuccess)
        assertTrue(PathSecurityValidator.validateRemotePath("../../Windows/System32").isFailure)
        assertTrue(PathSecurityValidator.validateRemotePath("foo\u0000bar").isFailure)

        assertTrue(PathSecurityValidator.validateFileName("report_296.txt").isSuccess)
        assertTrue(PathSecurityValidator.validateFileName("../evil.exe").isFailure)
        assertTrue(PathSecurityValidator.validateFileName("bad|name?.txt").isFailure)
    }

    @Test
    fun `Protocol codec parses Render v2 auth_challenge with Unix second timestamps and heartbeat settings`() {
        val validNonce = "abc123nonce_valid_16plus"
        val raw = """
            {
              "type": "auth_challenge",
              "nonce": "$validNonce",
              "connection_id": "conn-01",
              "connection_expires_at": 1700000300,
              "server_time": 1700000000,
              "heartbeat_interval": 20,
              "heartbeat_timeout": 60
            }
        """.trimIndent()
        val parsed = ProtocolCodec.parseIncoming(raw)
        assertTrue(parsed is IncomingRelayEvent.Challenge)
        val ch = (parsed as IncomingRelayEvent.Challenge).challenge
        assertEquals("conn-01", ch.connectionId)
        assertEquals(validNonce, ch.nonce)
        assertEquals(1700000000L, ch.serverTimeSec)
        assertEquals(1700000300L, ch.connectionExpiresAtSec)
        assertEquals(20, ch.heartbeatIntervalSec)
        assertEquals(60, ch.heartbeatTimeoutSec)

        // Short nonce (<16 chars) MUST be rejected fail-closed
        val shortNonceRaw = raw.replace(validNonce, "abc123nonce")
        val shortParsed = ProtocolCodec.parseIncoming(shortNonceRaw)
        assertTrue(shortParsed is IncomingRelayEvent.RelayError)
        assertEquals("invalid_challenge", (shortParsed as IncomingRelayEvent.RelayError).code)
    }
}
