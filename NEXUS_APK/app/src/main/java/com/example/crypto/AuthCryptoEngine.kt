package com.example.crypto

import com.example.protocol.ProtocolConfig
import com.example.protocol.optNullableInt
import com.example.protocol.optNullableLong
import com.example.protocol.optNullableString
import org.bouncycastle.crypto.PBEParametersGenerator
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.util.encoders.Base64
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Exact REMOTE296 v2.0 AES-256-GCM JSON wire envelope (`core/crypto_channel.py`).
 */
data class EncryptedEnvelopeData(
    val protocol: String = ProtocolConfig.PROTOCOL_NAME,
    val version: String = ProtocolConfig.PROTOCOL_VERSION,
    val sessionId: String,
    val direction: String,
    val epoch: Int = ProtocolConfig.INITIAL_EPOCH,
    val seq: Long,
    val nonceBase64: String,
    val ciphertextBase64: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("protocol", protocol)
        put("version", version)
        put("session_id", sessionId)
        put("direction", direction)
        put("epoch", epoch)
        put("seq", seq)
        put("nonce_b64", nonceBase64)
        put("ciphertext_b64", ciphertextBase64)
    }

    companion object {
        fun fromJson(obj: JSONObject): EncryptedEnvelopeData? {
            val protocol = obj.optNullableString("protocol") ?: return null
            val version = obj.optNullableString("version") ?: return null
            val sessionId = obj.optNullableString("session_id") ?: return null
            val direction = obj.optNullableString("direction") ?: return null
            val epoch = obj.optNullableInt("epoch") ?: return null
            val seq = obj.optNullableLong("seq") ?: return null
            val nonceB64 = obj.optNullableString("nonce_b64") ?: return null
            val ciphertextB64 = obj.optNullableString("ciphertext_b64") ?: return null
            if (epoch <= 0 || seq <= 0L) {
                return null
            }
            return EncryptedEnvelopeData(
                protocol = protocol,
                version = version,
                sessionId = sessionId,
                direction = direction,
                epoch = epoch,
                seq = seq,
                nonceBase64 = nonceB64,
                ciphertextBase64 = ciphertextB64
            )
        }
    }
}

data class DirectionalSessionKeys(
    val sharedSecret: ByteArray,
    val salt: ByteArray,
    val transcriptHash: ByteArray,
    val c2pKey: ByteArray,
    val p2cKey: ByteArray
) {
    fun zeroSensitiveMaterial() {
        sharedSecret.fill(0)
        salt.fill(0)
        transcriptHash.fill(0)
        c2pKey.fill(0)
        p2cKey.fill(0)
    }
}

data class EphemeralX25519KeyPair(
    private val privateKeyBytes: ByteArray,
    val publicKeyBytes: ByteArray
) {
    val publicKeyBase64: String
        get() = Base64.toBase64String(publicKeyBytes)

    fun computeSharedSecret(peerPublicKeyBytes: ByteArray): ByteArray {
        require(peerPublicKeyBytes.size == 32) { "Invalid X25519 peer public key length." }
        val priv = X25519PrivateKeyParameters(privateKeyBytes, 0)
        val peer = X25519PublicKeyParameters(peerPublicKeyBytes, 0)
        val agreement = X25519Agreement()
        agreement.init(priv)
        val secret = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(peer, secret, 0)
        // Reject all-zero low-order shared secret per RFC 7748
        if (secret.all { it == 0.toByte() }) {
            secret.fill(0)
            throw GeneralSecurityException("Rejected low-order X25519 shared secret.")
        }
        return secret
    }

    fun clearPrivateKey() {
        privateKeyBytes.fill(0)
    }
}

/**
 * REMOTE296 v2.0 Cryptographic Engine (`core/crypto_channel.py`, `core/manual_auth.py`,
 * `core/rotating_auth.py`, `core/security.py`, Render `server.py`).
 *
 * Implements exact:
 * - Ed25519 registration, pairing, and mutual handshake transcript signing & verification
 * - Dynamic 2-9-6 rotating credential proof (`SHA256(cred.trim()).hexdigest().encode("utf-8")` key)
 * - Manual password PBKDF2-HMAC-SHA256 (120,000 iters, salt `REMOTE296-MANUAL-AUTH-VERIFIER-V2`) + HMAC-SHA256
 * - Ephemeral X25519 ECDH + HKDF-SHA256 directional key derivation (`c2p_key`, `p2c_key`)
 * - AES-256-GCM authenticated encryption (`SessionCryptoChannel`) with deterministic 12-byte nonce & AAD
 */
object AuthCryptoEngine {

    private val secureRandom = SecureRandom()

    // --- Transcripts (Exact UTF-8 wire formats) ---

    fun registerApkTranscript(deviceId: String, nonce: String, timestampSec: Long): ByteArray =
        "REMOTE296:REGISTER:apk:$deviceId:$nonce:$timestampSec".toByteArray(StandardCharsets.UTF_8)

    fun registerPcTranscript(deviceId: String, nonce: String, timestampSec: Long): ByteArray =
        "REMOTE296:REGISTER:pc:$deviceId:$nonce:$timestampSec".toByteArray(StandardCharsets.UTF_8)

    fun pairAuthTranscript(
        pcId: String,
        apkId: String,
        requestId: String,
        nonce: String,
        timestampSec: Long
    ): ByteArray =
        "REMOTE296:PAIR_AUTH:$pcId:$apkId:$requestId:$nonce:$timestampSec".toByteArray(StandardCharsets.UTF_8)

    fun pcHandshakeSignatureTranscript(
        sessionId: String,
        pcDeviceId: String,
        apkId: String,
        pcX25519PubB64: String,
        serverNonce: String,
        clientNonce: String
    ): ByteArray =
        "${ProtocolConfig.PROTOCOL_NAME}|${ProtocolConfig.PROTOCOL_VERSION}|$sessionId|$pcDeviceId|$apkId|$pcX25519PubB64|$serverNonce|$clientNonce"
            .toByteArray(StandardCharsets.UTF_8)

    fun clientHandshakeSignatureTranscript(
        sessionId: String,
        apkId: String,
        pcDeviceId: String,
        clientX25519PubB64: String,
        serverNonce: String,
        clientNonce: String
    ): ByteArray =
        "${ProtocolConfig.PROTOCOL_NAME}|${ProtocolConfig.PROTOCOL_VERSION}|$sessionId|$apkId|$pcDeviceId|$clientX25519PubB64|$serverNonce|$clientNonce"
            .toByteArray(StandardCharsets.UTF_8)

    fun manualPasswordTranscript(apkId: String, sessionId: String, serverNonce: String): ByteArray =
        "${ProtocolConfig.PROTOCOL_NAME}|${ProtocolConfig.PROTOCOL_VERSION}|$apkId|$sessionId|$serverNonce"
            .toByteArray(StandardCharsets.UTF_8)

    fun rotatingCredentialTranscript(apkId: String, requestOrSessionId: String, nonce: String): ByteArray =
        "REMOTE296-ROT|${ProtocolConfig.PROTOCOL_VERSION}|$apkId|$requestOrSessionId|$nonce"
            .toByteArray(StandardCharsets.UTF_8)

    fun buildAad(sessionId: String, direction: String, epoch: Int, seq: Long): String =
        "${ProtocolConfig.PROTOCOL_NAME}|${ProtocolConfig.PROTOCOL_VERSION}|$sessionId|$direction|$epoch|$seq"

    /**
     * Exact 12-byte big-endian nonce (`core/crypto_channel.py`):
     * `epoch.to_bytes(3, "big") || bytes([dir_byte]) || seq.to_bytes(8, "big")`
     */
    fun buildNonce(epoch: Int, direction: String, seq: Long): ByteArray {
        require(epoch in 1..0xFFFFFF) { "Epoch out of uint24 bounds: $epoch" }
        require(seq > 0L) { "Sequence must be positive: $seq" }
        val dirByte = when (direction) {
            ProtocolConfig.DIR_C2P -> ProtocolConfig.DIR_BYTE_C2P
            ProtocolConfig.DIR_P2C -> ProtocolConfig.DIR_BYTE_P2C
            else -> throw IllegalArgumentException("Unsupported direction: $direction")
        }
        val buf = ByteBuffer.allocate(ProtocolConfig.AES_GCM_NONCE_BYTES)
        buf.put(((epoch ushr 16) and 0xFF).toByte())
        buf.put(((epoch ushr 8) and 0xFF).toByte())
        buf.put((epoch and 0xFF).toByte())
        buf.put(dirByte)
        buf.putLong(seq)
        return buf.array()
    }

    // --- Ed25519 Utilities (including deterministic seed helpers for vector verification) ---

    fun ed25519PublicKeyFromSeed(seed32: ByteArray): ByteArray {
        require(seed32.size == 32) { "Ed25519 seed must be 32 bytes." }
        return Ed25519PrivateKeyParameters(seed32, 0).generatePublicKey().encoded
    }

    fun ed25519SignWithSeed(seed32: ByteArray, message: ByteArray): ByteArray {
        require(seed32.size == 32) { "Ed25519 seed must be 32 bytes." }
        val priv = Ed25519PrivateKeyParameters(seed32, 0)
        val signer = Ed25519Signer()
        signer.init(true, priv)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    fun ed25519Verify(publicKeyBytes: ByteArray, message: ByteArray, signatureBytes: ByteArray): Boolean {
        if (publicKeyBytes.size != 32 || signatureBytes.size != 64) return false
        return try {
            val pub = Ed25519PublicKeyParameters(publicKeyBytes, 0)
            val verifier = Ed25519Signer()
            verifier.init(false, pub)
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signatureBytes)
        } catch (_: Exception) {
            false
        }
    }

    fun ed25519VerifyBase64(publicKeyB64: String, message: ByteArray, signatureB64: String): Boolean {
        val pub = runCatching { Base64.decode(publicKeyB64) }.getOrNull() ?: return false
        val sig = runCatching { Base64.decode(signatureB64) }.getOrNull() ?: return false
        return ed25519Verify(pub, message, sig)
    }

    // --- Manual Password Proof (`core/manual_auth.py`) ---

    fun deriveManualPasswordVerifierKey(password: CharArray): ByteArray {
        require(password.isNotEmpty()) { "Manual password must not be empty." }
        val salt = ProtocolConfig.MANUAL_AUTH_PBKDF2_SALT.toByteArray(StandardCharsets.UTF_8)
        return deriveAuthKeyPbkdf2(
            password = password,
            salt = salt,
            iterations = ProtocolConfig.MANUAL_AUTH_PBKDF2_ITERATIONS,
            keyLengthBits = ProtocolConfig.PBKDF2_KEY_LENGTH_BITS
        )
    }

    /**
     * Computes `manual_password_proof` (64-char lowercase hex):
     * 1. `verifier_key = PBKDF2-HMAC-SHA256(password, b"REMOTE296-MANUAL-AUTH-VERIFIER-V2", 120000, 32)`
     * 2. `HMAC-SHA256(verifier_key, "REMOTE296|2.0|{apk_id}|{session_id}|{server_nonce}").hexdigest()`
     *
     * Note: Caller should zero [password] immediately after calling; internal buffers are zeroed automatically.
     */
    fun computeManualPasswordProofHex(
        password: CharArray,
        apkId: String,
        sessionId: String,
        serverNonce: String
    ): String {
        require(apkId.isNotBlank()) { "apk_id must not be blank." }
        require(sessionId.isNotBlank()) { "session_id must not be blank." }
        require(serverNonce.isNotBlank()) { "server_nonce must not be blank." }
        val verifierKey = deriveManualPasswordVerifierKey(password)
        return try {
            val transcript = manualPasswordTranscript(apkId, sessionId, serverNonce)
            hmacSha256(verifierKey, transcript).toLowerHex()
        } finally {
            verifierKey.fill(0)
        }
    }

    // --- Dynamic 2-9-6 Rotating Credential Proof (`core/rotating_auth.py`) ---

    /**
     * Exact v2.0 Dynamic 2-9-6 rotating credential proof:
     * 1. `cred_digest_ascii = SHA256(credential.trim().encode("utf-8")).hexdigest().encode("utf-8")`
     *    (64-byte lowercase ASCII hex string, NOT 32 raw bytes!)
     * 2. `transcript = "REMOTE296-ROT|2.0|{apk_id}|{request_or_session_id}|{nonce}".encode("utf-8")`
     * 3. `HMAC-SHA256(key=cred_digest_ascii, msg=transcript).hexdigest()`
     */
    fun computeDynamic296ProofHex(
        credentialChars: CharArray,
        apkId: String,
        requestOrSessionId: String,
        nonce: String
    ): String {
        require(credentialChars.isNotEmpty()) { "Credential must not be empty." }
        require(apkId.isNotBlank()) { "apk_id must not be blank." }
        require(requestOrSessionId.isNotBlank()) { "request_id/session_id must not be blank." }
        require(nonce.isNotBlank()) { "nonce must not be blank." }

        val trimmed = String(credentialChars).trim()
        val trimmedBytes = trimmed.toByteArray(StandardCharsets.UTF_8)
        var digestBytes: ByteArray? = null
        var keyAsciiBytes: ByteArray? = null
        return try {
            digestBytes = sha256(trimmedBytes)
            keyAsciiBytes = digestBytes.toLowerHex().toByteArray(StandardCharsets.UTF_8)
            val transcript = rotatingCredentialTranscript(apkId, requestOrSessionId, nonce)
            hmacSha256(keyAsciiBytes, transcript).toLowerHex()
        } finally {
            trimmedBytes.fill(0)
            digestBytes?.fill(0)
            keyAsciiBytes?.fill(0)
        }
    }

    // --- X25519 + HKDF-SHA256 Directional Session Key Derivation (`core/crypto_channel.py`) ---

    fun generateEphemeralX25519KeyPair(): EphemeralX25519KeyPair {
        val generator = X25519KeyPairGenerator()
        generator.init(X25519KeyGenerationParameters(secureRandom))
        val pair = generator.generateKeyPair()
        val priv = pair.private as X25519PrivateKeyParameters
        val pub = pair.public as X25519PublicKeyParameters
        return EphemeralX25519KeyPair(
            privateKeyBytes = priv.encoded,
            publicKeyBytes = pub.encoded
        )
    }

    fun x25519KeyPairFromPrivateBytes(privateKey32: ByteArray): EphemeralX25519KeyPair {
        require(privateKey32.size == 32) { "X25519 private key must be 32 bytes." }
        val priv = X25519PrivateKeyParameters(privateKey32, 0)
        val pub = priv.generatePublicKey()
        return EphemeralX25519KeyPair(
            privateKeyBytes = priv.encoded,
            publicKeyBytes = pub.encoded
        )
    }

    fun deriveV2DirectionalKeys(
        sharedSecret: ByteArray,
        sessionId: String,
        pcDeviceId: String,
        apkId: String,
        pcX25519PubB64: String,
        clientX25519PubB64: String,
        serverNonce: String,
        clientNonce: String,
        epoch: Int = ProtocolConfig.INITIAL_EPOCH
    ): DirectionalSessionKeys {
        require(sharedSecret.size == 32) { "X25519 shared secret must be 32 bytes." }
        val salt = sha256((serverNonce + clientNonce).toByteArray(StandardCharsets.UTF_8))
        val transcriptStr =
            "${ProtocolConfig.PROTOCOL_NAME}|${ProtocolConfig.PROTOCOL_VERSION}|$sessionId|$pcDeviceId|$apkId|$pcX25519PubB64|$clientX25519PubB64|$serverNonce|$clientNonce"
        val transcriptHash = sha256(transcriptStr.toByteArray(StandardCharsets.UTF_8))

        val prefixHead =
            "${ProtocolConfig.PROTOCOL_NAME}|${ProtocolConfig.PROTOCOL_VERSION}|$sessionId|$pcDeviceId|$apkId|epoch=$epoch|"
                .toByteArray(StandardCharsets.UTF_8)
        val contextPrefix = prefixHead + transcriptHash

        val c2pKey = hkdfSha256(
            ikm = sharedSecret,
            salt = salt,
            info = contextPrefix + "|c2p".toByteArray(StandardCharsets.UTF_8),
            outputLength = 32
        )
        val p2cKey = hkdfSha256(
            ikm = sharedSecret,
            salt = salt,
            info = contextPrefix + "|p2c".toByteArray(StandardCharsets.UTF_8),
            outputLength = 32
        )
        return DirectionalSessionKeys(
            sharedSecret = sharedSecret.copyOf(),
            salt = salt,
            transcriptHash = transcriptHash,
            c2pKey = c2pKey,
            p2cKey = p2cKey
        )
    }

    fun createClientSessionChannel(
        keys: DirectionalSessionKeys,
        sessionId: String,
        epoch: Int = ProtocolConfig.INITIAL_EPOCH,
        ttlMs: Long = ProtocolConfig.DEFAULT_SESSION_TTL_MS,
        nowMs: Long = System.currentTimeMillis()
    ): SessionCryptoChannel = SessionCryptoChannel(
        sessionId = sessionId,
        txDirection = ProtocolConfig.DIR_C2P,
        rxDirection = ProtocolConfig.DIR_P2C,
        txKey = keys.c2pKey.copyOf(),
        rxKey = keys.p2cKey.copyOf(),
        epoch = epoch,
        establishedAtMs = nowMs,
        expiresAtMs = nowMs + ttlMs
    )

    fun createPcSessionChannelForTest(
        keys: DirectionalSessionKeys,
        sessionId: String,
        epoch: Int = ProtocolConfig.INITIAL_EPOCH,
        ttlMs: Long = ProtocolConfig.DEFAULT_SESSION_TTL_MS,
        nowMs: Long = System.currentTimeMillis()
    ): SessionCryptoChannel = SessionCryptoChannel(
        sessionId = sessionId,
        txDirection = ProtocolConfig.DIR_P2C,
        rxDirection = ProtocolConfig.DIR_C2P,
        txKey = keys.p2cKey.copyOf(),
        rxKey = keys.c2pKey.copyOf(),
        epoch = epoch,
        establishedAtMs = nowMs,
        expiresAtMs = nowMs + ttlMs
    )

    /**
     * Builds the compact UTF-8 JSON plaintext for `encrypted_credentials` inside `auth.handshake.complete`.
     * Preserves deterministic field order (`manual_password_proof` then `rotating_credential_proof`).
     */
    fun buildEncryptedCredentialsPlaintext(
        manualPasswordProofHex: String,
        rotatingCredentialProofHex: String?
    ): ByteArray {
        val rotPart = if (rotatingCredentialProofHex == null) "null" else "\"$rotatingCredentialProofHex\""
        val compact = "{\"manual_password_proof\":\"$manualPasswordProofHex\",\"rotating_credential_proof\":$rotPart}"
        return compact.toByteArray(StandardCharsets.UTF_8)
    }

    // --- Low-level Primitives ---

    fun deriveAuthKeyPbkdf2(
        password: CharArray,
        salt: ByteArray,
        iterations: Int = ProtocolConfig.MANUAL_AUTH_PBKDF2_ITERATIONS,
        keyLengthBits: Int = ProtocolConfig.PBKDF2_KEY_LENGTH_BITS
    ): ByteArray {
        require(password.isNotEmpty()) { "Password must not be empty." }
        require(salt.isNotEmpty()) { "PBKDF2 salt must not be empty." }
        require(iterations in ProtocolConfig.MIN_PBKDF2_ITERATIONS..ProtocolConfig.MAX_PBKDF2_ITERATIONS) {
            "PBKDF2 iteration count out of safe bounds: $iterations"
        }
        require(keyLengthBits > 0 && keyLengthBits % 8 == 0) {
            "PBKDF2 key length must be a positive multiple of 8 bits: $keyLengthBits"
        }
        val spec = PBEKeySpec(password, salt, iterations, keyLengthBits)
        return try {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            factory.generateSecret(spec).encoded
        } catch (_: NoSuchAlgorithmException) {
            // Android API 24-25 platform JCA lacks PBKDF2WithHmacSHA256 (added in API 26).
            // Fall back to BouncyCastle RFC 2898 PKCS5S2ParametersGenerator(SHA256Digest()),
            // producing byte-for-byte identical PBKDF2-HMAC-SHA256 output without altering
            // iteration count, salt, key size, or protocol transcripts.
            deriveAuthKeyPbkdf2BouncyCastle(
                password = password,
                salt = salt,
                iterations = iterations,
                keyLengthBits = keyLengthBits
            )
        } finally {
            spec.clearPassword()
        }
    }

    /**
     * BouncyCastle RFC 2898 PBKDF2-HMAC-SHA256 implementation compatible with Android API 24-25
     * (and identical to JCA `PBKDF2WithHmacSHA256` and Python `hashlib.pbkdf2_hmac("sha256", ...)`).
     */
    internal fun deriveAuthKeyPbkdf2BouncyCastle(
        password: CharArray,
        salt: ByteArray,
        iterations: Int = ProtocolConfig.MANUAL_AUTH_PBKDF2_ITERATIONS,
        keyLengthBits: Int = ProtocolConfig.PBKDF2_KEY_LENGTH_BITS
    ): ByteArray {
        require(password.isNotEmpty()) { "Password must not be empty." }
        require(salt.isNotEmpty()) { "PBKDF2 salt must not be empty." }
        require(iterations in ProtocolConfig.MIN_PBKDF2_ITERATIONS..ProtocolConfig.MAX_PBKDF2_ITERATIONS) {
            "PBKDF2 iteration count out of safe bounds: $iterations"
        }
        require(keyLengthBits > 0 && keyLengthBits % 8 == 0) {
            "PBKDF2 key length must be a positive multiple of 8 bits: $keyLengthBits"
        }
        val passwordBytes = PBEParametersGenerator.PKCS5PasswordToUTF8Bytes(password)
        return try {
            val generator = PKCS5S2ParametersGenerator(SHA256Digest())
            generator.init(passwordBytes, salt, iterations)
            (generator.generateDerivedMacParameters(keyLengthBits) as KeyParameter).key
        } finally {
            passwordBytes.fill(0)
        }
    }

    /**
     * RFC 5869 HKDF-SHA256 Extract + Expand.
     */
    fun hkdfSha256(
        ikm: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        outputLength: Int = 32
    ): ByteArray {
        require(outputLength in 1..(255 * 32)) { "Invalid HKDF output length." }
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(effectiveSalt, ikm)
        return try {
            val result = ByteArray(outputLength)
            var t = ByteArray(0)
            var offset = 0
            var counter = 1
            while (offset < outputLength) {
                val input = ByteArray(t.size + info.size + 1)
                System.arraycopy(t, 0, input, 0, t.size)
                System.arraycopy(info, 0, input, t.size, info.size)
                input[input.size - 1] = counter.toByte()
                t = hmacSha256(prk, input)
                val toCopy = minOf(t.size, outputLength - offset)
                System.arraycopy(t, 0, result, offset, toCopy)
                offset += toCopy
                counter++
            }
            result
        } finally {
            prk.fill(0)
        }
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun randomHex(numBytes: Int = 16): String {
        val bytes = ByteArray(numBytes)
        secureRandom.nextBytes(bytes)
        return bytes.toLowerHex()
    }

    fun verifyProofConstantTime(expectedHex: String, candidateHex: String): Boolean {
        val a = expectedHex.toByteArray(StandardCharsets.UTF_8)
        val b = candidateHex.toByteArray(StandardCharsets.UTF_8)
        if (a.size != 64 || b.size != 64) return false
        return MessageDigest.isEqual(a, b)
    }

    private val ISO_8601_REGEX = Regex(
        """^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"""
    )

    /**
     * Parses an ISO-8601 timestamp (e.g. `"2026-12-06T03:00:00+00:00"` or `"...Z"`) into Unix epoch ms.
     * Pure Kotlin / java.util.Calendar so it works safely on minSdk 24+ and pure JVM without desugaring.
     */
    fun parseIso8601UtcMillis(raw: String?): Long? {
        if (raw.isNullOrBlank()) return null
        val match = ISO_8601_REGEX.matchEntire(raw.trim()) ?: return null
        val year = match.groupValues[1].toIntOrNull() ?: return null
        val month = match.groupValues[2].toIntOrNull() ?: return null
        val day = match.groupValues[3].toIntOrNull() ?: return null
        val hour = match.groupValues[4].toIntOrNull() ?: return null
        val minute = match.groupValues[5].toIntOrNull() ?: return null
        val second = match.groupValues[6].toIntOrNull() ?: return null
        val fracStr = match.groupValues[7]
        val tzStr = match.groupValues[8]
        if (month !in 1..12 || day !in 1..31 || hour !in 0..23 || minute !in 0..59 || second !in 0..59) {
            return null
        }
        val millis = if (fracStr.isEmpty()) 0 else fracStr.padEnd(3, '0').take(3).toIntOrNull() ?: 0
        val offsetMs = if (tzStr == "Z") {
            0L
        } else {
            val sign = if (tzStr[0] == '-') -1L else 1L
            val offH = tzStr.substring(1, 3).toIntOrNull() ?: return null
            val offM = tzStr.substring(4, 6).toIntOrNull() ?: return null
            if (offH > 23 || offM > 59) return null
            sign * ((offH * 60L) + offM) * 60_000L
        }
        val cal = java.util.Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC")).apply {
            isLenient = false
            set(year, month - 1, day, hour, minute, second)
            set(java.util.Calendar.MILLISECOND, millis)
        }
        return runCatching { cal.timeInMillis - offsetMs }.getOrNull()
    }
}

fun ByteArray.toLowerHex(): String = joinToString("") { "%02x".format(it) }

/**
 * REMOTE296 v2.0 `SessionCryptoChannel` (`core/crypto_channel.py`).
 *
 * - AES-256-GCM (256-bit directional keys, 96-bit deterministic nonce, 128-bit GCM tag appended).
 * - Nonce: `epoch_3B_BE || dir_byte || seq_8B_BE` (`0x01` c2p, `0x02` p2c).
 * - AAD: `REMOTE296|2.0|{session_id}|{direction}|{epoch}|{seq}` (UTF-8).
 * - `send_seq` starts at 0 and pre-increments before each encrypt (first message uses `seq = 1`).
 * - Strict monotonic receive rule: `incoming_seq > last_recv_seq` (any violation locks the channel).
 */
class SessionCryptoChannel(
    val sessionId: String,
    val txDirection: String,
    val rxDirection: String,
    private val txKey: ByteArray,
    private val rxKey: ByteArray,
    val epoch: Int = ProtocolConfig.INITIAL_EPOCH,
    val establishedAtMs: Long,
    expiresAtMs: Long
) {
    @Volatile
    var expiresAtMs: Long = expiresAtMs
        private set

    private var sendSeq: Long = 0L
    private var lastRecvSeq: Long = 0L
    private var invalidated: Boolean = false

    @Synchronized
    fun updateExpiresAtMs(newExpiresAtMs: Long) {
        if (!invalidated && newExpiresAtMs > establishedAtMs) {
            expiresAtMs = newExpiresAtMs
        }
    }

    @Synchronized
    fun isValid(nowMs: Long = System.currentTimeMillis()): Boolean =
        !invalidated && nowMs < expiresAtMs

    @Synchronized
    fun currentTxSequence(): Long = sendSeq

    @Synchronized
    fun currentRxSequence(): Long = lastRecvSeq

    @Synchronized
    fun encrypt(
        plaintext: ByteArray,
        nowMs: Long = System.currentTimeMillis()
    ): EncryptedEnvelopeData {
        if (!isValid(nowMs)) {
            throw SecurityException("Encrypted session has expired or been invalidated.")
        }
        val nextSeq = ++sendSeq
        val nonce = AuthCryptoEngine.buildNonce(epoch, txDirection, nextSeq)
        val aad = AuthCryptoEngine.buildAad(sessionId, txDirection, epoch, nextSeq)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(txKey, "AES"),
            GCMParameterSpec(ProtocolConfig.AES_GCM_TAG_BITS, nonce)
        )
        cipher.updateAAD(aad.toByteArray(StandardCharsets.UTF_8))
        val ciphertext = cipher.doFinal(plaintext)

        return EncryptedEnvelopeData(
            protocol = ProtocolConfig.PROTOCOL_NAME,
            version = ProtocolConfig.PROTOCOL_VERSION,
            sessionId = sessionId,
            direction = txDirection,
            epoch = epoch,
            seq = nextSeq,
            nonceBase64 = Base64.toBase64String(nonce),
            ciphertextBase64 = Base64.toBase64String(ciphertext)
        )
    }

    @Synchronized
    fun decrypt(
        envelope: EncryptedEnvelopeData,
        nowMs: Long = System.currentTimeMillis()
    ): ByteArray {
        if (!isValid(nowMs)) {
            throw SecurityException("Encrypted session has expired or been invalidated.")
        }
        if (envelope.protocol != ProtocolConfig.PROTOCOL_NAME || envelope.version != ProtocolConfig.PROTOCOL_VERSION) {
            throw SecurityException("Protocol/version mismatch: ${envelope.protocol} ${envelope.version}")
        }
        if (envelope.sessionId != sessionId) {
            throw SecurityException("Session ID mismatch in encrypted envelope.")
        }
        if (envelope.direction != rxDirection) {
            throw SecurityException("Unexpected direction '${envelope.direction}' (expected '$rxDirection').")
        }
        if (envelope.epoch != epoch) {
            throw SecurityException("Epoch mismatch: ${envelope.epoch} != $epoch")
        }
        // Strict contiguous incoming sequence rule (`core/crypto_channel.py`):
        // incoming_seq MUST equal lastRecvSeq + 1; duplicates, gaps, or out-of-order frames lock the session.
        val expectedSeq = lastRecvSeq + 1L
        if (envelope.seq != expectedSeq) {
            invalidated = true
            throw SecurityException(
                "Replay or out-of-order sequence rejected (seq=${envelope.seq}, expected=$expectedSeq, last=$lastRecvSeq). Session locked."
            )
        }

        val expectedNonce = AuthCryptoEngine.buildNonce(epoch, rxDirection, envelope.seq)
        val actualNonce = try {
            Base64.decode(envelope.nonceBase64)
        } catch (_: Exception) {
            throw SecurityException("Malformed Base64 nonce.")
        }
        if (actualNonce.size != ProtocolConfig.AES_GCM_NONCE_BYTES || !MessageDigest.isEqual(expectedNonce, actualNonce)) {
            invalidated = true
            throw SecurityException("AES-256-GCM nonce mismatch for (epoch=$epoch, dir=$rxDirection, seq=${envelope.seq}). Session locked.")
        }

        val ciphertext = try {
            Base64.decode(envelope.ciphertextBase64)
        } catch (_: Exception) {
            throw SecurityException("Malformed Base64 ciphertext.")
        }
        if (ciphertext.size < 16) {
            invalidated = true
            throw SecurityException("Ciphertext shorter than 16-byte GCM authentication tag. Session locked.")
        }

        val expectedAad = AuthCryptoEngine.buildAad(sessionId, rxDirection, epoch, envelope.seq)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(rxKey, "AES"),
            GCMParameterSpec(ProtocolConfig.AES_GCM_TAG_BITS, actualNonce)
        )
        cipher.updateAAD(expectedAad.toByteArray(StandardCharsets.UTF_8))

        val plaintext = try {
            cipher.doFinal(ciphertext)
        } catch (e: GeneralSecurityException) {
            invalidated = true
            throw SecurityException("AES-256-GCM authentication tag verification failed. Session locked.", e)
        }

        lastRecvSeq = envelope.seq
        return plaintext
    }

    @Synchronized
    fun destroy() {
        invalidated = true
        txKey.fill(0)
        rxKey.fill(0)
    }
}

typealias EncryptedSession = SessionCryptoChannel
