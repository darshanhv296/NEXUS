package com.example.crypto

import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.util.encoders.Base64
import java.security.MessageDigest
import java.security.SecureRandom

data class DeviceIdentityInfo(
    val deviceId: String,
    val publicKeyBase64: String,
    val fingerprintShort: String,
    val isKeystoreBacked: Boolean
)

/**
 * Manages the Android device's persistent RFC 8032 Ed25519 cryptographic identity.
 * Private key bytes are wrapped inside [SecretVault] (Android Keystore AES-256-GCM)
 * and zeroed from transient buffers immediately after use.
 */
class DeviceIdentityManager(
    private val vault: SecretVault,
    private val secureRandom: SecureRandom = SecureRandom()
) {
    fun getOrCreateIdentity(): DeviceIdentityInfo {
        val privateBytes = loadOrGenerateSeed()
        return try {
            val priv = Ed25519PrivateKeyParameters(privateBytes, 0)
            val pub = priv.generatePublicKey()
            val pubEncoded = pub.encoded
            buildIdentityInfo(pubEncoded)
        } finally {
            privateBytes.fill(0)
        }
    }

    fun signMessage(message: ByteArray): ByteArray {
        val privateBytes = loadOrGenerateSeed()
        return try {
            val priv = Ed25519PrivateKeyParameters(privateBytes, 0)
            val signer = Ed25519Signer()
            signer.init(true, priv)
            signer.update(message, 0, message.size)
            signer.generateSignature()
        } finally {
            privateBytes.fill(0)
        }
    }

    fun verifySignature(publicKeyBytes: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKeyBytes.size != 32 || signature.size != 64) return false
        return try {
            val pub = Ed25519PublicKeyParameters(publicKeyBytes, 0)
            val verifier = Ed25519Signer()
            verifier.init(false, pub)
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signature)
        } catch (_: Exception) {
            false
        }
    }

    fun rotateIdentity(): DeviceIdentityInfo {
        vault.deleteSecret(AndroidKeystoreVault.ALIAS_ED25519_SEED)
        return getOrCreateIdentity()
    }

    private fun loadOrGenerateSeed(): ByteArray {
        val existing = vault.getSecret(AndroidKeystoreVault.ALIAS_ED25519_SEED)
        if (existing != null && existing.size == 32) {
            return existing
        }
        val generator = Ed25519KeyPairGenerator()
        generator.init(Ed25519KeyGenerationParameters(secureRandom))
        val pair = generator.generateKeyPair()
        val priv = pair.private as Ed25519PrivateKeyParameters
        val encoded = priv.encoded
        vault.putSecret(AndroidKeystoreVault.ALIAS_ED25519_SEED, encoded)
        return encoded
    }

    private fun buildIdentityInfo(publicKeyBytes: ByteArray): DeviceIdentityInfo {
        val digest = MessageDigest.getInstance("SHA-256").digest(publicKeyBytes)
        val hex = digest.joinToString("") { "%02x".format(it) }
        val deviceId = "and-${hex.take(16)}"
        val fingerprint = hex.take(24).chunked(4).joinToString(":").uppercase()
        val pubB64 = Base64.toBase64String(publicKeyBytes)
        return DeviceIdentityInfo(
            deviceId = deviceId,
            publicKeyBase64 = pubB64,
            fingerprintShort = fingerprint,
            isKeystoreBacked = vault.isHardwareKeystoreBacked
        )
    }
}
