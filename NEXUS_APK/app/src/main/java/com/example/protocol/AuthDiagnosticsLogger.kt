package com.example.protocol

import android.util.Log

/**
 * Structured, non-secret diagnostic logger for REMOTE296 v2.0 authentication and session lifecycle.
 *
 * Uses Android Logcat tag [TAG] (`REMOTE296_AUTH`) safely on device while remaining pure-JVM
 * unit-test safe (never throws on stubbed `android.util.Log`).
 *
 * Enforces defense-in-depth secret redaction so passwords, pass.txt entries, proofs, private keys,
 * shared secrets, AES keys, tokens, and raw encrypted payloads are never logged.
 */
object AuthDiagnosticsLogger {
    const val TAG = "REMOTE296_AUTH"

    private val FORBIDDEN_KEY_SUBSTRINGS = listOf(
        "password",
        "passwd",
        "passfile",
        "secret",
        "proof",
        "private",
        "aes",
        "shared",
        "credential",
        "ciphertext",
        "plaintext",
        "token",
        "signature",
        "x25519",
        "ed25519",
        "hmac",
        "pbkdf2",
        "salt",
        "seed",
        "nonce",
        "private_key",
        "aes_key",
        "public_key",
        "api_key",
        "apikey",
        "authorization",
        "auth_header",
        "bearer",
        "cookie",
        "query",
        "terminal_input",
        "file_content",
        "stdout",
        "stderr",
        "payload",
        "command",
        "rotation_pattern",
        "rotationpattern",
        "jump_offset",
        "pattern"
    )

    private val SENSITIVE_URL_OR_PARAM_REGEX = Regex(
        """(?i)(?:wss?|https?)://[^\s]+|(?:token|password|passwd|pwd|secret|auth|apikey|api_key|credential|cookie|signature)\s*[=:]\s*[^\s,;]+"""
    )

    @Volatile
    internal var testSink: ((level: String, tag: String, message: String) -> Unit)? = null

    fun info(event: String, fields: Map<String, Any?> = emptyMap()) {
        emit("INFO", event, fields) { msg -> Log.i(TAG, msg) }
    }

    fun warn(event: String, fields: Map<String, Any?> = emptyMap()) {
        emit("WARN", event, fields) { msg -> Log.w(TAG, msg) }
    }

    fun error(event: String, fields: Map<String, Any?> = emptyMap()) {
        emit("ERROR", event, fields) { msg -> Log.e(TAG, msg) }
    }

    /**
     * Produces a safe, non-secret summary of a [Throwable] suitable for logs and UI diagnostics.
     */
    fun safeThrowableReason(t: Throwable): String {
        val cls = t::class.simpleName ?: "Exception"
        val raw = t.message?.replace('\n', ' ')?.replace('\r', ' ')?.trim().orEmpty()
        if (raw.isEmpty()) return cls
        val lower = raw.lowercase()
        val containsSensitiveHint = FORBIDDEN_KEY_SUBSTRINGS.any { it in lower } ||
            raw.length > 160 ||
            SENSITIVE_URL_OR_PARAM_REGEX.containsMatchIn(raw) ||
            Regex("[0-9a-fA-F]{48,}").containsMatchIn(raw) ||
            Regex("[A-Za-z0-9+/=]{44,}").containsMatchIn(raw)
        return if (containsSensitiveHint) cls else "$cls: $raw"
    }

    internal fun formatMessage(event: String, fields: Map<String, Any?>): String {
        if (fields.isEmpty()) return "event=$event"
        val rendered = fields.entries.joinToString(" ") { (k, v) ->
            val cleanKey = k.trim()
            val safeValue = sanitizeFieldValue(cleanKey, v)
            "$cleanKey=$safeValue"
        }
        return "event=$event $rendered"
    }

    private fun sanitizeFieldValue(key: String, value: Any?): String {
        val lowerKey = key.lowercase()
        if (FORBIDDEN_KEY_SUBSTRINGS.any { it in lowerKey }) {
            return "[REDACTED]"
        }
        if (value == null) return "null"
        val str = value.toString().replace('\n', ' ').replace('\r', ' ').trim()
        if (str.length > 120) {
            return "${str.take(120)}..."
        }
        return str
    }

    private inline fun emit(
        level: String,
        event: String,
        fields: Map<String, Any?>,
        androidLog: (String) -> Int
    ) {
        val msg = formatMessage(event, fields)
        testSink?.invoke(level, TAG, msg)
        runCatching { androidLog(msg) }
    }
}
