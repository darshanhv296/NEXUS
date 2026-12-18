package com.example.protocol

import java.net.URI

sealed class UrlValidationResult {
    data class Valid(val normalizedUrl: String, val isLocalCleartext: Boolean) : UrlValidationResult()
    data class Invalid(val reason: String) : UrlValidationResult()
}

/**
 * Validates WebSocket relay URLs with strict TLS-first security rules.
 * - Requires `wss://` for all remote hosts.
 * - Allows `ws://` ONLY when explicitly opted-in for local development hosts
 *   (localhost, 127.0.0.1, 10.0.2.2, or RFC1918 private LAN addresses).
 * - Rejects embedded credentials, control characters, and non-WebSocket schemes.
 */
object UrlValidator {
    private val LOCAL_HOSTS = setOf("localhost", "127.0.0.1", "10.0.2.2", "::1")

    internal fun isDebugBuild(): Boolean = com.example.BuildConfig.DEBUG

    fun validateRelayUrl(
        rawUrl: String,
        allowLocalInsecureWs: Boolean,
        allowCleartextBuild: Boolean = isDebugBuild()
    ): UrlValidationResult {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) {
            return UrlValidationResult.Invalid("Relay URL cannot be empty.")
        }
        if (trimmed.any { it.isISOControl() || it.isWhitespace() }) {
            return UrlValidationResult.Invalid("Relay URL contains invalid whitespace or control characters.")
        }

        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            return UrlValidationResult.Invalid("Malformed URL syntax.")
        }

        val scheme = uri.scheme?.lowercase()
        if (scheme != "wss" && scheme != "ws") {
            return UrlValidationResult.Invalid("URL must start with wss:// (or ws:// for local development).")
        }

        val host = uri.host?.lowercase()?.trim()
        if (host.isNullOrEmpty()) {
            return UrlValidationResult.Invalid("Relay URL must include a valid hostname.")
        }

        if (!uri.userInfo.isNullOrEmpty() || !uri.rawUserInfo.isNullOrEmpty()) {
            return UrlValidationResult.Invalid("Embedded credentials in relay URLs are not permitted.")
        }

        if (!uri.rawQuery.isNullOrEmpty() || !uri.query.isNullOrEmpty()) {
            return UrlValidationResult.Invalid("Query parameters in relay URLs are not permitted.")
        }

        if (!uri.rawFragment.isNullOrEmpty() || !uri.fragment.isNullOrEmpty()) {
            return UrlValidationResult.Invalid("URL fragments in relay URLs are not permitted.")
        }

        if (uri.port != -1 && (uri.port < 1 || uri.port > 65535)) {
            return UrlValidationResult.Invalid("Port number must be between 1 and 65535.")
        }

        if (scheme == "ws") {
            if (!allowCleartextBuild) {
                return UrlValidationResult.Invalid(
                    "Unencrypted ws:// is disabled in release builds. Use wss://."
                )
            }
            if (!allowLocalInsecureWs) {
                return UrlValidationResult.Invalid(
                    "Unencrypted ws:// is disabled. Use wss:// or enable Local Development ws:// in Relay settings."
                )
            }
            if (!isLocalOrPrivateHost(host)) {
                return UrlValidationResult.Invalid(
                    "Unencrypted ws:// is only permitted for local development hosts (localhost, 127.0.0.1, 10.0.2.2, or private LAN)."
                )
            }
            return UrlValidationResult.Valid(trimmed, isLocalCleartext = true)
        }

        return UrlValidationResult.Valid(trimmed, isLocalCleartext = false)
    }

    fun sanitizeUrlForLog(rawUrl: String): String {
        val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return "[invalid-url]"
        val scheme = uri.scheme?.lowercase() ?: return "[invalid-url]"
        val host = uri.host?.lowercase() ?: return "[invalid-url]"
        val portSuffix = if (uri.port != -1) ":${uri.port}" else ""
        val pathSuffix = uri.rawPath.orEmpty()
        return "$scheme://$host$portSuffix$pathSuffix"
    }

    private fun isLocalOrPrivateHost(host: String): Boolean {
        if (host in LOCAL_HOSTS) return true
        val ipv4Parts = host.split(".")
        if (ipv4Parts.size == 4) {
            val nums = ipv4Parts.mapNotNull { it.toIntOrNull() }
            if (nums.size == 4 && nums.all { it in 0..255 }) {
                val (a, b, _, _) = nums
                if (a == 10) return true
                if (a == 192 && b == 168) return true
                if (a == 172 && b in 16..31) return true
                if (a == 127) return true
            }
        }
        return false
    }
}

/**
 * Prevents path traversal and unsafe filename characters before sending file requests to the PC agent.
 * The PC agent still enforces authoritative directory confinement on Windows.
 */
object PathSecurityValidator {
    private val INVALID_WINDOWS_FILENAME_CHARS = charArrayOf('<', '>', ':', '"', '/', '\\', '|', '?', '*')

    fun validateRemotePath(path: String): Result<String> {
        val cleaned = path.trim()
        if (cleaned.isEmpty()) {
            return Result.success(".")
        }
        if (cleaned.contains('\u0000') || cleaned.any { it.isISOControl() }) {
            return Result.failure(IllegalArgumentException("Path contains illegal control characters."))
        }
        val normalized = cleaned.replace('\\', '/')
        val segments = normalized.split("/").filter { it.isNotEmpty() }
        if (segments.any { it == ".." }) {
            return Result.failure(IllegalArgumentException("Path traversal ('..') is blocked."))
        }
        return Result.success(normalized)
    }

    fun validateFileName(fileName: String): Result<String> {
        val trimmed = fileName.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("Filename cannot be empty."))
        }
        if (trimmed == "." || trimmed == ".." || trimmed.contains("..")) {
            return Result.failure(IllegalArgumentException("Unsafe filename blocked."))
        }
        if (trimmed.any { it.isISOControl() || it in INVALID_WINDOWS_FILENAME_CHARS }) {
            return Result.failure(IllegalArgumentException("Filename contains illegal characters."))
        }
        if (trimmed.length > 255) {
            return Result.failure(IllegalArgumentException("Filename exceeds maximum length."))
        }
        return Result.success(trimmed)
    }
}
