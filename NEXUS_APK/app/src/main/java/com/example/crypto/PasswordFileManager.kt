package com.example.crypto

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import com.example.protocol.ProtocolConfig
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

enum class PasswordFileMatchStatus(val label: String) {
    NOT_SELECTED("Not configured"),
    LOADED_UNVERIFIED("Ready"),
    MATCHING("Verifying"),
    MATCHED("Verified"),
    MISMATCH("Mismatch"),
    ERROR("Action required")
}

data class PasswordFileMetadata(
    val uriString: String? = null,
    val fileName: String = "",
    val isLoaded: Boolean = false,
    val localFormatValid: Boolean = false,
    val localValidationMessage: String = "Not configured",
    val entryCount: Int = 0,
    val formatVersion: String? = null,
    val rotationVersion: String? = null,
    val rotationIndex: Int? = null,
    val rotationPosition: Int? = null, // 1-based Dynamic 2-9-6 mirrored position
    val nextJumpOffset: Int? = null,   // Next jump offset in {9, 6, 2}
    val rotationExpiresAtMs: Long? = null,
    val matchStatus: PasswordFileMatchStatus = PasswordFileMatchStatus.NOT_SELECTED,
    val statusDetail: String = "Import your security verification file to pair and connect securely.",
    val lastValidatedMs: Long? = null
)

sealed class PasswordFileParseResult {
    data class Valid(
        val entries: List<String>,
        val canonicalContent: String,
        val formatVersion: String,
        val rotationVersion: String
    ) : PasswordFileParseResult()

    data class Invalid(val reason: String) : PasswordFileParseResult()
}

/**
 * Loads and validates the shared `pass.txt` file per REMOTE296 v2.0 (`core/rotating_auth.py`):
 * - UTF-8 lines, ignoring blank lines and `#` comments.
 * - Each entry trimmed via `.trim()`, minimum length 8 characters.
 * - Preserves exact entry ordering (never sorts) so Dynamic 2-9-6 positions match the Windows PC.
 * - Never logs or persists raw entries in DataStore/Room/Activity logs.
 */
class PasswordFileManager {

    private var loadedEntries: MutableList<CharArray> = mutableListOf()
    private var canonicalBytes: ByteArray? = null

    @Synchronized
    fun hasLoadedEntries(): Boolean = loadedEntries.isNotEmpty() && canonicalBytes != null

    @Synchronized
    fun entryCount(): Int = loadedEntries.size

    @Synchronized
    fun getCanonicalBytesCopy(): ByteArray? = canonicalBytes?.copyOf()

    @Synchronized
    fun nextDynamicPosition(currentPosition1Based: Int, jumpOffset: Int): Int {
        val count = loadedEntries.size
        if (count <= 0) return ProtocolConfig.PASSFILE_ROTATION_INITIAL_POSITION
        val normalizedPos = (((currentPosition1Based - 1) % count) + count) % count + 1
        return (((normalizedPos - 1 + jumpOffset) % count) + count) % count + 1
    }

    @Synchronized
    fun computeCanonicalSha256Hex(): String? {
        val bytes = canonicalBytes ?: return null
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.toLowerHex()
    }

    /**
     * Returns a defensive copy of the credential at 1-based [position1Based] (wrapping modulo N).
     */
    @Synchronized
    fun getEntryCopyAtPosition(position1Based: Int): CharArray? {
        if (loadedEntries.isEmpty()) return null
        val normalizedZero = (((position1Based - 1) % loadedEntries.size) + loadedEntries.size) % loadedEntries.size
        return loadedEntries[normalizedZero].copyOf()
    }

    @Synchronized
    fun getEntryCopy(index: Int): CharArray? {
        if (loadedEntries.isEmpty()) return null
        val normalizedIndex = ((index % loadedEntries.size) + loadedEntries.size) % loadedEntries.size
        return loadedEntries[normalizedIndex].copyOf()
    }

    @Synchronized
    fun loadFromUri(
        contentResolver: ContentResolver,
        uri: Uri,
        takePersistablePermission: Boolean = true
    ): Result<PasswordFileMetadata> {
        clearLoadedSecrets()

        if (takePersistablePermission) {
            runCatching {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                )
            }
        }

        val fileName = resolveDisplayName(contentResolver, uri)
            ?.takeIf { it.isNotBlank() }
            ?: uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() }
            ?: "security_file"

        val rawBytes = try {
            contentResolver.openInputStream(uri)?.use { stream ->
                stream.readBytes()
            } ?: return Result.failure(
                SecurityException("Unable to open '$fileName'. File may have been deleted or permission revoked.")
            )
        } catch (se: SecurityException) {
            return Result.failure(
                SecurityException("Read permission for '$fileName' was revoked. Reselect your security verification file.", se)
            )
        } catch (e: Exception) {
            return Result.failure(
                IllegalStateException("Failed to read '$fileName': ${e.message}", e)
            )
        }

        return loadFromBytes(
            rawBytes = rawBytes,
            fileName = fileName,
            uriString = uri.toString()
        )
    }

    @Synchronized
    fun loadFromBytes(
        rawBytes: ByteArray,
        fileName: String,
        uriString: String? = null,
        nowMs: Long = System.currentTimeMillis()
    ): Result<PasswordFileMetadata> {
        clearLoadedSecrets()

        val resolvedName = fileName.trim().ifBlank { "security_file" }

        return when (val parsed = parseAndValidate(rawBytes)) {
            is PasswordFileParseResult.Invalid -> Result.failure(IllegalArgumentException(parsed.reason))
            is PasswordFileParseResult.Valid -> {
                loadedEntries = parsed.entries.map { it.toCharArray() }.toMutableList()
                canonicalBytes = parsed.canonicalContent.toByteArray(StandardCharsets.UTF_8)
                Result.success(
                    PasswordFileMetadata(
                        uriString = uriString,
                        fileName = resolvedName,
                        isLoaded = true,
                        localFormatValid = true,
                        localValidationMessage = "Security verification file imported and ready",
                        entryCount = parsed.entries.size,
                        formatVersion = parsed.formatVersion,
                        rotationVersion = parsed.rotationVersion,
                        rotationIndex = null,
                        matchStatus = PasswordFileMatchStatus.LOADED_UNVERIFIED,
                        statusDetail = "Security verification file stored privately. Ready to pair and connect.",
                        lastValidatedMs = null
                    )
                )
            }
        }
    }

    @Synchronized
    fun clearLoadedSecrets() {
        loadedEntries.forEach { it.fill('\u0000') }
        loadedEntries.clear()
        canonicalBytes?.fill(0)
        canonicalBytes = null
    }

    private fun resolveDisplayName(contentResolver: ContentResolver, uri: Uri): String? {
        return runCatching {
            contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && cursor.moveToFirst()) cursor.getString(idx) else null
            }
        }.getOrNull()
    }

    companion object {
        /**
         * Canonical REMOTE296 v2.0 parser for shared `pass.txt` (`core/rotating_auth.py`):
         * - Strict UTF-8 decoding (strips optional UTF-8 BOM).
         * - Size <= [ProtocolConfig.PASSFILE_MAX_BYTES].
         * - Ignores blank lines and `#` comment lines.
         * - Trims each valid entry, enforces min length 8 characters, rejects control characters & duplicates.
         * - Preserves exact entry order without sorting.
         */
        fun parseAndValidate(rawBytes: ByteArray): PasswordFileParseResult {
            if (rawBytes.isEmpty()) {
                return PasswordFileParseResult.Invalid("Selected security file is empty.")
            }
            if (rawBytes.size > ProtocolConfig.PASSFILE_MAX_BYTES) {
                return PasswordFileParseResult.Invalid(
                    "Selected security file exceeds maximum size (${ProtocolConfig.PASSFILE_MAX_BYTES / 1024} KB)."
                )
            }

            val decoded = try {
                val decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                decoder.decode(ByteBuffer.wrap(rawBytes)).toString()
            } catch (_: CharacterCodingException) {
                return PasswordFileParseResult.Invalid("Selected file is not valid UTF-8 text.")
            }

            val withoutBom = if (decoded.startsWith("\uFEFF")) decoded.substring(1) else decoded
            val normalizedNewlines = withoutBom.replace("\r\n", "\n").replace("\r", "\n")
            val rawLines = normalizedNewlines.split("\n")

            val entries = ArrayList<String>(rawLines.size)
            val seen = HashSet<String>(rawLines.size)

            for ((idx, line) in rawLines.withIndex()) {
                val lineNum = idx + 1
                if (line.any { it.isISOControl() }) {
                    return PasswordFileParseResult.Invalid("Line $lineNum contains invalid control characters.")
                }
                val entry = line.trim()
                if (entry.isEmpty() || entry.startsWith("#")) {
                    continue
                }
                if (entry.length < ProtocolConfig.PASSFILE_MIN_ENTRY_LENGTH) {
                    return PasswordFileParseResult.Invalid(
                        "Line $lineNum is too short (minimum ${ProtocolConfig.PASSFILE_MIN_ENTRY_LENGTH} characters)."
                    )
                }
                if (!seen.add(entry)) {
                    return PasswordFileParseResult.Invalid("Duplicate entry detected at line $lineNum. Entries must be unique.")
                }
                entries.add(entry)
                if (entries.size > ProtocolConfig.PASSFILE_MAX_ENTRIES) {
                    return PasswordFileParseResult.Invalid(
                        "Selected security file exceeds maximum supported length."
                    )
                }
            }

            if (entries.isEmpty()) {
                return PasswordFileParseResult.Invalid("Selected security file contains no valid entries.")
            }

            val canonicalContent = entries.joinToString("\n")
            return PasswordFileParseResult.Valid(
                entries = entries,
                canonicalContent = canonicalContent,
                formatVersion = ProtocolConfig.PASSFILE_FORMAT_VERSION,
                rotationVersion = ProtocolConfig.PASSFILE_ROTATION_VERSION
            )
        }
    }
}
