package com.example.crypto

import com.example.protocol.ProtocolConfig

/**
 * Validated 3-digit dynamic rotation pattern (digits 1–9 only, zero disallowed).
 *
 * Maps 3 pattern digits `(d1, d2, d3)` to:
 * - Initial 1-based position: `((d1 - 1) % N) + 1`
 * - Jump offset cycle: `[d2, d3, d1]`
 *
 * Default `"296"` yields initial position `2` and jump cycle `[9, 6, 2]`, matching
 * step jumps `+2, +9, +6, repeat` starting from position 0 (`0 + 2 = 2, +9 = 11, +6 = 17, +2 = 19...`).
 */
@ConsistentCopyVisibility
data class DynamicRotationPattern private constructor(
    val raw: String,
    val d1: Int,
    val d2: Int,
    val d3: Int
) {
    val initialPosition: Int get() = d1
    val stepDigits: List<Int> get() = listOf(d1, d2, d3)
    val jumpOffsets: IntArray get() = intArrayOf(d2, d3, d1)
    val isDefault: Boolean get() = raw == ProtocolConfig.DEFAULT_ROTATION_PATTERN

    override fun toString(): String = "DynamicRotationPattern(***)"

    companion object {
        const val DEFAULT_RAW: String = ProtocolConfig.DEFAULT_ROTATION_PATTERN
        const val VALIDATION_ERROR: String = ProtocolConfig.ROTATION_PATTERN_VALIDATION_ERROR

        val DEFAULT: DynamicRotationPattern = DynamicRotationPattern(
            raw = DEFAULT_RAW,
            d1 = 2,
            d2 = 9,
            d3 = 6
        )

        fun isValid(pattern: String?): Boolean {
            if (pattern == null || pattern.length != ProtocolConfig.ROTATION_PATTERN_LENGTH) {
                return false
            }
            for (ch in pattern) {
                if (ch !in '1'..'9') return false
            }
            return true
        }

        fun parse(pattern: String?): Result<DynamicRotationPattern> {
            if (!isValid(pattern) || pattern == null) {
                return Result.failure(IllegalArgumentException(VALIDATION_ERROR))
            }
            return Result.success(
                DynamicRotationPattern(
                    raw = pattern,
                    d1 = pattern[0].digitToInt(),
                    d2 = pattern[1].digitToInt(),
                    d3 = pattern[2].digitToInt()
                )
            )
        }

        fun fromPersistedOrDefault(pattern: String?): DynamicRotationPattern =
            parse(pattern).getOrElse { DEFAULT }
    }
}

/**
 * Mirrored Dynamic rotation state matching the Windows PC (`core/rotating_auth.py`):
 * - 1-based position across N valid entries in the security verification file (supports any N >= 1).
 * - Initial 1-based position: `((d1 - 1) % N) + 1` (default `2` for `"296"` when N >= 2).
 * - Jump offset cycle: `[d2, d3, d1]` (default `[9, 6, 2]`): `next_position = ((current_position - 1 + jump_offset) % N) + 1`.
 */
data class DynamicRotationState(
    val position: Int = INITIAL_POSITION,
    val nextJumpIndex: Int = 0,
    val pattern: String = DEFAULT_PATTERN
) {
    val validatedPattern: DynamicRotationPattern
        get() = DynamicRotationPattern.fromPersistedOrDefault(pattern)

    val jumpOffsets: IntArray
        get() = validatedPattern.jumpOffsets

    val nextJumpOffset: Int
        get() {
            val offsets = jumpOffsets
            return offsets[((nextJumpIndex % offsets.size) + offsets.size) % offsets.size]
        }

    val zeroBasedIndex: Int
        get() = (position - 1).coerceAtLeast(0)

    fun normalizedFor(entryCount: Int, activePattern: String = pattern): DynamicRotationState {
        val resolved = DynamicRotationPattern.fromPersistedOrDefault(activePattern)
        val offsets = resolved.jumpOffsets
        val normalizedJump = ((nextJumpIndex % offsets.size) + offsets.size) % offsets.size
        if (entryCount <= 0) {
            return copy(nextJumpIndex = normalizedJump, pattern = resolved.raw)
        }
        val normalizedPos = (((position - 1) % entryCount) + entryCount) % entryCount + 1
        return copy(position = normalizedPos, nextJumpIndex = normalizedJump, pattern = resolved.raw)
    }

    fun nextStep(entryCount: Int, activePattern: String = pattern): DynamicRotationState {
        require(entryCount > 0) { "Entry count must be positive." }
        val norm = normalizedFor(entryCount, activePattern)
        val offsets = norm.jumpOffsets
        val nextPos = (((norm.position - 1 + norm.nextJumpOffset) % entryCount) + entryCount) % entryCount + 1
        val nextJumpIdx = (norm.nextJumpIndex + 1) % offsets.size
        return DynamicRotationState(position = nextPos, nextJumpIndex = nextJumpIdx, pattern = norm.pattern)
    }

    companion object {
        const val DEFAULT_PATTERN: String = ProtocolConfig.DEFAULT_ROTATION_PATTERN // "296"
        const val INITIAL_POSITION: Int = ProtocolConfig.PASSFILE_ROTATION_INITIAL_POSITION // 2
        val JUMP_OFFSETS: IntArray = ProtocolConfig.PASSFILE_DYNAMIC_JUMP_OFFSETS // [9, 6, 2]

        fun initial(entryCount: Int = 0, pattern: String = DEFAULT_PATTERN): DynamicRotationState {
            val resolved = DynamicRotationPattern.fromPersistedOrDefault(pattern)
            val base = DynamicRotationState(
                position = resolved.initialPosition,
                nextJumpIndex = 0,
                pattern = resolved.raw
            )
            return if (entryCount > 0) base.normalizedFor(entryCount, resolved.raw) else base
        }

        fun jumpIndexForOffset(
            offset: Int,
            pattern: String = DEFAULT_PATTERN,
            expectedJumpIndex: Int? = null
        ): Int? {
            val offsets = DynamicRotationPattern.fromPersistedOrDefault(pattern).jumpOffsets
            if (expectedJumpIndex != null) {
                val idx = ((expectedJumpIndex % offsets.size) + offsets.size) % offsets.size
                if (offsets[idx] == offset) return idx
            }
            val first = offsets.indexOf(offset)
            return if (first >= 0) first else null
        }

        fun generateSequence(
            entryCount: Int,
            steps: Int,
            pattern: String = DEFAULT_PATTERN
        ): List<Int> {
            require(entryCount > 0) { "Entry count must be positive." }
            require(steps > 0) { "Steps must be positive." }
            val result = ArrayList<Int>(steps)
            var current = initial(entryCount, pattern)
            repeat(steps) {
                result.add(current.position)
                current = current.nextStep(entryCount)
            }
            return result
        }
    }
}

data class RotatingProofBundle(
    val proofHex: String,
    val position1Based: Int,
    val stateUsed: DynamicRotationState
)

/**
 * REMOTE296 v2.0 Dynamic Rotating Credential Engine (`core/rotating_auth.py`).
 *
 * Security & synchronization rules:
 * - Proof: `HMAC-SHA256(SHA256(cred.trim()).hexdigest().encode("utf-8"), "REMOTE296-ROT|2.0|{apk_id}|{req_or_sess_id}|{nonce}").hexdigest()`
 * - Android NEVER advances its local position on rejected, failed, timed-out, or dropped attempts.
 * - Advancement occurs ONLY upon confirmed `first_connection_pairing_authorized` (deduplicated by `request_id`)
 *   or confirmed `auth.handshake.complete.response (ok=true)` when a rotating proof was sent (deduplicated by `session_id`).
 * - Plaintext credential buffer is zeroed immediately after HMAC computation.
 */
class RotatingAuthEngine(
    private val passwordFileManager: PasswordFileManager
) {
    private val appliedConfirmationIds = mutableSetOf<String>()

    @Synchronized
    fun clearConsumedHistory() {
        appliedConfirmationIds.clear()
    }

    /**
     * Builds the exact v2.0 64-char lowercase hex `rotating_credential_proof` for [rotationState]
     * without advancing state. Captures an immutable validated pattern snapshot in [RotatingProofBundle.stateUsed].
     */
    @Synchronized
    fun buildV2RotatingProof(
        rotationState: DynamicRotationState,
        apkId: String,
        requestOrSessionId: String,
        nonce: String
    ): Result<RotatingProofBundle> {
        val count = passwordFileManager.entryCount()
        if (count <= 0) {
            return Result.failure(
                SecurityException("Import your security verification file in Settings first.")
            )
        }
        val normalized = rotationState.normalizedFor(count, rotationState.pattern)
        val credentialChars = passwordFileManager.getEntryCopyAtPosition(normalized.position)
            ?: return Result.failure(SecurityException("Unable to read rotating credential entry."))
        return try {
            val proofHex = AuthCryptoEngine.computeDynamic296ProofHex(
                credentialChars = credentialChars,
                apkId = apkId,
                requestOrSessionId = requestOrSessionId,
                nonce = nonce
            )
            Result.success(
                RotatingProofBundle(
                    proofHex = proofHex,
                    position1Based = normalized.position,
                    stateUsed = normalized
                )
            )
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            credentialChars.fill('\u0000')
        }
    }

    /**
     * Advances the mirrored Dynamic rotation state ONLY upon confirmed PC authorization/completion.
     * Deduplicates by [confirmationId] so duplicate messages NEVER advance the sequence twice.
     */
    @Synchronized
    fun commitConfirmedDynamicRotation(
        confirmationId: String,
        currentState: DynamicRotationState,
        pcNextPosition1Based: Int? = null,
        pcNextJumpOffset: Int? = null
    ): Pair<DynamicRotationState, Boolean> {
        val count = passwordFileManager.entryCount()
        if (count <= 0) return currentState to false
        if (confirmationId.isNotBlank() && confirmationId in appliedConfirmationIds) {
            return currentState to false
        }
        if (confirmationId.isNotBlank()) {
            appliedConfirmationIds.add(confirmationId)
        }

        val snapshotPattern = DynamicRotationPattern.fromPersistedOrDefault(currentState.pattern).raw
        val computedNext = currentState.nextStep(count, snapshotPattern)
        val authoritativePos = pcNextPosition1Based?.let {
            (((it - 1) % count) + count) % count + 1
        } ?: computedNext.position
        val authoritativeJumpIdx = pcNextJumpOffset?.let {
            DynamicRotationState.jumpIndexForOffset(
                offset = it,
                pattern = snapshotPattern,
                expectedJumpIndex = computedNext.nextJumpIndex
            )
        } ?: computedNext.nextJumpIndex

        val nextState = DynamicRotationState(
            position = authoritativePos,
            nextJumpIndex = authoritativeJumpIdx,
            pattern = snapshotPattern
        ).normalizedFor(count, snapshotPattern)
        return nextState to true
    }

    @Synchronized
    fun previewNextDynamicRotation(currentState: DynamicRotationState): DynamicRotationState {
        val count = passwordFileManager.entryCount()
        if (count <= 0) return currentState
        return currentState.nextStep(count, currentState.pattern)
    }
}
