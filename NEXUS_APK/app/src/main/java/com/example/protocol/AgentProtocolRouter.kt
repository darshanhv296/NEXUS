package com.example.protocol

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap

data class AgentErrorInfo(
    val code: String,
    val message: String
)

/**
 * Exact REMOTE296 v2.0 `AgentResponse` schema (`gateway/request_schema.py`).
 */
data class AgentResponseMessage(
    val protocol: String,
    val version: String,
    val requestId: String,
    val ok: Boolean,
    val action: String,
    val data: Map<String, Any?>?,
    val error: AgentErrorInfo?,
    val timestamp: String?
)

/**
 * Exact REMOTE296 v2.0 `EventMessage` schema (`gateway/request_schema.py`).
 */
data class AgentEventMessage(
    val protocol: String,
    val version: String,
    val type: String,
    val eventType: String,
    val sessionId: String?,
    val data: Map<String, Any?>,
    val timestamp: String?
)

sealed class DecryptedAgentMessage {
    data class Response(val response: AgentResponseMessage) : DecryptedAgentMessage()
    data class Event(val event: AgentEventMessage) : DecryptedAgentMessage()
    data class Invalid(val reason: String) : DecryptedAgentMessage()
}

/**
 * Pure-Kotlin strict RFC-8259 JSON encoder and parser for REMOTE296 v2.0 inner application messages.
 *
 * Keeps protocol framing and request/event parsing independent of Android's stubbed `org.json`
 * so production Android code and pure-JVM unit tests execute the exact same parser and encoder.
 */
object JsonWire {

    fun parseObject(raw: String): Map<String, Any?>? {
        if (raw.isBlank()) return null
        return runCatching {
            Parser(raw).parseRootObject()
        }.getOrNull()
    }

    fun encodeObject(map: Map<String, Any?>): String {
        val sb = StringBuilder(128)
        appendValue(sb, map)
        return sb.toString()
    }

    fun encodeValue(value: Any?): String {
        val sb = StringBuilder(64)
        appendValue(sb, value)
        return sb.toString()
    }

    private fun appendValue(sb: StringBuilder, value: Any?) {
        when (value) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (value) "true" else "false")
            is Int, is Long, is Short, is Byte -> sb.append(value.toString())
            is Double -> {
                if (value.isNaN() || value.isInfinite()) sb.append("null")
                else sb.append(value.toString())
            }
            is Float -> {
                if (value.isNaN() || value.isInfinite()) sb.append("null")
                else sb.append(value.toString())
            }
            is String -> appendString(sb, value)
            is Map<*, *> -> {
                sb.append('{')
                var first = true
                value.forEach { (k, v) ->
                    if (k != null) {
                        if (!first) sb.append(',')
                        first = false
                        appendString(sb, k.toString())
                        sb.append(':')
                        appendValue(sb, v)
                    }
                }
                sb.append('}')
            }
            is Iterable<*> -> {
                sb.append('[')
                var first = true
                value.forEach { item ->
                    if (!first) sb.append(',')
                    first = false
                    appendValue(sb, item)
                }
                sb.append(']')
            }
            is Array<*> -> {
                sb.append('[')
                value.forEachIndexed { idx, item ->
                    if (idx > 0) sb.append(',')
                    appendValue(sb, item)
                }
                sb.append(']')
            }
            else -> appendString(sb, value.toString())
        }
    }

    private fun appendString(sb: StringBuilder, value: String) {
        sb.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) {
                    sb.append("\\u%04x".format(ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
    }

    private class Parser(private val src: String) {
        private var pos = 0

        fun parseRootObject(): Map<String, Any?>? {
            skipWs()
            if (peek() != '{') return null
            val obj = readObject()
            skipWs()
            return if (pos == src.length) obj else null
        }

        private fun readObject(): Map<String, Any?> {
            expect('{')
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (peek() == '}') {
                pos++
                return map
            }
            while (true) {
                skipWs()
                val key = readString()
                skipWs()
                expect(':')
                skipWs()
                val value = readValue()
                map[key] = value
                skipWs()
                when (peek()) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> throw IllegalArgumentException("Expected ',' or '}' at index $pos")
                }
            }
        }

        private fun readArray(): List<Any?> {
            expect('[')
            val list = ArrayList<Any?>()
            skipWs()
            if (peek() == ']') {
                pos++
                return list
            }
            while (true) {
                skipWs()
                list.add(readValue())
                skipWs()
                when (peek()) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> throw IllegalArgumentException("Expected ',' or ']' at index $pos")
                }
            }
        }

        private fun readValue(): Any? {
            skipWs()
            return when (val ch = peek()) {
                '{' -> readObject()
                '[' -> readArray()
                '"' -> readString()
                't' -> {
                    expectLiteral("true")
                    true
                }
                'f' -> {
                    expectLiteral("false")
                    false
                }
                'n' -> {
                    expectLiteral("null")
                    null
                }
                '-', in '0'..'9' -> readNumber()
                else -> throw IllegalArgumentException("Unexpected JSON token '$ch' at index $pos")
            }
        }

        private fun readString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= src.length) throw IllegalArgumentException("Unterminated escape")
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) throw IllegalArgumentException("Invalid unicode escape")
                                val hex = src.substring(pos, pos + 4)
                                sb.append(hex.toInt(16).toChar())
                                pos += 4
                            }
                            else -> throw IllegalArgumentException("Invalid escape '\\$esc'")
                        }
                    }
                    else -> sb.append(ch)
                }
            }
            throw IllegalArgumentException("Unterminated string literal")
        }

        private fun readNumber(): Number {
            val start = pos
            if (peek() == '-') pos++
            while (pos < src.length && src[pos] in '0'..'9') pos++
            var isFloat = false
            if (pos < src.length && src[pos] == '.') {
                isFloat = true
                pos++
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            val token = src.substring(start, pos)
            return if (isFloat) token.toDouble() else token.toLong()
        }

        private fun expect(ch: Char) {
            if (pos >= src.length || src[pos] != ch) {
                throw IllegalArgumentException("Expected '$ch' at index $pos")
            }
            pos++
        }

        private fun expectLiteral(lit: String) {
            if (!src.startsWith(lit, pos)) {
                throw IllegalArgumentException("Expected '$lit' at index $pos")
            }
            pos += lit.length
        }

        private fun peek(): Char = if (pos < src.length) src[pos] else '\u0000'

        private fun skipWs() {
            while (pos < src.length && (src[pos] == ' ' || src[pos] == '\n' || src[pos] == '\r' || src[pos] == '\t')) {
                pos++
            }
        }
    }
}

/**
 * Map accessor helpers for parsed [JsonWire] maps.
 */
fun Map<String, Any?>.str(key: String, default: String = ""): String =
    (this[key] as? String) ?: default

fun Map<String, Any?>.strOrNull(key: String): String? =
    (this[key] as? String)?.takeIf { it.isNotBlank() }

fun Map<String, Any?>.intVal(key: String, default: Int = 0): Int =
    (this[key] as? Number)?.toInt() ?: default

fun Map<String, Any?>.intOrNull(key: String): Int? =
    (this[key] as? Number)?.toInt()

fun Map<String, Any?>.longVal(key: String, default: Long = 0L): Long =
    (this[key] as? Number)?.toLong() ?: default

fun Map<String, Any?>.boolVal(key: String, default: Boolean = false): Boolean =
    (this[key] as? Boolean) ?: default

@Suppress("UNCHECKED_CAST")
fun Map<String, Any?>.objMap(key: String): Map<String, Any?>? =
    this[key] as? Map<String, Any?>

@Suppress("UNCHECKED_CAST")
fun Map<String, Any?>.objList(key: String): List<Map<String, Any?>> =
    (this[key] as? List<*>)?.mapNotNull { it as? Map<String, Any?> } ?: emptyList()

fun Map<String, Any?>.strList(key: String): List<String> =
    (this[key] as? List<*>)?.mapNotNull { it as? String } ?: emptyList()

/**
 * REMOTE296 v2.0 Phase B Request/Response Correlator & EventMessage Router.
 *
 * Separates v2.0 `AgentRequest` encoding, `AgentResponse` correlation by `request_id`,
 * and `EventMessage` validation & routing from WebSocket transport and Compose UI.
 */
class AgentProtocolRouter {

    private data class PendingRequest(
        val requestId: String,
        val action: String,
        val deferred: CompletableDeferred<AgentResponseMessage>
    )

    private val pending = ConcurrentHashMap<String, PendingRequest>()

    fun pendingCount(): Int = pending.size

    fun registerPendingRequest(
        requestId: String,
        action: String
    ): CompletableDeferred<AgentResponseMessage> {
        val deferred = CompletableDeferred<AgentResponseMessage>()
        val previous = pending.put(requestId, PendingRequest(requestId, action, deferred))
        previous?.deferred?.completeExceptionally(
            IllegalStateException("Superseded duplicate request_id '$requestId'.")
        )
        return deferred
    }

    fun removePendingRequest(requestId: String) {
        pending.remove(requestId)
    }

    suspend fun awaitResponse(
        requestId: String,
        timeoutMs: Long = ProtocolConfig.REQUEST_CORRELATION_TIMEOUT_MS
    ): Result<AgentResponseMessage> {
        val entry = pending[requestId]
            ?: return Result.failure(IllegalStateException("No pending request registered for '$requestId'."))
        return awaitPendingRequest(requestId, entry.action, entry.deferred, timeoutMs)
    }

    suspend fun awaitPendingRequest(
        requestId: String,
        action: String,
        deferred: CompletableDeferred<AgentResponseMessage>,
        timeoutMs: Long = ProtocolConfig.REQUEST_CORRELATION_TIMEOUT_MS
    ): Result<AgentResponseMessage> {
        return try {
            val response = withTimeout(timeoutMs) { deferred.await() }
            Result.success(response)
        } catch (e: TimeoutCancellationException) {
            pending.remove(requestId)
            Result.failure(
                IllegalStateException("Timed out waiting for response to $action ($requestId).", e)
            )
        } catch (e: CancellationException) {
            pending.remove(requestId)
            throw e
        } catch (e: Throwable) {
            pending.remove(requestId)
            Result.failure(e)
        }
    }

    /**
     * Fails and clears all in-flight correlated requests (called on disconnect, teardown, or session lock).
     */
    fun cancelAllPending(reason: String) {
        val err = IllegalStateException(reason)
        val keys = pending.keys.toList()
        keys.forEach { key ->
            pending.remove(key)?.deferred?.completeExceptionally(err)
        }
    }

    /**
     * Parses a decrypted UTF-8 `AgentResponse` or `EventMessage` payload, resolves any matching
     * correlated `request_id` waiter, and invokes the typed callback.
     */
    suspend fun routeDecryptedPlaintext(
        plaintextUtf8: ByteArray,
        expectedSessionId: String? = null,
        onResponse: suspend (AgentResponseMessage) -> Unit = {},
        onEvent: suspend (AgentEventMessage) -> Unit = {}
    ): DecryptedAgentMessage {
        val parsed = parseDecryptedMessage(
            rawJson = String(plaintextUtf8, StandardCharsets.UTF_8),
            expectedSessionId = expectedSessionId
        )
        when (parsed) {
            is DecryptedAgentMessage.Response -> {
                pending.remove(parsed.response.requestId)?.deferred?.complete(parsed.response)
                onResponse(parsed.response)
            }
            is DecryptedAgentMessage.Event -> {
                onEvent(parsed.event)
            }
            is DecryptedAgentMessage.Invalid -> Unit
        }
        return parsed
    }

    companion object {
        /**
         * Encodes an exact REMOTE296 v2.0 `AgentRequest` JSON string:
         * `{protocol, version, request_id, session_id, action, payload, confirmation_token}`.
         */
        fun encodeAgentRequestJson(
            requestId: String,
            sessionId: String,
            action: String,
            payload: Map<String, Any?> = emptyMap(),
            confirmationToken: String? = null
        ): String {
            val filteredPayload = LinkedHashMap<String, Any?>()
            payload.forEach { (k, v) ->
                if (v != null) filteredPayload[k] = v
            }
            val root = linkedMapOf<String, Any?>(
                "protocol" to ProtocolConfig.PROTOCOL_NAME,
                "version" to ProtocolConfig.PROTOCOL_VERSION,
                "request_id" to requestId,
                "session_id" to sessionId,
                "action" to action,
                "payload" to filteredPayload,
                "confirmation_token" to confirmationToken
            )
            return JsonWire.encodeObject(root)
        }

        /**
         * Parses and strictly validates an exact REMOTE296 v2.0 `AgentResponse` or `EventMessage`.
         */
        fun parseDecryptedMessage(
            rawJson: String,
            expectedSessionId: String? = null
        ): DecryptedAgentMessage {
            val obj = JsonWire.parseObject(rawJson)
                ?: return DecryptedAgentMessage.Invalid("Malformed JSON inside decrypted payload.")

            val protocol = obj.str("protocol")
            val version = obj.str("version")
            if (protocol != ProtocolConfig.PROTOCOL_NAME || version != ProtocolConfig.PROTOCOL_VERSION) {
                return DecryptedAgentMessage.Invalid(
                    "Unexpected inner protocol/version: '$protocol' '$version'."
                )
            }

            if (obj.str("type") == "event") {
                val eventType = obj.str("event_type").trim()
                if (eventType.isEmpty()) {
                    return DecryptedAgentMessage.Invalid("EventMessage missing required event_type.")
                }
                val data = obj.objMap("data") ?: emptyMap()
                val eventSessionId = obj.strOrNull("session_id") ?: data.strOrNull("session_id")
                if (expectedSessionId != null && eventSessionId != null && eventSessionId != expectedSessionId) {
                    return DecryptedAgentMessage.Invalid(
                        "EventMessage session_id mismatch: '$eventSessionId' != '$expectedSessionId'."
                    )
                }
                return DecryptedAgentMessage.Event(
                    AgentEventMessage(
                        protocol = protocol,
                        version = version,
                        type = "event",
                        eventType = eventType,
                        sessionId = eventSessionId,
                        data = data,
                        timestamp = obj.strOrNull("timestamp")
                    )
                )
            }

            // AgentResponse: {protocol, version, request_id, ok, action, data, error, timestamp}
            val requestId = obj.str("request_id").trim()
            if (requestId.isEmpty()) {
                return DecryptedAgentMessage.Invalid("AgentResponse missing required request_id.")
            }
            val okRaw = obj["ok"] as? Boolean
                ?: return DecryptedAgentMessage.Invalid("AgentResponse missing required boolean ok.")
            val action = obj.str("action").trim()
            val data = obj.objMap("data")
            val errObj = obj.objMap("error")
            val errInfo = if (errObj != null) {
                AgentErrorInfo(
                    code = errObj.str("code", "AgentError").ifBlank { "AgentError" },
                    message = errObj.str("message", "Operation failed on computer.").ifBlank { "Operation failed on computer." }
                )
            } else {
                null
            }

            return DecryptedAgentMessage.Response(
                AgentResponseMessage(
                    protocol = protocol,
                    version = version,
                    requestId = requestId,
                    ok = okRaw,
                    action = action,
                    data = data,
                    error = errInfo,
                    timestamp = obj.strOrNull("timestamp")
                )
            )
        }
    }
}
