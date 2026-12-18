package com.example.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import com.example.protocol.AuthChallengeMessage
import com.example.protocol.AuthDiagnosticsLogger
import com.example.protocol.IncomingRelayEvent
import com.example.protocol.ProtocolCodec
import com.example.protocol.ProtocolConfig
import com.example.protocol.UrlValidationResult
import com.example.protocol.UrlValidator
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager
import kotlin.math.min
import kotlin.math.roundToLong
import kotlin.random.Random

enum class RelayConnectionState {
    STOPPED,
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    ERROR
}

data class RelayTestResult(
    val success: Boolean,
    val latencyMs: Long,
    val summary: String,
    val challengeReceived: AuthChallengeMessage? = null
)

data class RelayTelemetrySnapshot(
    val sentCount: Long = 0L,
    val receivedCount: Long = 0L,
    val lastHeartbeatMs: Long? = null,
    val activeGeneration: Long = 0L,
    val overflowCount: Long = 0L
)

data class GenerationScopedRelayEvent(
    val generation: Long,
    val event: IncomingRelayEvent
)

/**
 * Singleton-per-app OkHttp WebSocket relay client with:
 * - Mutex-guarded idempotent connect/reconnect/disconnect preventing duplicate sockets.
 * - Monotonic socket generation IDs rejecting 100% of callbacks from stale sockets.
 * - Server-authoritative heartbeat interval & timeout with timeout eviction.
 * - Bounded exponential backoff reconnect that halts on explicit user disconnect.
 * - Strict 65,536-byte Render outbound frame size enforcement.
 * - Bounded incoming FIFO queue with fail-closed overflow eviction (never silent frame skips).
 * - TLS-first OkHttp transport with disabled HTTP/HTTPS redirects.
 */
class RelayWebSocketClient(
    private val context: Context?,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    private val customSocketFactory: ((Request, WebSocketListener) -> WebSocket)? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val jitterProvider: () -> Double = { Random.nextDouble(0.75, 1.25) },
    private val allowCleartextBuild: Boolean = com.example.BuildConfig.DEBUG,
    private val tlsSocketFactoryOverride: Pair<SSLSocketFactory, X509TrustManager>? = null,
    private val hostnameVerifierOverride: HostnameVerifier? = null
) {
    private val tlsOkHttpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .pingInterval(25, TimeUnit.SECONDS)
        .retryOnConnectionFailure(false) // Managed explicitly via bounded backoff
        .followRedirects(false)
        .followSslRedirects(false)
        .connectionSpecs(listOf(ConnectionSpec.RESTRICTED_TLS, ConnectionSpec.MODERN_TLS))
        .apply {
            tlsSocketFactoryOverride?.let { (sf, tm) -> sslSocketFactory(sf, tm) }
            hostnameVerifierOverride?.let { hostnameVerifier(it) }
        }
        .build()

    private val localCleartextOkHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .pingInterval(25, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .followRedirects(false)
            .followSslRedirects(false)
            .connectionSpecs(listOf(ConnectionSpec.CLEARTEXT))
            .build()
    }

    private fun selectOkHttpClient(isLocalCleartext: Boolean): OkHttpClient =
        if (isLocalCleartext && allowCleartextBuild) localCleartextOkHttpClient else tlsOkHttpClient

    private val clientJob = SupervisorJob(scope.coroutineContext[Job])
    private val clientScope = CoroutineScope(scope.coroutineContext + clientJob)
    private val isShutdown = AtomicBoolean(false)

    private val connectionMutex = Mutex()
    private val sendMutex = Any()
    private val reconnectLock = Any()
    @Volatile
    var onHeartbeatSent: (() -> Unit)? = null
    private val generationCounter = AtomicLong(0L)
    private val sentCounter = AtomicLong(0L)
    private val receivedCounter = AtomicLong(0L)
    private val incomingOverflowCounter = AtomicLong(0L)

    private val _connectionState = MutableStateFlow(RelayConnectionState.STOPPED)
    val connectionState: StateFlow<RelayConnectionState> = _connectionState.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    private val _incomingEvents = MutableSharedFlow<IncomingRelayEvent>(extraBufferCapacity = INCOMING_SHARED_BUFFER_CAPACITY)
    val incomingEvents: SharedFlow<IncomingRelayEvent> = _incomingEvents.asSharedFlow()

    private val _generationScopedEvents = MutableSharedFlow<GenerationScopedRelayEvent>(extraBufferCapacity = INCOMING_SHARED_BUFFER_CAPACITY)
    val generationScopedEvents: SharedFlow<GenerationScopedRelayEvent> = _generationScopedEvents.asSharedFlow()

    private data class QueuedRelayEvent(
        val generation: Long,
        val event: IncomingRelayEvent
    )

    // Strict FIFO bounded channel: encrypted ciphertext frames MUST NEVER be silently skipped
    // or reordered prior to SessionCryptoChannel.decryptMessage(); saturation triggers fail-closed eviction.
    private val incomingQueue = Channel<QueuedRelayEvent>(capacity = BOUNDED_INCOMING_QUEUE_CAPACITY)
    private val pendingIncomingDepth = AtomicLong(0L)
    private val incomingDispatcherJob: Job

    private val _heartbeatConfig = MutableStateFlow(
        ProtocolConfig.DEFAULT_HEARTBEAT_INTERVAL_SEC to ProtocolConfig.DEFAULT_HEARTBEAT_TIMEOUT_SEC
    )
    val heartbeatConfig: StateFlow<Pair<Int, Int>> = _heartbeatConfig.asStateFlow()

    private val _telemetry = MutableStateFlow(RelayTelemetrySnapshot())
    val telemetry: StateFlow<RelayTelemetrySnapshot> = _telemetry.asStateFlow()

    @Volatile
    private var activeWebSocket: WebSocket? = null
    @Volatile
    private var activeGeneration: Long = 0L
    @Volatile
    private var currentUrl: String? = null
    @Volatile
    private var currentDeviceId: String = ""
    @Volatile
    private var autoReconnectEnabled: Boolean = true
    @Volatile
    private var manualDisconnect: Boolean = false
    @Volatile
    private var lastActivityTimestampMs: Long = 0L
    @Volatile
    private var lastHeartbeatMs: Long? = null
    @Volatile
    private var heartbeatProbeSentAtMs: Long = 0L

    @Volatile
    private var reconnectAttempt = 0
    private var heartbeatJob: Job? = null
    private var reconnectJob: Job? = null
    private var stableResetJob: Job? = null
    private var networkCallbackRegistered = false

    init {
        incomingDispatcherJob = clientScope.launch {
            for (item in incomingQueue) {
                pendingIncomingDepth.updateAndGet { cur -> (cur - 1L).coerceAtLeast(0L) }
                if (item.generation == activeGeneration) {
                    _incomingEvents.emit(item.event)
                    _generationScopedEvents.emit(GenerationScopedRelayEvent(item.generation, item.event))
                }
            }
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            triggerImmediateReconnectIfNeeded(resetBackoff = true)
        }

        override fun onLost(network: Network) {
            if (_connectionState.value == RelayConnectionState.CONNECTED) {
                _lastError.value = "Network connectivity lost. Waiting for network..."
            }
        }
    }

    /**
     * Triggered when network returns or the user brings the app back to foreground.
     * Uses single-flight synchronization so it never opens duplicate sockets.
     */
    fun triggerImmediateReconnectIfNeeded(resetBackoff: Boolean = true) {
        if (isShutdown.get() || !clientScope.isActive) return
        val url = currentUrl
        if (manualDisconnect || !autoReconnectEnabled || url.isNullOrBlank()) return
        val state = _connectionState.value
        if (state == RelayConnectionState.DISCONNECTED ||
            state == RelayConnectionState.ERROR ||
            state == RelayConnectionState.RECONNECTING
        ) {
            synchronized(reconnectLock) {
                if (isShutdown.get()) return
                if (resetBackoff) reconnectAttempt = 0
                reconnectJob?.cancel()
                reconnectJob = clientScope.launch {
                    connectInternal(
                        url = url,
                        deviceId = currentDeviceId,
                        autoReconnect = autoReconnectEnabled,
                        forceReconnect = false,
                        preserveReconnectAttempt = !resetBackoff
                    )
                }
            }
        }
    }

    /**
     * Sends a lightweight protocol heartbeat probe if the relay socket is currently open.
     * Useful when returning from screen-off/background to confirm socket liveness immediately.
     */
    fun sendHeartbeatProbeIfConnected(): Boolean {
        if (!isSocketOpen()) return false
        val now = clockMs()
        val sent = sendText(ProtocolCodec.encodeHeartbeat(now / 1000L))
        if (sent) {
            lastHeartbeatMs = now
            onHeartbeatSent?.invoke()
            publishTelemetry()
        }
        return sent
    }

    /**
     * Called by higher layers (e.g. after relay registration or session handshake completes)
     * to reset the reconnect backoff counter once a connection is proven stable.
     */
    fun notifySessionStable() {
        synchronized(reconnectLock) {
            reconnectAttempt = 0
        }
    }

    internal fun currentReconnectAttempt(): Int = reconnectAttempt

    internal fun computeReconnectDelayMs(
        attemptIndex: Int,
        jitterFactor: Double = jitterProvider()
    ): Long {
        val clampedAttempt = attemptIndex.coerceIn(0, 6)
        val baseMs = min(MAX_BACKOFF_MS, (1_000L shl clampedAttempt))
        val clampedJitter = jitterFactor.coerceIn(0.75, 1.25)
        return (baseMs * clampedJitter).roundToLong().coerceIn(500L, MAX_BACKOFF_MS)
    }

    fun startNetworkMonitoring() {
        if (networkCallbackRegistered) return
        val ctx = context ?: return
        runCatching {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm?.registerNetworkCallback(request, networkCallback)
            networkCallbackRegistered = true
        }
    }

    fun stopNetworkMonitoring() {
        if (!networkCallbackRegistered) return
        val ctx = context ?: return
        runCatching {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(networkCallback)
            networkCallbackRegistered = false
        }
    }

    /**
     * Idempotent connect: if already CONNECTING or CONNECTED to the exact same [url],
     * reuses the existing active socket instead of creating a duplicate connection.
     */
    fun connect(url: String, deviceId: String, autoReconnect: Boolean) {
        if (isShutdown.get() || !clientScope.isActive) return
        clientScope.launch {
            connectInternal(url, deviceId, autoReconnect, forceReconnect = false)
        }
    }

    /**
     * Explicit reconnect requested by user or after URL change.
     */
    fun reconnect(url: String, deviceId: String, autoReconnect: Boolean) {
        if (isShutdown.get() || !clientScope.isActive) return
        clientScope.launch {
            connectInternal(url, deviceId, autoReconnect, forceReconnect = true)
        }
    }

    suspend fun connectSuspending(
        url: String,
        deviceId: String,
        autoReconnect: Boolean,
        forceReconnect: Boolean = false
    ): Boolean {
        if (isShutdown.get() || !clientScope.isActive) return false
        return connectInternal(url, deviceId, autoReconnect, forceReconnect)
    }

    private suspend fun connectInternal(
        url: String,
        deviceId: String,
        autoReconnect: Boolean,
        forceReconnect: Boolean,
        preserveReconnectAttempt: Boolean = false
    ): Boolean = connectionMutex.withLock {
        if (isShutdown.get() || !clientScope.isActive) return@withLock false
        val validation = UrlValidator.validateRelayUrl(
            rawUrl = url,
            allowLocalInsecureWs = allowCleartextBuild,
            allowCleartextBuild = allowCleartextBuild
        )
        if (validation is UrlValidationResult.Invalid) {
            _connectionState.value = RelayConnectionState.ERROR
            _lastError.value = validation.reason
            publishTelemetry()
            return@withLock false
        }
        val validUrl = (validation as UrlValidationResult.Valid)

        val currentState = _connectionState.value
        val sameUrl = currentUrl == validUrl.normalizedUrl
        if (!forceReconnect && sameUrl && activeWebSocket != null &&
            (currentState == RelayConnectionState.CONNECTING || currentState == RelayConnectionState.CONNECTED)
        ) {
            // Idempotent reuse of active connection
            return@withLock false
        }

        currentUrl = validUrl.normalizedUrl
        currentDeviceId = deviceId
        autoReconnectEnabled = autoReconnect
        manualDisconnect = false
        synchronized(reconnectLock) {
            if (!preserveReconnectAttempt) {
                reconnectAttempt = 0
            }
            if (reconnectJob?.isActive == true && !preserveReconnectAttempt) {
                reconnectJob?.cancel()
                reconnectJob = null
            }
        }
        stableResetJob?.cancel()
        stableResetJob = null
        heartbeatJob?.cancel()
        heartbeatJob = null
        heartbeatProbeSentAtMs = 0L

        val previous = activeWebSocket
        activeWebSocket = null
        val gen = generationCounter.incrementAndGet()
        activeGeneration = gen
        previous?.close(1000, "Replacing connection")

        _lastError.value = null
        _connectionState.value = RelayConnectionState.CONNECTING
        publishTelemetry()

        val request = try {
            Request.Builder().url(validUrl.normalizedUrl).build()
        } catch (e: Exception) {
            _connectionState.value = RelayConnectionState.ERROR
            _lastError.value = "Invalid WebSocket URL (${AuthDiagnosticsLogger.safeThrowableReason(e)})"
            return@withLock false
        }

        val listener = createSocketListener(gen)
        activeWebSocket = customSocketFactory?.invoke(request, listener)
            ?: selectOkHttpClient(validUrl.isLocalCleartext).newWebSocket(request, listener)
        true
    }

    private fun createSocketListener(gen: Long): WebSocketListener = object : WebSocketListener() {
        override fun onOpen(webSocket: WebSocket, response: Response) {
            if (!isCurrentSocket(gen, webSocket)) {
                webSocket.close(1000, "Stale socket ignored")
                return
            }
            lastActivityTimestampMs = clockMs()
            heartbeatProbeSentAtMs = 0L
            _lastError.value = null
            _connectionState.value = RelayConnectionState.CONNECTED
            startHeartbeatLoop(gen)
            scheduleStableBackoffReset(gen)
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            if (!isCurrentSocket(gen, webSocket)) return
            val now = clockMs()
            lastActivityTimestampMs = now
            heartbeatProbeSentAtMs = 0L
            receivedCounter.incrementAndGet()
            val parsed = ProtocolCodec.parseIncoming(text, now)
            if (parsed is IncomingRelayEvent.Heartbeat) {
                lastHeartbeatMs = now
            }
            if (parsed is IncomingRelayEvent.Challenge) {
                updateHeartbeatFromServer(
                    gen,
                    parsed.challenge.heartbeatIntervalSec,
                    parsed.challenge.heartbeatTimeoutSec
                )
            }
            if (parsed is IncomingRelayEvent.DeviceRevoked) {
                val matchesLocalIdentity = parsed.deviceId.isBlank() ||
                    currentDeviceId.isBlank() ||
                    parsed.deviceId == currentDeviceId
                if (matchesLocalIdentity) {
                    manualDisconnect = true
                    _lastError.value = "This device was revoked (${parsed.status})."
                }
            }
            publishTelemetry()
            enqueueParsedEvent(gen, parsed)
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            if (!isCurrentSocket(gen, webSocket)) return
            webSocket.close(1000, null)
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
            if (!isCurrentSocket(gen, webSocket)) return
            heartbeatJob?.cancel()
            if (code == 4003) {
                manualDisconnect = true
                _lastError.value = reason.ifBlank { "Device revoked (code 4003)." }
                if (currentDeviceId.isNotBlank()) {
                    enqueueParsedEvent(
                        gen,
                        IncomingRelayEvent.DeviceRevoked(
                            status = "revoked_4003",
                            deviceId = currentDeviceId
                        )
                    )
                }
            }
            if (manualDisconnect) {
                activeWebSocket = null
                _connectionState.value = RelayConnectionState.DISCONNECTED
            } else {
                _lastError.value = reason.ifBlank { "Relay closed connection (code $code)." }
                scheduleReconnectIfEnabled(gen)
                if (activeWebSocket === webSocket) {
                    activeWebSocket = null
                }
            }
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            if (!isCurrentSocket(gen, webSocket)) return
            heartbeatJob?.cancel()
            val responseCode = response?.code
            _lastError.value = if (responseCode != null && responseCode in 300..399) {
                "Blocked unpermitted HTTP redirect (HTTP $responseCode)."
            } else {
                val safeMsg = AuthDiagnosticsLogger.safeThrowableReason(t)
                val httpHint = responseCode?.let { " (HTTP $it)" } ?: ""
                "$safeMsg$httpHint"
            }
            if (manualDisconnect) {
                activeWebSocket = null
                _connectionState.value = RelayConnectionState.DISCONNECTED
            } else {
                scheduleReconnectIfEnabled(gen)
                if (activeWebSocket === webSocket) {
                    activeWebSocket = null
                }
            }
        }
    }

    private fun isCurrentSocket(gen: Long, webSocket: WebSocket): Boolean {
        return gen == activeGeneration && webSocket === activeWebSocket
    }

    private fun enqueueParsedEvent(gen: Long, parsed: IncomingRelayEvent): Boolean {
        if (isShutdown.get() || gen != activeGeneration) return false
        pendingIncomingDepth.incrementAndGet()
        val sendResult = incomingQueue.trySend(QueuedRelayEvent(gen, parsed))
        if (sendResult.isFailure) {
            pendingIncomingDepth.updateAndGet { cur -> (cur - 1L).coerceAtLeast(0L) }
            if (!isShutdown.get() && clientScope.isActive && gen == activeGeneration) {
                incomingOverflowCounter.incrementAndGet()
                publishTelemetry()
                AuthDiagnosticsLogger.error(
                    event = "incoming_queue_overflow",
                    fields = mapOf(
                        "event_type" to (parsed::class.simpleName ?: "unknown"),
                        "generation" to gen,
                        "capacity" to BOUNDED_INCOMING_QUEUE_CAPACITY
                    )
                )
                _lastError.value = "Inbound message queue saturated — resetting connection."
                evictSocketAndReconnect(gen, "Inbound queue overflow")
            } else {
                AuthDiagnosticsLogger.error(
                    event = "incoming_queue_closed",
                    fields = mapOf(
                        "event_type" to (parsed::class.simpleName ?: "unknown"),
                        "generation" to gen
                    )
                )
            }
            return false
        }
        return true
    }

    internal fun enqueueParsedEventForTest(
        event: IncomingRelayEvent,
        generation: Long = activeGeneration
    ): Boolean {
        if (isShutdown.get()) return false
        pendingIncomingDepth.incrementAndGet()
        val sendResult = incomingQueue.trySend(QueuedRelayEvent(generation, event))
        if (sendResult.isFailure) {
            pendingIncomingDepth.updateAndGet { cur -> (cur - 1L).coerceAtLeast(0L) }
            return false
        }
        return true
    }

    internal fun pendingIncomingCount(): Long = pendingIncomingDepth.get()
    internal fun overflowCount(): Long = incomingOverflowCounter.get()

    fun currentConnectionGeneration(): Long = activeGeneration

    fun isSocketOpen(): Boolean =
        activeWebSocket != null && _connectionState.value == RelayConnectionState.CONNECTED

    fun queuedBytes(): Long = activeWebSocket?.queueSize() ?: 0L

    fun canAcceptFrame(
        estimatedWireBytes: Int,
        maxQueuedBytes: Long = ProtocolConfig.OKHTTP_MAX_QUEUE_BYTES
    ): Boolean {
        if (estimatedWireBytes > ProtocolConfig.MAX_RELAY_MESSAGE_BYTES) return false
        val ws = activeWebSocket ?: return false
        return ws.queueSize() + estimatedWireBytes <= maxQueuedBytes
    }

    /**
     * Sends a text frame enforcing Render's 65,536-byte limit and OkHttp queue headroom.
     */
    fun sendText(payload: String): Boolean {
        val byteLen = payload.toByteArray(Charsets.UTF_8).size
        if (byteLen > ProtocolConfig.MAX_RELAY_MESSAGE_BYTES) {
            _lastError.value = "Blocked outbound frame ($byteLen bytes > ${ProtocolConfig.MAX_RELAY_MESSAGE_BYTES} byte relay limit)."
            return false
        }
        val ok = synchronized(sendMutex) {
            val ws = activeWebSocket ?: return false
            if (ws.queueSize() + byteLen > ProtocolConfig.OKHTTP_MAX_QUEUE_BYTES) {
                _lastError.value = "Outbound WebSocket queue saturated."
                return false
            }
            ws.send(payload)
        }
        if (ok) {
            sentCounter.incrementAndGet()
            publishTelemetry()
        }
        return ok
    }

    fun disconnect(reason: String = "User disconnected") {
        if (isShutdown.get() || !clientScope.isActive) return
        clientScope.launch { disconnectSuspending(reason) }
    }

    suspend fun disconnectSuspending(reason: String = "User disconnected") = connectionMutex.withLock {
        manualDisconnect = true
        synchronized(reconnectLock) {
            reconnectJob?.cancel()
            reconnectJob = null
            reconnectAttempt = 0
        }
        stableResetJob?.cancel()
        stableResetJob = null
        heartbeatJob?.cancel()
        heartbeatJob = null
        heartbeatProbeSentAtMs = 0L
        generationCounter.incrementAndGet()
        activeGeneration = generationCounter.get()
        activeWebSocket?.close(1000, reason)
        activeWebSocket = null
        _connectionState.value = RelayConnectionState.DISCONNECTED
        publishTelemetry()
    }

    fun shutdown() {
        isShutdown.set(true)
        manualDisconnect = true
        stopNetworkMonitoring()
        synchronized(reconnectLock) {
            reconnectJob?.cancel()
            reconnectJob = null
            reconnectAttempt = 0
        }
        stableResetJob?.cancel()
        stableResetJob = null
        heartbeatJob?.cancel()
        heartbeatJob = null
        heartbeatProbeSentAtMs = 0L
        generationCounter.incrementAndGet()
        activeGeneration = generationCounter.get()
        activeWebSocket?.close(1000, "Application shutting down")
        activeWebSocket = null
        incomingQueue.close()
        incomingDispatcherJob.cancel()
        clientJob.cancel()
        _connectionState.value = RelayConnectionState.STOPPED
    }

    /**
     * Performs a real, isolated WebSocket test against [url], waiting for handshake + optional auth_challenge.
     */
    suspend fun testConnection(url: String): RelayTestResult {
        if (isShutdown.get() || !clientScope.isActive) {
            return RelayTestResult(false, 0L, "Relay client is shut down.")
        }
        val validation = UrlValidator.validateRelayUrl(
            rawUrl = url,
            allowLocalInsecureWs = allowCleartextBuild,
            allowCleartextBuild = allowCleartextBuild
        )
        if (validation is UrlValidationResult.Invalid) {
            return RelayTestResult(false, 0L, validation.reason)
        }
        val validUrl = validation as UrlValidationResult.Valid

        val startMs = System.currentTimeMillis()
        val deferred = CompletableDeferred<RelayTestResult>()
        val request = try {
            Request.Builder().url(validUrl.normalizedUrl).build()
        } catch (e: Exception) {
            return RelayTestResult(false, 0L, "Malformed URL (${AuthDiagnosticsLogger.safeThrowableReason(e)})")
        }

        var opened = false
        var openedLatencyMs = 0L
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                opened = true
                openedLatencyMs = System.currentTimeMillis() - startMs
                clientScope.launch {
                    delay(2500)
                    if (!deferred.isCompleted) {
                        deferred.complete(
                            RelayTestResult(
                                success = true,
                                latencyMs = openedLatencyMs,
                                summary = "WebSocket handshake succeeded (${openedLatencyMs} ms). No immediate challenge received within 2.5s."
                            )
                        )
                        webSocket.close(1000, "Connection test complete")
                    }
                }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                val parsed = ProtocolCodec.parseIncoming(text)
                val latency = System.currentTimeMillis() - startMs
                if (parsed is IncomingRelayEvent.Challenge && !deferred.isCompleted) {
                    deferred.complete(
                        RelayTestResult(
                            success = true,
                            latencyMs = latency,
                            summary = "Connected (${latency} ms). Challenge received: heartbeat ${parsed.challenge.heartbeatIntervalSec}s / timeout ${parsed.challenge.heartbeatTimeoutSec}s.",
                            challengeReceived = parsed.challenge
                        )
                    )
                    webSocket.close(1000, "Challenge verified")
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                if (!deferred.isCompleted) {
                    val code = response?.code
                    val summary = if (code != null && code in 300..399) {
                        "Blocked unpermitted HTTP redirect (HTTP $code)."
                    } else {
                        val codeHint = code?.let { " (HTTP $it)" } ?: ""
                        "Connection failed$codeHint: ${AuthDiagnosticsLogger.safeThrowableReason(t)}"
                    }
                    deferred.complete(
                        RelayTestResult(
                            success = false,
                            latencyMs = System.currentTimeMillis() - startMs,
                            summary = summary
                        )
                    )
                }
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                if (!deferred.isCompleted) {
                    deferred.complete(
                        RelayTestResult(
                            success = opened,
                            latencyMs = System.currentTimeMillis() - startMs,
                            summary = if (opened) "Connected and closed cleanly ($code)." else "Closed before open ($code): $reason"
                        )
                    )
                }
            }
        }
        val testSocket = customSocketFactory?.invoke(request, listener)
            ?: selectOkHttpClient(validUrl.isLocalCleartext).newWebSocket(request, listener)

        val result = withTimeoutOrNull(12_000L) { deferred.await() }
        if (result == null) {
            testSocket.cancel()
            return RelayTestResult(
                success = false,
                latencyMs = System.currentTimeMillis() - startMs,
                summary = "Timed out after 12s waiting for relay response (Render cold start may take longer—try again)."
            )
        }
        return result
    }

    /**
     * Exposed for deterministic heartbeat timeout tests.
     */
    internal fun evaluateHeartbeatTimeout(nowMs: Long, timeoutSec: Int): Boolean {
        val idleMs = nowMs - lastActivityTimestampMs
        return lastActivityTimestampMs > 0L && idleMs > timeoutSec * 1000L
    }

    private fun updateHeartbeatFromServer(gen: Long, intervalSec: Int, timeoutSec: Int) {
        if (gen != activeGeneration) return
        val current = _heartbeatConfig.value
        if (current.first != intervalSec || current.second != timeoutSec) {
            _heartbeatConfig.value = intervalSec to timeoutSec
            if (_connectionState.value == RelayConnectionState.CONNECTED) {
                startHeartbeatLoop(gen)
            }
        }
    }

    private fun scheduleStableBackoffReset(gen: Long) {
        if (isShutdown.get() || !clientScope.isActive) return
        stableResetJob?.cancel()
        stableResetJob = clientScope.launch {
            delay(STABLE_CONNECTION_WINDOW_MS)
            if (isActive && !isShutdown.get() && gen == activeGeneration && _connectionState.value == RelayConnectionState.CONNECTED) {
                notifySessionStable()
            }
        }
    }

    private fun startHeartbeatLoop(gen: Long) {
        if (isShutdown.get() || !clientScope.isActive) return
        heartbeatJob?.cancel()
        heartbeatJob = clientScope.launch {
            while (isActive && !isShutdown.get() && gen == activeGeneration && _connectionState.value == RelayConnectionState.CONNECTED) {
                val (intervalSec, timeoutSec) = _heartbeatConfig.value
                delay(intervalSec * 1000L)
                if (isShutdown.get() || gen != activeGeneration || _connectionState.value != RelayConnectionState.CONNECTED) break

                val now = clockMs()
                if (evaluateHeartbeatTimeout(now, timeoutSec)) {
                    // Distinguish Android Doze/background coroutine delay from a genuinely dead socket:
                    // Send a live probe first and grant a bounded grace window before evicting.
                    val probeSentAt = heartbeatProbeSentAtMs
                    if (probeSentAt == 0L) {
                        val probed = sendText(ProtocolCodec.encodeHeartbeat(now / 1000L))
                        if (!probed) {
                            _lastError.value = "Heartbeat probe failed."
                            evictSocketAndReconnect(gen, "Heartbeat probe failed")
                            break
                        }
                        heartbeatProbeSentAtMs = now
                        lastHeartbeatMs = now
                        onHeartbeatSent?.invoke()
                        publishTelemetry()
                        val graceMs = min(MAX_HEARTBEAT_PROBE_GRACE_MS, (intervalSec * 1000L) / 2L)
                            .coerceAtLeast(MIN_HEARTBEAT_PROBE_GRACE_MS)
                        delay(graceMs)
                        if (isShutdown.get() || gen != activeGeneration || _connectionState.value != RelayConnectionState.CONNECTED) break
                        if (lastActivityTimestampMs >= probeSentAt.coerceAtLeast(now)) {
                            heartbeatProbeSentAtMs = 0L
                            continue
                        }
                    }
                    _lastError.value = "Heartbeat timeout (${timeoutSec}s exceeded)."
                    evictSocketAndReconnect(gen, "Heartbeat timeout")
                    break
                }

                val sent = sendText(ProtocolCodec.encodeHeartbeat(now / 1000L))
                if (!sent) {
                    _lastError.value = "Failed to send heartbeat."
                    evictSocketAndReconnect(gen, "Heartbeat send failed")
                    break
                } else {
                    lastHeartbeatMs = now
                    onHeartbeatSent?.invoke()
                    publishTelemetry()
                }
            }
        }
    }

    private fun evictSocketAndReconnect(gen: Long, reason: String) {
        if (isShutdown.get() || gen != activeGeneration) return
        val stale = activeWebSocket
        activeWebSocket = null
        stale?.close(1001, reason)
        scheduleReconnectIfEnabled(gen)
    }

    private fun scheduleReconnectIfEnabled(failedGen: Long) {
        if (isShutdown.get() || failedGen != activeGeneration) return
        stableResetJob?.cancel()
        stableResetJob = null
        if (manualDisconnect || !autoReconnectEnabled) {
            _connectionState.value = RelayConnectionState.ERROR
            return
        }
        val url = currentUrl ?: run {
            _connectionState.value = RelayConnectionState.DISCONNECTED
            return
        }
        synchronized(reconnectLock) {
            if (isShutdown.get() || failedGen != activeGeneration) return
            // Prevent duplicate simultaneous reconnect loops for the same socket generation
            if (reconnectJob?.isActive == true && _connectionState.value == RelayConnectionState.RECONNECTING) {
                return
            }
            if (reconnectAttempt >= MAX_CONSECUTIVE_RECONNECT_ATTEMPTS) {
                _lastError.value = "Connection service unavailable after $MAX_CONSECUTIVE_RECONNECT_ATTEMPTS attempts."
                _connectionState.value = RelayConnectionState.ERROR
                return
            }
            val attemptIndex = reconnectAttempt
            reconnectAttempt = attemptIndex + 1
            val backoffMs = computeReconnectDelayMs(attemptIndex)
            _connectionState.value = RelayConnectionState.RECONNECTING
            reconnectJob?.cancel()
            reconnectJob = clientScope.launch {
                delay(backoffMs)
                if (!isShutdown.get() && !manualDisconnect && autoReconnectEnabled && failedGen == activeGeneration) {
                    connectInternal(
                        url = url,
                        deviceId = currentDeviceId,
                        autoReconnect = autoReconnectEnabled,
                        forceReconnect = true,
                        preserveReconnectAttempt = true
                    )
                }
            }
        }
    }

    private fun publishTelemetry() {
        _telemetry.value = RelayTelemetrySnapshot(
            sentCount = sentCounter.get(),
            receivedCount = receivedCounter.get(),
            lastHeartbeatMs = lastHeartbeatMs,
            activeGeneration = activeGeneration,
            overflowCount = incomingOverflowCounter.get()
        )
    }

    companion object {
        internal const val BOUNDED_INCOMING_QUEUE_CAPACITY = 2048
        internal const val INCOMING_SHARED_BUFFER_CAPACITY = 64
        internal const val MAX_BACKOFF_MS = 30_000L
        internal const val MAX_CONSECUTIVE_RECONNECT_ATTEMPTS = 12
        internal const val STABLE_CONNECTION_WINDOW_MS = 15_000L
        internal const val MIN_HEARTBEAT_PROBE_GRACE_MS = 3_000L
        internal const val MAX_HEARTBEAT_PROBE_GRACE_MS = 10_000L
    }
}
