package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.IncomingRelayEvent
import com.example.protocol.ProtocolCodec
import com.example.protocol.ProtocolConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RelayAndDeviceManagementTest {

    private lateinit var context: Context
    private lateinit var db: Remote296Database
    private lateinit var testScope: CoroutineScope

    private class FakeWebSocket(
        val id: Int,
        private val req: Request,
        val listener: WebSocketListener
    ) : WebSocket {
        val sentMessages = CopyOnWriteArrayList<String>()
        var closedCode: Int? = null
        var closedReason: String? = null
        var cancelled: Boolean = false

        override fun request(): Request = req
        override fun queueSize(): Long = 0L
        override fun send(text: String): Boolean {
            if (closedCode != null || cancelled) return false
            sentMessages.add(text)
            return true
        }
        override fun send(bytes: ByteString): Boolean = !cancelled && closedCode == null
        override fun close(code: Int, reason: String?): Boolean {
            closedCode = code
            closedReason = reason
            return true
        }
        override fun cancel() {
            cancelled = true
        }

        fun simulateOpen() {
            val response = Response.Builder()
                .request(req)
                .protocol(Protocol.HTTP_1_1)
                .code(101)
                .message("Switching Protocols")
                .build()
            listener.onOpen(this, response)
        }

        fun simulateMessage(text: String) {
            listener.onMessage(this, text)
        }

        fun simulateFailure(msg: String) {
            listener.onFailure(this, RuntimeException(msg), null)
        }

        fun simulateClosed(code: Int = 1000, reason: String = "closed") {
            listener.onClosed(this, code, reason)
        }
    }

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        testScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
    }

    @After
    fun tearDown() {
        db.close()
        testScope.cancel()
    }

    @Test
    fun `device list parsing and Room storage deduplicate strictly by stable deviceId`() = runBlocking {
        val raw = """
            {
              "type": "device_list",
              "devices": [
                {"device_id": "pc-alpha", "device_name": "Workstation Old", "platform": "windows", "online": false, "paired": false},
                {"device_id": " pc-alpha ", "device_name": "Workstation New", "platform": "windows", "online": true, "paired": true},
                {"device_id": "pc-beta", "device_name": "Studio PC", "platform": "windows", "online": true, "paired": false}
              ]
            }
        """.trimIndent()
        val parsed = ProtocolCodec.parseIncoming(raw) as IncomingRelayEvent.DeviceList
        assertEquals(2, parsed.devices.size)
        val alpha = parsed.devices.first { it.deviceId == "pc-alpha" }
        assertEquals("Workstation New", alpha.name)
        assertTrue(alpha.isOnline)
        assertTrue(alpha.isPaired)

        // Room upsert preserves single row per primary key deviceId
        db.deviceDao().upsertDevices(
            listOf(
                DeviceEntity("pc-alpha", "Old Name", "windows", false, false, 100L),
                DeviceEntity("pc-alpha", "Updated Name", "windows", true, true, 200L)
            )
        )
        val stored = db.deviceDao().observeDevices().first()
        assertEquals(1, stored.size)
        assertEquals("Updated Name", stored.first().name)
    }

    @Test
    fun `repeated and concurrent Connect taps prevent duplicate WebSockets and reuse existing socket`() = runBlocking {
        val createdSockets = CopyOnWriteArrayList<FakeWebSocket>()
        val counter = AtomicInteger(0)

        val client = RelayWebSocketClient(
            context = context,
            scope = testScope,
            customSocketFactory = { req, listener ->
                FakeWebSocket(counter.incrementAndGet(), req, listener).also { createdSockets.add(it) }
            }
        )

        val url = ProtocolConfig.DEFAULT_RELAY_URL
        val results = (1..5).map {
            async { client.connectSuspending(url, "and-device-1", autoReconnect = true) }
        }.awaitAll()

        // Exactly one socket should have been created across 5 concurrent Connect taps
        assertEquals(1, createdSockets.size)
        assertEquals(1, results.count { it })
        assertEquals(RelayConnectionState.CONNECTING, client.connectionState.value)

        // Open socket, then tap Connect again with same URL -> must reuse existing socket
        createdSockets.first().simulateOpen()
        assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)

        val secondAttempt = client.connectSuspending(url, "and-device-1", autoReconnect = true)
        assertFalse(secondAttempt)
        assertEquals(1, createdSockets.size)

        client.shutdown()
    }

    @Test
    fun `stale WebSocket callbacks from replaced generation are completely ignored`() = runBlocking {
        val createdSockets = CopyOnWriteArrayList<FakeWebSocket>()
        val counter = AtomicInteger(0)

        val client = RelayWebSocketClient(
            context = context,
            scope = testScope,
            customSocketFactory = { req, listener ->
                FakeWebSocket(counter.incrementAndGet(), req, listener).also { createdSockets.add(it) }
            }
        )

        val url = ProtocolConfig.DEFAULT_RELAY_URL
        client.connectSuspending(url, "and-device-1", autoReconnect = true)
        val socket1 = createdSockets[0]
        socket1.simulateOpen()
        assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)

        // Force reconnect -> creates socket2 (generation 2) and closes socket1
        client.connectSuspending(url, "and-device-1", autoReconnect = true, forceReconnect = true)
        assertEquals(2, createdSockets.size)
        val socket2 = createdSockets[1]
        assertEquals(1000, socket1.closedCode)
        socket2.simulateOpen()
        assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)

        val receivedBefore = client.telemetry.value.receivedCount

        // Stale socket1 emits failure, close, and message -> MUST NOT change state or telemetry
        socket1.simulateMessage("""{"type":"heartbeat","server_time":1700000010}""")
        socket1.simulateFailure("stale socket dropped")
        socket1.simulateClosed(1006, "stale close")

        assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)
        assertEquals(receivedBefore, client.telemetry.value.receivedCount)

        // Active socket2 message IS processed
        socket2.simulateMessage("""{"type":"heartbeat","server_time":1700000020}""")
        assertEquals(receivedBefore + 1, client.telemetry.value.receivedCount)
        assertNotNull(client.telemetry.value.lastHeartbeatMs)

        client.shutdown()
    }

    @Test
    fun `manual disconnect stops reconnect scheduling and cleanly closes socket`() = runBlocking {
        val createdSockets = CopyOnWriteArrayList<FakeWebSocket>()
        val counter = AtomicInteger(0)

        val client = RelayWebSocketClient(
            context = context,
            scope = testScope,
            customSocketFactory = { req, listener ->
                FakeWebSocket(counter.incrementAndGet(), req, listener).also { createdSockets.add(it) }
            }
        )

        client.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, "and-device-1", autoReconnect = true)
        val socket1 = createdSockets[0]
        socket1.simulateOpen()
        assertEquals(RelayConnectionState.CONNECTED, client.connectionState.value)

        // Simulate failure with autoReconnect enabled -> enters RECONNECTING
        socket1.simulateFailure("transient network drop")
        assertEquals(RelayConnectionState.RECONNECTING, client.connectionState.value)

        // User taps Disconnect -> transitions to DISCONNECTED and cancels reconnect job
        client.disconnectSuspending("User requested disconnect")
        assertEquals(RelayConnectionState.DISCONNECTED, client.connectionState.value)
        assertEquals(1, createdSockets.size)

        client.shutdown()
    }

    @Test
    fun `heartbeat timeout evaluator detects expired idle interval and respects active traffic`() = runBlocking {
        val createdSockets = CopyOnWriteArrayList<FakeWebSocket>()
        val counter = AtomicInteger(0)

        val client = RelayWebSocketClient(
            context = context,
            scope = testScope,
            customSocketFactory = { req, listener ->
                FakeWebSocket(counter.incrementAndGet(), req, listener).also { createdSockets.add(it) }
            }
        )

        client.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, "and-device-1", autoReconnect = false)
        val socket = createdSockets[0]
        socket.simulateOpen()

        val now = System.currentTimeMillis()
        assertFalse(client.evaluateHeartbeatTimeout(now + 10_000L, timeoutSec = 60))
        assertTrue(client.evaluateHeartbeatTimeout(now + 65_000L, timeoutSec = 60))

        client.shutdown()
    }

    @Test
    fun `relay enforces Render 65536 byte frame limit on both outbound and incoming messages`() = runBlocking {
        val createdSockets = CopyOnWriteArrayList<FakeWebSocket>()
        val client = RelayWebSocketClient(
            context = context,
            scope = testScope,
            customSocketFactory = { req, listener ->
                FakeWebSocket(1, req, listener).also { createdSockets.add(it) }
            }
        )

        client.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, "and-device-1", autoReconnect = false)
        createdSockets[0].simulateOpen()

        // Valid small message succeeds
        assertTrue(client.sendText(ProtocolCodec.encodeHeartbeat(1700000000L)))
        assertEquals(1, createdSockets[0].sentMessages.size)

        // Oversized outbound message (> 65,536 bytes) is blocked before hitting WebSocket
        val oversizedOutbound = "x".repeat(ProtocolConfig.MAX_RELAY_MESSAGE_BYTES + 1)
        assertFalse(client.sendText(oversizedOutbound))
        assertEquals(1, createdSockets[0].sentMessages.size)
        assertTrue(client.lastError.value?.contains("65536") == true)

        // Oversized incoming message (> 65,536 bytes) is rejected by ProtocolCodec
        val oversizedIncoming = """{"type":"error","code":"message_too_large","message":"${"a".repeat(ProtocolConfig.MAX_RELAY_MESSAGE_BYTES)}"}"""
        val parsed = ProtocolCodec.parseIncoming(oversizedIncoming)
        assertTrue(parsed is IncomingRelayEvent.RelayError)
        assertEquals("frame_too_large", (parsed as IncomingRelayEvent.RelayError).code)

        client.shutdown()
    }

    @Test
    fun `v2 disconnect, revoke_device, unpair_device, and connect_rejected frames parse accurately`() {
        val disc = ProtocolCodec.parseIncoming("""{"type":"disconnect","sender_id":"pc-1","target_id":"apk-1","reason":"client_disconnect"}""")
        assertTrue(disc is IncomingRelayEvent.DisconnectedByPeer)
        assertEquals("client_disconnect", (disc as IncomingRelayEvent.DisconnectedByPeer).reason)

        val rev = ProtocolCodec.parseIncoming("""{"type":"revoke_device","status":"revoked","device_id":"apk-1"}""")
        assertTrue(rev is IncomingRelayEvent.DeviceRevoked)
        assertEquals("apk-1", (rev as IncomingRelayEvent.DeviceRevoked).deviceId)

        val unpair = ProtocolCodec.parseIncoming("""{"type":"unpair_device","pc_id":"pc-1","apk_id":"apk-1","status":"unpaired"}""")
        assertTrue(unpair is IncomingRelayEvent.DeviceUnpaired)
        assertEquals("pc-1", (unpair as IncomingRelayEvent.DeviceUnpaired).pcId)

        val rej = ProtocolCodec.parseIncoming("""{"type":"connect_rejected","pc_id":"pc-1","reason":"pc_busy"}""")
        assertTrue(rej is IncomingRelayEvent.ConnectRejected)
        assertEquals("pc_busy", (rej as IncomingRelayEvent.ConnectRejected).reason)
    }
}
