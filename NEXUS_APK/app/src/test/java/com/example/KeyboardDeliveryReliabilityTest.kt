package com.example

import com.example.protocol.AgentProtocolRouter
import com.example.protocol.JsonWire
import com.example.protocol.ProtocolConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyboardDeliveryReliabilityTest {

    @Test
    fun `encodeAgentRequestJson preserves spaces consecutive spaces long runs and Unicode`() {
        val samples = listOf(
            "hello world",
            "hello  world",
            "hello123Hello uuuuuuuuuuuuuuu1234",
            "one two three four five",
            "ABC 123 xyz",
            "hello-world_test@example.com",
            "café 🚀 naive"
        )
        for (sample in samples) {
            val json = AgentProtocolRouter.encodeAgentRequestJson(
                requestId = "req-kbd-${sample.hashCode()}",
                sessionId = "sess-1",
                action = ProtocolConfig.InnerAction.KEYBOARD_TYPE,
                payload = mapOf(
                    "text" to sample,
                    "interval_sec" to 0.0,
                    "expected_hwnd" to 12345L
                )
            )
            val parsed = JsonWire.parseObject(json)!!
            @Suppress("UNCHECKED_CAST")
            val payload = parsed["payload"] as Map<String, Any?>
            assertEquals(ProtocolConfig.InnerAction.KEYBOARD_TYPE, parsed["action"])
            assertEquals(sample, payload["text"])
            assertTrue(json.contains("\"interval_sec\":0.0"))
        }
    }
}
