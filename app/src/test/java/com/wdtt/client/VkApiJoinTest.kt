package com.wdtt.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class VkApiJoinTest {
    @Test
    fun okEndpointAcceptsOnlyKnownHosts() {
        assertEquals("https://calls.okcdn.ru/fb.do", VkApiJoin.okEndpoint("https://calls.okcdn.ru/"))
        assertEquals("https://api.ok.ru/fb.do", VkApiJoin.okEndpoint("https://api.ok.ru"))
        // Чужой или пустой хост — запасной адрес, а не что прислали.
        assertEquals("https://calls.okcdn.ru/fb.do", VkApiJoin.okEndpoint("https://evil.example/"))
        assertEquals("https://calls.okcdn.ru/fb.do", VkApiJoin.okEndpoint("http://calls.okcdn.ru/"))
        assertEquals("https://calls.okcdn.ru/fb.do", VkApiJoin.okEndpoint(""))
        assertEquals("https://calls.okcdn.ru/fb.do", VkApiJoin.okEndpoint("https://okcdn.ru.evil.example/"))
    }

    @Test
    fun scrubRemovesTokens() {
        val token = "\$uumk4Qa9pmeRw72Bo4hzvloCFFknnv6UZ8XZW2YlEuHNu4t6Q9izt41pdbtJfP"
        val msg = """100 PARAM : Invalid parameter session_data value : [{"auth_token":"$token"}]"""
        val out = VkApiJoin.scrub(msg)
        assertFalse(out.contains("uumk4Qa9"))
        assertEquals("""100 PARAM : Invalid parameter session_data value : [{"auth_token":"<…>"}]""", out)
    }

    @Test
    fun ipv4FromResolverBecomesInetAddress() {
        val addr = AppDnsResolver.ipv4ToInet(0x4D58_0808L) // 77.88.8.8
        assertEquals("77.88.8.8", addr.hostAddress)
        assertEquals("255.0.0.1", AppDnsResolver.ipv4ToInet(0xFF00_0001L).hostAddress)
    }
}
