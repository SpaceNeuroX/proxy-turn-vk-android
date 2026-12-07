package com.wdtt.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BypassRoutesTest {

    private fun ip(s: String): Long =
        s.split('.').fold(0L) { acc, o -> (acc shl 8) or o.toLong() }

    /** Non-domain path of buildAllowedIps: parseRules → parseRule → complementCidrs. */
    private fun allowedFor(raw: String): List<Ipv4Cidr> =
        BypassRoutes.complementCidrs(
            BypassRoutes.parseRules(raw).flatMap { BypassRoutes.parseRule(it)!! }
        )

    private fun List<Ipv4Cidr>.covers(addr: String): Boolean =
        any { it.contains(Ipv4Cidr(ip(addr), 32)) }

    /** Rule that buildAllowedIps reports as unresolved: neither IP/CIDR nor domain. */
    private fun assertUnresolved(rule: String) {
        assertNull(rule, BypassRoutes.parseRule(rule))
        assertFalse(rule, BypassRoutes.hasDomainRules(rule))
    }

    @Test
    fun cidrPrefixIsPreserved() {
        for (rule in listOf("192.168.0.0/24", "10.0.0.0/8", "192.168.0.1/24", "1.2.3.4/32", "0.0.0.0/0")) {
            assertEquals(listOf(rule), BypassRoutes.parseRules(rule))
        }
        assertEquals(listOf("192.168.0.0/24"), BypassRoutes.parseRules("  192.168.0.0/24  "))
    }

    @Test
    fun cidrParsesToNetwork() {
        assertEquals(listOf(Ipv4Cidr(ip("192.168.0.0"), 24)), BypassRoutes.parseRule("192.168.0.0/24"))
        assertEquals(listOf(Ipv4Cidr(ip("192.168.0.0"), 24)), BypassRoutes.parseRule("192.168.0.1/24"))
        assertEquals(listOf(Ipv4Cidr(ip("10.0.0.0"), 8)), BypassRoutes.parseRule("10.0.0.0/8"))
        assertEquals(listOf(Ipv4Cidr(ip("1.2.3.4"), 32)), BypassRoutes.parseRule("1.2.3.4/32"))
        assertEquals(listOf(Ipv4Cidr(ip("1.2.3.4"), 32)), BypassRoutes.parseRule("1.2.3.4"))
    }

    @Test
    fun malformedCidrIsNotTruncatedToHost() {
        val invalidCidrs = listOf(
            "192.168.0.0/33",
            "192.168.0.0/99",
            "192.168.0.0/-1",
            "192.168.0.0/",
            "192.168.0.0/x",
            "10.0.0.0/8.",
            "10.0.0.0/+8",
            "192.168.0.0/24.",
        )
        for (rule in invalidCidrs) {
            val normalized = BypassRoutes.parseRules(rule)
            assertEquals(rule, listOf(rule), normalized)
            assertUnresolved(normalized.single())
        }
        for (rule in listOf("+10.0.0.1", "10.+0.0.0/8", "+10.0.*.*")) {
            val normalized = BypassRoutes.parseRules(rule)
            assertEquals(rule, 1, normalized.size)
            assertUnresolved(normalized.single())
        }
    }

    @Test
    fun urlPathsNormalizeToHost() {
        assertEquals(listOf("example.com"), BypassRoutes.parseRules("example.com/path"))
        assertEquals(listOf("example.com"), BypassRoutes.parseRules("example.com/a/b"))
        assertEquals(listOf("*.example.com"), BypassRoutes.parseRules("*.example.com/foo"))
        assertEquals(listOf("example.com"), BypassRoutes.parseRules("https://example.com/ru"))
        assertEquals(listOf("example.com"), BypassRoutes.parseRules("http://example.com/path"))
        assertEquals(listOf("example.com"), BypassRoutes.parseRules("HTTPS://example.com"))
        assertEquals(listOf("example.com"), BypassRoutes.parseRules("https://user@example.com:8443/x?q=1"))
        assertEquals(listOf("example.com"), BypassRoutes.parseRules("https://example.com./"))
        assertEquals(listOf("192.168.*.*"), BypassRoutes.parseRules("192.168.*.*/16"))
    }

    @Test
    fun commentsWhitespaceDuplicatesAndTrailingDot() {
        val raw = """
            # full-line comment
              example.com  # trailing comment
            example.com.
            example.com/path

            10.0.0.0/8
            10.0.0.0/8 # same again
        """.trimIndent()
        assertEquals(listOf("example.com", "10.0.0.0/8"), BypassRoutes.parseRules(raw))
    }

    @Test
    fun cidrSubtractsWholeSubnetLikeWildcard() {
        val cidr = allowedFor("192.168.0.0/24")
        assertEquals(allowedFor("192.168.0.*"), cidr)
        for (last in 0..255) {
            assertFalse("192.168.0.$last", cidr.covers("192.168.0.$last"))
        }
        assertTrue(cidr.covers("192.168.1.1"))
        assertTrue(cidr.covers("192.167.255.254"))
        assertTrue(cidr.covers("8.8.8.8"))
        // Host-bits form excludes the same /24.
        assertEquals(cidr, allowedFor("192.168.0.1/24"))
    }

    @Test
    fun hostRuleStillExcludesOnlyOneAddress() {
        val host = allowedFor("192.168.0.0/32")
        assertEquals(allowedFor("192.168.0.0"), host)
        assertFalse(host.covers("192.168.0.0"))
        assertTrue(host.covers("192.168.0.1"))
    }

    @Test
    fun hasDomainRulesIgnoresCidr() {
        assertFalse(BypassRoutes.hasDomainRules("192.168.0.0/24"))
        assertFalse(BypassRoutes.hasDomainRules("10.0.0.0/8\n1.2.3.4"))
        assertTrue(BypassRoutes.hasDomainRules("example.com/path"))
        assertTrue(BypassRoutes.hasDomainRules("192.168.0.0/24\nhttps://example.com/ru"))
        val all = BypassRoutes.parseRule("0.0.0.0/0")
        assertNotNull(all)
        assertTrue(BypassRoutes.complementCidrs(all!!).isEmpty())
    }
}
