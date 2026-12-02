package com.wdtt.client

import org.junit.Assert.assertEquals
import org.junit.Test

class ReplaceHashListTest {
    private val a = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    private val b = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
    private val c = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
    private val n1 = "NEW1NEW1NEW1NEW1NEW1NEW1NEW1NEW1NEW1NEW1NEW"
    private val n2 = "NEW2NEW2NEW2NEW2NEW2NEW2NEW2NEW2NEW2NEW2NEW"

    @Test
    fun deadAreReplacedInPlace() {
        assertEquals("$n1,$b,$n2", SettingsStore.replaceHashList("$a,$b,$c", listOf(a, c), listOf(n1, n2)))
    }

    @Test
    fun missingFreshRemovesDead() {
        assertEquals("$n1,$b", SettingsStore.replaceHashList("$a,$b,$c", listOf(a, c), listOf(n1)))
        assertEquals(b, SettingsStore.replaceHashList("$a,$b", listOf(a), emptyList()))
    }

    @Test
    fun untouchedWhenNoDeadPresent() {
        assertEquals("$a, $b", SettingsStore.replaceHashList("$a, $b", listOf(c), listOf(n1)))
    }

    @Test
    fun fullLinksAreMatched() {
        val link = "https://vk.com/call/join/$a"
        assertEquals("$n1,$b", SettingsStore.replaceHashList("$link,$b", listOf(a), listOf(n1)))
    }
}
