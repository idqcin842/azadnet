package com.azadnet.app

import com.azadnet.app.vpn.NetStack
import com.azadnet.app.vpn.Packet
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class NetStackTest {

    private class FakeStream(val canned: List<ByteArray> = emptyList()) : NetStack.Stream {
        val written = Collections.synchronizedList(ArrayList<ByteArray>())
        private val q = LinkedBlockingQueue<ByteArray?>()
        var closed = false

        init {
            canned.forEach { q.add(it) }
        }

        override suspend fun read(): ByteArray? = q.poll(2, TimeUnit.SECONDS)

        override fun write(b: ByteArray) {
            written.add(b)
        }

        override fun close() {
            closed = true
            q.add(null)
        }
    }

    private class Harness {
        val out = Collections.synchronizedList(ArrayList<ByteArray>())
        val streams = Collections.synchronizedList(ArrayList<FakeStream>())
        lateinit var stack: NetStack

        init {
            stack = NetStack(
                writeTun = { out.add(it) },
                openStream = { _, _ -> FakeStream().also { streams.add(it) } },
                scope = CoroutineScope(Dispatchers.IO),
            )
        }
    }

    private fun synPacket(): ByteArray = Packet.buildTcp(
        Packet.ipFromString("10.111.222.2"), Packet.ipFromString("1.2.3.4"),
        40000, 443, seq = 100, ack = 0, flags = Packet.SYN,
    )

    @Test
    fun synGetsSynAck() {
        val h = Harness()
        h.stack.handlePacket(synPacket())
        // The SYN-ACK is sent from the openStream coroutine; wait briefly.
        val pkt = waitFor(h.out) { it.isNotEmpty() }.first()
        val ip = Packet.parseIp(pkt)
        val tcp = Packet.parseTcp(ip.payload)
        assertEquals(Packet.SYN or Packet.ACK, tcp.flags)
        assertEquals(443, tcp.srcPort)
        assertEquals(40000, tcp.dstPort)
        assertEquals(101L, tcp.ack)
    }

    @Test
    fun dataIsForwardedAndAcked() {
        val h = Harness()
        h.stack.handlePacket(synPacket())
        waitFor(h.out) { it.isNotEmpty() }

        val payload = "GET / HTTP/1.1\r\n\r\n".toByteArray()
        h.stack.handlePacket(
            Packet.buildTcp(
                Packet.ipFromString("10.111.222.2"), Packet.ipFromString("1.2.3.4"),
                40000, 443, seq = 101, ack = 5000, flags = Packet.PSH or Packet.ACK, payload = payload,
            )
        )
        val stream = h.streams.first()
        waitFor(stream) { stream.written.isNotEmpty() }
        assertArrayEquals(payload, stream.written.first())

        val ack = waitFor(h.out) { it.size >= 2 }.last()
        val tcp = Packet.parseTcp(Packet.parseIp(ack).payload)
        assertEquals(Packet.ACK, tcp.flags)
        assertEquals(101L + payload.size, tcp.ack)
    }

    @Test
    fun unknownFlowGetsRst() {
        val h = Harness()
        h.stack.handlePacket(
            Packet.buildTcp(
                Packet.ipFromString("10.111.222.2"), Packet.ipFromString("1.2.3.4"),
                40001, 443, seq = 5, ack = 5, flags = Packet.PSH or Packet.ACK, payload = byteArrayOf(1),
            )
        )
        val pkt = waitFor(h.out) { it.isNotEmpty() }.first()
        val tcp = Packet.parseTcp(Packet.parseIp(pkt).payload)
        assertTrue((tcp.flags and Packet.RST) != 0)
    }

    @Test
    fun dnsRewritesARecordsToFakeIps() {
        val h = Harness()
        // Build a minimal DNS response: 1 question (example.com A IN) + 1 A answer.
        val qname = byteArrayOf(7) + "example".toByteArray() + byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0)
        val question = qname + byteArrayOf(0, 1, 0, 1)
        val answer = byteArrayOf(0xC0.toByte(), 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
        val msg = byteArrayOf(0, 1, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0) + question + answer

        val out = h.stack.rewriteDnsARecords(msg)
        // The A rdata is the last 4 bytes; it must now be a fake IP, not 1.2.3.4.
        val fake = out.copyOfRange(out.size - 4, out.size)
        assertTrue(!fake.contentEquals(byteArrayOf(1, 2, 3, 4)))
        val fakeIp = ((fake[0].toInt() and 0xFF) shl 24) or ((fake[1].toInt() and 0xFF) shl 16) or
            ((fake[2].toInt() and 0xFF) shl 8) or (fake[3].toInt() and 0xFF)
        assertEquals("198.18", Packet.ipToString(fakeIp).split(".").take(2).joinToString("."))
    }

    @Test
    fun dnsAaaaAnswersAreZeroed() {
        val h = Harness()
        val qname = byteArrayOf(7) + "example".toByteArray() + byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0)
        val question = qname + byteArrayOf(0, 28, 0, 1) // AAAA IN
        val rdata = ByteArray(16) { 1 } // some real-looking IPv6
        val answer = byteArrayOf(0xC0.toByte(), 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16) + rdata
        val msg = byteArrayOf(0, 1, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0) + question + answer
        val out = h.stack.rewriteDnsARecords(msg)
        // The AAAA rdata must be zeroed (::) so clients fail over to IPv4.
        assertTrue(out.copyOfRange(out.size - 16, out.size).all { it == 0.toByte() })
    }

    @Test
    fun ipv6PacketsAreDropped() {
        val h = Harness()
        // A minimal IPv6 header (version nibble 6) — must be silently dropped.
        val raw = ByteArray(40).also { it[0] = 0x60 }
        h.stack.handlePacket(raw)
        Thread.sleep(150)
        assertTrue(h.out.isEmpty())
    }

    private fun <T> waitFor(target: T, timeoutMs: Long = 3000, cond: (T) -> Boolean): T {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cond(target)) return target
            Thread.sleep(20)
        }
        throw AssertionError("condition not met within ${timeoutMs}ms")
    }
}
