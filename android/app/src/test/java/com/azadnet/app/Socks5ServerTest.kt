package com.azadnet.app

import com.azadnet.app.vpn.Socks5Server
import com.azadnet.app.vpn.TunnelStream
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Collections
import java.util.concurrent.LinkedBlockingQueue

class Socks5ServerTest {

    /** Fake tunnel: canned responses per "host:port". */
    private class FakeStream(private val canned: List<ByteArray> = emptyList()) : TunnelStream {
        val written = Collections.synchronizedList(ArrayList<ByteArray>())
        private val q = LinkedBlockingQueue<ByteArray>()
        private val closed = java.util.concurrent.atomic.AtomicBoolean(false)
        init {
            canned.forEach { q.add(it) }
        }
        override suspend fun read(): ByteArray? {
            val v = q.poll(2, java.util.concurrent.TimeUnit.SECONDS)
            return if (v == null || v.isEmpty() || closed.get()) null else v
        }
        override fun write(b: ByteArray) {
            written.add(b)
        }
        override fun close() {
            // LinkedBlockingQueue rejects null elements: use an empty sentinel
            // to wake any parked reader and signal EOF.
            closed.set(true)
            q.offer(ByteArray(0))
        }
    }

    private fun startServer(): Pair<Socks5Server, (String, Int) -> FakeStream> {
        val created = Collections.synchronizedList(ArrayList<FakeStream>())
        lateinit var server: Socks5Server
        server = Socks5Server({ host, port ->
            FakeStream(listOf("HTTP/1.1 200 OK\r\n\r\n$host:$port".toByteArray())).also { created.add(it) }
        })
        server.start()
        return server to { _, _ -> created.last() }
    }

    @Test
    fun connectBridgesThroughTunnel() {
        val (server, _) = startServer()
        try {
            Socket("127.0.0.1", server.port).use { s ->
                val ins = s.getInputStream()
                val outs = s.getOutputStream()
                // greeting
                outs.write(byteArrayOf(5, 1, 0))
                outs.flush()
                assertEquals(5, ins.read())
                assertEquals(0, ins.read())
                // CONNECT example.com:80
                val req = byteArrayOf(5, 1, 0, 3, 11) + "example.com".toByteArray() +
                    byteArrayOf(0, 80)
                outs.write(req)
                outs.flush()
                val reply = ByteArray(10)
                var off = 0
                while (off < 10) {
                    val r = ins.read(reply, off, 10 - off)
                    if (r < 0) break
                    off += r
                }
                assertEquals(5, reply[0].toInt())
                assertEquals(0, reply[1].toInt()) // succeeded
                // read the bridged payload
                val buf = ByteArray(256)
                val n = ins.read(buf)
                assertTrue(n > 0)
                val got = String(buf, 0, n)
                assertTrue("got: $got", got.contains("example.com:80"))
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun connectRefusedMapsToReply05() {
        val server = Socks5Server({ _, _ -> throw java.io.IOException("tunnel down") })
        server.start()
        try {
            Socket("127.0.0.1", server.port).use { s ->
                val ins = s.getInputStream()
                val outs = s.getOutputStream()
                outs.write(byteArrayOf(5, 1, 0)); outs.flush()
                assertEquals(5, ins.read()); ins.read()
                val req = byteArrayOf(5, 1, 0, 1, 1, 2, 3, 4, 0, 80)
                outs.write(req); outs.flush()
                val reply = ByteArray(10)
                var off = 0
                while (off < 10) {
                    val r = ins.read(reply, off, 10 - off)
                    if (r < 0) break
                    off += r
                }
                assertEquals(5, reply[1].toInt()) // connection refused
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun dnsOverUdpIsResolvedAndAaaaZeroed() {
        // Build a DNS query for example.com.
        val qname = byteArrayOf(7) + "example".toByteArray() + byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0)
        val query = byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) + qname + byteArrayOf(0, 1, 0, 1)

        // Fake DNS response with one AAAA answer.
        val aaaaRdata = ByteArray(16) { 7 }
        val answer = byteArrayOf(0xC0.toByte(), 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16) + aaaaRdata
        val dnsResp = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0) + qname +
            byteArrayOf(0, 28, 0, 1) + answer

        var openedHost = ""
        var openedPort = 0
        val framed = byteArrayOf((dnsResp.size shr 8).toByte(), (dnsResp.size and 0xFF).toByte()) + dnsResp
        val server = Socks5Server({ host, port ->
            openedHost = host
            openedPort = port
            FakeStream(listOf(framed))
        })
        server.start()
        try {
            // 1) Deterministic: the logic path, called directly.
            val header = byteArrayOf(0, 0, 0, 1, 8, 8, 8, 8, 0, 53)
            val direct = server.handleUdp(header + query)
            assertNotNull("handleUdp dropped DNS (lastError=${server.lastError})", direct)
            val body = direct!!.copyOfRange(10, direct.size)
            assertEquals("8.8.8.8", openedHost)
            assertEquals(53, openedPort)
            assertTrue("AAAA not zeroed", body.copyOfRange(body.size - 16, body.size).all { it == 0.toByte() })

            // 2) Through the real UDP socket, the way hev-socks5-tunnel sends.
            val ds = DatagramSocket()
            ds.soTimeout = 3000
            val pkt = header + query
            ds.send(DatagramPacket(pkt, pkt.size, InetSocketAddress("127.0.0.1", server.udpPort)))
            val buf = ByteArray(2048)
            val resp = DatagramPacket(buf, buf.size)
            ds.receive(resp)
            assertNull("udp loop error: ${server.lastError}", server.lastError)
            val data = buf.copyOfRange(0, resp.length)
            assertEquals(0, data[2].toInt()) // FRAG
            ds.close()
        } finally {
            server.stop()
        }
    }

    @Test
    fun nonDnsUdpIsDropped() {
        val server = Socks5Server({ _, _ -> FakeStream() })
        server.start()
        try {
            val header = byteArrayOf(0, 0, 0, 1, 1, 1, 1, 1, 0x01, 0xBB.toByte()) // :443
            val out = server.handleUdp(header + byteArrayOf(1, 2, 3))
            assertNull(out)
        } finally {
            server.stop()
        }
    }

    @Test
    fun zeroAaaaLeavesOtherRecords() {
        val qname = byteArrayOf(3) + "abc".toByteArray() + byteArrayOf(0)
        val question = qname + byteArrayOf(0, 28, 0, 1)
        val rdata = ByteArray(16) { 9 }
        val answer = byteArrayOf(0xC0.toByte(), 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16) + rdata
        val msg = byteArrayOf(0, 1, 0x80.toByte(), 0, 0, 1, 0, 1, 0, 0, 0, 0) + question + answer
        val out = Socks5Server.zeroAaaa(msg)
        assertTrue(out.copyOfRange(out.size - 16, out.size).all { it == 0.toByte() })
        // header/question untouched
        assertArrayEquals(msg.copyOfRange(0, 12 + question.size), out.copyOfRange(0, 12 + question.size))
    }

    @Test
    fun readExactWorks() {
        val ins = ByteArrayInputStream(byteArrayOf(1, 2, 3, 4))
        assertArrayEquals(byteArrayOf(1, 2), Socks5Server.readExact(ins, 2))
        assertArrayEquals(byteArrayOf(3, 4), Socks5Server.readExact(ins, 2))
    }
}
