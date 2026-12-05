package com.azadnet.app

import com.azadnet.app.vpn.Packet
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PacketTest {

    @Test
    fun ipStringRoundTrip() {
        val ip = Packet.ipFromString("198.18.0.1")
        assertEquals("198.18.0.1", Packet.ipToString(ip))
    }

    @Test
    fun buildAndParseTcp() {
        val src = Packet.ipFromString("10.111.222.2")
        val dst = Packet.ipFromString("1.2.3.4")
        val payload = "hello".toByteArray()
        val pkt = Packet.buildTcp(src, dst, 12345, 443, seq = 1000, ack = 2000, flags = Packet.PSH or Packet.ACK, payload = payload)

        val ip = Packet.parseIp(pkt)
        assertEquals(Packet.PROTO_TCP, ip.protocol)
        assertEquals(src, ip.src)
        assertEquals(dst, ip.dst)

        val tcp = Packet.parseTcp(ip.payload)
        assertEquals(12345, tcp.srcPort)
        assertEquals(443, tcp.dstPort)
        assertEquals(1000L, tcp.seq)
        assertEquals(2000L, tcp.ack)
        assertEquals(Packet.PSH or Packet.ACK, tcp.flags)
        assertArrayEquals(payload, tcp.payload)
    }

    @Test
    fun tcpChecksumIsValid() {
        // Build a packet and verify the checksum field validates as correct
        // when recomputed over the segment with zeroed checksum + pseudo-header.
        val pkt = Packet.buildTcp(
            Packet.ipFromString("10.0.0.1"), Packet.ipFromString("8.8.8.8"),
            1111, 80, 1, 2, Packet.SYN or Packet.ACK,
        )
        val ip = Packet.parseIp(pkt)
        val seg = ip.payload.copyOf()
        val stored = ((seg[16].toInt() and 0xFF) shl 8) or (seg[17].toInt() and 0xFF)
        seg[16] = 0
        seg[17] = 0
        var sum = 0L
        sum += ((ip.src ushr 16) and 0xFFFF).toLong() + (ip.src and 0xFFFF).toLong()
        sum += ((ip.dst ushr 16) and 0xFFFF).toLong() + (ip.dst and 0xFFFF).toLong()
        sum += Packet.PROTO_TCP.toLong() + seg.size.toLong()
        val recomputed = Packet.checksum(seg, initial = sum)
        assertEquals(stored, recomputed)
    }

    @Test
    fun ipHeaderChecksumValid() {
        val pkt = Packet.buildUdp(
            Packet.ipFromString("10.0.0.1"), Packet.ipFromString("8.8.8.8"),
            5353, 53, "dns".toByteArray(),
        )
        val hdr = pkt.copyOfRange(0, 20)
        val stored = ((hdr[10].toInt() and 0xFF) shl 8) or (hdr[11].toInt() and 0xFF)
        hdr[10] = 0
        hdr[11] = 0
        assertEquals(stored, Packet.checksum(hdr))
    }

    @Test
    fun buildAndParseUdp() {
        val src = Packet.ipFromString("10.111.222.2")
        val dst = Packet.ipFromString("8.8.8.8")
        val payload = byteArrayOf(1, 2, 3, 4)
        val pkt = Packet.buildUdp(src, dst, 50000, 53, payload)
        val ip = Packet.parseIp(pkt)
        assertEquals(Packet.PROTO_UDP, ip.protocol)
        val udp = Packet.parseUdp(ip.payload)
        assertEquals(50000, udp.srcPort)
        assertEquals(53, udp.dstPort)
        assertArrayEquals(payload, udp.payload)
    }

    @Test
    fun parseRejectsGarbage() {
        try {
            Packet.parseIp(ByteArray(10))
            throw AssertionError("expected failure")
        } catch (expected: IllegalArgumentException) {
        }
        try {
            Packet.parseTcp(ByteArray(4))
            throw AssertionError("expected failure")
        } catch (expected: IllegalArgumentException) {
        }
    }
}
