package com.azadnet.app.vpn

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Minimal IPv4/TCP/UDP packet parsing and building for the TUN loop
 * (the user-space side of AzadVpnService).
 */
object Packet {

    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10

    data class Ip(
        val headerLen: Int,
        val totalLength: Int,
        val protocol: Int,
        val src: Int,
        val dst: Int,
        val payload: ByteArray,
    )

    data class Tcp(
        val srcPort: Int,
        val dstPort: Int,
        val seq: Long,
        val ack: Long,
        val flags: Int,
        val window: Int,
        val headerLen: Int,
        val payload: ByteArray,
    )

    data class Udp(val srcPort: Int, val dstPort: Int, val payload: ByteArray)

    fun parseIp(raw: ByteArray): Ip {
        if (raw.size < 20) throw IllegalArgumentException("ip: short")
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val verIhl = b.get(0).toInt() and 0xFF
        if ((verIhl ushr 4) != 4) throw IllegalArgumentException("ip: not v4")
        val ihl = (verIhl and 0x0F) * 4
        if (ihl < 20 || raw.size < ihl) throw IllegalArgumentException("ip: bad ihl")
        val total = b.getShort(2).toInt() and 0xFFFF
        val proto = b.get(9).toInt() and 0xFF
        val src = b.getInt(12)
        val dst = b.getInt(16)
        val payloadLen = (if (total in 20..raw.size) total else raw.size) - ihl
        val payload = raw.copyOfRange(ihl, ihl + payloadLen)
        return Ip(ihl, total, proto, src, dst, payload)
    }

    fun parseTcp(seg: ByteArray): Tcp {
        if (seg.size < 20) throw IllegalArgumentException("tcp: short")
        val b = ByteBuffer.wrap(seg).order(ByteOrder.BIG_ENDIAN)
        val srcPort = b.getShort(0).toInt() and 0xFFFF
        val dstPort = b.getShort(2).toInt() and 0xFFFF
        val seq = b.getInt(4).toLong() and 0xFFFFFFFFL
        val ack = b.getInt(8).toLong() and 0xFFFFFFFFL
        val dataOff = ((b.get(12).toInt() and 0xFF) ushr 4) * 4
        val flags = b.get(13).toInt() and 0xFF
        val window = b.getShort(14).toInt() and 0xFFFF
        if (dataOff < 20 || seg.size < dataOff) throw IllegalArgumentException("tcp: bad doff")
        val payload = seg.copyOfRange(dataOff, seg.size)
        return Tcp(srcPort, dstPort, seq, ack, flags, window, dataOff, payload)
    }

    fun parseUdp(seg: ByteArray): Udp {
        if (seg.size < 8) throw IllegalArgumentException("udp: short")
        val b = ByteBuffer.wrap(seg).order(ByteOrder.BIG_ENDIAN)
        val srcPort = b.getShort(0).toInt() and 0xFFFF
        val dstPort = b.getShort(2).toInt() and 0xFFFF
        return Udp(srcPort, dstPort, seg.copyOfRange(8, seg.size))
    }

    /** Standard Internet checksum over the given bytes. */
    fun checksum(data: ByteArray, start: Int = 0, end: Int = data.size, initial: Long = 0L): Int {
        var sum = initial
        var i = start
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    private fun ipHeader(proto: Int, src: Int, dst: Int, payloadLen: Int): ByteArray {
        val h = ByteArray(20)
        val b = ByteBuffer.wrap(h).order(ByteOrder.BIG_ENDIAN)
        b.put(0, 0x45)
        b.putShort(2, (20 + payloadLen).toShort())
        b.put(8, 64)
        b.put(9, proto.toByte())
        b.putInt(12, src)
        b.putInt(16, dst)
        val csum = checksum(h)
        b.putShort(10, csum.toShort())
        return h
    }

    /** Builds a full IPv4+TCP packet (device <- us). */
    fun buildTcp(
        srcIp: Int, dstIp: Int,
        srcPort: Int, dstPort: Int,
        seq: Long, ack: Long, flags: Int,
        payload: ByteArray = ByteArray(0),
    ): ByteArray {
        val tcp = ByteArray(20 + payload.size)
        val b = ByteBuffer.wrap(tcp).order(ByteOrder.BIG_ENDIAN)
        b.putShort(0, srcPort.toShort())
        b.putShort(2, dstPort.toShort())
        b.putInt(4, seq.toInt())
        b.putInt(8, ack.toInt())
        b.put(12, ((20 / 4) shl 4).toByte())
        b.put(13, flags.toByte())
        b.putShort(14, 65535.toShort())
        // pseudo-header checksum
        var sum = 0L
        sum += ((srcIp ushr 16) and 0xFFFF).toLong()
        sum += (srcIp and 0xFFFF).toLong()
        sum += ((dstIp ushr 16) and 0xFFFF).toLong()
        sum += (dstIp and 0xFFFF).toLong()
        sum += PROTO_TCP.toLong()
        sum += tcp.size.toLong()
        val csum = checksum(tcp, initial = sum)
        b.putShort(16, csum.toShort())
        System.arraycopy(payload, 0, tcp, 20, payload.size)
        return ipHeader(PROTO_TCP, srcIp, dstIp, tcp.size) + tcp
    }

    /** Builds a full IPv4+UDP packet (device <- us). */
    fun buildUdp(
        srcIp: Int, dstIp: Int,
        srcPort: Int, dstPort: Int,
        payload: ByteArray,
    ): ByteArray {
        val udp = ByteArray(8 + payload.size)
        val b = ByteBuffer.wrap(udp).order(ByteOrder.BIG_ENDIAN)
        b.putShort(0, srcPort.toShort())
        b.putShort(2, dstPort.toShort())
        b.putShort(4, udp.size.toShort())
        System.arraycopy(payload, 0, udp, 8, payload.size)
        var sum = 0L
        sum += ((srcIp ushr 16) and 0xFFFF).toLong()
        sum += (srcIp and 0xFFFF).toLong()
        sum += ((dstIp ushr 16) and 0xFFFF).toLong()
        sum += (dstIp and 0xFFFF).toLong()
        sum += PROTO_UDP.toLong()
        sum += udp.size.toLong()
        val csum = checksum(udp, initial = sum)
        b.putShort(6, (if (csum == 0) 0xFFFF else csum).toShort())
        return ipHeader(PROTO_UDP, srcIp, dstIp, udp.size) + udp
    }

    fun ipToString(ip: Int): String =
        "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

    fun ipFromString(s: String): Int {
        val parts = s.split(".")
        require(parts.size == 4) { "bad ip: $s" }
        return parts.fold(0) { acc, p -> (acc shl 8) or (p.toInt() and 0xFF) }
    }
}
