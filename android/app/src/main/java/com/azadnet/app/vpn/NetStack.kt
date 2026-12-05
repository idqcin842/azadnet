package com.azadnet.app.vpn

import com.azadnet.app.net.FrameCodec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Minimal user-space TCP/IP stack for the TUN interface:
 *  - outbound TCP connections are bridged to tunnel byte streams
 *  - DNS (UDP/53) is resolved remotely over TCP-DNS through the tunnel and
 *    answered with fake IPs (198.18.0.0/15) so hostnames stay end-to-end
 *  - everything else is dropped
 */
class NetStack(
    private val writeTun: (ByteArray) -> Unit,
    private val openStream: (host: String, port: Int) -> Stream,
    private val scope: CoroutineScope,
) {

    interface Stream {
        suspend fun read(): ByteArray?
        fun write(b: ByteArray)
        fun close()
    }

    /** The address assigned to the TUN interface (packets from the device). */
    var deviceIp: Int = Packet.ipFromString("10.111.222.2")
    var dnsUpstream: String = "8.8.8.8"

    private val conns = ConcurrentHashMap<String, TcpConn>()
    private val fakeToHost = ConcurrentHashMap<Int, String>()
    private val hostToFake = ConcurrentHashMap<String, Int>()
    private val fakeIpNext = AtomicInteger(1) // 198.18.0.1, 198.18.0.2, ...

    private fun allocFakeIp(host: String): Int {
        hostToFake[host]?.let { return it }
        val ip = FAKE_BASE + fakeIpNext.getAndIncrement()
        fakeToHost[ip] = host
        hostToFake[host] = ip
        return ip
    }

    // ------------------------------------------------------------- input

    fun handlePacket(raw: ByteArray) {
        val ip = try {
            Packet.parseIp(raw)
        } catch (e: Exception) {
            return
        }
        when (ip.protocol) {
            Packet.PROTO_TCP -> handleTcp(ip)
            Packet.PROTO_UDP -> handleUdp(ip)
            else -> Unit
        }
    }

    private fun handleTcp(ip: Packet.Ip) {
        val tcp = try {
            Packet.parseTcp(ip.payload)
        } catch (e: Exception) {
            return
        }
        val key = "${Packet.ipToString(ip.src)}:${tcp.srcPort}>${Packet.ipToString(ip.dst)}:${tcp.dstPort}"

        if ((tcp.flags and Packet.SYN) != 0 && (tcp.flags and Packet.ACK) == 0) {
            // New connection (or retransmitted SYN).
            val existing = conns[key]
            if (existing != null) {
                existing.sendAckOrSynAck()
                return
            }
            val conn = TcpConn(key, ip.src, tcp.srcPort, ip.dst, tcp.dstPort)
            conns[key] = conn
            conn.onSyn(tcp)
            return
        }

        val conn = conns[key] ?: run {
            // Unknown flow with data/ack: politely reset.
            sendRst(ip.src, tcp.srcPort, ip.dst, tcp.dstPort, tcp.ack)
            return
        }
        when {
            (tcp.flags and Packet.RST) != 0 -> {
                conns.remove(key)
                conn.abort()
            }
            (tcp.flags and Packet.FIN) != 0 -> conn.onFin(tcp)
            tcp.payload.isNotEmpty() -> conn.onData(tcp)
            else -> conn.onAck(tcp)
        }
    }

    private fun handleUdp(ip: Packet.Ip) {
        val udp = try {
            Packet.parseUdp(ip.payload)
        } catch (e: Exception) {
            return
        }
        if (udp.dstPort != 53) return // DNS only
        val query = udp.payload
        scope.launch(Dispatchers.IO) {
            try {
                val answered = resolveViaTunnel(query)
                val out = Packet.buildUdp(
                    ip.dst, ip.src, udp.dstPort, udp.srcPort, answered
                )
                writeTun(out)
            } catch (e: Exception) {
                // drop: the app will retry
            }
        }
    }

    /** Runs a DNS query over TCP-DNS through the tunnel and rewrites A records. */
    suspend fun resolveViaTunnel(query: ByteArray): ByteArray {
        val stream = openStream(dnsUpstream, 53)
        try {
            stream.write(byteArrayOf((query.size shr 8).toByte(), query.size.toByte()) + query)
            // Read the 2-byte length prefix then the message.
            var buf = ByteArray(0)
            while (buf.size < 2 || buf.size < 2 + ((buf[0].toInt() and 0xFF) shl 8 or (buf[1].toInt() and 0xFF))) {
                val chunk = stream.read() ?: throw IOException("dns: truncated")
                buf += chunk
                if (buf.size > 65535 + 2) throw IOException("dns: too large")
            }
            val msgLen = (buf[0].toInt() and 0xFF) shl 8 or (buf[1].toInt() and 0xFF)
            val msg = buf.copyOfRange(2, 2 + msgLen)
            return rewriteDnsARecords(msg)
        } finally {
            stream.close()
        }
    }

    /**
     * Replaces A-record addresses with fake IPs and remembers the mapping.
     * Only answer records are rewritten; the question name is parsed to learn
     * the hostname (single-question queries, the normal case).
     */
    fun rewriteDnsARecords(msg: ByteArray): ByteArray {
        if (msg.size < 12) return msg
        val out = msg.copyOf()
        val qdCount = ((msg[4].toInt() and 0xFF) shl 8) or (msg[5].toInt() and 0xFF)
        val anCount = ((msg[6].toInt() and 0xFF) shl 8) or (msg[7].toInt() and 0xFF)
        var pos = 12
        var host = ""
        repeat(qdCount) {
            val (name, next) = readName(msg, pos)
            if (host.isEmpty()) host = name
            pos = next + 4 // skip QTYPE QCLASS
        }
        repeat(anCount) {
            val (_, afterName) = readName(out, pos)
            pos = afterName
            if (pos + 10 > out.size) return out
            val type = ((out[pos].toInt() and 0xFF) shl 8) or (out[pos + 1].toInt() and 0xFF)
            val rdLen = ((out[pos + 8].toInt() and 0xFF) shl 8) or (out[pos + 9].toInt() and 0xFF)
            val rdPos = pos + 10
            if (type == 1 && rdLen == 4 && rdPos + 4 <= out.size && host.isNotEmpty()) {
                val fake = allocFakeIp(host)
                out[rdPos] = ((fake ushr 24) and 0xFF).toByte()
                out[rdPos + 1] = ((fake ushr 16) and 0xFF).toByte()
                out[rdPos + 2] = ((fake ushr 8) and 0xFF).toByte()
                out[rdPos + 3] = (fake and 0xFF).toByte()
            }
            if (type == 28 && rdLen == 16 && rdPos + 16 <= out.size) {
                // AAAA: answer :: so clients fail over to the (faked) A record
                // instantly instead of trying real IPv6 outside the tunnel.
                for (i in 0 until 16) out[rdPos + i] = 0
            }
            pos = rdPos + rdLen
        }
        return out
    }

    private fun readName(msg: ByteArray, start: Int): Pair<String, Int> {
        val sb = StringBuilder()
        var pos = start
        var jumped = false
        var end = start
        while (pos < msg.size) {
            val len = msg[pos].toInt() and 0xFF
            when {
                len == 0 -> {
                    pos++
                    if (!jumped) end = pos
                    return sb.toString().trimEnd('.') to end
                }
                len and 0xC0 == 0xC0 -> {
                    if (pos + 1 >= msg.size) break
                    val ptr = ((len and 0x3F) shl 8) or (msg[pos + 1].toInt() and 0xFF)
                    if (!jumped) {
                        end = pos + 2
                        jumped = true
                    }
                    pos = ptr
                }
                else -> {
                    if (pos + 1 + len > msg.size) break
                    if (sb.isNotEmpty()) sb.append('.')
                    sb.append(String(msg, pos + 1, len, Charsets.US_ASCII))
                    pos += 1 + len
                }
            }
        }
        return sb.toString().trimEnd('.') to (if (jumped) end else pos)
    }

    // ------------------------------------------------------------- TCP conns

    private fun sendRst(srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, ack: Long) {
        writeTun(
            Packet.buildTcp(srcIp, dstIp, srcPort, dstPort, ack, 0, Packet.RST or Packet.ACK)
        )
    }

    inner class TcpConn(
        val key: String,
        val clientIp: Int,
        val clientPort: Int,
        val serverIp: Int,
        val serverPort: Int,
    ) {
        private val lock = Object()
        private val initialSeq = (System.nanoTime() and 0x7FFFFFFF).toLong()

        @Volatile var sndNxt = initialSeq
        @Volatile var sndUna = initialSeq
        @Volatile var rcvNxt = 0L
        @Volatile var peerWnd = 65535
        @Volatile private var stream: Stream? = null
        @Volatile private var dead = false

        private fun host(): String = fakeToHost[serverIp] ?: Packet.ipToString(serverIp)

        fun onSyn(tcp: Packet.Tcp) {
            rcvNxt = tcp.seq + 1
            scope.launch(Dispatchers.IO) {
                try {
                    val s = openStream(host(), serverPort)
                    stream = s
                    if (dead) {
                        s.close()
                        return@launch
                    }
                    sendSegment(ByteArray(0), Packet.SYN or Packet.ACK)
                    readLoop(s)
                } catch (e: Exception) {
                    sendRst(serverIp, serverPort, clientIp, clientPort, rcvNxt)
                    conns.remove(key)
                }
            }
        }

        private suspend fun readLoop(s: Stream) {
            try {
                while (true) {
                    val chunk = s.read() ?: break
                    if (chunk.isEmpty()) continue
                    sendSegment(chunk, Packet.PSH or Packet.ACK)
                }
                sendSegment(ByteArray(0), Packet.FIN or Packet.ACK)
            } catch (e: Exception) {
                // connection died; if the device cares it will retry
            } finally {
                dead = true
                conns.remove(key)
                try {
                    s.close()
                } catch (ignored: Exception) {
                }
            }
        }

        fun onData(tcp: Packet.Tcp) {
            peerWnd = tcp.window
            if (tcp.seq != rcvNxt) {
                // out-of-order or duplicate: ask again for rcvNxt
                sendAck()
                return
            }
            val s = stream ?: return
            try {
                s.write(tcp.payload)
                rcvNxt += tcp.payload.size
                sendAck()
            } catch (e: Exception) {
                abort()
            }
        }

        fun onAck(tcp: Packet.Tcp) {
            peerWnd = tcp.window
            if (tcp.ack > sndUna) sndUna = tcp.ack
            synchronized(lock) { lock.notifyAll() }
        }

        fun onFin(tcp: Packet.Tcp) {
            rcvNxt = tcp.seq + 1
            sendAck()
            abort()
        }

        fun abort() {
            dead = true
            conns.remove(key)
            try {
                stream?.close()
            } catch (ignored: Exception) {
            }
            synchronized(lock) { lock.notifyAll() }
        }

        fun sendAckOrSynAck() {
            if (stream == null) {
                sendSegment(ByteArray(0), Packet.SYN or Packet.ACK)
            } else {
                sendAck()
            }
        }

        fun sendAck() = sendSegment(ByteArray(0), Packet.ACK, force = true)

        /**
         * Sends a segment, honoring the peer window (with a bounded wait).
         * SYN/FIN consume one sequence number.
         */
        private fun sendSegment(payload: ByteArray, flags: Int, force: Boolean = false) {
            if (dead && !force) return
            synchronized(lock) {
                val consume = payload.size + (if ((flags and Packet.SYN) != 0) 1 else 0) +
                    (if ((flags and Packet.FIN) != 0) 1 else 0)
                if (!force && consume > 0) {
                    var waited = 0
                    while (!dead && sndNxt + consume - sndUna > peerWnd && waited < 10_000) {
                        try {
                            lock.wait(500)
                        } catch (ignored: InterruptedException) {
                        }
                        waited += 500
                    }
                    if (sndNxt + consume - sndUna > peerWnd) {
                        abort()
                        return
                    }
                }
                writeTun(
                    Packet.buildTcp(
                        serverIp, clientIp, serverPort, clientPort,
                        sndNxt, rcvNxt, flags, payload
                    )
                )
                sndNxt += consume
            }
        }
    }

    companion object {
        private val FAKE_BASE: Int = 0xC6120000.toInt() // 198.18.0.0
    }
}

/** Adapts a tunnel session to the NetStack stream interface. */
fun com.azadnet.app.net.TunnelSession.asStream(): NetStack.Stream = object : NetStack.Stream {
    override suspend fun read(): ByteArray? = this@asStream.read()
    override fun write(b: ByteArray) = this@asStream.write(b)
    override fun close() = this@asStream.close()
}
