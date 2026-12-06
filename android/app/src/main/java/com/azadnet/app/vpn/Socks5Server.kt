package com.azadnet.app.vpn

import kotlinx.coroutines.runBlocking
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/**
 * A bidirectional byte stream to one remote target (a sealed tunnel session).
 * The production implementation is TunnelSession; tests use fakes.
 */
interface TunnelStream {
    suspend fun read(): ByteArray?
    fun write(b: ByteArray)
    fun close()
}

/**
 * Minimal SOCKS5 server (RFC 1928) on localhost. The official
 * hev-socks5-tunnel tun2socks (used by Orbot/SagerNet) drives it:
 *
 *   TUN -> hev-socks5-tunnel -> SOCKS5 CONNECT -> TunnelStream -> Worker -> target
 *
 * UDP: only DNS (port 53) is served — via TCP-DNS through the tunnel to the
 * upstream resolver, with AAAA answers zeroed so clients fail over to IPv4
 * instantly. Other UDP (QUIC etc.) is dropped and clients fall back to TCP.
 */
class Socks5Server(
    private val open: (host: String, port: Int) -> TunnelStream,
    private val dnsUpstream: String = "8.8.8.8",
) {
    @Volatile
    var port: Int = 0
        private set

    @Volatile
    var udpPort: Int = 0
        private set

    private val running = AtomicBoolean(false)
    private var server: ServerSocket? = null
    private var udp: DatagramSocket? = null

    fun start() {
        check(running.compareAndSet(false, true)) { "already started" }
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress("127.0.0.1", 0))
        server = ss
        port = ss.localPort

        val ds = DatagramSocket(null)
        ds.reuseAddress = true
        ds.bind(InetSocketAddress("127.0.0.1", 0))
        udp = ds
        udpPort = ds.localPort

        Thread({
            while (running.get()) {
                try {
                    val s = ss.accept()
                    Thread({ handleTcp(s) }, "socks5-conn").apply { isDaemon = true; start() }
                } catch (e: Exception) {
                    if (running.get()) Thread.sleep(100)
                }
            }
        }, "socks5-accept").apply { isDaemon = true; start() }

        Thread({ udpLoop(ds) }, "socks5-udp").apply { isDaemon = true; start() }
    }

    fun stop() {
        running.set(false)
        try {
            server?.close()
        } catch (ignored: Exception) {
        }
        try {
            udp?.close()
        } catch (ignored: Exception) {
        }
    }

    // ------------------------------------------------------------- TCP

    private fun handleTcp(sock: Socket) {
        try {
            sock.use { s ->
                s.tcpNoDelay = true
                val ins = s.getInputStream()
                val outs = s.getOutputStream()

                // Greeting: VER NMETHODS METHODS... -> VER METHOD(0x00)
                val g = readExact(ins, 2)
                if ((g[0].toInt() and 0xFF) != 5) return
                readExact(ins, g[1].toInt() and 0xFF)
                outs.write(byteArrayOf(5, 0))
                outs.flush()

                // Request: VER CMD RSV ATYP ADDR PORT
                val req = readExact(ins, 4)
                if ((req[0].toInt() and 0xFF) != 5) return
                val cmd = req[1].toInt() and 0xFF
                when (val atyp = req[3].toInt() and 0xFF) {
                    1 -> { /* IPv4 below */ }
                    3 -> { /* domain below */ }
                    else -> {
                        reply(outs, 0x08) // address type not supported
                        return
                    }
                }
                val host = when (req[3].toInt() and 0xFF) {
                    1 -> {
                        val a = readExact(ins, 4)
                        "${a[0].toInt() and 0xFF}.${a[1].toInt() and 0xFF}.${a[2].toInt() and 0xFF}.${a[3].toInt() and 0xFF}"
                    }
                    else -> {
                        val n = readExact(ins, 1)[0].toInt() and 0xFF
                        String(readExact(ins, n), Charsets.US_ASCII)
                    }
                }
                val pb = readExact(ins, 2)
                val port = ((pb[0].toInt() and 0xFF) shl 8) or (pb[1].toInt() and 0xFF)

                when (cmd) {
                    1 -> connect(s, ins, outs, host, port)
                    3 -> udpAssociate(s, ins, outs)
                    else -> reply(outs, 0x07) // command not supported
                }
            }
        } catch (ignored: Exception) {
            // hev reconnects; per-connection failures are not fatal
        }
    }

    private fun connect(s: Socket, ins: InputStream, outs: OutputStream, host: String, port: Int) {
        val stream = try {
            open(host, port)
        } catch (e: Exception) {
            reply(outs, 0x05) // connection refused
            return
        }
        reply(outs, 0x00)

        // stream -> socket
        val pump = Thread({
            try {
                runBlocking {
                    while (true) {
                        val chunk = stream.read() ?: break
                        if (chunk.isNotEmpty()) {
                            outs.write(chunk)
                            outs.flush()
                        }
                    }
                }
            } catch (ignored: Exception) {
            } finally {
                try {
                    s.shutdownOutput()
                } catch (ignored: Exception) {
                }
            }
        }, "socks5-pump").apply { isDaemon = true; start() }

        // socket -> stream
        try {
            val buf = ByteArray(32 * 1024)
            while (true) {
                val n = ins.read(buf)
                if (n <= 0) break
                stream.write(buf.copyOf(n))
            }
        } catch (ignored: Exception) {
        } finally {
            try {
                stream.close()
            } catch (ignored: Exception) {
            }
            try {
                pump.join(3000)
            } catch (ignored: Exception) {
            }
        }
    }

    private fun udpAssociate(sock: Socket, ins: InputStream, outs: OutputStream) {
        val ip = byteArrayOf(127, 0, 0, 1)
        outs.write(
            byteArrayOf(5, 0, 0, 1) + ip +
                byteArrayOf(((udpPort shr 8) and 0xFF).toByte(), (udpPort and 0xFF).toByte())
        )
        outs.flush()
        // Hold the control connection open until the client closes it.
        try {
            val buf = ByteArray(1024)
            while (ins.read(buf) >= 0) {
                // drain
            }
        } catch (ignored: Exception) {
        }
    }

    private fun reply(outs: OutputStream, rep: Int) {
        // VER REP RSV ATYP(1) BND.ADDR BND.PORT
        outs.write(byteArrayOf(5, rep.toByte(), 0, 1, 0, 0, 0, 0, 0, 0))
        outs.flush()
    }

    // ------------------------------------------------------------- UDP (DNS only)

    @Volatile
    internal var lastError: Throwable? = null

    private fun udpLoop(ds: DatagramSocket) {
        val buf = ByteArray(64 * 1024)
        while (running.get()) {
            try {
                val pkt = DatagramPacket(buf, buf.size)
                ds.receive(pkt)
                val data = pkt.data.copyOfRange(pkt.offset, pkt.offset + pkt.length)
                val addr = pkt.address
                val rport = pkt.port
                try {
                    val out = handleUdp(data) ?: continue
                    ds.send(DatagramPacket(out, out.size, addr, rport))
                } catch (t: Throwable) {
                    lastError = t
                }
            } catch (e: Exception) {
                if (running.get()) Thread.sleep(50)
            }
        }
    }

    /**
     * Handles one SOCKS5 UDP request packet. Returns the reply packet bytes
     * (request header + payload) or null to drop.
     */
    internal fun handleUdp(data: ByteArray): ByteArray? {
        // RSV(2) FRAG(1) ATYP(1) ADDR PORT(2) DATA
        if (data.size < 10) return null
        if (data[2].toInt() != 0) return null // fragmented: unsupported
        val atyp = data[3].toInt() and 0xFF
        val addrStart = 4
        val addrLen = when (atyp) {
            1 -> 4
            3 -> (data[4].toInt() and 0xFF) + 1
            4 -> 16
            else -> return null
        }
        val headerLen = addrStart + addrLen + 2
        if (data.size < headerLen) return null
        val dstPort = ((data[headerLen - 2].toInt() and 0xFF) shl 8) or (data[headerLen - 1].toInt() and 0xFF)
        if (dstPort != 53) return null // only DNS; everything else falls back to TCP
        val query = data.copyOfRange(headerLen, data.size)
        val resp = resolveDns(query) ?: run {
            com.azadnet.app.data.AppLog.w("dns", "resolve failed (upstream=$dnsUpstream)")
            return null
        }
        val header = data.copyOfRange(0, headerLen)
        header[2] = 0 // FRAG = 0
        return header + resp
    }

    /** Resolves one DNS query over TCP-DNS through the tunnel. */
    internal fun resolveDns(query: ByteArray): ByteArray? {
        return try {
            val s = open(dnsUpstream, 53)
            try {
                s.write(byteArrayOf(((query.size shr 8) and 0xFF).toByte(), (query.size and 0xFF).toByte()) + query)
                val buf = runBlocking {
                    var acc: ByteArray? = null
                    while (true) {
                        val chunk = s.read() ?: break
                        acc = (acc ?: ByteArray(0)) + chunk
                        if (acc.size > 65538) {
                            acc = null
                            break
                        }
                        if (acc.size >= 2 &&
                            acc.size >= 2 + (((acc[0].toInt() and 0xFF) shl 8) or (acc[1].toInt() and 0xFF))
                        ) break
                    }
                    acc
                } ?: return null
                if (buf.size < 2) return null
                val len = ((buf[0].toInt() and 0xFF) shl 8) or (buf[1].toInt() and 0xFF)
                if (buf.size < 2 + len) return null
                zeroAaaa(buf.copyOfRange(2, 2 + len))
            } finally {
                s.close()
            }
        } catch (e: Throwable) {
            lastError = e
            null
        }
    }

    companion object {
        /**
         * Rewrites AAAA rdata to :: in place so clients fail over to the
         * (tunnelled) IPv4 path instantly — no IPv6 can leak.
         */
        internal fun zeroAaaa(msg: ByteArray): ByteArray {
            if (msg.size < 12) return msg
            val qd = ((msg[4].toInt() and 0xFF) shl 8) or (msg[5].toInt() and 0xFF)
            val an = ((msg[6].toInt() and 0xFF) shl 8) or (msg[7].toInt() and 0xFF)
            var pos = 12
            repeat(qd) {
                pos = skipName(msg, pos) + 4
                if (pos > msg.size) return msg
            }
            repeat(an) {
                val start = pos
                pos = skipName(msg, pos)
                if (pos + 10 > msg.size) return msg
                val type = ((msg[pos].toInt() and 0xFF) shl 8) or (msg[pos + 1].toInt() and 0xFF)
                val rdLen = ((msg[pos + 8].toInt() and 0xFF) shl 8) or (msg[pos + 9].toInt() and 0xFF)
                val rdPos = pos + 10
                if (rdPos + rdLen > msg.size) return msg
                if (type == 28 && rdLen == 16) {
                    for (i in 0 until 16) msg[rdPos + i] = 0
                }
                pos = rdPos + rdLen
                if (start == pos) return msg // safety against loops
            }
            return msg
        }

        /** Returns the offset just past a (possibly compressed) DNS name. */
        internal fun skipName(msg: ByteArray, start: Int): Int {
            var pos = start
            while (pos < msg.size) {
                val len = msg[pos].toInt() and 0xFF
                when {
                    len == 0 -> return pos + 1
                    len and 0xC0 == 0xC0 -> return pos + 2
                    else -> pos += 1 + len
                }
            }
            return pos
        }

        internal fun readExact(ins: InputStream, n: Int): ByteArray {
            val out = ByteArray(n)
            var off = 0
            while (off < n) {
                val r = ins.read(out, off, n - off)
                if (r < 0) throw EOFException()
                off += r
            }
            return out
        }
    }
}

/** Adapts a tunnel session to the [TunnelStream] interface. */
fun com.azadnet.app.net.TunnelSession.asStream(): TunnelStream = object : TunnelStream {
    override suspend fun read(): ByteArray? = this@asStream.read()
    override fun write(b: ByteArray) = this@asStream.write(b)
    override fun close() = this@asStream.close()
}
