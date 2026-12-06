package com.azadnet.app.net

import com.azadnet.app.data.AppLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.io.Closeable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Multiplexed tunnel client: one sealed WebSocket to the AzadNet Worker,
 * many byte-stream sessions (port of Go package internal/tunnel).
 */
class TunnelClient(
    private val psk: ByteArray,
    wsUrl: String,
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS) // long-lived websocket
        .pingInterval(25, TimeUnit.SECONDS)
        .build(),
) : Closeable {

    private val keys = Crypto.deriveKeys(psk)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val sessions = ConcurrentHashMap<Int, TunnelSession>()
    private val closed = AtomicBoolean(false)
    private val scheduler = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "azadnet-keepalive").apply { isDaemon = true }
    }
    private var keepalive: ScheduledFuture<*>? = null

    @Volatile
    var onTransportClosed: ((String?) -> Unit)? = null

    private val connectLatch = java.util.concurrent.CountDownLatch(1)

    @Volatile
    private var connectError: String? = null

    /** Blocks until the WebSocket handshake completes; false on failure. */
    fun awaitConnect(timeoutMs: Long = 15_000): Boolean {
        connectLatch.await(timeoutMs, TimeUnit.MILLISECONDS)
        return connectError == null && !closed.get()
    }

    fun connectError(): String? = connectError

    private val webSocket: WebSocket = httpClient.newWebSocket(
        Request.Builder().url(normalizeWs(wsUrl)).build(),
        object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                lastInbound = System.currentTimeMillis()
                connectLatch.countDown()
                AppLog.i("ws", "connected")
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                handle(bytes.toByteArray())
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                connectError = connectError ?: t.message
                connectLatch.countDown()
                AppLog.w("ws", "connect failed: ${t.message}")
                closeAll("transport: ${t.message}")
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                connectError = connectError ?: "closed"
                connectLatch.countDown()
                AppLog.w("ws", "closed (code=$code)")
                closeAll("transport closed")
            }
        }
    )

    init {
        keepalive = scheduler.scheduleAtFixedRate(
            { send(FrameCodec.Frame(FrameCodec.T_PING, 0)) },
            20, 20, TimeUnit.SECONDS
        )
    }

    /** Opens a byte stream to "host:port" through the Worker. */
    fun open(host: String, port: Int, timeoutMs: Long = 30_000): TunnelSession {
        check(!closed.get()) { "tunnel closed" }
        val session = TunnelSession(this)
        sessions[session.sid] = session
        if (!send(FrameCodec.Frame(FrameCodec.T_OPEN, session.sid, "$host:$port".toByteArray()))) {
            sessions.remove(session.sid)
            session.fail("tunnel closed")
            return session
        }
        session.awaitOpen(timeoutMs)
        return session
    }

    internal fun send(frame: FrameCodec.Frame): Boolean {
        if (closed.get()) return false
        val sealed = Crypto.seal(keys.seal, FrameCodec.encode(frame))
        return webSocket.send(sealed.toByteString())
    }

    internal fun remove(sid: Int) {
        sessions.remove(sid)
    }

    /** Liveness: last time anything arrived from the relay. */
    @Volatile
    var lastInbound: Long = System.currentTimeMillis()

    /** App-level heartbeat; the relay echoes T_PONG. */
    fun ping() {
        send(FrameCodec.Frame(FrameCodec.T_PING, 0))
    }

    private fun handle(msg: ByteArray) {
        lastInbound = System.currentTimeMillis()
        val plain = try {
            Crypto.open(keys.seal, msg)
        } catch (e: SecurityException) {
            return // probing resistance: drop undecryptable traffic
        }
        val frames = try {
            FrameCodec.decodeAll(plain)
        } catch (e: IllegalArgumentException) {
            return
        }
        for (f in frames) {
            val s = sessions[f.sid]
            when (f.type) {
                FrameCodec.T_OK -> s?.markOpened(null)
                FrameCodec.T_ERR -> {
                    AppLog.w("relay", "open failed: ${String(f.payload, Charsets.UTF_8)}")
                    s?.markOpened(String(f.payload, Charsets.UTF_8))
                }
                FrameCodec.T_DATA -> s?.deliver(f.payload)
                FrameCodec.T_CLOSE -> {
                    s?.remoteClose()
                    sessions.remove(f.sid)
                }
                FrameCodec.T_PING -> send(FrameCodec.Frame(FrameCodec.T_PONG, f.sid))
                FrameCodec.T_PONG -> Unit
            }
        }
    }

    private fun closeAll(reason: String?) {
        if (!closed.compareAndSet(false, true)) return
        AppLog.w("ws", "teardown: ${reason ?: "unknown"}")
        keepalive?.cancel(true)
        webSocket.close(1000, null)
        sessions.values.forEach { it.remoteClose() }
        sessions.clear()
        onTransportClosed?.invoke(reason)
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            keepalive?.cancel(true)
            webSocket.close(1000, "bye")
            sessions.values.forEach { it.remoteClose() }
            sessions.clear()
        }
    }

    companion object {
        /** OkHttp websockets want ws/wss URLs. */
        fun normalizeWs(url: String): String = when {
            url.startsWith("https://") -> "wss://" + url.removePrefix("https://")
            url.startsWith("http://") -> "ws://" + url.removePrefix("http://")
            else -> url
        }
    }
}

/**
 * Cache-first DNS used only for the relay WebSocket. The relay host is
 * Cloudflare anycast, so a remembered address stays valid — and crucially a
 * reconnect can then dial WITHOUT resolving through the (possibly dead) VPN
 * tunnel, which would otherwise deadlock: the tunnel needs the socket and the
 * socket needs DNS through the tunnel.
 */
class StickyDns(private val stickyHost: String) : okhttp3.Dns {
    @Volatile
    private var cached: List<java.net.InetAddress>? = null

    @Volatile
    var preferCache = true

    override fun lookup(hostname: String): List<java.net.InetAddress> {
        if (preferCache && hostname.equals(stickyHost, ignoreCase = true)) {
            cached?.let { return it }
        }
        val fresh = try {
            java.net.InetAddress.getAllByName(hostname).toList()
        } catch (e: Exception) {
            if (hostname.equals(stickyHost, ignoreCase = true)) {
                cached?.let { return it }
            }
            throw java.net.UnknownHostException(hostname)
        }
        if (hostname.equals(stickyHost, ignoreCase = true)) {
            cached = fresh
            preferCache = true
        }
        return fresh
    }

    fun clear() {
        cached = null
        preferCache = false
    }
}

/**
 * One TCP byte stream through the tunnel. [read] blocks on the incoming
 * channel; [write] ships DATA frames immediately.
 */
class TunnelSession internal constructor(private val client: TunnelClient) : Closeable {

    val sid: Int = nextSid()

    companion object {
        private val sidGen = java.util.concurrent.atomic.AtomicInteger(1)
        private fun nextSid() = sidGen.getAndIncrement()
    }

    private val incoming = Channel<ByteArray>(Channel.UNLIMITED)
    private val openLatch = java.util.concurrent.CountDownLatch(1)

    @Volatile
    private var openError: String? = null

    @Volatile
    private var finished = false

    internal fun markOpened(error: String?) {
        openError = error
        openLatch.countDown()
    }

    internal fun awaitOpen(timeoutMs: Long) {
        if (!openLatch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
            openError = "open timeout"
        }
        if (openError != null) throw java.io.IOException("tunnel: $openError")
    }

    internal fun deliver(p: ByteArray) {
        if (!finished) incoming.trySend(p)
    }

    internal fun remoteClose() {
        if (!finished) {
            finished = true
            incoming.close()
        }
    }

    internal fun fail(msg: String) {
        markOpened(msg)
        remoteClose()
    }

    /** Receives the next chunk, or null at end of stream. */
    suspend fun read(): ByteArray? = incoming.receiveCatching().getOrNull()

    fun write(p: ByteArray) {
        if (finished) throw java.io.IOException("tunnel: session closed")
        client.send(FrameCodec.Frame(FrameCodec.T_DATA, sid, p))
    }

    override fun close() {
        if (!finished) {
            finished = true
            client.send(FrameCodec.Frame(FrameCodec.T_CLOSE, sid))
            client.remove(sid)
            incoming.close()
        }
    }
}
