package com.azadnet.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.azadnet.app.MainActivity
import com.azadnet.app.R
import com.azadnet.app.data.AppState
import com.azadnet.app.net.Crypto
import com.azadnet.app.net.TunnelClient
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Full-device VPN. The data path uses the official hev-socks5-tunnel
 * tun2socks (github.com/heiher/hev-socks5-tunnel — the stack behind Orbot
 * and SagerNet):
 *
 *   apps -> TUN -> hev-socks5-tunnel -> local SOCKS5
 *        -> sealed WebSocket tunnel -> Cloudflare Worker -> internet
 *
 * The tunnel WebSocket is dialed and VERIFIED before the TUN is established,
 * so the device never loses connectivity when the relay is unreachable.
 *
 * Liveness note: hev's TProxyStartService spawns its worker thread and
 * returns immediately (see src/hev-jni.c) — liveness is TProxyIsRunning().
 */
class AzadVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var tunnel: TunnelClient? = null
    private var socks: Socks5Server? = null

    @Volatile
    private var stopping = false

    @Volatile
    private var transportLost = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
        if (isRunning) return START_STICKY // a session is already up
        startForeground(NOTIF_ID, buildNotification())
        AppState.setStatus(AppState.Status.Connecting)
        Thread({ run() }, "azadnet-vpn").start()
        return START_STICKY
    }

    private fun run() {
        try {
            isRunning = true
            val psk = AppState.psk ?: throw IOException("not configured (no key)")
            val workerUrl = AppState.config.workerUrl
            if (workerUrl.isEmpty()) throw IOException("not configured (no worker)")

            // 1. Dial + verify the tunnel FIRST. Only cut the network over once
            // the relay is confirmed reachable (this also resolves the Worker
            // host before the TUN exists, so no fake-IP deadlocks).
            val keys = Crypto.deriveKeys(psk)
            val (ts, mac) = Crypto.authHeaders(keys.auth, ByteArray(0), System.currentTimeMillis() / 1000)
            val wsUrl = "$workerUrl/x/ws?ts=$ts&mac=$mac"
            val client = TunnelClient(psk, wsUrl, protectedClient())
            tunnel = client
            client.onTransportClosed = { transportLost = true }
            if (!client.awaitConnect(20_000)) {
                throw IOException(
                    "could not reach the relay at $workerUrl (${client.connectError() ?: "timeout"}). " +
                        "If your network blocks workers.dev, connect a VPN or proxy and tap Connect again."
                )
            }

            // 2. Local SOCKS5: every TCP flow becomes one sealed tunnel session.
            val server = Socks5Server({ host, port -> client.open(host, port).asStream() })
            socks = server
            server.start()

            // 3. TUN: capture IPv4 + IPv6 so nothing can leak outside the tunnel.
            val builder = Builder()
                .setSession("AzadNet")
                .setMtu(1500)
                .addAddress(DEVICE_IP, 32)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer(DNS_SERVER)
            val fd = builder.establish() ?: throw IOException("VPN permission revoked")
            tun = fd

            // 4. Hand the TUN fd to the official hev-socks5-tunnel stack.
            //    TProxyStartService spawns its worker thread and returns at once;
            //    the config is parsed inside that thread, so verify it stays up.
            val cfg = File(filesDir, "hev-socks5-tunnel.yml")
            cfg.writeText(
                """
                tunnel:
                  name: azadnet
                  mtu: 1500
                  ipv4: $DEVICE_IP
                  icmp: 'off'
                socks5:
                  port: ${server.port}
                  address: 127.0.0.1
                  udp: 'udp'
                misc:
                  connect-timeout: 10000
                  max-session-count: 4096
                  log-level: warn
                """.trimIndent()
            )
            val started = try {
                hev.htproxy.TProxyService.TProxyStartService(cfg.absolutePath, fd.fd)
            } catch (t: Throwable) {
                throw IOException("tun2socks engine failed to load: ${t.message}")
            }
            if (!started) throw IOException("tun2socks engine refused to start")
            // Grace period: a bad config makes the engine exit almost at once.
            var up = false
            for (i in 0 until 12) {
                Thread.sleep(250)
                if (hev.htproxy.TProxyService.TProxyIsRunning()) {
                    up = true
                    break
                }
            }
            if (!up) throw IOException("tun2socks engine exited during startup")

            AppState.setStatus(AppState.Status.Connected())
            AppState.notifyConnected()

            // 5. Stay alive while the whole data path is healthy.
            while (!stopping &&
                hev.htproxy.TProxyService.TProxyIsRunning() &&
                tunnel != null &&
                !transportLost
            ) {
                Thread.sleep(500)
            }
            if (!stopping) {
                // Something died on its own — say why instead of silently
                // dropping back to Disconnected.
                val why = when {
                    transportLost -> "the connection to the relay was lost"
                    tunnel == null -> "the tunnel was closed"
                    else -> "the tunnel engine stopped unexpectedly"
                }
                AppState.setStatus(AppState.Status.Error("$why — tap Connect to retry"))
            }
        } catch (e: Exception) {
            if (!stopping) {
                AppState.setStatus(AppState.Status.Error(e.message ?: "vpn failed"))
            }
        } finally {
            shutdown()
        }
    }

    @Synchronized
    private fun shutdown() {
        if (stopping) return // cleanup already done (or in progress) elsewhere
        stopping = true
        isRunning = false
        try {
            hev.htproxy.TProxyService.TProxyStopService()
        } catch (ignored: Throwable) {
        }
        try {
            socks?.stop()
        } catch (ignored: Exception) {
        }
        socks = null
        try {
            tunnel?.close()
        } catch (ignored: Exception) {
        }
        tunnel = null
        try {
            tun?.close()
        } catch (ignored: Exception) {
        }
        tun = null
        if (AppState.status.value is AppState.Status.Connected ||
            AppState.status.value is AppState.Status.Connecting
        ) {
            AppState.setStatus(AppState.Status.Disconnected)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    /** OkHttp client whose raw sockets are excluded from the VPN route. */
    private fun protectedClient(): okhttp3.OkHttpClient {
        val factory = object : javax.net.SocketFactory() {
            private fun protectAndReturn(s: Socket): Socket {
                protect(s)
                return s
            }

            override fun createSocket(): Socket = protectAndReturn(Socket())

            override fun createSocket(host: String?, port: Int): Socket =
                protectAndReturn(Socket()).also { it.connect(InetSocketAddress(host, port), 15_000) }

            override fun createSocket(host: String?, port: Int, localHost: java.net.InetAddress?, localPort: Int): Socket =
                protectAndReturn(Socket()).also {
                    it.bind(InetSocketAddress(localHost, localPort))
                    it.connect(InetSocketAddress(host, port), 15_000)
                }

            override fun createSocket(address: java.net.InetAddress?, port: Int): Socket =
                protectAndReturn(Socket()).also { it.connect(InetSocketAddress(address, port), 15_000) }

            override fun createSocket(
                address: java.net.InetAddress?, port: Int,
                localAddress: java.net.InetAddress?, localPort: Int,
            ): Socket = protectAndReturn(Socket()).also {
                it.bind(InetSocketAddress(localAddress, localPort))
                it.connect(InetSocketAddress(address, port), 15_000)
            }
        }
        return okhttp3.OkHttpClient.Builder()
            .socketFactory(factory)
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .pingInterval(25, TimeUnit.SECONDS)
            .build()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel("azadnet", getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW)
            )
        }
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val b = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
            Notification.Builder(this, "azadnet")
        else
            Notification.Builder(this)
        return b
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text))
            .setSmallIcon(R.drawable.ic_launcher_fg)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_STOP = "com.azadnet.app.STOP"
        private const val NOTIF_ID = 42
        private const val DEVICE_IP = "10.111.222.2"
        private const val DNS_SERVER = "8.8.8.8"

        /** True while the VPN loop is alive — lets the UI resume its state. */
        @Volatile
        var isRunning = false
    }
}
