package com.azadnet.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.azadnet.app.BuildConfig
import com.azadnet.app.MainActivity
import com.azadnet.app.R
import com.azadnet.app.data.AppLog
import com.azadnet.app.data.AppState
import com.azadnet.app.net.Crypto
import com.azadnet.app.net.StickyDns
import com.azadnet.app.net.TunnelClient
import com.azadnet.app.net.WorkerDeployer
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
 * A supervisor keeps the session healthy for as long as the VPN runs:
 *  - app-level PING/PONG heartbeat detects dead links (NAT/DPI kills) fast;
 *  - the transport re-dials automatically after any drop, so the VPN stays up;
 *  - an outdated worker template is re-deployed automatically (same PSK).
 *
 * Liveness note: hev's TProxyStartService spawns its worker thread and
 * returns immediately (see src/hev-jni.c) — liveness is TProxyIsRunning().
 */
class AzadVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var socks: Socks5Server? = null

    @Volatile
    private var currentClient: TunnelClient? = null

    @Volatile
    private var stickyDns: StickyDns? = null

    @Volatile
    private var transportReason: String? = null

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
        AppLog.i("vpn", "connect requested (worker=${AppState.config.workerUrl})")
        try {
            isRunning = true
            val psk = AppState.psk ?: throw IOException("not configured (no key)")
            val workerUrl = AppState.config.workerUrl
            if (workerUrl.isEmpty()) throw IOException("not configured (no worker)")

            // 0. Push template fixes to already-deployed relays (best effort).
            ensureWorkerUpToDate(workerUrl, psk)

            // 1. Dial + verify the tunnel FIRST. Only cut the network over once
            // the relay is confirmed reachable (this also resolves the Worker
            // host before the TUN exists, so no fake-IP deadlocks). Fresh
            // routes can lag for a few seconds — retry before giving up.
            var client: TunnelClient? = null
            var dialErr = "timeout"
            for (attempt in 1..3) {
                AppLog.i("ws", "dial attempt $attempt → $workerUrl")
                val c = dial(workerUrl, psk)
                if (c.awaitConnect(20_000)) {
                    AppLog.i("ws", "transport open (attempt $attempt)")
                    client = c
                    break
                }
                dialErr = c.connectError() ?: "timeout"
                AppLog.w("ws", "dial attempt $attempt failed: $dialErr")
                runCatching { c.close() }
                Thread.sleep(4_000)
            }
            val first = client
                ?: throw IOException(
                    "could not reach the relay at $workerUrl ($dialErr). " +
                        "If your network blocks workers.dev, connect a VPN or proxy and tap Connect again."
                )
            currentClient = first
            first.onTransportClosed = { r ->
                transportReason = r
                transportLost = true
                AppLog.w("ws", "transport lost: ${r ?: "unknown reason"}")
            }

            // 2. Local SOCKS5: every TCP flow becomes one sealed tunnel session.
            val server = Socks5Server({ host, port ->
                val c = currentClient ?: throw IOException("reconnecting to the relay")
                c.open(host, port).asStream()
            })
            socks = server
            server.start()

            // 3. TUN: capture IPv4 + IPv6 so nothing can leak outside the tunnel.
            //    Our own app is EXCLUDED from the VPN: the control WebSocket
            //    must never route into the tunnel it is carrying (this also
            //    removes any dependence on protect() succeeding).
            val builder = Builder()
                .setSession("AzadNet")
                .setMtu(1500)
                .addAddress(DEVICE_IP, 32)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer(DNS_SERVER)
                .addDisallowedApplication(BuildConfig.APPLICATION_ID)
            val fd = builder.establish() ?: throw IOException("VPN permission revoked")
            tun = fd
            AppLog.i("vpn", "TUN established (self excluded from VPN)")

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
                if (hevIsRunning()) {
                    up = true
                    break
                }
            }
            if (!up) {
                AppLog.e("hev", "engine exited during startup")
                throw IOException("tun2socks engine exited during startup")
            }
            AppLog.i("hev", "engine running (socks=${server.port})")

            AppState.setStatus(AppState.Status.Connected())
            AppState.notifyConnected()
            AppLog.i("vpn", "CONNECTED")

            // 5. Supervisor: heartbeat + auto-reconnect. The VPN stays up even
            // when the relay link dies — sessions heal on reconnect.
            var lastPing = System.currentTimeMillis()
            while (!stopping && hevIsRunning()) {
                Thread.sleep(500)
                val now = System.currentTimeMillis()
                val c = currentClient
                if (!transportLost && c != null) {
                    if (now - c.lastInbound > 75_000) {
                        // Dead link (NAT/DPI): force a reconnect.
                        runCatching { c.close() }
                        transportLost = true
                    } else if (now - lastPing > 20_000) {
                        lastPing = now
                        runCatching { c.ping() }
                    }
                }
                if (transportLost && !stopping && hevIsRunning()) {
                    AppLog.i("ws", "reconnecting…")
                    AppState.setStatus(AppState.Status.Connecting)
                    var reconnected = false
                    var attempts = 0
                    var lastErr = ""
                    while (!stopping && hevIsRunning()) {
                        attempts++
                        val nc = runCatching { dial(workerUrl, psk) }.getOrNull()
                        if (nc != null && nc.awaitConnect(20_000)) {
                            currentClient = nc
                            transportLost = false
                            nc.onTransportClosed = { r ->
                                transportReason = r
                                transportLost = true
                                AppLog.w("ws", "transport lost: ${r ?: "unknown reason"}")
                            }
                            lastPing = System.currentTimeMillis()
                            AppState.setStatus(AppState.Status.Connected())
                            AppLog.i("ws", "reconnected (attempt $attempts)")
                            reconnected = true
                            break
                        }
                        lastErr = nc?.connectError() ?: "dial failed"
                        AppLog.w("ws", "reconnect attempt $attempts failed: $lastErr")
                        runCatching { nc?.close() }
                        if (attempts >= 4) {
                            // Keep retrying in the background, but stop showing
                            // an endless spinner — say exactly what is wrong.
                            AppState.setStatus(
                                AppState.Status.Error(
                                    "reconnecting to the relay failed (${transportReason ?: "link lost"}; $lastErr) — retrying"
                                )
                            )
                        }
                        Thread.sleep(5_000)
                    }
                    if (!reconnected) break
                }
            }
            if (!stopping) {
                val why = if (!hevIsRunning()) {
                    "the tunnel engine stopped unexpectedly"
                } else {
                    "the connection to the relay could not be restored"
                }
                AppState.setStatus(AppState.Status.Error("$why — tap Connect to retry"))
            }
        } catch (e: Exception) {
            AppLog.e("vpn", "connect failed: ${e.message}")
            if (!stopping) {
                AppState.setStatus(AppState.Status.Error(e.message ?: "vpn failed"))
            }
        } finally {
            shutdown()
        }
    }

    private fun hevIsRunning(): Boolean = try {
        hev.htproxy.TProxyService.TProxyIsRunning()
    } catch (t: Throwable) {
        false
    }

    /** Fresh authenticated transport to the relay. */
    private fun dial(workerUrl: String, psk: ByteArray): TunnelClient {
        val keys = Crypto.deriveKeys(psk)
        val (ts, mac) = Crypto.authHeaders(keys.auth, ByteArray(0), System.currentTimeMillis() / 1000)
        val wsUrl = "$workerUrl/x/ws?ts=$ts&mac=$mac"
        val host = workerUrl.removePrefix("https://").removePrefix("http://").substringBefore("/")
        val dns = stickyDns ?: StickyDns(host).also { stickyDns = it }
        return TunnelClient(psk, wsUrl, protectedClient(dns))
    }

    /**
     * If the relay answers /healthz with an older template version, re-deploy
     * the embedded worker (same PSK) so fixes reach existing installs.
     */
    private fun ensureWorkerUpToDate(workerUrl: String, psk: ByteArray) {
        val version = try {
            val req = okhttp3.Request.Builder().url("$workerUrl/healthz").get().build()
            okhttp3.OkHttpClient.Builder()
                .connectTimeout(8, TimeUnit.SECONDS)
                .readTimeout(8, TimeUnit.SECONDS)
                .build().newCall(req).execute().use { resp ->
                    if (resp.code == 200) {
                        Regex("\"version\"\\s*:\\s*\"([^\"]+)\"")
                            .find(resp.body?.string() ?: "")?.groupValues?.get(1)
                    } else null
                }
        } catch (e: Exception) {
            null
        } ?: return // can't tell — the WS dial below reports accurately
        if (version == WorkerDeployer.TEMPLATE_VERSION) return
        val cfToken = try {
            AppState.store.unseal(AppState.config.cfTokenEnc)
        } catch (e: Exception) {
            return
        }
        try {
            WorkerDeployer.redeploy(
                this, cfToken, AppState.config.accountId,
                AppState.config.workerName, psk
            )
        } catch (e: Exception) {
            // Best effort: the already-deployed worker may still work.
        }
    }

    @Synchronized
    private fun shutdown() {
        if (stopping) return // cleanup already done (or in progress) elsewhere
        AppLog.i("vpn", "shutdown (stopping=$stopping)")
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
            currentClient?.close()
        } catch (ignored: Exception) {
        }
        currentClient = null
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
    private fun protectedClient(dns: okhttp3.Dns): okhttp3.OkHttpClient {
        val factory = object : javax.net.SocketFactory() {
            private fun protectAndReturn(s: Socket): Socket {
                val ok = protect(s)
                if (!ok) AppLog.w("vpn", "protect() failed for a control socket")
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
            .dns(dns)
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            // No OkHttp ping watchdog: the app-level T_PING/T_PONG heartbeat
            // (answered by the relay itself) is the liveness signal.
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
