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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Full-device VPN: every TCP connection is bridged through the sealed
 * WebSocket tunnel to the user's Cloudflare Worker.
 */
class AzadVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var tunnel: TunnelClient? = null
    private var scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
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

            // 1. Dial the tunnel FIRST and protect its socket from the VPN.
            val keys = Crypto.deriveKeys(psk)
            val (ts, mac) = Crypto.authHeaders(keys.auth, ByteArray(0), System.currentTimeMillis() / 1000)
            val wsUrl = "$workerUrl/x/ws?ts=$ts&mac=$mac"
            val client = TunnelClient(psk, wsUrl, protectedClient())
            tunnel = client

            // 2. Establish the TUN interface. Route BOTH families: IPv4 is
            // tunnelled; IPv6 packets are captured and dropped so nothing
            // leaks outside the tunnel (apps fall back to IPv4 instantly).
            val builder = Builder()
                .setSession("AzadNet")
                .setMtu(1500)
                .addAddress(DEVICE_IP, 32)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer(DNS_SERVER)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setBlocking(true)
            }
            val fd = builder.establish() ?: throw IOException("VPN permission revoked")
            tun = fd

            val stack = NetStack(
                writeTun = { pkt ->
                    try {
                        outStream?.write(pkt)
                    } catch (ignored: Exception) {
                    }
                },
                openStream = { host, port -> client.open(host, port).asStream() },
                scope = scope,
            )
            stack.deviceIp = Packet.ipFromString(DEVICE_IP)
            stack.dnsUpstream = DNS_SERVER

            AppState.setStatus(AppState.Status.Connected())
            AppState.notifyConnected()

            // 3. Read loop: device -> stack.
            val input = FileInputStream(fd.fileDescriptor)
            outStream = FileOutputStream(fd.fileDescriptor)
            val buf = ByteArray(32 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                stack.handlePacket(buf.copyOf(n))
            }
        } catch (e: Exception) {
            AppState.setStatus(AppState.Status.Error(e.message ?: "vpn failed"))
        } finally {
            shutdown()
        }
    }

    @Volatile
    private var outStream: FileOutputStream? = null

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
            .connectTimeout(20, java.util.concurrent.TimeUnit.SECONDS)
            .readTimeout(0, java.util.concurrent.TimeUnit.MILLISECONDS)
            .pingInterval(25, java.util.concurrent.TimeUnit.SECONDS)
            .build()
    }

    private fun shutdown() {
        isRunning = false
        try {
            tunnel?.close()
        } catch (ignored: Exception) {
        }
        tunnel = null
        try {
            outStream?.close()
        } catch (ignored: Exception) {
        }
        outStream = null
        try {
            tun?.close()
        } catch (ignored: Exception) {
        }
        tun = null
        scope.cancel()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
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
