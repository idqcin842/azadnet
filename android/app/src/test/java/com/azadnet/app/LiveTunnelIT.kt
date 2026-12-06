package com.azadnet.app

import com.azadnet.app.net.BotApi
import com.azadnet.app.net.CfApi
import com.azadnet.app.net.Crypto
import com.azadnet.app.net.StickyDns
import com.azadnet.app.net.TunnelClient
import com.azadnet.app.vpn.Socks5Server
import com.azadnet.app.vpn.asStream
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket

/**
 * LIVE integration test of the REAL app code on the JVM (no device):
 *
 *   TunnelClient + Socks5Server + sealed relay (BotApi) + Worker deploy,
 *   against the real Cloudflare and Telegram APIs — and the exact failure
 *   scenario the user hit: the transport drops, the app must re-dial and
 *   traffic must flow again.
 *
 * Gated by the environment (CI-only):
 *   AZADNET_E2E=1, AZADNET_E2E_CF_TOKEN, AZADNET_E2E_BOT_TOKEN
 */
class LiveTunnelIT {

    private fun env(k: String) = System.getenv(k) ?: ""

    private fun loadWorkerModules(pskB64: String): Map<String, String> {
        val candidates = listOf("../..", "..", ".")
        val root = candidates.map { File(it) }.firstOrNull { File(it, "worker/worker.js").exists() }
            ?: throw IllegalStateException("worker/ not found from ${File(".").absolutePath}")
        val workerJs = File(root, "worker/worker.js").readText()
            .replace("__AZADNET_PSK_B64__", pskB64)
            .replace("__AZADNET_VERSION__", "live-it")
        val coreMjs = File(root, "worker/core.mjs").readText()
        return mapOf("worker.js" to workerJs, "core.mjs" to coreMjs)
    }

    /** Same authenticated WS URL the app builds in AzadVpnService.dial(). */
    private fun dial(workerUrl: String, psk: ByteArray): TunnelClient {
        val keys = Crypto.deriveKeys(psk)
        val (ts, mac) = Crypto.authHeaders(keys.auth, ByteArray(0), System.currentTimeMillis() / 1000)
        return TunnelClient(psk, "$workerUrl/x/ws?ts=$ts&mac=$mac")
    }
    @Test
    fun fullAppPathLive() {
        if (env("AZADNET_E2E") != "1") {
            println("LiveTunnelIT: AZADNET_E2E not set — skipped (run it on CI with secrets)")
            return
        }
        val cfToken = env("AZADNET_E2E_CF_TOKEN")
        val botToken = env("AZADNET_E2E_BOT_TOKEN")
        assertTrue("AZADNET_E2E_CF_TOKEN missing", cfToken.isNotEmpty())
        assertTrue("AZADNET_E2E_BOT_TOKEN missing", botToken.isNotEmpty())

        val b64 = Base64.getEncoder()
        val rnd = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val psk = Crypto.deriveInstallPsk(b64.encodeToString(rnd), botToken)
        val pskB64 = b64.encodeToString(psk)
        val name = "azadit" + (100000..999999).random()

        val cf = CfApi(cfToken)
        val acct = cf.accounts().first()
        println("LiveTunnelIT: deploying test worker $name on account ${acct.id}…")
        val sub = cf.ensureSubdomain(acct.id, "azadfree")
        cf.deploy(acct.id, name, loadWorkerModules(pskB64))
        val url = CfApi.workersUrl(name, sub)
        println("LiveTunnelIT: deployed → $url")

        try {
            // ---- healthz (the app's deploy gate)
            val http = okhttp3.OkHttpClient.Builder()
                .connectTimeout(15, java.util.concurrent.TimeUnit.SECONDS)
                .build()
            var healthy = false
            for (i in 1..20) {
                val r = runCatching {
                    http.newCall(okhttp3.Request.Builder().url("$url/healthz").build()).execute()
                }.getOrNull()
                if (r != null && r.isSuccessful) {
                    healthy = true
                    r.close()
                    break
                }
                r?.close()
                Thread.sleep(2_000)
            }
            assertTrue("worker /healthz never came up", healthy)
            println("LiveTunnelIT: healthz OK")

            // ---- LEG 1: direct tunnel data path (TunnelClient → worker → target)
            val client = dial(url, psk)
            assertTrue(
                "TunnelClient connect failed: ${client.connectError()}",
                client.awaitConnect(20_000)
            )
            println("LiveTunnelIT: transport open")
            runBlocking {
                val s = client.open("api.telegram.org", 80)
                s.write("GET / HTTP/1.0\r\nHost: api.telegram.org\r\n\r\n".toByteArray())
                var head = ByteArray(0)
                while (head.size < 12) {
                    val chunk = s.read() ?: break
                    head += chunk
                }
                s.close()
                val line = String(head, Charsets.UTF_8)
                assertTrue("bad HTTP head through tunnel: $line", line.startsWith("HTTP/1."))
                println("LiveTunnelIT: LEG1 direct tunnel data OK")
            }

            // ---- LEG 2: sealed relay path (the app's BotApi)
            val bot = BotApi(botToken, BotApi.relayTransport(url, Crypto.deriveKeys(psk)))
            val me = bot.getMe()
            assertTrue("bot username empty", me.username.isNotEmpty())
            println("LiveTunnelIT: LEG2 sealed relay getMe=@${me.username} OK")

            // ---- LEG 3: full Socks5Server path + real TLS through the tunnel
            val socks = Socks5Server(open = { host, port -> client.open(host, port).asStream() })
            socks.start()
            try {
                val raw = Socket()
                raw.connect(InetSocketAddress("127.0.0.1", socks.port), 5_000)
                val ins = raw.getInputStream()
                val outs = raw.getOutputStream()
                outs.write(byteArrayOf(5, 1, 0)); outs.flush()
                val neg = ByteArray(2)
                var got = 0
                while (got < 2) got += ins.read(neg, got, 2 - got)
                assertTrue("socks5 negotiation failed", neg[0] == 5.toByte() && neg[1] == 0.toByte())
                val host = "api.telegram.org"
                val req = byteArrayOf(5, 1, 0, 3, host.length.toByte()) +
                    host.toByteArray() + byteArrayOf(0x01, 0xBB.toByte())
                outs.write(req); outs.flush()
                val rep = ByteArray(10)
                got = 0
                while (got < 10) got += ins.read(rep, got, 10 - got)
                assertTrue("socks5 CONNECT refused: ${rep[1]}", rep[1] == 0.toByte())
                println("LiveTunnelIT: SOCKS5 CONNECT through tunnel OK")

                val ctx = SSLContext.getDefault()
                val ssl = ctx.socketFactory.createSocket(raw, host, 443, true) as SSLSocket
                val params = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(host))
                ssl.sslParameters = params
                ssl.startHandshake()
                ssl.getOutputStream().write(
                    "GET /bot$botToken/getMe HTTP/1.0\r\nHost: $host\r\n\r\n".toByteArray()
                )
                ssl.getOutputStream().flush()
                val body = StringBuilder()
                val buf = ByteArray(4096)
                while (true) {
                    val n = ssl.getInputStream().read(buf)
                    if (n <= 0) break
                    body.append(String(buf, 0, n, Charsets.UTF_8))
                }
                ssl.close()
                val text = body.toString()
                assertTrue("getMe over TLS failed: ${text.take(160)}", text.contains("\"username\""))
                println("LiveTunnelIT: LEG3 SOCKS5 + TLS getMe OK")
            } finally {
                socks.stop()
            }

            // ---- LEG 4: the user's failure scenario — transport drops, then re-dial
            client.close()
            Thread.sleep(500)
            val client2 = dial(url, psk)
            assertTrue(
                "re-dial after transport drop failed: ${client2.connectError()}",
                client2.awaitConnect(20_000)
            )
            runBlocking {
                val s = client2.open("api.telegram.org", 80)
                s.write("GET / HTTP/1.0\r\nHost: api.telegram.org\r\n\r\n".toByteArray())
                var head = ByteArray(0)
                while (head.size < 12) {
                    val chunk = s.read() ?: break
                    head += chunk
                }
                s.close()
                assertTrue(
                    "no data after reconnect",
                    String(head, Charsets.UTF_8).startsWith("HTTP/1.")
                )
            }
            client2.close()
            println("LiveTunnelIT: LEG4 transport-drop → reconnect → data flows OK")

            // ---- LEG 5: StickyDns cache (reconnect DNS safety)
            val relayHost = java.net.URI(url).host
            val dns = StickyDns(relayHost)
            val first = dns.lookup(relayHost)
            assertTrue("StickyDns resolved nothing", first.isNotEmpty())
            val t0 = System.nanoTime()
            val second = dns.lookup(relayHost)
            val ms = (System.nanoTime() - t0) / 1_000_000
            assertTrue("StickyDns cache miss (${ms}ms)", ms < 200 && second == first)
            println("LiveTunnelIT: LEG5 StickyDns cache OK (${ms}ms)")

            println("LiveTunnelIT: ALL LEGS PASSED")
        } finally {
            runCatching { cf.delete(acct.id, name) }
            println("LiveTunnelIT: test worker deleted")
        }
    }
}
