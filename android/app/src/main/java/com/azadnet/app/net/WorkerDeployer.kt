package com.azadnet.app.net

import android.content.Context
import okhttp3.OkHttpClient
import org.json.JSONObject
import java.io.IOException
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * Deploys the AzadNet Worker (same source as the desktop app, shipped in
 * assets) into the user's Cloudflare account and verifies it end to end.
 */
object WorkerDeployer {
    /** Version stamped into the deployed worker template. */
    const val TEMPLATE_VERSION = "0.3.2"

    data class Result(
        val workerUrl: String,
        val workerName: String,
        val botUsername: String,
        val botValidated: Boolean,
        val psk: ByteArray,
    )

    private val http = OkHttpClient.Builder()
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    private val b64 = Base64.getEncoder()
    private val b64d = Base64.getDecoder()

    /** Renders worker.js + core.mjs with the install PSK. */
    fun renderModules(context: Context, pskB64: String, version: String): Map<String, String> {
        val workerJs = context.assets.open("worker.js").readBytes().toString(Charsets.UTF_8)
            .replace("__AZADNET_PSK_B64__", pskB64)
            .replace("__AZADNET_VERSION__", version)
        val coreMjs = context.assets.open("core.mjs").readBytes().toString(Charsets.UTF_8)
        return mapOf("worker.js" to workerJs, "core.mjs" to coreMjs)
    }

    /**
     * Full deploy flow: generate PSK, deploy, verify /healthz, validate the bot
     * through the relay. Never logs secrets.
     */
    fun deploy(
        context: Context,
        cfToken: String,
        accountId: String,
        botToken: String,
        workerName: String = "azadnet-relay",
        version: String = TEMPLATE_VERSION,
    ): Result {
        val rnd = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val psk = Crypto.deriveInstallPsk(b64.encodeToString(rnd), botToken)
        val pskB64 = b64.encodeToString(psk)
        val modules = renderModules(context, pskB64, version)

        val cf = CfApi(cfToken)
        val sub = cf.ensureSubdomain(accountId, "azadfree")
        cf.deploy(accountId, workerName, modules)
        val workerUrl = CfApi.workersUrl(workerName, sub)

        // Liveness: workers.dev DNS can lag right after the first deploy.
        var healthy = false
        var warning: String? = null
        for (attempt in 0 until 3) {
            if (attempt > 0) Thread.sleep(2000)
            try {
                val req = okhttp3.Request.Builder().url("$workerUrl/healthz").get().build()
                http.newCall(req).execute().use { resp ->
                    if (resp.code == 200) {
                        healthy = true
                        warning = null
                    } else {
                        warning = "healthz status ${resp.code}"
                    }
                }
            } catch (e: Exception) {
                warning = "worker did not answer yet: ${e.message}"
            }
            if (healthy) break
        }
        if (!healthy) {
            throw IOException(
                "the Worker was deployed but is not answering at $workerUrl ($warning). " +
                    "If your network blocks workers.dev, connect a VPN or proxy and tap Deploy now again."
            )
        }

        // Validate the bot through the relay (works even when Telegram is blocked).
        val keys = Crypto.deriveKeys(psk)
        val bot = BotApi(botToken, BotApi.relayTransport(workerUrl, keys, http))
        var username = ""
        var validated = false
        try {
            val u = bot.getMe()
            username = u.username
            validated = true
        } catch (e: Exception) {
            throw IOException("worker deployed at $workerUrl, but the bot token was rejected: ${e.message}")
        }

        return Result(workerUrl, workerName, username, validated, psk)
    }

    /**
     * Re-deploy the worker template keeping the existing install PSK — used to
     * push template fixes to already-configured installs without rotating keys.
     */
    fun redeploy(
        context: Context,
        cfToken: String,
        accountId: String,
        workerName: String,
        psk: ByteArray,
        version: String = TEMPLATE_VERSION,
    ) {
        val pskB64 = b64.encodeToString(psk)
        val modules = renderModules(context, pskB64, version)
        val cf = CfApi(cfToken)
        val sub = cf.ensureSubdomain(accountId, "azadfree")
        cf.deploy(accountId, workerName, modules)
        // Give the edge a moment to converge before the caller dials in.
        val workerUrl = CfApi.workersUrl(workerName, sub)
        for (attempt in 0 until 10) {
            Thread.sleep(2000)
            try {
                val req = okhttp3.Request.Builder().url("$workerUrl/healthz").get().build()
                http.newCall(req).execute().use { resp ->
                    if (resp.code == 200) return
                }
            } catch (ignored: Exception) {
                // keep polling
            }
        }
    }
}
