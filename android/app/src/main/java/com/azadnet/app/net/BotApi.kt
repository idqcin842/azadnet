package com.azadnet.app.net

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * Minimal Telegram Bot API client. Calls go through the Worker relay so the
 * app works even when Telegram itself is unreachable (port of Go botapi with
 * the sealed relay transport from internal/server).
 */
class BotApi(
    val token: String,
    private val transport: Transport,
) {
    interface Transport {
        /** Performs one Bot API call and returns the `result` object. */
        fun call(token: String, method: String, params: JSONObject): JSONObject

        /** Performs one Bot API call and returns a `result` array. */
        fun callArray(token: String, method: String, params: JSONObject): JSONArray
    }

    data class User(val id: Long, val isBot: Boolean, val username: String)

    fun getMe(): User {
        val r = transport.call(token, "getMe", JSONObject())
        return User(r.optLong("id"), r.optBoolean("is_bot"), r.optString("username"))
    }

    fun getUpdates(offset: Long, timeoutSec: Int): JSONArray = transport.callArray(
        token, "getUpdates",
        JSONObject()
            .put("offset", offset)
            .put("timeout", timeoutSec)
            .put("allowed_updates", JSONArray().put("message"))
    )

    fun sendMessage(chatId: Long, text: String) {
        transport.call(
            token, "sendMessage",
            JSONObject().put("chat_id", chatId).put("text", text)
        )
    }

    companion object {
        /** Direct Bot API over HTTPS (works when Telegram is reachable). */
        fun directTransport(
            http: OkHttpClient = OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(45, TimeUnit.SECONDS)
                .build(),
        ): Transport = object : Transport {
            override fun call(token: String, method: String, params: JSONObject): JSONObject =
                unwrap(execute(token, method, params))

            override fun callArray(token: String, method: String, params: JSONObject): JSONArray =
                unwrapArray(execute(token, method, params))

            private fun execute(token: String, method: String, params: JSONObject): JSONObject {
                val req = Request.Builder()
                    .url("https://api.telegram.org/bot$token/$method")
                    .post(params.toString().toRequestBody("application/json".toMediaType()))
                    .build()
                http.newCall(req).execute().use { resp ->
                    return JSONObject(resp.body?.string() ?: "{}")
                }
            }
        }

        /** Sealed relay through the deployed AzadNet Worker. */
        fun relayTransport(
            workerUrl: String,
            keys: Crypto.Keys,
            http: OkHttpClient = OkHttpClient.Builder()
                .connectTimeout(15, TimeUnit.SECONDS)
                .readTimeout(60, TimeUnit.SECONDS)
                .build(),
        ): Transport = object : Transport {
            override fun call(token: String, method: String, params: JSONObject): JSONObject =
                unwrap(relay(token, method, params))

            override fun callArray(token: String, method: String, params: JSONObject): JSONArray =
                unwrapArray(relay(token, method, params))

            private fun relay(token: String, method: String, params: JSONObject): JSONObject {
                val payload = JSONObject()
                    .put("token", token)
                    .put("method", method)
                    .put("params", params)
                    .toString().toByteArray(Charsets.UTF_8)
                val sealed = Crypto.seal(keys.seal, payload)
                val (ts, mac) = Crypto.authHeaders(keys.auth, sealed, System.currentTimeMillis() / 1000)
                val req = Request.Builder()
                    .url("$workerUrl/api/tg")
                    .header("X-Azad-TS", ts)
                    .header("X-Azad-MAC", mac)
                    .post(sealed.toRequestBody("application/octet-stream".toMediaType()))
                    .build()
                http.newCall(req).execute().use { resp ->
                    if (resp.code != 200) throw IOException("relay: HTTP ${resp.code}")
                    val body = resp.body?.bytes() ?: ByteArray(0)
                    val plain = Crypto.open(keys.seal, body)
                    return JSONObject(String(plain, Charsets.UTF_8))
                }
            }
        }

        fun unwrap(envelope: JSONObject): JSONObject {
            if (!envelope.optBoolean("ok", false)) {
                throw IOException("botapi: ${envelope.optInt("error_code")} ${envelope.optString("description")}")
            }
            return envelope.optJSONObject("result") ?: JSONObject()
        }

        fun unwrapArray(envelope: JSONObject): JSONArray {
            if (!envelope.optBoolean("ok", false)) {
                throw IOException("botapi: ${envelope.optInt("error_code")} ${envelope.optString("description")}")
            }
            return envelope.optJSONArray("result") ?: JSONArray()
        }
    }
}
