package com.azadnet.app.net

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

/** Port of Go package internal/cfapi: verify, accounts, subdomain, deploy. */
class CfApi(private val token: String) {

    class CfException(message: String) : IOException(message)

    private val http = OkHttpClient.Builder()
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .build()

    private fun call(method: String, path: String, body: okhttp3.RequestBody? = null): JSONObject {
        val req = Request.Builder()
            .url("$BASE$path")
            .header("Authorization", "Bearer $token")
            .method(method, body)
            .build()
        http.newCall(req).execute().use { resp ->
            val text = resp.body?.string() ?: "{}"
            val env = JSONObject(text)
            if (!env.optBoolean("success", false)) {
                val errs = env.optJSONArray("errors")
                val msg = if (errs != null && errs.length() > 0) {
                    errs.getJSONObject(0).optString("message", "HTTP ${resp.code}")
                } else "HTTP ${resp.code}"
                throw CfException(msg)
            }
            return env
        }
    }

    fun verify(): JSONObject = call("GET", "/user/tokens/verify")

    data class Account(val id: String, val name: String)

    fun accounts(): List<Account> {
        val res = call("GET", "/accounts?per_page=50").optJSONArray("result") ?: JSONArray()
        val out = ArrayList<Account>()
        for (i in 0 until res.length()) {
            val o = res.getJSONObject(i)
            out.add(Account(o.getString("id"), o.optString("name", o.getString("id"))))
        }
        return out
    }

    fun subdomain(accountId: String): String =
        call("GET", "/accounts/$accountId/workers/subdomain")
            .optJSONObject("result")?.optString("subdomain", "") ?: ""

    fun ensureSubdomain(accountId: String, want: String): String {
        val got = subdomain(accountId)
        if (got.isNotEmpty()) return got
        val body = JSONObject().put("subdomain", want).toString()
            .toRequestBody("application/json".toMediaType())
        return call("PUT", "/accounts/$accountId/workers/subdomain", body)
            .optJSONObject("result")?.optString("subdomain", want) ?: want
    }

    fun deploy(accountId: String, name: String, modules: Map<String, String>) {
        val meta = JSONObject()
            .put("main_module", "worker.js")
            .put("compatibility_date", "2025-11-01")
            .put("bindings", JSONArray())

        val mb = MultipartBody.Builder().setType(MultipartBody.FORM)
            .addFormDataPart(
                "metadata", null,
                meta.toString().toRequestBody("application/json".toMediaType())
            )
        for (mod in listOf("worker.js", "core.mjs")) {
            val src = modules[mod] ?: continue
            mb.addFormDataPart(
                mod, mod,
                src.toRequestBody("application/javascript+module".toMediaType())
            )
        }
        call("PUT", "/accounts/$accountId/workers/scripts/$name", mb.build())

        // Raw uploads do NOT register the {name}.{subdomain}.workers.dev route;
        // without it the script answers 404 "There is nothing here yet".
        // (Wrangler/CLI do this in a separate call — we must too.)
        val subBody = JSONObject()
            .put("enabled", true)
            .put("previews_enabled", false)
            .toString()
            .toRequestBody("application/json".toMediaType())
        call("POST", "/accounts/$accountId/workers/scripts/$name/subdomain", subBody)
    }

    fun delete(accountId: String, name: String) {
        call("DELETE", "/accounts/$accountId/workers/scripts/$name")
    }

    companion object {
        const val BASE = "https://api.cloudflare.com/client/v4"

        /** Pre-filled dashboard URL: scopes ticked, user just clicks Create. */
        fun tokenTemplateUrl(name: String): String {
            val perms = JSONArray()
                .put(JSONObject().put("key", "workers_scripts").put("type", "edit"))
            val q = java.net.URLEncoder.encode(perms.toString(), "UTF-8") +
                "&accountId=*&zoneId=all&name=" + java.net.URLEncoder.encode(name, "UTF-8")
            return "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=$q"
        }

        fun workersUrl(name: String, subdomain: String) = "https://$name.$subdomain.workers.dev"
    }
}
