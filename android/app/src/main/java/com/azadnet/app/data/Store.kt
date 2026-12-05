package com.azadnet.app.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypted configuration storage: secrets are sealed with AES-256-GCM under
 * an Android Keystore key that never leaves secure hardware.
 */
class Store(context: Context) {

    data class Config(
        var lang: String = "en",
        var workerUrl: String = "",
        var workerName: String = "azadnet-relay",
        var accountId: String = "",
        var accountName: String = "",
        var botUsername: String = "",
        var botChatId: Long = 0,
        var cfTokenEnc: String = "",
        var botTokenEnc: String = "",
        var pskEnc: String = "",
        var cfDraftEnc: String = "",
        var botDraftEnc: String = "",
    ) {
        val configured: Boolean get() = workerUrl.isNotEmpty()
    }

    private val file = File(context.filesDir, "config.json")
    private val b64 = Base64.getEncoder()
    private val b64d = Base64.getDecoder()

    // ------------------------------------------------------------- keystore

    private fun secretKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    fun seal(plain: String): String {
        if (plain.isEmpty()) return ""
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return b64.encodeToString(cipher.iv + ct)
    }

    fun unseal(sealed: String): String {
        if (sealed.isEmpty()) return ""
        val raw = b64d.decode(sealed)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, raw, 0, 12))
        return String(cipher.doFinal(raw, 12, raw.size - 12), Charsets.UTF_8)
    }

    // ------------------------------------------------------------- config

    fun load(): Config {
        if (!file.exists()) return Config()
        return try {
            val o = JSONObject(file.readText(Charsets.UTF_8))
            Config(
                lang = o.optString("lang", "en"),
                workerUrl = o.optString("worker_url"),
                workerName = o.optString("worker_name", "azadnet-relay"),
                accountId = o.optString("account_id"),
                accountName = o.optString("account_name"),
                botUsername = o.optString("bot_username"),
                botChatId = o.optLong("bot_chat_id"),
                cfTokenEnc = o.optString("cf_token_enc"),
                botTokenEnc = o.optString("bot_token_enc"),
                pskEnc = o.optString("psk_enc"),
                cfDraftEnc = o.optString("cf_draft_enc"),
                botDraftEnc = o.optString("bot_draft_enc"),
            )
        } catch (e: Exception) {
            Config()
        }
    }

    fun save(c: Config) {
        val o = JSONObject()
            .put("lang", c.lang)
            .put("worker_url", c.workerUrl)
            .put("worker_name", c.workerName)
            .put("account_id", c.accountId)
            .put("account_name", c.accountName)
            .put("bot_username", c.botUsername)
            .put("bot_chat_id", c.botChatId)
            .put("cf_token_enc", c.cfTokenEnc)
            .put("bot_token_enc", c.botTokenEnc)
            .put("psk_enc", c.pskEnc)
            .put("cf_draft_enc", c.cfDraftEnc)
            .put("bot_draft_enc", c.botDraftEnc)
        file.writeText(o.toString(2), Charsets.UTF_8)
    }

    fun clear() {
        file.delete()
    }

    companion object {
        private const val KEY_ALIAS = "azadnet-store-v1"
    }
}
