package com.azadnet.app.data

import android.content.Context
import com.azadnet.app.net.BotApi
import com.azadnet.app.net.CfApi
import com.azadnet.app.net.Crypto
import com.azadnet.app.net.WorkerDeployer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.Base64

/**
 * Process-wide state shared between the UI and the VPN service: config,
 * secrets (in memory only) and connection status.
 */
object AppState {

    sealed class Status {
        data object Disconnected : Status()
        data object Connecting : Status()
        data class Connected(val since: Long = System.currentTimeMillis()) : Status()
        data class Error(val message: String) : Status()
    }

    private val _status = MutableStateFlow<Status>(Status.Disconnected)
    val status: StateFlow<Status> = _status

    lateinit var store: Store
        private set

    var config: Store.Config = Store.Config()
        private set

    @Volatile
    var psk: ByteArray? = null
        private set

    fun init(context: Context) {
        if (!::store.isInitialized) {
            store = Store(context.applicationContext)
            config = store.load()
            psk = try {
                if (config.pskEnc.isNotEmpty()) store.unseal(config.pskEnc).toByteArray(Charsets.ISO_8859_1) else null
            } catch (e: Exception) {
                null
            }
            // The service may already be running (e.g. the app was reopened).
            if (com.azadnet.app.vpn.AzadVpnService.isRunning && config.configured) {
                _status.value = Status.Connected()
            }
        }
    }

    fun setStatus(s: Status) {
        _status.value = s
    }

    fun updateConfig(transform: (Store.Config) -> Unit) {
        transform(config)
        store.save(config)
    }

    // ------------------------------------------------------------- setup

    /** Validates + stores the Cloudflare token. */
    suspend fun setupCloudflare(token: String) = withContext(Dispatchers.IO) {
        val cf = CfApi(token.trim())
        cf.verify()
        val accounts = cf.accounts()
        val acc = accounts.firstOrNull() ?: throw CfApi.CfException("no accounts visible to this token")
        updateConfig {
            it.cfTokenEnc = store.seal(token.trim())
            it.accountId = acc.id
            it.accountName = acc.name
        }
        acc
    }

    /** Stores the bot token; tries a direct validation (best effort). */
    suspend fun setupBot(token: String) = withContext(Dispatchers.IO) {
        val t = token.trim()
        var validated = false
        var username = ""
        try {
            val u = BotApi(t, BotApi.directTransport()).getMe()
            username = u.username
            validated = true
        } catch (ignored: Exception) {
            // Telegram may be unreachable: the worker relay validates after deploy.
        }
        updateConfig {
            it.botTokenEnc = store.seal(t)
            if (username.isNotEmpty()) it.botUsername = username
        }
        validated to username
    }

    /** Generates the PSK, deploys the Worker, verifies the bot via the relay. */
    suspend fun deploy(workerName: String = "azadnet-relay") = withContext(Dispatchers.IO) {
        val cfToken = store.unseal(config.cfTokenEnc)
        val botToken = store.unseal(config.botTokenEnc)
        check(cfToken.isNotEmpty()) { "cloudflare token missing" }
        check(botToken.isNotEmpty()) { "bot token missing" }

        val result = WorkerDeployer.deploy(
            context = appContext,
            cfToken = cfToken,
            accountId = config.accountId,
            botToken = botToken,
            workerName = workerName,
        )
        updateConfig {
            it.workerUrl = result.workerUrl
            it.workerName = result.workerName
            it.botUsername = result.botUsername
            it.pskEnc = store.seal(String(result.psk, Charsets.ISO_8859_1))
        }
        psk = result.psk
        result
    }

    /** Looks for /start in the bot's updates and links the chat. */
    suspend fun linkBot() = withContext(Dispatchers.IO) {
        val botToken = store.unseal(config.botTokenEnc)
        val psk = psk ?: error("not deployed")
        val bot = BotApi(botToken, BotApi.relayTransport(config.workerUrl, Crypto.deriveKeys(psk)))
        val ups = bot.getUpdates(0, 0)
        var chatId = 0L
        var lastId = 0L
        for (i in 0 until ups.length()) {
            val u = ups.getJSONObject(i)
            val id = u.optLong("update_id")
            if (id > lastId) lastId = id
            val msg = u.optJSONObject("message") ?: continue
            val chat = msg.optJSONObject("chat") ?: continue
            if (chat.optLong("id") != 0L) chatId = chat.optLong("id")
        }
        check(chatId != 0L) { "no /start found — open your bot in Telegram and press Start" }
        bot.getUpdates(lastId + 1, 0)
        val text = if (config.lang == "fa")
            "✅ آزادنت به این دستگاه متصل شد.\nهر بار که فیلترشکن وصل شود، اینجا به شما اطلاع داده می‌شود."
        else
            "✅ AzadNet is linked to this device.\nYou will get an alert here whenever the VPN connects."
        try {
            bot.sendMessage(chatId, text)
        } catch (ignored: Exception) {
        }
        updateConfig { it.botChatId = chatId }
        chatId to config.botUsername
    }

    /** Sends the connection alert (best effort). */
    fun notifyConnected() {
        val chatId = config.botChatId
        if (chatId == 0L) return
        val psk = psk ?: return
        val botToken = try {
            store.unseal(config.botTokenEnc)
        } catch (e: Exception) {
            return
        }
        Thread {
            try {
                BotApi(botToken, BotApi.relayTransport(config.workerUrl, Crypto.deriveKeys(psk)))
                    .sendMessage(chatId, "🔓 AzadNet connected from this device.")
            } catch (ignored: Exception) {
            }
        }.start()
    }

    fun reset() {
        store.clear()
        config = Store.Config()
        psk = null
        _status.value = Status.Disconnected
    }

    private lateinit var appContext: Context

    fun initForService(context: Context) {
        appContext = context.applicationContext
        init(context)
    }

    fun initForUi(context: Context) {
        appContext = context.applicationContext
        init(context)
    }
}
