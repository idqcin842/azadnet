package com.azadnet.app

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.material3.MaterialTheme.typography
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.azadnet.app.data.AppState
import com.azadnet.app.net.CfApi
import com.azadnet.app.ui.AzadNetTheme
import com.azadnet.app.ui.Strings
import com.azadnet.app.ui.theme.AzadPalette
import com.azadnet.app.vpn.AzadVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppState.initForUi(this)
        setContent {
            var dark by remember { mutableStateOf(false) }
            AzadNetTheme(darkTheme = dark) {
                AzadApp(
                    dark = dark,
                    onToggleDark = { dark = !dark },
                )
            }
        }
    }
}

private enum class Screen { Welcome, Cf, Bot, Deploy, Link, Connect, Logs }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AzadApp(dark: Boolean, onToggleDark: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val status by AppState.status.collectAsState()

    var lang by remember { mutableStateOf(AppState.config.lang) }
    var screen by remember {
        mutableStateOf(
            when {
                AppState.config.configured -> Screen.Connect
                AppState.config.cfTokenEnc.isNotEmpty() && AppState.config.botTokenEnc.isNotEmpty() -> Screen.Deploy
                AppState.config.cfTokenEnc.isNotEmpty() -> Screen.Bot
                AppState.config.cfDraftEnc.isNotEmpty() -> Screen.Cf
                else -> Screen.Welcome
            }
        )
    }
    var snackbar by remember { mutableStateOf<String?>(null) }
    val t: (String) -> String = { key -> Strings.t(lang, key) }

    val vpnLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            ContextCompat.startForegroundService(
                ctx, Intent(ctx, AzadVpnService::class.java)
            )
        } else {
            snackbar = t("err_vpn_permission")
        }
    }

    val rtl = lang == "fa"
    CompositionLocalProvider(LocalLayoutDirection provides if (rtl) LayoutDirection.Rtl else LayoutDirection.Ltr) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text(t("app_name"), fontWeight = FontWeight.SemiBold) },
                    actions = {
                        TextButton(onClick = onToggleDark) { Text(t("theme")) }
                        TextButton(onClick = {
                            lang = if (lang == "fa") "en" else "fa"
                            AppState.updateConfig { it.lang = lang }
                        }) { Text(if (lang == "fa") "English" else "فارسی") }
                    }
                )
            },
        ) { pad ->
            Column(
                Modifier
                    .padding(pad)
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 12.dp)
            ) {
                when (screen) {
                    Screen.Welcome -> WelcomeScreen(t) { screen = Screen.Cf }
                    Screen.Cf -> CfScreen(
                        t = t, busy = { snackbar = it },
                        onDone = { screen = Screen.Bot },
                        onBack = { screen = Screen.Welcome },
                    )
                    Screen.Bot -> BotScreen(
                        t = t, notify = { snackbar = it },
                        onDone = { screen = Screen.Deploy },
                        onBack = { screen = Screen.Cf },
                    )
                    Screen.Deploy -> DeployScreen(
                        t = t, notify = { snackbar = it },
                        onDone = { screen = Screen.Link },
                        onBack = { screen = Screen.Bot },
                    )
                    Screen.Link -> LinkScreen(
                        t = t, notify = { snackbar = it },
                        onDone = { screen = Screen.Connect },
                        onSkip = { screen = Screen.Connect },
                    )
                    Screen.Connect -> ConnectScreen(
                        t = t, status = status,
                        onConnect = {
                            val prep = VpnService.prepare(ctx)
                            if (prep != null) vpnLauncher.launch(prep)
                            else ContextCompat.startForegroundService(
                                ctx, Intent(ctx, AzadVpnService::class.java)
                            )
                        },
                        onDisconnect = {
                            val i = Intent(ctx, AzadVpnService::class.java)
                                .setAction(AzadVpnService.ACTION_STOP)
                            ctx.startService(i)
                        },
                        onSettings = { snackbar = t("settings_title") },
                        onLogs = { screen = Screen.Logs },
                        onReset = {
                            scope.launch {
                                AppState.reset()
                                screen = Screen.Welcome
                            }
                        },
                    )
                    Screen.Logs -> com.azadnet.app.ui.LogsScreen(
                        lang = AppState.config.lang,
                        onBack = { screen = Screen.Connect },
                    )
                }
                snackbar?.let { msg ->
                    Spacer(Modifier.height(24.dp))
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.secondaryContainer
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            msg,
                            modifier = Modifier.padding(16.dp),
                            style = typography.bodyMedium,
                        )
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- screens

@Composable
private fun WelcomeScreen(t: (String) -> String, onStart: () -> Unit) {
    Text(t("welcome_title"), style = typography.headlineMedium, fontWeight = FontWeight.SemiBold)
    Spacer(Modifier.height(12.dp))
    Text(t("welcome_body"), style = typography.bodyLarge)
    Spacer(Modifier.height(16.dp))
    FeatureCard(t("welcome_f1_t"), t("welcome_f1_d"))
    FeatureCard(t("welcome_f2_t"), t("welcome_f2_d"))
    FeatureCard(t("welcome_f3_t"), t("welcome_f3_d"))
    Spacer(Modifier.height(16.dp))
    Button(onClick = onStart, modifier = Modifier.fillMaxWidth()) { Text(t("get_started")) }
}

@Composable
private fun FeatureCard(title: String, body: String) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(title, style = typography.titleMedium, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(4.dp))
            Text(body, style = typography.bodyMedium)
        }
    }
}

@Composable
private fun CfScreen(
    t: (String) -> String,
    busy: (String?) -> Unit,
    onDone: () -> Unit,
    onBack: () -> Unit,
) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var token by remember {
        mutableStateOf(try { AppState.store.unseal(AppState.config.cfDraftEnc) } catch (e: Exception) { "" })
    }
    var loading by remember { mutableStateOf(false) }
    var showToken by remember { mutableStateOf(false) }

    // Persist the draft so the wizard resumes exactly here after a restart.
    LaunchedEffect(token) {
        kotlinx.coroutines.delay(600)
        AppState.updateConfig { it.cfDraftEnc = if (token.isEmpty()) "" else AppState.store.seal(token) }
    }

    Text(t("cf_title"), style = typography.headlineSmall, fontWeight = FontWeight.SemiBold)
    Spacer(Modifier.height(8.dp))
    Text(t("cf_body"), style = typography.bodyMedium)
    InstructionCard(
        t("cf_how_title"),
        listOf(t("cf_how_1"), t("cf_how_2"), t("cf_how_3")),
    ) {
        OpenLinkButton(t("cf_create_token"), CfApi.tokenTemplateUrl("AzadNet Relay"), ctx)
    }
    WarningCard(t("cf_warn_title"), t("cf_warn_body"))
    Spacer(Modifier.height(8.dp))
    TokenField(t("cf_token_label"), t("cf_token_ph"), token, showToken, { token = it }, { showToken = !showToken })
    Spacer(Modifier.height(12.dp))
    if (loading) LinearProgressIndicator(Modifier.fillMaxWidth())
    Row {
        Button(enabled = !loading, onClick = {
            if (token.isBlank()) {
                busy(t("err_fill_token"))
                return@Button
            }
            loading = true
            scope.launch {
                try {
                    AppState.setupCloudflare(token)
                    AppState.updateConfig { it.cfDraftEnc = "" }
                    busy(t("ok_cf"))
                    onDone()
                } catch (e: Exception) {
                    val msg = e.message ?: ""
                    busy(if (msg.contains("Unable to resolve") || msg.contains("timeout") || msg.contains("failed to connect"))
                        t("err_cf_network") else t("err_cf_invalid"))
                } finally {
                    loading = false
                }
            }
        }) { Text(t("validate_continue")) }
        Spacer(Modifier.width(8.dp))
        TextButton(onClick = onBack) { Text(t("back")) }
    }
}

@Composable
private fun BotScreen(
    t: (String) -> String,
    notify: (String?) -> Unit,
    onDone: () -> Unit,
    onBack: () -> Unit,
) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var token by remember {
        mutableStateOf(try { AppState.store.unseal(AppState.config.botDraftEnc) } catch (e: Exception) { "" })
    }
    var loading by remember { mutableStateOf(false) }
    var showToken by remember { mutableStateOf(false) }

    // Persist the draft so the wizard resumes exactly here after a restart.
    LaunchedEffect(token) {
        kotlinx.coroutines.delay(600)
        AppState.updateConfig { it.botDraftEnc = if (token.isEmpty()) "" else AppState.store.seal(token) }
    }

    Text(t("bot_title"), style = typography.headlineSmall, fontWeight = FontWeight.SemiBold)
    Spacer(Modifier.height(8.dp))
    Text(t("bot_body"), style = typography.bodyMedium)
    InstructionCard(
        t("bot_how_title"),
        listOf(t("bot_how_1"), t("bot_how_2"), t("bot_how_3")),
    ) {
        OpenLinkButton(t("bot_open_botfather"), "https://t.me/BotFather", ctx)
    }
    WarningCard(
        t("bot_warn_title"),
        t("bot_warn_1") + "\n• " + t("bot_warn_2") + "\n• " + t("bot_warn_3") + "\n• " + t("bot_warn_4"),
    )
    Spacer(Modifier.height(8.dp))
    TokenField(t("bot_token_label"), t("bot_token_ph"), token, showToken, { token = it }, { showToken = !showToken })
    Spacer(Modifier.height(12.dp))
    if (loading) LinearProgressIndicator(Modifier.fillMaxWidth())
    Row {
        Button(enabled = !loading, onClick = {
            if (token.isBlank()) {
                notify(t("err_fill_token"))
                return@Button
            }
            loading = true
            scope.launch {
                try {
                    val (validated, _) = AppState.setupBot(token)
                    AppState.updateConfig { it.botDraftEnc = "" }
                    notify(if (validated) t("ok_bot") else t("err_bot_pending"))
                    onDone()
                } catch (e: Exception) {
                    notify(t("err_bot_invalid"))
                } finally {
                    loading = false
                }
            }
        }) { Text(t("validate_continue")) }
        Spacer(Modifier.width(8.dp))
        TextButton(onClick = onBack) { Text(t("back")) }
    }
}

@Composable
private fun DeployScreen(
    t: (String) -> String,
    notify: (String?) -> Unit,
    onDone: () -> Unit,
    onBack: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var loading by remember { mutableStateOf(false) }
    var workerUrl by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val clipboard = LocalClipboardManager.current

    Text(t("deploy_title"), style = typography.headlineSmall, fontWeight = FontWeight.SemiBold)
    Spacer(Modifier.height(8.dp))
    Text(t("deploy_body"), style = typography.bodyMedium)
    Card(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
        Column(Modifier.padding(16.dp)) {
            SummaryRow(t("summary_account"), AppState.config.accountName.ifEmpty { "—" })
            SummaryRow(t("summary_bot"), AppState.config.botUsername.ifEmpty { "—" })
            SummaryRow(t("summary_worker"), AppState.config.workerName)
        }
    }
    if (loading) LinearProgressIndicator(Modifier.fillMaxWidth())
    if (workerUrl.isNotEmpty()) {
        Card(
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            colors = CardDefaults.cardColors(containerColor = AzadPalette.successContainer),
        ) {
            Column(Modifier.padding(16.dp)) {
                Text(t("deploy_ok_title"), fontWeight = FontWeight.SemiBold)
                Text(t("deploy_ok_body"))
                Text(workerUrl, style = typography.bodySmall)
                TextButton(onClick = {
                    clipboard.setText(androidx.compose.ui.text.AnnotatedString(workerUrl))
                    notify(t("copied"))
                }) { Text(t("copy")) }
            }
        }
    }
    error?.let {
        Card(
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        ) {
            Column(Modifier.padding(16.dp)) {
                Text(t("deploy_fail_title"), fontWeight = FontWeight.SemiBold)
                Text(it, style = typography.bodySmall)
            }
        }
    }
    Row {
        Button(enabled = !loading, onClick = {
            loading = true
            error = null
            scope.launch {
                try {
                    val r = AppState.deploy()
                    workerUrl = r.workerUrl
                    notify(if (r.botValidated) t("ok_deploy") else t("err_bot_pending"))
                    onDone()
                } catch (e: Exception) {
                    error = e.message
                } finally {
                    loading = false
                }
            }
        }) { Text(t("deploy_now")) }
        Spacer(Modifier.width(8.dp))
        TextButton(onClick = onBack) { Text(t("back")) }
    }
}

@Composable
private fun LinkScreen(
    t: (String) -> String,
    notify: (String?) -> Unit,
    onDone: () -> Unit,
    onSkip: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var loading by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    Text(t("link_title"), style = typography.headlineSmall, fontWeight = FontWeight.SemiBold)
    Spacer(Modifier.height(8.dp))
    Text(t("link_body"), style = typography.bodyMedium)
    InstructionCard(
        t("link_how_title"),
        listOf(t("link_how_1"), t("link_how_2"), t("link_how_3")),
    )
    error?.let {
        Card(
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        ) { Text(it, Modifier.padding(16.dp)) }
    }
    Row {
        Button(enabled = !loading, onClick = {
            loading = true
            error = null
            scope.launch {
                try {
                    AppState.linkBot()
                    notify(t("ok_link"))
                    onDone()
                } catch (e: Exception) {
                    error = e.message
                } finally {
                    loading = false
                }
            }
        }) { Text(t("link_check")) }
        Spacer(Modifier.width(8.dp))
        TextButton(onClick = onSkip) { Text(t("skip_later")) }
    }
}

@Composable
private fun ConnectScreen(
    t: (String) -> String,
    status: AppState.Status,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onSettings: () -> Unit,
    onLogs: () -> Unit,
    onReset: () -> Unit,
) {
    Text(t("connect_title"), style = typography.headlineSmall, fontWeight = FontWeight.SemiBold)
    Spacer(Modifier.height(12.dp))

    val (statusText, statusColor) = when (status) {
        is AppState.Status.Connected -> t("status_on") to AzadPalette.success
        is AppState.Status.Connecting -> t("status_connecting") to MaterialTheme.colorScheme.tertiary
        is AppState.Status.Error -> (status.message to MaterialTheme.colorScheme.error)
        else -> t("status_off") to MaterialTheme.colorScheme.outline
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Spacer(Modifier.width(4.dp))
        androidx.compose.foundation.layout.Box(
            Modifier
                .height(12.dp)
                .width(12.dp)
        ) {
            androidx.compose.foundation.Canvas(Modifier.fillMaxSize()) {
                drawCircle(color = statusColor)
            }
        }
        Spacer(Modifier.width(10.dp))
        Text(statusText, style = typography.titleMedium)
    }
    Spacer(Modifier.height(16.dp))
    Text(t("connect_vpn_body"), style = typography.bodyMedium)
    Spacer(Modifier.height(16.dp))

    val connected = status is AppState.Status.Connected
    val connecting = status is AppState.Status.Connecting
    Button(
        onClick = { if (connected) onDisconnect() else onConnect() },
        enabled = !connecting,
        modifier = Modifier.fillMaxWidth().height(56.dp),
    ) {
        if (connecting) {
            CircularProgressIndicator(
                Modifier.height(22.dp),
                color = MaterialTheme.colorScheme.onPrimary,
                strokeWidth = 2.dp,
            )
        } else {
            Text(if (connected) t("disconnect") else t("connect"), style = typography.titleMedium)
        }
    }

    Spacer(Modifier.height(16.dp))
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Text(t("connect_stats_title"), fontWeight = FontWeight.SemiBold)
            SummaryRow(t("stat_worker"), AppState.config.workerUrl.ifEmpty { "—" })
            SummaryRow(
                t("stat_bot"),
                if (AppState.config.botUsername.isNotEmpty()) "@" + AppState.config.botUsername else "—"
            )
        }
    }
    Spacer(Modifier.height(8.dp))
    Row {
        TextButton(onClick = onSettings) { Text(t("settings")) }
        TextButton(onClick = onLogs) { Text(t("logs")) }
        TextButton(onClick = onReset) { Text(t("reset_everything")) }
    }
}

// ---------------------------------------------------------------- widgets

@Composable
private fun InstructionCard(
    title: String,
    steps: List<String>,
    action: (@Composable () -> Unit)? = null,
) {
    Card(
        modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(title, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(6.dp))
            steps.forEachIndexed { i, s ->
                Text("${i + 1}. $s", style = typography.bodyMedium)
                Spacer(Modifier.height(2.dp))
            }
            action?.let {
                Spacer(Modifier.height(8.dp))
                it()
            }
        }
    }
}

@Composable
private fun WarningCard(title: String, body: String) {
    Card(
        modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer),
    ) {
        Column(Modifier.padding(16.dp)) {
            Text("⚠ $title", fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(4.dp))
            Text(body, style = typography.bodySmall)
        }
    }
}

@Composable
private fun TokenField(
    label: String,
    placeholder: String,
    value: String,
    show: Boolean,
    onChange: (String) -> Unit,
    onToggleShow: () -> Unit = {},
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = { Text(placeholder) },
        singleLine = true,
        visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            TextButton(onClick = onToggleShow) { Text(if (show) "🙈" else "👁") }
        },
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun SummaryRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(label, style = typography.bodyMedium, modifier = Modifier.weight(1f))
        Text(
            value, style = typography.bodyMedium, fontWeight = FontWeight.Medium,
            textAlign = TextAlign.End, modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun OpenLinkButton(text: String, url: String, ctx: Context) {
    Button(onClick = {
        val i = Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url))
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(i)
    }) { Text(text) }
}
