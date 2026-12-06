package com.azadnet.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.azadnet.app.data.AppLog

/** Live view of the in-app log — copy or clear it when reporting a problem. */
@Composable
fun LogsScreen(lang: String, onBack: () -> Unit) {
    val t: (String) -> String = { Strings.t(lang, it) }
    val version by AppLog.version.collectAsState()
    val entries = remember(version) { AppLog.snapshot() }
    val clipboard = LocalClipboardManager.current

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                t("logs_title"),
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f)
            )
            TextButton(onClick = onBack) { Text(t("back")) }
        }
        Spacer(Modifier.height(4.dp))
        Text(t("logs_hint"), style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        Row {
            TextButton(onClick = {
                clipboard.setText(AnnotatedString(AppLog.copyText()))
            }) { Text(t("logs_copy")) }
            TextButton(onClick = { AppLog.clear() }) { Text(t("logs_clear")) }
        }
        Spacer(Modifier.height(8.dp))
        if (entries.isEmpty()) {
            Text(t("logs_empty"), style = MaterialTheme.typography.bodyMedium)
        } else {
            Card(Modifier.fillMaxSize()) {
                Column(
                    Modifier
                        .verticalScroll(rememberScrollState())
                        .padding(12.dp)
                ) {
                    for (e in entries) {
                        val color = when (e.level) {
                            AppLog.Level.E -> MaterialTheme.colorScheme.error
                            AppLog.Level.W -> MaterialTheme.colorScheme.tertiary
                            else -> MaterialTheme.colorScheme.onSurface
                        }
                        Text(
                            AppLog.fmt(e),
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = color
                        )
                    }
                }
            }
        }
    }
}
