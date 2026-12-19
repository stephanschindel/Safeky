// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android

import android.os.Bundle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.safeky.android.data.VaultState
import org.safeky.android.ui.ImportScreen
import org.safeky.android.ui.ItemDetailScreen
import org.safeky.android.ui.ItemEditorScreen
import org.safeky.android.ui.LockScreen
import org.safeky.android.ui.SettingsScreen
import org.safeky.android.ui.SyncScreen
import org.safeky.android.ui.VaultListScreen
import org.safeky.android.ui.theme.SafekyTheme
import uniffi.safeky_ffi.VaultSummary

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { SafekyApp() }
    }
}

private sealed interface AppScreen {
    data object Vault : AppScreen
    data class Detail(val itemId: String) : AppScreen
    data class Edit(val itemId: String?, val initialKind: String) : AppScreen
    data object Settings : AppScreen
    data object Import : AppScreen
    data object Sync : AppScreen
}

@Composable
fun SafekyApp() {
    val context = LocalContext.current
    val app = context.applicationContext as SafekyApplication
    val vaultState by app.repository.state.collectAsStateWithLifecycle()
    val prefs by app.settings.preferences.collectAsStateWithLifecycle()

    SafekyTheme(prefs.themeMode) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background,
        ) {
            when (val current = vaultState) {
                VaultState.NoVault, VaultState.Locked -> LockScreen(
                    app = app,
                    hasVault = current is VaultState.Locked,
                    prefs = prefs,
                )

                is VaultState.Unlocked -> UnlockedApp(
                    app = app,
                    summary = current.summary,
                )
            }
        }
    }
}

@Composable
private fun UnlockedApp(
    app: SafekyApplication,
    summary: VaultSummary,
) {
    val prefs by app.settings.preferences.collectAsStateWithLifecycle()
    val recoveryCode by app.repository.recoveryCode.collectAsStateWithLifecycle()
    var screen by remember { mutableStateOf<AppScreen>(AppScreen.Vault) }
    var refreshKey by remember { mutableStateOf(0) }

    fun goVault() {
        refreshKey += 1
        screen = AppScreen.Vault
    }

    when (val current = screen) {
        AppScreen.Vault -> VaultListScreen(
            app = app,
            summary = summary,
            refreshKey = refreshKey,
            onOpenItem = { screen = AppScreen.Detail(it) },
            onAddItem = { screen = AppScreen.Edit(null, it) },
            onOpenSettings = { screen = AppScreen.Settings },
        )

        is AppScreen.Detail -> {
            BackHandler { goVault() }
            ItemDetailScreen(
                app = app,
                itemId = current.itemId,
                onBack = { goVault() },
                onEdit = { screen = AppScreen.Edit(current.itemId, "login") },
            )
        }

        is AppScreen.Edit -> {
            BackHandler { goVault() }
            ItemEditorScreen(
                app = app,
                itemId = current.itemId,
                initialKind = current.initialKind,
                onDone = { goVault() },
                onCancel = { goVault() },
            )
        }

        AppScreen.Settings -> {
            BackHandler { goVault() }
            SettingsScreen(
                app = app,
                prefs = prefs,
                summary = summary,
                onBack = { goVault() },
                onOpenImport = { screen = AppScreen.Import },
                onOpenSync = { screen = AppScreen.Sync },
            )
        }

        AppScreen.Import -> {
            BackHandler { goVault() }
            ImportScreen(
                app = app,
                onBack = { screen = AppScreen.Settings },
                onDone = { goVault() },
            )
        }

        AppScreen.Sync -> {
            BackHandler { goVault() }
            SyncScreen(
                app = app,
                prefs = prefs,
                onBack = { screen = AppScreen.Settings },
            )
        }
    }

    val pendingRecovery = recoveryCode
    if (pendingRecovery != null) {
        AlertDialog(
            onDismissRequest = { /* must be explicitly acknowledged */ },
            title = { Text("Recovery-Code") },
            text = {
                androidx.compose.foundation.layout.Column(
                    modifier = Modifier.padding(vertical = 4.dp),
                ) {
                    Text(
                        "Dieser Code wird nur einmal angezeigt. Bewahre ihn getrennt von der Master-Passphrase auf:",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    androidx.compose.foundation.layout.Spacer(
                        modifier = Modifier.padding(vertical = 6.dp),
                    )
                    SelectionContainer {
                        Text(
                            text = pendingRecovery,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodyLarge,
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { app.repository.acknowledgeRecoveryCode() }) {
                    Text("Ich habe den Code gesichert")
                }
            },
        )
    }
}
