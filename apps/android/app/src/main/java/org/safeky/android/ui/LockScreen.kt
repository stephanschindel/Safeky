// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.launch
import org.safeky.android.SafekyApplication
import org.safeky.android.crypto.BiometricUnlock
import org.safeky.android.data.AppPreferences

@Composable
fun LockScreen(
    app: SafekyApplication,
    hasVault: Boolean,
    prefs: AppPreferences,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
            .navigationBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Column(
            modifier = Modifier.widthIn(max = 460.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = "Safeky",
                style = MaterialTheme.typography.headlineLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = "Lokal, offline und Ende-zu-Ende verschlüsselt. Alpha-Entwurf.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))

            if (!hasVault) {
                CreateVaultForm(
                    busy = busy,
                    error = error,
                    onCreate = { name, passphrase, repeat ->
                        error = null
                        if (passphrase.length < 12) {
                            error = "Die Master-Passphrase benötigt mindestens 12 Zeichen."
                            return@CreateVaultForm
                        }
                        if (passphrase != repeat) {
                            error = "Die Passphrasen stimmen nicht überein."
                            return@CreateVaultForm
                        }
                        busy = true
                        scope.launch {
                            runCatching { app.repository.createVault(passphrase, name) }
                                .onFailure { error = it.userMessage() }
                            busy = false
                        }
                    },
                )
            } else {
                UnlockVaultForm(
                    app = app,
                    prefs = prefs,
                    busy = busy,
                    error = error,
                    setBusy = { busy = it },
                    setError = { error = it },
                    context = context,
                )
            }
        }
    }
}

@Composable
private fun CreateVaultForm(
    busy: Boolean,
    error: String?,
    onCreate: (name: String, passphrase: String, repeat: String) -> Unit,
) {
    var name by remember { mutableStateOf("Mein Vault") }
    var passphrase by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }

    Text("Neuen Vault anlegen", style = MaterialTheme.typography.titleMedium)
    OutlinedTextField(
        value = name,
        onValueChange = { name = it },
        label = { Text("Vault-Name") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
        enabled = !busy,
    )
    OutlinedTextField(
        value = passphrase,
        onValueChange = { passphrase = it },
        label = { Text("Master-Passphrase (min. 12 Zeichen)") },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        modifier = Modifier.fillMaxWidth(),
        enabled = !busy,
    )
    OutlinedTextField(
        value = repeat,
        onValueChange = { repeat = it },
        label = { Text("Passphrase wiederholen") },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        modifier = Modifier.fillMaxWidth(),
        enabled = !busy,
    )
    error?.let { ErrorText(it) }
    Button(
        onClick = { onCreate(name, passphrase, repeat) },
        enabled = !busy,
        modifier = Modifier.fillMaxWidth(),
    ) {
        if (busy) {
            CircularProgressIndicator(modifier = Modifier.height(20.dp), strokeWidth = 2.dp)
        } else {
            Text("Vault erstellen")
        }
    }
    Text(
        "Der Recovery-Code wird nach dem Anlegen genau einmal angezeigt. Ohne Passphrase, Recovery-Code oder Backup sind die Daten nicht wiederherstellbar.",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun UnlockVaultForm(
    app: SafekyApplication,
    prefs: AppPreferences,
    busy: Boolean,
    error: String?,
    setBusy: (Boolean) -> Unit,
    setError: (String?) -> Unit,
    context: android.content.Context,
) {
    val scope = rememberCoroutineScope()
    var useRecovery by remember { mutableStateOf(false) }
    var secret by remember { mutableStateOf("") }

    Text("Vault entsperren", style = MaterialTheme.typography.titleMedium)
    OutlinedTextField(
        value = secret,
        onValueChange = { secret = it },
        label = {
            Text(if (useRecovery) "Recovery-Code" else "Master-Passphrase")
        },
        singleLine = !useRecovery,
        visualTransformation = if (useRecovery) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
            keyboardType = if (useRecovery) KeyboardType.Text else KeyboardType.Password,
        ),
        modifier = Modifier.fillMaxWidth(),
        enabled = !busy,
    )
    error?.let { ErrorText(it) }
    Button(
        onClick = {
            setError(null)
            if (secret.isBlank()) {
                setError(if (useRecovery) "Bitte Recovery-Code eingeben." else "Bitte Passphrase eingeben.")
                return@Button
            }
            setBusy(true)
            scope.launch {
                runCatching {
                    if (useRecovery) {
                        app.repository.unlockWithRecovery(secret)
                    } else {
                        app.repository.unlock(secret)
                    }
                }.onFailure { setError(it.userMessage()) }
                setBusy(false)
            }
        },
        enabled = !busy && secret.isNotBlank(),
        modifier = Modifier.fillMaxWidth(),
    ) {
        if (busy) {
            CircularProgressIndicator(modifier = Modifier.height(20.dp), strokeWidth = 2.dp)
        } else {
            Text(if (useRecovery) "Mit Recovery-Code entsperren" else "Entsperren")
        }
    }

    if (!useRecovery &&
        prefs.biometricEnabled &&
        BiometricUnlock.hasStoredSecret(context) &&
        BiometricUnlock.isAvailable(context)
    ) {
        OutlinedButton(
            onClick = {
                setError(null)
                val activity = context as? FragmentActivity
                if (activity == null) {
                    setError("Biometrie ist in dieser Ansicht nicht verfügbar.")
                    return@OutlinedButton
                }
                setBusy(true)
                scope.launch {
                    runCatching {
                        val passphrase = BiometricUnlock.decryptPassphrase(activity)
                        app.repository.unlock(passphrase)
                    }.onFailure { setError(it.userMessage()) }
                    setBusy(false)
                }
            },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Mit Biometrie entsperren")
        }
    }

    TextButton(
        onClick = {
            useRecovery = !useRecovery
            secret = ""
            setError(null)
        },
        enabled = !busy,
    ) {
        Text(
            if (useRecovery) {
                "Stattdessen Master-Passphrase verwenden"
            } else {
                "Mit Recovery-Code entsperren"
            },
        )
    }
    Text(
        "Hinweis: Es gibt kein Konto und keine Cloud-Wiederherstellung. Bewahre Backup und Recovery-Code getrennt auf.",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun ErrorText(message: String) {
    Text(
        text = message,
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.bodyMedium,
    )
}
