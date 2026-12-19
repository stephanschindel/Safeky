// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.ui

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.safeky.android.SafekyApplication
import org.safeky.android.crypto.BiometricUnlock
import org.safeky.android.data.AppPreferences
import org.safeky.android.data.ImportFormat
import org.safeky.android.data.PlaintextFormat
import org.safeky.android.data.ThemeMode
import uniffi.safeky_ffi.DeviceEntryRecord
import uniffi.safeky_ffi.FolderRecord
import uniffi.safeky_ffi.ImportPreviewRecord
import uniffi.safeky_ffi.VaultSummary

private data class PendingPlaintext(
    val bytes: ByteArray,
    val warnings: List<String>,
)

private suspend fun Context.readUriBytes(uri: Uri): ByteArray = withContext(Dispatchers.IO) {
    contentResolver.openInputStream(uri)?.use { it.readBytes() }
        ?: error("Datei konnte nicht gelesen werden.")
}

private suspend fun Context.writeUriBytes(uri: Uri, bytes: ByteArray) {
    withContext(Dispatchers.IO) {
        contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
            ?: error("Datei konnte nicht geschrieben werden.")
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    app: SafekyApplication,
    prefs: AppPreferences,
    summary: VaultSummary,
    onBack: () -> Unit,
    onOpenImport: () -> Unit,
    onOpenSync: () -> Unit,
) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val scope = rememberCoroutineScope()

    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var deviceName by remember(prefs.deviceName) { mutableStateOf(prefs.deviceName) }

    var showBiometricDialog by remember { mutableStateOf(false) }
    var biometricPassphrase by remember { mutableStateOf("") }
    var showChangePassphrase by remember { mutableStateOf(false) }
    var newPassphrase by remember { mutableStateOf("") }
    var newPassphraseRepeat by remember { mutableStateOf("") }
    var showRestoreDialog by remember { mutableStateOf(false) }
    var restoreBytes by remember { mutableStateOf<ByteArray?>(null) }
    var restoreSecret by remember { mutableStateOf("") }
    var restoreUseRecovery by remember { mutableStateOf(false) }
    var showPlaintextDialog by remember { mutableStateOf(false) }
    var plaintextPassphrase by remember { mutableStateOf("") }
    var plaintextFormat by remember { mutableStateOf(PlaintextFormat.BITWARDEN_JSON) }

    var pendingBackup by remember { mutableStateOf<ByteArray?>(null) }
    var pendingPlaintext by remember { mutableStateOf<PendingPlaintext?>(null) }

    val createBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val bytes = pendingBackup
        pendingBackup = null
        if (uri != null && bytes != null) {
            scope.launch {
                runCatching { context.writeUriBytes(uri, bytes) }
                    .onSuccess { status = "Verschlüsseltes Backup gespeichert." }
                    .onFailure { error = it.userMessage() }
            }
        }
    }

    val openRestoreLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            scope.launch {
                runCatching { context.readUriBytes(uri) }
                    .onSuccess {
                        restoreBytes = it
                        restoreSecret = ""
                        restoreUseRecovery = false
                        showRestoreDialog = true
                    }
                    .onFailure { error = it.userMessage() }
            }
        }
    }

    val createPlaintextLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val pending = pendingPlaintext
        pendingPlaintext = null
        if (uri != null && pending != null) {
            scope.launch {
                runCatching { context.writeUriBytes(uri, pending.bytes) }
                    .onSuccess {
                        status = buildString {
                            append("Klartext-Export gespeichert.")
                            if (pending.warnings.isNotEmpty()) {
                                append(" Hinweise: ")
                                append(pending.warnings.joinToString("; "))
                            }
                        }
                    }
                    .onFailure { error = it.userMessage() }
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Einstellungen") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Darstellung", style = MaterialTheme.typography.titleMedium)
            ThemeMode.entries.forEach { mode ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { app.settings.setThemeMode(mode) },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = prefs.themeMode == mode,
                        onClick = { app.settings.setThemeMode(mode) },
                    )
                    Text(mode.label)
                }
            }

            Text("Sicherheit", style = MaterialTheme.typography.titleMedium)
            Text("Auto-Lock nach Inaktivität im Hintergrund (Minuten, 0 = aus)")
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf(0, 1, 5, 15, 30, 60).forEach { minutes ->
                    FilterChip(
                        selected = prefs.autoLockMinutes == minutes,
                        onClick = { app.settings.setAutoLockMinutes(minutes) },
                        label = { Text(if (minutes == 0) "Aus" else "$minutes min") },
                    )
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = deviceName,
                    onValueChange = { deviceName = it },
                    label = { Text("Gerätename") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                    enabled = !busy,
                )
                TextButton(
                    onClick = {
                        app.settings.setDeviceName(deviceName)
                        status = "Gerätename gespeichert."
                    },
                    enabled = !busy,
                ) { Text("Speichern") }
            }

            Text("Biometrie", style = MaterialTheme.typography.titleSmall)
            if (prefs.biometricEnabled) {
                Text(
                    "Biometrischer Komfort-Unlock ist aktiv (Passphrase bleibt als Fallback verfügbar).",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedButton(
                    onClick = {
                        BiometricUnlock.clear(context)
                        app.settings.setBiometricEnabled(false)
                        status = "Biometrie deaktiviert."
                    },
                ) { Text("Biometrie deaktivieren") }
            } else {
                Text(
                    if (BiometricUnlock.isAvailable(context)) {
                        "Optional: Master-Passphrase mit Android-Keystore und Biometrie geschützt hinterlegen."
                    } else {
                        "Keine starke Biometrie auf diesem Gerät verfügbar."
                    },
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedButton(
                    onClick = {
                        biometricPassphrase = ""
                        showBiometricDialog = true
                    },
                    enabled = !busy && BiometricUnlock.isAvailable(context) && activity != null,
                ) { Text("Biometrie aktivieren") }
            }

            OutlinedButton(
                onClick = {
                    newPassphrase = ""
                    newPassphraseRepeat = ""
                    showChangePassphrase = true
                },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Master-Passphrase ändern") }

            Text("Backup & Import", style = MaterialTheme.typography.titleMedium)
            Button(
                onClick = {
                    error = null
                    status = null
                    busy = true
                    scope.launch {
                        runCatching { app.repository.exportEncryptedBackup() }
                            .onSuccess {
                                pendingBackup = it
                                createBackupLauncher.launch("safeky-backup-${System.currentTimeMillis()}.safeky")
                            }
                            .onFailure { error = it.userMessage() }
                        busy = false
                    }
                },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Verschlüsseltes .safeky-Backup exportieren") }

            OutlinedButton(
                onClick = { openRestoreLauncher.launch(arrayOf("*/*")) },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Backup wiederherstellen (.safeky)") }

            OutlinedButton(
                onClick = onOpenImport,
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Import (Bitwarden/CSV/KDBX/1PUX)") }

            OutlinedButton(
                onClick = {
                    plaintextPassphrase = ""
                    plaintextFormat = PlaintextFormat.BITWARDEN_JSON
                    showPlaintextDialog = true
                },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Klartext-Export (Bitwarden JSON/CSV)") }

            Text("Synchronisation (Beta, manueller Bundle-Austausch)", style = MaterialTheme.typography.titleMedium)
            OutlinedButton(
                onClick = onOpenSync,
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Geräte & Sync-Bundles") }

            Text("Über diesen Vault", style = MaterialTheme.typography.titleMedium)
            Text(
                "Vault-ID: ${summary.vaultId.take(12)}…\nEpoche: ${summary.epoch}\n" +
                    "Einträge: ${summary.itemCount}, Ordner: ${summary.folderCount}, Anhänge: ${summary.attachmentCount}\n" +
                    "Format v1 (ADR-0008), Alpha – kein externes Audit.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            status?.let {
                Text(it, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodyMedium)
            }
            error?.let {
                Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
            }
            Text(
                "Hinweis: Android-Backups sind für Safeky deaktiviert. Nur manuell exportierte, verschlüsselte .safeky-Backups verlassen die App.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }

    if (showBiometricDialog) {
        AlertDialog(
            onDismissRequest = { if (!busy) showBiometricDialog = false },
            title = { Text("Biometrie aktivieren") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Bitte aktuelle Master-Passphrase eingeben. Sie wird nach Biometrie-Bestätigung Keystore-geschützt gespeichert.")
                    OutlinedTextField(
                        value = biometricPassphrase,
                        onValueChange = { biometricPassphrase = it },
                        label = { Text("Master-Passphrase") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    )
                    error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val activityOrNull = activity
                        if (activityOrNull == null) return@TextButton
                        error = null
                        busy = true
                        scope.launch {
                            runCatching {
                                if (!app.repository.verifyPassphrase(biometricPassphrase)) {
                                    throw IllegalStateException("Die Master-Passphrase ist falsch.")
                                }
                                BiometricUnlock.enable(activityOrNull, biometricPassphrase)
                            }.onSuccess {
                                app.settings.setBiometricEnabled(true)
                                showBiometricDialog = false
                                biometricPassphrase = ""
                                status = "Biometrie aktiviert."
                            }.onFailure { error = it.userMessage() }
                            busy = false
                        }
                    },
                    enabled = !busy && biometricPassphrase.isNotEmpty(),
                ) { Text("Aktivieren") }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showBiometricDialog = false
                        biometricPassphrase = ""
                    },
                    enabled = !busy,
                ) { Text("Abbrechen") }
            },
        )
    }

    if (showChangePassphrase) {
        AlertDialog(
            onDismissRequest = { if (!busy) showChangePassphrase = false },
            title = { Text("Master-Passphrase ändern") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = newPassphrase,
                        onValueChange = { newPassphrase = it },
                        label = { Text("Neue Passphrase (min. 12 Zeichen)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    )
                    OutlinedTextField(
                        value = newPassphraseRepeat,
                        onValueChange = { newPassphraseRepeat = it },
                        label = { Text("Wiederholen") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    )
                    error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        error = null
                        if (newPassphrase.length < 12) {
                            error = "Die neue Passphrase benötigt mindestens 12 Zeichen."
                            return@TextButton
                        }
                        if (newPassphrase != newPassphraseRepeat) {
                            error = "Die Passphrasen stimmen nicht überein."
                            return@TextButton
                        }
                        busy = true
                        scope.launch {
                            runCatching { app.repository.changePassphrase(newPassphrase) }
                                .onSuccess {
                                    showChangePassphrase = false
                                    newPassphrase = ""
                                    newPassphraseRepeat = ""
                                    status = "Master-Passphrase geändert. Biometrie wurde zurückgesetzt."
                                }
                                .onFailure { error = it.userMessage() }
                            busy = false
                        }
                    },
                    enabled = !busy,
                ) { Text("Ändern") }
            },
            dismissButton = {
                TextButton(onClick = { showChangePassphrase = false }, enabled = !busy) {
                    Text("Abbrechen")
                }
            },
        )
    }

    if (showRestoreDialog && restoreBytes != null) {
        AlertDialog(
            onDismissRequest = { if (!busy) showRestoreDialog = false },
            title = { Text("Backup wiederherstellen") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Das Backup ersetzt den aktuellen lokalen Vault.")
                    OutlinedTextField(
                        value = restoreSecret,
                        onValueChange = { restoreSecret = it },
                        label = { Text(if (restoreUseRecovery) "Recovery-Code" else "Backup-Passphrase") },
                        singleLine = true,
                        visualTransformation = if (restoreUseRecovery) {
                            androidx.compose.ui.text.input.VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    )
                    Row(
                        modifier = Modifier.clickable(enabled = !busy) { restoreUseRecovery = !restoreUseRecovery },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(
                            selected = restoreUseRecovery,
                            onClick = { restoreUseRecovery = !restoreUseRecovery },
                        )
                        Text("Mit Recovery-Code entsperren")
                    }
                    error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val bytes = restoreBytes ?: return@TextButton
                        error = null
                        busy = true
                        scope.launch {
                            runCatching {
                                app.repository.restoreBackup(bytes, restoreSecret, restoreUseRecovery)
                            }.onSuccess {
                                showRestoreDialog = false
                                restoreBytes = null
                                restoreSecret = ""
                                status = "Backup wiederhergestellt und Vault entsperrt."
                            }.onFailure { error = it.userMessage() }
                            busy = false
                        }
                    },
                    enabled = !busy && restoreSecret.isNotBlank(),
                ) { Text("Wiederherstellen") }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showRestoreDialog = false
                        restoreBytes = null
                        restoreSecret = ""
                    },
                    enabled = !busy,
                ) { Text("Abbrechen") }
            },
        )
    }

    if (showPlaintextDialog) {
        AlertDialog(
            onDismissRequest = { if (!busy) showPlaintextDialog = false },
            title = { Text("Klartext-Export") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Der Export enthält Passwörter und Geheimnisse im Klartext. Nur nach ausdrücklicher Bestätigung und erneuter Passphrase-Eingabe fortfahren.")
                    PlaintextFormat.entries.forEach { format ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(enabled = !busy) { plaintextFormat = format },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = plaintextFormat == format,
                                onClick = { plaintextFormat = format },
                            )
                            Text(format.label)
                        }
                    }
                    OutlinedTextField(
                        value = plaintextPassphrase,
                        onValueChange = { plaintextPassphrase = it },
                        label = { Text("Aktuelle Master-Passphrase") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    )
                    error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        error = null
                        busy = true
                        scope.launch {
                            runCatching {
                                if (!app.repository.verifyPassphrase(plaintextPassphrase)) {
                                    throw IllegalStateException("Die Master-Passphrase ist falsch.")
                                }
                                app.repository.exportPlaintext(plaintextFormat, true)
                            }.onSuccess { output ->
                                showPlaintextDialog = false
                                plaintextPassphrase = ""
                                pendingPlaintext = PendingPlaintext(output.bytes, output.warnings)
                                val filename = when (plaintextFormat) {
                                    PlaintextFormat.BITWARDEN_JSON -> "safeky-export.json"
                                    PlaintextFormat.CSV -> "safeky-export.csv"
                                }
                                createPlaintextLauncher.launch(filename)
                            }.onFailure { error = it.userMessage() }
                            busy = false
                        }
                    },
                    enabled = !busy && plaintextPassphrase.isNotEmpty(),
                ) { Text("Exportieren") }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showPlaintextDialog = false
                        plaintextPassphrase = ""
                    },
                    enabled = !busy,
                ) { Text("Abbrechen") }
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImportScreen(
    app: SafekyApplication,
    onBack: () -> Unit,
    onDone: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var format by remember { mutableStateOf(ImportFormat.BITWARDEN_JSON) }
    var password by remember { mutableStateOf("") }
    var pickedName by remember { mutableStateOf<String?>(null) }
    var pickedBytes by remember { mutableStateOf<ByteArray?>(null) }
    var preview by remember { mutableStateOf<ImportPreviewRecord?>(null) }
    var importFolderName by remember { mutableStateOf("Import") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var status by remember { mutableStateOf<String?>(null) }

    val openFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            scope.launch {
                busy = true
                error = null
                status = null
                runCatching { context.readUriBytes(uri) }
                    .onSuccess {
                        pickedBytes = it
                        pickedName = uri.lastPathSegment ?: "Datei"
                        preview = null
                    }
                    .onFailure { error = it.userMessage() }
                busy = false
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Import") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Importformat", style = MaterialTheme.typography.titleMedium)
            ImportFormat.entries.forEach { option ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !busy) {
                            format = option
                            preview = null
                        },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = format == option,
                        onClick = {
                            format = option
                            preview = null
                        },
                    )
                    Text(option.label)
                }
            }
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Passwort der Exportdatei (optional)") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
            )
            Text(
                if (format == ImportFormat.KDBX) {
                    "KeePass KDBX: Passwort und/oder Keyfile (Keyfile-Unterstützung in der Android-Alpha noch nicht angebunden)."
                } else {
                    "Die Datei wird ausschließlich lokal verarbeitet; nichts wird hochgeladen."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedButton(
                onClick = { openFileLauncher.launch(arrayOf("*/*")) },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(if (pickedName == null) "Datei auswählen" else "Andere Datei auswählen") }
            pickedName?.let { Text("Ausgewählt: $it", style = MaterialTheme.typography.bodyMedium) }
            Button(
                onClick = {
                    val bytes = pickedBytes ?: return@Button
                    error = null
                    status = null
                    busy = true
                    scope.launch {
                        runCatching {
                            app.repository.importPreview(format, bytes, password)
                        }.onSuccess { preview = it }
                            .onFailure { error = it.userMessage() }
                        busy = false
                    }
                },
                enabled = !busy && pickedBytes != null,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Vorschau erzeugen") }

            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            status?.let { Text(it, color = MaterialTheme.colorScheme.primary) }

            val loadedPreview = preview
            if (loadedPreview != null) {
                Card(Modifier.fillMaxWidth()) {
                    Column(
                        Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text("Vorschau", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "${loadedPreview.items.size} Einträge, ${loadedPreview.folders.size} Ordner, " +
                                "${loadedPreview.attachments.size} Anhänge",
                        )
                        if (loadedPreview.warnings.isNotEmpty()) {
                            Text("Hinweise (${loadedPreview.warnings.size}):", style = MaterialTheme.typography.titleSmall)
                            loadedPreview.warnings.take(15).forEach { warning ->
                                Text("• $warning", style = MaterialTheme.typography.bodySmall)
                            }
                            if (loadedPreview.warnings.size > 15) {
                                Text(
                                    "… und ${loadedPreview.warnings.size - 15} weitere",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                    }
                }
                OutlinedTextField(
                    value = importFolderName,
                    onValueChange = { importFolderName = it },
                    label = { Text("Import-Ordner (optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                Button(
                    onClick = {
                        error = null
                        busy = true
                        scope.launch {
                            runCatching {
                                app.repository.applyImport(loadedPreview, importFolderName)
                            }.onSuccess {
                                status = "Import übernommen: ${it.addedItems} Einträge, " +
                                    "${it.addedFolders} Ordner, ${it.addedAttachments} Anhänge."
                                preview = null
                                pickedBytes = null
                                pickedName = null
                            }.onFailure { error = it.userMessage() }
                            busy = false
                        }
                    },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Import übernehmen") }
                TextButton(onClick = onDone, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                    Text("Fertig – zurück zum Vault")
                }
            }
            if (busy) {
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(modifier = Modifier.size(24.dp))
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SyncScreen(
    app: SafekyApplication,
    prefs: AppPreferences,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var devices by remember { mutableStateOf<List<DeviceEntryRecord>>(emptyList()) }
    var status by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var pendingBundle by remember { mutableStateOf<ByteArray?>(null) }

    val exportBundleLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val bytes = pendingBundle
        pendingBundle = null
        if (uri != null && bytes != null) {
            scope.launch {
                runCatching { context.writeUriBytes(uri, bytes) }
                    .onSuccess { status = "Sync-Bundle exportiert. Datei sicher übertragen (z. B. per QR/USB); Transport-Anbindung folgt." }
                    .onFailure { error = it.userMessage() }
            }
        }
    }

    val importBundleLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            scope.launch {
                busy = true
                error = null
                status = null
                runCatching {
                    val bytes = context.readUriBytes(uri)
                    app.repository.syncImportBundle(prefs.deviceName, bytes)
                }.onSuccess { applied ->
                    status = "Bundle importiert: ${applied.itemCount} Einträge, ${applied.folderCount} Ordner, ${applied.attachmentCount} Anhänge übernommen."
                    devices = runCatching { app.repository.syncDeviceList(prefs.deviceName) }.getOrDefault(emptyList())
                }.onFailure { error = it.userMessage() }
                busy = false
            }
        }
    }

    fun loadDevices() {
        busy = true
        error = null
        scope.launch {
            runCatching { app.repository.syncDeviceList(prefs.deviceName) }
                .onSuccess { devices = it }
                .onFailure { error = it.userMessage() }
            busy = false
        }
    }

    LaunchedEffect(prefs.deviceName) {
        loadDevices()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Synchronisation") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                "Manueller Sync-Bundle-Austausch (Beta). Der iroh-P2P-Transport (QUIC/mDNS/Relays, QR-/SAS-Pairing) ist in den FFI-Bindings noch nicht angebunden.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                "Dieses Gerät: ${prefs.deviceName}",
                style = MaterialTheme.typography.titleSmall,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { loadDevices() }, enabled = !busy) {
                    Text("Geräteliste aktualisieren")
                }
            }
            devices.forEach { device ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp)) {
                        Text(
                            device.name + if (device.isLocal) " (dieses Gerät)" else "",
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            "ID: ${device.deviceId.take(12)}… · " +
                                (if (device.active) "aktiv" else "widerrufen") +
                                " · Revision ${device.addedRevision}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
            Button(
                onClick = {
                    error = null
                    status = null
                    busy = true
                    scope.launch {
                        runCatching { app.repository.syncExportBundle(prefs.deviceName) }
                            .onSuccess {
                                pendingBundle = it
                                exportBundleLauncher.launch("safeky-sync-bundle-${System.currentTimeMillis()}.bin")
                            }
                            .onFailure { error = it.userMessage() }
                        busy = false
                    }
                },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Vault veröffentlichen & Sync-Bundle exportieren") }

            OutlinedButton(
                onClick = { importBundleLauncher.launch(arrayOf("*/*")) },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Sync-Bundle importieren") }

            status?.let { Text(it, color = MaterialTheme.colorScheme.primary) }
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Text(
                "Hinweis: Bundle-Dateien sind signiert und verschlüsselt, enthalten aber alle angehängten Blobs. Bei ungelösten Konflikten schlägt die Übernahme fehl, bis die Konflikte gelöst sind.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (busy) {
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(modifier = Modifier.size(24.dp))
                }
            }
        }
    }
}
