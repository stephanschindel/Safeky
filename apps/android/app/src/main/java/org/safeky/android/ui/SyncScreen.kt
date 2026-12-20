// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.ui

import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.safeky.android.SafekyApplication
import org.safeky.android.data.AppPreferences
import org.safeky.android.data.EpochUpdateRequiredException
import org.safeky.android.data.SyncPeer
import uniffi.safeky_ffi.ApplySyncSummary
import uniffi.safeky_ffi.DeviceEntryRecord
import uniffi.safeky_ffi.FolderConflictRecord
import uniffi.safeky_ffi.InviteRecord
import uniffi.safeky_ffi.ItemConflictRecord
import uniffi.safeky_ffi.PendingPairingRecord
import uniffi.safeky_ffi.QrCodeRecord

private suspend fun Context.writeSyncUriBytes(uri: android.net.Uri, bytes: ByteArray) {
    withContext(Dispatchers.IO) {
        contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
            ?: error("Datei konnte nicht geschrieben werden.")
    }
}

private suspend fun Context.readSyncUriBytes(uri: android.net.Uri): ByteArray =
    withContext(Dispatchers.IO) {
        contentResolver.openInputStream(uri)?.use { it.readBytes() }
            ?: error("Datei konnte nicht gelesen werden.")
    }

@Composable
private fun SyncQrView(qr: QrCodeRecord, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val count = qr.size.toInt()
        if (count <= 0) return@Canvas
        val cell = size.minDimension / count
        for (y in 0 until count) {
            for (x in 0 until count) {
                if (qr.modules.getOrElse(y * count + x) { 0 }.toInt() != 0) {
                    drawRect(
                        color = Color.Black,
                        topLeft = Offset(x * cell, y * cell),
                        size = Size(cell, cell),
                    )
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
    var invite by remember { mutableStateOf<InviteRecord?>(null) }
    var pending by remember { mutableStateOf<PendingPairingRecord?>(null) }
    var sasInput by remember { mutableStateOf("") }
    var relayText by remember(prefs.relayUrls) {
        mutableStateOf(prefs.relayUrls.joinToString("\n"))
    }
    var pendingBundle by remember { mutableStateOf<ByteArray?>(null) }
    var itemConflicts by remember { mutableStateOf<List<ItemConflictRecord>>(emptyList()) }
    var folderConflicts by remember { mutableStateOf<List<FolderConflictRecord>>(emptyList()) }
    var pendingEpoch by remember { mutableStateOf<Long?>(null) }
    var revokeTarget by remember { mutableStateOf<DeviceEntryRecord?>(null) }
    var revokePassphrase by remember { mutableStateOf("") }
    var revokeRecovery by remember { mutableStateOf("") }
    var epochPassphrase by remember { mutableStateOf("") }
    var epochRecovery by remember { mutableStateOf("") }
    var dialogError by remember { mutableStateOf<String?>(null) }

    val exportBundleLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val bytes = pendingBundle
        pendingBundle = null
        if (uri != null && bytes != null) {
            scope.launch {
                runCatching { context.writeSyncUriBytes(uri, bytes) }
                    .onSuccess { status = "Sync-Bundle exportiert (Fallback)." }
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
                    val bytes = context.readSyncUriBytes(uri)
                    app.repository.syncImportBundle(prefs.deviceName, bytes)
                }.onSuccess { applied ->
                    status = "Bundle importiert: ${applied.itemCount} Einträge, " +
                        "${applied.folderCount} Ordner, ${applied.attachmentCount} Anhänge übernommen."
                    devices = runCatching { app.repository.syncDeviceList(prefs.deviceName) }
                        .getOrDefault(emptyList())
                }.onFailure { error = it.userMessage() }
                busy = false
            }
        }
    }

    fun loadConflicts() {
        scope.launch {
            runCatching { app.repository.syncItemConflicts(prefs.deviceName) }
                .onSuccess { itemConflicts = it }
            runCatching { app.repository.syncFolderConflicts(prefs.deviceName) }
                .onSuccess { folderConflicts = it }
        }
    }

    fun loadDevices() {
        busy = true
        error = null
        scope.launch {
            runCatching { app.repository.syncDeviceList(prefs.deviceName) }
                .onSuccess { devices = it }
                .onFailure { error = it.userMessage() }
            runCatching { app.repository.syncItemConflicts(prefs.deviceName) }
                .onSuccess { itemConflicts = it }
            runCatching { app.repository.syncFolderConflicts(prefs.deviceName) }
                .onSuccess { folderConflicts = it }
            runCatching { app.repository.syncPendingEpoch(prefs.deviceName) }
                .onSuccess { pendingEpoch = it }
            busy = false
        }
    }

    fun applyResolveResult(result: ApplySyncSummary?) {
        if (result != null) {
            status = "Konflikt aufgelöst und in den Vault übernommen: ${result.itemCount} Einträge, " +
                "${result.folderCount} Ordner, ${result.attachmentCount} Anhänge."
        } else {
            status = "Konflikt aufgelöst; es sind noch weitere Konflikte offen."
        }
        loadConflicts()
    }

    fun syncPeer(peer: SyncPeer) {
        error = null
        status = null
        busy = true
        scope.launch {
            runCatching { app.repository.syncWithPeer(prefs.deviceName, peer) }
                .onSuccess { applied ->
                    status = "Synchronisiert mit ${peer.label}: ${applied.itemCount} Einträge, " +
                        "${applied.folderCount} Ordner, ${applied.attachmentCount} Anhänge."
                    devices = runCatching { app.repository.syncDeviceList(prefs.deviceName) }
                        .getOrDefault(emptyList())
                    loadConflicts()
                }
                .onFailure { failure ->
                    if (failure is EpochUpdateRequiredException) {
                        pendingEpoch = failure.epoch
                        epochPassphrase = ""
                        epochRecovery = ""
                        dialogError = null
                        status = null
                    } else {
                        error = failure.userMessage()
                        loadConflicts()
                    }
                }
            busy = false
        }
    }

    LaunchedEffect(prefs.deviceName) {
        loadDevices()
    }

    LaunchedEffect(invite?.inviteText) {
        val activeInvite = invite ?: return@LaunchedEffect
        while (invite?.inviteText == activeInvite.inviteText) {
            if (activeInvite.expiresAt * 1000L < System.currentTimeMillis()) {
                invite = null
                pending = null
                status = "Einladung ist abgelaufen."
                break
            }
            if (pending == null) {
                pending = runCatching { app.repository.syncPendingPairing(prefs.deviceName) }.getOrNull()
            }
            delay(500)
        }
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
                "P2P-Synchronisation über iroh (QUIC, mDNS im LAN, optional eigene Relays). " +
                    "Es gibt keinen Safeky-Server; Geräte müssen erreichbar sein.",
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
                        if (device.active && !device.isLocal) {
                            OutlinedButton(
                                onClick = {
                                    revokeTarget = device
                                    revokePassphrase = ""
                                    revokeRecovery = ""
                                    dialogError = null
                                },
                                enabled = !busy && device.active,
                            ) { Text("Widerrufen") }
                        }
                    }
                }
            }

            Text("Konflikte", style = MaterialTheme.typography.titleMedium)
            if (itemConflicts.isEmpty() && folderConflicts.isEmpty()) {
                Text(
                    "Keine ungelösten Konflikte. Gleichzeitige Offline-Änderungen an demselben Feld " +
                        "oder Löschen vs. Bearbeiten erscheinen hier und werden nie still überschrieben.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            itemConflicts.forEach { conflict ->
                Card(Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text("Eintrag: ${conflict.title}", style = MaterialTheme.typography.titleSmall)
                        if (conflict.lifecycleConflict) {
                            Text(
                                "Lösch-/Bearbeiten-Konflikt: Ein Gerät hat gelöscht, ein anderes gleichzeitig bearbeitet.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        error = null
                                        status = null
                                        busy = true
                                        scope.launch {
                                            runCatching {
                                                app.repository.syncResolveItemLifecycle(
                                                    prefs.deviceName,
                                                    conflict.itemId,
                                                    true,
                                                )
                                            }.onSuccess { applyResolveResult(it) }
                                                .onFailure { error = it.userMessage() }
                                            busy = false
                                        }
                                    },
                                    enabled = !busy,
                                ) { Text("Eintrag behalten") }
                                OutlinedButton(
                                    onClick = {
                                        error = null
                                        status = null
                                        busy = true
                                        scope.launch {
                                            runCatching {
                                                app.repository.syncResolveItemLifecycle(
                                                    prefs.deviceName,
                                                    conflict.itemId,
                                                    false,
                                                )
                                            }.onSuccess { applyResolveResult(it) }
                                                .onFailure { error = it.userMessage() }
                                            busy = false
                                        }
                                    },
                                    enabled = !busy,
                                ) { Text("Endgültig löschen") }
                            }
                        }
                        conflict.fields.forEach { field ->
                            Text("Feld: ${field.name}", style = MaterialTheme.typography.labelMedium)
                            field.values.forEachIndexed { index, value ->
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        value,
                                        style = MaterialTheme.typography.bodySmall,
                                        modifier = Modifier.weight(1f),
                                    )
                                    TextButton(
                                        onClick = {
                                            error = null
                                            status = null
                                            busy = true
                                            scope.launch {
                                                runCatching {
                                                    app.repository.syncResolveItemField(
                                                        prefs.deviceName,
                                                        conflict.itemId,
                                                        field.name,
                                                        index,
                                                    )
                                                }.onSuccess { applyResolveResult(it) }
                                                    .onFailure { error = it.userMessage() }
                                                busy = false
                                            }
                                        },
                                        enabled = !busy,
                                    ) { Text("Diesen Wert wählen") }
                                }
                            }
                        }
                    }
                }
            }
            folderConflicts.forEach { conflict ->
                Card(Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text("Ordner: ${conflict.name}", style = MaterialTheme.typography.titleSmall)
                        if (conflict.lifecycleConflict) {
                            Text(
                                "Lösch-/Bearbeiten-Konflikt beim Ordner: Ein Gerät hat gelöscht, " +
                                    "ein anderes gleichzeitig bearbeitet.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        error = null
                                        status = null
                                        busy = true
                                        scope.launch {
                                            runCatching {
                                                app.repository.syncResolveFolderLifecycle(
                                                    prefs.deviceName,
                                                    conflict.folderId,
                                                    true,
                                                )
                                            }.onSuccess { applyResolveResult(it) }
                                                .onFailure { error = it.userMessage() }
                                            busy = false
                                        }
                                    },
                                    enabled = !busy,
                                ) { Text("Ordner behalten") }
                                OutlinedButton(
                                    onClick = {
                                        error = null
                                        status = null
                                        busy = true
                                        scope.launch {
                                            runCatching {
                                                app.repository.syncResolveFolderLifecycle(
                                                    prefs.deviceName,
                                                    conflict.folderId,
                                                    false,
                                                )
                                            }.onSuccess { applyResolveResult(it) }
                                                .onFailure { error = it.userMessage() }
                                            busy = false
                                        }
                                    },
                                    enabled = !busy,
                                ) { Text("Endgültig löschen") }
                            }
                        }
                        conflict.fields.forEach { field ->
                            Text("Feld: ${field.name}", style = MaterialTheme.typography.labelMedium)
                            field.values.forEachIndexed { index, value ->
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        value,
                                        style = MaterialTheme.typography.bodySmall,
                                        modifier = Modifier.weight(1f),
                                    )
                                    TextButton(
                                        onClick = {
                                            error = null
                                            status = null
                                            busy = true
                                            scope.launch {
                                                runCatching {
                                                    app.repository.syncResolveFolderField(
                                                        prefs.deviceName,
                                                        conflict.folderId,
                                                        field.name,
                                                        index,
                                                    )
                                                }.onSuccess { applyResolveResult(it) }
                                                    .onFailure { error = it.userMessage() }
                                                busy = false
                                            }
                                        },
                                        enabled = !busy,
                                    ) { Text("Diesen Wert wählen") }
                                }
                            }
                        }
                    }
                }
            }

            Text("Pairing", style = MaterialTheme.typography.titleMedium)
            if (invite == null) {
                Button(
                    onClick = {
                        error = null
                        status = null
                        busy = true
                        scope.launch {
                            runCatching { app.repository.syncCreateInvite(prefs.deviceName) }
                                .onSuccess {
                                    invite = it
                                    pending = null
                                    sasInput = ""
                                    status = "Einladung erstellt. Auf dem neuen Gerät „Per Einladung paaren“ wählen."
                                }
                                .onFailure { error = it.userMessage() }
                            busy = false
                        }
                    },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Neues Gerät paaren (Einladung erstellen)") }
            } else {
                val activeInvite = invite!!
                Card(Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("Einladungstext (gültig bis Ablauf, einmalig)", style = MaterialTheme.typography.titleSmall)
                        SelectionContainer {
                            Text(
                                activeInvite.inviteText,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        OutlinedButton(
                            onClick = {
                                ClipboardHelper.copy(context, "Safeky-Einladung", activeInvite.inviteText, sensitive = false)
                                status = "Einladungstext kopiert."
                            },
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text("Einladungstext kopieren") }
                        if (activeInvite.qr != null) {
                            SyncQrView(activeInvite.qr!!, Modifier.size(220.dp).align(Alignment.CenterHorizontally))
                        } else {
                            Text(
                                "Hinweis: Die hybrid-post-quanten-signierte Einladung ist zu groß für einen QR-Code. " +
                                    "Bitte den Text sicher übertragen (z. B. Zwischenablage, Datei).",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                val currentPending = pending
                if (currentPending != null) {
                    Card(Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                "Neues Gerät: ${currentPending.joinerName}",
                                style = MaterialTheme.typography.titleSmall,
                            )
                            Text(
                                currentPending.sas,
                                style = MaterialTheme.typography.headlineMedium,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                "Vergleiche die 8 Ziffern mit dem neuen Gerät und gib sie zur Bestätigung ein.",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            OutlinedTextField(
                                value = sasInput,
                                onValueChange = { sasInput = it.filter(Char::isDigit).take(8) },
                                label = { Text("8-stelliger SAS") },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                                modifier = Modifier.fillMaxWidth(),
                                enabled = !busy,
                            )
                            Button(
                                onClick = {
                                    error = null
                                    status = null
                                    busy = true
                                    scope.launch {
                                        runCatching {
                                            app.repository.syncConfirmPairing(
                                                prefs.deviceName,
                                                sasInput.trim(),
                                                currentPending.joinerDevice,
                                                currentPending.joinerName,
                                            )
                                        }.onSuccess { paired ->
                                            if (paired) {
                                                status = "${currentPending.joinerName} ist gepaart und als Peer gespeichert."
                                                invite = null
                                                pending = null
                                                sasInput = ""
                                                devices = runCatching { app.repository.syncDeviceList(prefs.deviceName) }
                                                    .getOrDefault(emptyList())
                                            } else {
                                                error = "Timeout: Das neue Gerät hat das Pairing nicht abgeschlossen. Bitte abbrechen und erneut versuchen."
                                            }
                                        }.onFailure { error = it.userMessage() }
                                        busy = false
                                    }
                                },
                                enabled = !busy && sasInput.length == 8,
                                modifier = Modifier.fillMaxWidth(),
                            ) { Text("SAS bestätigen") }
                        }
                    }
                }
                OutlinedButton(
                    onClick = {
                        busy = true
                        scope.launch {
                            runCatching { app.repository.syncCancelPairing(prefs.deviceName) }
                            invite = null
                            pending = null
                            sasInput = ""
                            status = "Einladung abgebrochen."
                            busy = false
                        }
                    },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Einladung abbrechen") }
            }

            Text("Bekannte Geräte (Peers)", style = MaterialTheme.typography.titleMedium)
            if (prefs.peers.isEmpty()) {
                Text(
                    "Noch keine Peers. Nach dem Pairing wird das neue Gerät automatisch gespeichert.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            prefs.peers.forEach { peer ->
                Card(Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(peer.label, style = MaterialTheme.typography.titleSmall)
                        Text(
                            "Endpoint: ${peer.endpointId.take(16)}… · ${peer.addresses.size} Adresshinweise",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(
                                onClick = { syncPeer(peer) },
                                enabled = !busy,
                            ) { Text("Jetzt synchronisieren") }
                            TextButton(
                                onClick = { app.settings.removePeer(peer.deviceId) },
                                enabled = !busy,
                            ) { Text("Entfernen") }
                        }
                    }
                }
            }

            Text("Transport & Relays", style = MaterialTheme.typography.titleMedium)
            OutlinedTextField(
                value = relayText,
                onValueChange = { relayText = it },
                label = { Text("Relay-URLs (eine pro Zeile, leer = nur LAN/direkt)") },
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
                minLines = 2,
            )
            OutlinedButton(
                onClick = {
                    val relays = relayText.lines().map { it.trim() }.filter { it.isNotEmpty() }
                    app.settings.setRelayUrls(relays)
                    status = "Relay-Einstellungen gespeichert (wirksam nach erneutem Sperren/Entsperren)."
                },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Relays speichern") }

            Text("Manueller Bundle-Austausch (Fallback)", style = MaterialTheme.typography.titleMedium)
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
                "Hinweis: Paarung, Widerruf und Epochenrotation nutzen die signierten Protokollformate v1. " +
                    "Bei ungelösten Konflikten schlägt die Übernahme in den Vault fehl, bis die Konflikte gelöst sind.",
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

    revokeTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { if (!busy) revokeTarget = null },
            title = { Text("Gerät widerrufen") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "„${target.name}“ wird aus der Geräteliste entfernt; Root-Key, Vault-Key und " +
                            "Epoche werden rotiert. Bereits heruntergeladene Daten auf dem Gerät lassen " +
                            "sich nicht löschen.",
                    )
                    OutlinedTextField(
                        value = revokePassphrase,
                        onValueChange = { revokePassphrase = it },
                        label = { Text("Master-Passphrase") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    )
                    OutlinedTextField(
                        value = revokeRecovery,
                        onValueChange = { revokeRecovery = it },
                        label = { Text("Recovery-Code") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    )
                    dialogError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        scope.launch {
                            busy = true
                            dialogError = null
                            error = null
                            status = null
                            runCatching {
                                app.repository.revokeDevice(
                                    prefs.deviceName,
                                    target.deviceId,
                                    revokePassphrase,
                                    revokeRecovery.trim(),
                                )
                            }.onSuccess {
                                val deviceName = target.name
                                revokeTarget = null
                                revokePassphrase = ""
                                revokeRecovery = ""
                                status = "Gerät „$deviceName“ widerrufen und Schlüssel rotiert."
                                loadDevices()
                            }.onFailure { dialogError = it.userMessage() }
                            busy = false
                        }
                    },
                    enabled = !busy && revokePassphrase.isNotEmpty() && revokeRecovery.isNotBlank(),
                ) { Text("Endgültig widerrufen") }
            },
            dismissButton = {
                TextButton(
                    onClick = { revokeTarget = null },
                    enabled = !busy,
                ) { Text("Abbrechen") }
            },
        )
    }

    pendingEpoch?.let { epoch ->
        AlertDialog(
            onDismissRequest = { /* rotation is required before sync can continue */ },
            title = { Text("Neue Epoche übernehmen") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Ein aktives Gerät hat eine Schlüsselrotation auf Epoche $epoch durchgeführt " +
                            "(z. B. nach einem Widerruf). Passphrase und Recovery-Code werden benötigt, " +
                            "um die lokalen Schlüssel umzustellen.",
                    )
                    OutlinedTextField(
                        value = epochPassphrase,
                        onValueChange = { epochPassphrase = it },
                        label = { Text("Master-Passphrase") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    )
                    OutlinedTextField(
                        value = epochRecovery,
                        onValueChange = { epochRecovery = it },
                        label = { Text("Recovery-Code") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    )
                    dialogError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        scope.launch {
                            busy = true
                            dialogError = null
                            error = null
                            status = null
                            runCatching {
                                app.repository.completeEpochRotation(
                                    prefs.deviceName,
                                    epochPassphrase,
                                    epochRecovery.trim(),
                                )
                            }.onSuccess { applied ->
                                pendingEpoch = null
                                epochPassphrase = ""
                                epochRecovery = ""
                                status = "Epoche $epoch übernommen: ${applied.itemCount} Einträge, " +
                                    "${applied.folderCount} Ordner, ${applied.attachmentCount} Anhänge."
                                loadDevices()
                            }.onFailure { failure ->
                                dialogError = failure.userMessage()
                                val stillPending = runCatching {
                                    app.repository.syncPendingEpoch(prefs.deviceName)
                                }.getOrNull()
                                if (stillPending == null) {
                                    pendingEpoch = null
                                    error = failure.userMessage()
                                    loadConflicts()
                                }
                            }
                            busy = false
                        }
                    },
                    enabled = !busy && epochPassphrase.isNotEmpty() && epochRecovery.isNotBlank(),
                ) { Text("Epoche übernehmen") }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        pendingEpoch = null
                        epochPassphrase = ""
                        epochRecovery = ""
                    },
                    enabled = !busy,
                ) { Text("Später") }
            },
        )
    }
}
