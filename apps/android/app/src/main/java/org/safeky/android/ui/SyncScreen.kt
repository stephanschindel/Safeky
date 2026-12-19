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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.safeky.android.SafekyApplication
import org.safeky.android.data.AppPreferences
import org.safeky.android.data.SyncPeer
import uniffi.safeky_ffi.DeviceEntryRecord
import uniffi.safeky_ffi.InviteRecord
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
                }
                .onFailure { error = it.userMessage() }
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
}
