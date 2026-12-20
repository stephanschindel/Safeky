// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.ui

import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.safeky.android.SafekyApplication
import uniffi.safeky_ffi.AttachmentRefRecord
import uniffi.safeky_ffi.CardDataRecord
import uniffi.safeky_ffi.FolderRecord
import uniffi.safeky_ffi.IdentityDataRecord
import uniffi.safeky_ffi.ItemKindRecord
import uniffi.safeky_ffi.ItemRecord
import uniffi.safeky_ffi.ItemSummary
import uniffi.safeky_ffi.LoginDataRecord
import uniffi.safeky_ffi.PasswordHistoryEntryData
import uniffi.safeky_ffi.TotpCode
import uniffi.safeky_ffi.VaultSummary
import uniffi.safeky_ffi.formatTotpUri
import uniffi.safeky_ffi.parseTotpValue

private suspend fun android.content.Context.readVaultUriBytes(uri: Uri): ByteArray =
    withContext(Dispatchers.IO) {
        contentResolver.openInputStream(uri)?.use { it.readBytes() }
            ?: error("Datei konnte nicht gelesen werden.")
    }

private suspend fun android.content.Context.writeVaultUriBytes(uri: Uri, bytes: ByteArray) {
    withContext(Dispatchers.IO) {
        contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
            ?: error("Datei konnte nicht geschrieben werden.")
    }
}

private fun formatBytes(size: Long): String = when {
    size >= 1024L * 1024L -> "%.1f MiB".format(size / (1024.0 * 1024.0))
    size >= 1024L -> "%.1f KiB".format(size / 1024.0)
    else -> "$size B"
}
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultListScreen(
    app: SafekyApplication,
    summary: VaultSummary,
    refreshKey: Int,
    onOpenItem: (String) -> Unit,
    onAddItem: (String) -> Unit,
    onOpenSettings: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var query by remember { mutableStateOf("") }
    var items by remember { mutableStateOf<List<ItemSummary>>(emptyList()) }
    var folders by remember { mutableStateOf<List<FolderRecord>>(emptyList()) }
    var selectedFolder by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(true) }
    var error by remember { mutableStateOf<String?>(null) }
    var showAddDialog by remember { mutableStateOf(false) }
    var showFolderDialog by remember { mutableStateOf(false) }
    var newFolderName by remember { mutableStateOf("") }
    var folderError by remember { mutableStateOf<String?>(null) }
    var dataVersion by remember { mutableStateOf(0) }
    var showFolderManager by remember { mutableStateOf(false) }
    var folderManagerError by remember { mutableStateOf<String?>(null) }
    var folderEditTarget by remember { mutableStateOf<FolderRecord?>(null) }
    var folderEditName by remember { mutableStateOf("") }
    var folderEditParentId by remember { mutableStateOf<String?>(null) }
    var folderEditMenuExpanded by remember { mutableStateOf(false) }
    var folderEditError by remember { mutableStateOf<String?>(null) }
    var folderDeleteTarget by remember { mutableStateOf<FolderRecord?>(null) }

    LaunchedEffect(query, refreshKey, summary.itemCount, summary.folderCount, dataVersion) {
        loading = true
        error = null
        runCatching {
            app.repository.listItems(query) to app.repository.listFolders()
        }.onSuccess { (loadedItems, loadedFolders) ->
            items = loadedItems
            folders = loadedFolders
            if (selectedFolder != null && loadedFolders.none { it.id == selectedFolder }) {
                selectedFolder = null
            }
        }.onFailure { error = it.userMessage() }
        loading = false
    }

    val visibleItems = if (selectedFolder == null) {
        items
    } else {
        items.filter { it.folderId == selectedFolder }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(summary.name.ifBlank { "Safeky" }, fontWeight = FontWeight.SemiBold)
                        Text(
                            "${summary.itemCount.toInt()} Einträge · ${summary.folderCount.toInt()} Ordner",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { scope.launch { app.repository.lock() } }) {
                        Icon(Icons.Default.Lock, contentDescription = "Sperren")
                    }
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Default.Settings, contentDescription = "Einstellungen")
                    }
                },
            )
        },
        floatingActionButton = {
            FloatingActionButton(onClick = { showAddDialog = true }) {
                Icon(Icons.Default.Add, contentDescription = "Neuer Eintrag")
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize(),
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Suchen (Titel, Benutzername, URL, Tags)") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            )
            if (folders.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = selectedFolder == null,
                        onClick = { selectedFolder = null },
                        label = { Text("Alle") },
                    )
                    folders.forEach { folder ->
                        FilterChip(
                            selected = selectedFolder == folder.id,
                            onClick = { selectedFolder = folder.id },
                            label = { Text(folder.name) },
                        )
                    }
                }
            }
            error?.let {
                Text(
                    text = it,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                )
            }
            when {
                loading && items.isEmpty() -> Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center,
                ) { CircularProgressIndicator() }

                visibleItems.isEmpty() -> Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        "Keine Einträge gefunden. Lege über + einen Login oder eine sichere Notiz an.",
                        modifier = Modifier.padding(24.dp),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                else -> LazyColumn(
                    contentPadding = PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxSize(),
                ) {
                    items(visibleItems, key = { it.id }) { item ->
                        Card(
                            onClick = { onOpenItem(item.id) },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(Modifier.padding(16.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        item.title.ifBlank { "(ohne Titel)" },
                                        style = MaterialTheme.typography.titleMedium,
                                        modifier = Modifier.weight(1f),
                                    )
                                    if (item.favorite) {
                                        Icon(
                                            Icons.Default.Star,
                                            contentDescription = "Favorit",
                                            tint = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                }
                                item.username?.let { username ->
                                    Text(username, style = MaterialTheme.typography.bodyMedium)
                                }
                                val extras = buildList {
                                    add(kindLabel(item.kind))
                                    if (item.hasTotp) add("TOTP")
                                    if (item.passkeyCount > 0u) add("${item.passkeyCount} Passkey(s)")
                                    if (item.attachmentCount > 0u) add("${item.attachmentCount} Anhang/Anhänge")
                                }.joinToString(" · ")
                                Text(
                                    extras,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            title = { Text("Neu anlegen") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(
                        onClick = {
                            showAddDialog = false
                            onAddItem("login")
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Login") }
                    TextButton(
                        onClick = {
                            showAddDialog = false
                            onAddItem("secure_note")
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Sichere Notiz") }
                    TextButton(
                        onClick = {
                            showAddDialog = false
                            onAddItem("card")
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Karte") }
                    TextButton(
                        onClick = {
                            showAddDialog = false
                            onAddItem("identity")
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Identität") }
                    TextButton(
                        onClick = {
                            showAddDialog = false
                            showFolderDialog = true
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Ordner anlegen") }
                    TextButton(
                        onClick = {
                            showAddDialog = false
                            folderManagerError = null
                            showFolderManager = true
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Ordner verwalten") }
                }
            },
            confirmButton = {
                TextButton(onClick = { showAddDialog = false }) { Text("Abbrechen") }
            },
        )
    }

    if (showFolderDialog) {
        AlertDialog(
            onDismissRequest = { showFolderDialog = false },
            title = { Text("Ordner anlegen") },
            text = {
                Column {
                    OutlinedTextField(
                        value = newFolderName,
                        onValueChange = { newFolderName = it },
                        label = { Text("Name") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    folderError?.let {
                        Text(it, color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val name = newFolderName.trim()
                        if (name.isEmpty()) {
                            folderError = "Bitte Namen eingeben."
                            return@TextButton
                        }
                        scope.launch {
                            runCatching { app.repository.addFolder(name) }
                                .onSuccess {
                                    newFolderName = ""
                                    folderError = null
                                    showFolderDialog = false
                                    dataVersion += 1
                                }
                                .onFailure { folderError = it.userMessage() }
                        }
                    },
                ) { Text("Anlegen") }
            },
            dismissButton = {
                TextButton(onClick = {
                    showFolderDialog = false
                    folderError = null
                }) { Text("Abbrechen") }
            },
        )
    }

    if (showFolderManager) {
        AlertDialog(
            onDismissRequest = { if (!loading) showFolderManager = false },
            title = { Text("Ordner verwalten") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (folders.isEmpty()) {
                        Text("Noch keine Ordner vorhanden.")
                    }
                    folders.forEach { folder ->
                        val parentName = folder.parentId?.let { parentId ->
                            folders.firstOrNull { it.id == parentId }?.name
                        }
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(10.dp)) {
                                Text(folder.name, style = MaterialTheme.typography.titleSmall)
                                Text(
                                    parentName?.let { "Übergeordnet: $it" } ?: "Oberste Ebene",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(
                                        onClick = {
                                            folderEditTarget = folder
                                            folderEditName = folder.name
                                            folderEditParentId = folder.parentId
                                            folderEditError = null
                                            folderEditMenuExpanded = false
                                        },
                                    ) { Text("Bearbeiten") }
                                    TextButton(
                                        onClick = {
                                            folderManagerError = null
                                            folderDeleteTarget = folder
                                        },
                                    ) { Text("Löschen") }
                                }
                            }
                        }
                    }
                    folderManagerError?.let {
                        Text(it, color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showFolderManager = false }) { Text("Schließen") }
            },
        )
    }

    folderDeleteTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { folderDeleteTarget = null },
            title = { Text("Ordner löschen?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        "„${target.name}“ wird gelöscht. Ordner mit Unterordnern oder zugeordneten " +
                            "Einträgen werden abgelehnt – bitte zuerst umhängen.",
                    )
                    folderManagerError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        scope.launch {
                            runCatching { app.repository.deleteFolder(target.id) }
                                .onSuccess { removed ->
                                    if (removed) {
                                        folderDeleteTarget = null
                                        folderManagerError = null
                                        dataVersion += 1
                                    } else {
                                        folderManagerError = "Ordner nicht gefunden."
                                    }
                                }
                                .onFailure { folderManagerError = it.userMessage() }
                        }
                    },
                ) { Text("Löschen") }
            },
            dismissButton = {
                TextButton(onClick = {
                    folderDeleteTarget = null
                    folderManagerError = null
                }) { Text("Abbrechen") }
            },
        )
    }

    folderEditTarget?.let { target ->
        val parentOptions = folders.filter { it.id != target.id }
        AlertDialog(
            onDismissRequest = { folderEditTarget = null },
            title = { Text("Ordner bearbeiten") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = folderEditName,
                        onValueChange = { folderEditName = it },
                        label = { Text("Name") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Column {
                        OutlinedButton(
                            onClick = { folderEditMenuExpanded = true },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                parentOptions.firstOrNull { it.id == folderEditParentId }?.name
                                    ?: "Kein übergeordneter Ordner",
                            )
                        }
                        DropdownMenu(
                            expanded = folderEditMenuExpanded,
                            onDismissRequest = { folderEditMenuExpanded = false },
                        ) {
                            DropdownMenuItem(
                                text = { Text("Kein übergeordneter Ordner") },
                                onClick = {
                                    folderEditParentId = null
                                    folderEditMenuExpanded = false
                                },
                            )
                            parentOptions.forEach { option ->
                                DropdownMenuItem(
                                    text = { Text(option.name) },
                                    onClick = {
                                        folderEditParentId = option.id
                                        folderEditMenuExpanded = false
                                    },
                                )
                            }
                        }
                    }
                    folderEditError?.let {
                        Text(it, color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val name = folderEditName.trim()
                        if (name.isEmpty()) {
                            folderEditError = "Bitte Namen eingeben."
                            return@TextButton
                        }
                        scope.launch {
                            runCatching {
                                app.repository.updateFolder(
                                    target.copy(name = name, parentId = folderEditParentId),
                                )
                            }.onSuccess {
                                folderEditTarget = null
                                folderEditError = null
                                dataVersion += 1
                            }.onFailure { folderEditError = it.userMessage() }
                        }
                    },
                ) { Text("Speichern") }
            },
            dismissButton = {
                TextButton(onClick = {
                    folderEditTarget = null
                    folderEditError = null
                }) { Text("Abbrechen") }
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemDetailScreen(
    app: SafekyApplication,
    itemId: String,
    onBack: () -> Unit,
    onEdit: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var item by remember { mutableStateOf<ItemRecord?>(null) }
    var folderName by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(true) }
    var error by remember { mutableStateOf<String?>(null) }
    var totp by remember { mutableStateOf<TotpCode?>(null) }
    var showPassword by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    var reloadTick by remember { mutableStateOf(0) }
    var pendingDownload by remember { mutableStateOf<Pair<String, ByteArray>?>(null) }
    var removeAttachmentTarget by remember { mutableStateOf<AttachmentRefRecord?>(null) }

    LaunchedEffect(itemId, reloadTick) {
        loading = item == null
        error = null
        runCatching { app.repository.getItem(itemId) }
            .onSuccess { loaded ->
                item = loaded
                folderName = app.repository.folderName(loaded?.folderId)
            }
            .onFailure { error = it.userMessage() }
        loading = false
    }

    val loginData = (item?.kind as? ItemKindRecord.Login)?.v1
    val cardData = (item?.kind as? ItemKindRecord.Card)?.v1
    val identityData = (item?.kind as? ItemKindRecord.Identity)?.v1
    val hasTotp = loginData?.totp != null

    val addAttachmentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            scope.launch {
                error = null
                runCatching {
                    val bytes = context.readVaultUriBytes(uri)
                    val name = uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null } ?: "Anhang"
                    val mediaType = context.contentResolver.getType(uri)
                    app.repository.addAttachment(itemId, name, mediaType, bytes)
                }.onSuccess {
                    reloadTick += 1
                }.onFailure { error = it.userMessage() }
            }
        }
    }

    val downloadAttachmentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val pending = pendingDownload
        pendingDownload = null
        if (uri != null && pending != null) {
            scope.launch {
                runCatching { context.writeVaultUriBytes(uri, pending.second) }
                    .onSuccess { Toast.makeText(context, "Anhang gespeichert.", Toast.LENGTH_SHORT).show() }
                    .onFailure { error = it.userMessage() }
            }
        }
    }

    LaunchedEffect(itemId, hasTotp) {
        if (!hasTotp) {
            totp = null
            return@LaunchedEffect
        }
        while (true) {
            totp = runCatching { app.repository.totpForItem(itemId) }.getOrNull()
            delay(1000)
        }
    }

    fun copyValue(label: String, value: String) {
        ClipboardHelper.copy(context, label, value, sensitive = true)
        Toast.makeText(context, "$label kopiert (30 s)", Toast.LENGTH_SHORT).show()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(item?.title?.ifBlank { "(ohne Titel)" } ?: "Eintrag") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                },
                actions = {
                    if (item != null) {
                        IconButton(onClick = onEdit) {
                            Icon(Icons.Default.Edit, contentDescription = "Bearbeiten")
                        }
                    }
                },
            )
        },
    ) { padding ->
        when {
            loading -> Box(
                Modifier.padding(padding).fillMaxSize(),
                contentAlignment = Alignment.Center,
            ) { CircularProgressIndicator() }

            item == null -> Box(
                Modifier.padding(padding).fillMaxSize(),
                contentAlignment = Alignment.Center,
            ) { Text(error ?: "Eintrag nicht gefunden.") }

            else -> Column(
                modifier = Modifier
                    .padding(padding)
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                val loaded = item!!
                Text(kindLabel(loaded.kind), style = MaterialTheme.typography.labelLarge)
                folderName?.let {
                    Text("Ordner: $it", style = MaterialTheme.typography.bodyMedium)
                }

                if (loginData != null) {
                    DetailRow(
                        label = "Benutzername",
                        value = loginData.username.ifEmpty { "(leer)" },
                        onCopy = loginData.username.takeIf { it.isNotEmpty() }?.let {
                            { copyValue("Benutzername", it) }
                        },
                    )
                    Column {
                        Text("Passwort", style = MaterialTheme.typography.labelMedium)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                if (showPassword) loginData.password.ifEmpty { "(leer)" } else "••••••••••••",
                                style = MaterialTheme.typography.bodyLarge,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TextButton(onClick = { showPassword = !showPassword }) {
                                Text(if (showPassword) "Verbergen" else "Anzeigen")
                            }
                            TextButton(
                                onClick = { copyValue("Passwort", loginData.password) },
                                enabled = loginData.password.isNotEmpty(),
                            ) { Text("Kopieren") }
                        }
                    }
                    loginData.urls.forEachIndexed { index, url ->
                        DetailRow(
                            label = if (loginData.urls.size > 1) "URL ${index + 1}" else "URL",
                            value = url,
                            onCopy = { copyValue("URL", url) },
                        )
                    }
                    if (loginData.totp != null) {
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp)) {
                                Text("TOTP", style = MaterialTheme.typography.labelMedium)
                                if (totp != null) {
                                    Text(
                                        totp!!.code.chunked(3).joinToString(" "),
                                        style = MaterialTheme.typography.headlineSmall,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        "Noch ${totp!!.secondsRemaining}s gültig",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                    TextButton(onClick = { copyValue("TOTP", totp!!.code) }) {
                                        Text("Code kopieren")
                                    }
                                } else {
                                    CircularProgressIndicator(modifier = Modifier.size(24.dp))
                                }
                            }
                        }
                    }
                    if (loginData.passwordHistory.isNotEmpty()) {
                        Text("Passwort-Historie", style = MaterialTheme.typography.titleSmall)
                        loginData.passwordHistory.take(10).forEach { entry ->
                            Text(
                                "${entry.password} · ${entry.changedAt}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                } else if (cardData != null) {
                    DetailRow(
                        label = "Karteninhaber",
                        value = cardData.cardholderName.ifEmpty { "(leer)" },
                        onCopy = cardData.cardholderName.takeIf { it.isNotEmpty() }?.let {
                            { copyValue("Karteninhaber", it) }
                        },
                    )
                    cardData.brand?.takeIf { it.isNotBlank() }?.let { brand ->
                        Text("Marke: $brand", style = MaterialTheme.typography.bodyMedium)
                    }
                    Column {
                        Text("Kartennummer", style = MaterialTheme.typography.labelMedium)
                        Text(
                            if (showPassword) {
                                cardData.number.ifEmpty { "(leer)" }
                            } else {
                                val digits = cardData.number.filter(Char::isDigit)
                                if (digits.length >= 4) "•••• •••• •••• ${digits.takeLast(4)}" else "••••••••••••"
                            },
                            style = MaterialTheme.typography.bodyLarge,
                        )
                    }
                    Text(
                        "Gültig bis: %02d/%d".format(cardData.expiryMonth.toInt(), cardData.expiryYear.toInt()),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Column {
                        Text("CVV", style = MaterialTheme.typography.labelMedium)
                        Text(
                            if (showPassword) cardData.cvv.ifEmpty { "(leer)" } else "•••",
                            style = MaterialTheme.typography.bodyLarge,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(onClick = { showPassword = !showPassword }) {
                            Text(if (showPassword) "Kartendetails verbergen" else "Kartendetails anzeigen")
                        }
                        TextButton(
                            onClick = { copyValue("Kartennummer", cardData.number) },
                            enabled = cardData.number.isNotEmpty(),
                        ) { Text("Nummer kopieren") }
                        TextButton(
                            onClick = { copyValue("CVV", cardData.cvv) },
                            enabled = cardData.cvv.isNotEmpty(),
                        ) { Text("CVV kopieren") }
                    }
                } else if (identityData != null) {
                    DetailRow(
                        label = "Name",
                        value = listOf(identityData.firstName, identityData.lastName)
                            .filter { it.isNotBlank() }
                            .joinToString(" ")
                            .ifEmpty { "(leer)" },
                        onCopy = listOf(identityData.firstName, identityData.lastName)
                            .filter { it.isNotBlank() }
                            .joinToString(" ")
                            .takeIf { it.isNotEmpty() }
                            ?.let { fullName -> { copyValue("Name", fullName) } },
                    )
                    listOf(
                        "E-Mail" to identityData.email,
                        "Telefon" to identityData.phone,
                        "Adresse" to identityData.addressLine1,
                        "Adresszusatz" to identityData.addressLine2.orEmpty(),
                        "Stadt" to identityData.city,
                        "PLZ" to identityData.postalCode,
                        "Land" to identityData.country,
                    ).forEach { (label, value) ->
                        DetailRow(
                            label = label,
                            value = value.ifEmpty { "(leer)" },
                            onCopy = value.takeIf { it.isNotEmpty() }?.let {
                                { copyValue(label, it) }
                            },
                        )
                    }
                } else {
                    DetailRow(
                        label = "Notiz",
                        value = loaded.notes.ifEmpty { "(leer)" },
                        onCopy = loaded.notes.takeIf { it.isNotEmpty() }?.let {
                            { copyValue("Notiz", it) }
                        },
                    )
                }
                if (loaded.notes.isNotEmpty() && (loginData != null || cardData != null || identityData != null)) {
                    DetailRow(
                        label = "Notizen",
                        value = loaded.notes,
                        onCopy = { copyValue("Notizen", loaded.notes) },
                    )
                }
                if (loaded.tags.isNotEmpty()) {
                    Text("Tags: ${loaded.tags.joinToString(", ")}", style = MaterialTheme.typography.bodySmall)
                }
                Text("Anhänge", style = MaterialTheme.typography.titleSmall)
                if (loaded.attachments.isEmpty()) {
                    Text(
                        "Keine Anhänge.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                loaded.attachments.forEach { attachment ->
                    Card(Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.padding(10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(attachment.name, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    formatBytes(attachment.sizeBytes) +
                                        (attachment.mediaType?.let { " · $it" } ?: ""),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            TextButton(
                                onClick = {
                                    error = null
                                    scope.launch {
                                        runCatching {
                                            app.repository.attachmentBytes(attachment.id)
                                                ?: error("Anhang nicht gefunden.")
                                        }.onSuccess { bytes ->
                                            pendingDownload = attachment.name to bytes
                                            downloadAttachmentLauncher.launch(attachment.name)
                                        }.onFailure { error = it.userMessage() }
                                    }
                                },
                            ) { Text("Herunterladen") }
                            TextButton(onClick = { removeAttachmentTarget = attachment }) {
                                Text("Entfernen")
                            }
                        }
                    }
                }
                OutlinedButton(
                    onClick = { addAttachmentLauncher.launch(arrayOf("*/*")) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Default.Add, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Anhang hinzufügen (max. 16 MiB)")
                }
                error?.let {
                    Text(it, color = MaterialTheme.colorScheme.error)
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { confirmDelete = true },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Default.Delete, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Eintrag löschen")
                }
            }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Eintrag löschen?") },
            text = { Text("Der Eintrag wird aus dem lokalen Vault entfernt. Ein Backup kann ihn wiederherstellen.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = false
                    scope.launch {
                        runCatching { app.repository.deleteItem(itemId) }
                            .onSuccess { onBack() }
                            .onFailure { error = it.userMessage() }
                    }
                }) { Text("Löschen") }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) { Text("Abbrechen") }
            },
        )
    }

    removeAttachmentTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { removeAttachmentTarget = null },
            title = { Text("Anhang entfernen?") },
            text = {
                Text(
                    "„${target.name}“ wird aus dem Eintrag entfernt und der verschlüsselte Blob " +
                        "lokal gelöscht. Andere Geräte erfahren die Änderung beim nächsten Sync.",
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        scope.launch {
                            runCatching { app.repository.removeAttachment(itemId, target.id) }
                                .onSuccess { removed ->
                                    removeAttachmentTarget = null
                                    if (removed) {
                                        reloadTick += 1
                                    } else {
                                        error = "Anhang nicht gefunden."
                                    }
                                }
                                .onFailure { error = it.userMessage() }
                        }
                    },
                ) { Text("Entfernen") }
            },
            dismissButton = {
                TextButton(onClick = { removeAttachmentTarget = null }) { Text("Abbrechen") }
            },
        )
    }
}

@Composable
private fun DetailRow(
    label: String,
    value: String,
    onCopy: (() -> Unit)? = null,
) {
    Column {
        Text(label, style = MaterialTheme.typography.labelMedium)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                value,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.weight(1f),
            )
            if (onCopy != null) {
                TextButton(onClick = onCopy) { Text("Kopieren") }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemEditorScreen(
    app: SafekyApplication,
    itemId: String?,
    initialKind: String,
    onDone: () -> Unit,
    onCancel: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val isNew = itemId == null
    var savedItem by remember { mutableStateOf<ItemRecord?>(null) }
    var kindName by remember { mutableStateOf(initialKind) }
    var supported by remember { mutableStateOf(true) }
    var loading by remember { mutableStateOf(!isNew) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    var title by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var tagsText by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var urlText by remember { mutableStateOf("") }
    var totpText by remember { mutableStateOf("") }
    var folderId by remember { mutableStateOf<String?>(null) }
    var folders by remember { mutableStateOf<List<FolderRecord>>(emptyList()) }
    var folderMenuExpanded by remember { mutableStateOf(false) }
    var showPassword by remember { mutableStateOf(false) }

    var cardholderName by remember { mutableStateOf("") }
    var cardNumber by remember { mutableStateOf("") }
    var expiryMonth by remember { mutableStateOf("1") }
    var expiryYear by remember { mutableStateOf("2030") }
    var cvv by remember { mutableStateOf("") }
    var brand by remember { mutableStateOf("") }
    var firstName by remember { mutableStateOf("") }
    var lastName by remember { mutableStateOf("") }
    var email by remember { mutableStateOf("") }
    var phone by remember { mutableStateOf("") }
    var addressLine1 by remember { mutableStateOf("") }
    var addressLine2 by remember { mutableStateOf("") }
    var city by remember { mutableStateOf("") }
    var postalCode by remember { mutableStateOf("") }
    var country by remember { mutableStateOf("") }

    LaunchedEffect(Unit) {
        folders = runCatching { app.repository.listFolders() }.getOrDefault(emptyList())
    }

    LaunchedEffect(itemId) {
        if (itemId == null) {
            loading = false
            return@LaunchedEffect
        }
        runCatching { app.repository.getItem(itemId) }
            .onSuccess { loaded ->
                savedItem = loaded
                if (loaded == null) {
                    error = "Eintrag nicht gefunden."
                    supported = false
                } else {
                    title = loaded.title
                    notes = loaded.notes
                    tagsText = loaded.tags.joinToString(", ")
                    folderId = loaded.folderId
                    when (val kind = loaded.kind) {
                        is ItemKindRecord.Login -> {
                            kindName = "login"
                            username = kind.v1.username
                            password = kind.v1.password
                            urlText = kind.v1.urls.joinToString("\n")
                            totpText = kind.v1.totp?.let { runCatching { formatTotpUri(it) }.getOrNull() }.orEmpty()
                        }
                        ItemKindRecord.SecureNote -> kindName = "secure_note"
                        is ItemKindRecord.Card -> {
                            kindName = "card"
                            cardholderName = kind.v1.cardholderName
                            cardNumber = kind.v1.number
                            expiryMonth = kind.v1.expiryMonth.toString()
                            expiryYear = kind.v1.expiryYear.toString()
                            cvv = kind.v1.cvv
                            brand = kind.v1.brand.orEmpty()
                        }
                        is ItemKindRecord.Identity -> {
                            kindName = "identity"
                            firstName = kind.v1.firstName
                            lastName = kind.v1.lastName
                            email = kind.v1.email
                            phone = kind.v1.phone
                            addressLine1 = kind.v1.addressLine1
                            addressLine2 = kind.v1.addressLine2.orEmpty()
                            city = kind.v1.city
                            postalCode = kind.v1.postalCode
                            country = kind.v1.country
                        }
                    }
                }
            }
            .onFailure {
                error = it.userMessage()
                supported = false
            }
        loading = false
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (isNew) "Neuer Eintrag" else "Eintrag bearbeiten") },
                navigationIcon = {
                    IconButton(onClick = onCancel) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                },
            )
        },
    ) { padding ->
        if (loading) {
            Box(Modifier.padding(padding).fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
            return@Scaffold
        }
        if (!supported) {
            Column(
                Modifier.padding(padding).fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(error ?: "Nicht unterstützter Eintragstyp.")
                TextButton(onClick = onCancel) { Text("Zurück") }
            }
            return@Scaffold
        }
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                when (kindName) {
                    "login" -> "Login"
                    "card" -> "Karte"
                    "identity" -> "Identität"
                    else -> "Sichere Notiz"
                },
                style = MaterialTheme.typography.titleMedium,
            )
            OutlinedTextField(
                value = title,
                onValueChange = { title = it },
                label = { Text("Titel") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
            )
            Column {
                OutlinedButton(
                    onClick = { folderMenuExpanded = true },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        folders.firstOrNull { it.id == folderId }?.name ?: "Kein Ordner",
                    )
                }
                DropdownMenu(
                    expanded = folderMenuExpanded,
                    onDismissRequest = { folderMenuExpanded = false },
                ) {
                    DropdownMenuItem(
                        text = { Text("Kein Ordner") },
                        onClick = {
                            folderId = null
                            folderMenuExpanded = false
                        },
                    )
                    folders.forEach { folder ->
                        DropdownMenuItem(
                            text = { Text(folder.name) },
                            onClick = {
                                folderId = folder.id
                                folderMenuExpanded = false
                            },
                        )
                    }
                }
            }
            if (kindName == "login") {
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text("Benutzername") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Passwort") },
                    singleLine = true,
                    visualTransformation = if (showPassword) {
                        androidx.compose.ui.text.input.VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                TextButton(onClick = { showPassword = !showPassword }) {
                    Text(if (showPassword) "Passwort verbergen" else "Passwort anzeigen")
                }
                OutlinedTextField(
                    value = urlText,
                    onValueChange = { urlText = it },
                    label = { Text("URLs (eine pro Zeile)") },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                OutlinedTextField(
                    value = totpText,
                    onValueChange = { totpText = it },
                    label = { Text("TOTP (otpauth://… oder Base32, optional)") },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
            }
            if (kindName == "card") {
                OutlinedTextField(
                    value = cardholderName,
                    onValueChange = { cardholderName = it },
                    label = { Text("Karteninhaber") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                OutlinedTextField(
                    value = cardNumber,
                    onValueChange = { cardNumber = it },
                    label = { Text("Kartennummer") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = expiryMonth,
                        onValueChange = { expiryMonth = it.filter(Char::isDigit).take(2) },
                        label = { Text("Monat (1–12)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        enabled = !busy,
                    )
                    OutlinedTextField(
                        value = expiryYear,
                        onValueChange = { expiryYear = it.filter(Char::isDigit).take(4) },
                        label = { Text("Jahr (JJJJ)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        enabled = !busy,
                    )
                }
                OutlinedTextField(
                    value = cvv,
                    onValueChange = { cvv = it },
                    label = { Text("CVV") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                OutlinedTextField(
                    value = brand,
                    onValueChange = { brand = it },
                    label = { Text("Marke (optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
            }
            if (kindName == "identity") {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = firstName,
                        onValueChange = { firstName = it },
                        label = { Text("Vorname") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        enabled = !busy,
                    )
                    OutlinedTextField(
                        value = lastName,
                        onValueChange = { lastName = it },
                        label = { Text("Nachname") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        enabled = !busy,
                    )
                }
                OutlinedTextField(
                    value = email,
                    onValueChange = { email = it },
                    label = { Text("E-Mail") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                OutlinedTextField(
                    value = phone,
                    onValueChange = { phone = it },
                    label = { Text("Telefon") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                OutlinedTextField(
                    value = addressLine1,
                    onValueChange = { addressLine1 = it },
                    label = { Text("Adresse") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                OutlinedTextField(
                    value = addressLine2,
                    onValueChange = { addressLine2 = it },
                    label = { Text("Adresszusatz (optional)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = postalCode,
                        onValueChange = { postalCode = it },
                        label = { Text("PLZ") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        enabled = !busy,
                    )
                    OutlinedTextField(
                        value = city,
                        onValueChange = { city = it },
                        label = { Text("Stadt") },
                        singleLine = true,
                        modifier = Modifier.weight(2f),
                        enabled = !busy,
                    )
                }
                OutlinedTextField(
                    value = country,
                    onValueChange = { country = it },
                    label = { Text("Land") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                )
            }
            OutlinedTextField(
                value = tagsText,
                onValueChange = { tagsText = it },
                label = { Text("Tags (kommagetrennt, optional)") },
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
            )
            OutlinedTextField(
                value = notes,
                onValueChange = { notes = it },
                label = { Text("Notizen") },
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
            )
            error?.let {
                Text(it, color = MaterialTheme.colorScheme.error)
            }
            Button(
                onClick = {
                    if (busy) return@Button
                    error = null
                    val trimmedTitle = title.trim()
                    if (trimmedTitle.isEmpty()) {
                        error = "Bitte einen Titel eingeben."
                        return@Button
                    }
                    val totp = if (kindName == "login" && totpText.isNotBlank()) {
                        runCatching { parseTotpValue(totpText) }.getOrElse {
                            error = "Ungültiger TOTP-Wert: ${it.userMessage()}"
                            return@Button
                        }
                    } else {
                        null
                    }
                    val now = System.currentTimeMillis() / 1000
                    val old = savedItem
                    val oldLogin = (old?.kind as? ItemKindRecord.Login)?.v1
                    val kind: ItemKindRecord = when (kindName) {
                        "login" -> {
                            val urls = urlText.lines().map { it.trim() }.filter { it.isNotEmpty() }
                            val history = oldLogin?.passwordHistory?.toMutableList() ?: mutableListOf()
                            if (oldLogin != null &&
                                oldLogin.password.isNotEmpty() &&
                                oldLogin.password != password
                            ) {
                                history.add(0, PasswordHistoryEntryData(oldLogin.password, now))
                                while (history.size > 20) history.removeAt(history.lastIndex)
                            }
                            ItemKindRecord.Login(
                                LoginDataRecord(
                                    username = username,
                                    password = password,
                                    urls = urls,
                                    totp = totp,
                                    passkeys = oldLogin?.passkeys ?: emptyList(),
                                    passwordHistory = history,
                                ),
                            )
                        }
                        "card" -> {
                            val month = expiryMonth.trim().toUIntOrNull()
                            if (month == null || month !in 1u..12u) {
                                error = "Bitte einen gültigen Ablaufmonat (1–12) eingeben."
                                return@Button
                            }
                            val year = expiryYear.trim().toUIntOrNull()
                            if (year == null || year !in 1900u..9999u) {
                                error = "Bitte ein gültiges Ablaufjahr (1900–9999) eingeben."
                                return@Button
                            }
                            ItemKindRecord.Card(
                                CardDataRecord(
                                    cardholderName = cardholderName.trim(),
                                    number = cardNumber.trim(),
                                    expiryMonth = month,
                                    expiryYear = year,
                                    cvv = cvv.trim(),
                                    brand = brand.trim().ifEmpty { null },
                                ),
                            )
                        }
                        "identity" -> ItemKindRecord.Identity(
                            IdentityDataRecord(
                                firstName = firstName.trim(),
                                lastName = lastName.trim(),
                                email = email.trim(),
                                phone = phone.trim(),
                                addressLine1 = addressLine1.trim(),
                                addressLine2 = addressLine2.trim().ifEmpty { null },
                                city = city.trim(),
                                postalCode = postalCode.trim(),
                                country = country.trim(),
                            ),
                        )
                        else -> ItemKindRecord.SecureNote
                    }
                    val tags = tagsText
                        .split(',')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                        .distinct()
                    busy = true
                    scope.launch {
                        runCatching {
                            if (old == null) {
                                app.repository.addItem(
                                    title = trimmedTitle,
                                    folderId = folderId,
                                    favorite = false,
                                    notes = notes,
                                    tags = tags,
                                    kind = kind,
                                )
                            } else {
                                app.repository.updateItem(
                                    old.copy(
                                        title = trimmedTitle,
                                        folderId = folderId,
                                        notes = notes,
                                        tags = tags,
                                        updatedAt = now,
                                        kind = kind,
                                    ),
                                )
                            }
                        }.onSuccess { onDone() }
                            .onFailure { error = it.userMessage() }
                        busy = false
                    }
                },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (busy) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                    )
                } else {
                    Text("Speichern")
                }
            }
        }
    }
}
