// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.ui

import android.widget.Toast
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.safeky.android.SafekyApplication
import kotlinx.coroutines.delay
import uniffi.safeky_ffi.FolderRecord
import uniffi.safeky_ffi.ItemKindRecord
import uniffi.safeky_ffi.ItemRecord
import uniffi.safeky_ffi.ItemSummary
import uniffi.safeky_ffi.LoginDataRecord
import uniffi.safeky_ffi.PasswordHistoryEntryData
import uniffi.safeky_ffi.TotpCode
import uniffi.safeky_ffi.VaultSummary
import uniffi.safeky_ffi.formatTotpUri
import uniffi.safeky_ffi.parseTotpValue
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

    LaunchedEffect(query, refreshKey, summary.itemCount, summary.folderCount) {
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
                            showFolderDialog = true
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Ordner anlegen") }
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

    LaunchedEffect(itemId) {
        loading = true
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
    val hasTotp = loginData?.totp != null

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
                    if (item != null && (item?.kind is ItemKindRecord.Login || item?.kind is ItemKindRecord.SecureNote)) {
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
                } else {
                    DetailRow(
                        label = "Notiz",
                        value = loaded.notes.ifEmpty { "(leer)" },
                        onCopy = loaded.notes.takeIf { it.isNotEmpty() }?.let {
                            { copyValue("Notiz", it) }
                        },
                    )
                }
                if (loaded.notes.isNotEmpty() && loginData != null) {
                    DetailRow(
                        label = "Notizen",
                        value = loaded.notes,
                        onCopy = { copyValue("Notizen", loaded.notes) },
                    )
                }
                if (loaded.tags.isNotEmpty()) {
                    Text("Tags: ${loaded.tags.joinToString(", ")}", style = MaterialTheme.typography.bodySmall)
                }
                if (loaded.attachments.isNotEmpty()) {
                    Text(
                        "Anhänge: ${loaded.attachments.size} (Download in der Android-Alpha noch nicht ausgebaut)",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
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
                        else -> {
                            supported = false
                            error = "Karten und Identitäten können in dieser Alpha noch nicht bearbeitet werden."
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
                if (kindName == "login") "Login" else "Sichere Notiz",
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
                    val kind: ItemKindRecord = if (kindName == "login") {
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
                    } else {
                        ItemKindRecord.SecureNote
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
