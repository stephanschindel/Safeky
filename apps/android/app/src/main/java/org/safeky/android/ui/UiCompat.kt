// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.ui

import org.safeky.android.data.VaultRepository
import uniffi.safeky_ffi.ItemKindRecord

fun Throwable.userMessage(): String = message?.takeIf { it.isNotBlank() } ?: "Unbekannter Fehler"

fun kindLabel(kind: String): String = when (kind) {
    "login" -> "Login"
    "secure_note" -> "Sichere Notiz"
    "card" -> "Karte"
    "identity" -> "Identität"
    else -> kind
}

fun kindLabel(kind: ItemKindRecord): String = when (kind) {
    is ItemKindRecord.Login -> "Login"
    ItemKindRecord.SecureNote -> "Sichere Notiz"
    is ItemKindRecord.Card -> "Karte"
    is ItemKindRecord.Identity -> "Identität"
}

suspend fun VaultRepository.folderName(folderId: String?): String? {
    if (folderId == null) return null
    return runCatching { listFolders().firstOrNull { it.id == folderId }?.name }.getOrNull()
}
