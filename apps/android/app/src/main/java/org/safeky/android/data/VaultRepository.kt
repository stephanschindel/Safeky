// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.data

import android.app.Application
import android.net.Uri
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.safeky.android.crypto.BiometricUnlock
import uniffi.safeky_ffi.ApplySyncSummary
import uniffi.safeky_ffi.AttachmentRefRecord
import uniffi.safeky_ffi.DeviceEntryRecord
import uniffi.safeky_ffi.ExportOutputRecord
import uniffi.safeky_ffi.FolderConflictRecord
import uniffi.safeky_ffi.FolderRecord
import uniffi.safeky_ffi.ImportApplySummary
import uniffi.safeky_ffi.ImportPreviewRecord
import uniffi.safeky_ffi.InviteRecord
import uniffi.safeky_ffi.IrohSession
import uniffi.safeky_ffi.ItemConflictRecord
import uniffi.safeky_ffi.ItemKindRecord
import uniffi.safeky_ffi.ItemRecord
import uniffi.safeky_ffi.ItemSummary
import uniffi.safeky_ffi.JoinStartRecord
import uniffi.safeky_ffi.PairingJoin
import uniffi.safeky_ffi.PendingPairingRecord
import uniffi.safeky_ffi.TotpCode
import uniffi.safeky_ffi.TransportDiscovery
import uniffi.safeky_ffi.VaultSession
import uniffi.safeky_ffi.VaultSummary
import uniffi.safeky_ffi.createVault as ffiCreateVault
import uniffi.safeky_ffi.importBitwardenJson
import uniffi.safeky_ffi.importCsvFile
import uniffi.safeky_ffi.importKdbxFile
import uniffi.safeky_ffi.importOnepuxFile
import uniffi.safeky_ffi.openIrohSession
import uniffi.safeky_ffi.startPairingJoin
import uniffi.safeky_ffi.unlockVault as ffiUnlockVault
import uniffi.safeky_ffi.unlockVaultWithRecovery as ffiUnlockVaultWithRecovery

enum class PlaintextFormat(val label: String) {
    BITWARDEN_JSON("Bitwarden JSON (Klartext)"),
    CSV("CSV (Klartext)"),
}

sealed interface VaultState {
    data object NoVault : VaultState
    data object Locked : VaultState
    data class Unlocked(val summary: VaultSummary) : VaultState
}

data class AutofillLogin(
    val id: String,
    val title: String,
    val username: String,
    val password: String,
)

/** A sync peer rotated the vault to a newer epoch; local keys must follow. */
class EpochUpdateRequiredException(val epoch: Long) :
    IllegalStateException(
        "Neue Epoche $epoch vom Peer erhalten: Passphrase und Recovery-Code zur lokalen Schlüsselrotation eingeben.",
    )

/**
 * Owns the unlocked FFI sessions and the encrypted local container.
 *
 * Only the `.safeky` container and the encrypted sync database are written to
 * app-private storage; keys, decrypted items and the unlocked sessions stay in
 * memory and are dropped on lock.
 */
class VaultRepository(
    private val app: Application,
    private val settings: AppSettings,
) {
    private val vaultFile = File(app.filesDir, "vault.safeky")
    private val syncDbFile = File(app.filesDir, "sync.db")
    private val mutex = Mutex()

    private var session: VaultSession? = null
    private var irohSession: IrohSession? = null
    private var pairingJoin: PairingJoin? = null

    private val _state = MutableStateFlow<VaultState>(
        if (vaultFile.exists()) VaultState.Locked else VaultState.NoVault,
    )
    val state: StateFlow<VaultState> = _state.asStateFlow()

    private val _recoveryCode = MutableStateFlow<String?>(null)
    val recoveryCode: StateFlow<String?> = _recoveryCode.asStateFlow()

    fun hasVaultFile(): Boolean = vaultFile.exists()

    fun acknowledgeRecoveryCode() {
        _recoveryCode.value = null
    }

    private fun closeSessionsLocked() {
        pairingJoin?.let { join ->
            runCatching { join.cancel() }
            runCatching { join.close() }
        }
        pairingJoin = null
        irohSession?.let { sync ->
            runCatching { sync.shutdown() }
            runCatching { sync.close() }
        }
        irohSession = null
        runCatching { session?.close() }
        session = null
    }

    private fun closeIrohLocked() {
        pairingJoin?.let { join ->
            runCatching { join.cancel() }
            runCatching { join.close() }
        }
        pairingJoin = null
        irohSession?.let { sync ->
            runCatching { sync.shutdown() }
            runCatching { sync.close() }
        }
        irohSession = null
    }

    private fun resetSyncStoreLocked() {
        closeIrohLocked()
        if (syncDbFile.exists()) syncDbFile.delete()
    }

    private fun replaceSessionLocked(newSession: VaultSession) {
        closeIrohLocked()
        runCatching { session?.close() }
        session = newSession
    }

    private fun requireSessionLocked(): VaultSession =
        session ?: throw IllegalStateException("Der Vault ist gesperrt.")

    private fun updateUnlockedStateLocked(active: VaultSession) {
        _state.value = VaultState.Unlocked(active.summary())
    }

    private fun persistLocked(active: VaultSession) {
        val bytes = active.exportBackup()
        writeAtomic(vaultFile, bytes)
        _state.value = VaultState.Unlocked(active.summary())
    }

    private fun writeAtomic(target: File, bytes: ByteArray) {
        val temp = File(target.parentFile, "${target.name}.tmp")
        try {
            FileOutputStream(temp).use { output ->
                output.write(bytes)
                output.fd.sync()
            }
            try {
                Files.move(
                    temp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    temp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } finally {
            if (temp.exists()) temp.delete()
        }
    }

    private suspend fun <T> lockedIo(block: () -> T): T = mutex.withLock {
        withContext(Dispatchers.IO) { block() }
    }

    suspend fun createVault(passphrase: String, name: String): String = lockedIo {
        if (vaultFile.exists()) {
            throw IllegalStateException("Es existiert bereits ein lokaler Vault.")
        }
        val creation = ffiCreateVault(passphrase, name.trim(), null)
        val unlocked = ffiUnlockVault(creation.vaultBytes, passphrase)
        resetSyncStoreLocked()
        writeAtomic(vaultFile, creation.vaultBytes)
        replaceSessionLocked(unlocked)
        _recoveryCode.value = creation.recoveryCode
        _state.value = VaultState.Unlocked(unlocked.summary())
        creation.recoveryCode
    }

    suspend fun unlock(passphrase: String) = lockedIo {
        if (!vaultFile.exists()) throw IllegalStateException("Kein lokaler Vault vorhanden.")
        val bytes = vaultFile.readBytes()
        val unlocked = ffiUnlockVault(bytes, passphrase)
        replaceSessionLocked(unlocked)
        _state.value = VaultState.Unlocked(unlocked.summary())
    }

    suspend fun unlockWithRecovery(recoveryCode: String) = lockedIo {
        if (!vaultFile.exists()) throw IllegalStateException("Kein lokaler Vault vorhanden.")
        val bytes = vaultFile.readBytes()
        val unlocked = ffiUnlockVaultWithRecovery(bytes, recoveryCode)
        replaceSessionLocked(unlocked)
        _state.value = VaultState.Unlocked(unlocked.summary())
    }

    suspend fun lock() = lockedIo {
        closeSessionsLocked()
        _recoveryCode.value = null
        _state.value = if (vaultFile.exists()) VaultState.Locked else VaultState.NoVault
    }

    suspend fun listItems(query: String? = null): List<ItemSummary> = lockedIo {
        requireSessionLocked().listItems(query?.trim()?.ifEmpty { null })
    }

    suspend fun listFolders(): List<FolderRecord> = lockedIo {
        requireSessionLocked().listFolders()
    }

    suspend fun getItem(itemId: String): ItemRecord? = lockedIo {
        requireSessionLocked().getItem(itemId)
    }

    suspend fun addItem(
        title: String,
        folderId: String?,
        favorite: Boolean,
        notes: String,
        tags: List<String>,
        kind: ItemKindRecord,
    ): ItemRecord = lockedIo {
        val active = requireSessionLocked()
        val item = active.addItem(title, folderId, favorite, notes, tags, kind, null)
        persistLocked(active)
        item
    }

    suspend fun updateItem(item: ItemRecord): ItemRecord = lockedIo {
        val active = requireSessionLocked()
        val updated = active.updateItem(item)
        persistLocked(active)
        updated
    }

    suspend fun deleteItem(itemId: String): Boolean = lockedIo {
        val active = requireSessionLocked()
        val removed = active.deleteItem(itemId)
        if (removed) persistLocked(active)
        removed
    }

    suspend fun addFolder(name: String, parentId: String? = null): FolderRecord = lockedIo {
        val active = requireSessionLocked()
        val folder = active.addFolder(name, parentId)
        persistLocked(active)
        folder
    }

    suspend fun updateFolder(folder: FolderRecord): FolderRecord = lockedIo {
        val active = requireSessionLocked()
        val updated = active.updateFolder(folder)
        persistLocked(active)
        updated
    }

    suspend fun deleteFolder(folderId: String): Boolean = lockedIo {
        val active = requireSessionLocked()
        val removed = active.deleteFolder(folderId)
        if (removed) persistLocked(active)
        removed
    }

    suspend fun addAttachment(
        itemId: String,
        name: String,
        mediaType: String?,
        bytes: ByteArray,
    ): AttachmentRefRecord = lockedIo {
        val active = requireSessionLocked()
        val added = active.addAttachment(itemId, name, mediaType, bytes)
        persistLocked(active)
        added
    }

    suspend fun attachmentBytes(attachmentId: String): ByteArray? = lockedIo {
        requireSessionLocked().attachmentBytes(attachmentId)
    }

    suspend fun removeAttachment(itemId: String, attachmentId: String): Boolean = lockedIo {
        val active = requireSessionLocked()
        val removed = active.removeAttachment(itemId, attachmentId)
        if (removed) persistLocked(active)
        removed
    }

    suspend fun totpForItem(itemId: String): TotpCode = lockedIo {
        requireSessionLocked().totpForItem(itemId, null)
    }

    suspend fun verifyPassphrase(passphrase: String): Boolean = lockedIo {
        val active = session ?: return@lockedIo false
        val bytes = active.exportBackup()
        val probe = runCatching { ffiUnlockVault(bytes, passphrase) }.getOrNull()
            ?: return@lockedIo false
        runCatching { probe.close() }
        true
    }

    suspend fun changePassphrase(newPassphrase: String) = lockedIo {
        val active = requireSessionLocked()
        active.changePassphrase(newPassphrase, null)
        persistLocked(active)
        BiometricUnlock.clear(app)
        settings.setBiometricEnabled(false)
    }

    suspend fun exportEncryptedBackup(): ByteArray = lockedIo {
        val active = requireSessionLocked()
        val bytes = active.exportBackup()
        writeAtomic(vaultFile, bytes)
        bytes
    }

    suspend fun restoreBackup(
        bytes: ByteArray,
        secret: String,
        useRecoveryCode: Boolean,
    ) = lockedIo {
        val unlocked = if (useRecoveryCode) {
            ffiUnlockVaultWithRecovery(bytes, secret)
        } else {
            ffiUnlockVault(bytes, secret)
        }
        resetSyncStoreLocked()
        replaceSessionLocked(unlocked)
        writeAtomic(vaultFile, bytes)
        _recoveryCode.value = null
        _state.value = VaultState.Unlocked(unlocked.summary())
        BiometricUnlock.clear(app)
        settings.setBiometricEnabled(false)
    }

    suspend fun importPreview(
        format: ImportFormat,
        bytes: ByteArray,
        password: String?,
        keyfile: ByteArray? = null,
    ): ImportPreviewRecord = lockedIo {
        val now = System.currentTimeMillis() / 1000
        val passwordOrNull = password?.takeIf { it.isNotEmpty() }
        when (format) {
            ImportFormat.BITWARDEN_JSON -> importBitwardenJson(bytes, passwordOrNull, now)
            ImportFormat.CSV -> importCsvFile(bytes, now)
            ImportFormat.KDBX -> importKdbxFile(bytes, passwordOrNull, keyfile, now)
            ImportFormat.ONEPUX -> importOnepuxFile(bytes, now)
        }
    }

    suspend fun applyImport(
        preview: ImportPreviewRecord,
        importFolderName: String?,
    ): ImportApplySummary = lockedIo {
        val active = requireSessionLocked()
        val result = active.applyImport(preview, importFolderName?.trim()?.ifEmpty { null })
        persistLocked(active)
        result
    }

    suspend fun exportPlaintext(
        format: PlaintextFormat,
        confirmed: Boolean,
    ): ExportOutputRecord = lockedIo {
        val active = requireSessionLocked()
        when (format) {
            PlaintextFormat.BITWARDEN_JSON -> active.exportPlaintextBitwardenJson(confirmed)
            PlaintextFormat.CSV -> active.exportPlaintextCsv(confirmed)
        }
    }

    suspend fun findLoginsForDomain(domain: String): List<AutofillLogin> = lockedIo {
        val active = session ?: return@lockedIo emptyList()
        val wanted = domain.trim().lowercase()
        if (wanted.isEmpty()) return@lockedIo emptyList()
        val matches = mutableListOf<AutofillLogin>()
        for (summary in active.listItems(null)) {
            if (summary.kind != "login") continue
            val item = active.getItem(summary.id) ?: continue
            val login = (item.kind as? ItemKindRecord.Login)?.v1 ?: continue
            val hostMatches = login.urls.any { urlHost(it) == wanted }
            if (hostMatches && (login.username.isNotEmpty() || login.password.isNotEmpty())) {
                matches.add(
                    AutofillLogin(
                        id = item.id,
                        title = item.title,
                        username = login.username,
                        password = login.password,
                    ),
                )
            }
            if (matches.size >= 10) break
        }
        matches
    }

    private fun urlHost(url: String): String? {
        val trimmed = url.trim()
        if (trimmed.isEmpty()) return null
        val candidate = if (trimmed.contains("://")) trimmed else "https://$trimmed"
        return runCatching { Uri.parse(candidate).host?.lowercase() }.getOrNull()
    }

    // ---------------------------------------------------------------------
    // P2P sync and pairing over iroh (QUIC/mDNS/optional custom relays)
    // ---------------------------------------------------------------------

    private fun ensureIrohSessionLocked(deviceName: String): IrohSession {
        irohSession?.let { return it }
        val active = requireSessionLocked()
        val prefs = settings.preferences.value
        val created = openIrohSession(
            active,
            syncDbFile.absolutePath,
            deviceName.trim().ifEmpty { "Android-Gerät" },
            settings.transportKey(),
            prefs.relayUrls,
            TransportDiscovery.MDNS,
        )
        irohSession = created
        return created
    }

    suspend fun syncDeviceList(deviceName: String): List<DeviceEntryRecord> = lockedIo {
        ensureIrohSessionLocked(deviceName).deviceList()
    }

    suspend fun syncExportBundle(deviceName: String): ByteArray = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        sync.publishVault(active)
        sync.save()
        sync.exportBundle()
    }

    suspend fun syncImportBundle(
        deviceName: String,
        bundleBytes: ByteArray,
    ): ApplySyncSummary = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        sync.importBundle(bundleBytes)
        val summary = sync.applyToVault(active)
        sync.save()
        persistLocked(active)
        summary
    }

    suspend fun syncCurrentEndpointId(deviceName: String): String = lockedIo {
        ensureIrohSessionLocked(deviceName).endpointId()
    }

    suspend fun syncCreateInvite(deviceName: String): InviteRecord = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        sync.publishVault(active)
        sync.save()
        sync.createInvite(null)
    }

    suspend fun syncPendingPairing(deviceName: String): PendingPairingRecord? = lockedIo {
        ensureIrohSessionLocked(deviceName).pendingPairing()
    }

    suspend fun syncConfirmPairing(
        deviceName: String,
        sas: String,
        joinerDeviceId: String,
        joinerName: String,
    ): Boolean = lockedIo {
        val sync = ensureIrohSessionLocked(deviceName)
        sync.confirmPairing(sas.trim())
        val learned = sync.waitForPeer(joinerDeviceId, 60_000)
        sync.save()
        if (learned != null) {
            settings.addOrUpdatePeer(
                SyncPeer(
                    deviceId = learned.deviceId,
                    label = joinerName,
                    endpointId = learned.endpointId,
                    addresses = learned.addresses,
                ),
            )
            true
        } else {
            false
        }
    }

    suspend fun syncCancelPairing(deviceName: String) = lockedIo {
        irohSession?.let { runCatching { it.cancelPairing() } }
    }

    suspend fun syncWithPeer(deviceName: String, peer: SyncPeer): ApplySyncSummary = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        try {
            val summary = sync.syncWithPeer(active, peer.endpointId, peer.addresses)
            persistLocked(active)
            summary
        } catch (error: Throwable) {
            val nodeEpoch = runCatching { sync.epoch() }.getOrNull()
            val vaultEpoch = active.summary().epoch
            if (nodeEpoch != null && nodeEpoch > vaultEpoch) {
                throw EpochUpdateRequiredException(nodeEpoch)
            }
            throw error
        }
    }

    /** New epoch delivered by a peer that still has to be adopted locally. */
    suspend fun syncPendingEpoch(deviceName: String): Long? = lockedIo {
        val active = session ?: return@lockedIo null
        val sync = runCatching { ensureIrohSessionLocked(deviceName) }.getOrNull()
            ?: return@lockedIo null
        val nodeEpoch = runCatching { sync.epoch() }.getOrNull() ?: return@lockedIo null
        if (nodeEpoch > active.summary().epoch) nodeEpoch else null
    }

    suspend fun syncItemConflicts(deviceName: String): List<ItemConflictRecord> = lockedIo {
        ensureIrohSessionLocked(deviceName).itemConflicts()
    }

    suspend fun syncFolderConflicts(deviceName: String): List<FolderConflictRecord> = lockedIo {
        ensureIrohSessionLocked(deviceName).folderConflicts()
    }

    private fun finishConflictResolutionLocked(
        sync: IrohSession,
        active: VaultSession,
    ): ApplySyncSummary? {
        sync.save()
        if (sync.itemConflicts().isNotEmpty() || sync.folderConflicts().isNotEmpty()) {
            return null
        }
        val summary = sync.applyToVault(active)
        persistLocked(active)
        return summary
    }

    suspend fun syncResolveItemField(
        deviceName: String,
        itemId: String,
        field: String,
        optionIndex: Int,
    ): ApplySyncSummary? = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        sync.resolveItemConflictField(itemId, field, optionIndex.toUInt())
        finishConflictResolutionLocked(sync, active)
    }

    suspend fun syncResolveItemLifecycle(
        deviceName: String,
        itemId: String,
        keep: Boolean,
    ): ApplySyncSummary? = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        sync.resolveItemConflictLifecycle(itemId, keep)
        finishConflictResolutionLocked(sync, active)
    }

    suspend fun syncResolveFolderField(
        deviceName: String,
        folderId: String,
        field: String,
        optionIndex: Int,
    ): ApplySyncSummary? = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        sync.resolveFolderConflictField(folderId, field, optionIndex.toUInt())
        finishConflictResolutionLocked(sync, active)
    }

    suspend fun syncResolveFolderLifecycle(
        deviceName: String,
        folderId: String,
        keep: Boolean,
    ): ApplySyncSummary? = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        sync.resolveFolderConflictLifecycle(folderId, keep)
        finishConflictResolutionLocked(sync, active)
    }

    suspend fun revokeDevice(
        deviceName: String,
        targetDeviceId: String,
        passphrase: String,
        recoveryCode: String,
    ) = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        sync.revokeDevice(active, targetDeviceId, passphrase, recoveryCode, null)
        persistLocked(active)
        settings.removePeer(targetDeviceId)
    }

    suspend fun completeEpochRotation(
        deviceName: String,
        passphrase: String,
        recoveryCode: String,
    ): ApplySyncSummary = lockedIo {
        val active = requireSessionLocked()
        val sync = ensureIrohSessionLocked(deviceName)
        val oldEpoch = active.summary().epoch
        try {
            val summary = sync.completeEpochRotation(active, passphrase, recoveryCode, null)
            persistLocked(active)
            summary
        } catch (error: Throwable) {
            val rotated = runCatching { active.summary().epoch > oldEpoch }.getOrDefault(false)
            if (rotated) runCatching { persistLocked(active) }
            throw error
        }
    }

    suspend fun pairingJoinStart(inviteText: String, deviceName: String): JoinStartRecord = lockedIo {
        if (vaultFile.exists()) {
            throw IllegalStateException("Es existiert bereits ein lokaler Vault.")
        }
        if (inviteText.isBlank()) {
            throw IllegalArgumentException("Bitte Einladungstext einfügen.")
        }
        pairingJoin?.let { join ->
            runCatching { join.cancel() }
            runCatching { join.close() }
        }
        pairingJoin = null
        val prefs = settings.preferences.value
        val join = startPairingJoin(
            inviteText.trim(),
            deviceName.trim().ifEmpty { "Android-Gerät" },
            settings.transportKey(),
            prefs.relayUrls,
            TransportDiscovery.MDNS,
        )
        pairingJoin = join
        join.startInfo()
    }

    suspend fun pairingJoinCancel() = lockedIo {
        pairingJoin?.let { join ->
            runCatching { join.cancel() }
            runCatching { join.close() }
        }
        pairingJoin = null
    }

    suspend fun pairingJoinConfirm(
        sas: String,
        vaultName: String,
        passphrase: String,
    ): String = lockedIo {
        if (vaultFile.exists()) {
            throw IllegalStateException("Es existiert bereits ein lokaler Vault.")
        }
        val join = pairingJoin ?: throw IllegalStateException("Kein Pairing aktiv.")
        val result = join.confirm(
            sas.trim(),
            vaultName.trim(),
            passphrase,
            syncDbFile.absolutePath,
            null,
        )
        pairingJoin = null
        runCatching { join.close() }
        writeAtomic(vaultFile, result.vaultBytes)
        runCatching { session?.close() }
        session = result.vault
        irohSession = result.sync
        settings.addOrUpdatePeer(
            SyncPeer(
                deviceId = result.inviterDeviceId,
                label = result.inviterName,
                endpointId = result.inviterEndpointId,
                addresses = result.inviterAddresses,
            ),
        )
        _recoveryCode.value = result.recoveryCode
        _state.value = VaultState.Unlocked(result.vault.summary())
        result.recoveryCode
    }
}
