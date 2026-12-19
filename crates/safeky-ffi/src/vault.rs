// SPDX-License-Identifier: GPL-3.0-or-later
//! UniFFI bindings for the encrypted local vault, item CRUD, attachments,
//! import application and plaintext export.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};

use safeky_crypto::Argon2Params;
use safeky_crypto::random_array;
use safeky_export::{export_bitwarden_json, export_csv};
use safeky_model::{AttachmentId, AttachmentRef, Folder, FolderId, Item, ItemKind};
use safeky_otp::{seconds_remaining, totp_at};
use safeky_vault::{RecoveryCode, UnlockedVault, VaultFile};

use crate::convert::{
    attachment_ref_to_record, folder_from_record, folder_to_record, hex_encode, i64_to_u64,
    item_from_record, item_kind_name, item_to_record, kdf_params, now_secs, parse_attachment_id,
    parse_folder_id, parse_item_id, u64_to_i64, usize_to_u32,
};
use crate::error::FfiError;
use crate::records::{
    AttachmentRefRecord, ExportOutputRecord, FolderRecord, ImportApplySummary, ImportPreviewRecord,
    ItemKindRecord, ItemRecord, ItemSummary, KdfConfig, TotpCode, VaultCreation, VaultSummary,
};

/// Maximum size of a single attachment blob (mirrors the desktop app limit).
pub const MAX_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum total size of all attachment blobs in a vault.
pub const MAX_TOTAL_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;

fn random_id() -> Result<[u8; 16], FfiError> {
    random_array::<16>().map_err(FfiError::from)
}

/// Device-calibrated Argon2id parameters (64 MiB basis, t clamped to 3..16).
#[uniffi::export]
pub fn calibrated_kdf_config() -> KdfConfig {
    crate::convert::kdf_config(Argon2Params::calibrated())
}

/// Create a new encrypted `.safeky` vault. The recovery code is returned once
/// and must be shown to the user; it is never stored.
#[uniffi::export]
pub fn create_vault(
    passphrase: String,
    name: String,
    kdf: Option<KdfConfig>,
) -> Result<VaultCreation, FfiError> {
    let params = kdf_params(kdf)?;
    let (file, recovery) = VaultFile::create(passphrase.as_bytes(), &name, params)?;
    Ok(VaultCreation {
        vault_bytes: file.to_bytes()?,
        recovery_code: recovery.encode(),
    })
}

/// Unlock an encrypted `.safeky` container with the master passphrase.
#[uniffi::export]
pub fn unlock_vault(
    vault_bytes: Vec<u8>,
    passphrase: String,
) -> Result<Arc<VaultSession>, FfiError> {
    let file = VaultFile::from_bytes(&vault_bytes)?;
    let unlocked = file.unlock(passphrase.as_bytes())?;
    Ok(Arc::new(VaultSession {
        inner: Mutex::new(unlocked),
    }))
}

/// Unlock an encrypted `.safeky` container with the recovery code.
#[uniffi::export]
pub fn unlock_vault_with_recovery(
    vault_bytes: Vec<u8>,
    recovery_code: String,
) -> Result<Arc<VaultSession>, FfiError> {
    let file = VaultFile::from_bytes(&vault_bytes)?;
    let code = RecoveryCode::parse(&recovery_code)?;
    let unlocked = file.unlock_with_recovery(&code)?;
    Ok(Arc::new(VaultSession {
        inner: Mutex::new(unlocked),
    }))
}

/// Reset the master passphrase using the recovery code. Returns the newly
/// encrypted container; the old passphrase stops working.
#[uniffi::export]
pub fn reset_passphrase_with_recovery(
    vault_bytes: Vec<u8>,
    recovery_code: String,
    new_passphrase: String,
    kdf: Option<KdfConfig>,
) -> Result<Vec<u8>, FfiError> {
    let file = VaultFile::from_bytes(&vault_bytes)?;
    let code = RecoveryCode::parse(&recovery_code)?;
    let mut unlocked = file.unlock_with_recovery(&code)?;
    let params = kdf_params(kdf)?;
    unlocked.change_passphrase(new_passphrase.as_bytes(), params)?;
    let sealed = unlocked.seal()?;
    Ok(sealed.to_bytes()?)
}

/// In-memory unlocked vault session. Dropping the object zeroizes key
/// material and plaintext where the underlying types support it.
#[derive(uniffi::Object)]
pub struct VaultSession {
    inner: Mutex<UnlockedVault>,
}

impl VaultSession {
    pub(crate) fn from_unlocked(unlocked: UnlockedVault) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(unlocked),
        })
    }

    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, UnlockedVault>, FfiError> {
        self.inner
            .lock()
            .map_err(|_| FfiError::internal("vault state is unavailable"))
    }

    pub(crate) fn sync_keys_snapshot(&self) -> Result<safeky_vault::VaultSyncKeys, FfiError> {
        Ok(self.lock()?.sync_keys())
    }
}

#[uniffi::export]
impl VaultSession {
    /// Non-secret vault metadata and counts.
    pub fn summary(&self) -> Result<VaultSummary, FfiError> {
        let vault = self.lock()?;
        Ok(VaultSummary {
            name: vault.name().to_owned(),
            vault_id: hex_encode(vault.vault_id().as_bytes()),
            epoch: u64_to_i64(vault.epoch(), "epoch")?,
            item_count: usize_to_u32(vault.items().count(), "item count")?,
            folder_count: usize_to_u32(vault.folders().count(), "folder count")?,
            attachment_count: usize_to_u32(vault.attachments().count(), "attachment count")?,
        })
    }

    /// Re-encrypt and return the encrypted `.safeky` container for local
    /// storage or backup export. Only ciphertext leaves this call.
    pub fn export_backup(&self) -> Result<Vec<u8>, FfiError> {
        let sealed = self.lock()?.seal()?;
        Ok(sealed.to_bytes()?)
    }

    /// List item summaries, optionally filtered by a case-insensitive query
    /// over title, username, URLs, tags, notes and kind.
    pub fn list_items(&self, query: Option<String>) -> Result<Vec<ItemSummary>, FfiError> {
        let vault = self.lock()?;
        let needle = query.unwrap_or_default().trim().to_lowercase();
        let mut items: Vec<ItemSummary> = vault
            .items()
            .filter(|item| needle.is_empty() || item_matches(item, &needle))
            .map(item_summary)
            .collect::<Result<Vec<_>, _>>()?;
        items.sort_by(|a, b| {
            a.title
                .to_lowercase()
                .cmp(&b.title.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(items)
    }

    /// Full item including secrets. Returns `None` when the item is unknown.
    pub fn get_item(&self, item_id: String) -> Result<Option<ItemRecord>, FfiError> {
        let id = parse_item_id(&item_id)?;
        let vault = self.lock()?;
        vault.get_item(&id).map(item_to_record).transpose()
    }

    /// Generate a new item with a random id and timestamps. Pass a Unix
    /// timestamp in `now` for deterministic callers; otherwise the current
    /// time is used.
    #[allow(clippy::too_many_arguments)]
    pub fn add_item(
        &self,
        title: String,
        folder_id: Option<String>,
        favorite: bool,
        notes: String,
        tags: Vec<String>,
        kind: ItemKindRecord,
        now: Option<i64>,
    ) -> Result<ItemRecord, FfiError> {
        let timestamp = match now {
            Some(value) => i64_to_u64(value, "now")?,
            None => now_secs(),
        };
        let folder = folder_id.as_deref().map(parse_folder_id).transpose()?;
        let id = random_id()?;
        let draft = ItemRecord {
            id: hex_encode(&id),
            title,
            folder_id: folder.map(|value| hex_encode(value.as_bytes())),
            favorite,
            notes,
            tags,
            created_at: u64_to_i64(timestamp, "created_at")?,
            updated_at: u64_to_i64(timestamp, "updated_at")?,
            kind,
            custom_fields: Vec::new(),
            attachments: Vec::new(),
        };
        let item = item_from_record(&draft)?;
        let mut vault = self.lock()?;
        check_folder_exists(&vault, item.folder_id)?;
        vault.add_item(item.clone())?;
        item_to_record(&item)
    }

    /// Update an existing item after validating all fields.
    pub fn update_item(&self, item: ItemRecord) -> Result<ItemRecord, FfiError> {
        let item = item_from_record(&item)?;
        let mut vault = self.lock()?;
        check_folder_exists(&vault, item.folder_id)?;
        vault.update_item(item.clone())?;
        item_to_record(&item)
    }

    /// Delete an item. Returns `false` when it did not exist.
    pub fn delete_item(&self, item_id: String) -> Result<bool, FfiError> {
        let id = parse_item_id(&item_id)?;
        let mut vault = self.lock()?;
        Ok(vault.delete_item(&id).is_some())
    }

    /// List all folders.
    pub fn list_folders(&self) -> Result<Vec<FolderRecord>, FfiError> {
        let vault = self.lock()?;
        let mut folders: Vec<FolderRecord> = vault.folders().map(folder_to_record).collect();
        folders.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(folders)
    }

    /// Create a folder with a random id. `parent_id` must reference an
    /// existing folder.
    pub fn add_folder(
        &self,
        name: String,
        parent_id: Option<String>,
    ) -> Result<FolderRecord, FfiError> {
        let id = random_id()?;
        let folder = Folder {
            id: FolderId::from_bytes(id),
            name,
            parent_id: parent_id.as_deref().map(parse_folder_id).transpose()?,
        };
        folder.validate()?;
        let mut vault = self.lock()?;
        vault.add_folder(folder.clone())?;
        Ok(folder_to_record(&folder))
    }

    /// Rename or re-parent an existing folder. Rejects cycles and missing
    /// parents without changing state.
    pub fn update_folder(&self, folder: FolderRecord) -> Result<FolderRecord, FfiError> {
        let folder = folder_from_record(&folder)?;
        let mut vault = self.lock()?;
        vault.update_folder(folder.clone())?;
        Ok(folder_to_record(&folder))
    }

    /// Delete a folder. Returns `false` when it did not exist; non-empty
    /// folders are rejected.
    pub fn delete_folder(&self, folder_id: String) -> Result<bool, FfiError> {
        let id = parse_folder_id(&folder_id)?;
        let mut vault = self.lock()?;
        if vault.get_folder(&id).is_none() {
            return Ok(false);
        }
        vault.remove_folder(&id)?;
        Ok(true)
    }

    /// Add an encrypted attachment to an item. Enforces 16 MiB per blob and
    /// 64 MiB total per vault.
    pub fn add_attachment(
        &self,
        item_id: String,
        name: String,
        media_type: Option<String>,
        bytes: Vec<u8>,
    ) -> Result<AttachmentRefRecord, FfiError> {
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(FfiError::invalid("attachment exceeds 16 MiB limit"));
        }
        let item_id = parse_item_id(&item_id)?;
        let name = name.trim();
        let name = if name.is_empty() {
            "attachment".to_owned()
        } else {
            name.to_owned()
        };
        let id = AttachmentId::from_bytes(random_id()?);
        let reference = AttachmentRef {
            id,
            name,
            size_bytes: bytes.len() as u64,
            media_type,
        };
        let reference_record = attachment_ref_to_record(&reference)?;
        let mut vault = self.lock()?;
        let existing_total: usize = vault.attachments().map(|(_, blob)| blob.len()).sum();
        if existing_total.saturating_add(bytes.len()) > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(FfiError::invalid(
                "total attachment size exceeds 64 MiB limit",
            ));
        }
        let mut item = vault
            .get_item(&item_id)
            .ok_or_else(|| FfiError::not_found("item not found"))?
            .clone();
        item.attachments.push(reference);
        item.validate()?;
        vault.put_attachment(id, bytes);
        if let Err(error) = vault.update_item(item) {
            vault.remove_attachment(&id);
            return Err(error.into());
        }
        Ok(reference_record)
    }

    /// Fetch an attachment blob. Returns `None` when unknown.
    pub fn attachment_bytes(&self, attachment_id: String) -> Result<Option<Vec<u8>>, FfiError> {
        let id = parse_attachment_id(&attachment_id)?;
        let vault = self.lock()?;
        Ok(vault.attachment_bytes(&id))
    }

    /// Remove an attachment reference from an item and delete its blob.
    /// Returns `false` when the item or reference does not exist.
    pub fn remove_attachment(
        &self,
        item_id: String,
        attachment_id: String,
    ) -> Result<bool, FfiError> {
        let item_id = parse_item_id(&item_id)?;
        let attachment_id = parse_attachment_id(&attachment_id)?;
        let mut vault = self.lock()?;
        let Some(mut item) = vault.get_item(&item_id).cloned() else {
            return Ok(false);
        };
        let before = item.attachments.len();
        item.attachments
            .retain(|reference| reference.id != attachment_id);
        if item.attachments.len() == before {
            return Ok(false);
        }
        item.validate()?;
        vault.update_item(item)?;
        vault.remove_attachment(&attachment_id);
        Ok(true)
    }

    /// Replace the master passphrase in the unlocked session. Call
    /// [`Self::export_backup`] afterwards to persist the re-wrapped vault.
    pub fn change_passphrase(
        &self,
        new_passphrase: String,
        kdf: Option<KdfConfig>,
    ) -> Result<(), FfiError> {
        let params = kdf_params(kdf)?;
        let mut vault = self.lock()?;
        vault.change_passphrase(new_passphrase.as_bytes(), params)?;
        Ok(())
    }

    /// Current TOTP code and remaining validity for a login item.
    pub fn totp_for_item(
        &self,
        item_id: String,
        unix_seconds: Option<i64>,
    ) -> Result<TotpCode, FfiError> {
        let id = parse_item_id(&item_id)?;
        let timestamp = match unix_seconds {
            Some(value) => i64_to_u64(value, "unix_seconds")?,
            None => now_secs(),
        };
        let vault = self.lock()?;
        let item = vault
            .get_item(&id)
            .ok_or_else(|| FfiError::not_found("item not found"))?;
        let ItemKind::Login(login) = &item.kind else {
            return Err(FfiError::invalid("item is not a login"));
        };
        let totp = login
            .totp
            .as_ref()
            .ok_or_else(|| FfiError::invalid("login has no TOTP configured"))?;
        let code = totp_at(totp, timestamp)?;
        let remaining = seconds_remaining(totp, timestamp)?;
        Ok(crate::convert::totp_code(code, remaining))
    }

    /// Apply an import preview atomically into this vault. If
    /// `import_folder_name` is set, a new root folder with that name is created
    /// and unfiled imported folders/items are placed below it.
    pub fn apply_import(
        &self,
        import: ImportPreviewRecord,
        import_folder_name: Option<String>,
    ) -> Result<ImportApplySummary, FfiError> {
        let mut new_folders: Vec<Folder> = import
            .folders
            .iter()
            .map(folder_from_record)
            .collect::<Result<Vec<_>, _>>()?;
        let mut new_items: Vec<Item> = import
            .items
            .iter()
            .map(item_from_record)
            .collect::<Result<Vec<_>, _>>()?;
        let mut blobs: Vec<(AttachmentId, Vec<u8>)> = Vec::new();
        let mut seen_attachments = BTreeSet::new();
        let mut new_attachment_bytes = 0usize;
        for attachment in &import.attachments {
            let id = parse_attachment_id(&attachment.id)?;
            if !seen_attachments.insert(id.to_bytes()) {
                return Err(FfiError::conflict("duplicate attachment id in import"));
            }
            if attachment.bytes.len() > MAX_ATTACHMENT_BYTES {
                return Err(FfiError::invalid(
                    "imported attachment exceeds 16 MiB limit",
                ));
            }
            new_attachment_bytes = new_attachment_bytes.saturating_add(attachment.bytes.len());
            if new_attachment_bytes > MAX_TOTAL_ATTACHMENT_BYTES {
                return Err(FfiError::invalid(
                    "imported attachments exceed 64 MiB limit",
                ));
            }
            blobs.push((id, attachment.bytes.clone()));
        }

        if let Some(name) = import_folder_name
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
        {
            let root = Folder {
                id: FolderId::from_bytes(random_id()?),
                name,
                parent_id: None,
            };
            root.validate()?;
            for folder in &mut new_folders {
                if folder.parent_id.is_none() {
                    folder.parent_id = Some(root.id);
                }
            }
            for item in &mut new_items {
                if item.folder_id.is_none() {
                    item.folder_id = Some(root.id);
                }
            }
            new_folders.push(root);
        }

        for folder in &new_folders {
            folder.validate()?;
        }
        for item in &new_items {
            item.validate()?;
        }

        let mut vault = self.lock()?;
        let mut folder_ids: BTreeSet<[u8; 16]> =
            vault.folders().map(|folder| folder.id.to_bytes()).collect();
        for folder in &new_folders {
            folder_ids.insert(folder.id.to_bytes());
        }
        for item in &new_items {
            if let Some(folder_id) = item.folder_id
                && !folder_ids.contains(&folder_id.to_bytes())
            {
                return Err(FfiError::not_found(
                    "imported item references an unknown folder",
                ));
            }
        }
        for folder in &new_folders {
            if vault.get_folder(&folder.id).is_some() {
                return Err(FfiError::conflict("folder id already exists in vault"));
            }
        }
        for item in &new_items {
            if vault.get_item(&item.id).is_some() {
                return Err(FfiError::conflict("item id already exists in vault"));
            }
        }
        for (id, _) in &blobs {
            if vault.attachment(id).is_some() {
                return Err(FfiError::conflict("attachment id already exists in vault"));
            }
        }
        let existing_total: usize = vault.attachments().map(|(_, blob)| blob.len()).sum();
        if existing_total.saturating_add(new_attachment_bytes) > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(FfiError::invalid(
                "total attachment size exceeds 64 MiB limit",
            ));
        }

        let old_folders: Vec<Folder> = vault.folders().cloned().collect();
        let old_items: Vec<Item> = vault.items().cloned().collect();
        let mut merged_folders = old_folders.clone();
        merged_folders.extend(new_folders.iter().cloned());
        vault.replace_folders(merged_folders)?;
        let mut merged_items = old_items.clone();
        merged_items.extend(new_items.iter().cloned());
        if let Err(error) = vault.replace_items(merged_items) {
            let _ = vault.replace_folders(old_folders);
            return Err(error.into());
        }
        for (id, bytes) in blobs.iter() {
            vault.put_attachment(*id, bytes.clone());
        }

        Ok(ImportApplySummary {
            added_items: usize_to_u32(new_items.len(), "added items")?,
            added_folders: usize_to_u32(new_folders.len(), "added folders")?,
            added_attachments: usize_to_u32(blobs.len(), "added attachments")?,
        })
    }

    /// Export all items and folders as unencrypted Bitwarden-compatible JSON.
    /// Requires `confirmed_plaintext == true` after explicit user consent and
    /// re-authentication in the client UI.
    pub fn export_plaintext_bitwarden_json(
        &self,
        confirmed_plaintext: bool,
    ) -> Result<ExportOutputRecord, FfiError> {
        require_plaintext_consent(confirmed_plaintext)?;
        let vault = self.lock()?;
        let items: Vec<Item> = vault.items().cloned().collect();
        let folders: Vec<Folder> = vault.folders().cloned().collect();
        let output = export_bitwarden_json(&items, &folders)?;
        Ok(ExportOutputRecord {
            bytes: output.bytes,
            warnings: output.warnings,
        })
    }

    /// Export login items and secure notes as unencrypted CSV. Requires
    /// `confirmed_plaintext == true` after explicit user consent and
    /// re-authentication in the client UI.
    pub fn export_plaintext_csv(
        &self,
        confirmed_plaintext: bool,
    ) -> Result<ExportOutputRecord, FfiError> {
        require_plaintext_consent(confirmed_plaintext)?;
        let vault = self.lock()?;
        let items: Vec<Item> = vault.items().cloned().collect();
        let folders: Vec<Folder> = vault.folders().cloned().collect();
        let output = export_csv(&items, &folders)?;
        Ok(ExportOutputRecord {
            bytes: output.bytes,
            warnings: output.warnings,
        })
    }
}

fn require_plaintext_consent(confirmed: bool) -> Result<(), FfiError> {
    if confirmed {
        Ok(())
    } else {
        Err(FfiError::invalid(
            "plaintext export requires explicit confirmation after re-authentication",
        ))
    }
}

fn check_folder_exists(vault: &UnlockedVault, folder_id: Option<FolderId>) -> Result<(), FfiError> {
    match folder_id {
        Some(id) if vault.get_folder(&id).is_none() => Err(FfiError::not_found("folder not found")),
        _ => Ok(()),
    }
}

fn item_matches(item: &Item, needle: &str) -> bool {
    if item.title.to_lowercase().contains(needle)
        || item.notes.to_lowercase().contains(needle)
        || item
            .tags
            .iter()
            .any(|tag| tag.to_lowercase().contains(needle))
    {
        return true;
    }
    if let ItemKind::Login(login) = &item.kind
        && (login.username.to_lowercase().contains(needle)
            || login
                .urls
                .iter()
                .any(|url| url.to_lowercase().contains(needle)))
    {
        return true;
    }
    false
}

fn item_summary(item: &Item) -> Result<ItemSummary, FfiError> {
    let (username, urls, has_totp, passkey_count) = match &item.kind {
        ItemKind::Login(login) => (
            Some(login.username.clone()).filter(|name| !name.is_empty()),
            login.urls.clone(),
            login.totp.is_some(),
            login.passkeys.len(),
        ),
        _ => (None, Vec::new(), false, 0),
    };
    Ok(ItemSummary {
        id: hex_encode(item.id.as_bytes()),
        title: item.title.clone(),
        kind: item_kind_name(&item.kind).to_owned(),
        username,
        urls,
        folder_id: item.folder_id.map(|id| hex_encode(id.as_bytes())),
        favorite: item.favorite,
        has_totp,
        passkey_count: usize_to_u32(passkey_count, "passkey count")?,
        attachment_count: usize_to_u32(item.attachments.len(), "attachment count")?,
        updated_at: u64_to_i64(item.updated_at, "item.updated_at")?,
    })
}
