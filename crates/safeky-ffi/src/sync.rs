// SPDX-License-Identifier: GPL-3.0-or-later
//! UniFFI bindings for the P2P sync core (`safeky-p2p`) and its encrypted
//! SQLite store.
//!
//! This layer exposes device identity creation/persistence, signed device
//! lists, pairing offer/SAS helpers, causal item/folder documents and signed,
//! encrypted sync bundles. The network transport (`safeky-p2p-iroh`) is not
//! wired through FFI yet; callers can exchange bundle bytes through any
//! out-of-band transport or a later transport binding.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};

use safeky_model::{AttachmentId, Value};
use safeky_p2p::{
    DeviceIdentity, DeviceStatus, PairingOffer, SyncNode, pairing_offer_commitment, pairing_sas,
};
use rusqlite::Connection;

use crate::convert::{
    folder_from_record, folder_to_record, hex_encode, i64_to_u64, item_from_record, item_to_record,
    now_secs, parse_folder_id, parse_item_id, u64_to_i64, usize_to_u32,
};
use crate::error::FfiError;
use crate::records::{
    ApplySyncSummary, ConflictFieldRecord, DeviceEntryRecord, FolderConflictRecord, FolderRecord,
    ItemConflictRecord, ItemRecord, PairingOfferInfo,
};
use crate::vault::VaultSession;

struct SyncState {
    conn: Connection,
    node: SyncNode,
}

/// Snapshot of the sync-relevant data from an unlocked vault.
pub(crate) struct VaultSyncData {
    vault_id: [u8; 16],
    epoch: u64,
    items: Vec<safeky_model::Item>,
    folders: Vec<safeky_model::Folder>,
    attachments: Vec<(AttachmentId, Vec<u8>)>,
}

/// Resolved sync state read from a node before applying it to a vault.
pub(crate) struct NodeVaultData {
    pub(crate) vault_id: [u8; 16],
    pub(crate) epoch: u64,
    pub(crate) items: Vec<safeky_model::Item>,
    pub(crate) folders: Vec<safeky_model::Folder>,
    pub(crate) attachments: Vec<(AttachmentId, Vec<u8>)>,
}

pub(crate) fn vault_sync_data(vault: &Arc<VaultSession>) -> Result<VaultSyncData, FfiError> {
    let unlocked = vault.lock()?;
    Ok(VaultSyncData {
        vault_id: *unlocked.vault_id().as_bytes(),
        epoch: unlocked.epoch(),
        items: unlocked.items().cloned().collect(),
        folders: unlocked.folders().cloned().collect(),
        attachments: unlocked
            .attachments()
            .map(|(id, blob)| (*id, blob.to_vec()))
            .collect(),
    })
}

pub(crate) fn publish_data_to_node(
    node: &mut SyncNode,
    data: &VaultSyncData,
) -> Result<(), safeky_p2p::P2pError> {
    if node.vault_id() != data.vault_id || node.epoch() != data.epoch {
        return Err(safeky_p2p::P2pError::Format(
            "vault id or epoch does not match the sync node".into(),
        ));
    }

    let live_items: BTreeSet<[u8; 16]> = data.items.iter().map(|item| item.id.to_bytes()).collect();
    for item in &data.items {
        node.set_item(item)?;
    }
    let existing_item_ids: Vec<[u8; 16]> = node.item_ids().copied().collect();
    for id in existing_item_ids {
        if !live_items.contains(&id) {
            let active = node.item(&id).is_some_and(|doc| doc.is_active());
            if active {
                node.delete_item(&id)?;
            }
        }
    }

    let live_folders: BTreeSet<[u8; 16]> = data
        .folders
        .iter()
        .map(|folder| folder.id.to_bytes())
        .collect();
    for folder in &data.folders {
        node.set_folder(folder)?;
    }
    let existing_folder_ids: Vec<[u8; 16]> = node.folder_ids().copied().collect();
    for id in existing_folder_ids {
        if !live_folders.contains(&id) {
            let active = node.folder(&id).is_some_and(|doc| doc.is_active());
            if active {
                node.delete_folder(&id)?;
            }
        }
    }

    let live_attachments: BTreeSet<[u8; 16]> = data
        .attachments
        .iter()
        .map(|(id, _)| id.to_bytes())
        .collect();
    for (id, bytes) in &data.attachments {
        node.set_attachment(id.to_bytes(), bytes.clone())?;
    }
    let existing_attachment_ids: Vec<[u8; 16]> = node.attachment_ids().copied().collect();
    for id in existing_attachment_ids {
        if !live_attachments.contains(&id) {
            node.remove_attachment(&id);
        }
    }
    Ok(())
}

pub(crate) fn collect_node_data(node: &SyncNode) -> Result<NodeVaultData, safeky_p2p::P2pError> {
    let items = node.resolved_items()?;
    let folders = node.resolved_folders()?;
    let attachments = node
        .attachment_ids()
        .filter_map(|id| {
            node.attachment(id)
                .map(|bytes| (AttachmentId::from_bytes(*id), bytes.to_vec()))
        })
        .collect::<Vec<_>>();
    Ok(NodeVaultData {
        vault_id: node.vault_id(),
        epoch: node.epoch(),
        items,
        folders,
        attachments,
    })
}

/// Display-safe rendering of a conflict candidate (mirrors the desktop UI:
/// text values are redacted, structured values show only their size).
fn value_to_display(value: &Value) -> String {
    match value {
        Value::Null => "(nicht gesetzt)".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Int(value) => value.to_string(),
        Value::Text(_) => "[Text redacted]".to_owned(),
        Value::Bytes(bytes) => format!("[{} Bytes]", bytes.len()),
        Value::Array(values) => format!("[{} Einträge]", values.len()),
        Value::Map(entries) => format!("[Objekt mit {} Feldern]", entries.len()),
    }
}

pub(crate) fn item_conflicts_from_node(
    node: &SyncNode,
) -> Result<Vec<ItemConflictRecord>, safeky_p2p::P2pError> {
    let mut out = Vec::new();
    for id in node.item_ids().copied().collect::<Vec<_>>() {
        let conflicts = node.item_conflicts(&id)?;
        if conflicts.is_empty() {
            continue;
        }
        let doc = node
            .item(&id)
            .ok_or_else(|| safeky_p2p::P2pError::Format("item disappeared".into()))?;
        let title = node
            .item_model(&id)
            .ok()
            .flatten()
            .map(|item| item.title.clone())
            .or_else(|| match doc.field_values("title").as_slice() {
                [Value::Text(title)] => Some(title.clone()),
                _ => None,
            })
            .unwrap_or_else(|| hex_encode(&id));
        let lifecycle_conflict = conflicts.iter().any(|name| name == "lifecycle");
        let mut fields = Vec::new();
        for name in doc.field_names() {
            if name == "lifecycle" || name == "updated_at" {
                continue;
            }
            if doc.has_field_conflict(name) {
                fields.push(ConflictFieldRecord {
                    name: name.clone(),
                    values: doc
                        .field_values(name)
                        .into_iter()
                        .map(value_to_display)
                        .collect(),
                });
            }
        }
        out.push(ItemConflictRecord {
            item_id: hex_encode(&id),
            title,
            lifecycle_conflict,
            fields,
        });
    }
    out.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.item_id.cmp(&b.item_id)));
    Ok(out)
}

pub(crate) fn folder_conflicts_from_node(
    node: &SyncNode,
) -> Result<Vec<FolderConflictRecord>, safeky_p2p::P2pError> {
    let mut out = Vec::new();
    for id in node.folder_ids().copied().collect::<Vec<_>>() {
        let conflicts = node.folder_conflicts(&id)?;
        if conflicts.is_empty() {
            continue;
        }
        let doc = node
            .folder(&id)
            .ok_or_else(|| safeky_p2p::P2pError::Format("folder disappeared".into()))?;
        let name = node
            .folder_model(&id)
            .ok()
            .flatten()
            .map(|folder| folder.name.clone())
            .or_else(|| match doc.field_values("name").as_slice() {
                [Value::Text(name)] => Some(name.clone()),
                _ => None,
            })
            .unwrap_or_else(|| hex_encode(&id));
        let lifecycle_conflict = conflicts.iter().any(|name| name == "lifecycle");
        let mut fields = Vec::new();
        for field in doc.field_names() {
            if field == "lifecycle" {
                continue;
            }
            if doc.has_field_conflict(field) {
                fields.push(ConflictFieldRecord {
                    name: field.clone(),
                    values: doc
                        .field_values(field)
                        .into_iter()
                        .map(value_to_display)
                        .collect(),
                });
            }
        }
        out.push(FolderConflictRecord {
            folder_id: hex_encode(&id),
            name,
            lifecycle_conflict,
            fields,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.folder_id.cmp(&b.folder_id)));
    Ok(out)
}

pub(crate) fn resolve_item_field_on_node(
    node: &mut SyncNode,
    item_id: &[u8; 16],
    field: &str,
    option_index: u32,
) -> Result<(), FfiError> {
    let doc = node
        .item(item_id)
        .ok_or_else(|| FfiError::not_found("item not found"))?;
    let index = usize::try_from(option_index)
        .map_err(|_| FfiError::invalid("conflict option index is out of range"))?;
    let value = (*doc
        .field_values(field)
        .get(index)
        .ok_or_else(|| FfiError::invalid("conflict option index is out of range"))?)
    .clone();
    node.resolve_field(item_id, field, value)?;
    Ok(())
}

pub(crate) fn resolve_folder_field_on_node(
    node: &mut SyncNode,
    folder_id: &[u8; 16],
    field: &str,
    option_index: u32,
) -> Result<(), FfiError> {
    let doc = node
        .folder(folder_id)
        .ok_or_else(|| FfiError::not_found("folder not found"))?;
    let index = usize::try_from(option_index)
        .map_err(|_| FfiError::invalid("conflict option index is out of range"))?;
    let value = (*doc
        .field_values(field)
        .get(index)
        .ok_or_else(|| FfiError::invalid("conflict option index is out of range"))?)
    .clone();
    node.resolve_folder_field(folder_id, field, value)?;
    Ok(())
}

pub(crate) fn apply_data_to_vault(
    data: &NodeVaultData,
    vault: &Arc<VaultSession>,
) -> Result<ApplySyncSummary, FfiError> {
    let mut unlocked = vault.lock()?;
    if unlocked.vault_id().as_bytes() != &data.vault_id || unlocked.epoch() != data.epoch {
        return Err(FfiError::sync(
            "vault id or epoch does not match the sync node",
        ));
    }
    let old_folders: Vec<safeky_model::Folder> = unlocked.folders().cloned().collect();
    let old_items: Vec<safeky_model::Item> = unlocked.items().cloned().collect();
    unlocked.replace_folders(data.folders.clone())?;
    if let Err(error) = unlocked.replace_items(data.items.clone()) {
        let _ = unlocked.replace_folders(old_folders);
        return Err(error.into());
    }
    if let Err(error) = unlocked.replace_attachments(data.attachments.clone()) {
        let _ = unlocked.replace_folders(old_folders);
        let _ = unlocked.replace_items(old_items);
        return Err(error.into());
    }
    Ok(ApplySyncSummary {
        item_count: usize_to_u32(data.items.len(), "item count")?,
        folder_count: usize_to_u32(data.folders.len(), "folder count")?,
        attachment_count: usize_to_u32(data.attachments.len(), "attachment count")?,
    })
}

/// Open (or create) an encrypted SQLite sync store for an unlocked vault.
///
/// The first call on an empty store generates the device identity inside the
/// database (encrypted with keys derived from the vault keys). RootKey and
/// VaultKey are never written to the store. The vault epoch must match the
/// stored epoch; reopen the session after an epoch rotation.
#[uniffi::export]
pub fn open_sync_session(
    vault: Arc<VaultSession>,
    db_path: String,
    device_name: String,
) -> Result<Arc<SyncSession>, FfiError> {
    let (conn, node) = open_node_store(&vault, &db_path, &device_name)?;
    Ok(Arc::new(SyncSession {
        inner: Mutex::new(SyncState { conn, node }),
    }))
}

/// Open or create the encrypted SQLite sync store and load (or create) the
/// sync node for the unlocked vault. Shared by the bundle-only session and the
/// iroh transport session.
pub(crate) fn open_node_store(
    vault: &Arc<VaultSession>,
    db_path: &str,
    device_name: &str,
) -> Result<(Connection, SyncNode), FfiError> {
    let keys = vault.sync_keys_snapshot()?;
    let mut conn =
        Connection::open(db_path).map_err(|_| FfiError::io("could not open sync store"))?;
    let initialised = sync_store_has_format(&conn)?;
    let node = if initialised {
        SyncNode::load_sqlite(&mut conn, keys.root_key(), keys.vault_key())?
    } else {
        let identity = DeviceIdentity::generate()?;
        let node = SyncNode::new_named(
            identity,
            device_name,
            keys.root_key().clone(),
            keys.vault_key().clone(),
            keys.vault_id().to_bytes(),
            keys.epoch(),
        )?;
        node.save_sqlite(&mut conn)?;
        node
    };
    if node.vault_id() != keys.vault_id().to_bytes() {
        return Err(FfiError::sync(
            "sync store belongs to a different vault than the unlocked vault",
        ));
    }
    if node.epoch() != keys.epoch() {
        return Err(FfiError::sync(
            "sync store epoch does not match the unlocked vault; reopen after epoch rotation",
        ));
    }
    Ok((conn, node))
}

fn sync_store_has_format(conn: &Connection) -> Result<bool, FfiError> {
    let meta_exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta')",
        [],
        |row| row.get(0),
    )?;
    if meta_exists == 0 {
        return Ok(false);
    }
    let has_format: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM meta WHERE key = 'format')",
        [],
        |row| row.get(0),
    )?;
    Ok(has_format != 0)
}

/// Pairing helpers that operate on serialized signed offers.
#[uniffi::export]
pub fn inspect_pairing_offer(offer_bytes: Vec<u8>) -> Result<PairingOfferInfo, FfiError> {
    let offer = PairingOffer::from_bytes(&offer_bytes)?;
    Ok(PairingOfferInfo {
        device_id: hex_encode(&offer.identity.device_id()),
        device_name: offer.device_name.clone(),
        expires_at: u64_to_i64(offer.expires_at, "offer.expires_at")?,
        relay_hints: offer.relay_hints.clone(),
    })
}

/// Compute the 8-digit SAS for two serialized pairing offers. Both offers are
/// verified before deriving the code.
#[uniffi::export]
pub fn pairing_sas_from_offers(
    inviter_offer: Vec<u8>,
    joiner_offer: Vec<u8>,
) -> Result<String, FfiError> {
    let inviter = PairingOffer::from_bytes(&inviter_offer)?;
    let joiner = PairingOffer::from_bytes(&joiner_offer)?;
    Ok(pairing_sas(&inviter, &joiner)?)
}

/// Compute the commitment hash of a serialized pairing offer.
#[uniffi::export]
pub fn pairing_offer_commitment_from_offer(offer: Vec<u8>) -> Result<Vec<u8>, FfiError> {
    let offer = PairingOffer::from_bytes(&offer)?;
    Ok(pairing_offer_commitment(&offer)?.to_vec())
}

/// In-memory sync node bound to an encrypted SQLite store.
#[derive(uniffi::Object)]
pub struct SyncSession {
    inner: Mutex<SyncState>,
}

impl SyncSession {
    fn lock(&self) -> Result<MutexGuard<'_, SyncState>, FfiError> {
        self.inner
            .lock()
            .map_err(|_| FfiError::internal("sync state is unavailable"))
    }
}

#[uniffi::export]
impl SyncSession {
    pub fn device_id(&self) -> Result<String, FfiError> {
        let state = self.lock()?;
        Ok(hex_encode(&state.node.device_id()))
    }

    pub fn vault_id(&self) -> Result<String, FfiError> {
        let state = self.lock()?;
        Ok(hex_encode(&state.node.vault_id()))
    }

    pub fn epoch(&self) -> Result<i64, FfiError> {
        let state = self.lock()?;
        u64_to_i64(state.node.epoch(), "epoch")
    }

    pub fn device_list_revision(&self) -> Result<i64, FfiError> {
        let state = self.lock()?;
        u64_to_i64(state.node.device_list().revision(), "revision")
    }

    pub fn device_list(&self) -> Result<Vec<DeviceEntryRecord>, FfiError> {
        let state = self.lock()?;
        let local = state.node.device_id();
        state
            .node
            .device_list()
            .entries()
            .map(|entry| {
                Ok(DeviceEntryRecord {
                    device_id: hex_encode(&entry.identity.device_id()),
                    name: entry.name.clone(),
                    active: entry.status == DeviceStatus::Active,
                    is_local: entry.identity.device_id() == local,
                    added_revision: u64_to_i64(entry.added_revision, "added_revision")?,
                    revoked_revision: entry
                        .revoked_revision
                        .map(|value| u64_to_i64(value, "revoked_revision"))
                        .transpose()?,
                })
            })
            .collect()
    }

    /// Persist the complete node state atomically to the encrypted SQLite
    /// store.
    pub fn save(&self) -> Result<(), FfiError> {
        let mut state = self.lock()?;
        let SyncState { conn, node } = &mut *state;
        node.save_sqlite(conn)?;
        Ok(())
    }

    /// Insert or update a real vault item as causal field documents.
    pub fn set_item(&self, item: ItemRecord) -> Result<(), FfiError> {
        let item = item_from_record(&item)?;
        let mut state = self.lock()?;
        state.node.set_item(&item)?;
        Ok(())
    }

    /// Mark an item as deleted (tombstone).
    pub fn delete_item(&self, item_id: String) -> Result<(), FfiError> {
        let id = parse_item_id(&item_id)?.to_bytes();
        let mut state = self.lock()?;
        state.node.delete_item(&id)?;
        Ok(())
    }

    /// Insert or update folder metadata as a causal document.
    pub fn set_folder(&self, folder: FolderRecord) -> Result<(), FfiError> {
        let folder = folder_from_record(&folder)?;
        let mut state = self.lock()?;
        state.node.set_folder(&folder)?;
        Ok(())
    }

    /// Mark a folder as deleted (tombstone).
    pub fn delete_folder(&self, folder_id: String) -> Result<(), FfiError> {
        let id = parse_folder_id(&folder_id)?.to_bytes();
        let mut state = self.lock()?;
        state.node.delete_folder(&id)?;
        Ok(())
    }

    /// Materialize all non-deleted items. Fails while conflicts are unresolved.
    pub fn resolved_items(&self) -> Result<Vec<ItemRecord>, FfiError> {
        let state = self.lock()?;
        let items = state.node.resolved_items()?;
        items.iter().map(item_to_record).collect()
    }

    /// Materialize all non-deleted folders. Fails while conflicts are unresolved.
    pub fn resolved_folders(&self) -> Result<Vec<FolderRecord>, FfiError> {
        let state = self.lock()?;
        let folders = state.node.resolved_folders()?;
        Ok(folders.iter().map(folder_to_record).collect())
    }

    /// Unresolved item field/lifecycle conflicts with their candidate values.
    pub fn item_conflicts(&self) -> Result<Vec<ItemConflictRecord>, FfiError> {
        let state = self.lock()?;
        Ok(item_conflicts_from_node(&state.node)?)
    }

    /// Unresolved folder conflicts with their candidate values.
    pub fn folder_conflicts(&self) -> Result<Vec<FolderConflictRecord>, FfiError> {
        let state = self.lock()?;
        Ok(folder_conflicts_from_node(&state.node)?)
    }

    /// Resolve an item field conflict by selecting one of the candidate
    /// values (index into the `values` list returned by `item_conflicts`).
    /// Call `apply_to_vault` once no conflicts remain.
    pub fn resolve_item_conflict_field(
        &self,
        item_id: String,
        field: String,
        option_index: u32,
    ) -> Result<(), FfiError> {
        let id = parse_item_id(&item_id)?.to_bytes();
        let mut state = self.lock()?;
        resolve_item_field_on_node(&mut state.node, &id, &field, option_index)
    }

    /// Resolve an item delete/edit conflict: `keep == true` restores the
    /// item, `keep == false` finalizes the deletion.
    pub fn resolve_item_conflict_lifecycle(
        &self,
        item_id: String,
        keep: bool,
    ) -> Result<(), FfiError> {
        let id = parse_item_id(&item_id)?.to_bytes();
        let mut state = self.lock()?;
        if keep {
            state.node.restore_item(&id)?;
        } else {
            state.node.delete_item(&id)?;
        }
        Ok(())
    }

    /// Resolve a folder field conflict by selecting one candidate value.
    pub fn resolve_folder_conflict_field(
        &self,
        folder_id: String,
        field: String,
        option_index: u32,
    ) -> Result<(), FfiError> {
        let id = parse_folder_id(&folder_id)?.to_bytes();
        let mut state = self.lock()?;
        resolve_folder_field_on_node(&mut state.node, &id, &field, option_index)
    }

    /// Resolve a folder delete/edit conflict: `keep == true` restores the
    /// folder, `keep == false` finalizes the deletion.
    pub fn resolve_folder_conflict_lifecycle(
        &self,
        folder_id: String,
        keep: bool,
    ) -> Result<(), FfiError> {
        let id = parse_folder_id(&folder_id)?.to_bytes();
        let mut state = self.lock()?;
        if keep {
            state.node.restore_folder(&id)?;
        } else {
            state.node.delete_folder(&id)?;
        }
        Ok(())
    }

    /// Copy the unlocked vault's current items, folders and attachment blobs
    /// into this sync node (including tombstones for removed entries). The
    /// vault must be in the same vault and epoch as this node.
    pub fn publish_vault(&self, vault: Arc<VaultSession>) -> Result<(), FfiError> {
        let data = vault_sync_data(&vault)?;
        let mut state = self.lock()?;
        publish_data_to_node(&mut state.node, &data)?;
        Ok(())
    }

    /// Replace the unlocked vault's items, folders and attachment blobs with
    /// the resolved sync state. Fails before changing the vault when conflicts
    /// are unresolved or the epoch does not match.
    pub fn apply_to_vault(&self, vault: Arc<VaultSession>) -> Result<ApplySyncSummary, FfiError> {
        let data = {
            let state = self.lock()?;
            collect_node_data(&state.node)?
        };
        apply_data_to_vault(&data, &vault)
    }

    /// Export a signed, encrypted sync bundle for all local records.
    pub fn export_bundle(&self) -> Result<Vec<u8>, FfiError> {
        let state = self.lock()?;
        Ok(state.node.export_bundle()?)
    }

    /// Verify and merge a signed sync bundle from an active peer. Returns the
    /// number of imported records.
    pub fn import_bundle(&self, bundle_bytes: Vec<u8>) -> Result<u32, FfiError> {
        let mut state = self.lock()?;
        let imported = state.node.import_bundle_from_peer(&bundle_bytes)?;
        usize_to_u32(imported, "imported record count")
    }

    /// Create a signed pairing offer for this device.
    pub fn create_pairing_offer(
        &self,
        expires_at: Option<i64>,
        relay_hints: Vec<String>,
    ) -> Result<Vec<u8>, FfiError> {
        let expires_at = match expires_at {
            Some(value) => i64_to_u64(value, "expires_at")?,
            None => now_secs().saturating_add(600),
        };
        let state = self.lock()?;
        let offer = state.node.create_pairing_offer(expires_at, relay_hints)?;
        Ok(offer.to_bytes()?)
    }

    /// Accept a joiner's offer as the inviter: adds the joiner to the signed
    /// device list and returns the serialized pairing bundle addressed to the
    /// joiner. Save the session afterwards.
    pub fn accept_joiner(
        &self,
        inviter_offer: Vec<u8>,
        joiner_offer: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        let inviter = PairingOffer::from_bytes(&inviter_offer)?;
        let joiner = PairingOffer::from_bytes(&joiner_offer)?;
        let mut state = self.lock()?;
        let bundle = state.node.accept_joiner(&inviter, &joiner)?;
        Ok(bundle.to_bytes()?)
    }
}
