// SPDX-License-Identifier: GPL-3.0-or-later
//! UniFFI bindings for the iroh P2P transport (`safeky-p2p-iroh`): QUIC sync,
//! mDNS/relay configuration and QR/SAS pairing.
//!
//! Each transport object owns a small multi-thread Tokio runtime and exposes
//! blocking methods for Kotlin callers (invoke them on an I/O dispatcher).
//! All vault payloads remain signed and end-to-end encrypted by `safeky-p2p`;
//! the transport only moves ciphertext.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use safeky_crypto::random_array;
use safeky_crypto::SymmetricKey;
use safeky_model::Folder;
use safeky_p2p::DeviceIdentity;
use safeky_p2p_iroh::{
    DiscoveryMode, EndpointConfig, IrohSyncNode, PairingInvite, PendingJoiner,
    endpoint_addr_from_hints, endpoint_addr_hints,
};
use safeky_vault::{RecoveryCode, VaultFile, VaultId};
use rusqlite::Connection;
use tokio::runtime::Runtime;

use crate::convert::{
    decode_hex_16, hex_encode, i64_to_u64, kdf_params, now_secs, u64_to_i64,
};
use crate::error::FfiError;
use crate::records::{
    ApplySyncSummary, DeviceEntryRecord, FolderConflictRecord, InviteRecord, ItemConflictRecord,
    JoinResultRecord, JoinStartRecord, LearnedPeerRecord, PendingPairingRecord, QrCodeRecord,
    TransportDiscovery,
};
use crate::sync::{
    apply_data_to_vault, collect_node_data, folder_conflicts_from_node, item_conflicts_from_node,
    open_node_store, publish_data_to_node, resolve_folder_field_on_node,
    resolve_item_field_on_node, vault_sync_data,
};
use crate::vault::VaultSession;

const MAX_DEVICE_NAME_BYTES: usize = 128;
const JOIN_TIMEOUT: Duration = Duration::from_secs(120);
const SYNC_TIMEOUT: Duration = Duration::from_secs(30);
const PAIRING_OFFER_TTL_SECS: u64 = 600;

fn transport_err(err: impl std::fmt::Display) -> FfiError {
    FfiError::sync(err.to_string())
}

fn validate_device_name(device_name: &str) -> Result<&str, FfiError> {
    let trimmed = device_name.trim();
    if trimmed.is_empty() {
        return Err(FfiError::invalid("device name must not be empty"));
    }
    if trimmed.len() > MAX_DEVICE_NAME_BYTES || trimmed.chars().any(char::is_control) {
        return Err(FfiError::invalid(
            "device name is invalid (max. 128 bytes, no control characters)",
        ));
    }
    Ok(trimmed)
}

fn parse_transport_key(key: &[u8]) -> Result<[u8; 32], FfiError> {
    <[u8; 32]>::try_from(key)
        .map_err(|_| FfiError::invalid("transport key must be exactly 32 bytes"))
}

fn new_runtime() -> Result<Runtime, FfiError> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| FfiError::internal("could not start transport runtime"))
}

fn build_config(
    relay_urls: Vec<String>,
    discovery: TransportDiscovery,
) -> Result<EndpointConfig, FfiError> {
    let relays: Vec<String> = relay_urls
        .into_iter()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .collect();
    let base = if relays.is_empty() {
        EndpointConfig::lan()
    } else {
        EndpointConfig::with_relays(relays).map_err(transport_err)?
    };
    Ok(base.with_discovery(match discovery {
        TransportDiscovery::Mdns => DiscoveryMode::Mdns,
        TransportDiscovery::Disabled => DiscoveryMode::None,
    }))
}

fn sanitize_folder_tree(mut folders: Vec<Folder>) -> Vec<Folder> {
    let ids: BTreeSet<_> = folders.iter().map(|folder| folder.id).collect();
    for folder in &mut folders {
        if let Some(parent) = folder.parent_id
            && !ids.contains(&parent)
        {
            folder.parent_id = None;
        }
    }
    // Break any cycle introduced by concurrent re-parenting.
    for index in 0..folders.len() {
        let mut seen = BTreeSet::new();
        let mut current = Some(folders[index].id);
        while let Some(id) = current {
            if !seen.insert(id) {
                if folders[index].id == id {
                    folders[index].parent_id = None;
                }
                break;
            }
            current = folders
                .iter()
                .find(|folder| folder.id == id)
                .and_then(|folder| folder.parent_id);
        }
    }
    folders
}

/// Generate a random 32-byte transport key for a stable iroh endpoint id.
/// Store it locally with the client; it is not a vault secret.
#[uniffi::export]
pub fn generate_transport_key() -> Result<Vec<u8>, FfiError> {
    Ok(random_array::<32>()?.to_vec())
}

fn qr_for_text(text: &str) -> Option<QrCodeRecord> {
    if text.is_empty() {
        return None;
    }
    let code =
        qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L).ok()?;
    let width = code.width();
    let modules = code
        .to_colors()
        .into_iter()
        .map(|color| match color {
            qrcode::Color::Dark => 1u8,
            qrcode::Color::Light => 0u8,
        })
        .collect();
    Some(QrCodeRecord {
        size: u32::try_from(width).ok()?,
        modules,
    })
}

/// Render arbitrary short text as a square QR matrix. Returns an error when
/// the text does not fit in a QR code.
#[uniffi::export]
pub fn qr_matrix(text: String) -> Result<QrCodeRecord, FfiError> {
    if text.is_empty() {
        return Err(FfiError::invalid("QR text must not be empty"));
    }
    qr_for_text(&text).ok_or_else(|| FfiError::invalid("text does not fit in a QR code"))
}

/// Open or create the encrypted SQLite sync store and bind a long-lived iroh
/// endpoint for it. The transport key keeps the endpoint id stable across
/// restarts; empty `relay_urls` means direct/LAN-only operation (no public
/// relay, no n0 preset).
#[uniffi::export]
pub fn open_iroh_session(
    vault: Arc<VaultSession>,
    db_path: String,
    device_name: String,
    transport_key: Vec<u8>,
    relay_urls: Vec<String>,
    discovery: TransportDiscovery,
) -> Result<Arc<IrohSession>, FfiError> {
    let key = parse_transport_key(&transport_key)?;
    let device_name = validate_device_name(&device_name)?;
    let (conn, node) = open_node_store(&vault, &db_path, device_name)?;
    let config = build_config(relay_urls, discovery)?;
    let runtime = new_runtime()?;
    let node = runtime
        .block_on(IrohSyncNode::bind_with_key(node, config, key))
        .map_err(transport_err)?;
    Ok(Arc::new(IrohSession {
        runtime: Arc::new(runtime),
        conn: Mutex::new(conn),
        node: Mutex::new(Some(node)),
    }))
}

fn verify_vault_passphrase(vault: &Arc<VaultSession>, passphrase: &str) -> Result<(), FfiError> {
    let sealed = vault.lock()?.seal()?.to_bytes()?;
    let file = VaultFile::from_bytes(&sealed)?;
    file.unlock(passphrase.as_bytes())
        .map_err(|_| FfiError::vault("passphrase is incorrect"))?;
    Ok(())
}

/// iroh-backed sync node bound to a persistent endpoint.
#[derive(uniffi::Object)]
pub struct IrohSession {
    runtime: Arc<Runtime>,
    conn: Mutex<Connection>,
    node: Mutex<Option<IrohSyncNode>>,
}

impl IrohSession {
    fn lock_node(&self) -> Result<MutexGuard<'_, Option<IrohSyncNode>>, FfiError> {
        self.node
            .lock()
            .map_err(|_| FfiError::internal("transport state is unavailable"))
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, FfiError> {
        self.conn
            .lock()
            .map_err(|_| FfiError::internal("transport store is unavailable"))
    }

    fn save_with_node(&self, node: &IrohSyncNode) -> Result<(), FfiError> {
        let mut conn = self.lock_conn()?;
        self.runtime
            .block_on(node.with_node(|inner| inner.save_sqlite(&mut conn)))
            .map_err(transport_err)
    }
}

impl Drop for IrohSession {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.node.lock()
            && let Some(node) = guard.take()
        {
            let _ = self.runtime.block_on(node.shutdown());
        }
    }
}

#[uniffi::export]
impl IrohSession {
    pub fn endpoint_id(&self) -> Result<String, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        Ok(node.endpoint_id().to_string())
    }

    pub fn device_id(&self) -> Result<String, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| Ok(inner.device_id())))
            .map(|id| hex_encode(&id))
            .map_err(transport_err)
    }

    pub fn vault_id(&self) -> Result<String, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| Ok(inner.vault_id())))
            .map(|id| hex_encode(&id))
            .map_err(transport_err)
    }

    pub fn epoch(&self) -> Result<i64, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let epoch = self.runtime.block_on(node.epoch());
        u64_to_i64(epoch, "epoch")
    }

    pub fn device_list_revision(&self) -> Result<i64, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let list = self.runtime.block_on(node.device_list());
        u64_to_i64(list.revision(), "revision")
    }

    pub fn device_list(&self) -> Result<Vec<DeviceEntryRecord>, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let list = self.runtime.block_on(node.device_list());
        let local = self
            .runtime
            .block_on(node.with_node(|inner| Ok(inner.device_id())))
            .map_err(transport_err)?;
        list.entries()
            .map(|entry| {
                Ok(DeviceEntryRecord {
                    device_id: hex_encode(&entry.identity.device_id()),
                    name: entry.name.clone(),
                    active: entry.status == safeky_p2p::DeviceStatus::Active,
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
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.save_with_node(node)
    }

    /// Build a signed pairing invitation bound to this endpoint's address.
    /// Show `invite_text` (or its QR code) to the new device.
    pub fn create_invite(&self, expires_at: Option<i64>) -> Result<InviteRecord, FfiError> {
        let expires_at = match expires_at {
            Some(value) => i64_to_u64(value, "expires_at")?,
            None => now_secs().saturating_add(PAIRING_OFFER_TTL_SECS),
        };
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let invite = self
            .runtime
            .block_on(node.create_pairing_invite(expires_at))
            .map_err(transport_err)?;
        let invite_text = invite.encode().map_err(transport_err)?;
        let qr = qr_for_text(&invite_text);
        Ok(InviteRecord {
            invite_text,
            endpoint_id: node.endpoint_id().to_string(),
            expires_at: u64_to_i64(expires_at, "expires_at")?,
            qr,
        })
    }

    /// Return the joiner's offer and SAS once the new device contacted us.
    pub fn pending_pairing(&self) -> Result<Option<PendingPairingRecord>, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let pending = self
            .runtime
            .block_on(node.pending_pairing())
            .map_err(transport_err)?;
        Ok(pending.map(|info| PendingPairingRecord {
            inviter_device: hex_encode(&info.inviter_device),
            joiner_device: hex_encode(&info.joiner_device),
            joiner_name: info.joiner_name,
            sas: info.sas,
        }))
    }

    /// Confirm the displayed SAS on the inviter device. A wrong code leaves
    /// the pairing unconfirmed and returns an error.
    pub fn confirm_pairing(&self, sas: String) -> Result<(), FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.confirm_pairing(sas.trim()))
            .map_err(transport_err)
    }

    pub fn cancel_pairing(&self) -> Result<(), FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime.block_on(node.cancel_pairing());
        Ok(())
    }

    /// Poll until the given device is learned from an accepted sync, or the
    /// timeout elapses. Used after pairing to store the new peer's endpoint.
    pub fn wait_for_peer(
        &self,
        device_id: String,
        timeout_ms: i64,
    ) -> Result<Option<LearnedPeerRecord>, FfiError> {
        let id = decode_hex_16(&device_id, "device id")?;
        let timeout_ms = u64::try_from(timeout_ms)
            .map_err(|_| FfiError::invalid("timeout_ms must not be negative"))?
            .min(600_000);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            {
                let guard = self.lock_node()?;
                let node = guard
                    .as_ref()
                    .ok_or_else(|| FfiError::sync("transport session is closed"))?;
                let learned = self.runtime.block_on(node.learned_peer(&id)).map(
                    |(endpoint_id, addresses)| LearnedPeerRecord {
                        device_id: hex_encode(&id),
                        endpoint_id: endpoint_id.to_string(),
                        addresses,
                    },
                );
                if learned.is_some() {
                    return Ok(learned);
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Endpoint id and address hints most recently learned for a peer device.
    pub fn learned_peer(&self, device_id: String) -> Result<Option<LearnedPeerRecord>, FfiError> {
        let id = decode_hex_16(&device_id, "device id")?;
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let learned =
            self.runtime
                .block_on(node.learned_peer(&id))
                .map(|(endpoint_id, addresses)| LearnedPeerRecord {
                    device_id: hex_encode(&id),
                    endpoint_id: endpoint_id.to_string(),
                    addresses,
                });
        Ok(learned)
    }

    /// Copy the unlocked vault into this sync node (including tombstones).
    pub fn publish_vault(&self, vault: Arc<VaultSession>) -> Result<(), FfiError> {
        let data = vault_sync_data(&vault)?;
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| publish_data_to_node(inner, &data)))
            .map_err(transport_err)
    }

    /// Replace the unlocked vault's items, folders and attachments with the
    /// resolved sync state. Fails on unresolved conflicts or epoch mismatch.
    pub fn apply_to_vault(&self, vault: Arc<VaultSession>) -> Result<ApplySyncSummary, FfiError> {
        let data = {
            let guard = self.lock_node()?;
            let node = guard
                .as_ref()
                .ok_or_else(|| FfiError::sync("transport session is closed"))?;
            self.runtime
                .block_on(node.with_node(|inner| collect_node_data(inner)))
                .map_err(transport_err)?
        };
        apply_data_to_vault(&data, &vault)
    }

    pub fn item_conflicts(&self) -> Result<Vec<ItemConflictRecord>, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| item_conflicts_from_node(inner)))
            .map_err(transport_err)
    }

    pub fn folder_conflicts(&self) -> Result<Vec<FolderConflictRecord>, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| folder_conflicts_from_node(inner)))
            .map_err(transport_err)
    }

    /// Resolve an item field conflict by selecting one candidate value. Call
    /// `save` afterwards and `apply_to_vault` once no conflicts remain.
    pub fn resolve_item_conflict_field(
        &self,
        item_id: String,
        field: String,
        option_index: u32,
    ) -> Result<(), FfiError> {
        let id = decode_hex_16(&item_id, "item id")?;
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| {
                resolve_item_field_on_node(inner, &id, &field, option_index)
                    .map_err(|err| safeky_p2p::P2pError::Format(err.to_string()))
            }))
            .map_err(transport_err)
    }

    /// Resolve an item delete/edit conflict (`keep == true` restores).
    pub fn resolve_item_conflict_lifecycle(
        &self,
        item_id: String,
        keep: bool,
    ) -> Result<(), FfiError> {
        let id = decode_hex_16(&item_id, "item id")?;
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| {
                if keep {
                    inner.restore_item(&id)
                } else {
                    inner.delete_item(&id)
                }
            }))
            .map_err(transport_err)
    }

    /// Resolve a folder field conflict by selecting one candidate value.
    pub fn resolve_folder_conflict_field(
        &self,
        folder_id: String,
        field: String,
        option_index: u32,
    ) -> Result<(), FfiError> {
        let id = decode_hex_16(&folder_id, "folder id")?;
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| {
                resolve_folder_field_on_node(inner, &id, &field, option_index)
                    .map_err(|err| safeky_p2p::P2pError::Format(err.to_string()))
            }))
            .map_err(transport_err)
    }

    /// Resolve a folder delete/edit conflict (`keep == true` restores).
    pub fn resolve_folder_conflict_lifecycle(
        &self,
        folder_id: String,
        keep: bool,
    ) -> Result<(), FfiError> {
        let id = decode_hex_16(&folder_id, "folder id")?;
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| {
                if keep {
                    inner.restore_folder(&id)
                } else {
                    inner.delete_folder(&id)
                }
            }))
            .map_err(transport_err)
    }

    pub fn export_bundle(&self) -> Result<Vec<u8>, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime
            .block_on(node.with_node(|inner| inner.export_bundle()))
            .map_err(transport_err)
    }

    pub fn import_bundle(&self, bundle_bytes: Vec<u8>) -> Result<u32, FfiError> {
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let imported = self
            .runtime
            .block_on(node.with_node(|inner| inner.import_bundle_from_peer(&bundle_bytes)))
            .map_err(transport_err)?;
        crate::convert::usize_to_u32(imported, "imported record count")
    }

    /// Push our device list and encrypted sync bundle to a peer addressed by
    /// endpoint id plus address hints (`ip:...` / `relay:...`).
    pub fn sync_with(
        &self,
        endpoint_id: String,
        address_hints: Vec<String>,
    ) -> Result<(), FfiError> {
        let addr = endpoint_addr_from_hints(&endpoint_id, &address_hints).map_err(transport_err)?;
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        self.runtime.block_on(async {
            match tokio::time::timeout(SYNC_TIMEOUT, node.sync_with(addr)).await {
                Ok(result) => result.map_err(transport_err),
                Err(_) => Err(FfiError::sync("sync timed out")),
            }
        })
    }

    /// Publish the vault, sync with the given peer, apply the merged result to
    /// the vault and persist the sync store. Conflicts are returned as an
    /// error while the synced state remains saved in the node. If the peer
    /// delivered a newer epoch, the node is not persisted yet; the caller must
    /// run `complete_epoch_rotation` with passphrase and recovery code.
    pub fn sync_with_peer(
        &self,
        vault: Arc<VaultSession>,
        endpoint_id: String,
        address_hints: Vec<String>,
    ) -> Result<ApplySyncSummary, FfiError> {
        let data = vault_sync_data(&vault)?;
        let vault_epoch = vault.sync_keys_snapshot()?.epoch();
        let addr = endpoint_addr_from_hints(&endpoint_id, &address_hints).map_err(transport_err)?;
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let outcome = self.runtime.block_on(async {
            node.with_node(|inner| publish_data_to_node(inner, &data))
                .await
                .map_err(transport_err)?;
            match tokio::time::timeout(SYNC_TIMEOUT, node.sync_with(addr)).await {
                Ok(result) => result.map_err(transport_err)?,
                Err(_) => return Err(FfiError::sync("sync timed out")),
            }
            if node.epoch().await > vault_epoch {
                return Ok(Err(FfiError::sync(
                    "EPOCH_UPDATE_REQUIRED: der Peer hat eine neue Epoche geliefert; \
                     Passphrase und Recovery-Code zur lokalen Schlüsselrotation eingeben",
                )));
            }
            let collected = node
                .with_node(|inner| collect_node_data(inner))
                .await
                .map_err(transport_err);
            Ok(collected)
        })?;
        match outcome {
            Ok(snapshot) => {
                self.save_with_node(node)?;
                drop(guard);
                apply_data_to_vault(&snapshot, &vault)
            }
            Err(error) => {
                // Keep synced state (including conflicts) in the encrypted
                // store so the user can resolve it after a restart.
                self.save_with_node(node)?;
                Err(error)
            }
        }
    }

    /// Revoke another active device and rotate RootKey, VaultKey and epoch.
    /// Requires the current passphrase and the recovery code; both wraps are
    /// replaced with fresh salts. Persist the vault backup afterwards.
    pub fn revoke_device(
        &self,
        vault: Arc<VaultSession>,
        target_device_id: String,
        passphrase: String,
        recovery_code: String,
        kdf: Option<crate::records::KdfConfig>,
    ) -> Result<(), FfiError> {
        let target = decode_hex_16(&target_device_id, "device id")?;
        let recovery = RecoveryCode::parse(&recovery_code)?;
        let params = kdf_params(kdf)?;
        verify_vault_passphrase(&vault, &passphrase)?;
        let new_root = SymmetricKey::generate()?;
        let new_vault = SymmetricKey::generate()?;
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let new_epoch = self.runtime.block_on(node.epoch()) + 1;
        self.runtime
            .block_on(node.revoke_device(target, new_root.clone(), new_vault.clone()))
            .map_err(transport_err)?;
        {
            let mut unlocked = vault.lock()?;
            unlocked.rotate_keys(
                new_epoch,
                new_root,
                new_vault,
                passphrase.as_bytes(),
                &recovery,
                params,
            )?;
        }
        self.save_with_node(node)?;
        Ok(())
    }

    /// Adopt a newer epoch delivered by a sync peer into the local vault.
    /// Rotates the local keys using the supplied passphrase and recovery code,
    /// replaces the vault state with the new-epoch snapshot and persists the
    /// sync store. Persist the vault backup afterwards.
    pub fn complete_epoch_rotation(
        &self,
        vault: Arc<VaultSession>,
        passphrase: String,
        recovery_code: String,
        kdf: Option<crate::records::KdfConfig>,
    ) -> Result<ApplySyncSummary, FfiError> {
        let recovery = RecoveryCode::parse(&recovery_code)?;
        let params = kdf_params(kdf)?;
        verify_vault_passphrase(&vault, &passphrase)?;
        let vault_epoch = vault.sync_keys_snapshot()?.epoch();
        let guard = self.lock_node()?;
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("transport session is closed"))?;
        let (node_epoch, root_key, vault_key, snapshot) = self
            .runtime
            .block_on(node.with_node(|inner| {
                let epoch = inner.epoch();
                if epoch <= vault_epoch {
                    return Err(safeky_p2p::P2pError::Format(
                        "no newer epoch to adopt".into(),
                    ));
                }
                let (root_key, vault_key) = inner.epoch_keys();
                let snapshot = collect_node_data(inner);
                Ok((epoch, root_key, vault_key, snapshot))
            }))
            .map_err(transport_err)?;
        {
            let mut unlocked = vault.lock()?;
            unlocked.rotate_keys(
                node_epoch,
                root_key,
                vault_key,
                passphrase.as_bytes(),
                &recovery,
                params,
            )?;
        }
        self.save_with_node(node)?;
        drop(guard);
        let snapshot = snapshot?;
        apply_data_to_vault(&snapshot, &vault)
    }

    /// Stop the endpoint and release its runtime resources.
    pub fn shutdown(&self) -> Result<(), FfiError> {
        let node = self
            .node
            .lock()
            .map_err(|_| FfiError::internal("transport state is unavailable"))?
            .take();
        if let Some(node) = node {
            self.runtime
                .block_on(node.shutdown())
                .map_err(transport_err)?;
        }
        Ok(())
    }
}

/// Start pairing as the new device from an invitation text. The returned
/// object shows the SAS and finishes the pairing on confirmation.
#[uniffi::export]
pub fn start_pairing_join(
    invite_text: String,
    device_name: String,
    transport_key: Vec<u8>,
    relay_urls: Vec<String>,
    discovery: TransportDiscovery,
) -> Result<Arc<PairingJoin>, FfiError> {
    let key = parse_transport_key(&transport_key)?;
    let device_name = validate_device_name(&device_name)?;
    let invite = PairingInvite::decode(invite_text.trim()).map_err(transport_err)?;
    let config = if relay_urls.iter().all(|value| value.trim().is_empty())
        && !invite.offer().relay_hints.is_empty()
    {
        EndpointConfig::with_relays(invite.offer().relay_hints.clone())
            .map_err(transport_err)?
            .with_discovery(match discovery {
                TransportDiscovery::Mdns => DiscoveryMode::Mdns,
                TransportDiscovery::Disabled => DiscoveryMode::None,
            })
    } else {
        build_config(relay_urls, discovery)?
    };
    let runtime = new_runtime()?;
    let identity = DeviceIdentity::generate()?;
    let pending = runtime
        .block_on(PendingJoiner::start_with_key(
            &invite,
            identity,
            device_name,
            &config,
            key,
        ))
        .map_err(transport_err)?;
    let inviter_device_id = hex_encode(&invite.offer().identity.device_id());
    let inviter_name = invite.offer().device_name.clone();
    let inviter_endpoint_id = invite.addr().id.to_string();
    let inviter_addresses = endpoint_addr_hints(invite.addr());
    Ok(Arc::new(PairingJoin {
        runtime: Arc::new(runtime),
        pending: Mutex::new(Some(pending)),
        inviter_device_id,
        inviter_name,
        inviter_endpoint_id,
        inviter_addresses,
    }))
}

/// Joiner-side pairing flow. Dropping or cancelling aborts the pending
/// pairing; the one-time bundle is only fetched after SAS confirmation.
#[derive(uniffi::Object)]
pub struct PairingJoin {
    runtime: Arc<Runtime>,
    pending: Mutex<Option<PendingJoiner>>,
    inviter_device_id: String,
    inviter_name: String,
    inviter_endpoint_id: String,
    inviter_addresses: Vec<String>,
}

impl PairingJoin {
    fn lock_pending(&self) -> Result<MutexGuard<'_, Option<PendingJoiner>>, FfiError> {
        self.pending
            .lock()
            .map_err(|_| FfiError::internal("pairing state is unavailable"))
    }
}

#[uniffi::export]
impl PairingJoin {
    /// Inviter metadata captured from the signed invitation.
    pub fn start_info(&self) -> Result<JoinStartRecord, FfiError> {
        let guard = self.lock_pending()?;
        let pending = guard
            .as_ref()
            .ok_or_else(|| FfiError::sync("pairing join is no longer active"))?;
        Ok(JoinStartRecord {
            sas: pending.sas().to_owned(),
            inviter_name: self.inviter_name.clone(),
            inviter_device_id: self.inviter_device_id.clone(),
            inviter_endpoint_id: self.inviter_endpoint_id.clone(),
            inviter_addresses: self.inviter_addresses.clone(),
        })
    }

    /// Cancel and drop the pending pairing attempt.
    pub fn cancel(&self) -> Result<(), FfiError> {
        let mut guard = self.lock_pending()?;
        guard.take();
        Ok(())
    }

    /// Confirm the SAS, fetch the signed pairing bundle, pull the initial
    /// snapshot, create the local vault container and bind the persistent
    /// iroh session. The recovery code is returned once and must be shown to
    /// the user.
    pub fn confirm(
        &self,
        sas: String,
        vault_name: String,
        passphrase: String,
        db_path: String,
        kdf: Option<crate::records::KdfConfig>,
    ) -> Result<JoinResultRecord, FfiError> {
        let pending = {
            let mut guard = self.lock_pending()?;
            let pending = guard
                .take()
                .ok_or_else(|| FfiError::sync("pairing join is no longer active"))?;
            if sas.trim() != pending.sas() {
                *guard = Some(pending);
                return Err(FfiError::sync(
                    "SAS mismatch: confirm the 8 digits shown on both devices",
                ));
            }
            pending
        };
        let joined = self
            .runtime
            .block_on(pending.finish_waiting(JOIN_TIMEOUT))
            .map_err(transport_err)?;
        let data = self
            .runtime
            .block_on(joined.node.with_node(|inner| collect_node_data(inner)))
            .map_err(transport_err)?;
        let params = kdf_params(kdf)?;
        let (file, recovery) = VaultFile::from_paired_with_attachments(
            passphrase.as_bytes(),
            vault_name.trim(),
            VaultId::from_bytes(joined.material.vault_id),
            joined.material.epoch,
            joined.material.root_key.clone(),
            joined.material.vault_key.clone(),
            data.items,
            data.attachments,
            params,
        )?;
        let mut unlocked = file.unlock(passphrase.as_bytes())?;
        unlocked.replace_folders(sanitize_folder_tree(data.folders))?;
        let vault_bytes = unlocked.seal()?.to_bytes()?;
        let vault = VaultSession::from_unlocked(unlocked);
        let mut conn =
            Connection::open(&db_path).map_err(|_| FfiError::io("could not open sync store"))?;
        self.runtime
            .block_on(joined.node.with_node(|inner| inner.save_sqlite(&mut conn)))
            .map_err(transport_err)?;
        let sync = Arc::new(IrohSession {
            runtime: self.runtime.clone(),
            conn: Mutex::new(conn),
            node: Mutex::new(Some(joined.node)),
        });
        Ok(JoinResultRecord {
            vault_bytes,
            recovery_code: recovery.encode(),
            vault,
            sync,
            inviter_name: self.inviter_name.clone(),
            inviter_device_id: self.inviter_device_id.clone(),
            inviter_endpoint_id: self.inviter_endpoint_id.clone(),
            inviter_addresses: self.inviter_addresses.clone(),
        })
    }
}

impl Drop for PairingJoin {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.pending.lock() {
            guard.take();
        }
    }
}
