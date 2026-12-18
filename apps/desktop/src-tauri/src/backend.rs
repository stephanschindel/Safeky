// SPDX-License-Identifier: GPL-3.0-or-later
//! Core backend state and operations for the Safeky desktop app.
//!
//! While unlocked, the app keeps one long-lived [`IrohSyncNode`] endpoint
//! alive so that the tray agent can synchronize in the background and peers
//! can reach this device at a stable endpoint id and listening address.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use safeky_crypto::aead::SymmetricKey;
use safeky_crypto::kdf::Argon2Params;
use safeky_crypto::random_array;
use safeky_model::cbor::Value;
use safeky_model::{Item, ItemId, ItemKind, LoginData};
use safeky_p2p::{DeviceIdentity, DeviceStatus, P2pError, SyncNode};
use safeky_p2p_iroh::{
    DiscoveryMode, EndpointConfig, IrohSyncNode, PairingInvite, PendingJoiner,
    endpoint_addr_from_hints, endpoint_addr_hints, endpoint_id_for_key,
};
use safeky_vault::{RecoveryCode, UnlockedVault, VaultFile, VaultId};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn hex_decode_16(text: &str) -> Result<[u8; 16], String> {
    let bytes = hex_decode(text)?;
    bytes
        .try_into()
        .map_err(|_| "ID muss aus 32 Hex-Zeichen bestehen".to_owned())
}

pub fn hex_decode_32(text: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(text)?;
    bytes
        .try_into()
        .map_err(|_| "Schlüssel muss aus 64 Hex-Zeichen bestehen".to_owned())
}

fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.trim().as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("Ungültige Hex-Länge".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).map_err(|_| "Ungültige Hex-Zeichen")?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| "Ungültige Hex-Zeichen")?);
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct AppPaths {
    pub vault_path: PathBuf,
    pub db_path: PathBuf,
    pub settings_path: PathBuf,
}

impl AppPaths {
    pub fn new(data_dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&data_dir)
            .map_err(|err| format!("App-Datenverzeichnis {}: {err}", data_dir.display()))?;
        Ok(Self {
            vault_path: data_dir.join("vault.safeky"),
            db_path: data_dir.join("sync.db"),
            settings_path: data_dir.join("settings.json"),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerHint {
    pub id: String,
    pub label: String,
    pub endpoint_id: String,
    #[serde(default)]
    pub addresses: Vec<String>,
}

fn default_sync_interval() -> u64 {
    60
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    pub device_name: String,
    #[serde(default)]
    pub transport_key: String,
    #[serde(default = "default_sync_interval")]
    pub sync_interval_secs: u64,
    #[serde(default)]
    pub relays: Vec<String>,
    #[serde(default)]
    pub peers: Vec<PeerHint>,
}

fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "Desktop".to_owned())
}

fn fresh_settings() -> Result<Settings, String> {
    let key = random_array::<32>().map_err(|err| format!("RNG: {err}"))?;
    Ok(Settings {
        device_name: default_device_name(),
        transport_key: hex_encode(&key),
        sync_interval_secs: default_sync_interval(),
        relays: Vec::new(),
        peers: Vec::new(),
    })
}

pub fn load_settings(paths: &AppPaths) -> Result<Settings, String> {
    if !paths.settings_path.exists() {
        let settings = fresh_settings()?;
        save_settings(paths, &settings)?;
        return Ok(settings);
    }
    let bytes = fs::read(&paths.settings_path)
        .map_err(|err| format!("{}: {err}", paths.settings_path.display()))?;
    let mut settings: Settings = serde_json::from_slice(&bytes)
        .map_err(|err| format!("Einstellungen sind ungültig: {err}"))?;
    if settings.transport_key.is_empty() || hex_decode_32(&settings.transport_key).is_err() {
        let key = random_array::<32>().map_err(|err| format!("RNG: {err}"))?;
        settings.transport_key = hex_encode(&key);
        save_settings(paths, &settings)?;
    }
    if settings.device_name.trim().is_empty() {
        settings.device_name = default_device_name();
    }
    Ok(settings)
}

pub fn save_settings(paths: &AppPaths, settings: &Settings) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(settings)
        .map_err(|err| format!("Einstellungen serialisieren: {err}"))?;
    atomic_write(&paths.settings_path, &bytes)
}

fn atomic_write(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    fs::write(&tmp, bytes).map_err(|err| format!("{}: {err}", tmp.display()))?;
    if path.exists() {
        #[cfg(windows)]
        fs::remove_file(path).map_err(|err| format!("{}: {err}", path.display()))?;
    }
    fs::rename(&tmp, path).map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(())
}

pub fn save_vault_file(path: &PathBuf, file: &VaultFile) -> Result<(), String> {
    let bytes = file.to_bytes().map_err(|err| err.to_string())?;
    atomic_write(path, &bytes)
}

fn load_vault_file(path: &PathBuf) -> Result<VaultFile, String> {
    let bytes = fs::read(path).map_err(|err| format!("{}: {err}", path.display()))?;
    VaultFile::from_bytes(&bytes).map_err(|err| format!("Vault-Datei ist ungültig: {err}"))
}

fn open_db(path: &PathBuf) -> Result<Connection, String> {
    Connection::open(path).map_err(|err| format!("{}: {err}", path.display()))
}

pub fn endpoint_config_from_settings(settings: &Settings) -> Result<EndpointConfig, String> {
    if settings.relays.is_empty() {
        Ok(EndpointConfig::lan())
    } else {
        let config = EndpointConfig::with_relays(settings.relays.clone())
            .map_err(|err| format!("Relay-Konfiguration ungültig: {err}"))?;
        Ok(config.with_discovery(DiscoveryMode::Mdns))
    }
}

fn transport_key(settings: &Settings) -> Result<[u8; 32], String> {
    hex_decode_32(&settings.transport_key)
}

/// Resolve a stored sync node for the unlocked vault, creating a fresh sync
/// store on first use.
fn ensure_node(
    paths: &AppPaths,
    unlocked: &UnlockedVault,
    settings: &Settings,
) -> Result<SyncNode, String> {
    let keys = unlocked.sync_keys();
    if paths.db_path.exists() {
        let mut conn = open_db(&paths.db_path)?;
        let node = SyncNode::load_sqlite(&mut conn, keys.root_key(), keys.vault_key())
            .map_err(|err| format!("Sync-Store konnte nicht geladen werden: {err}"))?;
        if node.vault_id() != keys.vault_id().to_bytes() {
            return Err("Sync-Store gehört zu einem anderen Vault".into());
        }
        if node.epoch() != keys.epoch() {
            return Err(format!(
                "Epoche von Vault ({}) und Sync-Store ({}) unterscheidet sich",
                keys.epoch(),
                node.epoch()
            ));
        }
        return Ok(node);
    }
    let identity = DeviceIdentity::generate().map_err(|err| err.to_string())?;
    let mut node = SyncNode::new_named(
        identity,
        &settings.device_name,
        keys.root_key().clone(),
        keys.vault_key().clone(),
        keys.vault_id().to_bytes(),
        keys.epoch(),
    )
    .map_err(|err| err.to_string())?;
    for item in unlocked.items() {
        node.set_item(item).map_err(|err| err.to_string())?;
    }
    let mut conn = open_db(&paths.db_path)?;
    node.save_sqlite(&mut conn).map_err(|err| err.to_string())?;
    Ok(node)
}

/// Persisted long-lived session: unlocked vault plus a bound iroh endpoint
/// holding the live sync node.
pub struct Session {
    pub unlocked: UnlockedVault,
    pub iroh: IrohSyncNode,
    pub passphrase: Zeroizing<String>,
    pub recovery: Option<RecoveryCode>,
}

pub struct InviteFlow {
    pub invite_text: String,
    pub endpoint_id: String,
    pub qr_svg: String,
    pub expires_at: u64,
    pub confirmed: bool,
    pub joiner_device: Option<[u8; 16]>,
    pub joiner_name: Option<String>,
}

pub struct JoinFlow {
    pub pending: Option<PendingJoiner>,
    pub inviter_endpoint_id: String,
    pub inviter_addresses: Vec<String>,
    pub inviter_device_id: String,
    pub inviter_label: String,
    pub vault_name: String,
    pub device_name: String,
    pub passphrase: Zeroizing<String>,
}

pub struct StateData {
    pub session: Option<Session>,
    pub invite: Option<InviteFlow>,
    pub join: Option<JoinFlow>,
}

pub struct AppState {
    pub paths: AppPaths,
    pub inner: Mutex<StateData>,
    pub sync_busy: AtomicBool,
    pub quitting: AtomicBool,
    pub last_sync: std::sync::Mutex<Option<SyncStatusInfo>>,
}

impl AppState {
    pub fn new(paths: AppPaths) -> Result<Self, String> {
        let _ = load_settings(&paths)?;
        Ok(Self {
            paths,
            inner: Mutex::new(StateData {
                session: None,
                invite: None,
                join: None,
            }),
            sync_busy: AtomicBool::new(false),
            quitting: AtomicBool::new(false),
            last_sync: std::sync::Mutex::new(None),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SyncStatusInfo {
    pub ok: bool,
    pub message: String,
    pub at: u64,
    pub peers_ok: usize,
    pub peers_failed: usize,
    pub conflicts: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub status: String,
    pub is_local: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct AppStatus {
    pub version: String,
    pub vault_exists: bool,
    pub unlocked: bool,
    pub syncing: bool,
    pub invite_active: bool,
    pub join_active: bool,
    pub vault_name: Option<String>,
    pub vault_id: Option<String>,
    pub vault_path: String,
    pub db_path: String,
    pub epoch: Option<u64>,
    pub device_id: Option<String>,
    pub device_name: String,
    pub transport_endpoint_id: String,
    pub items_count: usize,
    pub conflicts_count: usize,
    pub devices: Vec<DeviceInfo>,
    pub peers: Vec<PeerHint>,
    pub relays: Vec<String>,
    pub sync_interval_secs: u64,
    pub last_sync: Option<SyncStatusInfo>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CreateVaultResult {
    pub recovery_code: String,
    pub status: AppStatus,
}

#[derive(Clone, Debug, Serialize)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub username: String,
    pub url: String,
    pub favorite: bool,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ItemDetail {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub favorite: bool,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConflictField {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConflictSummary {
    pub item_id: String,
    pub title: String,
    pub lifecycle_conflict: bool,
    pub fields: Vec<ConflictField>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InviteView {
    pub invite_text: String,
    pub endpoint_id: String,
    pub qr_svg: String,
    pub expires_at: u64,
    pub confirmed: bool,
    pub pending: Option<PendingPairingView>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PendingPairingView {
    pub sas: String,
    pub joiner_name: String,
    pub joiner_device: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct JoinView {
    pub sas: String,
    pub inviter_name: String,
    pub inviter_device: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PairingStateView {
    pub invite: Option<InviteView>,
    pub join: Option<JoinView>,
}

#[derive(Clone, Debug, Serialize)]
pub struct JoinStartView {
    pub sas: String,
    pub inviter_name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct JoinFinishResult {
    pub recovery_code: String,
    pub status: AppStatus,
}

fn item_kind_label(item: &Item) -> &'static str {
    match item.kind {
        ItemKind::Login(_) => "login",
        ItemKind::SecureNote => "note",
        ItemKind::Card(_) => "card",
        ItemKind::Identity(_) => "identity",
    }
}

fn item_summary(item: &Item) -> ItemSummary {
    let (username, url) = match &item.kind {
        ItemKind::Login(login) => (
            login.username.clone(),
            login.urls.first().cloned().unwrap_or_default(),
        ),
        _ => (String::new(), String::new()),
    };
    ItemSummary {
        id: hex_encode(item.id.as_bytes()),
        title: item.title.clone(),
        kind: item_kind_label(item).to_owned(),
        username,
        url,
        favorite: item.favorite,
        updated_at: item.updated_at,
    }
}

fn item_detail(item: &Item) -> ItemDetail {
    let (username, password, url) = match &item.kind {
        ItemKind::Login(login) => (
            login.username.clone(),
            login.password.clone(),
            login.urls.first().cloned().unwrap_or_default(),
        ),
        _ => (String::new(), String::new(), String::new()),
    };
    ItemDetail {
        id: hex_encode(item.id.as_bytes()),
        title: item.title.clone(),
        kind: item_kind_label(item).to_owned(),
        username,
        password,
        url,
        notes: item.notes.clone(),
        favorite: item.favorite,
        created_at: item.created_at,
        updated_at: item.updated_at,
    }
}

fn value_to_display(value: &Value) -> String {
    match value {
        Value::Null => "(nicht gesetzt)".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Int(value) => value.to_string(),
        Value::Text(value) => value.clone(),
        Value::Bytes(bytes) => format!("[{} Bytes] {}", bytes.len(), hex_encode(bytes)),
        Value::Array(_) | Value::Map(_) => format!("{value:?}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_item(
    id: ItemId,
    title: String,
    username: String,
    password: String,
    url: String,
    notes: String,
    kind: ItemKind,
    now: u64,
) -> Item {
    Item {
        id,
        title,
        folder_id: None,
        favorite: false,
        notes,
        tags: Vec::new(),
        created_at: now,
        updated_at: now,
        kind: match kind {
            ItemKind::Login(_) => ItemKind::Login(LoginData {
                username,
                password,
                urls: if url.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![url]
                },
                totp: None,
                passkeys: Vec::new(),
                password_history: Vec::new(),
            }),
            other => other,
        },
        custom_fields: Vec::new(),
        attachments: Vec::new(),
    }
}

fn validate_title(title: &str) -> Result<String, String> {
    let title = title.trim();
    if title.is_empty() {
        return Err("Titel darf nicht leer sein".into());
    }
    if title.len() > 1024 {
        return Err("Titel ist zu lang (max. 1024 Bytes)".into());
    }
    Ok(title.to_owned())
}

fn validate_passphrase(passphrase: &str) -> Result<(), String> {
    if passphrase.chars().count() < 8 {
        return Err("Passphrase muss mindestens 8 Zeichen lang sein".into());
    }
    Ok(())
}

fn p2p_err(err: impl std::fmt::Display) -> String {
    err.to_string()
}

async fn persist_session(paths: &AppPaths, session: &Session) -> Result<(), String> {
    if session.iroh.epoch().await != session.unlocked.epoch() {
        return Err("NEUE_EPOCHE: Der Vault muss zuerst mit dem Recovery-Code auf die neue Epoche umgestellt werden.".into());
    }
    let sealed = session
        .unlocked
        .seal()
        .map_err(|err| format!("Vault versiegeln: {err}"))?;
    save_vault_file(&paths.vault_path, &sealed)?;
    let mut conn = open_db(&paths.db_path)?;
    session
        .iroh
        .with_node(|node| node.save_sqlite(&mut conn))
        .await
        .map_err(|err| format!("Sync-Store speichern: {err}"))
}

fn conflicts_from_node(node: &SyncNode) -> Vec<ConflictSummary> {
    let mut out = Vec::new();
    for id in node.item_ids().copied().collect::<Vec<_>>() {
        let Ok(conflicts) = node.item_conflicts(&id) else {
            continue;
        };
        if conflicts.is_empty() {
            continue;
        }
        let Some(doc) = node.item(&id) else {
            continue;
        };
        let title = node
            .item_model(&id)
            .ok()
            .flatten()
            .map(|item| item.title)
            .unwrap_or_else(|| hex_encode(&id));
        let lifecycle_conflict = conflicts.iter().any(|name| name == "lifecycle");
        let mut fields = Vec::new();
        for name in doc.field_names() {
            if name == "lifecycle" || name == "updated_at" {
                continue;
            }
            if doc.has_field_conflict(name) {
                let values = doc
                    .field_values(name)
                    .into_iter()
                    .map(value_to_display)
                    .collect::<Vec<_>>();
                fields.push(ConflictField {
                    name: name.clone(),
                    values,
                });
            }
        }
        out.push(ConflictSummary {
            item_id: hex_encode(&id),
            title,
            lifecycle_conflict,
            fields,
        });
    }
    out.sort_by(|a, b| a.title.cmp(&b.title));
    out
}

async fn conflicts_for_session(session: &Session) -> Result<Vec<ConflictSummary>, String> {
    let mut conflicts = session
        .iroh
        .with_node(|node| Ok(conflicts_from_node(node)))
        .await
        .map_err(p2p_err)?;
    for conflict in &mut conflicts {
        if let Ok(id_bytes) = hex_decode_16(&conflict.item_id)
            && let Some(item) = session.unlocked.get_item(&ItemId::from_bytes(id_bytes))
        {
            conflict.title = item.title.clone();
        }
    }
    Ok(conflicts)
}

async fn reconcile_vault_from_session(session: &mut Session) -> Result<(), String> {
    let resolved = session
        .iroh
        .with_node(|node| {
            let mut out = Vec::new();
            for id in node.item_ids().copied().collect::<Vec<_>>() {
                let conflicts = node.item_conflicts(&id)?;
                if !conflicts.is_empty() {
                    continue;
                }
                out.push((id, node.item_model(&id)?));
            }
            Ok(out)
        })
        .await
        .map_err(|err| format!("Sync-Zustand lesen: {err}"))?;
    for (id, item) in resolved {
        let item_id = ItemId::from_bytes(id);
        match item {
            Some(item) => {
                if session.unlocked.get_item(&item_id).is_some() {
                    session
                        .unlocked
                        .update_item(item)
                        .map_err(|err| format!("Vault aktualisieren: {err}"))?;
                } else {
                    session
                        .unlocked
                        .add_item(item)
                        .map_err(|err| format!("Vault ergänzen: {err}"))?;
                }
            }
            None => {
                session.unlocked.delete_item(&item_id);
            }
        }
    }
    Ok(())
}

impl AppState {
    async fn open_session(
        &self,
        unlocked: UnlockedVault,
        settings: &Settings,
        passphrase: Zeroizing<String>,
        recovery: Option<RecoveryCode>,
    ) -> Result<Session, String> {
        let node = ensure_node(&self.paths, &unlocked, settings)?;
        let config = endpoint_config_from_settings(settings)?;
        let key = transport_key(settings)?;
        let iroh = IrohSyncNode::bind_with_key(node, config, key)
            .await
            .map_err(|err| format!("iroh-Endpunkt konnte nicht gestartet werden: {err}"))?;
        Ok(Session {
            unlocked,
            iroh,
            passphrase,
            recovery,
        })
    }

    pub async fn build_status(&self) -> Result<AppStatus, String> {
        let settings = load_settings(&self.paths)?;
        let keys = hex_decode_32(&settings.transport_key)?;
        let inner = self.inner.lock().await;
        let vault_exists = self.paths.vault_path.exists();
        let last_sync = self.last_sync.lock().map_err(|_| "Status-Lock")?.clone();
        if let Some(session) = &inner.session {
            let device_list = session.iroh.device_list().await;
            let local_device_id = session
                .iroh
                .with_node(|node| Ok(node.device_id()))
                .await
                .map_err(p2p_err)?;
            let epoch = session.iroh.epoch().await;
            let conflicts_count = conflicts_for_session(session).await?.len();
            let mut devices: Vec<DeviceInfo> = device_list
                .entries()
                .map(|entry| DeviceInfo {
                    id: hex_encode(&entry.identity.device_id()),
                    name: entry.name.clone(),
                    status: match entry.status {
                        DeviceStatus::Active => "active".to_owned(),
                        DeviceStatus::Revoked => "revoked".to_owned(),
                    },
                    is_local: entry.identity.device_id() == local_device_id,
                })
                .collect();
            devices.sort_by_key(|device| device.name.to_lowercase());
            return Ok(AppStatus {
                version: APP_VERSION.to_owned(),
                vault_exists,
                unlocked: true,
                syncing: self.sync_busy.load(Ordering::SeqCst),
                invite_active: inner.invite.is_some(),
                join_active: inner.join.is_some(),
                vault_name: Some(session.unlocked.name().to_owned()),
                vault_id: Some(hex_encode(session.unlocked.vault_id().as_bytes())),
                vault_path: self.paths.vault_path.display().to_string(),
                db_path: self.paths.db_path.display().to_string(),
                epoch: Some(epoch),
                device_id: Some(hex_encode(&local_device_id)),
                device_name: settings.device_name.clone(),
                transport_endpoint_id: endpoint_id_for_key(keys),
                items_count: session.unlocked.items().count(),
                conflicts_count,
                devices,
                peers: settings.peers.clone(),
                relays: settings.relays.clone(),
                sync_interval_secs: settings.sync_interval_secs,
                last_sync,
            });
        }
        Ok(AppStatus {
            version: APP_VERSION.to_owned(),
            vault_exists,
            unlocked: false,
            syncing: self.sync_busy.load(Ordering::SeqCst),
            invite_active: inner.invite.is_some(),
            join_active: inner.join.is_some(),
            vault_name: None,
            vault_id: None,
            vault_path: self.paths.vault_path.display().to_string(),
            db_path: self.paths.db_path.display().to_string(),
            epoch: None,
            device_id: None,
            device_name: settings.device_name.clone(),
            transport_endpoint_id: endpoint_id_for_key(keys),
            items_count: 0,
            conflicts_count: 0,
            devices: Vec::new(),
            peers: settings.peers.clone(),
            relays: settings.relays.clone(),
            sync_interval_secs: settings.sync_interval_secs,
            last_sync,
        })
    }

    pub async fn create_vault(
        &self,
        passphrase: &str,
        vault_name: &str,
        device_name: &str,
    ) -> Result<CreateVaultResult, String> {
        validate_passphrase(passphrase)?;
        let vault_name = vault_name.trim();
        if vault_name.is_empty() {
            return Err("Vault-Name darf nicht leer sein".into());
        }
        if self.paths.vault_path.exists() {
            return Err("Es existiert bereits ein Vault.".into());
        }
        let device_name = device_name.trim();
        if device_name.is_empty() {
            return Err("Gerätename darf nicht leer sein".into());
        }
        let mut settings = load_settings(&self.paths)?;
        let (file, recovery) =
            VaultFile::create(passphrase.as_bytes(), vault_name, Argon2Params::default())
                .map_err(|err| format!("Vault erstellen: {err}"))?;
        save_vault_file(&self.paths.vault_path, &file)?;
        let unlocked = file
            .unlock(passphrase.as_bytes())
            .map_err(|err| format!("Vault entsperren: {err}"))?;
        settings.device_name = device_name.to_owned();
        save_settings(&self.paths, &settings)?;
        let recovery_code = recovery.encode();
        let session = self
            .open_session(
                unlocked,
                &settings,
                Zeroizing::new(passphrase.to_owned()),
                Some(recovery.clone()),
            )
            .await?;
        {
            let mut inner = self.inner.lock().await;
            inner.session = Some(session);
        }
        let status = self.build_status().await?;
        Ok(CreateVaultResult {
            recovery_code,
            status,
        })
    }

    pub async fn unlock_vault(&self, passphrase: &str) -> Result<AppStatus, String> {
        {
            let inner = self.inner.lock().await;
            if inner.session.is_some() {
                drop(inner);
                return self.build_status().await;
            }
        }
        let file = load_vault_file(&self.paths.vault_path)?;
        let unlocked = file.unlock(passphrase.as_bytes()).map_err(|_| {
            "Vault konnte nicht entsperrt werden (falsche Passphrase oder Datei beschädigt)."
                .to_owned()
        })?;
        let settings = load_settings(&self.paths)?;
        let session = self
            .open_session(
                unlocked,
                &settings,
                Zeroizing::new(passphrase.to_owned()),
                None,
            )
            .await?;
        {
            let mut inner = self.inner.lock().await;
            inner.session = Some(session);
        }
        self.build_status().await
    }

    pub async fn lock_session(&self) -> Result<AppStatus, String> {
        let session = {
            let mut inner = self.inner.lock().await;
            inner.join = None;
            inner.invite = None;
            inner.session.take()
        };
        if let Some(session) = session {
            let Session {
                unlocked,
                iroh,
                passphrase: _,
                recovery: _,
            } = session;
            if unlocked.epoch() == iroh.epoch().await {
                let _ = persist_session_with(&self.paths, &unlocked, &iroh).await;
            }
            let _ = iroh.shutdown().await;
        }
        self.build_status().await
    }

    pub async fn list_items(&self) -> Result<Vec<ItemSummary>, String> {
        let inner = self.inner.lock().await;
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        let mut items: Vec<ItemSummary> = session.unlocked.items().map(item_summary).collect();
        items.sort_by_key(|item| item.title.to_lowercase());
        Ok(items)
    }

    pub async fn get_item(&self, id: &str) -> Result<ItemDetail, String> {
        let id = ItemId::from_bytes(hex_decode_16(id)?);
        let inner = self.inner.lock().await;
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        let item = session
            .unlocked
            .get_item(&id)
            .ok_or("Eintrag nicht gefunden")?;
        Ok(item_detail(item))
    }

    fn require_session_mut(inner: &mut StateData) -> Result<&mut Session, String> {
        inner
            .session
            .as_mut()
            .ok_or_else(|| "Vault ist gesperrt".into())
    }

    async fn mutate_item(
        &self,
        action: impl FnOnce(&mut UnlockedVault) -> Result<ItemId, String>,
    ) -> Result<ItemDetail, String> {
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let id = action(&mut session.unlocked)?;
        let item = session
            .unlocked
            .get_item(&id)
            .cloned()
            .ok_or("Eintrag nicht gefunden")?;
        let item_for_node = item.clone();
        session
            .iroh
            .with_node(move |node| node.set_item(&item_for_node))
            .await
            .map_err(p2p_err)?;
        persist_session(&self.paths, session).await?;
        Ok(item_detail(&item))
    }

    pub async fn add_login(
        &self,
        title: &str,
        username: &str,
        password: &str,
        url: &str,
        notes: &str,
    ) -> Result<ItemDetail, String> {
        let title = validate_title(title)?;
        if password.is_empty() {
            return Err("Passwort darf nicht leer sein".into());
        }
        let now = now_secs();
        let id = ItemId::from_bytes(random_array::<16>().map_err(|err| err.to_string())?);
        let item = build_item(
            id,
            title,
            username.to_owned(),
            password.to_owned(),
            url.to_owned(),
            notes.to_owned(),
            ItemKind::Login(LoginData::empty()),
            now,
        );
        self.mutate_item(|unlocked| {
            unlocked.add_item(item).map_err(|err| err.to_string())?;
            Ok(id)
        })
        .await
    }

    pub async fn add_note(&self, title: &str, notes: &str) -> Result<ItemDetail, String> {
        let title = validate_title(title)?;
        let now = now_secs();
        let id = ItemId::from_bytes(random_array::<16>().map_err(|err| err.to_string())?);
        let item = build_item(
            id,
            title,
            String::new(),
            String::new(),
            String::new(),
            notes.to_owned(),
            ItemKind::SecureNote,
            now,
        );
        self.mutate_item(|unlocked| {
            unlocked.add_item(item).map_err(|err| err.to_string())?;
            Ok(id)
        })
        .await
    }

    pub async fn update_login(
        &self,
        id: &str,
        title: &str,
        username: &str,
        password: &str,
        url: &str,
        notes: &str,
    ) -> Result<ItemDetail, String> {
        let id = ItemId::from_bytes(hex_decode_16(id)?);
        let title = validate_title(title)?;
        if password.is_empty() {
            return Err("Passwort darf nicht leer sein".into());
        }
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let current = session
            .unlocked
            .get_item(&id)
            .ok_or("Eintrag nicht gefunden")?
            .clone();
        if !matches!(current.kind, ItemKind::Login(_)) {
            return Err("Eintrag ist kein Login".into());
        }
        let mut updated = build_item(
            id,
            title,
            username.to_owned(),
            password.to_owned(),
            url.to_owned(),
            notes.to_owned(),
            ItemKind::Login(LoginData::empty()),
            current.created_at,
        );
        updated.favorite = current.favorite;
        updated.tags = current.tags;
        updated.folder_id = current.folder_id;
        updated.updated_at = now_secs();
        session
            .unlocked
            .update_item(updated.clone())
            .map_err(|err| err.to_string())?;
        session
            .iroh
            .with_node(|node| node.set_item(&updated))
            .await
            .map_err(p2p_err)?;
        persist_session(&self.paths, session).await?;
        Ok(item_detail(&updated))
    }

    pub async fn update_note(
        &self,
        id: &str,
        title: &str,
        notes: &str,
    ) -> Result<ItemDetail, String> {
        let id = ItemId::from_bytes(hex_decode_16(id)?);
        let title = validate_title(title)?;
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let current = session
            .unlocked
            .get_item(&id)
            .ok_or("Eintrag nicht gefunden")?
            .clone();
        if !matches!(current.kind, ItemKind::SecureNote) {
            return Err("Eintrag ist keine sichere Notiz".into());
        }
        let mut updated = current;
        updated.title = title;
        updated.notes = notes.to_owned();
        updated.updated_at = now_secs();
        session
            .unlocked
            .update_item(updated.clone())
            .map_err(|err| err.to_string())?;
        session
            .iroh
            .with_node(|node| node.set_item(&updated))
            .await
            .map_err(p2p_err)?;
        persist_session(&self.paths, session).await?;
        Ok(item_detail(&updated))
    }

    pub async fn delete_item(&self, id: &str) -> Result<AppStatus, String> {
        let id_bytes = hex_decode_16(id)?;
        {
            let mut inner = self.inner.lock().await;
            let session = Self::require_session_mut(&mut inner)?;
            if session
                .unlocked
                .delete_item(&ItemId::from_bytes(id_bytes))
                .is_none()
            {
                return Err("Eintrag nicht gefunden".into());
            }
            session
                .iroh
                .with_node(|node| {
                    if node.item(&id_bytes).is_some() {
                        node.delete_item(&id_bytes)?;
                    }
                    Ok(())
                })
                .await
                .map_err(p2p_err)?;
            reconcile_vault_from_session(session).await?;
            persist_session(&self.paths, session).await?;
        }
        self.build_status().await
    }

    pub async fn list_conflicts(&self) -> Result<Vec<ConflictSummary>, String> {
        let inner = self.inner.lock().await;
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        conflicts_for_session(session).await
    }

    pub async fn resolve_conflict_field(
        &self,
        id: &str,
        field: &str,
        index: usize,
    ) -> Result<AppStatus, String> {
        let id_bytes = hex_decode_16(id)?;
        {
            let mut inner = self.inner.lock().await;
            let session = Self::require_session_mut(&mut inner)?;
            session
                .iroh
                .with_node(|node| {
                    let doc = node
                        .item(&id_bytes)
                        .ok_or_else(|| P2pError::Format("item not found".into()))?;
                    let values = doc.field_values(field);
                    let value = (*values
                        .get(index)
                        .ok_or_else(|| P2pError::Format("conflict option not found".into()))?)
                    .clone();
                    node.resolve_field(&id_bytes, field, value)
                })
                .await
                .map_err(p2p_err)?;
            reconcile_vault_from_session(session).await?;
            persist_session(&self.paths, session).await?;
        }
        self.build_status().await
    }

    pub async fn resolve_conflict_lifecycle(
        &self,
        id: &str,
        keep: bool,
    ) -> Result<AppStatus, String> {
        let id_bytes = hex_decode_16(id)?;
        {
            let mut inner = self.inner.lock().await;
            let session = Self::require_session_mut(&mut inner)?;
            session
                .iroh
                .with_node(|node| {
                    if keep {
                        node.restore_item(&id_bytes)?;
                    } else {
                        node.delete_item(&id_bytes)?;
                    }
                    Ok(())
                })
                .await
                .map_err(p2p_err)?;
            reconcile_vault_from_session(session).await?;
            persist_session(&self.paths, session).await?;
        }
        self.build_status().await
    }

    pub async fn revoke_device(
        &self,
        target_id: &str,
        passphrase: &str,
        recovery_code: &str,
    ) -> Result<AppStatus, String> {
        let target = hex_decode_16(target_id)?;
        let recovery = RecoveryCode::parse(recovery_code)
            .map_err(|_| "Recovery-Code ist ungültig (Format oder Prüfsumme)".to_owned())?;
        {
            let mut inner = self.inner.lock().await;
            let session = Self::require_session_mut(&mut inner)?;
            let file = load_vault_file(&self.paths.vault_path)?;
            let verified = file
                .unlock(passphrase.as_bytes())
                .map_err(|_| "Passphrase ist falsch.".to_owned())?;
            if verified.vault_id() != session.unlocked.vault_id() {
                return Err("Vault-ID stimmt nicht überein.".into());
            }
            let new_root = SymmetricKey::generate().map_err(|err| err.to_string())?;
            let new_vault = SymmetricKey::generate().map_err(|err| err.to_string())?;
            let new_epoch = session
                .iroh
                .epoch()
                .await
                .checked_add(1)
                .ok_or("Epoche übergelaufen")?;
            session
                .iroh
                .revoke_device(target, new_root.clone(), new_vault.clone())
                .await
                .map_err(p2p_err)?;
            session
                .unlocked
                .rotate_keys(
                    new_epoch,
                    new_root,
                    new_vault,
                    passphrase.as_bytes(),
                    &recovery,
                    Argon2Params::default(),
                )
                .map_err(|err| err.to_string())?;
            persist_session(&self.paths, session).await?;
            let mut settings = load_settings(&self.paths)?;
            let target_hex = hex_encode(&target);
            settings.peers.retain(|peer| peer.id != target_hex);
            save_settings(&self.paths, &settings)?;
        }
        self.build_status().await
    }

    pub async fn update_settings(
        &self,
        device_name: &str,
        relays: Vec<String>,
        sync_interval_secs: u64,
    ) -> Result<AppStatus, String> {
        let device_name = device_name.trim();
        if device_name.is_empty() {
            return Err("Gerätename darf nicht leer sein".into());
        }
        if device_name.len() > 128 || device_name.chars().any(char::is_control) {
            return Err("Gerätename ist ungültig (max. 128 Zeichen, keine Steuerzeichen)".into());
        }
        let relays: Vec<String> = relays
            .into_iter()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .collect();
        if !relays.is_empty() {
            let _ = EndpointConfig::with_relays(relays.clone())
                .map_err(|err| format!("Relay-URL ungültig: {err}"))?;
        }
        let mut settings = load_settings(&self.paths)?;
        settings.device_name = device_name.to_owned();
        settings.relays = relays;
        settings.sync_interval_secs = sync_interval_secs.min(86_400);
        save_settings(&self.paths, &settings)?;
        self.build_status().await
    }

    pub async fn add_peer(
        &self,
        label: &str,
        endpoint_id: &str,
        addresses_text: &str,
    ) -> Result<AppStatus, String> {
        let label = label.trim();
        if label.is_empty() {
            return Err("Bezeichnung darf nicht leer sein".into());
        }
        let endpoint_id = endpoint_id.trim().to_owned();
        let addresses = parse_address_hints(addresses_text)?;
        let _ = endpoint_addr_from_hints(&endpoint_id, &addresses)
            .map_err(|err| format!("Peer-Adresse ungültig: {err}"))?;
        let mut settings = load_settings(&self.paths)?;
        settings
            .peers
            .retain(|peer| peer.endpoint_id != endpoint_id);
        settings.peers.push(PeerHint {
            id: endpoint_id.clone(),
            label: label.to_owned(),
            endpoint_id,
            addresses,
        });
        save_settings(&self.paths, &settings)?;
        self.build_status().await
    }

    pub async fn remove_peer(&self, id: &str) -> Result<AppStatus, String> {
        let mut settings = load_settings(&self.paths)?;
        settings.peers.retain(|peer| peer.id != id);
        save_settings(&self.paths, &settings)?;
        self.build_status().await
    }

    pub async fn create_invite(&self) -> Result<InviteView, String> {
        let expires_at = now_secs().saturating_add(600);
        let mut inner = self.inner.lock().await;
        if inner.invite.is_some() {
            return Err("Es ist bereits eine Einladung aktiv.".into());
        }
        if inner.join.is_some() {
            return Err("Es läuft bereits ein Pairing-Join.".into());
        }
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        let invite = session
            .iroh
            .create_pairing_invite(expires_at)
            .await
            .map_err(|err| format!("Einladung konnte nicht erstellt werden: {err}"))?;
        let invite_text = invite
            .encode()
            .map_err(|err| format!("Einladung kodieren: {err}"))?;
        let qr_svg = make_qr_svg(&invite_text);
        let endpoint_id = session.iroh.endpoint_id().to_string();
        let view = InviteView {
            invite_text: invite_text.clone(),
            endpoint_id: endpoint_id.clone(),
            qr_svg: qr_svg.clone(),
            expires_at,
            confirmed: false,
            pending: None,
        };
        inner.invite = Some(InviteFlow {
            invite_text,
            endpoint_id,
            qr_svg,
            expires_at,
            confirmed: false,
            joiner_device: None,
            joiner_name: None,
        });
        Ok(view)
    }

    pub async fn get_pairing_state(&self) -> Result<PairingStateView, String> {
        let inner = self.inner.lock().await;
        let mut invite = None;
        if let Some(flow) = &inner.invite {
            let pending = if let Some(session) = &inner.session {
                session
                    .iroh
                    .pending_pairing()
                    .await
                    .map_err(p2p_err)?
                    .map(|info| PendingPairingView {
                        sas: info.sas,
                        joiner_name: info.joiner_name,
                        joiner_device: hex_encode(&info.joiner_device),
                    })
            } else {
                None
            };
            invite = Some(InviteView {
                invite_text: flow.invite_text.clone(),
                endpoint_id: flow.endpoint_id.clone(),
                qr_svg: flow.qr_svg.clone(),
                expires_at: flow.expires_at,
                confirmed: flow.confirmed,
                pending,
            });
        }
        let join = inner.join.as_ref().and_then(|flow| {
            flow.pending.as_ref().map(|pending| JoinView {
                sas: pending.sas().to_owned(),
                inviter_name: flow.inviter_label.clone(),
                inviter_device: flow.inviter_device_id.clone(),
            })
        });
        Ok(PairingStateView { invite, join })
    }

    pub async fn confirm_invite(&self, sas: &str) -> Result<AppStatus, String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let pending_info = {
            let mut inner = self.inner.lock().await;
            let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
            let info = session
                .iroh
                .pending_pairing()
                .await
                .map_err(p2p_err)?
                .ok_or("Das neue Gerät hat sich noch nicht gemeldet.")?;
            session.iroh.confirm_pairing(sas).await.map_err(p2p_err)?;
            let flow = inner.invite.as_mut().ok_or("Keine Einladung aktiv")?;
            flow.confirmed = true;
            flow.joiner_device = Some(info.joiner_device);
            flow.joiner_name = Some(info.joiner_name.clone());
            info
        };
        let learned = loop {
            let inner = self.inner.lock().await;
            let Some(session) = &inner.session else {
                return Err("Vault wurde gesperrt.".into());
            };
            if inner.invite.is_none() {
                return Err("Einladung wurde abgebrochen.".into());
            }
            let pending = session.iroh.pending_pairing().await.map_err(p2p_err)?;
            if pending.is_none()
                && let Some(learned) = session.iroh.learned_peer(&pending_info.joiner_device).await
            {
                break Some(learned);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("Timeout: Das neue Gerät hat das Pairing-Bundle oder den Erstsync nicht abgeschlossen. Bitte abbrechen und erneut versuchen.".into());
            }
            drop(inner);
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        {
            let mut inner = self.inner.lock().await;
            if let Some(session) = &inner.session {
                persist_session(&self.paths, session).await?;
            }
            inner.invite = None;
        }
        let mut settings = load_settings(&self.paths)?;
        if let Some((endpoint_id, addresses)) = learned {
            let joiner_id = hex_encode(&pending_info.joiner_device);
            settings.peers.retain(|peer| peer.id != joiner_id);
            settings.peers.push(PeerHint {
                id: joiner_id,
                label: pending_info.joiner_name,
                endpoint_id: endpoint_id.to_string(),
                addresses,
            });
            save_settings(&self.paths, &settings)?;
        }
        self.build_status().await
    }

    pub async fn cancel_invite(&self) -> Result<AppStatus, String> {
        {
            let mut inner = self.inner.lock().await;
            if let Some(session) = &inner.session {
                session.iroh.cancel_pairing().await;
            }
            inner.invite = None;
        }
        self.build_status().await
    }

    pub async fn join_start(
        &self,
        invite_text: &str,
        vault_name: &str,
        device_name: &str,
        passphrase: &str,
    ) -> Result<JoinStartView, String> {
        validate_passphrase(passphrase)?;
        let vault_name = vault_name.trim();
        let device_name = device_name.trim();
        if vault_name.is_empty() || device_name.is_empty() {
            return Err("Vault- und Gerätename dürfen nicht leer sein".into());
        }
        if self.paths.vault_path.exists() {
            return Err("Es existiert bereits ein lokaler Vault; Pairing als neues Gerät ist nur ohne bestehenden Vault möglich.".into());
        }
        let invite = PairingInvite::decode(invite_text.trim())
            .map_err(|err| format!("Einladung ist ungültig: {err}"))?;
        let offer = invite.offer();
        if offer.is_expired(now_secs()) {
            return Err("Einladung ist abgelaufen.".into());
        }
        {
            let inner = self.inner.lock().await;
            if inner.invite.is_some() || inner.join.is_some() {
                return Err("Es läuft bereits ein Pairing.".into());
            }
        }
        let settings = load_settings(&self.paths)?;
        let config = if settings.relays.is_empty() && !offer.relay_hints.is_empty() {
            let config = EndpointConfig::with_relays(offer.relay_hints.clone())
                .map_err(|err| format!("Relay-Hinweise ungültig: {err}"))?;
            config.with_discovery(DiscoveryMode::Mdns)
        } else {
            endpoint_config_from_settings(&settings)?
        };
        let key = transport_key(&settings)?;
        let identity = DeviceIdentity::generate().map_err(|err| err.to_string())?;
        let pending = PendingJoiner::start_with_key(&invite, identity, device_name, &config, key)
            .await
            .map_err(|err| format!("Pairing konnte nicht gestartet werden: {err}"))?;
        let sas = pending.sas().to_owned();
        let inviter_device_id = hex_encode(&offer.identity.device_id());
        let inviter_label = offer.device_name.clone();
        let flow = JoinFlow {
            pending: Some(pending),
            inviter_endpoint_id: invite.addr().id.to_string(),
            inviter_addresses: endpoint_addr_hints(invite.addr()),
            inviter_device_id,
            inviter_label: inviter_label.clone(),
            vault_name: vault_name.to_owned(),
            device_name: device_name.to_owned(),
            passphrase: Zeroizing::new(passphrase.to_owned()),
        };
        {
            let mut inner = self.inner.lock().await;
            inner.join = Some(flow);
        }
        Ok(JoinStartView {
            sas,
            inviter_name: inviter_label,
        })
    }

    pub async fn join_confirm(&self) -> Result<JoinFinishResult, String> {
        let mut flow = {
            let mut inner = self.inner.lock().await;
            inner.join.take().ok_or("Kein Pairing-Join aktiv.")?
        };
        let pending = flow.pending.take().ok_or("Pairing-Join ist nicht bereit")?;
        let joined = pending
            .finish_waiting(Duration::from_secs(120))
            .await
            .map_err(|err| format!("Pairing konnte nicht abgeschlossen werden: {err}"))?;
        let items = joined
            .node
            .with_node(|node| node.resolved_items())
            .await
            .map_err(|err| format!("Snapshot konnte nicht gelesen werden: {err}"))?;
        let (file, recovery) = VaultFile::from_paired(
            flow.passphrase.as_bytes(),
            &flow.vault_name,
            VaultId::from_bytes(joined.material.vault_id),
            joined.material.epoch,
            joined.material.root_key.clone(),
            joined.material.vault_key.clone(),
            items,
            Argon2Params::default(),
        )
        .map_err(|err| format!("Lokalen Vault erstellen: {err}"))?;
        save_vault_file(&self.paths.vault_path, &file)?;
        {
            let mut conn = open_db(&self.paths.db_path)?;
            joined
                .node
                .with_node(|node| node.save_sqlite(&mut conn))
                .await
                .map_err(|err| format!("Sync-Store speichern: {err}"))?;
        }
        let unlocked = file
            .unlock(flow.passphrase.as_bytes())
            .map_err(|err| format!("Neuen Vault entsperren: {err}"))?;
        let mut settings = load_settings(&self.paths)?;
        settings.device_name = flow.device_name.clone();
        settings
            .peers
            .retain(|peer| peer.id != flow.inviter_device_id);
        settings.peers.push(PeerHint {
            id: flow.inviter_device_id.clone(),
            label: flow.inviter_label.clone(),
            endpoint_id: flow.inviter_endpoint_id.clone(),
            addresses: flow.inviter_addresses.clone(),
        });
        save_settings(&self.paths, &settings)?;
        let recovery_code = recovery.encode();
        let session = Session {
            unlocked,
            iroh: joined.node,
            passphrase: flow.passphrase.clone(),
            recovery: Some(recovery.clone()),
        };
        {
            let mut inner = self.inner.lock().await;
            inner.session = Some(session);
        }
        let status = self.build_status().await?;
        Ok(JoinFinishResult {
            recovery_code,
            status,
        })
    }

    pub async fn join_cancel(&self) -> Result<AppStatus, String> {
        {
            let mut inner = self.inner.lock().await;
            inner.join = None;
        }
        self.build_status().await
    }

    /// Complete local vault key rotation after a peer sent a new-epoch key
    /// grant. The passphrase is already held by the unlocked session; the user
    /// supplies the recovery code so both local RootKey wraps can be replaced.
    pub async fn complete_epoch_rotation(&self, recovery_code: &str) -> Result<AppStatus, String> {
        let recovery = RecoveryCode::parse(recovery_code)
            .map_err(|_| "Recovery-Code ist ungültig (Format oder Prüfsumme)".to_owned())?;
        {
            let mut inner = self.inner.lock().await;
            let session = Self::require_session_mut(&mut inner)?;
            let node_epoch = session.iroh.epoch().await;
            if node_epoch <= session.unlocked.epoch() {
                return Err("Es liegt keine neue Epoche zur Übernahme vor.".into());
            }
            let (root_key, vault_key) = session
                .iroh
                .with_node(|node| Ok(node.epoch_keys()))
                .await
                .map_err(p2p_err)?;
            session
                .unlocked
                .rotate_keys(
                    node_epoch,
                    root_key,
                    vault_key,
                    session.passphrase.as_bytes(),
                    &recovery,
                    Argon2Params::default(),
                )
                .map_err(|err| err.to_string())?;
            session.recovery = Some(recovery);
            reconcile_vault_from_session(session).await?;
            persist_session(&self.paths, session).await?;
        }
        self.build_status().await
    }

    pub async fn sync_now(&self) -> Result<AppStatus, String> {
        if self.sync_busy.swap(true, Ordering::SeqCst) {
            return Err("Synchronisation läuft bereits.".into());
        }
        let outcome = sync_inner(self).await;
        self.sync_busy.store(false, Ordering::SeqCst);
        match outcome {
            Ok(status_info) => {
                if let Ok(mut last) = self.last_sync.lock() {
                    *last = Some(status_info);
                }
                self.build_status().await
            }
            Err(message) => {
                let info = SyncStatusInfo {
                    ok: false,
                    message: message.clone(),
                    at: now_secs(),
                    peers_ok: 0,
                    peers_failed: 0,
                    conflicts: 0,
                };
                if let Ok(mut last) = self.last_sync.lock() {
                    *last = Some(info);
                }
                Err(message)
            }
        }
    }
}

async fn persist_session_with(
    paths: &AppPaths,
    unlocked: &UnlockedVault,
    iroh: &IrohSyncNode,
) -> Result<(), String> {
    let sealed = unlocked
        .seal()
        .map_err(|err| format!("Vault versiegeln: {err}"))?;
    save_vault_file(&paths.vault_path, &sealed)?;
    let mut conn = open_db(&paths.db_path)?;
    iroh.with_node(|node| node.save_sqlite(&mut conn))
        .await
        .map_err(|err| format!("Sync-Store speichern: {err}"))
}

pub fn parse_address_hints(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in text.split(['\n', ',', ';']) {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        let hint = if value.starts_with("ip:") || value.starts_with("relay:") {
            value.to_owned()
        } else if value.starts_with("http://") || value.starts_with("https://") {
            format!("relay:{value}")
        } else if value.parse::<std::net::SocketAddr>().is_ok() {
            format!("ip:{value}")
        } else {
            return Err(format!(
                "Adresshinweis {value:?} ungültig; erwartet ip:<host:port> oder relay:<url>"
            ));
        };
        out.push(hint);
    }
    Ok(out)
}

pub fn make_qr_svg(text: &str) -> String {
    match qrcode::QrCode::new(text.as_bytes()) {
        Ok(code) => code
            .render::<qrcode::render::svg::Color>()
            .min_dimensions(220, 220)
            .build(),
        Err(_) => String::new(),
    }
}

async fn sync_inner(state: &AppState) -> Result<SyncStatusInfo, String> {
    let settings = load_settings(&state.paths)?;
    let mut inner = state.inner.lock().await;
    if inner.invite.is_some() || inner.join.is_some() {
        return Err("Pairing läuft noch; bitte abschließen oder abbrechen.".into());
    }
    if settings.peers.is_empty() {
        return Err(
            "Keine Sync-Peers konfiguriert. Bitte unter „Sync & Geräte“ einen Peer hinzufügen."
                .into(),
        );
    }
    let session = inner.session.as_mut().ok_or("Vault ist gesperrt")?;
    let mut peers_ok = 0usize;
    let mut peers_failed = 0usize;
    let mut errors = Vec::new();
    for peer in &settings.peers {
        let addr = match endpoint_addr_from_hints(&peer.endpoint_id, &peer.addresses) {
            Ok(addr) => addr,
            Err(err) => {
                peers_failed += 1;
                errors.push(format!("{}: {err}", peer.label));
                continue;
            }
        };
        match tokio::time::timeout(Duration::from_secs(30), session.iroh.sync_with(addr)).await {
            Ok(Ok(())) => peers_ok += 1,
            Ok(Err(err)) => {
                peers_failed += 1;
                errors.push(format!("{}: {err}", peer.label));
            }
            Err(_) => {
                peers_failed += 1;
                errors.push(format!("{}: Zeitüberschreitung", peer.label));
            }
        }
    }
    // A stale active device may have received new-epoch keys via a key grant.
    // Adopt them into the local vault immediately if the recovery code is
    // known (create/join); otherwise ask the user for the recovery code.
    let node_epoch = session.iroh.epoch().await;
    if node_epoch > session.unlocked.epoch() {
        if let Some(recovery) = session.recovery.clone() {
            let (root_key, vault_key) = session
                .iroh
                .with_node(|node| Ok(node.epoch_keys()))
                .await
                .map_err(p2p_err)?;
            session
                .unlocked
                .rotate_keys(
                    node_epoch,
                    root_key,
                    vault_key,
                    session.passphrase.as_bytes(),
                    &recovery,
                    Argon2Params::default(),
                )
                .map_err(|err| format!("Lokale Schlüsselrotation: {err}"))?;
        } else {
            return Err("NEUE_EPOCHE: Der Vault wurde auf eine neue Epoche rotiert. Bitte Recovery-Code eingeben, um die lokalen Schlüssel zu aktualisieren.".into());
        }
    }
    reconcile_vault_from_session(session).await?;
    persist_session(&state.paths, session).await?;
    let conflict_count = conflicts_for_session(session).await?.len();

    // Update learned addresses of active devices so subsequent syncs can use
    // fresh direct hints (and relay URLs) learned from the authenticated sync.
    let mut settings = load_settings(&state.paths)?;
    let device_list = session.iroh.device_list().await;
    let local_id = session
        .iroh
        .with_node(|node| Ok(node.device_id()))
        .await
        .map_err(p2p_err)?;
    let mut settings_changed = false;
    for entry in device_list.active_entries() {
        let device_id = entry.identity.device_id();
        if device_id == local_id {
            continue;
        }
        if let Some((endpoint_id, addresses)) = session.iroh.learned_peer(&device_id).await {
            let endpoint_text = endpoint_id.to_string();
            let device_hex = hex_encode(&device_id);
            if let Some(peer) = settings
                .peers
                .iter_mut()
                .find(|peer| peer.endpoint_id == endpoint_text || peer.id == device_hex)
                && (peer.endpoint_id != endpoint_text || peer.addresses != addresses)
            {
                peer.endpoint_id = endpoint_text;
                peer.addresses = addresses;
                settings_changed = true;
            }
        }
    }
    if settings_changed {
        save_settings(&state.paths, &settings)?;
    }
    let ok = peers_failed == 0;
    let message = if errors.is_empty() {
        format!("{peers_ok} Gerät(e) synchronisiert")
    } else if peers_ok == 0 {
        format!("Sync fehlgeschlagen: {}", errors.join("; "))
    } else {
        format!(
            "{peers_ok} Gerät(e) synchronisiert, {peers_failed} fehlgeschlagen: {}",
            errors.join("; ")
        )
    };
    Ok(SyncStatusInfo {
        ok,
        message,
        at: now_secs(),
        peers_ok,
        peers_failed,
        conflicts: conflict_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let random = random_array::<8>().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "safeky-desktop-test-{label}-{}",
            hex_encode(&random)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_address_hints_and_hex() {
        let hints = parse_address_hints(
            "192.168.1.5:4444\nhttps://relay.example\nrelay:https://r2.example",
        )
        .unwrap();
        assert_eq!(
            hints,
            vec![
                "ip:192.168.1.5:4444",
                "relay:https://relay.example",
                "relay:https://r2.example"
            ]
        );
        assert!(parse_address_hints("not-an-address").is_err());
        let id = [7u8; 16];
        assert_eq!(hex_decode_16(&hex_encode(&id)).unwrap(), id);
        let svg = make_qr_svg("safeky-invite-v1\noffer:00");
        assert!(svg.contains("<svg"));
    }

    #[tokio::test]
    async fn vault_crud_lock_unlock_and_settings() {
        let dir = temp_dir("crud");
        let state = AppState::new(AppPaths::new(dir.clone()).unwrap()).unwrap();
        assert!(!state.build_status().await.unwrap().vault_exists);
        let created = state
            .create_vault("correct-horse-battery", "Test Vault", "Alice")
            .await
            .unwrap();
        assert!(created.recovery_code.len() > 16);
        assert!(created.status.unlocked);
        let login = state
            .add_login(
                "Example",
                "alice",
                "secret-pw",
                "https://example.com",
                "note",
            )
            .await
            .unwrap();
        assert_eq!(login.title, "Example");
        let note = state.add_note("Note", "hello").await.unwrap();
        let updated = state
            .update_login(
                &login.id,
                "Example2",
                "alice2",
                "secret-pw2",
                "https://example.com",
                "n2",
            )
            .await
            .unwrap();
        assert_eq!(updated.title, "Example2");
        assert_eq!(state.list_items().await.unwrap().len(), 2);
        let deleted = state.delete_item(&note.id).await.unwrap();
        assert_eq!(deleted.items_count, 1);
        let locked = state.lock_session().await.unwrap();
        assert!(!locked.unlocked);
        let unlocked = state.unlock_vault("correct-horse-battery").await.unwrap();
        assert!(unlocked.unlocked);
        assert_eq!(unlocked.items_count, 1);
        let item = state.get_item(&login.id).await.unwrap();
        assert_eq!(item.password, "secret-pw2");
        // Wrong passphrase after locking fails.
        state.lock_session().await.unwrap();
        assert!(state.unlock_vault("wrong-password").await.is_err());
        let status = state
            .update_settings("Alice-PC", vec!["https://relay.example".into()], 120)
            .await
            .unwrap();
        assert_eq!(status.device_name, "Alice-PC");
        assert_eq!(status.sync_interval_secs, 120);
        assert!(
            state
                .update_settings("X", vec!["not-a-url".into()], 60)
                .await
                .is_err()
        );
        assert!(state.unlock_vault("correct-horse-battery").await.is_ok());
        let status = state
            .add_peer("Phone", &endpoint_id_for_key([9u8; 32]), "192.168.1.2:4444")
            .await
            .unwrap();
        assert_eq!(status.peers.len(), 1);
        assert_eq!(status.peers[0].addresses, vec!["ip:192.168.1.2:4444"]);
        let peer_id = status.peers[0].id.clone();
        let status = state.remove_peer(&peer_id).await.unwrap();
        assert!(status.peers.is_empty());
        state.lock_session().await.unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn pairing_sync_and_revocation_end_to_end() {
        let dir_a = temp_dir("alice");
        let dir_b = temp_dir("bob");
        let dir_c = temp_dir("carol");
        let alice = AppState::new(AppPaths::new(dir_a.clone()).unwrap()).unwrap();
        let bob = AppState::new(AppPaths::new(dir_b.clone()).unwrap()).unwrap();
        let carol = AppState::new(AppPaths::new(dir_c.clone()).unwrap()).unwrap();

        let created = alice
            .create_vault("alice-passphrase", "Shared", "Alice")
            .await
            .unwrap();
        let alice_device_id = created.status.device_id.clone().unwrap();
        alice.add_note("Welcome", "from alice").await.unwrap();

        // Pair Bob via invite.
        let invite = alice.create_invite().await.unwrap();
        let join_start = bob
            .join_start(&invite.invite_text, "Shared", "Bob", "bob-passphrase")
            .await
            .unwrap();
        assert_eq!(join_start.sas.len(), 8);
        assert_eq!(
            alice
                .get_pairing_state()
                .await
                .unwrap()
                .invite
                .unwrap()
                .pending
                .unwrap()
                .sas,
            join_start.sas
        );
        let (confirm_result, join_result) =
            tokio::join!(alice.confirm_invite(&join_start.sas), bob.join_confirm());
        let alice_status = confirm_result.unwrap();
        let bob_join = join_result.unwrap();
        let bob_status = bob_join.status;
        assert!(bob_status.unlocked);
        assert_eq!(bob_status.items_count, 1);
        assert_eq!(bob_status.devices.len(), 2);
        assert_eq!(bob_status.peers.len(), 1);
        assert_eq!(alice_status.peers.len(), 1);
        let bob_device_id = bob_status.device_id.clone().unwrap();
        assert!(alice_status.peers[0].id == bob_device_id);
        assert!(!alice_status.peers[0].addresses.is_empty());
        assert!(
            bob_status.peers[0]
                .addresses
                .iter()
                .any(|a| a.starts_with("ip:"))
        );

        // Bidirectional sync while both long-lived endpoints are running.
        let bob_note = bob.add_note("From Bob", "hello alice").await.unwrap();
        alice
            .add_login("Site", "user", "pw", "https://example.com", "")
            .await
            .unwrap();
        let alice_sync = alice.sync_now().await.unwrap();
        assert!(
            alice_sync.last_sync.as_ref().unwrap().ok,
            "{:?}",
            alice_sync.last_sync
        );
        let bob_sync = bob.sync_now().await.unwrap();
        assert!(
            bob_sync.last_sync.as_ref().unwrap().ok,
            "{:?}",
            bob_sync.last_sync
        );
        let bob_items = bob.list_items().await.unwrap();
        assert_eq!(bob_items.len(), 3);
        assert!(bob_items.iter().any(|item| item.id == bob_note.id));
        assert!(alice.list_items().await.unwrap().len() == 3);

        // Pair Carol as a third device, then revoke Carol from Alice.
        let invite2 = alice.create_invite().await.unwrap();
        let join_c = carol
            .join_start(&invite2.invite_text, "Shared", "Carol", "carol-passphrase")
            .await
            .unwrap();
        let (confirm_c, join_c_result) =
            tokio::join!(alice.confirm_invite(&join_c.sas), carol.join_confirm());
        confirm_c.unwrap();
        let carol_join = join_c_result.unwrap();
        let carol_device_id = carol_join.status.device_id.clone().unwrap();
        // Carol sees the snapshot (3 items) from Alice.
        assert!(carol_join.status.items_count >= 3);
        // Bob pulls latest state including Carol in device list.
        let bob_sync = bob.sync_now().await.unwrap();
        assert!(bob_sync.last_sync.as_ref().unwrap().ok);
        assert!(bob_sync.devices.iter().any(|d| d.id == carol_device_id));

        // Revoke Carol on Alice (passphrase + recovery code).
        let revoked = alice
            .revoke_device(&carol_device_id, "alice-passphrase", &created.recovery_code)
            .await
            .unwrap();
        assert_eq!(revoked.epoch, Some(1));
        assert!(
            revoked
                .devices
                .iter()
                .any(|d| d.id == carol_device_id && d.status == "revoked")
        );
        // Bob (stale epoch 0, active) syncs with Alice and gets new epoch keys/snapshot.
        let bob_sync = bob.sync_now().await.unwrap();
        assert!(
            bob_sync.last_sync.as_ref().unwrap().ok,
            "{:?}",
            bob_sync.last_sync
        );
        assert_eq!(bob_sync.epoch, Some(1));
        assert!(
            bob_sync
                .devices
                .iter()
                .any(|d| d.id == carol_device_id && d.status == "revoked")
        );
        // Carol is rejected by the remaining devices.
        let carol_sync = carol.sync_now().await;
        assert!(carol_sync.is_err() || !carol_sync.unwrap().last_sync.unwrap().ok);
        // Old Alice device id still known for cleanup.
        assert_eq!(alice_device_id.len(), 32);

        bob.lock_session().await.unwrap();
        alice.lock_session().await.unwrap();
        carol.lock_session().await.unwrap();
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
        let _ = fs::remove_dir_all(dir_c);
    }
}
