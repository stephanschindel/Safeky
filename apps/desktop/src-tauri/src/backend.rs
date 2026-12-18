// SPDX-License-Identifier: GPL-3.0-or-later
//! Core backend state and operations for the Safeky desktop app.
//!
//! While unlocked, the app keeps one long-lived [`IrohSyncNode`] endpoint
//! alive so that the tray agent can synchronize in the background and peers
//! can reach this device at a stable endpoint id and listening address.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use safeky_crypto::aead::SymmetricKey;
use safeky_crypto::kdf::Argon2Params;
use safeky_crypto::random_array;
use safeky_model::cbor::Value;
use safeky_model::{
    Folder, FolderId, Item, ItemId, ItemKind, LoginData, PasswordHistoryEntry, Totp,
};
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

#[cfg(unix)]
fn restrict_dir_permissions(path: &PathBuf) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|err| format!("{}: {err}", path.display()))
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &PathBuf) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file_permissions(path: &PathBuf) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("{}: {err}", path.display()))
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &PathBuf) -> Result<(), String> {
    Ok(())
}

impl AppPaths {
    pub fn new(data_dir: PathBuf) -> Result<Self, String> {
        fs::create_dir_all(&data_dir)
            .map_err(|err| format!("App-Datenverzeichnis {}: {err}", data_dir.display()))?;
        restrict_dir_permissions(&data_dir)?;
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

fn default_auto_lock() -> u64 {
    15
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    pub device_name: String,
    #[serde(default)]
    pub transport_key: String,
    #[serde(default = "default_sync_interval")]
    pub sync_interval_secs: u64,
    #[serde(default = "default_auto_lock")]
    pub auto_lock_minutes: u64,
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
        auto_lock_minutes: default_auto_lock(),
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
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| format!("{}: {err}", parent.display()))?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    fs::write(&tmp, bytes).map_err(|err| format!("{}: {err}", tmp.display()))?;
    if path.exists() {
        #[cfg(windows)]
        fs::remove_file(path).map_err(|err| format!("{}: {err}", path.display()))?;
    }
    fs::rename(&tmp, path).map_err(|err| format!("{}: {err}", path.display()))?;
    restrict_file_permissions(path)?;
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
    let conn = Connection::open(path).map_err(|err| format!("{}: {err}", path.display()))?;
    let _ = restrict_file_permissions(path);
    Ok(conn)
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
    pub tray_available: AtomicBool,
    pub last_sync: std::sync::Mutex<Option<SyncStatusInfo>>,
    pub last_activity: std::sync::Mutex<std::time::Instant>,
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
            tray_available: AtomicBool::new(false),
            last_sync: std::sync::Mutex::new(None),
            last_activity: std::sync::Mutex::new(std::time::Instant::now()),
        })
    }

    pub fn touch_activity(&self) {
        if let Ok(mut last) = self.last_activity.lock() {
            *last = std::time::Instant::now();
        }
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
    pub auto_lock_minutes: u64,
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
    pub folder_id: String,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct HistoryEntryView {
    pub password: String,
    pub changed_at: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CustomFieldView {
    pub name: String,
    pub value: String,
    pub hidden: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PasskeyView {
    pub rp_id: String,
    pub username: String,
    pub algorithm: i64,
    pub sign_count: u32,
    pub transports: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AttachmentView {
    pub name: String,
    pub size_bytes: u64,
    pub media_type: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CardView {
    pub cardholder_name: String,
    pub number: String,
    pub expiry_month: u8,
    pub expiry_year: u16,
    pub cvv: String,
    pub brand: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct IdentityView {
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    pub phone: String,
    pub address_line1: String,
    pub address_line2: String,
    pub city: String,
    pub postal_code: String,
    pub country: String,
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
    pub tags: Vec<String>,
    pub folder_id: String,
    pub totp_uri: String,
    pub password_history: Vec<HistoryEntryView>,
    pub custom_fields: Vec<CustomFieldView>,
    pub passkeys: Vec<PasskeyView>,
    pub attachments: Vec<AttachmentView>,
    pub card: Option<CardView>,
    pub identity: Option<IdentityView>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct FolderInfo {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TotpView {
    pub code: String,
    pub seconds_remaining: u32,
    pub period: u32,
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

#[derive(Clone, Debug, Serialize)]
pub struct BackupInfo {
    pub path: String,
    pub bytes: usize,
    pub vault_name: String,
    pub vault_id: String,
    pub item_count: usize,
    pub folder_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct BackupPreview {
    pub vault_name: String,
    pub vault_id: String,
    pub vault_epoch: u64,
    pub item_count: usize,
    pub folder_count: usize,
    pub merge_possible: bool,
    pub add_count: usize,
    pub newer_count: usize,
    pub conflict_count: usize,
    pub identical_count: usize,
    pub conflict_titles: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MergeResult {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    pub conflicts: Vec<String>,
    pub warnings: Vec<String>,
    pub status: AppStatus,
}

#[derive(Clone, Debug, Serialize)]
pub struct ImportPreview {
    pub format: String,
    pub items_count: usize,
    pub folders_count: usize,
    pub warnings: Vec<String>,
    pub duplicate_hints: usize,
    pub sample_titles: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ImportSummary {
    pub imported: usize,
    pub warnings: Vec<String>,
    pub folder_name: String,
    pub status: AppStatus,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExportSummary {
    pub path: String,
    pub bytes: usize,
    pub warnings: Vec<String>,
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
        folder_id: item
            .folder_id
            .map(|id| hex_encode(id.as_bytes()))
            .unwrap_or_default(),
        updated_at: item.updated_at,
    }
}

fn transport_label(transport: &safeky_model::PasskeyTransport) -> String {
    match transport {
        safeky_model::PasskeyTransport::Usb => "usb",
        safeky_model::PasskeyTransport::Nfc => "nfc",
        safeky_model::PasskeyTransport::Ble => "ble",
        safeky_model::PasskeyTransport::Internal => "internal",
        safeky_model::PasskeyTransport::Hybrid => "hybrid",
    }
    .to_owned()
}

fn item_detail(item: &Item) -> ItemDetail {
    let mut username = String::new();
    let mut password = String::new();
    let mut url = String::new();
    let mut totp_uri = String::new();
    let mut password_history = Vec::new();
    let mut passkeys = Vec::new();
    let mut card = None;
    let mut identity = None;
    match &item.kind {
        ItemKind::Login(login) => {
            username = login.username.clone();
            password = login.password.clone();
            url = login.urls.first().cloned().unwrap_or_default();
            totp_uri = login
                .totp
                .as_ref()
                .map(safeky_export::format_otpauth)
                .unwrap_or_default();
            password_history = login
                .password_history
                .iter()
                .map(|entry| HistoryEntryView {
                    password: entry.password.clone(),
                    changed_at: entry.changed_at,
                })
                .collect();
            passkeys = login
                .passkeys
                .iter()
                .map(|passkey| PasskeyView {
                    rp_id: passkey.rp_id.clone(),
                    username: passkey.username.clone().unwrap_or_default(),
                    algorithm: passkey.algorithm,
                    sign_count: passkey.sign_count,
                    transports: passkey.transports.iter().map(transport_label).collect(),
                })
                .collect();
        }
        ItemKind::Card(data) => {
            card = Some(CardView {
                cardholder_name: data.cardholder_name.clone(),
                number: data.number.clone(),
                expiry_month: data.expiry_month,
                expiry_year: data.expiry_year,
                cvv: data.cvv.clone(),
                brand: data.brand.clone().unwrap_or_default(),
            });
        }
        ItemKind::Identity(data) => {
            identity = Some(IdentityView {
                first_name: data.first_name.clone(),
                last_name: data.last_name.clone(),
                email: data.email.clone(),
                phone: data.phone.clone(),
                address_line1: data.address_line1.clone(),
                address_line2: data.address_line2.clone().unwrap_or_default(),
                city: data.city.clone(),
                postal_code: data.postal_code.clone(),
                country: data.country.clone(),
            });
        }
        ItemKind::SecureNote => {}
    }
    let custom_fields = item
        .custom_fields
        .iter()
        .map(|field| CustomFieldView {
            name: field.name.clone(),
            value: field.value.clone(),
            hidden: field.hidden,
        })
        .collect();
    let attachments = item
        .attachments
        .iter()
        .map(|attachment| AttachmentView {
            name: attachment.name.clone(),
            size_bytes: attachment.size_bytes,
            media_type: attachment.media_type.clone().unwrap_or_default(),
        })
        .collect();
    ItemDetail {
        id: hex_encode(item.id.as_bytes()),
        title: item.title.clone(),
        kind: item_kind_label(item).to_owned(),
        username,
        password,
        url,
        notes: item.notes.clone(),
        favorite: item.favorite,
        tags: item.tags.clone(),
        folder_id: item
            .folder_id
            .map(|id| hex_encode(id.as_bytes()))
            .unwrap_or_default(),
        totp_uri,
        password_history,
        custom_fields,
        passkeys,
        attachments,
        card,
        identity,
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

fn parse_optional_totp(input: &str) -> Result<Option<Totp>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    safeky_import::parse_totp(trimmed)
        .map(Some)
        .map_err(|err| format!("TOTP ist ungültig: {err}"))
}

fn resolve_folder(unlocked: &UnlockedVault, folder_id: &str) -> Result<Option<FolderId>, String> {
    let trimmed = folder_id.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let id = FolderId::from_bytes(hex_decode_16(trimmed)?);
    if unlocked.folders().any(|folder| folder.id == id) {
        Ok(Some(id))
    } else {
        Err("Ordner nicht gefunden".into())
    }
}

/// Generate a random password using OS randomness and rejection sampling to
/// avoid modulo bias. Characters exclude visually ambiguous glyphs.
pub fn generate_password(length: usize, symbols: bool) -> Result<String, String> {
    let length = length.clamp(8, 128);
    let charset: &[u8] = if symbols {
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?"
    } else {
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    };
    let limit = (256 / charset.len()) * charset.len();
    let mut out = String::with_capacity(length);
    while out.len() < length {
        let chunk = random_array::<32>().map_err(|err| err.to_string())?;
        for byte in chunk {
            if out.len() >= length {
                break;
            }
            if (byte as usize) < limit {
                out.push(charset[(byte as usize) % charset.len()] as char);
            }
        }
    }
    Ok(out)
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
                auto_lock_minutes: settings.auto_lock_minutes,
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
            auto_lock_minutes: settings.auto_lock_minutes,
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
        self.touch_activity();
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
        self.touch_activity();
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

    #[allow(clippy::too_many_arguments)]
    pub async fn add_login(
        &self,
        title: &str,
        username: &str,
        password: &str,
        url: &str,
        notes: &str,
        totp_input: &str,
        folder_id: &str,
    ) -> Result<ItemDetail, String> {
        let title = validate_title(title)?;
        if password.is_empty() {
            return Err("Passwort darf nicht leer sein".into());
        }
        let totp = parse_optional_totp(totp_input)?;
        let now = now_secs();
        let id = ItemId::from_bytes(random_array::<16>().map_err(|err| err.to_string())?);
        let mut item = build_item(
            id,
            title,
            username.to_owned(),
            password.to_owned(),
            url.to_owned(),
            notes.to_owned(),
            ItemKind::Login(LoginData::empty()),
            now,
        );
        if let ItemKind::Login(login) = &mut item.kind {
            login.totp = totp;
        }
        self.mutate_item(|unlocked| {
            item.folder_id = resolve_folder(unlocked, folder_id)?;
            item.validate().map_err(|err| err.to_string())?;
            unlocked.add_item(item).map_err(|err| err.to_string())?;
            Ok(id)
        })
        .await
    }

    pub async fn add_note(
        &self,
        title: &str,
        notes: &str,
        folder_id: &str,
    ) -> Result<ItemDetail, String> {
        let title = validate_title(title)?;
        let now = now_secs();
        let id = ItemId::from_bytes(random_array::<16>().map_err(|err| err.to_string())?);
        let mut item = build_item(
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
            item.folder_id = resolve_folder(unlocked, folder_id)?;
            unlocked.add_item(item).map_err(|err| err.to_string())?;
            Ok(id)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_login(
        &self,
        id: &str,
        title: &str,
        username: &str,
        password: &str,
        url: &str,
        notes: &str,
        totp_input: &str,
        folder_id: &str,
    ) -> Result<ItemDetail, String> {
        let id = ItemId::from_bytes(hex_decode_16(id)?);
        let title = validate_title(title)?;
        if password.is_empty() {
            return Err("Passwort darf nicht leer sein".into());
        }
        let totp = parse_optional_totp(totp_input)?;
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let folder = resolve_folder(&session.unlocked, folder_id)?;
        let current = session
            .unlocked
            .get_item(&id)
            .ok_or("Eintrag nicht gefunden")?
            .clone();
        if !matches!(current.kind, ItemKind::Login(_)) {
            return Err("Eintrag ist kein Login".into());
        }
        let mut updated = current.clone();
        updated.title = title;
        updated.notes = notes.to_owned();
        updated.folder_id = folder;
        updated.updated_at = now_secs();
        if let ItemKind::Login(login) = &mut updated.kind {
            if login.password != password && !login.password.is_empty() {
                login.password_history.push(PasswordHistoryEntry {
                    password: login.password.clone(),
                    changed_at: current.updated_at,
                });
            }
            login.username = username.to_owned();
            login.password = password.to_owned();
            login.urls = if url.trim().is_empty() {
                Vec::new()
            } else {
                vec![url.to_owned()]
            };
            login.totp = totp;
        }
        updated.validate().map_err(|err| err.to_string())?;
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
        folder_id: &str,
    ) -> Result<ItemDetail, String> {
        let id = ItemId::from_bytes(hex_decode_16(id)?);
        let title = validate_title(title)?;
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let folder = resolve_folder(&session.unlocked, folder_id)?;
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
        updated.folder_id = folder;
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

    pub async fn list_folders(&self) -> Result<Vec<FolderInfo>, String> {
        let inner = self.inner.lock().await;
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        let mut folders: Vec<FolderInfo> = session
            .unlocked
            .folders()
            .map(|folder| FolderInfo {
                id: hex_encode(folder.id.as_bytes()),
                name: folder.name.clone(),
            })
            .collect();
        folders.sort_by_key(|folder| folder.name.to_lowercase());
        Ok(folders)
    }

    pub async fn add_folder(&self, name: &str) -> Result<FolderInfo, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("Ordnername darf nicht leer sein".into());
        }
        if name.len() > 1024 {
            return Err("Ordnername ist zu lang".into());
        }
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let folder = Folder {
            id: FolderId::from_bytes(random_array::<16>().map_err(|e| e.to_string())?),
            name: name.to_owned(),
            parent_id: None,
        };
        session
            .unlocked
            .add_folder(folder.clone())
            .map_err(|err| err.to_string())?;
        persist_session(&self.paths, session).await?;
        Ok(FolderInfo {
            id: hex_encode(folder.id.as_bytes()),
            name: folder.name,
        })
    }

    pub async fn totp_now(&self, id: &str) -> Result<TotpView, String> {
        let id = ItemId::from_bytes(hex_decode_16(id)?);
        let inner = self.inner.lock().await;
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        let item = session
            .unlocked
            .get_item(&id)
            .ok_or("Eintrag nicht gefunden")?;
        let ItemKind::Login(login) = &item.kind else {
            return Err("Eintrag ist kein Login".into());
        };
        let totp = login.totp.as_ref().ok_or("Eintrag enthält kein TOTP")?;
        let now = now_secs();
        let code = safeky_otp::totp_at(totp, now).map_err(|err| err.to_string())?;
        let seconds_remaining =
            safeky_otp::seconds_remaining(totp, now).map_err(|err| err.to_string())?;
        Ok(TotpView {
            code,
            seconds_remaining,
            period: totp.period,
        })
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
        auto_lock_minutes: u64,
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
        settings.auto_lock_minutes = auto_lock_minutes.min(1440);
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
        self.touch_activity();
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

    pub async fn export_backup_to(&self, path: &str) -> Result<BackupInfo, String> {
        let inner = self.inner.lock().await;
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        let sealed = session
            .unlocked
            .seal()
            .map_err(|err| format!("Vault versiegeln: {err}"))?;
        let bytes = sealed.to_bytes().map_err(|err| err.to_string())?;
        let target = PathBuf::from(path);
        atomic_write(&target, &bytes)?;
        Ok(BackupInfo {
            path: target.display().to_string(),
            bytes: bytes.len(),
            vault_name: session.unlocked.name().to_owned(),
            vault_id: hex_encode(session.unlocked.vault_id().as_bytes()),
            item_count: session.unlocked.items().count(),
            folder_count: session.unlocked.folders().count(),
        })
    }

    pub async fn preview_backup(
        &self,
        path: &str,
        passphrase: &str,
        recovery_code: &str,
    ) -> Result<BackupPreview, String> {
        let (_bytes, _file, backup) = unlock_backup_file(path, passphrase, recovery_code)?;
        let inner = self.inner.lock().await;
        let mut preview = BackupPreview {
            vault_name: backup.name().to_owned(),
            vault_id: hex_encode(backup.vault_id().as_bytes()),
            vault_epoch: backup.epoch(),
            item_count: backup.items().count(),
            folder_count: backup.folders().count(),
            merge_possible: inner.session.is_some(),
            add_count: 0,
            newer_count: 0,
            conflict_count: 0,
            identical_count: 0,
            conflict_titles: Vec::new(),
        };
        if let Some(session) = &inner.session {
            for item in backup.items() {
                match session.unlocked.get_item(&item.id) {
                    None => preview.add_count += 1,
                    Some(local) if local == item => preview.identical_count += 1,
                    Some(local) => {
                        if item.updated_at > local.updated_at {
                            preview.newer_count += 1;
                        } else {
                            preview.conflict_count += 1;
                        }
                        if preview.conflict_titles.len() < 8 {
                            preview.conflict_titles.push(item.title.clone());
                        }
                    }
                }
            }
        }
        Ok(preview)
    }

    /// Replace the local vault with a verified backup. Keeps the sync store
    /// when it is compatible with the restored vault keys/epoch; otherwise
    /// starts a fresh sync store for the restored vault.
    pub async fn restore_backup(
        &self,
        path: &str,
        passphrase: &str,
        recovery_code: &str,
    ) -> Result<AppStatus, String> {
        let (_bytes, file, backup_unlocked) = unlock_backup_file(path, passphrase, recovery_code)?;
        let recovery = if recovery_code.trim().is_empty() {
            None
        } else {
            Some(
                RecoveryCode::parse(recovery_code.trim())
                    .map_err(|_| "Recovery-Code ist ungültig (Format oder Prüfsumme)".to_owned())?,
            )
        };
        {
            let mut inner = self.inner.lock().await;
            inner.invite = None;
            inner.join = None;
            if let Some(session) = inner.session.take() {
                let _ = session.iroh.shutdown().await;
            }
        }
        let settings = load_settings(&self.paths)?;
        save_vault_file(&self.paths.vault_path, &file)?;
        let keys = backup_unlocked.sync_keys();
        let existing_node = if self.paths.db_path.exists() {
            let mut conn = open_db(&self.paths.db_path)?;
            SyncNode::load_sqlite(&mut conn, keys.root_key(), keys.vault_key())
                .ok()
                .filter(|node| {
                    node.vault_id() == keys.vault_id().to_bytes() && node.epoch() == keys.epoch()
                })
        } else {
            None
        };
        let node = match existing_node {
            Some(node) => node,
            None => {
                if self.paths.db_path.exists() {
                    let _ = fs::remove_file(&self.paths.db_path);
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
                for item in backup_unlocked.items() {
                    node.set_item(item).map_err(|err| err.to_string())?;
                }
                let mut conn = open_db(&self.paths.db_path)?;
                node.save_sqlite(&mut conn).map_err(|err| err.to_string())?;
                node
            }
        };
        let config = endpoint_config_from_settings(&settings)?;
        let key = transport_key(&settings)?;
        let iroh = IrohSyncNode::bind_with_key(node, config, key)
            .await
            .map_err(|err| format!("iroh-Endpunkt konnte nicht gestartet werden: {err}"))?;
        let session = Session {
            unlocked: backup_unlocked,
            iroh,
            passphrase: Zeroizing::new(passphrase.to_owned()),
            recovery,
        };
        {
            let mut inner = self.inner.lock().await;
            inner.session = Some(session);
        }
        self.touch_activity();
        self.build_status().await
    }

    /// Merge a backup into the currently unlocked vault. Identical items are
    /// skipped; differing items are only replaced when `prefer_newer` is true
    /// and the backup copy has a newer `updated_at`. Everything else is
    /// reported as a conflict and left untouched.
    pub async fn merge_backup(
        &self,
        path: &str,
        passphrase: &str,
        recovery_code: &str,
        prefer_newer: bool,
    ) -> Result<MergeResult, String> {
        let (_bytes, _file, backup) = unlock_backup_file(path, passphrase, recovery_code)?;
        let (added, updated, skipped, conflicts, warnings) = {
            let mut inner = self.inner.lock().await;
            let session = Self::require_session_mut(&mut inner)?;
            let mut warnings = Vec::new();
            let mut pending_folders: Vec<Folder> = backup.folders().cloned().collect();
            while !pending_folders.is_empty() {
                let mut progress = false;
                let mut next = Vec::new();
                for folder in pending_folders {
                    if session
                        .unlocked
                        .folders()
                        .any(|existing| existing.id == folder.id)
                    {
                        continue;
                    }
                    let parent_exists = folder
                        .parent_id
                        .is_none_or(|parent| session.unlocked.folders().any(|f| f.id == parent));
                    if parent_exists {
                        match session.unlocked.add_folder(folder) {
                            Ok(()) => progress = true,
                            Err(err) => warnings.push(format!("Ordner übersprungen: {err}")),
                        }
                    } else {
                        next.push(folder);
                    }
                }
                if !progress {
                    for folder in next {
                        let mut flattened = folder;
                        flattened.parent_id = None;
                        match session.unlocked.add_folder(flattened) {
                            Ok(()) => warnings.push(
                                "Ordner ohne auflösbaren Elternordner wurde flach übernommen."
                                    .to_owned(),
                            ),
                            Err(err) => warnings.push(format!("Ordner übersprungen: {err}")),
                        }
                    }
                    break;
                }
                pending_folders = next;
            }

            let mut added = 0usize;
            let mut updated = 0usize;
            let mut skipped = 0usize;
            let mut conflicts = Vec::new();
            let mut to_push = Vec::new();
            for item in backup.items().cloned().collect::<Vec<_>>() {
                match session.unlocked.get_item(&item.id).cloned() {
                    None => {
                        session
                            .unlocked
                            .add_item(item.clone())
                            .map_err(|err| format!("Eintrag übernehmen: {err}"))?;
                        to_push.push(item);
                        added += 1;
                    }
                    Some(local) if local == item => skipped += 1,
                    Some(local) if prefer_newer && item.updated_at > local.updated_at => {
                        session
                            .unlocked
                            .update_item(item.clone())
                            .map_err(|err| format!("Eintrag aktualisieren: {err}"))?;
                        to_push.push(item);
                        updated += 1;
                    }
                    Some(_) => {
                        let short = hex_encode(item.id.as_bytes());
                        conflicts.push(format!("{} ({})", item.title, &short[..8]));
                    }
                }
            }
            if !to_push.is_empty() {
                session
                    .iroh
                    .with_node(move |node| {
                        for item in &to_push {
                            node.set_item(item)?;
                        }
                        Ok(())
                    })
                    .await
                    .map_err(p2p_err)?;
            }
            persist_session(&self.paths, session).await?;
            (added, updated, skipped, conflicts, warnings)
        };
        let status = self.build_status().await?;
        Ok(MergeResult {
            added,
            updated,
            skipped,
            conflicts,
            warnings,
            status,
        })
    }

    pub async fn preview_import(
        &self,
        path: &str,
        format: &str,
        keyfile_path: &str,
        password: &str,
    ) -> Result<ImportPreview, String> {
        let result = parse_import_file(path, format, keyfile_path, password)?;
        let inner = self.inner.lock().await;
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        let mut seen: BTreeSet<String> = session
            .unlocked
            .items()
            .map(|item| item.title.to_lowercase())
            .collect();
        let mut duplicate_hints = 0usize;
        for item in &result.items {
            let key = item.title.to_lowercase();
            if !seen.insert(key) {
                duplicate_hints += 1;
            }
        }
        let sample_titles = result
            .items
            .iter()
            .take(8)
            .map(|item| item.title.clone())
            .collect();
        Ok(ImportPreview {
            format: format.to_owned(),
            items_count: result.items.len(),
            folders_count: result.folders.len(),
            warnings: result.warnings,
            duplicate_hints,
            sample_titles,
        })
    }

    pub async fn import_file(
        &self,
        path: &str,
        format: &str,
        keyfile_path: &str,
        password: &str,
    ) -> Result<ImportSummary, String> {
        let result = parse_import_file(path, format, keyfile_path, password)?;
        let now = now_secs();
        let folder_name = format!(
            "Import {} {}",
            format_label(format),
            safeky_export::unix_to_iso8601(now)
        );
        let (imported, warnings) = {
            let mut inner = self.inner.lock().await;
            let session = Self::require_session_mut(&mut inner)?;
            let folder_id = FolderId::from_bytes(random_array::<16>().map_err(|e| e.to_string())?);
            let folder = Folder {
                id: folder_id,
                name: folder_name.clone(),
                parent_id: None,
            };
            session
                .unlocked
                .add_folder(folder)
                .map_err(|err| format!("Import-Ordner anlegen: {err}"))?;
            let mut warnings = result.warnings;
            if !result.folders.is_empty() {
                warnings.push(format!(
                    "{} Quellordner wurden flach in den Import-Ordner übernommen.",
                    result.folders.len()
                ));
            }
            let mut to_push = Vec::new();
            for mut item in result.items {
                if session.unlocked.get_item(&item.id).is_some() {
                    warnings.push(format!(
                        "Eintrag „{}“ existiert bereits und wurde übersprungen.",
                        item.title
                    ));
                    continue;
                }
                item.folder_id = Some(folder_id);
                session
                    .unlocked
                    .add_item(item.clone())
                    .map_err(|err| format!("Eintrag importieren: {err}"))?;
                to_push.push(item);
            }
            let imported = to_push.len();
            if !to_push.is_empty() {
                session
                    .iroh
                    .with_node(move |node| {
                        for item in &to_push {
                            node.set_item(item)?;
                        }
                        Ok(())
                    })
                    .await
                    .map_err(p2p_err)?;
            }
            persist_session(&self.paths, session).await?;
            (imported, warnings)
        };
        let status = self.build_status().await?;
        Ok(ImportSummary {
            imported,
            warnings,
            folder_name,
            status,
        })
    }

    pub async fn export_plaintext(
        &self,
        path: &str,
        format: &str,
        passphrase: &str,
    ) -> Result<ExportSummary, String> {
        let (items, folders) = {
            let inner = self.inner.lock().await;
            let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
            let file = load_vault_file(&self.paths.vault_path)?;
            file.unlock(passphrase.as_bytes())
                .map_err(|_| "Passphrase ist falsch.".to_owned())?;
            (
                session.unlocked.items().cloned().collect::<Vec<_>>(),
                session.unlocked.folders().cloned().collect::<Vec<_>>(),
            )
        };
        let output = match format {
            "bitwarden-json" => safeky_export::export_bitwarden_json(&items, &folders),
            "csv" => safeky_export::export_csv(&items, &folders),
            other => return Err(format!("Unbekanntes Exportformat {other:?}")),
        }
        .map_err(|err| format!("Export fehlgeschlagen: {err}"))?;
        let target = PathBuf::from(path);
        atomic_write(&target, &output.bytes)?;
        Ok(ExportSummary {
            path: target.display().to_string(),
            bytes: output.bytes.len(),
            warnings: output.warnings,
        })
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
        self.touch_activity();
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

fn unlock_backup_file(
    path: &str,
    passphrase: &str,
    recovery_code: &str,
) -> Result<(Vec<u8>, VaultFile, UnlockedVault), String> {
    let bytes = fs::read(path).map_err(|err| format!("{path}: {err}"))?;
    let file =
        VaultFile::from_bytes(&bytes).map_err(|err| format!("Backup-Datei ist ungültig: {err}"))?;
    let unlocked = if !recovery_code.trim().is_empty() {
        let recovery = RecoveryCode::parse(recovery_code.trim())
            .map_err(|_| "Recovery-Code ist ungültig (Format oder Prüfsumme)".to_owned())?;
        file.unlock_with_recovery(&recovery)
            .map_err(|_| "Backup konnte mit dem Recovery-Code nicht entsperrt werden.".to_owned())?
    } else {
        if passphrase.is_empty() {
            return Err("Backup-Passphrase oder Recovery-Code ist erforderlich.".into());
        }
        file.unlock(passphrase.as_bytes()).map_err(|_| {
            "Backup konnte nicht entsperrt werden (falsche Passphrase oder Datei beschädigt)."
                .to_owned()
        })?
    };
    Ok((bytes, file, unlocked))
}

fn format_label(format: &str) -> &str {
    match format {
        "bitwarden-json" => "Bitwarden JSON",
        "csv" => "CSV",
        "1pux" => "1Password 1PUX",
        "kdbx" => "KeePass KDBX",
        other => other,
    }
}

fn parse_import_file(
    path: &str,
    format: &str,
    keyfile_path: &str,
    password: &str,
) -> Result<safeky_import::ImportResult, String> {
    let bytes = fs::read(path).map_err(|err| format!("{path}: {err}"))?;
    let now = now_secs();
    let result = match format {
        "bitwarden-json" => safeky_import::import_bitwarden_json(&bytes, now),
        "csv" => safeky_import::import_csv(&bytes, now),
        "1pux" => safeky_import::import_onepux(&bytes, now),
        "kdbx" => {
            let keyfile = if keyfile_path.trim().is_empty() {
                None
            } else {
                Some(fs::read(keyfile_path).map_err(|err| format!("{keyfile_path}: {err}"))?)
            };
            let password = if password.is_empty() {
                None
            } else {
                Some(password)
            };
            if password.is_none() && keyfile.is_none() {
                return Err("KDBX-Import benötigt ein Passwort oder eine Keyfile.".into());
            }
            safeky_import::import_kdbx(&bytes, password, keyfile.as_deref(), now)
        }
        other => return Err(format!("Unbekanntes Importformat {other:?}")),
    };
    result.map_err(|err| format!("Import fehlgeschlagen: {err}"))
}

pub async fn pick_open_file(
    title: &str,
    filter_name: &str,
    extensions: Vec<String>,
) -> Option<String> {
    let ext_refs: Vec<&str> = extensions.iter().map(String::as_str).collect();
    rfd::AsyncFileDialog::new()
        .set_title(title)
        .add_filter(filter_name, &ext_refs)
        .pick_file()
        .await
        .map(|handle| handle.path().display().to_string())
}

pub async fn pick_save_file(
    title: &str,
    default_name: &str,
    filter_name: &str,
    extensions: Vec<String>,
) -> Option<String> {
    let ext_refs: Vec<&str> = extensions.iter().map(String::as_str).collect();
    rfd::AsyncFileDialog::new()
        .set_title(title)
        .set_file_name(default_name)
        .add_filter(filter_name, &ext_refs)
        .save_file()
        .await
        .map(|handle| handle.path().display().to_string())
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

    #[cfg(unix)]
    #[test]
    fn unix_directories_and_sensitive_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("unix-perms");
        let paths = AppPaths::new(dir.clone()).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file = dir.join("secret.bin");
        atomic_write(&file, b"data").unwrap();
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(dir);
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
                "JBSWY3DPEHPK3PXP",
                "",
            )
            .await
            .unwrap();
        assert_eq!(login.title, "Example");
        assert!(login.totp_uri.contains("otpauth://"));
        let totp = state.totp_now(&login.id).await.unwrap();
        assert_eq!(totp.code.len(), 6);
        let generated = generate_password(20, true).unwrap();
        assert_eq!(generated.len(), 20);
        let folder = state.add_folder("Work").await.unwrap();
        assert_eq!(folder.name, "Work");
        assert_eq!(state.list_folders().await.unwrap().len(), 1);
        let note = state.add_note("Note", "hello", &folder.id).await.unwrap();
        assert_eq!(note.folder_id, folder.id);
        let updated = state
            .update_login(
                &login.id,
                "Example2",
                "alice2",
                "secret-pw2",
                "https://example.com",
                "n2",
                "",
                &folder.id,
            )
            .await
            .unwrap();
        assert_eq!(updated.title, "Example2");
        assert_eq!(updated.password_history.len(), 1);
        assert_eq!(updated.password_history[0].password, "secret-pw");
        assert_eq!(updated.folder_id, folder.id);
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
            .update_settings("Alice-PC", vec!["https://relay.example".into()], 120, 30)
            .await
            .unwrap();
        assert_eq!(status.device_name, "Alice-PC");
        assert_eq!(status.sync_interval_secs, 120);
        assert_eq!(status.auto_lock_minutes, 30);
        assert!(
            state
                .update_settings("X", vec!["not-a-url".into()], 60, 15)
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
    async fn backup_restore_merge_and_import_export() {
        let dir_a = temp_dir("backup-a");
        let dir_b = temp_dir("backup-b");
        let alice = AppState::new(AppPaths::new(dir_a.clone()).unwrap()).unwrap();
        let bob = AppState::new(AppPaths::new(dir_b.clone()).unwrap()).unwrap();
        let created = alice
            .create_vault("backup-pass-123", "Backup Vault", "Alice")
            .await
            .unwrap();
        let login = alice
            .add_login(
                "One",
                "alice",
                "pw-one",
                "https://one.example",
                "note one",
                "",
                "",
            )
            .await
            .unwrap();
        let backup1 = dir_a.join("backup1.safeky");
        let info = alice
            .export_backup_to(backup1.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(info.item_count, 1);
        assert!(info.bytes > 100);

        // Restore into a fresh app state (locked -> unlocked).
        let status = bob
            .restore_backup(backup1.to_str().unwrap(), "backup-pass-123", "")
            .await
            .unwrap();
        assert!(status.unlocked);
        assert_eq!(status.items_count, 1);
        let restored = bob.get_item(&login.id).await.unwrap();
        assert_eq!(restored.password, "pw-one");
        // Wrong backup passphrase fails and leaves state locked.
        let carol = AppState::new(AppPaths::new(temp_dir("backup-c")).unwrap()).unwrap();
        assert!(
            carol
                .restore_backup(backup1.to_str().unwrap(), "wrong-pass", "")
                .await
                .is_err()
        );
        assert!(!carol.build_status().await.unwrap().unlocked);

        // Restore rejects recovery code of another vault but accepts correct one.
        assert!(
            carol
                .restore_backup(backup1.to_str().unwrap(), "", "AAAA-BBBB")
                .await
                .is_err()
        );
        let carol_dir = temp_dir("backup-c2");
        let carol2 = AppState::new(AppPaths::new(carol_dir.clone()).unwrap()).unwrap();
        let status = carol2
            .restore_backup(backup1.to_str().unwrap(), "", &created.recovery_code)
            .await
            .unwrap();
        assert!(status.unlocked);
        assert_eq!(status.items_count, 1);

        // Local changes on Bob + new backup from Alice -> merge.
        bob.add_note("Local note", "local", "").await.unwrap();
        let preview = bob
            .preview_backup(backup1.to_str().unwrap(), "backup-pass-123", "")
            .await
            .unwrap();
        assert_eq!(preview.identical_count, 1);
        assert_eq!(preview.add_count, 0);
        let merge = bob
            .merge_backup(backup1.to_str().unwrap(), "backup-pass-123", "", false)
            .await
            .unwrap();
        assert_eq!(merge.skipped, 1);
        assert_eq!(merge.added, 0);

        // Alice edits One and adds Two; Bob merges preferring newer.
        alice
            .update_login(
                &login.id,
                "One updated",
                "alice",
                "pw-one-new",
                "https://one.example",
                "note one",
                "",
                "",
            )
            .await
            .unwrap();
        alice.add_note("Two", "second", "").await.unwrap();
        let backup2 = dir_a.join("backup2.safeky");
        alice
            .export_backup_to(backup2.to_str().unwrap())
            .await
            .unwrap();
        let preview = bob
            .preview_backup(backup2.to_str().unwrap(), "backup-pass-123", "")
            .await
            .unwrap();
        assert_eq!(preview.add_count, 1);
        assert_eq!(preview.newer_count, 1);
        assert_eq!(preview.conflict_count, 0);
        let merge = bob
            .merge_backup(backup2.to_str().unwrap(), "backup-pass-123", "", true)
            .await
            .unwrap();
        assert_eq!(merge.added, 1);
        assert_eq!(merge.updated, 1);
        assert!(merge.conflicts.is_empty());
        let updated = bob.get_item(&login.id).await.unwrap();
        assert_eq!(updated.title, "One updated");
        assert_eq!(updated.password, "pw-one-new");
        assert_eq!(bob.list_items().await.unwrap().len(), 3);

        // Merge without prefer_newer reports conflict and does not overwrite.
        let backup3 = dir_a.join("backup3.safeky");
        alice
            .update_login(
                &login.id,
                "One newer still",
                "alice",
                "pw-three",
                "https://one.example",
                "note one",
                "",
                "",
            )
            .await
            .unwrap();
        alice
            .export_backup_to(backup3.to_str().unwrap())
            .await
            .unwrap();
        let merge = bob
            .merge_backup(backup3.to_str().unwrap(), "backup-pass-123", "", false)
            .await
            .unwrap();
        assert_eq!(merge.updated, 0);
        assert_eq!(merge.conflicts.len(), 1);
        assert_eq!(
            bob.get_item(&login.id).await.unwrap().password,
            "pw-one-new"
        );

        // Plaintext export requires re-authentication.
        let export_path = dir_b.join("export.json");
        assert!(
            bob.export_plaintext(
                export_path.to_str().unwrap(),
                "bitwarden-json",
                "wrong-pass"
            )
            .await
            .is_err()
        );
        let exported = bob
            .export_plaintext(
                export_path.to_str().unwrap(),
                "bitwarden-json",
                "backup-pass-123",
            )
            .await
            .unwrap();
        assert!(exported.bytes > 10);
        let text = fs::read_to_string(&export_path).unwrap();
        assert!(text.contains("One updated"));
        let csv_path = dir_b.join("export.csv");
        let exported_csv = bob
            .export_plaintext(csv_path.to_str().unwrap(), "csv", "backup-pass-123")
            .await
            .unwrap();
        assert!(exported_csv.bytes > 10);
        let csv = fs::read_to_string(&csv_path).unwrap();
        assert!(csv.contains("One updated"));

        // Import CSV into its own folder with preview.
        let csv_in = dir_b.join("import.csv");
        fs::write(
            &csv_in,
            "name,url,username,password,note\nImported,https://imp.example,bob,pw-imp,hello\n",
        )
        .unwrap();
        let preview = bob
            .preview_import(csv_in.to_str().unwrap(), "csv", "", "")
            .await
            .unwrap();
        assert_eq!(preview.items_count, 1);
        assert_eq!(preview.sample_titles, vec!["Imported"]);
        let summary = bob
            .import_file(csv_in.to_str().unwrap(), "csv", "", "")
            .await
            .unwrap();
        assert_eq!(summary.imported, 1);
        assert!(summary.folder_name.starts_with("Import CSV "));
        let status = summary.status;
        assert_eq!(status.items_count, 4);
        let imported = bob
            .list_items()
            .await
            .unwrap()
            .into_iter()
            .find(|item| item.title == "Imported")
            .expect("imported item");
        let detail = bob.get_item(&imported.id).await.unwrap();
        assert_eq!(detail.username, "bob");
        assert_eq!(detail.password, "pw-imp");
        // Imported item lands in a new folder.
        let folders: Vec<_> = {
            let inner = bob.inner.lock().await;
            inner
                .session
                .as_ref()
                .unwrap()
                .unlocked
                .folders()
                .cloned()
                .collect()
        };
        assert!(
            folders
                .iter()
                .any(|folder| folder.name == summary.folder_name)
        );
        let folder_id = folders
            .iter()
            .find(|folder| folder.name == summary.folder_name)
            .unwrap()
            .id;
        let item_folder = {
            let inner = bob.inner.lock().await;
            let id = ItemId::from_bytes(hex_decode_16(&imported.id).unwrap());
            inner
                .session
                .as_ref()
                .unwrap()
                .unlocked
                .get_item(&id)
                .unwrap()
                .folder_id
        };
        assert_eq!(item_folder, Some(folder_id));

        // Bitwarden JSON import preview works too.
        let bw_path = dir_b.join("bw.json");
        fs::write(
            &bw_path,
            r#"{"encrypted":false,"items":[{"type":2,"name":"BW Note","notes":"n"}]}"#,
        )
        .unwrap();
        let bw_preview = bob
            .preview_import(bw_path.to_str().unwrap(), "bitwarden-json", "", "")
            .await
            .unwrap();
        assert_eq!(bw_preview.items_count, 1);

        bob.lock_session().await.unwrap();
        alice.lock_session().await.unwrap();
        carol2.lock_session().await.unwrap();
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
        let _ = fs::remove_dir_all(carol_dir);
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
        alice.add_note("Welcome", "from alice", "").await.unwrap();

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
        let bob_note = bob.add_note("From Bob", "hello alice", "").await.unwrap();
        alice
            .add_login("Site", "user", "pw", "https://example.com", "", "", "")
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
