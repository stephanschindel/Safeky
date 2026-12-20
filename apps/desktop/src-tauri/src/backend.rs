// SPDX-License-Identifier: GPL-3.0-or-later
//! Core backend state and operations for the Safeky desktop app.
//!
//! While unlocked, the app keeps one long-lived [`IrohSyncNode`] endpoint
//! alive so that the tray agent can synchronize in the background and peers
//! can reach this device at a stable endpoint id and listening address.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use safeky_crypto::aead::SymmetricKey;
use safeky_crypto::kdf::Argon2Params;
use safeky_crypto::random_array;
use safeky_model::cbor::Value;
use safeky_model::{
    AttachmentId, AttachmentRef, CardData, Folder, FolderId, IdentityData, Item, ItemId, ItemKind,
    LoginData, Passkey, PasskeyTransport, PasswordHistoryEntry, Totp,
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

const MAX_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;

fn production_params() -> Argon2Params {
    static PARAMS: OnceLock<Argon2Params> = OnceLock::new();
    *PARAMS.get_or_init(Argon2Params::calibrated)
}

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
    pub data_dir: PathBuf,
    pub vault_path: PathBuf,
    pub db_path: PathBuf,
    pub settings_path: PathBuf,
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|err| format!("{}: {err}", path.display()))
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("{}: {err}", path.display()))
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) -> Result<(), String> {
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
            data_dir,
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

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| format!("{}: {err}", parent.display()))?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|err| format!("{}: {err}", tmp.display()))?;
    // Restrict permissions before writing in case a stale temp file with wider
    // permissions already existed (Unix).
    restrict_file_permissions(&tmp)?;
    file.write_all(bytes)
        .map_err(|err| format!("{}: {err}", tmp.display()))?;
    file.sync_all()
        .map_err(|err| format!("{}: {err}", tmp.display()))?;
    drop(file);
    // `fs::rename` replaces the destination atomically on Unix and Windows.
    fs::rename(&tmp, path).map_err(|err| format!("{}: {err}", path.display()))?;
    restrict_file_permissions(path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn save_vault_file(path: &Path, file: &VaultFile) -> Result<(), String> {
    let bytes = file.to_bytes().map_err(|err| err.to_string())?;
    atomic_write(path, &bytes)
}

fn persist_unlocked_file(path: &Path, unlocked: &UnlockedVault) -> Result<(), String> {
    let sealed = unlocked
        .seal()
        .map_err(|err| format!("Vault versiegeln: {err}"))?;
    save_vault_file(path, &sealed)
}

fn load_vault_file(path: &Path) -> Result<VaultFile, String> {
    let bytes = fs::read(path).map_err(|err| format!("{}: {err}", path.display()))?;
    VaultFile::from_bytes(&bytes).map_err(|err| format!("Vault-Datei ist ungültig: {err}"))
}

fn open_db(path: &Path) -> Result<Connection, String> {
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
        let mut node = SyncNode::load_sqlite(&mut conn, keys.root_key(), keys.vault_key())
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
        // Seed folder metadata and attachment blobs that exist in the vault
        // but not yet in an older sync store (schema migration).
        for folder in unlocked.folders() {
            if node.folder(&folder.id.to_bytes()).is_none() {
                node.set_folder(folder).map_err(|err| err.to_string())?;
            }
        }
        for (id, bytes) in unlocked.attachments() {
            if node.attachment(&id.to_bytes()).is_none() {
                node.set_attachment(id.to_bytes(), bytes.to_vec())
                    .map_err(|err| err.to_string())?;
            }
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
    for folder in unlocked.folders() {
        node.set_folder(folder).map_err(|err| err.to_string())?;
    }
    for (id, bytes) in unlocked.attachments() {
        node.set_attachment(id.to_bytes(), bytes.to_vec())
            .map_err(|err| err.to_string())?;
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
    pub index: usize,
    pub credential_id: String,
    pub rp_id: String,
    pub username: String,
    pub algorithm: i64,
    pub sign_count: u32,
    pub transports: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PasskeyMetadataView {
    pub item_id: String,
    pub item_title: String,
    pub index: usize,
    pub credential_id: String,
    pub rp_id: String,
    pub username: String,
    pub user_display_name: String,
    pub user_handle: String,
    pub algorithm: i64,
    pub sign_count: u32,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct PasskeyCreateInput {
    pub origin: Option<String>,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: Vec<u8>,
    pub username: String,
    pub user_display_name: Option<String>,
    pub client_data_hash: [u8; 32],
    pub exclude_credentials: Vec<Vec<u8>>,
    pub user_verified: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PasskeyCreateOutput {
    pub item_id: String,
    pub rp_id: String,
    pub credential_id: String,
    pub user_handle: String,
    pub username: String,
    pub user_display_name: String,
    pub cose_public_key: String,
    pub auth_data: String,
    pub attestation_object: String,
}

#[derive(Clone, Debug)]
pub struct PasskeyGetInput {
    pub origin: Option<String>,
    pub rp_id: String,
    pub client_data_hash: [u8; 32],
    pub allow_credentials: Vec<Vec<u8>>,
    pub user_verified: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PasskeyGetOutput {
    pub item_id: String,
    pub rp_id: String,
    pub credential_id: String,
    pub auth_data: String,
    pub signature: String,
    pub sign_count: u32,
    pub user_handle: String,
    pub username: String,
    pub user_display_name: String,
    pub number_of_credentials: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct PasskeyStatusView {
    pub unlocked: bool,
    pub passkeys_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct AttachmentView {
    pub id: String,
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

#[derive(Clone, Serialize)]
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

impl std::fmt::Debug for ItemDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemDetail")
            .field("id", &self.id)
            .field("title", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("has_username", &!self.username.is_empty())
            .field("has_password", &!self.password.is_empty())
            .field("has_totp", &!self.totp_uri.is_empty())
            .field("notes", &"[REDACTED]")
            .field("favorite", &self.favorite)
            .field("folder_id", &self.folder_id)
            .field("password_history", &self.password_history.len())
            .field("custom_fields", &self.custom_fields.len())
            .field("passkeys", &self.passkeys.len())
            .field("attachments", &self.attachments.len())
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct FolderInfo {
    pub id: String,
    pub name: String,
    pub parent_id: String,
    pub item_count: usize,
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
    pub attachments_count: usize,
    pub warnings: Vec<String>,
    pub duplicate_hints: usize,
    pub sample_titles: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ImportSummary {
    pub imported: usize,
    pub attachments_imported: usize,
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

fn guess_media_type(name: &str) -> Option<String> {
    let extension = name.rsplit('.').next()?.to_ascii_lowercase();
    let media = match extension.as_str() {
        "txt" | "md" | "log" | "csv" => "text/plain",
        "json" => "application/json",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "zip" => "application/zip",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        _ => return None,
    };
    Some(media.to_owned())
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

fn passkey_error(err: safeky_passkey::PasskeyError) -> String {
    match err {
        safeky_passkey::PasskeyError::PasskeyNotFound => "passkey_not_found".into(),
        safeky_passkey::PasskeyError::PasskeyAlreadyExists => "passkey_already_exists".into(),
        other => format!("invalid_passkey_request: {other}"),
    }
}

fn host_matches_rp(url: &str, rp_id: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == rp_id || host.ends_with(&format!(".{rp_id}"))
}

fn origin_matches_url(url: &str, origin: &str) -> bool {
    let Some(rest) = url.strip_prefix(origin) else {
        return false;
    };
    rest.is_empty() || rest.starts_with(['/', '?', '#'])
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
                .enumerate()
                .map(|(index, passkey)| PasskeyView {
                    index,
                    credential_id: hex_encode(&passkey.credential_id),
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
            id: hex_encode(attachment.id.as_bytes()),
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
        Value::Text(_) => "[Text redacted]".to_owned(),
        Value::Bytes(bytes) => format!("[{} Bytes]", bytes.len()),
        Value::Array(values) => format!("[{} Einträge]", values.len()),
        Value::Map(entries) => format!("[Objekt mit {} Feldern]", entries.len()),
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
            .map(|item| item.title.clone())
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

fn sanitize_folder_tree(mut folders: Vec<Folder>) -> Vec<Folder> {
    let ids: BTreeSet<FolderId> = folders.iter().map(|folder| folder.id).collect();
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

async fn reconcile_vault_from_session(session: &mut Session) -> Result<(), String> {
    let (resolved, folders, attachments) = session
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
            let mut folders = Vec::new();
            for id in node.folder_ids().copied().collect::<Vec<_>>() {
                if !node.folder_conflicts(&id)?.is_empty() {
                    continue;
                }
                if let Some(folder) = node.folder_model(&id)? {
                    folders.push(folder);
                }
            }
            let mut attachments = Vec::new();
            for id in node.attachment_ids().copied().collect::<Vec<_>>() {
                let bytes = node
                    .attachment(&id)
                    .ok_or_else(|| P2pError::Format("attachment disappeared".into()))?
                    .to_vec();
                attachments.push((AttachmentId::from_bytes(id), bytes));
            }
            Ok((out, folders, attachments))
        })
        .await
        .map_err(|err| format!("Sync-Zustand lesen: {err}"))?;
    session
        .unlocked
        .replace_folders(sanitize_folder_tree(folders))
        .map_err(|err| format!("Ordner aktualisieren: {err}"))?;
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
    session
        .unlocked
        .replace_attachments(attachments)
        .map_err(|err| format!("Anhänge aktualisieren: {err}"))?;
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
            VaultFile::create(passphrase.as_bytes(), vault_name, production_params())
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
        let mut unlocked = file.unlock(passphrase.as_bytes()).map_err(|_| {
            "Vault konnte nicht entsperrt werden (falsche Passphrase oder Datei beschädigt)."
                .to_owned()
        })?;
        // Transparently re-wrap vaults that use weaker KDF parameters than the
        // calibrated production baseline.
        let target = production_params();
        let current = unlocked.kdf_params();
        if current.m_cost_kib < target.m_cost_kib
            || current.t_cost < target.t_cost
            || current.p_cost < target.p_cost
        {
            unlocked
                .change_passphrase(passphrase.as_bytes(), target)
                .map_err(|err| format!("Vault-KDF aktualisieren: {err}"))?;
            persist_unlocked_file(&self.paths.vault_path, &unlocked)?;
        }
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

    #[allow(clippy::too_many_arguments)]
    pub async fn add_card(
        &self,
        title: &str,
        cardholder_name: &str,
        number: &str,
        expiry_month: u32,
        expiry_year: u32,
        cvv: &str,
        brand: &str,
        notes: &str,
        folder_id: &str,
    ) -> Result<ItemDetail, String> {
        let title = validate_title(title)?;
        let expiry_month =
            u8::try_from(expiry_month).map_err(|_| "Ungültiger Ablaufmonat".to_owned())?;
        let expiry_year =
            u16::try_from(expiry_year).map_err(|_| "Ungültiges Ablaufjahr".to_owned())?;
        if number.trim().is_empty() {
            return Err("Kartennummer darf nicht leer sein".into());
        }
        let now = now_secs();
        let id = ItemId::from_bytes(random_array::<16>().map_err(|err| err.to_string())?);
        let brand = brand.trim();
        let mut item = build_item(
            id,
            title,
            String::new(),
            String::new(),
            String::new(),
            notes.to_owned(),
            ItemKind::Card(CardData {
                cardholder_name: cardholder_name.trim().to_owned(),
                number: number.trim().to_owned(),
                expiry_month,
                expiry_year,
                cvv: cvv.trim().to_owned(),
                brand: if brand.is_empty() {
                    None
                } else {
                    Some(brand.to_owned())
                },
            }),
            now,
        );
        self.mutate_item(|unlocked| {
            item.folder_id = resolve_folder(unlocked, folder_id)?;
            item.validate().map_err(|err| err.to_string())?;
            unlocked.add_item(item).map_err(|err| err.to_string())?;
            Ok(id)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_card(
        &self,
        id: &str,
        title: &str,
        cardholder_name: &str,
        number: &str,
        expiry_month: u32,
        expiry_year: u32,
        cvv: &str,
        brand: &str,
        notes: &str,
        folder_id: &str,
    ) -> Result<ItemDetail, String> {
        let id = ItemId::from_bytes(hex_decode_16(id)?);
        let title = validate_title(title)?;
        let expiry_month =
            u8::try_from(expiry_month).map_err(|_| "Ungültiger Ablaufmonat".to_owned())?;
        let expiry_year =
            u16::try_from(expiry_year).map_err(|_| "Ungültiges Ablaufjahr".to_owned())?;
        if number.trim().is_empty() {
            return Err("Kartennummer darf nicht leer sein".into());
        }
        let brand = brand.trim();
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let folder = resolve_folder(&session.unlocked, folder_id)?;
        let current = session
            .unlocked
            .get_item(&id)
            .ok_or("Eintrag nicht gefunden")?
            .clone();
        if !matches!(current.kind, ItemKind::Card(_)) {
            return Err("Eintrag ist keine Karte".into());
        }
        let mut updated = current;
        updated.title = title;
        updated.notes = notes.to_owned();
        updated.folder_id = folder;
        updated.updated_at = now_secs();
        updated.kind = ItemKind::Card(CardData {
            cardholder_name: cardholder_name.trim().to_owned(),
            number: number.trim().to_owned(),
            expiry_month,
            expiry_year,
            cvv: cvv.trim().to_owned(),
            brand: if brand.is_empty() {
                None
            } else {
                Some(brand.to_owned())
            },
        });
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

    #[allow(clippy::too_many_arguments)]
    pub async fn add_identity(
        &self,
        title: &str,
        first_name: &str,
        last_name: &str,
        email: &str,
        phone: &str,
        address_line1: &str,
        address_line2: &str,
        city: &str,
        postal_code: &str,
        country: &str,
        notes: &str,
        folder_id: &str,
    ) -> Result<ItemDetail, String> {
        let title = validate_title(title)?;
        let now = now_secs();
        let id = ItemId::from_bytes(random_array::<16>().map_err(|err| err.to_string())?);
        let identity = IdentityData {
            first_name: first_name.trim().to_owned(),
            last_name: last_name.trim().to_owned(),
            email: email.trim().to_owned(),
            phone: phone.trim().to_owned(),
            address_line1: address_line1.trim().to_owned(),
            address_line2: if address_line2.trim().is_empty() {
                None
            } else {
                Some(address_line2.trim().to_owned())
            },
            city: city.trim().to_owned(),
            postal_code: postal_code.trim().to_owned(),
            country: country.trim().to_owned(),
        };
        let mut item = build_item(
            id,
            title,
            String::new(),
            String::new(),
            String::new(),
            notes.to_owned(),
            ItemKind::Identity(identity),
            now,
        );
        self.mutate_item(|unlocked| {
            item.folder_id = resolve_folder(unlocked, folder_id)?;
            item.validate().map_err(|err| err.to_string())?;
            unlocked.add_item(item).map_err(|err| err.to_string())?;
            Ok(id)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_identity(
        &self,
        id: &str,
        title: &str,
        first_name: &str,
        last_name: &str,
        email: &str,
        phone: &str,
        address_line1: &str,
        address_line2: &str,
        city: &str,
        postal_code: &str,
        country: &str,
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
        if !matches!(current.kind, ItemKind::Identity(_)) {
            return Err("Eintrag ist keine Identität".into());
        }
        let mut updated = current;
        updated.title = title;
        updated.notes = notes.to_owned();
        updated.folder_id = folder;
        updated.updated_at = now_secs();
        updated.kind = ItemKind::Identity(IdentityData {
            first_name: first_name.trim().to_owned(),
            last_name: last_name.trim().to_owned(),
            email: email.trim().to_owned(),
            phone: phone.trim().to_owned(),
            address_line1: address_line1.trim().to_owned(),
            address_line2: if address_line2.trim().is_empty() {
                None
            } else {
                Some(address_line2.trim().to_owned())
            },
            city: city.trim().to_owned(),
            postal_code: postal_code.trim().to_owned(),
            country: country.trim().to_owned(),
        });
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

    #[allow(clippy::too_many_arguments)]
    pub async fn add_passkey(
        &self,
        item_id: &str,
        rp_id: &str,
        username: &str,
        credential_id_hex: &str,
        private_key_hex: &str,
        user_handle_hex: &str,
        algorithm: i64,
        sign_count: u32,
        transports: &str,
    ) -> Result<ItemDetail, String> {
        let item_id = ItemId::from_bytes(hex_decode_16(item_id)?);
        let rp_id = rp_id.trim();
        if rp_id.is_empty() {
            return Err("Relying-Party-ID darf nicht leer sein".into());
        }
        let credential_id = hex_decode(credential_id_hex)?;
        if credential_id.is_empty() {
            return Err("Credential-ID darf nicht leer sein".into());
        }
        let private_key = hex_decode(private_key_hex)?;
        if private_key.is_empty() {
            return Err("Private Key darf nicht leer sein".into());
        }
        let user_handle = {
            let raw = user_handle_hex.trim();
            if raw.is_empty() {
                None
            } else {
                Some(hex_decode(raw)?)
            }
        };
        let mut transports_parsed = Vec::new();
        for raw in transports.split([',', ' ', ';']) {
            let name = raw.trim().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            let transport = match name.as_str() {
                "usb" => PasskeyTransport::Usb,
                "nfc" => PasskeyTransport::Nfc,
                "ble" => PasskeyTransport::Ble,
                "internal" => PasskeyTransport::Internal,
                "hybrid" => PasskeyTransport::Hybrid,
                other => return Err(format!("Unbekannter Passkey-Transport {other:?}")),
            };
            if !transports_parsed.contains(&transport) {
                transports_parsed.push(transport);
            }
        }
        let passkey = Passkey {
            credential_id,
            rp_id: rp_id.to_owned(),
            user_handle,
            username: if username.trim().is_empty() {
                None
            } else {
                Some(username.trim().to_owned())
            },
            user_display_name: None,
            private_key,
            algorithm,
            sign_count,
            transports: transports_parsed,
            aaguid: None,
            backup_eligible: false,
            backup_state: false,
            created_at: Some(now_secs()),
        };
        passkey.validate().map_err(|err| err.to_string())?;
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let current = session
            .unlocked
            .get_item(&item_id)
            .ok_or("Eintrag nicht gefunden")?
            .clone();
        let mut updated = current;
        let ItemKind::Login(login) = &mut updated.kind else {
            return Err("Passkeys können nur bei Logins gespeichert werden".into());
        };
        login.passkeys.push(passkey);
        updated.updated_at = now_secs();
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

    pub async fn remove_passkey(&self, item_id: &str, index: usize) -> Result<ItemDetail, String> {
        let item_id = ItemId::from_bytes(hex_decode_16(item_id)?);
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let current = session
            .unlocked
            .get_item(&item_id)
            .ok_or("Eintrag nicht gefunden")?
            .clone();
        let mut updated = current;
        let ItemKind::Login(login) = &mut updated.kind else {
            return Err("Passkeys können nur bei Logins gespeichert werden".into());
        };
        if index >= login.passkeys.len() {
            return Err("Passkey nicht gefunden".into());
        }
        login.passkeys.remove(index);
        updated.updated_at = now_secs();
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

    // -----------------------------------------------------------------------
    // Native passkey provider (Windows plugin / macOS credential provider)
    // -----------------------------------------------------------------------

    pub async fn passkey_status(&self) -> Result<PasskeyStatusView, String> {
        let inner = self.inner.lock().await;
        let Some(session) = inner.session.as_ref() else {
            return Ok(PasskeyStatusView {
                unlocked: false,
                passkeys_count: 0,
            });
        };
        let passkeys_count = session
            .unlocked
            .items()
            .filter_map(|item| match &item.kind {
                ItemKind::Login(login) => Some(login.passkeys.len()),
                _ => None,
            })
            .sum();
        Ok(PasskeyStatusView {
            unlocked: true,
            passkeys_count,
        })
    }

    pub async fn list_passkeys(
        &self,
        rp_id: Option<&str>,
    ) -> Result<Vec<PasskeyMetadataView>, String> {
        let filter = match rp_id {
            Some(raw) if !raw.trim().is_empty() => {
                Some(safeky_passkey::validate_rp_id(raw).map_err(passkey_error)?)
            }
            _ => None,
        };
        let inner = self.inner.lock().await;
        let session = inner
            .session
            .as_ref()
            .ok_or_else(|| "vault_locked".to_owned())?;
        let mut out = Vec::new();
        for item in session.unlocked.items() {
            let ItemKind::Login(login) = &item.kind else {
                continue;
            };
            for (index, passkey) in login.passkeys.iter().enumerate() {
                if filter
                    .as_deref()
                    .is_some_and(|expected| passkey.rp_id != expected)
                {
                    continue;
                }
                out.push(PasskeyMetadataView {
                    item_id: hex_encode(item.id.as_bytes()),
                    item_title: item.title.clone(),
                    index,
                    credential_id: hex_encode(&passkey.credential_id),
                    rp_id: passkey.rp_id.clone(),
                    username: passkey.username.clone().unwrap_or_default(),
                    user_display_name: passkey.user_display_name.clone().unwrap_or_default(),
                    user_handle: hex_encode(passkey.user_handle.as_deref().unwrap_or(&[])),
                    algorithm: passkey.algorithm,
                    sign_count: passkey.sign_count,
                    transports: passkey.transports.iter().map(transport_label).collect(),
                    backup_eligible: passkey.backup_eligible,
                    backup_state: passkey.backup_state,
                    created_at: passkey.created_at,
                });
            }
        }
        out.sort_by(|left, right| {
            left.rp_id
                .cmp(&right.rp_id)
                .then_with(|| left.username.cmp(&right.username))
                .then_with(|| left.credential_id.cmp(&right.credential_id))
        });
        Ok(out)
    }

    pub async fn passkey_create(
        &self,
        input: PasskeyCreateInput,
    ) -> Result<PasskeyCreateOutput, String> {
        if !input.user_verified {
            return Err("user_verification_required".into());
        }
        let rp_id = safeky_passkey::validate_rp_id(&input.rp_id).map_err(passkey_error)?;
        let origin_string = match input.origin.as_deref() {
            Some(origin) => {
                let (origin, rp) =
                    safeky_passkey::validate_origin_for_rp_id(origin, &rp_id).map_err(passkey_error)?;
                if rp != rp_id {
                    return Err("invalid_passkey_request: RP ID mismatch".into());
                }
                origin
            }
            None => format!("https://{rp_id}"),
        };
        let username = input.username.trim().to_owned();
        let now = now_secs();
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner).map_err(|_| "vault_locked".to_owned())?;
        if input.exclude_credentials.iter().any(|excluded| {
            session.unlocked.items().any(|item| match &item.kind {
                ItemKind::Login(login) => login.passkeys.iter().any(|passkey| {
                    passkey.rp_id == rp_id && &passkey.credential_id == excluded
                }),
                _ => false,
            })
        }) {
            return Err("passkey_already_exists".into());
        }
        let created = safeky_passkey::create_credential(
            &safeky_passkey::CreateRequest {
                rp_id: rp_id.clone(),
                rp_name: input.rp_name.clone(),
                user_handle: input.user_handle.clone(),
                username: username.clone(),
                user_display_name: input.user_display_name.clone(),
                client_data_hash: input.client_data_hash,
                user_verified: true,
            },
            now,
        )
        .map_err(passkey_error)?;
        let existing_id = session.unlocked.items().find_map(|item| {
            let ItemKind::Login(login) = &item.kind else {
                return None;
            };
            if login.username != username {
                return None;
            }
            let matches = if input.origin.is_some() {
                login
                    .urls
                    .iter()
                    .any(|url| origin_matches_url(url, &origin_string))
            } else {
                login
                    .passkeys
                    .iter()
                    .any(|passkey| passkey.rp_id == rp_id)
                    || login
                        .urls
                        .iter()
                        .any(|url| host_matches_rp(url, &rp_id))
            };
            matches.then_some(item.id)
        });
        let existed = existing_id.is_some();
        let (item_id, mut item) = if let Some(id) = existing_id {
            let mut item = session
                .unlocked
                .get_item(&id)
                .cloned()
                .ok_or("Eintrag nicht gefunden")?;
            let ItemKind::Login(login) = &mut item.kind else {
                return Err("Passkeys können nur bei Logins gespeichert werden".into());
            };
            if login.passkeys.len() >= 64 {
                return Err("invalid_passkey_request: too many passkeys on item".into());
            }
            login.passkeys.push(created.passkey.clone());
            (id, item)
        } else {
            let id = ItemId::from_bytes(
                random_array::<16>().map_err(|err| format!("RNG: {err}"))?,
            );
            let title = input
                .rp_name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .unwrap_or(&rp_id)
                .to_owned();
            let item = Item {
                id,
                title,
                folder_id: None,
                favorite: false,
                notes: String::new(),
                tags: Vec::new(),
                created_at: now,
                updated_at: now,
                kind: ItemKind::Login(LoginData {
                    username: username.clone(),
                    password: String::new(),
                    urls: vec![origin_string],
                    totp: None,
                    passkeys: vec![created.passkey.clone()],
                    password_history: Vec::new(),
                }),
                custom_fields: Vec::new(),
                attachments: Vec::new(),
            };
            (id, item)
        };
        item.updated_at = now;
        item.validate()
            .map_err(|err| format!("invalid_passkey_request: {err}"))?;
        if existed {
            session
                .unlocked
                .update_item(item.clone())
                .map_err(|err| format!("invalid_passkey_request: {err}"))?;
        } else {
            session
                .unlocked
                .add_item(item.clone())
                .map_err(|err| format!("invalid_passkey_request: {err}"))?;
        }
        let item_for_node = item;
        session
            .iroh
            .with_node(move |node| node.set_item(&item_for_node))
            .await
            .map_err(p2p_err)?;
        persist_session(&self.paths, session).await?;
        Ok(PasskeyCreateOutput {
            item_id: hex_encode(item_id.as_bytes()),
            rp_id,
            credential_id: hex_encode(&created.passkey.credential_id),
            user_handle: hex_encode(created.passkey.user_handle.as_deref().unwrap_or(&[])),
            username: created.passkey.username.clone().unwrap_or_default(),
            user_display_name: created.passkey.user_display_name.clone().unwrap_or_default(),
            cose_public_key: hex_encode(&created.cose_public_key),
            auth_data: hex_encode(&created.auth_data),
            attestation_object: hex_encode(&created.attestation_object),
        })
    }

    pub async fn passkey_get(&self, input: PasskeyGetInput) -> Result<PasskeyGetOutput, String> {
        if !input.user_verified {
            return Err("user_verification_required".into());
        }
        let rp_id = safeky_passkey::validate_rp_id(&input.rp_id).map_err(passkey_error)?;
        if let Some(origin) = input.origin.as_deref() {
            let (_, rp) =
                safeky_passkey::validate_origin_for_rp_id(origin, &rp_id).map_err(passkey_error)?;
            if rp != rp_id {
                return Err("invalid_passkey_request: RP ID mismatch".into());
            }
        }
        let now = now_secs();
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner).map_err(|_| "vault_locked".to_owned())?;
        let mut candidates: Vec<(ItemId, usize)> = Vec::new();
        for item in session.unlocked.items() {
            let ItemKind::Login(login) = &item.kind else {
                continue;
            };
            for (index, passkey) in login.passkeys.iter().enumerate() {
                if passkey.rp_id == rp_id
                    && (input.allow_credentials.is_empty()
                        || input
                            .allow_credentials
                            .iter()
                            .any(|allowed| allowed == &passkey.credential_id))
                {
                    candidates.push((item.id, index));
                }
            }
        }
        candidates.sort_by(|left, right| {
            left.0
                .as_bytes()
                .cmp(right.0.as_bytes())
                .then_with(|| left.1.cmp(&right.1))
        });
        let number_of_credentials = u32::try_from(candidates.len()).unwrap_or(u32::MAX);
        let (item_id, index) = candidates.into_iter().next().ok_or("passkey_not_found")?;
        let mut item = session
            .unlocked
            .get_item(&item_id)
            .cloned()
            .ok_or("Eintrag nicht gefunden")?;
        let assertion = {
            let ItemKind::Login(login) = &mut item.kind else {
                return Err("Passkeys können nur bei Logins gespeichert werden".into());
            };
            let passkey = login
                .passkeys
                .get_mut(index)
                .ok_or("passkey_not_found")?;
            safeky_passkey::sign_assertion(
                passkey,
                &safeky_passkey::GetRequest {
                    rp_id: rp_id.clone(),
                    client_data_hash: input.client_data_hash,
                    allow_credentials: input.allow_credentials.clone(),
                    user_verified: true,
                },
            )
            .map_err(passkey_error)?
        };
        item.updated_at = now;
        item.validate()
            .map_err(|err| format!("invalid_passkey_request: {err}"))?;
        session
            .unlocked
            .update_item(item.clone())
            .map_err(|err| format!("invalid_passkey_request: {err}"))?;
        let item_for_node = item;
        session
            .iroh
            .with_node(move |node| node.set_item(&item_for_node))
            .await
            .map_err(p2p_err)?;
        persist_session(&self.paths, session).await?;
        Ok(PasskeyGetOutput {
            item_id: hex_encode(item_id.as_bytes()),
            rp_id: assertion.rp_id,
            credential_id: hex_encode(&assertion.credential_id),
            auth_data: hex_encode(&assertion.auth_data),
            signature: hex_encode(&assertion.signature),
            sign_count: assertion.sign_count,
            user_handle: hex_encode(assertion.user_handle.as_deref().unwrap_or(&[])),
            username: assertion.username.unwrap_or_default(),
            user_display_name: assertion.user_display_name.unwrap_or_default(),
            number_of_credentials,
        })
    }

    pub async fn add_attachment(
        &self,
        item_id: &str,
        source_path: &str,
    ) -> Result<ItemDetail, String> {
        let item_id = ItemId::from_bytes(hex_decode_16(item_id)?);
        let path = PathBuf::from(source_path);
        let metadata = fs::metadata(&path).map_err(|err| format!("{}: {err}", path.display()))?;
        if !metadata.is_file() {
            return Err("Anhang muss eine Datei sein".into());
        }
        if metadata.len() > MAX_ATTACHMENT_BYTES as u64 {
            return Err("Anhang ist zu groß (max. 16 MiB pro Datei)".into());
        }
        let bytes = fs::read(&path).map_err(|err| format!("{}: {err}", path.display()))?;
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err("Anhang ist zu groß (max. 16 MiB pro Datei)".into());
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("attachment")
            .trim()
            .to_owned();
        if name.is_empty() || name.len() > 1024 {
            return Err("Dateiname ist ungültig (max. 1024 Bytes)".into());
        }
        let media_type = guess_media_type(&name);
        let attachment_id =
            AttachmentId::from_bytes(random_array::<16>().map_err(|err| err.to_string())?);
        let reference = AttachmentRef {
            id: attachment_id,
            name,
            size_bytes: bytes.len() as u64,
            media_type,
        };
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let existing_total: usize = session
            .unlocked
            .attachments()
            .map(|(_, blob)| blob.len())
            .sum();
        if existing_total.saturating_add(bytes.len()) > MAX_TOTAL_ATTACHMENT_BYTES {
            return Err(
                "Gesamtanhangsgröße überschreitet 64 MiB; bitte zuerst Anhänge entfernen.".into(),
            );
        }
        let current = session
            .unlocked
            .get_item(&item_id)
            .ok_or("Eintrag nicht gefunden")?
            .clone();
        let mut updated = current;
        updated.attachments.push(reference);
        updated.updated_at = now_secs();
        updated.validate().map_err(|err| err.to_string())?;
        session
            .unlocked
            .update_item(updated.clone())
            .map_err(|err| err.to_string())?;
        session
            .unlocked
            .put_attachment(attachment_id, bytes.clone());
        let item_for_node = updated.clone();
        session
            .iroh
            .with_node(move |node| {
                node.set_attachment(attachment_id.to_bytes(), bytes)?;
                node.set_item(&item_for_node)
            })
            .await
            .map_err(p2p_err)?;
        persist_session(&self.paths, session).await?;
        Ok(item_detail(&updated))
    }

    pub async fn remove_attachment(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<ItemDetail, String> {
        let item_id = ItemId::from_bytes(hex_decode_16(item_id)?);
        let attachment_id = AttachmentId::from_bytes(hex_decode_16(attachment_id)?);
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let current = session
            .unlocked
            .get_item(&item_id)
            .ok_or("Eintrag nicht gefunden")?
            .clone();
        let mut updated = current;
        let before = updated.attachments.len();
        updated
            .attachments
            .retain(|attachment| attachment.id != attachment_id);
        if updated.attachments.len() == before {
            return Err("Anhang nicht gefunden".into());
        }
        updated.updated_at = now_secs();
        updated.validate().map_err(|err| err.to_string())?;
        session
            .unlocked
            .update_item(updated.clone())
            .map_err(|err| err.to_string())?;
        session.unlocked.remove_attachment(&attachment_id);
        session
            .iroh
            .with_node(|node| {
                node.remove_attachment(&attachment_id.to_bytes());
                node.set_item(&updated)
            })
            .await
            .map_err(p2p_err)?;
        persist_session(&self.paths, session).await?;
        Ok(item_detail(&updated))
    }

    pub async fn download_attachment(
        &self,
        item_id: &str,
        attachment_id: &str,
        target_path: &str,
    ) -> Result<u64, String> {
        let item_id = ItemId::from_bytes(hex_decode_16(item_id)?);
        let attachment_id = AttachmentId::from_bytes(hex_decode_16(attachment_id)?);
        let inner = self.inner.lock().await;
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        let item = session
            .unlocked
            .get_item(&item_id)
            .ok_or("Eintrag nicht gefunden")?;
        if !item
            .attachments
            .iter()
            .any(|attachment| attachment.id == attachment_id)
        {
            return Err("Anhang nicht gefunden".into());
        }
        let bytes = session
            .unlocked
            .attachment(&attachment_id)
            .ok_or("Anhang ist lokal nicht gespeichert (bitte synchronisieren)")?;
        let target = PathBuf::from(target_path);
        atomic_write(&target, bytes)?;
        Ok(bytes.len() as u64)
    }

    pub async fn list_folders(&self) -> Result<Vec<FolderInfo>, String> {
        let inner = self.inner.lock().await;
        let session = inner.session.as_ref().ok_or("Vault ist gesperrt")?;
        let items: Vec<&Item> = session.unlocked.items().collect();
        let mut folders: Vec<FolderInfo> = session
            .unlocked
            .folders()
            .map(|folder| FolderInfo {
                id: hex_encode(folder.id.as_bytes()),
                name: folder.name.clone(),
                parent_id: folder
                    .parent_id
                    .map(|id| hex_encode(id.as_bytes()))
                    .unwrap_or_default(),
                item_count: items
                    .iter()
                    .filter(|item| item.folder_id == Some(folder.id))
                    .count(),
            })
            .collect();
        folders.sort_by_key(|folder| folder.name.to_lowercase());
        Ok(folders)
    }

    pub async fn add_folder(&self, name: &str, parent_id: &str) -> Result<FolderInfo, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("Ordnername darf nicht leer sein".into());
        }
        if name.len() > 1024 {
            return Err("Ordnername ist zu lang".into());
        }
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let parent = resolve_folder(&session.unlocked, parent_id)?;
        let folder = Folder {
            id: FolderId::from_bytes(random_array::<16>().map_err(|e| e.to_string())?),
            name: name.to_owned(),
            parent_id: parent,
        };
        session
            .unlocked
            .add_folder(folder.clone())
            .map_err(|err| err.to_string())?;
        session
            .iroh
            .with_node(|node| node.set_folder(&folder))
            .await
            .map_err(p2p_err)?;
        persist_session(&self.paths, session).await?;
        Ok(FolderInfo {
            id: hex_encode(folder.id.as_bytes()),
            name: folder.name,
            parent_id: folder
                .parent_id
                .map(|id| hex_encode(id.as_bytes()))
                .unwrap_or_default(),
            item_count: 0,
        })
    }

    pub async fn update_folder(
        &self,
        id: &str,
        name: &str,
        parent_id: &str,
    ) -> Result<FolderInfo, String> {
        let id = FolderId::from_bytes(hex_decode_16(id)?);
        let name = name.trim();
        if name.is_empty() {
            return Err("Ordnername darf nicht leer sein".into());
        }
        if name.len() > 1024 {
            return Err("Ordnername ist zu lang".into());
        }
        let mut inner = self.inner.lock().await;
        let session = Self::require_session_mut(&mut inner)?;
        let parent = resolve_folder(&session.unlocked, parent_id)?;
        let existing = session
            .unlocked
            .get_folder(&id)
            .cloned()
            .ok_or("Ordner nicht gefunden")?;
        let folder = Folder {
            id,
            name: name.to_owned(),
            parent_id: parent,
        };
        session
            .unlocked
            .update_folder(folder.clone())
            .map_err(|err| err.to_string())?;
        session
            .iroh
            .with_node(|node| node.set_folder(&folder))
            .await
            .map_err(p2p_err)?;
        persist_session(&self.paths, session).await?;
        let item_count = session
            .unlocked
            .items()
            .filter(|item| item.folder_id == Some(existing.id))
            .count();
        Ok(FolderInfo {
            id: hex_encode(folder.id.as_bytes()),
            name: folder.name,
            parent_id: folder
                .parent_id
                .map(|id| hex_encode(id.as_bytes()))
                .unwrap_or_default(),
            item_count,
        })
    }

    pub async fn delete_folder(&self, id: &str) -> Result<AppStatus, String> {
        let id = FolderId::from_bytes(hex_decode_16(id)?);
        {
            let mut inner = self.inner.lock().await;
            let session = Self::require_session_mut(&mut inner)?;
            if session
                .unlocked
                .folders()
                .any(|folder| folder.parent_id == Some(id))
            {
                return Err(
                    "Ordner enthält noch Unterordner; bitte zuerst verschieben oder löschen."
                        .into(),
                );
            }
            let mut updated_items = Vec::new();
            for item in session.unlocked.items().cloned().collect::<Vec<_>>() {
                if item.folder_id == Some(id) {
                    let mut changed = item;
                    changed.folder_id = None;
                    changed.updated_at = now_secs();
                    changed.validate().map_err(|err| err.to_string())?;
                    session
                        .unlocked
                        .update_item(changed.clone())
                        .map_err(|err| err.to_string())?;
                    updated_items.push(changed);
                }
            }
            session
                .unlocked
                .remove_folder(&id)
                .map_err(|err| err.to_string())?;
            session
                .iroh
                .with_node(move |node| {
                    for item in &updated_items {
                        node.set_item(item)?;
                    }
                    node.delete_folder(&id.to_bytes())
                })
                .await
                .map_err(p2p_err)?;
            persist_session(&self.paths, session).await?;
        }
        self.build_status().await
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
                    production_params(),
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

    pub async fn join_confirm(&self, sas: &str) -> Result<JoinFinishResult, String> {
        let mut flow = {
            let mut inner = self.inner.lock().await;
            inner.join.take().ok_or("Kein Pairing-Join aktiv.")?
        };
        let pending = flow.pending.take().ok_or("Pairing-Join ist nicht bereit")?;
        if sas.trim() != pending.sas() {
            flow.pending = Some(pending);
            let mut inner = self.inner.lock().await;
            inner.join = Some(flow);
            return Err(
                "SAS stimmt nicht überein. Bitte die 8 Ziffern vom Bestandsgerät eingeben.".into(),
            );
        }
        let joined = pending
            .finish_waiting(Duration::from_secs(120))
            .await
            .map_err(|err| format!("Pairing konnte nicht abgeschlossen werden: {err}"))?;
        let (items, folders, attachments) = joined
            .node
            .with_node(|node| {
                let mut folders = Vec::new();
                for id in node.folder_ids().copied().collect::<Vec<_>>() {
                    if !node.folder_conflicts(&id)?.is_empty() {
                        continue;
                    }
                    if let Some(folder) = node.folder_model(&id)? {
                        folders.push(folder);
                    }
                }
                let mut attachments = Vec::new();
                for id in node.attachment_ids().copied().collect::<Vec<_>>() {
                    if let Some(bytes) = node.attachment(&id) {
                        attachments.push((AttachmentId::from_bytes(id), bytes.to_vec()));
                    }
                }
                Ok((node.resolved_items()?, folders, attachments))
            })
            .await
            .map_err(|err| format!("Snapshot konnte nicht gelesen werden: {err}"))?;
        let (file, recovery) = VaultFile::from_paired_with_attachments(
            flow.passphrase.as_bytes(),
            &flow.vault_name,
            VaultId::from_bytes(joined.material.vault_id),
            joined.material.epoch,
            joined.material.root_key.clone(),
            joined.material.vault_key.clone(),
            items,
            attachments,
            production_params(),
        )
        .map_err(|err| format!("Lokalen Vault erstellen: {err}"))?;
        save_vault_file(&self.paths.vault_path, &file)?;
        // Folders are stored in vault metadata rather than passed to
        // `from_paired_with_attachments`; apply them to the unlocked vault
        // immediately after verifying the fresh container.
        let mut unlocked = file
            .unlock(flow.passphrase.as_bytes())
            .map_err(|err| format!("Neuen Vault entsperren: {err}"))?;
        unlocked
            .replace_folders(sanitize_folder_tree(folders))
            .map_err(|err| format!("Ordner übernehmen: {err}"))?;
        persist_unlocked_file(&self.paths.vault_path, &unlocked)?;
        {
            let mut conn = open_db(&self.paths.db_path)?;
            joined
                .node
                .with_node(|node| node.save_sqlite(&mut conn))
                .await
                .map_err(|err| format!("Sync-Store speichern: {err}"))?;
        }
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
                for folder in backup_unlocked.folders() {
                    node.set_folder(folder).map_err(|err| err.to_string())?;
                }
                for (id, bytes) in backup_unlocked.attachments() {
                    node.set_attachment(id.to_bytes(), bytes.to_vec())
                        .map_err(|err| err.to_string())?;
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
            let mut added_folders: Vec<Folder> = Vec::new();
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
                        match session.unlocked.add_folder(folder.clone()) {
                            Ok(()) => {
                                added_folders.push(folder);
                                progress = true;
                            }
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
                        match session.unlocked.add_folder(flattened.clone()) {
                            Ok(()) => {
                                added_folders.push(flattened);
                                warnings.push(
                                    "Ordner ohne auflösbaren Elternordner wurde flach übernommen."
                                        .to_owned(),
                                );
                            }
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
            let mut attachment_blobs: Vec<(AttachmentId, Vec<u8>)> = Vec::new();
            for item in session.unlocked.items().cloned().collect::<Vec<_>>() {
                for reference in &item.attachments {
                    let Some(bytes) = backup.attachment(&reference.id) else {
                        warnings.push(format!(
                            "Anhang „{}“ fehlt im Backup und wurde übersprungen.",
                            reference.name
                        ));
                        continue;
                    };
                    match session.unlocked.attachment(&reference.id) {
                        None => {
                            session
                                .unlocked
                                .put_attachment(reference.id, bytes.to_vec());
                            attachment_blobs.push((reference.id, bytes.to_vec()));
                        }
                        Some(existing) if existing != bytes => warnings.push(format!(
                            "Anhang „{}“ unterscheidet sich vom lokalen Anhang; lokal behalten.",
                            reference.name
                        )),
                        Some(_) => {}
                    }
                }
            }
            if !to_push.is_empty() || !added_folders.is_empty() || !attachment_blobs.is_empty() {
                session
                    .iroh
                    .with_node(move |node| {
                        for folder in &added_folders {
                            node.set_folder(folder)?;
                        }
                        for (id, bytes) in &attachment_blobs {
                            node.set_attachment(id.to_bytes(), bytes.to_vec())?;
                        }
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
            attachments_count: result.attachments.len(),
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
        let (imported, attachments_imported, warnings) = {
            let mut inner = self.inner.lock().await;
            let session = Self::require_session_mut(&mut inner)?;
            let existing_attachments: usize = session
                .unlocked
                .attachments()
                .map(|(_, blob)| blob.len())
                .sum();
            let imported_attachments: usize = result
                .attachments
                .iter()
                .map(|attachment| attachment.bytes.len())
                .sum();
            if existing_attachments.saturating_add(imported_attachments)
                > MAX_TOTAL_ATTACHMENT_BYTES
            {
                return Err(
                    "Import würde das Gesamtlimit von 64 MiB für Anhänge überschreiten.".into(),
                );
            }
            let folder_id = FolderId::from_bytes(random_array::<16>().map_err(|e| e.to_string())?);
            let folder = Folder {
                id: folder_id,
                name: folder_name.clone(),
                parent_id: None,
            };
            session
                .unlocked
                .add_folder(folder.clone())
                .map_err(|err| format!("Import-Ordner anlegen: {err}"))?;
            let mut created_folders = vec![folder];
            let mut warnings = result.warnings;
            let source_folder_ids: BTreeSet<FolderId> =
                result.folders.iter().map(|source| source.id).collect();
            let mut folder_map: BTreeMap<FolderId, FolderId> = BTreeMap::new();
            let mut pending = result.folders;
            while !pending.is_empty() {
                let mut next = Vec::new();
                let mut created_any = false;
                for source in pending {
                    let parent = match source.parent_id {
                        None => Some(folder_id),
                        Some(parent) => {
                            if let Some(mapped) = folder_map.get(&parent) {
                                Some(*mapped)
                            } else if !source_folder_ids.contains(&parent) {
                                warnings.push(format!(
                                    "Quellordner „{}“: Elternordner fehlt, direkt unter Import-Ordner einsortiert.",
                                    source.name
                                ));
                                Some(folder_id)
                            } else {
                                None
                            }
                        }
                    };
                    let Some(parent) = parent else {
                        next.push(source);
                        continue;
                    };
                    let new_id =
                        FolderId::from_bytes(random_array::<16>().map_err(|e| e.to_string())?);
                    let new_folder = Folder {
                        id: new_id,
                        name: source.name,
                        parent_id: Some(parent),
                    };
                    match session.unlocked.add_folder(new_folder.clone()) {
                        Ok(()) => {
                            folder_map.insert(source.id, new_id);
                            created_folders.push(new_folder);
                            created_any = true;
                        }
                        Err(err) => warnings.push(format!("Quellordner übersprungen: {err}")),
                    }
                }
                if !created_any && !next.is_empty() {
                    for source in next {
                        let new_id =
                            FolderId::from_bytes(random_array::<16>().map_err(|e| e.to_string())?);
                        let new_folder = Folder {
                            id: new_id,
                            name: source.name,
                            parent_id: Some(folder_id),
                        };
                        match session.unlocked.add_folder(new_folder.clone()) {
                            Ok(()) => {
                                warnings.push(format!(
                                    "Quellordner „{}“ flach unter Import-Ordner einsortiert.",
                                    new_folder.name
                                ));
                                created_folders.push(new_folder);
                            }
                            Err(err) => warnings.push(format!("Quellordner übersprungen: {err}")),
                        }
                    }
                    pending = Vec::new();
                } else {
                    pending = next;
                }
            }

            let attachment_blobs: BTreeMap<AttachmentId, Vec<u8>> = result
                .attachments
                .into_iter()
                .map(|attachment| (attachment.id, attachment.bytes))
                .collect();
            let mut used_attachments: BTreeMap<AttachmentId, Vec<u8>> = BTreeMap::new();
            let mut to_push = Vec::new();
            for mut item in result.items {
                if session.unlocked.get_item(&item.id).is_some() {
                    warnings.push(format!(
                        "Eintrag „{}“ existiert bereits und wurde übersprungen.",
                        item.title
                    ));
                    continue;
                }
                item.folder_id = Some(
                    item.folder_id
                        .and_then(|source| folder_map.get(&source).copied())
                        .unwrap_or(folder_id),
                );
                for reference in &item.attachments {
                    if let Some(bytes) = attachment_blobs.get(&reference.id) {
                        used_attachments.insert(reference.id, bytes.clone());
                    }
                }
                session
                    .unlocked
                    .add_item(item.clone())
                    .map_err(|err| format!("Eintrag importieren: {err}"))?;
                to_push.push(item);
            }
            for (id, bytes) in &used_attachments {
                session.unlocked.put_attachment(*id, bytes.clone());
            }
            let attachments_imported = used_attachments.len();
            let imported = to_push.len();
            session
                .iroh
                .with_node(move |node| {
                    for folder in &created_folders {
                        node.set_folder(folder)?;
                    }
                    for (id, bytes) in &used_attachments {
                        node.set_attachment(id.to_bytes(), bytes.to_vec())?;
                    }
                    for item in &to_push {
                        node.set_item(item)?;
                    }
                    Ok(())
                })
                .await
                .map_err(p2p_err)?;
            persist_session(&self.paths, session).await?;
            (imported, attachments_imported, warnings)
        };
        let status = self.build_status().await?;
        Ok(ImportSummary {
            imported,
            attachments_imported,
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
                    production_params(),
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
    const MAX_IMPORT_FILE_BYTES: u64 = 320 * 1024 * 1024;
    let metadata = fs::metadata(path).map_err(|err| format!("{path}: {err}"))?;
    if metadata.len() > MAX_IMPORT_FILE_BYTES {
        return Err("Importdatei ist zu groß (max. 320 MiB)".into());
    }
    let bytes = fs::read(path).map_err(|err| format!("{path}: {err}"))?;
    let now = now_secs();
    let result = match format {
        "bitwarden-json" => {
            let password = if password.is_empty() {
                None
            } else {
                Some(password)
            };
            safeky_import::import_bitwarden_json_with_password(&bytes, password, now)
        }
        "csv" => safeky_import::import_csv(&bytes, now),
        "1pux" => safeky_import::import_onepux(&bytes, now),
        "kdbx" => {
            let keyfile = if keyfile_path.trim().is_empty() {
                None
            } else {
                let metadata =
                    fs::metadata(keyfile_path).map_err(|err| format!("{keyfile_path}: {err}"))?;
                if metadata.len() > 320 * 1024 * 1024 {
                    return Err("Keyfile ist zu groß".into());
                }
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
                    production_params(),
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
        assert_eq!(paths.data_dir, dir);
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
        let folder = state.add_folder("Work", "").await.unwrap();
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
        let (confirm_result, join_result) = tokio::join!(
            alice.confirm_invite(&join_start.sas),
            bob.join_confirm(&join_start.sas)
        );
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

        // Folder hierarchy, passkeys and attachment blobs sync to peers.
        let shared_folder = alice.add_folder("Shared Folder", "").await.unwrap();
        let shared_child = alice
            .add_folder("Synced Child", &shared_folder.id)
            .await
            .unwrap();
        let source_file = dir_a.join("synced-attachment.txt");
        fs::write(&source_file, b"synced attachment bytes").unwrap();
        let synced_item = alice
            .add_login(
                "Synced Item",
                "bob",
                "pw-sync",
                "https://sync.example",
                "",
                "",
                &shared_child.id,
            )
            .await
            .unwrap();
        let synced_item = alice
            .add_attachment(&synced_item.id, source_file.to_str().unwrap())
            .await
            .unwrap();
        let synced_item = alice
            .add_passkey(
                &synced_item.id,
                "sync.example",
                "bob",
                "0a0b0c",
                "ddeeff",
                "",
                -7,
                1,
                "internal",
            )
            .await
            .unwrap();
        let synced_attachment_id = synced_item.attachments[0].id.clone();
        let alice_sync = alice.sync_now().await.unwrap();
        assert!(alice_sync.last_sync.as_ref().unwrap().ok);
        let bob_sync = bob.sync_now().await.unwrap();
        assert!(bob_sync.last_sync.as_ref().unwrap().ok);
        let bob_folders = bob.list_folders().await.unwrap();
        let bob_parent = bob_folders
            .iter()
            .find(|folder| folder.name == "Shared Folder")
            .expect("synced parent folder");
        let bob_child = bob_folders
            .iter()
            .find(|folder| folder.name == "Synced Child")
            .expect("synced child folder");
        assert_eq!(bob_child.parent_id, bob_parent.id);
        let bob_synced = bob.get_item(&synced_item.id).await.unwrap();
        assert_eq!(bob_synced.folder_id, bob_child.id);
        assert_eq!(bob_synced.passkeys.len(), 1);
        assert_eq!(bob_synced.passkeys[0].rp_id, "sync.example");
        assert_eq!(bob_synced.attachments.len(), 1);
        let bob_download = dir_b.join("synced-download.txt");
        bob.download_attachment(
            &synced_item.id,
            &synced_attachment_id,
            bob_download.to_str().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(fs::read(&bob_download).unwrap(), b"synced attachment bytes");

        // Pair Carol as a third device, then revoke Carol from Alice.
        let invite2 = alice.create_invite().await.unwrap();
        let join_c = carol
            .join_start(&invite2.invite_text, "Shared", "Carol", "carol-passphrase")
            .await
            .unwrap();
        let (confirm_c, join_c_result) = tokio::join!(
            alice.confirm_invite(&join_c.sas),
            carol.join_confirm(&join_c.sas)
        );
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

    #[tokio::test]
    async fn backup_restore_drill_with_folders_attachments_and_merge() {
        let dir_alice = temp_dir("drill-alice");
        let dir_bob = temp_dir("drill-bob");
        let dir_carol = temp_dir("drill-carol");
        let dir_dave = temp_dir("drill-dave");
        let alice = AppState::new(AppPaths::new(dir_alice.clone()).unwrap()).unwrap();
        let created = alice
            .create_vault("drill-passphrase-123", "Drill Vault", "Alice")
            .await
            .unwrap();

        let work = alice.add_folder("Work", "").await.unwrap();
        let child = alice.add_folder("Child", &work.id).await.unwrap();
        let login = alice
            .add_login(
                "Drill Login",
                "alice",
                "drill-password",
                "https://drill.example",
                "drill note",
                "JBSWY3DPEHPK3PXP",
                &child.id,
            )
            .await
            .unwrap();
        let login = alice
            .add_passkey(
                &login.id,
                "drill.example",
                "alice",
                "0a0b0c0d",
                "11223344",
                "",
                -7,
                3,
                "internal,hybrid",
            )
            .await
            .unwrap();
        let source = dir_alice.join("drill-recovery.txt");
        let blob = b"drill attachment bytes \x00\x01\x02";
        fs::write(&source, blob).unwrap();
        let login = alice
            .add_attachment(&login.id, source.to_str().unwrap())
            .await
            .unwrap();
        let attachment_id = login.attachments[0].id.clone();

        let backup_path = dir_alice.join("drill.safeky");
        let info = alice
            .export_backup_to(backup_path.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(info.item_count, 1);
        assert_eq!(info.folder_count, 2);
        assert!(info.bytes > 100);

        // 1) Restore into a fresh device using the backup passphrase.
        let bob = AppState::new(AppPaths::new(dir_bob.clone()).unwrap()).unwrap();
        let bob_status = bob
            .restore_backup(backup_path.to_str().unwrap(), "drill-passphrase-123", "")
            .await
            .unwrap();
        assert!(bob_status.unlocked);
        assert_eq!(bob_status.items_count, 1);
        let bob_folders = bob.list_folders().await.unwrap();
        assert_eq!(bob_folders.len(), 2);
        let bob_work = bob_folders.iter().find(|f| f.name == "Work").unwrap();
        let bob_child = bob_folders.iter().find(|f| f.name == "Child").unwrap();
        assert!(bob_work.parent_id.is_empty());
        assert_eq!(bob_child.parent_id, bob_work.id);
        let bob_item = bob.get_item(&login.id).await.unwrap();
        assert_eq!(bob_item.title, "Drill Login");
        assert_eq!(bob_item.folder_id, bob_child.id);
        assert_eq!(bob_item.username, "alice");
        assert_eq!(bob_item.password, "drill-password");
        assert!(bob_item.totp_uri.contains("otpauth://"));
        assert_eq!(bob_item.passkeys.len(), 1);
        assert_eq!(bob_item.passkeys[0].rp_id, "drill.example");
        assert_eq!(bob_item.attachments.len(), 1);
        assert_eq!(bob_item.attachments[0].id, attachment_id);
        let bob_target = dir_bob.join("restored-attachment.bin");
        let bytes = bob
            .download_attachment(&login.id, &attachment_id, bob_target.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(bytes, blob.len() as u64);
        assert_eq!(fs::read(&bob_target).unwrap(), blob);

        // 2) Restore into another fresh device using the recovery code.
        let carol = AppState::new(AppPaths::new(dir_carol.clone()).unwrap()).unwrap();
        let carol_status = carol
            .restore_backup(backup_path.to_str().unwrap(), "", &created.recovery_code)
            .await
            .unwrap();
        assert!(carol_status.unlocked);
        let carol_item = carol.get_item(&login.id).await.unwrap();
        assert_eq!(carol_item.folder_id, child.id);
        let carol_target = dir_carol.join("carol-attachment.bin");
        carol
            .download_attachment(&login.id, &attachment_id, carol_target.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(fs::read(&carol_target).unwrap(), blob);

        // 3) Merge the backup into an existing unrelated vault: folder
        // hierarchy, item, passkey and referenced attachment are imported.
        let dave = AppState::new(AppPaths::new(dir_dave.clone()).unwrap()).unwrap();
        dave.create_vault("dave-passphrase-123", "Dave Vault", "Dave")
            .await
            .unwrap();
        let merged = dave
            .merge_backup(
                backup_path.to_str().unwrap(),
                "drill-passphrase-123",
                "",
                false,
            )
            .await
            .unwrap();
        assert_eq!(merged.added, 1);
        assert!(merged.conflicts.is_empty());
        let dave_folders = dave.list_folders().await.unwrap();
        assert!(
            dave_folders
                .iter()
                .any(|f| f.id == work.id && f.parent_id.is_empty())
        );
        assert!(
            dave_folders
                .iter()
                .any(|f| f.id == child.id && f.parent_id == work.id)
        );
        let dave_item = dave.get_item(&login.id).await.unwrap();
        assert_eq!(dave_item.folder_id, child.id);
        assert_eq!(dave_item.passkeys.len(), 1);
        let dave_target = dir_dave.join("merged-attachment.bin");
        dave.download_attachment(&login.id, &attachment_id, dave_target.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(fs::read(&dave_target).unwrap(), blob);

        bob.lock_session().await.unwrap();
        carol.lock_session().await.unwrap();
        dave.lock_session().await.unwrap();
        alice.lock_session().await.unwrap();
        let _ = fs::remove_dir_all(dir_alice);
        let _ = fs::remove_dir_all(dir_bob);
        let _ = fs::remove_dir_all(dir_carol);
        let _ = fs::remove_dir_all(dir_dave);
    }

    #[tokio::test]
    async fn folders_cards_identities_passkeys_and_attachments_roundtrip() {
        let dir = temp_dir("m2-gaps");
        let state = AppState::new(AppPaths::new(dir.clone()).unwrap()).unwrap();
        state
            .create_vault("correct-horse-battery", "Gap Vault", "Alice")
            .await
            .unwrap();

        // Folder hierarchy: create, nest, rename/move, list with parents.
        let work = state.add_folder("Work", "").await.unwrap();
        let child = state.add_folder("Sub", &work.id).await.unwrap();
        assert_eq!(child.parent_id, work.id);
        let renamed = state
            .update_folder(&child.id, "Sub2", &work.id)
            .await
            .unwrap();
        assert_eq!(renamed.name, "Sub2");
        let folders = state.list_folders().await.unwrap();
        assert_eq!(folders.len(), 2);
        assert_eq!(
            folders.iter().find(|f| f.id == child.id).unwrap().parent_id,
            work.id
        );
        assert!(
            state
                .update_folder(&work.id, "Work", &child.id)
                .await
                .is_err()
        );

        // Card CRUD.
        let card = state
            .add_card(
                "Visa",
                "Alice Example",
                "4111111111111111",
                12,
                2030,
                "123",
                "Visa",
                "n",
                &work.id,
            )
            .await
            .unwrap();
        assert!(card.card.is_some());
        let card = state
            .update_card(
                &card.id,
                "Visa 2",
                "Alice Example",
                "4111111111111111",
                11,
                2031,
                "456",
                "Mastercard",
                "n2",
                &child.id,
            )
            .await
            .unwrap();
        let card_view = card.card.unwrap();
        assert_eq!(card_view.expiry_month, 11);
        assert_eq!(card_view.expiry_year, 2031);
        assert_eq!(card_view.brand, "Mastercard");
        assert_eq!(card.folder_id, child.id);

        // Identity CRUD.
        let identity = state
            .add_identity(
                "Alice ID",
                "Alice",
                "Example",
                "alice@example.com",
                "+49 123",
                "Main Street 1",
                "Apt 2",
                "Berlin",
                "10115",
                "DE",
                "notes",
                &work.id,
            )
            .await
            .unwrap();
        assert_eq!(identity.identity.as_ref().unwrap().city, "Berlin");
        let identity = state
            .update_identity(
                &identity.id,
                "Alice ID 2",
                "Alicia",
                "Example",
                "alicia@example.com",
                "+49 456",
                "Main Street 2",
                "",
                "Hamburg",
                "20095",
                "DE",
                "notes2",
                &child.id,
            )
            .await
            .unwrap();
        assert_eq!(identity.identity.as_ref().unwrap().first_name, "Alicia");
        assert_eq!(identity.folder_id, child.id);

        // Login with passkey add/remove.
        let login = state
            .add_login(
                "Example",
                "alice",
                "secret-pw",
                "https://example.com",
                "",
                "",
                &child.id,
            )
            .await
            .unwrap();
        let login = state
            .add_passkey(
                &login.id,
                "example.com",
                "alice",
                "01020304",
                "aabbccdd",
                "",
                -7,
                0,
                "internal,hybrid",
            )
            .await
            .unwrap();
        assert_eq!(login.passkeys.len(), 1);
        assert_eq!(login.passkeys[0].rp_id, "example.com");
        assert_eq!(login.passkeys[0].transports, vec!["internal", "hybrid"]);
        assert!(!format!("{login:?}").contains("aabbccdd"));
        let login = state.remove_passkey(&login.id, 0).await.unwrap();
        assert!(login.passkeys.is_empty());

        // Attachment upload, download, persistence across lock/unlock, removal.
        let source = dir.join("recovery codes.txt");
        fs::write(&source, b"one-time codes").unwrap();
        let with_attachment = state
            .add_attachment(&login.id, source.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(with_attachment.attachments.len(), 1);
        assert_eq!(with_attachment.attachments[0].name, "recovery codes.txt");
        let attachment_id = with_attachment.attachments[0].id.clone();
        state.lock_session().await.unwrap();
        state.unlock_vault("correct-horse-battery").await.unwrap();
        let persisted = state.get_item(&login.id).await.unwrap();
        assert_eq!(persisted.attachments.len(), 1);
        let target = dir.join("downloaded.txt");
        let bytes = state
            .download_attachment(&login.id, &attachment_id, target.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(bytes, 14);
        assert_eq!(fs::read(&target).unwrap(), b"one-time codes");

        // Deleting a folder detaches its items but keeps them.
        let status = state.delete_folder(&child.id).await.unwrap();
        assert_eq!(status.items_count, 3);
        let detached = state.get_item(&login.id).await.unwrap();
        assert!(detached.folder_id.is_empty());

        let removed = state
            .remove_attachment(&login.id, &attachment_id)
            .await
            .unwrap();
        assert!(removed.attachments.is_empty());
        assert!(
            state
                .download_attachment(&login.id, &attachment_id, target.to_str().unwrap())
                .await
                .is_err()
        );

        // Imported source folders are nested below the import root folder.
        let csv_path = dir.join("grouped.csv");
        fs::write(
            &csv_path,
            "name,url,username,password,note,group\nGrouped,https://grouped.example,user,pw,note,Team\n",
        )
        .unwrap();
        let summary = state
            .import_file(csv_path.to_str().unwrap(), "csv", "", "")
            .await
            .unwrap();
        assert_eq!(summary.imported, 1);
        let folders = state.list_folders().await.unwrap();
        let root_folder = folders
            .iter()
            .find(|folder| folder.name == summary.folder_name)
            .expect("import root folder");
        let team_folder = folders
            .iter()
            .find(|folder| folder.name == "Team")
            .expect("imported Team folder");
        assert_eq!(team_folder.parent_id, root_folder.id);
        let grouped = state
            .list_items()
            .await
            .unwrap()
            .into_iter()
            .find(|item| item.title == "Grouped")
            .unwrap();
        assert_eq!(
            state.get_item(&grouped.id).await.unwrap().folder_id,
            team_folder.id
        );

        state.lock_session().await.unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn passkey_provider_create_get_and_broker_requirements() {
        let dir = temp_dir("passkey-provider");
        let state = AppState::new(AppPaths::new(dir.clone()).unwrap()).unwrap();
        state
            .create_vault("correct-horse-battery", "Passkey Vault", "Alice")
            .await
            .unwrap();
        let login = state
            .add_login(
                "Example",
                "alice",
                "secret-pw",
                "https://login.example.com",
                "",
                "",
                "",
            )
            .await
            .unwrap();
        let status = state.passkey_status().await.unwrap();
        assert!(status.unlocked);
        assert_eq!(status.passkeys_count, 0);

        // Native providers must attest user verification.
        let make_input = |user_verified: bool| PasskeyCreateInput {
            origin: Some("https://login.example.com".into()),
            rp_id: "example.com".into(),
            rp_name: Some("Example".into()),
            user_handle: vec![1, 2, 3, 4],
            username: "alice".into(),
            user_display_name: Some("Alice".into()),
            client_data_hash: [0x42; 32],
            exclude_credentials: Vec::new(),
            user_verified,
        };
        assert_eq!(
            state.passkey_create(make_input(false)).await.unwrap_err(),
            "user_verification_required"
        );
        let created = state.passkey_create(make_input(true)).await.unwrap();
        assert_eq!(created.item_id, login.id);
        assert_eq!(created.rp_id, "example.com");
        assert_eq!(created.credential_id.len(), 64);
        assert!(!created.auth_data.is_empty());
        assert!(!created.attestation_object.is_empty());
        assert!(!created.cose_public_key.is_empty());
        let detail = state.get_item(&login.id).await.unwrap();
        assert_eq!(detail.passkeys.len(), 1);
        assert_eq!(detail.passkeys[0].rp_id, "example.com");
        assert_eq!(detail.passkeys[0].sign_count, 0);

        let metadata = state.list_passkeys(Some("example.com")).await.unwrap();
        assert_eq!(metadata.len(), 1);
        assert_eq!(metadata[0].credential_id, created.credential_id);
        assert_eq!(metadata[0].username, "alice");
        assert!(metadata[0].backup_eligible && metadata[0].backup_state);
        assert!(state.list_passkeys(Some("https://bad")).await.is_err());

        // Excluding an existing credential prevents duplicate creation.
        let mut duplicate = make_input(true);
        duplicate.exclude_credentials = vec![safeky_passkey::hex_decode(&created.credential_id).unwrap()];
        assert_eq!(
            state.passkey_create(duplicate).await.unwrap_err(),
            "passkey_already_exists"
        );

        // Assertions require user verification and matching origin/RP.
        let get_input = |user_verified: bool| PasskeyGetInput {
            origin: Some("https://login.example.com".into()),
            rp_id: "example.com".into(),
            client_data_hash: [0x24; 32],
            allow_credentials: vec![safeky_passkey::hex_decode(&created.credential_id).unwrap()],
            user_verified,
        };
        assert_eq!(
            state.passkey_get(get_input(false)).await.unwrap_err(),
            "user_verification_required"
        );
        let first = state.passkey_get(get_input(true)).await.unwrap();
        assert_eq!(first.credential_id, created.credential_id);
        assert_eq!(first.sign_count, 1);
        assert_eq!(first.number_of_credentials, 1);
        assert_eq!(first.username, "alice");
        assert!(!safeky_passkey::hex_decode(&first.signature).unwrap().is_empty());
        let second = state.passkey_get(get_input(true)).await.unwrap();
        assert_eq!(second.sign_count, 2);
        assert_eq!(state.get_item(&login.id).await.unwrap().passkeys[0].sign_count, 2);

        let mut wrong_allow = get_input(true);
        wrong_allow.allow_credentials = vec![vec![9; 32]];
        assert_eq!(
            state.passkey_get(wrong_allow).await.unwrap_err(),
            "passkey_not_found"
        );
        let mut wrong_origin = get_input(true);
        wrong_origin.origin = Some("https://evil.example".into());
        assert!(state.passkey_get(wrong_origin).await.is_err());

        // A new username creates a separate login item with the new passkey.
        let mut bob_input = make_input(true);
        bob_input.username = "bob@example.com".into();
        let bob = state.passkey_create(bob_input).await.unwrap();
        assert_ne!(bob.item_id, login.id);
        assert_eq!(state.list_passkeys(None).await.unwrap().len(), 2);

        state.lock_session().await.unwrap();
        assert!(!state.passkey_status().await.unwrap().unlocked);
        assert_eq!(
            state.passkey_get(get_input(true)).await.unwrap_err(),
            "vault_locked"
        );
        let _ = fs::remove_dir_all(dir);
    }
}
