// SPDX-License-Identifier: GPL-3.0-or-later
//! UniFFI records and enums exchanged with Kotlin (Android) and other clients.
//!
//! Records that contain secrets intentionally do not derive `Debug`; callers
//! must not log them. Token/secret fields are plain strings or byte arrays at
//! the FFI boundary because the client needs them for display or editing.

/// Argon2id cost parameters. Pass `None` to use device-calibrated defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct KdfConfig {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

/// Result of creating a new vault. `recovery_code` must be shown only once.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultCreation {
    pub vault_bytes: Vec<u8>,
    pub recovery_code: String,
}

/// Non-secret vault metadata.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct VaultSummary {
    pub name: String,
    pub vault_id: String,
    pub epoch: i64,
    pub item_count: u32,
    pub folder_count: u32,
    pub attachment_count: u32,
}

/// Lightweight item summary for list views.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub username: Option<String>,
    pub urls: Vec<String>,
    pub folder_id: Option<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub passkey_count: u32,
    pub attachment_count: u32,
    pub updated_at: i64,
}

/// Folder metadata. `id` and `parent_id` are lowercase hex (32 chars).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderRecord {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
}

/// TOTP/HOTP algorithm identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// TOTP configuration stored in a login item.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct TotpData {
    /// Raw shared secret bytes (decoded from Base32 during import).
    pub secret: Vec<u8>,
    pub algorithm: TotpAlgorithm,
    pub digits: u32,
    pub period: u32,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

/// Generated TOTP code and seconds until the next code.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct TotpCode {
    pub code: String,
    pub seconds_remaining: u32,
}

/// Passkey transport hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyTransport {
    Usb,
    Nfc,
    Ble,
    Internal,
    Hybrid,
}

/// Passkey entry stored in a login item. Contains the private key.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyData {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Option<Vec<u8>>,
    pub username: Option<String>,
    pub user_display_name: Option<String>,
    pub private_key: Vec<u8>,
    pub algorithm: i64,
    pub sign_count: u32,
    pub transports: Vec<PasskeyTransport>,
    pub aaguid: Option<Vec<u8>>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: Option<i64>,
}

/// Previous password entry.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasswordHistoryEntryData {
    pub password: String,
    pub changed_at: i64,
}

/// Login-specific fields.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct LoginDataRecord {
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub totp: Option<TotpData>,
    pub passkeys: Vec<PasskeyData>,
    pub password_history: Vec<PasswordHistoryEntryData>,
}

/// Payment card fields.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardDataRecord {
    pub cardholder_name: String,
    pub number: String,
    pub expiry_month: u32,
    pub expiry_year: u32,
    pub cvv: String,
    pub brand: Option<String>,
}

/// Identity fields.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct IdentityDataRecord {
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    pub phone: String,
    pub address_line1: String,
    pub address_line2: Option<String>,
    pub city: String,
    pub postal_code: String,
    pub country: String,
}

/// Item kind with its kind-specific payload.
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ItemKindRecord {
    Login(LoginDataRecord),
    SecureNote,
    Card(CardDataRecord),
    Identity(IdentityDataRecord),
}

/// User-defined extra field.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct CustomFieldRecord {
    pub name: String,
    pub value: String,
    pub hidden: bool,
}

/// Attachment metadata referenced by an item. Blob bytes are fetched via
/// `VaultSession::attachment_bytes`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttachmentRefRecord {
    pub id: String,
    pub name: String,
    pub size_bytes: i64,
    pub media_type: Option<String>,
}

/// Full item record including secrets. Do not log.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemRecord {
    pub id: String,
    pub title: String,
    pub folder_id: Option<String>,
    pub favorite: bool,
    pub notes: String,
    pub tags: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub kind: ItemKindRecord,
    pub custom_fields: Vec<CustomFieldRecord>,
    pub attachments: Vec<AttachmentRefRecord>,
}

/// Attachment blob extracted by an importer.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportedAttachmentRecord {
    pub id: String,
    pub name: String,
    pub media_type: Option<String>,
    pub bytes: Vec<u8>,
}

/// Local import preview. Nothing is written to the vault until
/// `VaultSession::apply_import` is called.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportPreviewRecord {
    pub items: Vec<ItemRecord>,
    pub folders: Vec<FolderRecord>,
    pub attachments: Vec<ImportedAttachmentRecord>,
    pub warnings: Vec<String>,
}

/// Result of applying an import preview to an unlocked vault.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ImportApplySummary {
    pub added_items: u32,
    pub added_folders: u32,
    pub added_attachments: u32,
}

/// Plaintext export result (JSON or CSV bytes plus warnings).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExportOutputRecord {
    pub bytes: Vec<u8>,
    pub warnings: Vec<String>,
}

/// One device entry from the signed device list.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceEntryRecord {
    pub device_id: String,
    pub name: String,
    pub active: bool,
    pub is_local: bool,
    pub added_revision: i64,
    pub revoked_revision: Option<i64>,
}

/// Public view of a verified pairing offer.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PairingOfferInfo {
    pub device_id: String,
    pub device_name: String,
    pub expires_at: i64,
    pub relay_hints: Vec<String>,
}

/// Conflicting field with display-safe candidate values. Text values are
/// redacted; callers choose an option by index (never by parsing the label).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ConflictFieldRecord {
    pub name: String,
    pub values: Vec<String>,
}

/// Unresolved item conflict from a sync node.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ItemConflictRecord {
    pub item_id: String,
    /// Best-effort display title, or the hex item id when the item itself has
    /// an unresolved conflict.
    pub title: String,
    pub lifecycle_conflict: bool,
    /// Conflicting fields with their candidate values.
    pub fields: Vec<ConflictFieldRecord>,
}

/// Unresolved folder conflict from a sync node.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FolderConflictRecord {
    pub folder_id: String,
    /// Best-effort display name, or the hex folder id when the folder itself
    /// has an unresolved conflict.
    pub name: String,
    pub lifecycle_conflict: bool,
    /// Conflicting fields with their candidate values.
    pub fields: Vec<ConflictFieldRecord>,
}

/// Summary returned after applying sync results to a vault.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ApplySyncSummary {
    pub item_count: u32,
    pub folder_count: u32,
    pub attachment_count: u32,
}

/// Address discovery mode for the iroh transport endpoint. Never uses the
/// public n0 preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum TransportDiscovery {
    /// LAN discovery via mDNS on the dedicated `safeky-sync` service name.
    Mdns,
    /// No discovery; peers are addressed by explicit endpoint hints only.
    Disabled,
}

/// Square QR code matrix (row-major, 1 = dark module, 0 = light module) for
/// rendering a pairing invite without extra client dependencies.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct QrCodeRecord {
    pub size: u32,
    pub modules: Vec<u8>,
}

/// One-time pairing invitation created by an already paired device. `qr` is
/// present only when the invite fits in a QR code; the hybrid post-quantum
/// signed invite currently exceeds QR capacity, so clients should offer the
/// invite text for copy/share as well.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct InviteRecord {
    pub invite_text: String,
    pub endpoint_id: String,
    pub expires_at: i64,
    pub qr: Option<QrCodeRecord>,
}

/// Pending pairing on the inviter side after the new device offered its keys.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PendingPairingRecord {
    pub inviter_device: String,
    pub joiner_device: String,
    pub joiner_name: String,
    pub sas: String,
}

/// Endpoint id and address hints most recently learned for a peer device.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct LearnedPeerRecord {
    pub device_id: String,
    pub endpoint_id: String,
    pub addresses: Vec<String>,
}

/// Joiner-side pairing state before the user confirms the SAS.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct JoinStartRecord {
    pub sas: String,
    pub inviter_name: String,
    pub inviter_device_id: String,
    pub inviter_endpoint_id: String,
    pub inviter_addresses: Vec<String>,
}

/// Result of a completed pairing join: a fresh local vault plus the bound
/// iroh sync session that already contains the paired snapshot.
#[derive(uniffi::Record)]
pub struct JoinResultRecord {
    pub vault_bytes: Vec<u8>,
    pub recovery_code: String,
    pub vault: std::sync::Arc<crate::vault::VaultSession>,
    pub sync: std::sync::Arc<crate::transport::IrohSession>,
    pub inviter_name: String,
    pub inviter_device_id: String,
    pub inviter_endpoint_id: String,
    pub inviter_addresses: Vec<String>,
}
