// SPDX-License-Identifier: GPL-3.0-or-later
//! Conversions between FFI records and `safeky-model` values.

use safeky_crypto::Argon2Params;
use safeky_model::{
    AttachmentId, AttachmentRef, CardData, CustomField, Folder, FolderId, IdentityData, Item,
    ItemId, ItemKind, LoginData, Passkey, PasskeyTransport as ModelPasskeyTransport,
    PasswordHistoryEntry, Totp, TotpAlgorithm as ModelTotpAlgorithm,
};

use crate::error::FfiError;
use crate::records::{
    AttachmentRefRecord, CardDataRecord, CustomFieldRecord, FolderRecord, IdentityDataRecord,
    ItemKindRecord, ItemRecord, KdfConfig, LoginDataRecord, PasskeyData, PasskeyTransport,
    PasswordHistoryEntryData, TotpAlgorithm, TotpCode, TotpData,
};

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_hex_16(input: &str, what: &str) -> Result<[u8; 16], FfiError> {
    let trimmed = input.trim();
    if trimmed.len() != 32 {
        return Err(FfiError::invalid(format!(
            "{what} must be 32 hex characters"
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 16];
    for index in 0..16 {
        let hi = hex_nibble(bytes[index * 2])
            .ok_or_else(|| FfiError::invalid(format!("{what} contains non-hex characters")))?;
        let lo = hex_nibble(bytes[index * 2 + 1])
            .ok_or_else(|| FfiError::invalid(format!("{what} contains non-hex characters")))?;
        out[index] = (hi << 4) | lo;
    }
    Ok(out)
}

pub(crate) fn parse_item_id(input: &str) -> Result<ItemId, FfiError> {
    Ok(ItemId::from_bytes(decode_hex_16(input, "item id")?))
}

pub(crate) fn parse_folder_id(input: &str) -> Result<FolderId, FfiError> {
    Ok(FolderId::from_bytes(decode_hex_16(input, "folder id")?))
}

pub(crate) fn parse_attachment_id(input: &str) -> Result<AttachmentId, FfiError> {
    Ok(AttachmentId::from_bytes(decode_hex_16(
        input,
        "attachment id",
    )?))
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub(crate) fn u64_to_i64(value: u64, field: &str) -> Result<i64, FfiError> {
    i64::try_from(value).map_err(|_| FfiError::invalid(format!("{field} exceeds supported range")))
}

pub(crate) fn i64_to_u64(value: i64, field: &str) -> Result<u64, FfiError> {
    u64::try_from(value).map_err(|_| FfiError::invalid(format!("{field} must not be negative")))
}

pub(crate) fn usize_to_u32(value: usize, field: &str) -> Result<u32, FfiError> {
    u32::try_from(value).map_err(|_| FfiError::invalid(format!("{field} exceeds supported range")))
}

pub(crate) fn kdf_params(config: Option<KdfConfig>) -> Result<Argon2Params, FfiError> {
    match config {
        Some(config) => Argon2Params::new(config.m_cost_kib, config.t_cost, config.p_cost)
            .map_err(|err| FfiError::invalid(err.to_string())),
        None => Ok(Argon2Params::calibrated()),
    }
}

pub(crate) fn kdf_config(params: Argon2Params) -> KdfConfig {
    KdfConfig {
        m_cost_kib: params.m_cost_kib,
        t_cost: params.t_cost,
        p_cost: params.p_cost,
    }
}

// ---------------------------------------------------------------------------
// TOTP
// ---------------------------------------------------------------------------

pub(crate) fn totp_algorithm_to_record(value: ModelTotpAlgorithm) -> TotpAlgorithm {
    match value {
        ModelTotpAlgorithm::Sha1 => TotpAlgorithm::Sha1,
        ModelTotpAlgorithm::Sha256 => TotpAlgorithm::Sha256,
        ModelTotpAlgorithm::Sha512 => TotpAlgorithm::Sha512,
    }
}

pub(crate) fn totp_algorithm_from_record(value: TotpAlgorithm) -> ModelTotpAlgorithm {
    match value {
        TotpAlgorithm::Sha1 => ModelTotpAlgorithm::Sha1,
        TotpAlgorithm::Sha256 => ModelTotpAlgorithm::Sha256,
        TotpAlgorithm::Sha512 => ModelTotpAlgorithm::Sha512,
    }
}

pub(crate) fn totp_to_record(totp: &Totp) -> TotpData {
    TotpData {
        secret: totp.secret.clone(),
        algorithm: totp_algorithm_to_record(totp.algorithm),
        digits: u32::from(totp.digits),
        period: totp.period,
        issuer: totp.issuer.clone(),
        account: totp.account.clone(),
    }
}

pub(crate) fn totp_from_record(data: &TotpData) -> Result<Totp, FfiError> {
    let digits = u8::try_from(data.digits)
        .map_err(|_| FfiError::invalid("totp digits must fit into 8 bits"))?;
    let totp = Totp {
        secret: data.secret.clone(),
        algorithm: totp_algorithm_from_record(data.algorithm),
        digits,
        period: data.period,
        issuer: data.issuer.clone(),
        account: data.account.clone(),
    };
    totp.validate().map_err(FfiError::from)?;
    Ok(totp)
}

pub(crate) fn totp_code(code: String, seconds_remaining: u32) -> TotpCode {
    TotpCode {
        code,
        seconds_remaining,
    }
}

// ---------------------------------------------------------------------------
// Passkeys and login data
// ---------------------------------------------------------------------------

fn transport_to_record(value: ModelPasskeyTransport) -> PasskeyTransport {
    match value {
        ModelPasskeyTransport::Usb => PasskeyTransport::Usb,
        ModelPasskeyTransport::Nfc => PasskeyTransport::Nfc,
        ModelPasskeyTransport::Ble => PasskeyTransport::Ble,
        ModelPasskeyTransport::Internal => PasskeyTransport::Internal,
        ModelPasskeyTransport::Hybrid => PasskeyTransport::Hybrid,
    }
}

fn transport_from_record(value: PasskeyTransport) -> ModelPasskeyTransport {
    match value {
        PasskeyTransport::Usb => ModelPasskeyTransport::Usb,
        PasskeyTransport::Nfc => ModelPasskeyTransport::Nfc,
        PasskeyTransport::Ble => ModelPasskeyTransport::Ble,
        PasskeyTransport::Internal => ModelPasskeyTransport::Internal,
        PasskeyTransport::Hybrid => ModelPasskeyTransport::Hybrid,
    }
}

fn passkey_to_record(passkey: &Passkey) -> Result<PasskeyData, FfiError> {
    Ok(PasskeyData {
        credential_id: passkey.credential_id.clone(),
        rp_id: passkey.rp_id.clone(),
        user_handle: passkey.user_handle.clone(),
        username: passkey.username.clone(),
        user_display_name: passkey.user_display_name.clone(),
        private_key: passkey.private_key.clone(),
        algorithm: passkey.algorithm,
        sign_count: passkey.sign_count,
        transports: passkey
            .transports
            .iter()
            .map(|transport| transport_to_record(*transport))
            .collect(),
        aaguid: passkey.aaguid.map(|bytes| bytes.to_vec()),
        backup_eligible: passkey.backup_eligible,
        backup_state: passkey.backup_state,
        created_at: passkey
            .created_at
            .map(|value| u64_to_i64(value, "passkey.created_at"))
            .transpose()?,
    })
}

fn passkey_from_record(data: &PasskeyData) -> Result<Passkey, FfiError> {
    let aaguid = match &data.aaguid {
        Some(bytes) => {
            let array: [u8; 16] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| FfiError::invalid("passkey aaguid must be exactly 16 bytes"))?;
            Some(array)
        }
        None => None,
    };
    let passkey = Passkey {
        credential_id: data.credential_id.clone(),
        rp_id: data.rp_id.clone(),
        user_handle: data.user_handle.clone(),
        username: data.username.clone(),
        user_display_name: data.user_display_name.clone(),
        private_key: data.private_key.clone(),
        algorithm: data.algorithm,
        sign_count: data.sign_count,
        transports: data
            .transports
            .iter()
            .map(|transport| transport_from_record(*transport))
            .collect(),
        aaguid,
        backup_eligible: data.backup_eligible,
        backup_state: data.backup_state,
        created_at: data
            .created_at
            .map(|value| i64_to_u64(value, "passkey.created_at"))
            .transpose()?,
    };
    passkey.validate().map_err(FfiError::from)?;
    Ok(passkey)
}

fn login_to_record(login: &LoginData) -> Result<LoginDataRecord, FfiError> {
    Ok(LoginDataRecord {
        username: login.username.clone(),
        password: login.password.clone(),
        urls: login.urls.clone(),
        totp: login.totp.as_ref().map(totp_to_record),
        passkeys: login
            .passkeys
            .iter()
            .map(passkey_to_record)
            .collect::<Result<Vec<_>, _>>()?,
        password_history: login
            .password_history
            .iter()
            .map(|entry| -> Result<PasswordHistoryEntryData, FfiError> {
                Ok(PasswordHistoryEntryData {
                    password: entry.password.clone(),
                    changed_at: u64_to_i64(entry.changed_at, "password_history.changed_at")?,
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
    })
}

fn login_from_record(data: &LoginDataRecord) -> Result<LoginData, FfiError> {
    let login = LoginData {
        username: data.username.clone(),
        password: data.password.clone(),
        urls: data.urls.clone(),
        totp: data.totp.as_ref().map(totp_from_record).transpose()?,
        passkeys: data
            .passkeys
            .iter()
            .map(passkey_from_record)
            .collect::<Result<Vec<_>, _>>()?,
        password_history: data
            .password_history
            .iter()
            .map(|entry| -> Result<PasswordHistoryEntry, FfiError> {
                Ok(PasswordHistoryEntry {
                    password: entry.password.clone(),
                    changed_at: i64_to_u64(entry.changed_at, "password_history.changed_at")?,
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    login.validate().map_err(FfiError::from)?;
    Ok(login)
}

fn card_from_record(data: &CardDataRecord) -> Result<CardData, FfiError> {
    Ok(CardData {
        cardholder_name: data.cardholder_name.clone(),
        number: data.number.clone(),
        expiry_month: u8::try_from(data.expiry_month)
            .map_err(|_| FfiError::invalid("card expiry_month must fit into 8 bits"))?,
        expiry_year: u16::try_from(data.expiry_year)
            .map_err(|_| FfiError::invalid("card expiry_year must fit into 16 bits"))?,
        cvv: data.cvv.clone(),
        brand: data.brand.clone(),
    })
}

fn card_to_record(card: &CardData) -> CardDataRecord {
    CardDataRecord {
        cardholder_name: card.cardholder_name.clone(),
        number: card.number.clone(),
        expiry_month: u32::from(card.expiry_month),
        expiry_year: u32::from(card.expiry_year),
        cvv: card.cvv.clone(),
        brand: card.brand.clone(),
    }
}

fn identity_from_record(data: &IdentityDataRecord) -> IdentityData {
    IdentityData {
        first_name: data.first_name.clone(),
        last_name: data.last_name.clone(),
        email: data.email.clone(),
        phone: data.phone.clone(),
        address_line1: data.address_line1.clone(),
        address_line2: data.address_line2.clone(),
        city: data.city.clone(),
        postal_code: data.postal_code.clone(),
        country: data.country.clone(),
    }
}

fn identity_to_record(identity: &IdentityData) -> IdentityDataRecord {
    IdentityDataRecord {
        first_name: identity.first_name.clone(),
        last_name: identity.last_name.clone(),
        email: identity.email.clone(),
        phone: identity.phone.clone(),
        address_line1: identity.address_line1.clone(),
        address_line2: identity.address_line2.clone(),
        city: identity.city.clone(),
        postal_code: identity.postal_code.clone(),
        country: identity.country.clone(),
    }
}

// ---------------------------------------------------------------------------
// Folders, attachments, items
// ---------------------------------------------------------------------------

pub(crate) fn folder_to_record(folder: &Folder) -> FolderRecord {
    FolderRecord {
        id: hex_encode(folder.id.as_bytes()),
        name: folder.name.clone(),
        parent_id: folder.parent_id.map(|id| hex_encode(id.as_bytes())),
    }
}

pub(crate) fn folder_from_record(data: &FolderRecord) -> Result<Folder, FfiError> {
    let folder = Folder {
        id: parse_folder_id(&data.id)?,
        name: data.name.clone(),
        parent_id: data.parent_id.as_deref().map(parse_folder_id).transpose()?,
    };
    folder.validate().map_err(FfiError::from)?;
    Ok(folder)
}

pub(crate) fn attachment_ref_to_record(
    reference: &AttachmentRef,
) -> Result<AttachmentRefRecord, FfiError> {
    Ok(AttachmentRefRecord {
        id: hex_encode(reference.id.as_bytes()),
        name: reference.name.clone(),
        size_bytes: u64_to_i64(reference.size_bytes, "attachment.size_bytes")?,
        media_type: reference.media_type.clone(),
    })
}

pub(crate) fn attachment_ref_from_record(
    data: &AttachmentRefRecord,
) -> Result<AttachmentRef, FfiError> {
    Ok(AttachmentRef {
        id: parse_attachment_id(&data.id)?,
        name: data.name.clone(),
        size_bytes: i64_to_u64(data.size_bytes, "attachment.size_bytes")?,
        media_type: data.media_type.clone(),
    })
}

pub(crate) fn item_to_record(item: &Item) -> Result<ItemRecord, FfiError> {
    let kind = match &item.kind {
        ItemKind::Login(login) => ItemKindRecord::Login(login_to_record(login)?),
        ItemKind::SecureNote => ItemKindRecord::SecureNote,
        ItemKind::Card(card) => ItemKindRecord::Card(card_to_record(card)),
        ItemKind::Identity(identity) => ItemKindRecord::Identity(identity_to_record(identity)),
    };
    Ok(ItemRecord {
        id: hex_encode(item.id.as_bytes()),
        title: item.title.clone(),
        folder_id: item.folder_id.map(|id| hex_encode(id.as_bytes())),
        favorite: item.favorite,
        notes: item.notes.clone(),
        tags: item.tags.clone(),
        created_at: u64_to_i64(item.created_at, "item.created_at")?,
        updated_at: u64_to_i64(item.updated_at, "item.updated_at")?,
        kind,
        custom_fields: item
            .custom_fields
            .iter()
            .map(|field| CustomFieldRecord {
                name: field.name.clone(),
                value: field.value.clone(),
                hidden: field.hidden,
            })
            .collect(),
        attachments: item
            .attachments
            .iter()
            .map(attachment_ref_to_record)
            .collect::<Result<Vec<_>, _>>()?,
    })
}

pub(crate) fn item_from_record(data: &ItemRecord) -> Result<Item, FfiError> {
    let kind = match &data.kind {
        ItemKindRecord::Login(login) => ItemKind::Login(login_from_record(login)?),
        ItemKindRecord::SecureNote => ItemKind::SecureNote,
        ItemKindRecord::Card(card) => ItemKind::Card(card_from_record(card)?),
        ItemKindRecord::Identity(identity) => ItemKind::Identity(identity_from_record(identity)),
    };
    let item = Item {
        id: parse_item_id(&data.id)?,
        title: data.title.clone(),
        folder_id: data.folder_id.as_deref().map(parse_folder_id).transpose()?,
        favorite: data.favorite,
        notes: data.notes.clone(),
        tags: data.tags.clone(),
        created_at: i64_to_u64(data.created_at, "item.created_at")?,
        updated_at: i64_to_u64(data.updated_at, "item.updated_at")?,
        kind,
        custom_fields: data
            .custom_fields
            .iter()
            .map(|field| CustomField {
                name: field.name.clone(),
                value: field.value.clone(),
                hidden: field.hidden,
            })
            .collect(),
        attachments: data
            .attachments
            .iter()
            .map(attachment_ref_from_record)
            .collect::<Result<Vec<_>, _>>()?,
    };
    item.validate().map_err(FfiError::from)?;
    Ok(item)
}

pub(crate) fn item_kind_name(kind: &ItemKind) -> &'static str {
    match kind {
        ItemKind::Login(_) => "login",
        ItemKind::SecureNote => "secure_note",
        ItemKind::Card(_) => "card",
        ItemKind::Identity(_) => "identity",
    }
}
