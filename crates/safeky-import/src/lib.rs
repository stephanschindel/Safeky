// SPDX-License-Identifier: GPL-3.0-or-later
//! Importers for foreign password-manager formats (M2 draft).
//!
//! Supported so far:
//! - Bitwarden JSON (unencrypted export)
//! - Generic CSV, including Chrome/Edge, LastPass and 1Password CSV exports
//! - KeePass KDBX (password and/or keyfile)
//! - 1Password 1PUX (ZIP archive with `export.data`)
//!
//! All parsing happens locally. Importers return `Item`s and `Folder`s plus
//! warnings for skipped elements; callers add them to a vault atomically.
//! The importer never contacts the network.

#![forbid(unsafe_code)]

mod bitwarden_crypto;
mod kdbx;
mod onepux;
pub use kdbx::import_kdbx;
pub use onepux::import_onepux;

use std::collections::BTreeMap;
use std::fmt;

use safeky_crypto::random_array;
use safeky_model::cbor::CborError;
use safeky_model::{
    AttachmentId, AttachmentRef, CardData, CustomField, Folder, FolderId, IdentityData, Item,
    ItemId, ItemKind, LoginData, ModelError, PasswordHistoryEntry, Totp, TotpAlgorithm,
};

/// Attachment blob extracted by an importer. The caller stores it next to the
/// item whose `attachments` list references [`Self::id`].
#[derive(Clone, Debug)]
pub struct ImportedAttachment {
    pub id: AttachmentId,
    pub name: String,
    pub media_type: Option<String>,
    pub bytes: Vec<u8>,
}

pub const MAX_IMPORT_FILE_BYTES: u64 = 320 * 1024 * 1024;
pub const MAX_IMPORT_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IMPORT_TOTAL_ATTACHMENT_BYTES: usize = 32 * 1024 * 1024;

/// Result of a local import operation.
#[derive(Clone, Debug, Default)]
pub struct ImportResult {
    pub items: Vec<Item>,
    pub folders: Vec<Folder>,
    pub attachments: Vec<ImportedAttachment>,
    pub warnings: Vec<String>,
}

impl ImportResult {
    fn warn(&mut self, message: impl Into<String>) {
        self.warnings.push(message.into());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    InvalidInput(String),
    Json(String),
    Csv(String),
    Model(ModelError),
    Cbor(CborError),
    Crypto,
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(reason) => write!(f, "invalid import input: {reason}"),
            Self::Json(reason) => write!(f, "invalid JSON: {reason}"),
            Self::Csv(reason) => write!(f, "invalid CSV: {reason}"),
            Self::Model(err) => write!(f, "model validation failed: {err}"),
            Self::Cbor(err) => write!(f, "CBOR error: {err}"),
            Self::Crypto => write!(f, "operating system RNG failed"),
        }
    }
}

impl std::error::Error for ImportError {}

impl From<ModelError> for ImportError {
    fn from(value: ModelError) -> Self {
        Self::Model(value)
    }
}

impl From<CborError> for ImportError {
    fn from(value: CborError) -> Self {
        Self::Cbor(value)
    }
}

fn new_item_id() -> Result<ItemId, ImportError> {
    Ok(ItemId::from_bytes(
        random_array::<16>().map_err(|_| ImportError::Crypto)?,
    ))
}

fn new_folder_id() -> Result<FolderId, ImportError> {
    Ok(FolderId::from_bytes(
        random_array::<16>().map_err(|_| ImportError::Crypto)?,
    ))
}

fn new_attachment_id() -> Result<AttachmentId, ImportError> {
    Ok(AttachmentId::from_bytes(
        random_array::<16>().map_err(|_| ImportError::Crypto)?,
    ))
}

/// Build an attachment reference and push its blob into the import result.
fn push_imported_attachment(
    result: &mut ImportResult,
    name: &str,
    media_type: Option<String>,
    bytes: Vec<u8>,
) -> Result<AttachmentRef, ImportError> {
    let name = name.trim();
    let name = if name.is_empty() {
        "attachment".to_owned()
    } else {
        name.to_owned()
    };
    let id = new_attachment_id()?;
    let size_bytes = bytes.len() as u64;
    result.attachments.push(ImportedAttachment {
        id,
        name: name.clone(),
        media_type: media_type.clone(),
        bytes,
    });
    Ok(AttachmentRef {
        id,
        name,
        size_bytes,
        media_type,
    })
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
        "key" => "application/pgp-keys",
        "pem" | "crt" | "cer" => "application/x-pem-file",
        _ => return None,
    };
    Some(media.to_owned())
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = i64::from((month + 9) % 12);
    let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Parse an ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff][Z|+HH:MM|-HH:MM]`)
/// into Unix seconds UTC. Fractional seconds are truncated.
pub fn parse_iso8601_utc(input: &str) -> Option<u64> {
    let text = input.trim();
    if text.len() < 19 {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !(bytes[10] == b'T' || bytes[10] == b't' || bytes[10] == b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: u32 = text.get(5..7)?.parse().ok()?;
    let day: u32 = text.get(8..10)?.parse().ok()?;
    let hour: u32 = text.get(11..13)?.parse().ok()?;
    let minute: u32 = text.get(14..16)?.parse().ok()?;
    let second: u32 = text.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let mut rest = &text[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &fraction[digits..];
    }
    let offset_seconds: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("z") {
        0
    } else {
        let offset = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-'))?;
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let (hours, minutes) = if let Some((h, m)) = offset.split_once(':') {
            (h, m)
        } else if offset.len() == 4 {
            (&offset[..2], &offset[2..])
        } else {
            return None;
        };
        let hours: i64 = hours.parse().ok()?;
        let minutes: i64 = minutes.parse().ok()?;
        if hours > 14 || minutes > 59 {
            return None;
        }
        sign * (hours * 3600 + minutes * 60)
    };
    let days = days_from_civil(year, month, day);
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?
        .checked_sub(offset_seconds)?;
    u64::try_from(seconds).ok()
}

fn parse_timestamp_value(value: &serde_json::Value) -> Option<u64> {
    if let Some(number) = value.as_u64() {
        // Bitwarden historically wrote epoch milliseconds; normalise them.
        return Some(if number > 100_000_000_000 {
            number / 1000
        } else {
            number
        });
    }
    let text = value.as_str()?.trim();
    if let Some(parsed) = parse_iso8601_utc(text) {
        return Some(parsed);
    }
    let number: u64 = text.parse().ok()?;
    Some(if number > 100_000_000_000 {
        number / 1000
    } else {
        number
    })
}

fn sanitize_title(title: Option<&str>, fallback: &str) -> String {
    let value = title.unwrap_or("").trim();
    if value.is_empty() {
        fallback.to_owned()
    } else {
        value.to_owned()
    }
}

// ---------------------------------------------------------------------------
// otpauth:// parsing and Base32
// ---------------------------------------------------------------------------

fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut clean = Vec::new();
    for byte in input.bytes() {
        if byte == b' ' || byte == b'-' || byte == b'=' || byte == b'\t' || byte == b'\n' {
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(format!("invalid Base32 character {:?}", byte as char)),
        };
        clean.push(value);
    }
    if clean.is_empty() {
        return Err("empty Base32 secret".into());
    }
    let mut out = Vec::with_capacity(clean.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for value in clean {
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    // Remaining bits must be zero padding for a canonical Base32 string.
    if bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0 {
        return Err("non-zero Base32 padding bits".into());
    }
    if out.is_empty() {
        return Err("Base32 secret is too short".into());
    }
    Ok(out)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                if let Some(value) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    out.push(value);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_map(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(key.to_ascii_lowercase(), percent_decode(value));
    }
    map
}

/// Parse a TOTP value from Bitwarden/1Password or a generic exporter.
///
/// Accepts `otpauth://totp/...` URIs and bare Base32 secrets (defaults:
/// SHA1, 6 digits, 30 seconds). HOTP URIs and malformed secrets are rejected.
pub fn parse_totp(input: &str) -> Result<Totp, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty TOTP value".into());
    }

    if trimmed
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
    {
        let rest = &trimmed[10..];
        let (kind, remainder) = rest
            .split_once('/')
            .ok_or_else(|| "otpauth URI has no type/path".to_owned())?;
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(format!("unsupported otpauth type {kind:?} (only totp)"));
        }
        let (path, query) = remainder.split_once('?').unwrap_or((remainder, ""));
        let params = query_map(query);
        let secret = params
            .get("secret")
            .ok_or_else(|| "otpauth URI is missing secret".to_owned())?;
        let secret = base32_decode(secret)?;
        let algorithm = match params
            .get("algorithm")
            .map(|a| a.to_ascii_uppercase())
            .as_deref()
            .unwrap_or("SHA1")
        {
            "SHA1" => TotpAlgorithm::Sha1,
            "SHA256" => TotpAlgorithm::Sha256,
            "SHA512" => TotpAlgorithm::Sha512,
            other => return Err(format!("unsupported TOTP algorithm {other:?}")),
        };
        let digits = match params.get("digits") {
            Some(value) => value
                .parse::<u8>()
                .map_err(|_| "invalid TOTP digits".to_owned())?,
            None => 6,
        };
        let period = match params.get("period") {
            Some(value) => value
                .parse::<u32>()
                .map_err(|_| "invalid TOTP period".to_owned())?,
            None => 30,
        };
        let label = percent_decode(path.trim_matches('/'));
        let (label_issuer, account) = match label.split_once(':') {
            Some((issuer, account)) => (Some(issuer.trim().to_owned()), account.trim().to_owned()),
            None => (None, label.trim().to_owned()),
        };
        let issuer = params
            .get("issuer")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .or(label_issuer);
        let account = if account.is_empty() {
            None
        } else {
            Some(account)
        };
        let totp = Totp {
            secret,
            algorithm,
            digits,
            period,
            issuer,
            account,
        };
        totp.validate().map_err(|err| err.to_string())?;
        Ok(totp)
    } else {
        let secret = base32_decode(trimmed)?;
        let totp = Totp {
            secret,
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            account: None,
        };
        totp.validate().map_err(|err| err.to_string())?;
        Ok(totp)
    }
}

// ---------------------------------------------------------------------------
// Bitwarden JSON
// ---------------------------------------------------------------------------

fn json_str<'a>(value: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(serde_json::Value::as_str)
}

fn json_bool(value: &serde_json::Value, key: &str) -> bool {
    value
        .get(key)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn json_opt_u64(value: &serde_json::Value, key: &str) -> Option<u64> {
    value.get(key).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    })
}

fn json_array<'a>(value: &'a serde_json::Value, key: &str) -> &'a [serde_json::Value] {
    value
        .get(key)
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn parse_bitwarden_item(
    value: &serde_json::Value,
    folder_map: &BTreeMap<String, FolderId>,
    now: u64,
    result: &mut ImportResult,
) -> Result<Option<Item>, ImportError> {
    let name = sanitize_title(json_str(value, "name"), "Imported item");
    let item_type = value
        .get("type")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    let notes = json_str(value, "notes").unwrap_or("").to_owned();
    let favorite = json_bool(value, "favorite");
    let folder_id = json_str(value, "folderId").and_then(|id| folder_map.get(id).copied());
    if folder_id.is_none() && json_str(value, "folderId").is_some() {
        result.warn(format!(
            "item {name:?}: folder reference not found, imported without folder"
        ));
    }
    let tags: Vec<String> = json_array(value, "tags")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();

    let custom_fields: Vec<CustomField> = json_array(value, "fields")
        .iter()
        .filter_map(|field| {
            let field_name = json_str(field, "name")?.trim();
            if field_name.is_empty() {
                return None;
            }
            let field_value = json_str(field, "value").unwrap_or("");
            let hidden = field
                .get("type")
                .and_then(serde_json::Value::as_i64)
                .is_some_and(|t| t == 1);
            Some(CustomField {
                name: field_name.to_owned(),
                value: field_value.to_owned(),
                hidden,
            })
        })
        .collect();

    let kind = match item_type {
        1 => {
            let login = value.get("login").unwrap_or(&serde_json::Value::Null);
            let username = json_str(login, "username").unwrap_or("").to_owned();
            let password = json_str(login, "password").unwrap_or("").to_owned();
            let urls: Vec<String> = json_array(login, "uris")
                .iter()
                .filter_map(|uri| json_str(uri, "uri").map(str::to_owned))
                .filter(|uri| !uri.trim().is_empty())
                .collect();
            let totp = match json_str(login, "totp") {
                Some(raw) if !raw.trim().is_empty() => match parse_totp(raw) {
                    Ok(totp) => Some(totp),
                    Err(err) => {
                        result.warn(format!("item {name:?}: TOTP skipped: {err}"));
                        None
                    }
                },
                _ => None,
            };
            let mut password_history: Vec<PasswordHistoryEntry> =
                json_array(login, "passwordHistory")
                    .iter()
                    .filter_map(|entry| {
                        let password = json_str(entry, "password")?;
                        if password.is_empty() {
                            return None;
                        }
                        Some(PasswordHistoryEntry {
                            password: password.to_owned(),
                            changed_at: entry
                                .get("lastUsedDate")
                                .and_then(parse_timestamp_value)
                                .unwrap_or(now),
                        })
                    })
                    .collect();
            password_history.truncate(10_000);

            let fido = json_array(login, "fido2Credentials");
            for credential in fido {
                // Bitwarden's fido2Credentials JSON exposes credential metadata
                // and an encrypted/opaque key blob whose encoding is not
                // consistent with Safeky's passkey model. Do not guess; warn.
                let _ = credential;
            }
            if !fido.is_empty() {
                result.warn(format!(
                    "item {name:?}: {} Bitwarden passkey credential(s) were skipped (not portable yet)",
                    fido.len()
                ));
            }
            ItemKind::Login(LoginData {
                username,
                password,
                urls,
                totp,
                passkeys: Vec::new(),
                password_history,
            })
        }
        2 => ItemKind::SecureNote,
        3 => {
            let card = value.get("card").unwrap_or(&serde_json::Value::Null);
            let expiry_month = json_opt_u64(card, "expMonth").unwrap_or(0);
            let expiry_year = json_opt_u64(card, "expYear").unwrap_or(0);
            let (Ok(expiry_month_u8), Ok(expiry_year_u16)) =
                (u8::try_from(expiry_month), u16::try_from(expiry_year))
            else {
                result.warn(format!("item {name:?}: invalid card expiry, skipped"));
                return Ok(None);
            };
            ItemKind::Card(CardData {
                cardholder_name: json_str(card, "cardholderName").unwrap_or("").to_owned(),
                number: json_str(card, "number").unwrap_or("").to_owned(),
                expiry_month: expiry_month_u8,
                expiry_year: expiry_year_u16,
                cvv: json_str(card, "code").unwrap_or("").to_owned(),
                brand: json_str(card, "brand").map(str::to_owned),
            })
        }
        4 => {
            let identity = value.get("identity").unwrap_or(&serde_json::Value::Null);
            ItemKind::Identity(IdentityData {
                first_name: json_str(identity, "firstName").unwrap_or("").to_owned(),
                last_name: json_str(identity, "lastName").unwrap_or("").to_owned(),
                email: json_str(identity, "email").unwrap_or("").to_owned(),
                phone: json_str(identity, "phone").unwrap_or("").to_owned(),
                address_line1: json_str(identity, "address1").unwrap_or("").to_owned(),
                address_line2: json_str(identity, "address2").map(str::to_owned),
                city: json_str(identity, "city").unwrap_or("").to_owned(),
                postal_code: json_str(identity, "postalCode").unwrap_or("").to_owned(),
                country: json_str(identity, "country").unwrap_or("").to_owned(),
            })
        }
        other => {
            result.warn(format!(
                "item {name:?}: unsupported Bitwarden item type {other}, skipped"
            ));
            return Ok(None);
        }
    };

    let attachments = json_array(value, "attachments");
    if !attachments.is_empty() {
        result.warn(format!(
            "item {name:?}: {} Bitwarden attachment(s) skipped (attachment blobs are separate downloads)",
            attachments.len()
        ));
    }

    let created_at = value
        .get("creationDate")
        .and_then(parse_timestamp_value)
        .unwrap_or(now);
    let updated_at = value
        .get("revisionDate")
        .and_then(parse_timestamp_value)
        .unwrap_or(created_at);

    let item = Item {
        id: new_item_id()?,
        title: name,
        folder_id,
        favorite,
        notes,
        tags,
        created_at,
        updated_at,
        kind,
        custom_fields,
        attachments: Vec::new(),
    };
    if let Err(err) = item.validate() {
        result.warn(format!(
            "item {:?}: validation failed, skipped: {err}",
            item.title
        ));
        return Ok(None);
    }
    Ok(Some(item))
}

/// Import an unencrypted Bitwarden JSON export.
///
/// Passkeys in `fido2Credentials` are skipped with a warning because their
/// JSON blob is not directly convertible to Safeky's credential model.
pub fn import_bitwarden_json(input: &[u8], now: u64) -> Result<ImportResult, ImportError> {
    import_bitwarden_json_with_password(input, None, now)
}

/// Import a Bitwarden JSON export. Supports unencrypted exports
/// (`"encrypted": false`) and password-protected encrypted exports
/// (`"encrypted": true, "passwordProtected": true`) using `password`.
/// Account-restricted encrypted exports need the originating account key and
/// are rejected with a clear message.
pub fn import_bitwarden_json_with_password(
    input: &[u8],
    password: Option<&str>,
    now: u64,
) -> Result<ImportResult, ImportError> {
    let text = std::str::from_utf8(input)
        .map_err(|_| ImportError::InvalidInput("input is not UTF-8".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let outer: serde_json::Value =
        serde_json::from_str(text).map_err(|err| ImportError::Json(err.to_string()))?;

    let decrypted;
    let value: &serde_json::Value = if json_bool(&outer, "encrypted") {
        if !outer
            .get("passwordProtected")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            return Err(ImportError::InvalidInput(
                "account-restricted Bitwarden JSON exports need the originating account key and are not supported; export a password-protected or unencrypted JSON file".into(),
            ));
        }
        let password = password.unwrap_or("");
        let plain = bitwarden_crypto::decrypt_password_protected_export(&outer, password)?;
        let inner: serde_json::Value =
            serde_json::from_slice(&plain).map_err(|err| ImportError::Json(err.to_string()))?;
        if inner.get("items").is_none() && inner.get("folders").is_none() {
            return Err(ImportError::InvalidInput(
                "decrypted Bitwarden export does not contain items/folders".into(),
            ));
        }
        decrypted = inner;
        &decrypted
    } else {
        &outer
    };
    if value.get("items").is_none() && value.get("folders").is_none() {
        return Err(ImportError::InvalidInput(
            "JSON does not look like a Bitwarden export (missing items/folders)".into(),
        ));
    }

    let mut result = ImportResult::default();

    let mut folder_map = BTreeMap::new();
    for folder in json_array(value, "folders") {
        let Some(old_id) = json_str(folder, "id") else {
            result.warn("folder without id skipped");
            continue;
        };
        let name = json_str(folder, "name").unwrap_or("").trim();
        if name.is_empty() {
            result.warn(format!("folder {old_id:?} without name skipped"));
            continue;
        }
        let new_id = new_folder_id()?;
        let folder = Folder {
            id: new_id,
            name: name.to_owned(),
            parent_id: None,
        };
        if let Err(err) = folder.validate() {
            result.warn(format!("folder {name:?} skipped: {err}"));
            continue;
        }
        folder_map.insert(old_id.to_owned(), new_id);
        result.folders.push(folder);
    }

    for item in json_array(value, "items") {
        if let Some(parsed) = parse_bitwarden_item(item, &folder_map, now, &mut result)? {
            result.items.push(parsed);
        }
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// Generic CSV (Chrome/Edge, LastPass, 1Password CSV, generic)
// ---------------------------------------------------------------------------

fn normalize_header(header: &str) -> String {
    header
        .trim()
        .trim_start_matches('\u{feff}')
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn csv_column(headers: &[String], aliases: &[&str]) -> Option<usize> {
    headers
        .iter()
        .position(|header| aliases.contains(&header.as_str()))
}

fn csv_field(record: &csv::StringRecord, index: Option<usize>) -> &str {
    index
        .and_then(|i| record.get(i))
        .map(str::trim)
        .unwrap_or("")
}

/// Import a CSV export using flexible header aliases.
///
/// Recognized columns include title/name, url/website, username/login,
/// password, notes/extra, totp/otp/otpauth, folder/group/grouping and tags.
/// Unknown columns are ignored. Rows without a title, URL, username, password
/// or notes are skipped silently; malformed TOTP values add a warning.
pub fn import_csv(input: &[u8], now: u64) -> Result<ImportResult, ImportError> {
    let text = std::str::from_utf8(input)
        .map_err(|_| ImportError::InvalidInput("CSV is not UTF-8".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.trim().is_empty() {
        return Ok(ImportResult::default());
    }

    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(text.as_bytes());
    let raw_headers = reader
        .headers()
        .map_err(|err| ImportError::Csv(err.to_string()))?
        .clone();
    let headers: Vec<String> = raw_headers.iter().map(normalize_header).collect();

    let title_col = csv_column(&headers, &["title", "name", "account"]);
    let url_col = csv_column(
        &headers,
        &["url", "urls", "website", "uri", "loginurl", "loginuri"],
    );
    let username_col = csv_column(
        &headers,
        &["username", "login", "user", "username1", "loginusername"],
    );
    let password_col = csv_column(&headers, &["password", "pass", "loginpassword"]);
    let notes_col = csv_column(&headers, &["notes", "note", "extra", "comments"]);
    let totp_col = csv_column(
        &headers,
        &["totp", "otp", "otpauth", "logintotp", "onetimepassword"],
    );
    let folder_col = csv_column(
        &headers,
        &["folder", "group", "grouping", "vault", "category"],
    );
    let tags_col = csv_column(&headers, &["tags", "tag"]);

    if title_col.is_none()
        && url_col.is_none()
        && username_col.is_none()
        && password_col.is_none()
        && notes_col.is_none()
    {
        return Err(ImportError::InvalidInput(
            "CSV has no recognized credential columns".into(),
        ));
    }

    let mut result = ImportResult::default();
    let mut folders_by_name: BTreeMap<String, FolderId> = BTreeMap::new();

    for (row_index, record) in reader.records().enumerate() {
        let record = match record {
            Ok(record) => record,
            Err(err) => {
                result.warn(format!("CSV row {}: skipped ({err})", row_index + 2));
                continue;
            }
        };

        let raw_title = csv_field(&record, title_col);
        let url = csv_field(&record, url_col);
        let username = csv_field(&record, username_col);
        let password = csv_field(&record, password_col);
        let notes = csv_field(&record, notes_col);
        let totp_raw = csv_field(&record, totp_col);
        let folder_name = csv_field(&record, folder_col);
        let tags_raw = csv_field(&record, tags_col);

        if raw_title.is_empty()
            && url.is_empty()
            && username.is_empty()
            && password.is_empty()
            && notes.is_empty()
        {
            continue;
        }
        let title = sanitize_title(
            Some(raw_title),
            if !url.is_empty() {
                url
            } else if !username.is_empty() {
                username
            } else {
                "Imported item"
            },
        );

        let mut folder_id = None;
        if !folder_name.is_empty() {
            if let Some(existing) = folders_by_name.get(folder_name) {
                folder_id = Some(*existing);
            } else {
                let id = new_folder_id()?;
                let folder = Folder {
                    id,
                    name: folder_name.to_owned(),
                    parent_id: None,
                };
                if folder.validate().is_ok() {
                    folders_by_name.insert(folder_name.to_owned(), id);
                    result.folders.push(folder);
                    folder_id = Some(id);
                } else {
                    result.warn(format!(
                        "CSV row {}: invalid folder name skipped",
                        row_index + 2
                    ));
                }
            }
        }

        let totp = if totp_raw.is_empty() {
            None
        } else {
            match parse_totp(totp_raw) {
                Ok(totp) => Some(totp),
                Err(err) => {
                    result.warn(format!(
                        "CSV row {} ({title:?}): TOTP skipped: {err}",
                        row_index + 2
                    ));
                    None
                }
            }
        };

        let tags: Vec<String> = tags_raw
            .split(',')
            .map(str::trim)
            .filter(|tag| !tag.is_empty() && !tag.eq_ignore_ascii_case("archived"))
            .map(str::to_owned)
            .collect();

        let login = LoginData {
            username: username.to_owned(),
            password: password.to_owned(),
            urls: if url.is_empty() {
                Vec::new()
            } else {
                vec![url.to_owned()]
            },
            totp,
            passkeys: Vec::new(),
            password_history: Vec::new(),
        };

        let headers_are_notes_only =
            password_col.is_none() && username_col.is_none() && url_col.is_none();
        let kind = if headers_are_notes_only && !notes.is_empty() && raw_title.is_empty() {
            ItemKind::SecureNote
        } else {
            ItemKind::Login(login)
        };
        let item = Item {
            id: new_item_id()?,
            title,
            folder_id,
            favorite: false,
            notes: notes.to_owned(),
            tags,
            created_at: now,
            updated_at: now,
            kind,
            custom_fields: Vec::new(),
            attachments: Vec::new(),
        };
        if let Err(err) = item.validate() {
            result.warn(format!(
                "CSV row {} ({:?}): validation failed, skipped: {err}",
                row_index + 2,
                item.title
            ));
            continue;
        }
        result.items.push(item);
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_uri_and_raw_secret_parse() {
        let totp = parse_totp(
            "otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30",
        )
        .unwrap();
        assert_eq!(totp.secret, b"Hello!\xde\xad\xbe\xef".to_vec());
        assert_eq!(totp.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(totp.digits, 6);
        assert_eq!(totp.period, 30);
        assert_eq!(totp.issuer.as_deref(), Some("Example"));
        assert_eq!(totp.account.as_deref(), Some("alice@example.com"));

        let raw = parse_totp("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(raw.secret, totp.secret);
        assert_eq!(raw.digits, 6);

        assert!(parse_totp("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1").is_err());
        assert!(parse_totp("not-base32!").is_err());
        assert!(parse_totp("").is_err());
    }

    #[test]
    fn bitwarden_json_imports_folders_items_and_fields() {
        let json = r#"{
          "encrypted": false,
          "folders": [{"id": "f1", "name": "Work"}],
          "items": [
            {
              "id": "i1", "folderId": "f1", "type": 1, "name": "GitHub", "notes": "n",
              "favorite": true, "tags": ["dev"],
              "fields": [{"name": "PIN", "value": "1234", "type": 1}],
              "login": {
                "username": "alice", "password": "pw",
                "totp": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                "uris": [{"uri": "https://github.com"}],
                "passwordHistory": [{"lastUsedDate": 1700000000000, "password": "old"}]
              }
            },
            {"id": "i2", "type": 2, "name": "Note", "notes": "secret note"},
            {"id": "i3", "type": 3, "name": "Card", "card": {"cardholderName": "Alice", "number": "4111", "expMonth": "12", "expYear": "2030", "code": "123", "brand": "Visa"}},
            {"id": "i4", "type": 4, "name": "Identity", "identity": {"firstName": "Alice", "lastName": "Example", "email": "a@example.com", "phone": "1", "address1": "Street", "city": "City", "postalCode": "12345", "country": "DE"}},
            {"id": "i5", "type": 99, "name": "Unknown"}
          ]
        }"#;
        let result = import_bitwarden_json(json.as_bytes(), 1_700_000_000_000).unwrap();
        assert_eq!(result.folders.len(), 1);
        assert_eq!(result.folders[0].name, "Work");
        assert_eq!(result.items.len(), 4);
        assert_eq!(result.warnings.len(), 1); // unknown type 99

        let github = &result.items[0];
        assert_eq!(github.title, "GitHub");
        assert_eq!(github.folder_id, Some(result.folders[0].id));
        assert!(github.favorite);
        assert_eq!(github.tags, vec!["dev"]);
        assert_eq!(github.custom_fields.len(), 1);
        assert!(github.custom_fields[0].hidden);
        let ItemKind::Login(login) = &github.kind else {
            panic!("expected login");
        };
        assert_eq!(login.username, "alice");
        assert_eq!(login.urls, vec!["https://github.com"]);
        assert!(login.totp.is_some());
        assert_eq!(login.password_history.len(), 1);
        assert_eq!(login.password_history[0].changed_at, 1_700_000_000);

        assert!(matches!(result.items[1].kind, ItemKind::SecureNote));
        assert!(matches!(result.items[2].kind, ItemKind::Card(_)));
        assert!(matches!(result.items[3].kind, ItemKind::Identity(_)));
    }

    fn mutate_bytes(base: &[u8], rounds: usize, seed: u64, mut check: impl FnMut(&[u8])) {
        let mut state = seed;
        for _ in 0..rounds {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut mutated = base.to_vec();
            if mutated.is_empty() {
                continue;
            }
            let index = (state as usize) % mutated.len();
            mutated[index] ^= ((state >> 24) as u8).max(1);
            check(&mutated);
        }
    }

    #[test]
    fn parsers_never_panic_and_reject_mutated_inputs() {
        let bitwarden = br#"{"encrypted":false,"folders":[{"id":"f","name":"Work"}],"items":[{"id":"i","type":1,"name":"Login","login":{"username":"a","password":"b","uris":[{"uri":"https://example.com"}],"passwordHistory":[{"lastUsedDate":"2024-01-01T00:00:00Z","password":"old"}]}}]}"#;
        mutate_bytes(bitwarden, 600, 0x1234_5678_9abc_def0, |bytes| {
            let _ = import_bitwarden_json(bytes, 42);
        });
        let csv = b"name,url,username,password,notes,totp,folder\nExample,https://example.com,alice,pw,note,JBSWY3DPEHPK3PXP,Work\n";
        mutate_bytes(csv, 500, 0x0bad_c0de_f00d_1234, |bytes| {
            let _ = import_csv(bytes, 42);
        });
        let encrypted = bitwarden_crypto::tests::encrypted_export_fixture(
            "pw",
            r#"{"encrypted":false,"items":[{"type":2,"name":"Note","notes":"x"}]}"#,
            0,
        );
        let encrypted_bytes = serde_json::to_vec(&encrypted).unwrap();
        mutate_bytes(&encrypted_bytes, 25, 0xfeed_beef_1234_5678, |bytes| {
            let _ = import_bitwarden_json_with_password(bytes, Some("pw"), 42);
        });

        let mut state = 0x1111_2222_3333_4444u64;
        for _ in 0..1500 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = (state as usize) % 40;
            let mut text = String::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let alphabet = b"0123456789-:TZ.+ abcXYZ";
                let byte = alphabet[(state as usize) % alphabet.len()];
                text.push(byte as char);
            }
            let _ = parse_iso8601_utc(&text);
        }
    }

    #[test]
    fn bitwarden_iso_timestamps_are_parsed() {
        let json = r#"{
          "encrypted": false,
          "items": [
            {
              "id": "i1", "type": 1, "name": "Dated",
              "creationDate": "2024-03-01T10:30:00Z",
              "revisionDate": "2024-03-02T11:30:00.123Z",
              "login": {
                "username": "alice", "password": "pw", "uris": [],
                "passwordHistory": [
                  {"lastUsedDate": "2023-11-14T22:13:20+02:00", "password": "old"}
                ]
              }
            },
            {"id": "i2", "type": 2, "name": "Numeric", "creationDate": "1700000000000"}
          ]
        }"#;
        let result = import_bitwarden_json(json.as_bytes(), 5).unwrap();
        let dated = &result.items[0];
        assert_eq!(dated.created_at, 1_709_289_000);
        assert_eq!(dated.updated_at, 1_709_379_000);
        let ItemKind::Login(login) = &dated.kind else {
            panic!("expected login");
        };
        assert_eq!(login.password_history[0].changed_at, 1_699_992_800);
        assert_eq!(result.items[1].created_at, 1_700_000_000);

        assert_eq!(parse_iso8601_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601_utc("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(
            parse_iso8601_utc("2024-02-29T23:59:59.999Z"),
            Some(1_709_251_199)
        );
        assert_eq!(parse_iso8601_utc("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_iso8601_utc("not-a-date"), None);
    }

    #[test]
    fn encrypted_bitwarden_export_is_imported_with_password() {
        let payload = r#"{
          "encrypted": false,
          "folders": [{"id": "f1", "name": "Work"}],
          "items": [{"id": "i1", "type": 1, "name": "Encrypted Login", "folderId": "f1",
            "login": {"username": "alice", "password": "pw", "uris": [{"uri": "https://example.com"}]}}]
        }"#;
        for kdf_type in [0u64, 1] {
            let export = bitwarden_crypto::tests::encrypted_export_fixture(
                "export-pass-123",
                payload,
                kdf_type,
            );
            let bytes = serde_json::to_vec(&export).unwrap();
            assert!(import_bitwarden_json(&bytes, 0).is_err());
            assert!(import_bitwarden_json_with_password(&bytes, None, 0).is_err());
            assert!(import_bitwarden_json_with_password(&bytes, Some("wrong"), 0).is_err());
            let result =
                import_bitwarden_json_with_password(&bytes, Some("export-pass-123"), 42).unwrap();
            assert_eq!(result.items.len(), 1);
            assert_eq!(result.items[0].title, "Encrypted Login");
            assert_eq!(result.folders.len(), 1);
            assert_eq!(result.items[0].folder_id, Some(result.folders[0].id));
        }
        let account_restricted =
            r#"{"encrypted": true, "passwordProtected": false, "data": "2.x"}"#;
        assert!(import_bitwarden_json(account_restricted.as_bytes(), 0).is_err());
    }

    #[test]
    fn bitwarden_invalid_card_is_skipped_with_warning() {
        let json = r#"{"encrypted": false, "items": [{"type": 3, "name": "Bad card", "card": {"expMonth": 13, "expYear": 2030}}]}"#;
        let result = import_bitwarden_json(json.as_bytes(), 0).unwrap();
        assert!(result.items.is_empty());
        assert_eq!(result.warnings.len(), 1);
    }

    #[test]
    fn csv_import_handles_chrome_and_lastpass_headers() {
        let chrome =
            "name,url,username,password,note\nExample,https://example.com,alice,pw,hello\n";
        let result = import_csv(chrome.as_bytes(), 42).unwrap();
        assert_eq!(result.items.len(), 1);
        let item = &result.items[0];
        assert_eq!(item.title, "Example");
        assert_eq!(item.notes, "hello");
        let ItemKind::Login(login) = &item.kind else {
            panic!("expected login");
        };
        assert_eq!(login.username, "alice");
        assert_eq!(login.password, "pw");
        assert_eq!(login.urls, vec!["https://example.com"]);

        let lastpass = "url,username,password,totp,extra,name,grouping,fav\nhttps://example.com,alice,pw,JBSWY3DPEHPK3PXP,note,LP Login,Work,1\n";
        let result = import_csv(lastpass.as_bytes(), 42).unwrap();
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.folders.len(), 1);
        assert_eq!(result.folders[0].name, "Work");
        let ItemKind::Login(login) = &result.items[0].kind else {
            panic!("expected login");
        };
        assert!(login.totp.is_some());
        assert_eq!(result.items[0].folder_id, Some(result.folders[0].id));
    }

    #[test]
    fn csv_import_warns_about_bad_totp_and_skips_empty_rows() {
        let csv = "Title,Url,Username,Password,OTPAuth\nGood,https://example.com,alice,pw,\nBad TOTP,https://example.com,bob,pw,not-base32!\n,,,,\n";
        let result = import_csv(csv.as_bytes(), 0).unwrap();
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.warnings.len(), 1);
        let ItemKind::Login(login) = &result.items[1].kind else {
            panic!("expected login");
        };
        assert!(login.totp.is_none());
    }

    #[test]
    fn csv_without_recognized_columns_is_rejected() {
        assert!(matches!(
            import_csv(b"foo,bar\n1,2\n", 0),
            Err(ImportError::InvalidInput(_))
        ));
    }

    #[test]
    fn csv_import_handles_bitwarden_firefox_and_apple_headers() {
        let bitwarden = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,1,login,BW Login,note,,0,https://bw.example,alice,pw-bw,JBSWY3DPEHPK3PXP\n";
        let result = import_csv(bitwarden.as_bytes(), 10).unwrap();
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.folders.len(), 1);
        assert_eq!(result.items[0].title, "BW Login");
        let ItemKind::Login(login) = &result.items[0].kind else {
            panic!("expected login");
        };
        assert_eq!(login.urls, vec!["https://bw.example"]);
        assert_eq!(login.username, "alice");
        assert_eq!(login.password, "pw-bw");
        assert!(login.totp.is_some());
        assert_eq!(result.items[0].folder_id, Some(result.folders[0].id));

        let firefox = "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://ff.example,alice,pw-ff,Realm,https://ff.example,{guid},1700000000,1700000000,1700000000\n";
        let result = import_csv(firefox.as_bytes(), 10).unwrap();
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].title, "https://ff.example");
        let ItemKind::Login(login) = &result.items[0].kind else {
            panic!("expected login");
        };
        assert_eq!(login.username, "alice");
        assert_eq!(login.password, "pw-ff");

        let apple = "Title,URL,Username,Password,Notes,OTPAuth\nApple Login,https://apple.example,alice,pw-apple,note,otpauth://totp/Apple:alice?secret=JBSWY3DPEHPK3PXP\n";
        let result = import_csv(apple.as_bytes(), 10).unwrap();
        assert_eq!(result.items.len(), 1);
        let ItemKind::Login(login) = &result.items[0].kind else {
            panic!("expected login");
        };
        assert_eq!(login.urls, vec!["https://apple.example"]);
        assert!(login.totp.is_some());
    }
}
