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

mod kdbx;
mod onepux;
pub use kdbx::import_kdbx;
pub use onepux::import_onepux;

use std::collections::BTreeMap;
use std::fmt;

use safeky_crypto::random_array;
use safeky_model::cbor::CborError;
use safeky_model::{
    CardData, CustomField, Folder, FolderId, IdentityData, Item, ItemId, ItemKind, LoginData,
    ModelError, PasswordHistoryEntry, Totp, TotpAlgorithm,
};

/// Result of a local import operation.
#[derive(Clone, Debug, Default)]
pub struct ImportResult {
    pub items: Vec<Item>,
    pub folders: Vec<Folder>,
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
                            changed_at: json_opt_u64(entry, "lastUsedDate").unwrap_or(now),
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

    let item = Item {
        id: new_item_id()?,
        title: name,
        folder_id,
        favorite,
        notes,
        tags,
        created_at: now,
        updated_at: now,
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
/// Encrypted Bitwarden exports are rejected with a clear message. Passkeys in
/// `fido2Credentials` are skipped with a warning because their JSON blob is not
/// directly convertible to Safeky's credential model.
pub fn import_bitwarden_json(input: &[u8], now: u64) -> Result<ImportResult, ImportError> {
    let text = std::str::from_utf8(input)
        .map_err(|_| ImportError::InvalidInput("input is not UTF-8".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|err| ImportError::Json(err.to_string()))?;
    if json_bool(&value, "encrypted") {
        return Err(ImportError::InvalidInput(
            "encrypted Bitwarden JSON exports are not supported; export an unencrypted JSON file from Bitwarden or use a CSV export".into(),
        ));
    }
    if value.get("items").is_none() && value.get("folders").is_none() {
        return Err(ImportError::InvalidInput(
            "JSON does not look like a Bitwarden export (missing items/folders)".into(),
        ));
    }

    let mut result = ImportResult::default();

    let mut folder_map = BTreeMap::new();
    for folder in json_array(&value, "folders") {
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

    for item in json_array(&value, "items") {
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
    let url_col = csv_column(&headers, &["url", "urls", "website", "uri", "loginurl"]);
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
        assert_eq!(login.password_history[0].changed_at, 1_700_000_000_000);

        assert!(matches!(result.items[1].kind, ItemKind::SecureNote));
        assert!(matches!(result.items[2].kind, ItemKind::Card(_)));
        assert!(matches!(result.items[3].kind, ItemKind::Identity(_)));
    }

    #[test]
    fn encrypted_bitwarden_export_is_rejected() {
        let err = import_bitwarden_json(br#"{"encrypted": true, "items": []}"#, 0).unwrap_err();
        assert!(matches!(err, ImportError::InvalidInput(_)));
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
}
