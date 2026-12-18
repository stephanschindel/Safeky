// SPDX-License-Identifier: GPL-3.0-or-later
//! Plaintext export helpers for Safeky (M2 draft).
//!
//! These functions produce **unencrypted** output for migration to other
//! password managers. They must only be called after explicit user consent
//! and re-authentication. Prefer the encrypted `.safeky` vault container for
//! backups.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use safeky_model::{Folder, FolderId, Item, ItemId, ItemKind, Totp, TotpAlgorithm};

#[derive(Clone, Debug)]
pub struct ExportOutput {
    pub bytes: Vec<u8>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportError {
    Json(String),
    Csv(String),
    Model(safeky_model::ModelError),
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(reason) => write!(f, "JSON export failed: {reason}"),
            Self::Csv(reason) => write!(f, "CSV export failed: {reason}"),
            Self::Model(err) => write!(f, "model validation failed: {err}"),
        }
    }
}

impl std::error::Error for ExportError {}

impl From<safeky_model::ModelError> for ExportError {
    fn from(value: safeky_model::ModelError) -> Self {
        Self::Model(value)
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn folder_hex(id: FolderId) -> String {
    hex(&id.to_bytes())
}

fn item_hex(id: ItemId) -> String {
    hex(&id.to_bytes())
}

fn sorted_items(items: &[Item]) -> Vec<&Item> {
    let mut sorted: Vec<&Item> = items.iter().collect();
    sorted.sort_by_key(|item| item.id);
    sorted
}

fn sorted_folders(folders: &[Folder]) -> Vec<&Folder> {
    let mut sorted: Vec<&Folder> = folders.iter().collect();
    sorted.sort_by_key(|folder| folder.id);
    sorted
}

// ---------------------------------------------------------------------------
// Base32 / otpauth formatting
// ---------------------------------------------------------------------------

fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Build an `otpauth://totp/...` URI from Safeky's TOTP model.
pub fn format_otpauth(totp: &Totp) -> String {
    let issuer = totp.issuer.as_deref().unwrap_or("");
    let account = totp.account.as_deref().unwrap_or("Safeky");
    let label = if issuer.is_empty() {
        percent_encode(account)
    } else {
        format!("{}:{}", percent_encode(issuer), percent_encode(account))
    };
    let algorithm = match totp.algorithm {
        TotpAlgorithm::Sha1 => "SHA1",
        TotpAlgorithm::Sha256 => "SHA256",
        TotpAlgorithm::Sha512 => "SHA512",
    };
    let mut uri = format!(
        "otpauth://totp/{label}?secret={}&algorithm={algorithm}&digits={}&period={}",
        base32_encode(&totp.secret),
        totp.digits,
        totp.period
    );
    if !issuer.is_empty() {
        uri.push_str("&issuer=");
        uri.push_str(&percent_encode(issuer));
    }
    uri
}

// ---------------------------------------------------------------------------
// ISO-8601 timestamps
// ---------------------------------------------------------------------------

/// Convert Unix seconds to `YYYY-MM-DDTHH:MM:SSZ` (proleptic Gregorian).
pub fn unix_to_iso8601(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64;
    let seconds_of_day = unix_seconds % 86_400;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(month <= 2);

    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ---------------------------------------------------------------------------
// Bitwarden JSON export
// ---------------------------------------------------------------------------

fn bitwarden_item(
    item: &Item,
    folder_by_id: &BTreeMap<FolderId, String>,
    warnings: &mut Vec<String>,
) -> serde_json::Value {
    let folder_id = item
        .folder_id
        .and_then(|id| folder_by_id.get(&id).cloned())
        .or_else(|| item.folder_id.map(folder_hex));
    let fields: Vec<serde_json::Value> = item
        .custom_fields
        .iter()
        .map(|field| {
            serde_json::json!({
                "name": field.name,
                "value": field.value,
                "type": if field.hidden { 1 } else { 0 },
            })
        })
        .collect();

    let mut object = serde_json::Map::new();
    object.insert("id".into(), item_hex(item.id).into());
    object.insert("organizationId".into(), serde_json::Value::Null);
    object.insert(
        "folderId".into(),
        folder_id.map(Into::into).unwrap_or(serde_json::Value::Null),
    );
    object.insert("reprompt".into(), 0.into());
    object.insert("name".into(), item.title.clone().into());
    object.insert("notes".into(), item.notes.clone().into());
    object.insert("favorite".into(), item.favorite.into());
    object.insert("fields".into(), fields.into());
    object.insert("tags".into(), item.tags.clone().into());
    object.insert(
        "creationDate".into(),
        unix_to_iso8601(item.created_at).into(),
    );
    object.insert(
        "revisionDate".into(),
        unix_to_iso8601(item.updated_at).into(),
    );

    match &item.kind {
        ItemKind::Login(login) => {
            object.insert("type".into(), 1.into());
            if !login.passkeys.is_empty() {
                warnings.push(format!(
                    "item {:?}: {} passkey(s) are not exported to Bitwarden JSON",
                    item.title,
                    login.passkeys.len()
                ));
            }
            let uris: Vec<serde_json::Value> = login
                .urls
                .iter()
                .map(|uri| serde_json::json!({"match": null, "uri": uri}))
                .collect();
            let history: Vec<serde_json::Value> = login
                .password_history
                .iter()
                .map(|entry| {
                    serde_json::json!({
                        "lastUsedDate": unix_to_iso8601(entry.changed_at),
                        "password": entry.password,
                    })
                })
                .collect();
            let totp = login.totp.as_ref().map(format_otpauth);
            object.insert(
                "login".into(),
                serde_json::json!({
                    "fido2Credentials": [],
                    "uris": uris,
                    "username": login.username,
                    "password": login.password,
                    "totp": totp,
                    "passwordRevisionDate": null,
                    "passwordHistory": history,
                }),
            );
        }
        ItemKind::SecureNote => {
            object.insert("type".into(), 2.into());
            object.insert("secureNote".into(), serde_json::json!({"type": 0}));
        }
        ItemKind::Card(card) => {
            object.insert("type".into(), 3.into());
            object.insert(
                "card".into(),
                serde_json::json!({
                    "cardholderName": card.cardholder_name,
                    "brand": card.brand,
                    "number": card.number,
                    "expMonth": card.expiry_month.to_string(),
                    "expYear": card.expiry_year.to_string(),
                    "code": card.cvv,
                }),
            );
        }
        ItemKind::Identity(identity) => {
            object.insert("type".into(), 4.into());
            object.insert(
                "identity".into(),
                serde_json::json!({
                    "firstName": identity.first_name,
                    "lastName": identity.last_name,
                    "address1": identity.address_line1,
                    "address2": identity.address_line2,
                    "city": identity.city,
                    "state": "",
                    "postalCode": identity.postal_code,
                    "country": identity.country,
                    "company": "",
                    "email": identity.email,
                    "phone": identity.phone,
                    "ssn": "",
                    "username": "",
                    "passportNumber": "",
                    "licenseNumber": "",
                }),
            );
        }
    }
    if !item.attachments.is_empty() {
        warnings.push(format!(
            "item {:?}: {} attachment metadata entr(y/ies) are not exported",
            item.title,
            item.attachments.len()
        ));
    }
    serde_json::Value::Object(object)
}

/// Export items and folders as an unencrypted Bitwarden-compatible JSON file.
///
/// The output contains plaintext secrets. Passkeys and attachments are not
/// portable via this format and are listed in `warnings`.
pub fn export_bitwarden_json(
    items: &[Item],
    folders: &[Folder],
) -> Result<ExportOutput, ExportError> {
    for item in items {
        item.validate()?;
    }
    for folder in folders {
        folder.validate()?;
    }

    let mut warnings = Vec::new();
    let folder_by_id: BTreeMap<FolderId, String> = folders
        .iter()
        .map(|folder| (folder.id, folder_hex(folder.id)))
        .collect();
    let folder_values: Vec<serde_json::Value> = sorted_folders(folders)
        .into_iter()
        .map(|folder| {
            serde_json::json!({
                "id": folder_hex(folder.id),
                "name": folder.name,
            })
        })
        .collect();
    let item_values: Vec<serde_json::Value> = sorted_items(items)
        .into_iter()
        .map(|item| bitwarden_item(item, &folder_by_id, &mut warnings))
        .collect();

    let root = serde_json::json!({
        "encrypted": false,
        "folders": folder_values,
        "items": item_values,
    });
    let bytes =
        serde_json::to_vec_pretty(&root).map_err(|err| ExportError::Json(err.to_string()))?;
    Ok(ExportOutput { bytes, warnings })
}

// ---------------------------------------------------------------------------
// CSV export
// ---------------------------------------------------------------------------

/// Export login items and secure notes as CSV (`name,url,username,password,notes,totp,folder`).
///
/// Cards, identities and passkeys are not representable in this generic CSV
/// and are skipped with warnings.
pub fn export_csv(items: &[Item], folders: &[Folder]) -> Result<ExportOutput, ExportError> {
    for item in items {
        item.validate()?;
    }
    let mut warnings = Vec::new();
    let folder_names: BTreeMap<FolderId, &str> = folders
        .iter()
        .map(|folder| (folder.id, folder.name.as_str()))
        .collect();

    let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());
    writer
        .write_record([
            "name", "url", "username", "password", "notes", "totp", "folder",
        ])
        .map_err(|err| ExportError::Csv(err.to_string()))?;

    for item in sorted_items(items) {
        let folder = item
            .folder_id
            .and_then(|id| folder_names.get(&id).copied())
            .unwrap_or("");
        match &item.kind {
            ItemKind::Login(login) => {
                if !login.passkeys.is_empty() {
                    warnings.push(format!(
                        "item {:?}: {} passkey(s) are not exported to CSV",
                        item.title,
                        login.passkeys.len()
                    ));
                }
                if !item.attachments.is_empty() {
                    warnings.push(format!(
                        "item {:?}: attachments are not exported to CSV",
                        item.title
                    ));
                }
                let url = login.urls.first().map(String::as_str).unwrap_or("");
                let totp = login.totp.as_ref().map(format_otpauth).unwrap_or_default();
                writer
                    .write_record([
                        item.title.as_str(),
                        url,
                        login.username.as_str(),
                        login.password.as_str(),
                        item.notes.as_str(),
                        totp.as_str(),
                        folder,
                    ])
                    .map_err(|err| ExportError::Csv(err.to_string()))?;
            }
            ItemKind::SecureNote => {
                writer
                    .write_record([
                        item.title.as_str(),
                        "",
                        "",
                        "",
                        item.notes.as_str(),
                        "",
                        folder,
                    ])
                    .map_err(|err| ExportError::Csv(err.to_string()))?;
            }
            ItemKind::Card(_) | ItemKind::Identity(_) => {
                warnings.push(format!(
                    "item {:?}: card/identity items are not exported to generic CSV",
                    item.title
                ));
            }
        }
    }

    let bytes = writer
        .into_inner()
        .map_err(|err| ExportError::Csv(err.to_string()))?;
    Ok(ExportOutput { bytes, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;
    use safeky_model::{CustomField, LoginData, PasswordHistoryEntry, Totp};

    fn folder(id: u8, name: &str) -> Folder {
        Folder {
            id: FolderId::from_bytes([id; 16]),
            name: name.into(),
            parent_id: None,
        }
    }

    fn login(id: u8, title: &str) -> Item {
        Item {
            id: ItemId::from_bytes([id; 16]),
            title: title.into(),
            folder_id: Some(FolderId::from_bytes([9; 16])),
            favorite: true,
            notes: "note".into(),
            tags: vec!["work".into()],
            created_at: 1_700_000_000,
            updated_at: 1_700_000_100,
            kind: ItemKind::Login(LoginData {
                username: "alice".into(),
                password: "pw".into(),
                urls: vec!["https://example.com".into()],
                totp: Some(Totp {
                    secret: b"Hello!\xde\xad\xbe\xef".to_vec(),
                    algorithm: TotpAlgorithm::Sha1,
                    digits: 6,
                    period: 30,
                    issuer: Some("Example".into()),
                    account: Some("alice@example.com".into()),
                }),
                passkeys: vec![],
                password_history: vec![PasswordHistoryEntry {
                    password: "old".into(),
                    changed_at: 1_600_000_000,
                }],
            }),
            custom_fields: vec![CustomField {
                name: "PIN".into(),
                value: "1234".into(),
                hidden: true,
            }],
            attachments: vec![],
        }
    }

    #[test]
    fn iso8601_conversion() {
        assert_eq!(unix_to_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_iso8601(1), "1970-01-01T00:00:01Z");
        assert_eq!(unix_to_iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(unix_to_iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn totp_uri_roundtrip_through_import() {
        let totp = Totp {
            secret: b"Hello!\xde\xad\xbe\xef".to_vec(),
            algorithm: TotpAlgorithm::Sha256,
            digits: 8,
            period: 60,
            issuer: Some("Example Inc.".into()),
            account: Some("alice@example.com".into()),
        };
        let uri = format_otpauth(&totp);
        let parsed = safeky_import::parse_totp(&uri).unwrap();
        assert_eq!(parsed, totp);
    }

    #[test]
    fn bitwarden_json_export_roundtrips_through_importer() {
        let items = vec![login(1, "Example")];
        let folders = vec![folder(9, "Work")];
        let output = export_bitwarden_json(&items, &folders).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&output.bytes).unwrap();
        assert_eq!(json["encrypted"], false);
        assert_eq!(json["items"][0]["type"], 1);
        assert_eq!(json["items"][0]["login"]["username"], "alice");
        assert_eq!(json["folders"][0]["name"], "Work");

        let imported = safeky_import::import_bitwarden_json(&output.bytes, 0).unwrap();
        assert_eq!(imported.items.len(), 1);
        let imported_item = &imported.items[0];
        assert_eq!(imported_item.title, "Example");
        assert_eq!(imported_item.notes, "note");
        assert_eq!(imported_item.tags, vec!["work"]);
        assert_eq!(imported_item.custom_fields.len(), 1);
        assert_eq!(imported_item.folder_id, Some(imported.folders[0].id));
        let ItemKind::Login(imported_login) = &imported_item.kind else {
            panic!("expected login");
        };
        assert_eq!(imported_login.username, "alice");
        assert_eq!(imported_login.password, "pw");
        assert_eq!(imported_login.urls, vec!["https://example.com"]);
        assert_eq!(
            imported_login.totp.as_ref().unwrap().secret,
            b"Hello!\xde\xad\xbe\xef"
        );
        assert_eq!(imported_login.password_history.len(), 1);
        // Timestamps are deterministic from the ISO strings? The importer uses
        // `now` for item timestamps and numeric lastUsedDate parsing, so we
        // only assert the portable content above.
    }

    #[test]
    fn csv_export_roundtrips_logins_and_notes() {
        let items = vec![
            login(1, "Example"),
            Item {
                id: ItemId::from_bytes([2; 16]),
                title: "Note".into(),
                folder_id: None,
                favorite: false,
                notes: "secret note".into(),
                tags: vec![],
                created_at: 1,
                updated_at: 1,
                kind: ItemKind::SecureNote,
                custom_fields: vec![],
                attachments: vec![],
            },
        ];
        let output = export_csv(&items, &[folder(9, "Work")]).unwrap();
        let text = String::from_utf8(output.bytes.clone()).unwrap();
        assert!(text.starts_with("name,url,username,password,notes,totp,folder\n"));
        let imported = safeky_import::import_csv(&output.bytes, 0).unwrap();
        assert_eq!(imported.items.len(), 2);
        assert_eq!(imported.items[0].title, "Example");
        assert_eq!(imported.items[0].folder_id, Some(imported.folders[0].id));
        assert_eq!(imported.items[1].title, "Note");
        assert_eq!(imported.items[1].notes, "secret note");
    }

    #[test]
    fn passkeys_and_attachments_generate_warnings() {
        let mut item = login(1, "With passkey");
        if let ItemKind::Login(login) = &mut item.kind {
            login.passkeys.push(safeky_model::Passkey {
                credential_id: vec![1, 2, 3],
                rp_id: "example.com".into(),
                user_handle: None,
                username: None,
                user_display_name: None,
                private_key: vec![4, 5, 6],
                algorithm: -7,
                sign_count: 0,
                transports: vec![],
                aaguid: None,
                backup_eligible: true,
                backup_state: true,
                created_at: None,
            });
        }
        item.attachments.push(safeky_model::AttachmentRef {
            id: safeky_model::AttachmentId::from_bytes([3; 16]),
            name: "file.txt".into(),
            size_bytes: 1,
            media_type: None,
        });
        let output = export_bitwarden_json(&[item], &[]).unwrap();
        assert_eq!(output.warnings.len(), 2);
        assert!(output.warnings.iter().any(|w| w.contains("passkey")));
        assert!(output.warnings.iter().any(|w| w.contains("attachment")));
    }
}
