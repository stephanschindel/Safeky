// SPDX-License-Identifier: GPL-3.0-or-later
//! 1Password 1PUX (unencrypted export ZIP) import.
//!
//! A `.1pux` file contains `export.data` (JSON with accounts → vaults → items).
//! Safeky maps login and password items to logins, credit cards to cards,
//! identities to identities and secure notes to notes. Other categories are
//! imported as secure notes with a warning. Vaults become folders.
//!
//! Attachments, passkeys/FIDO2 metadata and unknown binary blobs are skipped.

use std::io::{Cursor, Read};

use safeky_model::{
    CardData, CustomField, Folder, FolderId, IdentityData, Item, ItemKind, LoginData,
    PasswordHistoryEntry, Totp,
};
use serde_json::Value as Json;

use crate::{ImportError, ImportResult, new_folder_id, new_item_id, parse_totp, sanitize_title};

const MAX_EXPORT_DATA_BYTES: u64 = 256 * 1024 * 1024;

fn jstr<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Json::as_str)
}

fn jarr<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value
        .get(key)
        .and_then(Json::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn ju64(value: &Json, key: &str) -> Option<u64> {
    value.get(key).and_then(Json::as_u64)
}

fn norm(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn json_scalar(value: &Json) -> Option<(String, bool)> {
    match value {
        Json::String(text) => Some((text.clone(), false)),
        Json::Number(number) => Some((number.to_string(), false)),
        Json::Bool(flag) => Some((flag.to_string(), false)),
        Json::Object(_) => {
            if let Some(text) = value.get("totp").and_then(Json::as_str) {
                return Some((text.to_owned(), false));
            }
            for (key, hidden) in [
                ("concealed", true),
                ("string", false),
                ("creditCardNumber", false),
                ("creditCardType", false),
                ("monthYear", false),
                ("date", false),
                ("url", false),
                ("email", false),
                ("phone", false),
                ("address", false),
                ("number", false),
                ("password", true),
                ("secret", true),
            ] {
                if let Some(inner) = value.get(key)
                    && let Some((text, _)) = json_scalar(inner)
                {
                    return Some((text, hidden));
                }
            }
            None
        }
        _ => None,
    }
}

struct ExtraField {
    title: String,
    id: String,
    value: String,
    hidden: bool,
}

fn parse_onepux_item(
    value: &Json,
    folder_id: Option<FolderId>,
    now: u64,
    result: &mut ImportResult,
) -> Result<Option<Item>, ImportError> {
    let overview = value.get("overview").unwrap_or(&Json::Null);
    let details = value.get("details").unwrap_or(&Json::Null);
    let title = sanitize_title(jstr(overview, "title"), "Imported item");
    let category = jstr(value, "categoryUuid").unwrap_or("");
    let notes = jstr(details, "notesPlain").unwrap_or("").to_owned();
    let favorite = value.get("favIndex").and_then(Json::as_u64).unwrap_or(0) > 0;
    let created_at = ju64(value, "createdAt").unwrap_or(now);
    let updated_at = ju64(value, "updatedAt").unwrap_or(created_at);
    let tags: Vec<String> = jarr(overview, "tags")
        .iter()
        .filter_map(|tag| tag.as_str().map(str::to_owned))
        .collect();

    let mut urls = Vec::new();
    for url in jarr(overview, "urls") {
        if let Some(url) = jstr(url, "url") {
            let url = url.trim();
            if !url.is_empty() && !urls.iter().any(|existing| existing == url) {
                urls.push(url.to_owned());
            }
        }
    }
    if let Some(url) = jstr(overview, "url") {
        let url = url.trim();
        if !url.is_empty() && !urls.iter().any(|existing| existing == url) {
            urls.push(url.to_owned());
        }
    }

    let mut username = String::new();
    let mut login_password = String::new();
    let mut totp: Option<Totp> = None;
    let mut extra_fields: Vec<ExtraField> = Vec::new();

    for field in jarr(details, "loginFields") {
        let Some(raw_value) = jstr(field, "value") else {
            continue;
        };
        if raw_value.is_empty() {
            continue;
        }
        let designation = jstr(field, "designation")
            .unwrap_or("")
            .to_ascii_lowercase();
        let name = jstr(field, "name").unwrap_or("").to_ascii_lowercase();
        match designation.as_str() {
            "username" => username = raw_value.to_owned(),
            "password" => login_password = raw_value.to_owned(),
            _ if name == "username" || name == "email" => username = raw_value.to_owned(),
            _ if name == "password" => login_password = raw_value.to_owned(),
            _ => extra_fields.push(ExtraField {
                title: jstr(field, "name").unwrap_or("Field").to_owned(),
                id: jstr(field, "id").unwrap_or("").to_owned(),
                value: raw_value.to_owned(),
                hidden: jstr(field, "fieldType") == Some("P"),
            }),
        }
    }

    let mut skipped_blobs = 0usize;
    for section in jarr(details, "sections") {
        for field in jarr(section, "fields") {
            let Some(raw) = field.get("value") else {
                continue;
            };
            let title_text = jstr(field, "title")
                .or_else(|| jstr(field, "label"))
                .unwrap_or("")
                .to_owned();
            let id_text = jstr(field, "id").unwrap_or("").to_owned();
            // Detect TOTP objects before generic scalar extraction.
            if let Some(uri) = raw.get("totp").and_then(Json::as_str) {
                match parse_totp(uri) {
                    Ok(parsed) => {
                        totp = Some(parsed);
                        continue;
                    }
                    Err(err) => {
                        result.warn(format!("item {title:?}: invalid TOTP skipped: {err}"));
                        continue;
                    }
                }
            }
            if raw.is_object()
                && (raw.get("file").is_some()
                    || raw.get("sshKey").is_some()
                    || raw.get("passkey").is_some()
                    || raw.get("fido2").is_some())
            {
                skipped_blobs += 1;
                continue;
            }
            let Some((scalar, hidden)) = json_scalar(raw) else {
                skipped_blobs += 1;
                continue;
            };
            if scalar.is_empty() {
                continue;
            }
            // A common TOTP representation is an `otpauth://` string in a
            // field titled "one-time password" or with id starting with TOTP.
            let norm_title = norm(&title_text);
            if scalar.trim_start().starts_with("otpauth://")
                && (norm_title.contains("onetimepassword")
                    || norm_title.contains("totp")
                    || norm(&id_text).contains("totp"))
            {
                match parse_totp(&scalar) {
                    Ok(parsed) => {
                        totp = Some(parsed);
                        continue;
                    }
                    Err(err) => {
                        result.warn(format!("item {title:?}: invalid TOTP skipped: {err}"));
                        continue;
                    }
                }
            }
            extra_fields.push(ExtraField {
                title: if title_text.trim().is_empty() {
                    format!("Field {}", extra_fields.len() + 1)
                } else {
                    title_text
                },
                id: id_text,
                value: scalar,
                hidden,
            });
        }
    }
    if skipped_blobs > 0 {
        result.warn(format!(
            "item {title:?}: {skipped_blobs} unsupported field(s) (attachment/SSH/passkey or complex value) skipped"
        ));
    }

    let details_password = jstr(details, "password").unwrap_or("");
    if login_password.is_empty() && !details_password.is_empty() {
        login_password = details_password.to_owned();
    }

    let mut password_history: Vec<PasswordHistoryEntry> = jarr(details, "passwordHistory")
        .iter()
        .filter_map(|entry| {
            let password = jstr(entry, "value")?;
            if password.is_empty() {
                return None;
            }
            Some(PasswordHistoryEntry {
                password: password.to_owned(),
                changed_at: ju64(entry, "time").unwrap_or(now),
            })
        })
        .take(10_000)
        .collect();

    let mut custom_fields: Vec<CustomField> = extra_fields
        .iter()
        .map(|field| CustomField {
            name: field.title.clone(),
            value: field.value.clone(),
            hidden: field.hidden,
        })
        .filter(|field| !field.name.trim().is_empty())
        .collect();

    let kind = match category {
        "001" | "005" | "112" => ItemKind::Login(LoginData {
            username,
            password: login_password,
            urls,
            totp,
            passkeys: Vec::new(),
            password_history: std::mem::take(&mut password_history),
        }),
        "002" => match parse_card(&extra_fields) {
            Some(card) => ItemKind::Card(card),
            None => {
                result.warn(format!(
                    "item {title:?}: credit card fields incomplete, imported as secure note"
                ));
                ItemKind::SecureNote
            }
        },
        "003" => ItemKind::SecureNote,
        "004" => ItemKind::Identity(parse_identity(&extra_fields)),
        other => {
            // Some 1PUX files have category values as full UUIDs rather than
            // short codes. Fall back to "secure note" with a warning.
            result.warn(format!(
                "item {title:?}: unsupported 1PUX category {other:?}, imported as secure note"
            ));
            ItemKind::SecureNote
        }
    };

    // Ensure all values are validated later by Item::validate; run now so a
    // single invalid item does not abort the whole import.
    let item = Item {
        id: new_item_id()?,
        title: title.clone(),
        folder_id,
        favorite,
        notes,
        tags,
        created_at,
        updated_at,
        kind,
        custom_fields: std::mem::take(&mut custom_fields),
        attachments: Vec::new(),
    };
    if let Err(err) = item.validate() {
        result.warn(format!("item {title:?}: validation failed, skipped: {err}"));
        return Ok(None);
    }
    Ok(Some(item))
}

fn field_lookup<'a>(fields: &'a [ExtraField], predicates: &[&str]) -> Option<&'a ExtraField> {
    fields.iter().find(|field| {
        let title = norm(&field.title);
        let id = norm(&field.id);
        predicates
            .iter()
            .any(|needle| title.contains(needle) || id.contains(needle))
    })
}

fn parse_expiry(raw: &str) -> Option<(u8, u16)> {
    let cleaned = raw.trim().replace(['/', '-', '.'], " ");
    let mut parts = cleaned.split_whitespace();
    let month = parts.next()?.parse::<u8>().ok()?;
    let year_raw = parts.next()?;
    let year_num = year_raw.parse::<u16>().ok()?;
    let year = match year_raw.len() {
        2 => 2000 + year_num,
        4 => year_num,
        _ => return None,
    };
    if (1..=12).contains(&month) && (1900..=9999).contains(&year) {
        Some((month, year))
    } else {
        None
    }
}

fn parse_card(fields: &[ExtraField]) -> Option<CardData> {
    let number = field_lookup(fields, &["cardnumber", "card number", "number"])
        .filter(|field| !norm(&field.title).contains("verification"))
        .map(|field| field.value.clone())?;
    let cardholder_name = field_lookup(fields, &["cardholder", "card holder", "nameoncard"])
        .map(|field| field.value.clone())
        .unwrap_or_default();
    let expiry = field_lookup(fields, &["expiry", "expiration", "expdate", "monthyear"])
        .and_then(|field| parse_expiry(&field.value))?;
    let cvv = field_lookup(fields, &["verification", "cvv", "cvc", "securitycode"])
        .map(|field| field.value.clone())
        .unwrap_or_default();
    let brand = field_lookup(fields, &["cardtype", "brand"]).map(|field| field.value.clone());
    Some(CardData {
        cardholder_name,
        number,
        expiry_month: expiry.0,
        expiry_year: expiry.1,
        cvv,
        brand,
    })
}

fn parse_identity(fields: &[ExtraField]) -> IdentityData {
    let value = |predicates: &[&str]| {
        field_lookup(fields, predicates)
            .map(|field| field.value.clone())
            .unwrap_or_default()
    };
    let first_name = value(&["firstname", "first name", "givenname", "given name"]);
    let mut last_name = value(&[
        "lastname",
        "last name",
        "familyname",
        "family name",
        "surname",
    ]);
    let mut first_name = first_name;
    if first_name.is_empty()
        && last_name.is_empty()
        && let Some(full_name) = field_lookup(fields, &["fullname", "full name", "name"])
    {
        first_name = full_name.value.clone();
    }
    if last_name.is_empty() && first_name.contains(' ') {
        // Keep the full value in first_name; splitting arbitrary names is
        // unreliable. Last name remains empty unless explicitly provided.
        last_name = String::new();
    }
    let address_line1 = field_lookup(fields, &["address", "street"])
        .filter(|field| {
            let title = norm(&field.title);
            !title.contains("address2")
                && !title.contains("line2")
                && !title.contains("apt")
                && !title.contains("suite")
        })
        .map(|field| field.value.clone())
        .unwrap_or_default();
    let address_line2 = field_lookup(fields, &["address2", "line2", "apt", "suite"])
        .map(|field| field.value.clone());
    IdentityData {
        first_name,
        last_name,
        email: value(&["email"]),
        phone: value(&["phone", "mobile", "telephone"]),
        address_line1,
        address_line2,
        city: value(&["city"]),
        postal_code: value(&["postal", "zip"]),
        country: value(&["country"]),
    }
}

/// Import a 1Password `.1pux` archive (ZIP containing `export.data`).
pub fn import_onepux(input: &[u8], now: u64) -> Result<ImportResult, ImportError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(input))
        .map_err(|err| ImportError::InvalidInput(format!("invalid 1PUX ZIP archive: {err}")))?;
    let mut data_file = archive.by_name("export.data").map_err(|_| {
        ImportError::InvalidInput("1PUX archive does not contain export.data".into())
    })?;
    if data_file.size() > MAX_EXPORT_DATA_BYTES {
        return Err(ImportError::InvalidInput(
            "1PUX export.data exceeds the 256 MiB limit".into(),
        ));
    }
    let mut text = String::new();
    data_file
        .by_ref()
        .take(MAX_EXPORT_DATA_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|err| {
            ImportError::InvalidInput(format!("could not read 1PUX export.data: {err}"))
        })?;
    if text.len() as u64 > MAX_EXPORT_DATA_BYTES {
        return Err(ImportError::InvalidInput(
            "1PUX export.data exceeds the 256 MiB limit".into(),
        ));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);

    let root: Json =
        serde_json::from_str(text).map_err(|err| ImportError::Json(err.to_string()))?;
    let accounts = root
        .get("accounts")
        .or_else(|| root.get("data").and_then(|data| data.get("accounts")))
        .and_then(Json::as_array)
        .ok_or_else(|| {
            ImportError::InvalidInput("1PUX export.data has no accounts array".into())
        })?;

    let mut result = ImportResult::default();
    for account in accounts {
        for vault in jarr(account, "vaults") {
            let vault_name = vault
                .get("attrs")
                .and_then(|attrs| jstr(attrs, "name"))
                .unwrap_or("")
                .trim();
            let folder_id = if vault_name.is_empty() {
                None
            } else {
                let id = new_folder_id()?;
                let folder = Folder {
                    id,
                    name: vault_name.to_owned(),
                    parent_id: None,
                };
                if folder.validate().is_ok() {
                    result.folders.push(folder);
                    Some(id)
                } else {
                    result.warn(format!(
                        "vault {vault_name:?}: invalid name, folder skipped"
                    ));
                    None
                }
            };

            for item in jarr(vault, "items") {
                let state = jstr(item, "state").unwrap_or("active");
                if state.eq_ignore_ascii_case("archived") && jstr(item, "categoryUuid").is_none() {
                    continue;
                }
                if let Some(parsed) = parse_onepux_item(item, folder_id, now, &mut result)? {
                    result.items.push(parsed);
                }
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use safeky_model::{ItemKind, TotpAlgorithm};

    const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/sample.1pux");

    #[test]
    fn imports_1pux_fixture() {
        let result = import_onepux(FIXTURE, 1_700_000_000).unwrap();
        assert_eq!(result.folders.len(), 1);
        assert_eq!(result.folders[0].name, "Personal");
        assert_eq!(result.items.len(), 5);
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("unsupported 1PUX category"))
        );

        let login = result.items.iter().find(|i| i.title == "Dropbox").unwrap();
        let ItemKind::Login(data) = &login.kind else {
            panic!("expected login");
        };
        assert_eq!(data.username, "alice@example.com");
        assert_eq!(data.password, "most-secure-password-ever!");
        assert_eq!(data.urls, vec!["https://dropbox.com/"]);
        assert_eq!(data.totp.as_ref().unwrap().algorithm, TotpAlgorithm::Sha1);
        assert_eq!(
            data.totp.as_ref().unwrap().account.as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(data.password_history.len(), 1);
        assert!(!login.favorite);

        let card = result.items.iter().find(|i| i.title == "Visa").unwrap();
        let ItemKind::Card(card) = &card.kind else {
            panic!("expected card");
        };
        assert_eq!(card.cardholder_name, "Alice Example");
        assert_eq!(card.number, "4111111111111111");
        assert_eq!(card.expiry_month, 12);
        assert_eq!(card.expiry_year, 2030);
        assert_eq!(card.cvv, "123");
        assert_eq!(card.brand.as_deref(), Some("Visa"));

        let identity = result
            .items
            .iter()
            .find(|i| i.title == "Alice Identity")
            .unwrap();
        let ItemKind::Identity(identity) = &identity.kind else {
            panic!("expected identity");
        };
        assert_eq!(identity.first_name, "Alice");
        assert_eq!(identity.last_name, "Example");
        assert_eq!(identity.email, "alice@example.com");
        assert_eq!(identity.city, "Berlin");

        let note = result
            .items
            .iter()
            .find(|i| i.title == "Recovery Note")
            .unwrap();
        assert!(matches!(note.kind, ItemKind::SecureNote));
        assert_eq!(note.notes, "some recovery text");
        assert!(note.favorite);

        let unsupported = result
            .items
            .iter()
            .find(|i| i.title == "API Thing")
            .unwrap();
        assert!(matches!(unsupported.kind, ItemKind::SecureNote));
    }

    #[test]
    fn invalid_zip_and_missing_export_data_fail() {
        assert!(import_onepux(b"not a zip", 0).is_err());
        // A valid empty ZIP has no export.data.
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            writer
                .start_file::<_, ()>("other.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            use std::io::Write as _;
            writer.write_all(b"x").unwrap();
            writer.finish().unwrap();
        }
        assert!(import_onepux(cursor.get_ref(), 0).is_err());
    }
}
