// SPDX-License-Identifier: GPL-3.0-or-later
//! 1Password 1PUX (unencrypted export ZIP) import.
//!
//! A `.1pux` file contains `export.data` (JSON with accounts → vaults → items).
//! Safeky maps login and password items to logins, credit cards to cards,
//! identities to identities and secure notes to notes. Other categories are
//! imported as secure notes with a warning. Vaults become folders.
//!
//! Attachments, passkeys/FIDO2 metadata and unknown binary blobs are skipped.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek};

use safeky_model::{
    AttachmentRef, CardData, CustomField, Folder, FolderId, IdentityData, Item, ItemKind,
    LoginData, PasswordHistoryEntry, Totp,
};
use serde_json::Value as Json;

use crate::{
    ImportError, ImportResult, MAX_IMPORT_ATTACHMENT_BYTES, MAX_IMPORT_TOTAL_ATTACHMENT_BYTES,
    new_folder_id, new_item_id, parse_totp, push_imported_attachment, sanitize_title,
};

const MAX_EXPORT_DATA_BYTES: u64 = 256 * 1024 * 1024;

/// Map documentId -> ZIP entry name for entries under `files/`.
fn index_archive_files<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let Ok(name) = entry.name() else {
            continue;
        };
        let Some(rest) = name.strip_prefix("files/") else {
            continue;
        };
        if let Some((document_id, _)) = rest.split_once("___") {
            files.insert(document_id.to_owned(), name.to_string());
        } else {
            // Also tolerate archives that name files only by documentId.
            files.insert(rest.to_owned(), name.to_string());
        }
    }
    files
}

fn read_archive_attachment<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    entry_name: &str,
    remaining_total: &mut u64,
) -> Result<Vec<u8>, String> {
    let mut entry = archive
        .by_name(entry_name)
        .map_err(|err| format!("could not open archive entry: {err}"))?;
    let max_attachment = MAX_IMPORT_ATTACHMENT_BYTES as u64;
    if entry.size() > max_attachment {
        return Err("attachment exceeds the 16 MiB limit".into());
    }
    if entry.size() > *remaining_total {
        return Err("attachment budget (32 MiB total) exceeded".into());
    }
    let mut bytes = Vec::with_capacity(entry.size().min(max_attachment) as usize);
    entry
        .by_ref()
        .take(max_attachment + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("could not read attachment: {err}"))?;
    if bytes.len() as u64 > max_attachment {
        return Err("attachment exceeds the 16 MiB limit".into());
    }
    if bytes.len() as u64 > *remaining_total {
        return Err("attachment budget (32 MiB total) exceeded".into());
    }
    *remaining_total -= bytes.len() as u64;
    Ok(bytes)
}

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

#[allow(clippy::too_many_arguments)]
fn load_onepux_file<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    file_name: &str,
    document_id: &str,
    file_index: &BTreeMap<String, String>,
    remaining_attachment_budget: &mut u64,
    title: &str,
    result: &mut ImportResult,
    attachments: &mut Vec<AttachmentRef>,
) -> Result<(), ImportError> {
    if attachments.len() >= 1024 {
        result.warn(format!(
            "item {title:?}: more than 1024 attachments, extra file skipped"
        ));
        return Ok(());
    }
    let Some(entry_name) = file_index.get(document_id) else {
        result.warn(format!(
            "item {title:?}: attachment file {file_name:?} (document {document_id:?}) is missing from the archive"
        ));
        return Ok(());
    };
    match read_archive_attachment(archive, entry_name, remaining_attachment_budget) {
        Ok(bytes) => {
            let media_type = crate::guess_media_type(file_name);
            let reference = push_imported_attachment(result, file_name, media_type, bytes)?;
            attachments.push(reference);
        }
        Err(err) => result.warn(format!(
            "item {title:?}: attachment file {file_name:?} skipped: {err}"
        )),
    }
    Ok(())
}

fn parse_onepux_item<R: Read + Seek>(
    value: &Json,
    folder_id: Option<FolderId>,
    now: u64,
    archive: &mut zip::ZipArchive<R>,
    file_index: &BTreeMap<String, String>,
    remaining_attachment_budget: &mut u64,
    result: &mut ImportResult,
) -> Result<Option<Item>, ImportError> {
    let overview = value.get("overview").unwrap_or(&Json::Null);
    let details = value.get("details").unwrap_or(&Json::Null);
    let title = sanitize_title(jstr(overview, "title"), "Imported item");
    let category = jstr(value, "categoryUuid").unwrap_or("");
    let notes = jstr(details, "notesPlain").unwrap_or("").to_owned();
    let mut attachments: Vec<AttachmentRef> = Vec::new();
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
            if let Some(file) = raw.get("file").filter(|file| file.is_object()) {
                let file_name = jstr(file, "fileName").unwrap_or("attachment");
                let document_id = jstr(file, "documentId").unwrap_or("");
                load_onepux_file(
                    archive,
                    file_name,
                    document_id,
                    file_index,
                    remaining_attachment_budget,
                    &title,
                    result,
                    &mut attachments,
                )?;
                continue;
            }
            if raw.is_object()
                && (raw.get("sshKey").is_some()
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
    if let Some(document) = details
        .get("documentAttributes")
        .filter(|doc| doc.is_object())
    {
        let file_name = jstr(document, "fileName").unwrap_or("document");
        let document_id = jstr(document, "documentId").unwrap_or("");
        load_onepux_file(
            archive,
            file_name,
            document_id,
            file_index,
            remaining_attachment_budget,
            &title,
            result,
            &mut attachments,
        )?;
    }
    if skipped_blobs > 0 {
        result.warn(format!(
            "item {title:?}: {skipped_blobs} unsupported field(s) (SSH/passkey or complex value) skipped"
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
        "003" | "006" => ItemKind::SecureNote,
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
        attachments,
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
    let text = {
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
        text
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);

    let root: Json =
        serde_json::from_str(text).map_err(|err| ImportError::Json(err.to_string()))?;
    let file_index = index_archive_files(&mut archive);
    let mut remaining_attachment_budget = MAX_IMPORT_TOTAL_ATTACHMENT_BYTES as u64;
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
                if let Some(parsed) = parse_onepux_item(
                    item,
                    folder_id,
                    now,
                    &mut archive,
                    &file_index,
                    &mut remaining_attachment_budget,
                    &mut result,
                )? {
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
    fn imports_document_and_file_attachments_from_archive() {
        let data = r#"{
          "accounts": [{"vaults": [{"attrs": {"name": "Personal"}, "items": [
            {"uuid": "I1", "favIndex": 0, "createdAt": 10, "updatedAt": 20, "state": "active",
             "categoryUuid": "001", "overview": {"title": "Login"},
             "details": {"loginFields": [{"value": "pw", "name": "password", "designation": "password"}],
               "sections": [{"title": "Files", "fields": [
                 {"title": "Project plan", "id": "F1", "value": {"file": {"fileName": "plan.pdf", "documentId": "DOC1", "decryptedSize": 5}}}
               ]}]}},
            {"uuid": "I2", "favIndex": 0, "createdAt": 10, "updatedAt": 20, "state": "active",
             "categoryUuid": "006", "overview": {"title": "Passport scan"},
             "details": {"documentAttributes": {"fileName": "passport.png", "documentId": "DOC2", "decryptedSize": 4}}},
            {"uuid": "I3", "favIndex": 0, "createdAt": 10, "updatedAt": 20, "state": "active",
             "categoryUuid": "001", "overview": {"title": "Missing file"},
             "details": {"sections": [{"title": "Files", "fields": [
               {"title": "Gone", "id": "F2", "value": {"file": {"fileName": "gone.txt", "documentId": "DOC3", "decryptedSize": 1}}}
             ]}]}}
          ]}]}]
        }"#;
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            writer
                .start_file::<_, ()>("export.data", zip::write::SimpleFileOptions::default())
                .unwrap();
            use std::io::Write as _;
            writer.write_all(data.as_bytes()).unwrap();
            writer
                .start_file::<_, ()>(
                    "files/DOC1___plan.pdf",
                    zip::write::SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(b"%PDF-").unwrap();
            writer
                .start_file::<_, ()>(
                    "files/DOC2___passport.png",
                    zip::write::SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(b"PNG!").unwrap();
            writer.finish().unwrap();
        }
        let result = import_onepux(cursor.get_ref(), 99).unwrap();
        assert_eq!(result.items.len(), 3);
        let login = result.items.iter().find(|i| i.title == "Login").unwrap();
        assert_eq!(login.attachments.len(), 1);
        assert_eq!(login.attachments[0].name, "plan.pdf");
        assert_eq!(login.attachments[0].size_bytes, 5);
        assert_eq!(
            login.attachments[0].media_type.as_deref(),
            Some("application/pdf")
        );
        let blob = result
            .attachments
            .iter()
            .find(|a| a.id == login.attachments[0].id)
            .unwrap();
        assert_eq!(blob.bytes, b"%PDF-");

        let document = result
            .items
            .iter()
            .find(|i| i.title == "Passport scan")
            .unwrap();
        assert!(matches!(document.kind, ItemKind::SecureNote));
        assert_eq!(document.attachments.len(), 1);
        assert_eq!(document.attachments[0].name, "passport.png");
        assert_eq!(
            document.attachments[0].media_type.as_deref(),
            Some("image/png")
        );
        assert_eq!(result.attachments.len(), 2);

        // Missing archive files produce a warning but keep the item.
        let missing = result
            .items
            .iter()
            .find(|i| i.title == "Missing file")
            .unwrap();
        assert!(missing.attachments.is_empty());
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("missing from the archive"))
        );
    }

    #[test]
    fn onepux_parser_survives_mutated_and_truncated_archives() {
        for end in 0..FIXTURE.len() {
            assert!(import_onepux(&FIXTURE[..end], 0).is_err());
        }
        let mut state = 0xabcd_ef01_2345_6789u64;
        for _ in 0..300 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut mutated = FIXTURE.to_vec();
            let index = (state as usize) % mutated.len();
            mutated[index] ^= ((state >> 24) as u8).max(1);
            let _ = import_onepux(&mutated, 42);
        }
        for len in 0..128usize {
            let mut bytes = vec![0u8; len];
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            let _ = import_onepux(&bytes, 42);
        }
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
