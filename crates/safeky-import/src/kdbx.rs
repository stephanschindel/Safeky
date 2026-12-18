// SPDX-License-Identifier: GPL-3.0-or-later
//! KeePass KDBX import (password and/or keyfile).
//!
//! Supported: KDBX 3.1 and KDBX 4.x files readable by the `keepass` crate.
//! Entries are imported as login items; the parent group (except the root
//! group) becomes a folder, custom fields become `custom_fields`, and the
//! `otp` field is parsed as an `otpauth://` URI or bare Base32 secret.
//! Attachments are not imported yet.

use std::collections::BTreeMap;
use std::io::Cursor;

use keepass::db::fields;
use keepass::{Database, DatabaseKey};
use safeky_model::{CustomField, Folder, FolderId, Item, ItemKind, LoginData, Totp};

use crate::{ImportError, ImportResult, new_folder_id, new_item_id, parse_totp, sanitize_title};

const STANDARD_FIELDS: [&str; 6] = [
    fields::TITLE,
    fields::USERNAME,
    fields::PASSWORD,
    fields::URL,
    fields::NOTES,
    fields::OTP,
];

/// Import a KDBX database. At least one of `password` or `keyfile` must be
/// supplied. Returns a clear error for a wrong credential or corrupt file.
pub fn import_kdbx(
    input: &[u8],
    password: Option<&str>,
    keyfile: Option<&[u8]>,
    now: u64,
) -> Result<ImportResult, ImportError> {
    if password.is_none() && keyfile.is_none() {
        return Err(ImportError::InvalidInput(
            "KDBX import requires a password and/or keyfile".into(),
        ));
    }

    let mut key = DatabaseKey::new();
    if let Some(password) = password {
        key = key.with_password(password);
    }
    if let Some(keyfile) = keyfile {
        key = key
            .with_keyfile(&mut Cursor::new(keyfile))
            .map_err(|err| ImportError::InvalidInput(format!("invalid KDBX keyfile: {err}")))?;
    }

    let db = Database::open(&mut Cursor::new(input), key)
        .map_err(|err| ImportError::InvalidInput(format!("could not open KDBX database: {err}")))?;

    let root_name = db.root().name.clone();
    let mut result = ImportResult::default();
    let mut folders_by_name: BTreeMap<String, FolderId> = BTreeMap::new();

    for entry in db.iter_all_entries() {
        let title = sanitize_title(entry.get_title(), "Imported item");

        let mut folder_id = None;
        let parent = entry.parent();
        let parent_name = parent.name.trim();
        if parent_name != root_name.trim() && !parent_name.is_empty() {
            if let Some(existing) = folders_by_name.get(parent_name) {
                folder_id = Some(*existing);
            } else {
                let id = new_folder_id()?;
                let folder = Folder {
                    id,
                    name: parent_name.to_owned(),
                    parent_id: None,
                };
                if folder.validate().is_ok() {
                    folders_by_name.insert(parent_name.to_owned(), id);
                    result.folders.push(folder);
                    folder_id = Some(id);
                } else {
                    result.warn(format!(
                        "entry {title:?}: invalid group name {parent_name:?}, imported without folder"
                    ));
                }
            }
        }

        let username = entry.get_username().unwrap_or("").to_owned();
        let password = entry.get_password().unwrap_or("").to_owned();
        let urls: Vec<String> = entry
            .get_url()
            .map(|url| {
                url.split_whitespace()
                    .filter(|part| !part.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let notes = entry.get(fields::NOTES).unwrap_or("").to_owned();

        let totp: Option<Totp> = match entry.get_raw_otp_value() {
            Some(raw) if !raw.trim().is_empty() => match parse_totp(raw) {
                Ok(totp) => Some(totp),
                Err(err) => {
                    result.warn(format!("entry {title:?}: TOTP skipped: {err}"));
                    None
                }
            },
            _ => None,
        };

        let custom_fields: Vec<CustomField> = entry
            .fields
            .iter()
            .filter(|(key, _)| {
                !STANDARD_FIELDS
                    .iter()
                    .any(|standard| standard.eq_ignore_ascii_case(key))
            })
            .filter_map(|(key, value)| {
                let value = value.as_str();
                if key.trim().is_empty() || value.is_empty() {
                    return None;
                }
                Some(CustomField {
                    name: key.clone(),
                    value: value.to_owned(),
                    hidden: value_is_hidden(&entry, key),
                })
            })
            .collect();

        let item = Item {
            id: new_item_id()?,
            title: title.clone(),
            folder_id,
            favorite: false,
            notes,
            tags: entry.tags.clone(),
            created_at: now,
            updated_at: now,
            kind: ItemKind::Login(LoginData {
                username,
                password,
                urls,
                totp,
                passkeys: Vec::new(),
                password_history: Vec::new(),
            }),
            custom_fields,
            attachments: Vec::new(),
        };
        if let Err(err) = item.validate() {
            result.warn(format!(
                "entry {title:?}: validation failed, skipped: {err}"
            ));
            continue;
        }
        result.items.push(item);
    }

    Ok(result)
}

fn value_is_hidden(entry: &keepass::db::EntryRef<'_>, key: &str) -> bool {
    entry
        .fields
        .get(key)
        .is_some_and(|value| value.is_protected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::DatabaseKey;

    fn sample_kdbx(password: &str) -> Vec<u8> {
        let mut db = Database::new();
        {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected(fields::TITLE, "KeePass Login");
            entry.set_unprotected(fields::USERNAME, "alice");
            entry.set_protected(fields::PASSWORD, "s3cret");
            entry.set_unprotected(fields::URL, "https://example.com");
            entry.set_unprotected(fields::NOTES, "from kdbx");
            entry.set_unprotected(
                fields::OTP,
                "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            );
            entry.set_unprotected("PIN", "1234");
            entry.tags.push("keepass".into());
        }
        {
            let mut root = db.root_mut();
            let mut group = root.add_group();
            group.name = "Work".into();
            let mut entry = group.add_entry();
            entry.set_unprotected(fields::TITLE, "Group Login");
            entry.set_unprotected(fields::USERNAME, "bob");
            entry.set_protected(fields::PASSWORD, "pw2");
        }
        let mut bytes = Vec::new();
        db.save(&mut bytes, DatabaseKey::new().with_password(password))
            .expect("save test kdbx");
        bytes
    }

    #[test]
    fn imports_entries_groups_custom_fields_and_totp() {
        let bytes = sample_kdbx("test-password");
        let result = import_kdbx(&bytes, Some("test-password"), None, 123).unwrap();
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.folders.len(), 1);
        assert_eq!(result.folders[0].name, "Work");

        let first = result
            .items
            .iter()
            .find(|i| i.title == "KeePass Login")
            .unwrap();
        assert_eq!(first.notes, "from kdbx");
        assert_eq!(first.tags, vec!["keepass"]);
        assert_eq!(first.custom_fields.len(), 1);
        assert_eq!(first.custom_fields[0].name, "PIN");
        assert_eq!(first.custom_fields[0].value, "1234");
        let ItemKind::Login(login) = &first.kind else {
            panic!("expected login");
        };
        assert_eq!(login.username, "alice");
        assert_eq!(login.password, "s3cret");
        assert_eq!(login.urls, vec!["https://example.com"]);
        assert!(login.totp.is_some());

        let second = result
            .items
            .iter()
            .find(|i| i.title == "Group Login")
            .unwrap();
        assert_eq!(second.folder_id, Some(result.folders[0].id));
    }

    #[test]
    fn wrong_password_fails_closed() {
        let bytes = sample_kdbx("right");
        assert!(import_kdbx(&bytes, Some("wrong"), None, 0).is_err());
        assert!(import_kdbx(&bytes, None, None, 0).is_err());
        assert!(import_kdbx(&[0u8; 32], Some("x"), None, 0).is_err());
    }
}
