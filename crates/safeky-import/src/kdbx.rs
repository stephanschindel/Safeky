// SPDX-License-Identifier: GPL-3.0-or-later
//! KeePass KDBX import (password and/or keyfile).
//!
//! Supported: KDBX 3.1 and KDBX 4.x files readable by the `keepass` crate.
//! Entries are imported as login items; the full group hierarchy below the
//! root group becomes nested folders, custom fields become `custom_fields`,
//! the `otp` field is parsed as an `otpauth://` URI or bare Base32 secret,
//! password history and entry attachments are preserved, and creation /
//! modification timestamps are mapped to Unix seconds.

use std::collections::HashMap;

use keepass::db::fields;
use keepass::db::{EntryRef, GroupId, GroupRef};
use keepass::{Database, DatabaseKey};
use safeky_model::{
    AttachmentRef, CustomField, Folder, FolderId, Item, ItemKind, LoginData, PasswordHistoryEntry,
    Totp,
};

use crate::{
    ImportError, ImportResult, MAX_IMPORT_ATTACHMENT_BYTES, MAX_IMPORT_TOTAL_ATTACHMENT_BYTES,
    new_folder_id, new_item_id, parse_totp, push_imported_attachment, sanitize_title,
};

const STANDARD_FIELDS: [&str; 6] = [
    fields::TITLE,
    fields::USERNAME,
    fields::PASSWORD,
    fields::URL,
    fields::NOTES,
    fields::OTP,
];

const MAX_HISTORY_ENTRIES: usize = 10_000;

fn collect_groups(
    group: GroupRef<'_>,
    parent_folder: Option<FolderId>,
    map: &mut HashMap<GroupId, FolderId>,
    result: &mut ImportResult,
) -> Result<(), ImportError> {
    for child in group.groups() {
        let name = child.name.trim();
        let folder_id = if name.is_empty() {
            result.warn("KDBX group with empty name skipped");
            parent_folder
        } else {
            let id = new_folder_id()?;
            let folder = Folder {
                id,
                name: name.to_owned(),
                parent_id: parent_folder,
            };
            if let Err(err) = folder.validate() {
                result.warn(format!("KDBX group {name:?} skipped: {err}"));
                parent_folder
            } else {
                result.folders.push(folder);
                map.insert(child.id(), id);
                Some(id)
            }
        };
        collect_groups(child, folder_id, map, result)?;
    }
    Ok(())
}

fn naive_to_unix(value: Option<chrono::NaiveDateTime>) -> Option<u64> {
    let timestamp = value?.and_utc().timestamp();
    u64::try_from(timestamp).ok()
}

fn entry_attachments(
    entry: &EntryRef<'_>,
    title: &str,
    attachment_budget: &mut u64,
    result: &mut ImportResult,
) -> Result<Vec<AttachmentRef>, ImportError> {
    let mut attachments = Vec::new();
    for (name, attachment) in entry.attachments_named() {
        if attachments.len() >= 1024 {
            result.warn(format!(
                "entry {title:?}: more than 1024 attachments, extra attachments skipped"
            ));
            break;
        }
        let bytes = attachment.get().clone();
        if bytes.len() > MAX_IMPORT_ATTACHMENT_BYTES || bytes.len() as u64 > *attachment_budget {
            result.warn(format!(
                "entry {title:?}: attachment {name:?} skipped (16 MiB/32 MiB import limit)"
            ));
            continue;
        }
        *attachment_budget -= bytes.len() as u64;
        let media_type = crate::guess_media_type(name);
        let reference = push_imported_attachment(result, name, media_type, bytes)?;
        attachments.push(reference);
    }
    Ok(attachments)
}

fn entry_history(entry: &EntryRef<'_>) -> Vec<PasswordHistoryEntry> {
    let Some(history) = entry.history.as_ref() else {
        return Vec::new();
    };
    let mut entries: Vec<PasswordHistoryEntry> = history
        .get_entries()
        .iter()
        .filter_map(|version| {
            let password = version.get(fields::PASSWORD).unwrap_or("");
            if password.is_empty() {
                return None;
            }
            Some(PasswordHistoryEntry {
                password: password.to_owned(),
                changed_at: naive_to_unix(version.times.last_modification).unwrap_or(0),
            })
        })
        .collect();
    entries.sort_by_key(|entry| entry.changed_at);
    entries.dedup_by(|a, b| a.password == b.password && a.changed_at == b.changed_at);
    let len = entries.len();
    if len > MAX_HISTORY_ENTRIES {
        entries.drain(..len - MAX_HISTORY_ENTRIES);
    }
    entries
}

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
            .with_keyfile(&mut std::io::Cursor::new(keyfile))
            .map_err(|err| ImportError::InvalidInput(format!("invalid KDBX keyfile: {err}")))?;
    }

    let db = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Database::open(&mut std::io::Cursor::new(input), key)
    }))
    .map_err(|_| ImportError::InvalidInput("KDBX parser aborted on malformed input".into()))?
    .map_err(|err| ImportError::InvalidInput(format!("could not open KDBX database: {err}")))?;

    let mut result = ImportResult::default();
    let mut attachment_budget = MAX_IMPORT_TOTAL_ATTACHMENT_BYTES as u64;
    let mut group_folders: HashMap<GroupId, FolderId> = HashMap::new();
    collect_groups(db.root(), None, &mut group_folders, &mut result)?;

    for entry in db.iter_all_entries() {
        let title = sanitize_title(entry.get_title(), "Imported item");
        let folder_id = group_folders.get(&entry.parent().id()).copied();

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

        let attachments = entry_attachments(&entry, &title, &mut attachment_budget, &mut result)?;
        let password_history = entry_history(&entry);
        let created_at = naive_to_unix(entry.times.creation).unwrap_or(now);
        let updated_at = naive_to_unix(entry.times.last_modification).unwrap_or(created_at);

        let item = Item {
            id: new_item_id()?,
            title: title.clone(),
            folder_id,
            favorite: false,
            notes,
            tags: entry.tags.clone(),
            created_at,
            updated_at,
            kind: ItemKind::Login(LoginData {
                username,
                password,
                urls,
                totp,
                passkeys: Vec::new(),
                password_history,
            }),
            custom_fields,
            attachments,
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

fn value_is_hidden(entry: &EntryRef<'_>, key: &str) -> bool {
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
            entry.set_protected(fields::PASSWORD, "old-secret");
            entry.set_unprotected(fields::URL, "https://example.com");
            entry.set_unprotected(fields::NOTES, "from kdbx");
            entry.set_unprotected(
                fields::OTP,
                "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            );
            entry.set_unprotected("PIN", "1234");
            entry.tags.push("keepass".into());
            entry.times.last_modification = Some(keepass::db::Times::epoch());
            let mut tracked = entry.track_changes();
            tracked.set_protected(fields::PASSWORD, "s3cret");
            tracked.add_attachment(
                "recovery.txt",
                keepass::db::Value::unprotected(b"codes".to_vec()),
            );
        }
        {
            let mut root = db.root_mut();
            let mut group = root.add_group();
            group.name = "Work".into();
            let mut entry = group.add_entry();
            entry.set_unprotected(fields::TITLE, "Group Login");
            entry.set_unprotected(fields::USERNAME, "bob");
            entry.set_protected(fields::PASSWORD, "pw2");
            let mut nested = group.add_group();
            nested.name = "Nested".into();
            let mut nested_entry = nested.add_entry();
            nested_entry.set_unprotected(fields::TITLE, "Nested Login");
            nested_entry.set_unprotected(fields::USERNAME, "carol");
            nested_entry.set_protected(fields::PASSWORD, "pw3");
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
        assert_eq!(result.items.len(), 3);
        assert_eq!(result.folders.len(), 2);
        let work = result.folders.iter().find(|f| f.name == "Work").unwrap();
        assert!(work.parent_id.is_none());
        let nested = result.folders.iter().find(|f| f.name == "Nested").unwrap();
        assert_eq!(nested.parent_id, Some(work.id));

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
        assert_eq!(first.attachments.len(), 1);
        assert_eq!(first.attachments[0].name, "recovery.txt");
        let blob = result
            .attachments
            .iter()
            .find(|a| a.id == first.attachments[0].id)
            .unwrap();
        assert_eq!(blob.bytes, b"codes");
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
        assert_eq!(second.folder_id, Some(work.id));
        let third = result
            .items
            .iter()
            .find(|i| i.title == "Nested Login")
            .unwrap();
        assert_eq!(third.folder_id, Some(nested.id));
    }

    #[test]
    fn kdbx_parser_rejects_mutated_and_truncated_files_without_panicking() {
        let bytes = sample_kdbx("robustness-password");
        for end in [0usize, 1, 4, 8, 16, bytes.len() / 2, bytes.len() - 1] {
            assert!(import_kdbx(&bytes[..end], Some("robustness-password"), None, 0).is_err());
        }
        let mut state = 0x5555_aaaa_1234_9876u64;
        for _ in 0..25 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut mutated = bytes.clone();
            let index = (state as usize) % mutated.len();
            mutated[index] ^= ((state >> 24) as u8).max(1);
            let _ = import_kdbx(&mutated, Some("robustness-password"), None, 0);
        }
    }

    #[test]
    fn wrong_password_fails_closed() {
        let bytes = sample_kdbx("right");
        assert!(import_kdbx(&bytes, Some("wrong"), None, 0).is_err());
        assert!(import_kdbx(&bytes, None, None, 0).is_err());
        assert!(import_kdbx(&[0u8; 32], Some("x"), None, 0).is_err());
    }
}
