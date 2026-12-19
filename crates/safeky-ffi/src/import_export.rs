// SPDX-License-Identifier: GPL-3.0-or-later
//! UniFFI wrappers for local import previews and plaintext exports.

use safeky_import::{
    ImportResult, import_bitwarden_json_with_password, import_csv, import_kdbx, import_onepux,
};

use crate::convert::{folder_to_record, hex_encode, i64_to_u64, item_to_record};
use crate::error::FfiError;
use crate::records::{ImportPreviewRecord, ImportedAttachmentRecord};

fn preview_from_import(result: ImportResult) -> Result<ImportPreviewRecord, FfiError> {
    let items = result
        .items
        .iter()
        .map(item_to_record)
        .collect::<Result<Vec<_>, _>>()?;
    let folders = result.folders.iter().map(folder_to_record).collect();
    let attachments = result
        .attachments
        .iter()
        .map(|attachment| ImportedAttachmentRecord {
            id: hex_encode(attachment.id.as_bytes()),
            name: attachment.name.clone(),
            media_type: attachment.media_type.clone(),
            bytes: attachment.bytes.clone(),
        })
        .collect();
    Ok(ImportPreviewRecord {
        items,
        folders,
        attachments,
        warnings: result.warnings,
    })
}

/// Parse a Bitwarden JSON export (unencrypted or password-protected) locally.
#[uniffi::export]
pub fn import_bitwarden_json(
    data: Vec<u8>,
    password: Option<String>,
    now: i64,
) -> Result<ImportPreviewRecord, FfiError> {
    let now = i64_to_u64(now, "now")?;
    let result = import_bitwarden_json_with_password(&data, password.as_deref(), now)?;
    preview_from_import(result)
}

/// Parse a generic CSV export (Chrome/Edge/Firefox/LastPass/1Password/CSV)
/// locally.
#[uniffi::export]
pub fn import_csv_file(data: Vec<u8>, now: i64) -> Result<ImportPreviewRecord, FfiError> {
    let now = i64_to_u64(now, "now")?;
    let result = import_csv(&data, now)?;
    preview_from_import(result)
}

/// Parse a KeePass KDBX database locally using password and/or keyfile.
#[uniffi::export]
pub fn import_kdbx_file(
    data: Vec<u8>,
    password: Option<String>,
    keyfile: Option<Vec<u8>>,
    now: i64,
) -> Result<ImportPreviewRecord, FfiError> {
    let now = i64_to_u64(now, "now")?;
    let result = import_kdbx(&data, password.as_deref(), keyfile.as_deref(), now)?;
    preview_from_import(result)
}

/// Parse a 1Password 1PUX archive locally.
#[uniffi::export]
pub fn import_onepux_file(data: Vec<u8>, now: i64) -> Result<ImportPreviewRecord, FfiError> {
    let now = i64_to_u64(now, "now")?;
    let result = import_onepux(&data, now)?;
    preview_from_import(result)
}
