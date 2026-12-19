// SPDX-License-Identifier: GPL-3.0-or-later
//! Single-file encrypted vault container and unlock/seal logic.

use std::collections::{BTreeMap, BTreeSet};

use safeky_crypto::aead::{SealedBytes, SymmetricKey, open, seal, unwrap_key, wrap_key};
use safeky_crypto::kdf::{Argon2Params, derive_key_from_passphrase, derive_subkey};
use safeky_crypto::random_array;
use safeky_model::cbor::{self, Value};
use safeky_model::{AttachmentId, Folder, FolderId, Item, ItemId};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::{RecoveryCode, VaultError};

const FORMAT_VAULT: &str = "safeky-vault-v1";
const FORMAT_META: &str = "safeky-meta-v1";
const FORMAT_ITEM: &str = "safeky-item-v1";
const FORMAT_ATTACHMENT: &str = "safeky-attachment-v1";
const FORMAT_MANIFEST: &str = "safeky-manifest-v1";
const SUITE: &str = "SAFEKY-V1";
const SALT_LEN: usize = 16;
const MAX_VAULT_NAME_LEN: usize = 1024;
pub const MIN_PASSPHRASE_LEN: usize = 12;
/// Defensive upper bounds for KDF parameters read from untrusted vault files.
/// They prevent a crafted header from requesting unbounded CPU or memory.
const MAX_KDF_M_COST_KIB: u32 = 512 * 1024; // 512 MiB
const MAX_KDF_T_COST: u32 = 16;
const MAX_KDF_P_COST: u32 = 8;
const MAX_KDF_WORK_UNITS: u64 = 4 * 1024 * 1024; // m_cost_kib * t_cost

fn validate_passphrase(passphrase: &[u8]) -> Result<(), VaultError> {
    if passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err(VaultError::Format(format!(
            "passphrase must be at least {MIN_PASSPHRASE_LEN} bytes"
        )));
    }
    Ok(())
}

/// 128-bit vault identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultId([u8; 16]);

impl VaultId {
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn to_bytes(self) -> [u8; 16] {
        self.0
    }

    fn random() -> Result<Self, VaultError> {
        Ok(Self(random_array::<16>()?))
    }

    fn to_value(self) -> Value {
        Value::Bytes(self.0.to_vec())
    }

    fn from_value(value: Value, field: &str) -> Result<Self, VaultError> {
        let bytes = expect_bytes(value, field)?;
        Self::from_slice(&bytes).map_err(|_| {
            VaultError::Format(format!("{field} must be 16 bytes, got {}", bytes.len()))
        })
    }

    fn from_slice(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != 16 {
            return Err(VaultError::Format(format!(
                "vault id must be 16 bytes, got {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }
}

fn kv(key: &str, value: Value) -> (Value, Value) {
    (Value::Text(key.to_owned()), value)
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

struct Fields {
    context: String,
    entries: BTreeMap<String, Value>,
}

impl Fields {
    fn new(value: Value, context: &str) -> Result<Self, VaultError> {
        let Value::Map(entries) = value else {
            return Err(VaultError::Format(format!("{context} must be a map")));
        };
        let mut map = BTreeMap::new();
        for (key, value) in entries {
            let Value::Text(key) = key else {
                return Err(VaultError::Format(format!(
                    "{context} has a non-text map key"
                )));
            };
            if map.insert(key.clone(), value).is_some() {
                return Err(VaultError::Format(format!(
                    "{context} has duplicate key {key:?}"
                )));
            }
        }
        Ok(Self {
            context: context.to_owned(),
            entries: map,
        })
    }

    fn required(&mut self, key: &str) -> Result<Value, VaultError> {
        self.entries
            .remove(key)
            .ok_or_else(|| VaultError::Format(format!("missing field {}.{key}", self.context)))
    }

    fn finish(self) -> Result<(), VaultError> {
        if let Some((key, _)) = self.entries.into_iter().next() {
            return Err(VaultError::Format(format!(
                "unexpected field {}.{key}",
                self.context
            )));
        }
        Ok(())
    }
}

fn expect_text(value: Value, field: &str) -> Result<String, VaultError> {
    match value {
        Value::Text(value) => Ok(value),
        _ => Err(VaultError::Format(format!("{field} must be text"))),
    }
}

fn expect_bytes(value: Value, field: &str) -> Result<Vec<u8>, VaultError> {
    match value {
        Value::Bytes(value) => Ok(value),
        _ => Err(VaultError::Format(format!("{field} must be bytes"))),
    }
}

fn expect_u64(value: Value, field: &str) -> Result<u64, VaultError> {
    match value {
        Value::Int(value) if value >= 0 => Ok(value as u64),
        _ => Err(VaultError::Format(format!(
            "{field} must be a non-negative integer"
        ))),
    }
}

fn expect_u32(value: Value, field: &str) -> Result<u32, VaultError> {
    let value = expect_u64(value, field)?;
    u32::try_from(value).map_err(|_| VaultError::Format(format!("{field} exceeds u32")))
}

fn expect_array(value: Value, field: &str) -> Result<Vec<Value>, VaultError> {
    match value {
        Value::Array(values) => Ok(values),
        _ => Err(VaultError::Format(format!("{field} must be an array"))),
    }
}

fn v_uint(value: u64, field: &str) -> Result<Value, VaultError> {
    let signed = i64::try_from(value)
        .map_err(|_| VaultError::Format(format!("{field} exceeds i64::MAX")))?;
    Ok(Value::Int(signed))
}

fn item_id_value(id: ItemId) -> Value {
    Value::Bytes(id.to_bytes().to_vec())
}

fn parse_item_id(value: Value, field: &str) -> Result<ItemId, VaultError> {
    let bytes = expect_bytes(value, field)?;
    ItemId::from_slice(&bytes)
        .map_err(|_| VaultError::Format(format!("{field} must be 16 bytes, got {}", bytes.len())))
}

fn attachment_id_value(id: AttachmentId) -> Value {
    Value::Bytes(id.to_bytes().to_vec())
}

fn parse_attachment_id(value: Value, field: &str) -> Result<AttachmentId, VaultError> {
    let bytes = expect_bytes(value, field)?;
    AttachmentId::from_slice(&bytes)
        .map_err(|_| VaultError::Format(format!("{field} must be 16 bytes, got {}", bytes.len())))
}

// ---------------------------------------------------------------------------
// KDF header and AAD construction
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct KdfHeader {
    salt: [u8; SALT_LEN],
    params: Argon2Params,
}

impl KdfHeader {
    fn new(params: Argon2Params, salt: [u8; SALT_LEN]) -> Self {
        Self { salt, params }
    }

    fn to_value(&self) -> Result<Value, VaultError> {
        Ok(Value::Map(vec![
            kv("algorithm", text("argon2id")),
            kv("salt", Value::Bytes(self.salt.to_vec())),
            kv(
                "m_cost_kib",
                v_uint(u64::from(self.params.m_cost_kib), "kdf.m_cost_kib")?,
            ),
            kv(
                "t_cost",
                v_uint(u64::from(self.params.t_cost), "kdf.t_cost")?,
            ),
            kv(
                "p_cost",
                v_uint(u64::from(self.params.p_cost), "kdf.p_cost")?,
            ),
        ]))
    }

    fn from_value(value: Value, context: &str) -> Result<Self, VaultError> {
        let mut fields = Fields::new(value, context)?;
        let algorithm = expect_text(
            fields.required("algorithm")?,
            &format!("{context}.algorithm"),
        )?;
        if algorithm != "argon2id" {
            return Err(VaultError::Format(format!(
                "{context}.algorithm must be argon2id"
            )));
        }
        let salt_bytes = expect_bytes(fields.required("salt")?, &format!("{context}.salt"))?;
        if salt_bytes.len() != SALT_LEN {
            return Err(VaultError::Format(format!(
                "{context}.salt must be {SALT_LEN} bytes, got {}",
                salt_bytes.len()
            )));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&salt_bytes);
        let m_cost_kib = expect_u32(
            fields.required("m_cost_kib")?,
            &format!("{context}.m_cost_kib"),
        )?;
        let t_cost = expect_u32(fields.required("t_cost")?, &format!("{context}.t_cost"))?;
        let p_cost = expect_u32(fields.required("p_cost")?, &format!("{context}.p_cost"))?;
        fields.finish()?;
        if m_cost_kib > MAX_KDF_M_COST_KIB
            || t_cost > MAX_KDF_T_COST
            || p_cost > MAX_KDF_P_COST
            || u64::from(m_cost_kib).saturating_mul(u64::from(t_cost)) > MAX_KDF_WORK_UNITS
        {
            return Err(VaultError::Format(format!(
                "{context} parameters exceed safety bounds (m_cost_kib <= {MAX_KDF_M_COST_KIB}, t_cost <= {MAX_KDF_T_COST}, p_cost <= {MAX_KDF_P_COST}, m_cost_kib*t_cost <= {MAX_KDF_WORK_UNITS})"
            )));
        }
        let params = Argon2Params::new(m_cost_kib, t_cost, p_cost).map_err(VaultError::Crypto)?;
        Ok(Self { salt, params })
    }
}

fn epoch_context(vault_id: VaultId, epoch: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[..16].copy_from_slice(vault_id.as_bytes());
    out[16..].copy_from_slice(&epoch.to_be_bytes());
    out
}

fn vault_aad(vault_id: VaultId, kdf: &KdfHeader, purpose: &str) -> Result<Vec<u8>, VaultError> {
    let value = Value::Map(vec![
        kv("format", text(FORMAT_VAULT)),
        kv("purpose", text(purpose)),
        kv("suite", text(SUITE)),
        kv("vault_id", vault_id.to_value()),
        kv("kdf", kdf.to_value()?),
    ]);
    Ok(cbor::encode(&value)?)
}

fn wrap_vault_aad(vault_id: VaultId, epoch: u64) -> Result<Vec<u8>, VaultError> {
    let value = Value::Map(vec![
        kv("format", text(FORMAT_VAULT)),
        kv("purpose", text("wrap-vault")),
        kv("suite", text(SUITE)),
        kv("vault_id", vault_id.to_value()),
        kv("epoch", v_uint(epoch, "epoch")?),
    ]);
    Ok(cbor::encode(&value)?)
}

fn meta_aad(vault_id: VaultId, epoch: u64) -> Result<Vec<u8>, VaultError> {
    let value = Value::Map(vec![
        kv("format", text(FORMAT_META)),
        kv("purpose", text("vault-meta")),
        kv("vault_id", vault_id.to_value()),
        kv("epoch", v_uint(epoch, "epoch")?),
    ]);
    Ok(cbor::encode(&value)?)
}

fn item_aad(
    vault_id: VaultId,
    epoch: u64,
    item_id: ItemId,
    purpose: &str,
) -> Result<Vec<u8>, VaultError> {
    let value = Value::Map(vec![
        kv("format", text(FORMAT_ITEM)),
        kv("purpose", text(purpose)),
        kv("vault_id", vault_id.to_value()),
        kv("epoch", v_uint(epoch, "epoch")?),
        kv("item_id", item_id_value(item_id)),
    ]);
    Ok(cbor::encode(&value)?)
}

fn attachment_aad(
    vault_id: VaultId,
    epoch: u64,
    attachment_id: AttachmentId,
    purpose: &str,
) -> Result<Vec<u8>, VaultError> {
    let value = Value::Map(vec![
        kv("format", text(FORMAT_ATTACHMENT)),
        kv("purpose", text(purpose)),
        kv("vault_id", vault_id.to_value()),
        kv("epoch", v_uint(epoch, "epoch")?),
        kv("attachment_id", attachment_id_value(attachment_id)),
    ]);
    Ok(cbor::encode(&value)?)
}

fn manifest_aad(vault_id: VaultId, epoch: u64) -> Result<Vec<u8>, VaultError> {
    let value = Value::Map(vec![
        kv("format", text(FORMAT_MANIFEST)),
        kv("purpose", text("vault-manifest")),
        kv("vault_id", vault_id.to_value()),
        kv("epoch", v_uint(epoch, "epoch")?),
    ]);
    Ok(cbor::encode(&value)?)
}

fn wrap_root_with_passphrase(
    passphrase: &[u8],
    kdf: &KdfHeader,
    vault_id: VaultId,
    root_key: &SymmetricKey,
) -> Result<Vec<u8>, VaultError> {
    let kek = derive_key_from_passphrase(passphrase, &kdf.salt, &kdf.params)
        .map_err(VaultError::Crypto)?;
    let wrap_key =
        derive_subkey(&kek, vault_id.as_bytes(), "wrap-root").map_err(VaultError::Crypto)?;
    let aad = vault_aad(vault_id, kdf, "wrap-root")?;
    wrap_key_bytes(&wrap_key, root_key, &aad)
}

fn wrap_root_with_recovery(
    recovery_secret: &[u8; 32],
    kdf: &KdfHeader,
    vault_id: VaultId,
    root_key: &SymmetricKey,
) -> Result<Vec<u8>, VaultError> {
    let kek = derive_key_from_passphrase(recovery_secret, &kdf.salt, &kdf.params)
        .map_err(VaultError::Crypto)?;
    let wrap_key = derive_subkey(&kek, vault_id.as_bytes(), "wrap-root-recovery")
        .map_err(VaultError::Crypto)?;
    let aad = vault_aad(vault_id, kdf, "wrap-root-recovery")?;
    wrap_key_bytes(&wrap_key, root_key, &aad)
}

fn wrap_key_bytes(
    wrapping_key: &SymmetricKey,
    key: &SymmetricKey,
    aad: &[u8],
) -> Result<Vec<u8>, VaultError> {
    Ok(wrap_key(wrapping_key, key, aad)?.to_bytes())
}

fn unwrap_key_bytes(
    wrapping_key: &SymmetricKey,
    wrapped: &[u8],
    aad: &[u8],
) -> Result<SymmetricKey, VaultError> {
    let sealed = SealedBytes::from_bytes(wrapped)?;
    Ok(unwrap_key(wrapping_key, &sealed, aad)?)
}

fn wrap_vault_key_bytes(
    root_key: &SymmetricKey,
    vault_key: &SymmetricKey,
    vault_id: VaultId,
    epoch: u64,
) -> Result<Vec<u8>, VaultError> {
    let context = epoch_context(vault_id, epoch);
    let wrapping_key =
        derive_subkey(root_key, &context, "wrap-vault").map_err(VaultError::Crypto)?;
    wrap_key_bytes(&wrapping_key, vault_key, &wrap_vault_aad(vault_id, epoch)?)
}

fn unwrap_vault_key(
    root_key: &SymmetricKey,
    vault_id: VaultId,
    epoch: u64,
    wrapped: &[u8],
) -> Result<SymmetricKey, VaultError> {
    let context = epoch_context(vault_id, epoch);
    let wrapping_key =
        derive_subkey(root_key, &context, "wrap-vault").map_err(VaultError::Crypto)?;
    unwrap_key_bytes(&wrapping_key, wrapped, &wrap_vault_aad(vault_id, epoch)?)
}

// ---------------------------------------------------------------------------
// Item record
// ---------------------------------------------------------------------------

struct ItemRecord {
    vault_id: VaultId,
    epoch: u64,
    item_id: ItemId,
    wrapped_item_key: Vec<u8>,
    payload: Vec<u8>,
}

impl ItemRecord {
    fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let value = Value::Map(vec![
            kv("format", text(FORMAT_ITEM)),
            kv("vault_id", self.vault_id.to_value()),
            kv("epoch", v_uint(self.epoch, "item.epoch")?),
            kv("item_id", item_id_value(self.item_id)),
            kv(
                "wrapped_item_key",
                Value::Bytes(self.wrapped_item_key.clone()),
            ),
            kv("payload", Value::Bytes(self.payload.clone())),
        ]);
        Ok(cbor::encode(&value)?)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let value = cbor::decode(bytes)?;
        let mut fields = Fields::new(value, "item record")?;
        let format = expect_text(fields.required("format")?, "item.format")?;
        if format != FORMAT_ITEM {
            return Err(VaultError::Format(format!(
                "unsupported item record format {format:?}"
            )));
        }
        let vault_id = VaultId::from_value(fields.required("vault_id")?, "item.vault_id")?;
        let epoch = expect_u64(fields.required("epoch")?, "item.epoch")?;
        let item_id = parse_item_id(fields.required("item_id")?, "item.item_id")?;
        let wrapped_item_key = expect_bytes(
            fields.required("wrapped_item_key")?,
            "item.wrapped_item_key",
        )?;
        let payload = expect_bytes(fields.required("payload")?, "item.payload")?;
        fields.finish()?;
        Ok(Self {
            vault_id,
            epoch,
            item_id,
            wrapped_item_key,
            payload,
        })
    }
}

struct AttachmentRecord {
    vault_id: VaultId,
    epoch: u64,
    attachment_id: AttachmentId,
    wrapped_attachment_key: Vec<u8>,
    payload: Vec<u8>,
}

impl AttachmentRecord {
    fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let value = Value::Map(vec![
            kv("format", text(FORMAT_ATTACHMENT)),
            kv("vault_id", self.vault_id.to_value()),
            kv("epoch", v_uint(self.epoch, "attachment.epoch")?),
            kv("attachment_id", attachment_id_value(self.attachment_id)),
            kv(
                "wrapped_attachment_key",
                Value::Bytes(self.wrapped_attachment_key.clone()),
            ),
            kv("payload", Value::Bytes(self.payload.clone())),
        ]);
        Ok(cbor::encode(&value)?)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let value = cbor::decode(bytes)?;
        let mut fields = Fields::new(value, "attachment record")?;
        let format = expect_text(fields.required("format")?, "attachment.format")?;
        if format != FORMAT_ATTACHMENT {
            return Err(VaultError::Format(format!(
                "unsupported attachment record format {format:?}"
            )));
        }
        let vault_id = VaultId::from_value(fields.required("vault_id")?, "attachment.vault_id")?;
        let epoch = expect_u64(fields.required("epoch")?, "attachment.epoch")?;
        let attachment_id = parse_attachment_id(
            fields.required("attachment_id")?,
            "attachment.attachment_id",
        )?;
        let wrapped_attachment_key = expect_bytes(
            fields.required("wrapped_attachment_key")?,
            "attachment.wrapped_attachment_key",
        )?;
        let payload = expect_bytes(fields.required("payload")?, "attachment.payload")?;
        fields.finish()?;
        Ok(Self {
            vault_id,
            epoch,
            attachment_id,
            wrapped_attachment_key,
            payload,
        })
    }
}

// ---------------------------------------------------------------------------
// Vault metadata (vault name + folders)
// ---------------------------------------------------------------------------

fn meta_to_value(name: &str, folders: &BTreeMap<FolderId, Folder>) -> Result<Value, VaultError> {
    if name.len() > MAX_VAULT_NAME_LEN {
        return Err(VaultError::Format(format!(
            "vault name exceeds {MAX_VAULT_NAME_LEN} bytes"
        )));
    }
    let folder_values = folders
        .values()
        .map(Folder::to_value)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Value::Map(vec![
        kv("name", text(name)),
        kv("folders", Value::Array(folder_values)),
    ]))
}

fn validate_folder_tree(folders: &BTreeMap<FolderId, Folder>) -> Result<(), VaultError> {
    for folder in folders.values() {
        folder.validate()?;
        if let Some(parent) = folder.parent_id {
            if !folders.contains_key(&parent) {
                return Err(VaultError::Format(format!(
                    "folder {:?} references missing parent {:?}",
                    folder.id, parent
                )));
            }
            let mut seen = BTreeSet::new();
            let mut current = Some(folder.id);
            while let Some(id) = current {
                if !seen.insert(id) {
                    return Err(VaultError::Format(
                        "folder hierarchy contains a cycle".into(),
                    ));
                }
                current = folders.get(&id).and_then(|f| f.parent_id);
            }
        }
    }
    Ok(())
}

fn meta_from_value(value: Value) -> Result<(String, BTreeMap<FolderId, Folder>), VaultError> {
    let mut fields = Fields::new(value, "vault metadata")?;
    let name = expect_text(fields.required("name")?, "vault metadata.name")?;
    if name.len() > MAX_VAULT_NAME_LEN {
        return Err(VaultError::Format(format!(
            "vault name exceeds {MAX_VAULT_NAME_LEN} bytes"
        )));
    }
    let folder_values = expect_array(fields.required("folders")?, "vault metadata.folders")?;
    let mut folders = BTreeMap::new();
    for folder_value in folder_values {
        let folder = Folder::from_value(folder_value)?;
        if folders.insert(folder.id, folder).is_some() {
            return Err(VaultError::Format("duplicate folder id in metadata".into()));
        }
    }
    fields.finish()?;
    validate_folder_tree(&folders)?;
    Ok((name, folders))
}

// ---------------------------------------------------------------------------
// Sync key material
// ---------------------------------------------------------------------------

/// Key material exported from an unlocked vault to the sync layer. It is
/// deliberately only obtainable from an unlocked vault; `Debug` is redacted
/// and the type must never be serialized or logged.
#[derive(Clone)]
pub struct VaultSyncKeys {
    vault_id: VaultId,
    epoch: u64,
    root_key: SymmetricKey,
    vault_key: SymmetricKey,
}

impl VaultSyncKeys {
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn root_key(&self) -> &SymmetricKey {
        &self.root_key
    }

    pub fn vault_key(&self) -> &SymmetricKey {
        &self.vault_key
    }
}

impl std::fmt::Debug for VaultSyncKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultSyncKeys")
            .field("vault_id", &self.vault_id)
            .field("epoch", &self.epoch)
            .field("root_key", &"[REDACTED]")
            .field("vault_key", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// VaultFile
// ---------------------------------------------------------------------------

/// Encrypted single-file vault. All sensitive content is encrypted; only
/// format metadata, KDF parameters, wrapped keys and ciphertexts are visible.
#[derive(Clone, Debug)]
pub struct VaultFile {
    vault_id: VaultId,
    kdf: KdfHeader,
    wrapped_root_key: Vec<u8>,
    recovery_kdf: KdfHeader,
    recovery_wrapped_root_key: Vec<u8>,
    epoch: u64,
    wrapped_vault_key: Vec<u8>,
    meta: Vec<u8>,
    items: Vec<Vec<u8>>,
    attachments: Vec<Vec<u8>>,
    manifest: Vec<u8>,
}

impl VaultFile {
    /// Create a new empty vault with a fresh random RootKey, VaultKey, VaultId
    /// and recovery code. `params` controls Argon2id for both unlock paths.
    pub fn create(
        passphrase: &[u8],
        name: &str,
        params: Argon2Params,
    ) -> Result<(Self, RecoveryCode), VaultError> {
        validate_passphrase(passphrase)?;
        params.validate().map_err(VaultError::Crypto)?;
        if name.len() > MAX_VAULT_NAME_LEN {
            return Err(VaultError::Format(format!(
                "vault name exceeds {MAX_VAULT_NAME_LEN} bytes"
            )));
        }

        let vault_id = VaultId::random()?;
        let salt = random_array::<SALT_LEN>()?;
        let recovery_salt = random_array::<SALT_LEN>()?;
        let kdf = KdfHeader::new(params, salt);
        let recovery_kdf = KdfHeader::new(params, recovery_salt);

        let root_key = SymmetricKey::generate()?;
        let recovery_code = RecoveryCode::generate()?;

        let wrapped_root_key = wrap_root_with_passphrase(passphrase, &kdf, vault_id, &root_key)?;
        let recovery_wrapped_root_key =
            wrap_root_with_recovery(recovery_code.secret(), &recovery_kdf, vault_id, &root_key)?;

        let vault_key = SymmetricKey::generate()?;
        let epoch = 0;
        let wrapped_vault_key = wrap_vault_key_bytes(&root_key, &vault_key, vault_id, epoch)?;

        let file = Self {
            vault_id,
            kdf,
            wrapped_root_key,
            recovery_kdf,
            recovery_wrapped_root_key,
            epoch,
            wrapped_vault_key,
            meta: Vec::new(),
            items: Vec::new(),
            attachments: Vec::new(),
            manifest: Vec::new(),
        };
        let unlocked = UnlockedVault {
            file,
            root_key,
            vault_key,
            name: name.to_owned(),
            folders: BTreeMap::new(),
            items: BTreeMap::new(),
            attachments: BTreeMap::new(),
        };
        Ok((unlocked.seal()?, recovery_code))
    }

    /// Build a vault container from key material received during device
    /// pairing. The caller supplies a fresh local passphrase and gets a fresh
    /// recovery code; the new device wraps the paired RootKey under both local
    /// wraps and re-encrypts all imported items under the paired VaultKey.
    #[allow(clippy::too_many_arguments)]
    pub fn from_paired(
        passphrase: &[u8],
        name: &str,
        vault_id: VaultId,
        epoch: u64,
        root_key: SymmetricKey,
        vault_key: SymmetricKey,
        items: Vec<Item>,
        params: Argon2Params,
    ) -> Result<(Self, RecoveryCode), VaultError> {
        Self::from_paired_with_attachments(
            passphrase,
            name,
            vault_id,
            epoch,
            root_key,
            vault_key,
            items,
            Vec::new(),
            params,
        )
    }

    /// Variant of [`Self::from_paired`] that also imports attachment blobs
    /// received from the paired device snapshot. Attachments are re-encrypted
    /// under fresh AttachmentKeys on the next seal.
    #[allow(clippy::too_many_arguments)]
    pub fn from_paired_with_attachments(
        passphrase: &[u8],
        name: &str,
        vault_id: VaultId,
        epoch: u64,
        root_key: SymmetricKey,
        vault_key: SymmetricKey,
        items: Vec<Item>,
        attachments: Vec<(AttachmentId, Vec<u8>)>,
        params: Argon2Params,
    ) -> Result<(Self, RecoveryCode), VaultError> {
        validate_passphrase(passphrase)?;
        params.validate().map_err(VaultError::Crypto)?;
        if name.len() > MAX_VAULT_NAME_LEN {
            return Err(VaultError::Format(format!(
                "vault name exceeds {MAX_VAULT_NAME_LEN} bytes"
            )));
        }
        let salt = random_array::<SALT_LEN>()?;
        let recovery_salt = random_array::<SALT_LEN>()?;
        let kdf = KdfHeader::new(params, salt);
        let recovery_kdf = KdfHeader::new(params, recovery_salt);
        let recovery_code = RecoveryCode::generate()?;
        let wrapped_root_key = wrap_root_with_passphrase(passphrase, &kdf, vault_id, &root_key)?;
        let recovery_wrapped_root_key =
            wrap_root_with_recovery(recovery_code.secret(), &recovery_kdf, vault_id, &root_key)?;
        let file = Self {
            vault_id,
            kdf,
            wrapped_root_key,
            recovery_kdf,
            recovery_wrapped_root_key,
            epoch,
            wrapped_vault_key: Vec::new(),
            meta: Vec::new(),
            items: Vec::new(),
            attachments: Vec::new(),
            manifest: Vec::new(),
        };
        let mut item_map = BTreeMap::new();
        for item in items {
            item.validate()?;
            let id = item.id;
            if item_map.insert(id, item).is_some() {
                return Err(VaultError::DuplicateItemId(id));
            }
        }
        let mut attachment_map = BTreeMap::new();
        for (id, bytes) in attachments {
            attachment_map.insert(id, Zeroizing::new(bytes));
        }
        let unlocked = UnlockedVault {
            file,
            root_key,
            vault_key,
            name: name.to_owned(),
            folders: BTreeMap::new(),
            items: item_map,
            attachments: attachment_map,
        };
        Ok((unlocked.seal()?, recovery_code))
    }

    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn item_record_count(&self) -> usize {
        self.items.len()
    }

    fn manifest_digest(&self) -> Result<[u8; 64], VaultError> {
        let recovery = Value::Map(vec![
            kv("kdf", self.recovery_kdf.to_value()?),
            kv(
                "wrapped_root_key",
                Value::Bytes(self.recovery_wrapped_root_key.clone()),
            ),
        ]);
        let value = Value::Map(vec![
            kv("format", text(FORMAT_VAULT)),
            kv("suite", text(SUITE)),
            kv("vault_id", self.vault_id.to_value()),
            kv("kdf", self.kdf.to_value()?),
            kv(
                "wrapped_root_key",
                Value::Bytes(self.wrapped_root_key.clone()),
            ),
            kv("recovery", recovery),
            kv("epoch", v_uint(self.epoch, "vault.epoch")?),
            kv(
                "wrapped_vault_key",
                Value::Bytes(self.wrapped_vault_key.clone()),
            ),
            kv("meta", Value::Bytes(self.meta.clone())),
            kv(
                "items",
                Value::Array(self.items.iter().cloned().map(Value::Bytes).collect()),
            ),
            kv(
                "attachments",
                Value::Array(self.attachments.iter().cloned().map(Value::Bytes).collect()),
            ),
        ]);
        let encoded = cbor::encode(&value)?;
        let mut hasher = Sha512::new();
        hasher.update(b"safeky/v1/vault-manifest-digest");
        hasher.update(&encoded);
        let digest = hasher.finalize();
        let mut out = [0u8; 64];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    fn verify_manifest(&self, vault_key: &SymmetricKey, context: &[u8]) -> Result<(), VaultError> {
        let manifest_key =
            derive_subkey(vault_key, context, "vault-manifest").map_err(VaultError::Crypto)?;
        let sealed = SealedBytes::from_bytes(&self.manifest)?;
        let plaintext = open(
            &manifest_key,
            &sealed,
            &manifest_aad(self.vault_id, self.epoch)?,
        )?;
        let value = cbor::decode(&plaintext)?;
        let mut fields = Fields::new(value, "vault manifest")?;
        let format = expect_text(fields.required("format")?, "manifest.format")?;
        if format != FORMAT_MANIFEST {
            return Err(VaultError::Format(format!(
                "unsupported vault manifest format {format:?}"
            )));
        }
        let digest = expect_bytes(fields.required("digest")?, "manifest.digest")?;
        fields.finish()?;
        let expected = self.manifest_digest()?;
        if digest.len() != expected.len() || digest.as_slice() != expected.as_slice() {
            return Err(VaultError::Format(
                "vault manifest digest mismatch (container was modified or truncated)".into(),
            ));
        }
        Ok(())
    }

    /// Unlock with the master passphrase. Wrong passphrase and corrupted
    /// vault data surface as crypto errors (AEAD authentication failure).
    pub fn unlock(&self, passphrase: &[u8]) -> Result<UnlockedVault, VaultError> {
        let kek = derive_key_from_passphrase(passphrase, &self.kdf.salt, &self.kdf.params)
            .map_err(VaultError::Crypto)?;
        let wrapping_key = derive_subkey(&kek, self.vault_id.as_bytes(), "wrap-root")
            .map_err(VaultError::Crypto)?;
        let aad = vault_aad(self.vault_id, &self.kdf, "wrap-root")?;
        let root_key = unwrap_key_bytes(&wrapping_key, &self.wrapped_root_key, &aad)?;
        self.unlock_with_root(root_key)
    }

    /// Unlock with a recovery code instead of the master passphrase.
    pub fn unlock_with_recovery(&self, code: &RecoveryCode) -> Result<UnlockedVault, VaultError> {
        let kek = derive_key_from_passphrase(
            code.secret(),
            &self.recovery_kdf.salt,
            &self.recovery_kdf.params,
        )
        .map_err(VaultError::Crypto)?;
        let wrapping_key = derive_subkey(&kek, self.vault_id.as_bytes(), "wrap-root-recovery")
            .map_err(VaultError::Crypto)?;
        let aad = vault_aad(self.vault_id, &self.recovery_kdf, "wrap-root-recovery")?;
        let root_key = unwrap_key_bytes(&wrapping_key, &self.recovery_wrapped_root_key, &aad)?;
        self.unlock_with_root(root_key)
    }

    fn unlock_with_root(&self, root_key: SymmetricKey) -> Result<UnlockedVault, VaultError> {
        let vault_key = unwrap_vault_key(
            &root_key,
            self.vault_id,
            self.epoch,
            &self.wrapped_vault_key,
        )?;
        let context = epoch_context(self.vault_id, self.epoch);
        self.verify_manifest(&vault_key, &context)?;
        let meta_key =
            derive_subkey(&vault_key, &context, "vault-meta").map_err(VaultError::Crypto)?;
        let meta_sealed = SealedBytes::from_bytes(&self.meta)?;
        let meta_plain = open(
            &meta_key,
            &meta_sealed,
            &meta_aad(self.vault_id, self.epoch)?,
        )?;
        let meta_value = cbor::decode(&meta_plain)?;
        let (name, folders) = meta_from_value(meta_value)?;

        let item_wrapping_key =
            derive_subkey(&vault_key, &context, "wrap-item").map_err(VaultError::Crypto)?;
        let mut items = BTreeMap::new();
        for record_bytes in &self.items {
            let record = ItemRecord::from_bytes(record_bytes)?;
            if record.vault_id != self.vault_id || record.epoch != self.epoch {
                return Err(VaultError::Format(
                    "item record does not belong to this vault epoch".into(),
                ));
            }
            let wrapping_aad = item_aad(self.vault_id, self.epoch, record.item_id, "wrap-item")?;
            let item_key =
                unwrap_key_bytes(&item_wrapping_key, &record.wrapped_item_key, &wrapping_aad)?;
            let payload = SealedBytes::from_bytes(&record.payload)?;
            let payload_aad = item_aad(self.vault_id, self.epoch, record.item_id, "item-payload")?;
            let plaintext = open(&item_key, &payload, &payload_aad)?;
            let item = Item::from_canonical_cbor(&plaintext)?;
            if item.id != record.item_id {
                return Err(VaultError::Format(
                    "item record id does not match encrypted item id".into(),
                ));
            }
            if items.insert(item.id, item).is_some() {
                return Err(VaultError::Format("duplicate item id in vault".into()));
            }
        }

        let attachment_wrapping_key =
            derive_subkey(&vault_key, &context, "wrap-attachment").map_err(VaultError::Crypto)?;
        let mut attachments = BTreeMap::new();
        for record_bytes in &self.attachments {
            let record = AttachmentRecord::from_bytes(record_bytes)?;
            if record.vault_id != self.vault_id || record.epoch != self.epoch {
                return Err(VaultError::Format(
                    "attachment record does not belong to this vault epoch".into(),
                ));
            }
            let wrapping_aad = attachment_aad(
                self.vault_id,
                self.epoch,
                record.attachment_id,
                "wrap-attachment",
            )?;
            let attachment_key = unwrap_key_bytes(
                &attachment_wrapping_key,
                &record.wrapped_attachment_key,
                &wrapping_aad,
            )?;
            let payload = SealedBytes::from_bytes(&record.payload)?;
            let payload_aad = attachment_aad(
                self.vault_id,
                self.epoch,
                record.attachment_id,
                "attachment-payload",
            )?;
            let plaintext = open(&attachment_key, &payload, &payload_aad)?;
            if attachments
                .insert(record.attachment_id, Zeroizing::new(plaintext.to_vec()))
                .is_some()
            {
                return Err(VaultError::Format(
                    "duplicate attachment id in vault".into(),
                ));
            }
        }

        Ok(UnlockedVault {
            file: self.clone(),
            root_key,
            vault_key,
            name,
            folders,
            items,
            attachments,
        })
    }

    /// Encode the vault container as canonical CBOR.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let mut item_values = Vec::new();
        for record in &self.items {
            item_values.push(Value::Bytes(record.clone()));
        }
        let attachment_values = self
            .attachments
            .iter()
            .map(|record| Value::Bytes(record.clone()))
            .collect();
        let recovery = Value::Map(vec![
            kv("kdf", self.recovery_kdf.to_value()?),
            kv(
                "wrapped_root_key",
                Value::Bytes(self.recovery_wrapped_root_key.clone()),
            ),
        ]);
        let value = Value::Map(vec![
            kv("format", text(FORMAT_VAULT)),
            kv("suite", text(SUITE)),
            kv("vault_id", self.vault_id.to_value()),
            kv("kdf", self.kdf.to_value()?),
            kv(
                "wrapped_root_key",
                Value::Bytes(self.wrapped_root_key.clone()),
            ),
            kv("recovery", recovery),
            kv("epoch", v_uint(self.epoch, "vault.epoch")?),
            kv(
                "wrapped_vault_key",
                Value::Bytes(self.wrapped_vault_key.clone()),
            ),
            kv("meta", Value::Bytes(self.meta.clone())),
            kv("items", Value::Array(item_values)),
            kv("attachments", Value::Array(attachment_values)),
            kv("manifest", Value::Bytes(self.manifest.clone())),
        ]);
        Ok(cbor::encode(&value)?)
    }

    /// Strictly parse a vault container from canonical CBOR.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let value = cbor::decode(bytes)?;
        let mut fields = Fields::new(value, "vault file")?;
        let format = expect_text(fields.required("format")?, "vault.format")?;
        if format != FORMAT_VAULT {
            return Err(VaultError::Format(format!(
                "unsupported vault format {format:?}"
            )));
        }
        let suite = expect_text(fields.required("suite")?, "vault.suite")?;
        if suite != SUITE {
            return Err(VaultError::Format(format!(
                "unsupported crypto suite {suite:?}"
            )));
        }
        let vault_id = VaultId::from_value(fields.required("vault_id")?, "vault.vault_id")?;
        let kdf = KdfHeader::from_value(fields.required("kdf")?, "vault.kdf")?;
        let wrapped_root_key = expect_bytes(
            fields.required("wrapped_root_key")?,
            "vault.wrapped_root_key",
        )?;

        let recovery_value = fields.required("recovery")?;
        let mut recovery_fields = Fields::new(recovery_value, "vault.recovery")?;
        let recovery_kdf =
            KdfHeader::from_value(recovery_fields.required("kdf")?, "vault.recovery.kdf")?;
        let recovery_wrapped_root_key = expect_bytes(
            recovery_fields.required("wrapped_root_key")?,
            "vault.recovery.wrapped_root_key",
        )?;
        recovery_fields.finish()?;

        let epoch = expect_u64(fields.required("epoch")?, "vault.epoch")?;
        let wrapped_vault_key = expect_bytes(
            fields.required("wrapped_vault_key")?,
            "vault.wrapped_vault_key",
        )?;
        let meta = expect_bytes(fields.required("meta")?, "vault.meta")?;
        let item_values = expect_array(fields.required("items")?, "vault.items")?;
        let mut items = Vec::with_capacity(item_values.len());
        for (index, item_value) in item_values.into_iter().enumerate() {
            items.push(expect_bytes(item_value, &format!("vault.items[{index}]"))?);
        }
        let mut attachments = Vec::new();
        for (index, attachment_value) in
            expect_array(fields.required("attachments")?, "vault.attachments")?
                .into_iter()
                .enumerate()
        {
            attachments.push(expect_bytes(
                attachment_value,
                &format!("vault.attachments[{index}]"),
            )?);
        }
        let manifest = expect_bytes(fields.required("manifest")?, "vault.manifest")?;
        fields.finish()?;

        // Validate AEAD container lengths early so obviously malformed files
        // fail at parse time rather than deep inside unlock.
        SealedBytes::from_bytes(&wrapped_root_key)?;
        SealedBytes::from_bytes(&recovery_wrapped_root_key)?;
        SealedBytes::from_bytes(&wrapped_vault_key)?;
        SealedBytes::from_bytes(&meta)?;
        SealedBytes::from_bytes(&manifest)?;

        Ok(Self {
            vault_id,
            kdf,
            wrapped_root_key,
            recovery_kdf,
            recovery_wrapped_root_key,
            epoch,
            wrapped_vault_key,
            meta,
            items,
            attachments,
            manifest,
        })
    }
}

// ---------------------------------------------------------------------------
// UnlockedVault
// ---------------------------------------------------------------------------

/// Unlocked vault state. Holds decrypted items and key material in memory;
/// secrets are zeroized on drop where the underlying types support it.
/// Do not log or serialize this type.
pub struct UnlockedVault {
    file: VaultFile,
    root_key: SymmetricKey,
    vault_key: SymmetricKey,
    name: String,
    folders: BTreeMap<FolderId, Folder>,
    items: BTreeMap<ItemId, Item>,
    attachments: BTreeMap<AttachmentId, Zeroizing<Vec<u8>>>,
}

impl UnlockedVault {
    pub fn vault_id(&self) -> VaultId {
        self.file.vault_id
    }

    pub fn epoch(&self) -> u64 {
        self.file.epoch
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Export the vault's key material for the P2P sync layer. Only callable
    /// on an unlocked vault.
    pub fn sync_keys(&self) -> VaultSyncKeys {
        VaultSyncKeys {
            vault_id: self.file.vault_id,
            epoch: self.file.epoch,
            root_key: self.root_key.clone(),
            vault_key: self.vault_key.clone(),
        }
    }

    /// Rotate RootKey and VaultKey into a new epoch after a device revocation.
    /// Both the passphrase and recovery-code wraps are replaced with fresh
    /// salts, so the next [`Self::seal`] re-encrypts every item with a fresh
    /// ItemKey under the new VaultKey. The recovery code itself stays valid.
    pub fn rotate_keys(
        &mut self,
        new_epoch: u64,
        new_root_key: SymmetricKey,
        new_vault_key: SymmetricKey,
        passphrase: &[u8],
        recovery: &RecoveryCode,
        params: Argon2Params,
    ) -> Result<(), VaultError> {
        validate_passphrase(passphrase)?;
        params.validate().map_err(VaultError::Crypto)?;
        if new_epoch <= self.file.epoch {
            return Err(VaultError::Format(format!(
                "new epoch {new_epoch} must be greater than current epoch {}",
                self.file.epoch
            )));
        }
        let salt = random_array::<SALT_LEN>()?;
        let recovery_salt = random_array::<SALT_LEN>()?;
        let kdf = KdfHeader::new(params, salt);
        let recovery_kdf = KdfHeader::new(params, recovery_salt);
        let wrapped_root_key =
            wrap_root_with_passphrase(passphrase, &kdf, self.file.vault_id, &new_root_key)?;
        let recovery_wrapped_root_key = wrap_root_with_recovery(
            recovery.secret(),
            &recovery_kdf,
            self.file.vault_id,
            &new_root_key,
        )?;
        self.file.kdf = kdf;
        self.file.wrapped_root_key = wrapped_root_key;
        self.file.recovery_kdf = recovery_kdf;
        self.file.recovery_wrapped_root_key = recovery_wrapped_root_key;
        self.file.epoch = new_epoch;
        self.root_key = new_root_key;
        self.vault_key = new_vault_key;
        Ok(())
    }

    /// Replace all items with the merged result from the sync layer. Item keys
    /// are regenerated on the next [`Self::seal`]. Folders stay unchanged.
    pub fn replace_items(
        &mut self,
        items: impl IntoIterator<Item = Item>,
    ) -> Result<(), VaultError> {
        let mut next = BTreeMap::new();
        for item in items {
            item.validate()?;
            let id = item.id;
            if next.insert(id, item).is_some() {
                return Err(VaultError::DuplicateItemId(id));
            }
        }
        self.items = next;
        Ok(())
    }

    pub fn items_snapshot(&self) -> Vec<Item> {
        self.items.values().cloned().collect()
    }

    pub fn folders(&self) -> impl Iterator<Item = &Folder> {
        self.folders.values()
    }

    pub fn get_folder(&self, id: &FolderId) -> Option<&Folder> {
        self.folders.get(id)
    }

    /// Replace the complete folder map from a validated sync result. Rejects
    /// duplicate ids, missing parents and cycles atomically.
    pub fn replace_folders(
        &mut self,
        folders: impl IntoIterator<Item = Folder>,
    ) -> Result<(), VaultError> {
        let mut next = BTreeMap::new();
        for folder in folders {
            folder.validate()?;
            let id = folder.id;
            if next.insert(id, folder).is_some() {
                return Err(VaultError::Format("duplicate folder id".into()));
            }
        }
        validate_folder_tree(&next)?;
        self.folders = next;
        Ok(())
    }

    /// Update name and parent of an existing folder. Rejects missing parents
    /// and hierarchy cycles without changing state.
    pub fn update_folder(&mut self, folder: Folder) -> Result<(), VaultError> {
        folder.validate()?;
        let id = folder.id;
        if !self.folders.contains_key(&id) {
            return Err(VaultError::FolderNotFound(id));
        }
        if let Some(parent) = folder.parent_id
            && !self.folders.contains_key(&parent)
        {
            return Err(VaultError::FolderNotFound(parent));
        }
        let mut next = self.folders.clone();
        next.insert(id, folder);
        validate_folder_tree(&next)?;
        self.folders = next;
        Ok(())
    }

    pub fn kdf_params(&self) -> Argon2Params {
        self.file.kdf.params
    }

    pub fn attachments(&self) -> impl Iterator<Item = (&AttachmentId, &[u8])> {
        self.attachments
            .iter()
            .map(|(id, bytes)| (id, bytes.as_slice()))
    }

    pub fn attachment(&self, id: &AttachmentId) -> Option<&[u8]> {
        self.attachments.get(id).map(|bytes| bytes.as_slice())
    }

    pub fn attachment_bytes(&self, id: &AttachmentId) -> Option<Vec<u8>> {
        self.attachments.get(id).map(|bytes| bytes.to_vec())
    }

    pub fn put_attachment(&mut self, id: AttachmentId, bytes: Vec<u8>) {
        self.attachments.insert(id, Zeroizing::new(bytes));
    }

    pub fn remove_attachment(&mut self, id: &AttachmentId) -> Option<Vec<u8>> {
        self.attachments.remove(id).map(|bytes| bytes.to_vec())
    }

    /// Replace the complete attachment map from a validated sync result.
    pub fn replace_attachments(
        &mut self,
        attachments: impl IntoIterator<Item = (AttachmentId, Vec<u8>)>,
    ) -> Result<(), VaultError> {
        let mut next = BTreeMap::new();
        for (id, bytes) in attachments {
            next.insert(id, Zeroizing::new(bytes));
        }
        self.attachments = next;
        Ok(())
    }

    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.items.values()
    }

    pub fn get_item(&self, id: &ItemId) -> Option<&Item> {
        self.items.get(id)
    }

    pub fn add_item(&mut self, item: Item) -> Result<(), VaultError> {
        item.validate()?;
        if self.items.contains_key(&item.id) {
            return Err(VaultError::ItemAlreadyExists(item.id));
        }
        self.items.insert(item.id, item);
        Ok(())
    }

    pub fn update_item(&mut self, item: Item) -> Result<(), VaultError> {
        item.validate()?;
        if !self.items.contains_key(&item.id) {
            return Err(VaultError::ItemNotFound(item.id));
        }
        self.items.insert(item.id, item);
        Ok(())
    }

    pub fn delete_item(&mut self, id: &ItemId) -> Option<Item> {
        self.items.remove(id)
    }

    pub fn add_folder(&mut self, folder: Folder) -> Result<(), VaultError> {
        folder.validate()?;
        if self.folders.contains_key(&folder.id) {
            return Err(VaultError::FolderAlreadyExists(folder.id));
        }
        if let Some(parent) = folder.parent_id
            && !self.folders.contains_key(&parent)
        {
            return Err(VaultError::FolderNotFound(parent));
        }
        self.folders.insert(folder.id, folder);
        Ok(())
    }

    pub fn remove_folder(&mut self, id: &FolderId) -> Result<Folder, VaultError> {
        if !self.folders.contains_key(id) {
            return Err(VaultError::FolderNotFound(*id));
        }
        if self.folders.values().any(|f| f.parent_id == Some(*id)) {
            return Err(VaultError::Format("folder still has child folders".into()));
        }
        if self.items.values().any(|item| item.folder_id == Some(*id)) {
            return Err(VaultError::Format("folder is still used by items".into()));
        }
        self.folders
            .remove(id)
            .ok_or(VaultError::FolderNotFound(*id))
    }

    /// Replace the master passphrase (new Argon2id salt, fresh wrap of the
    /// RootKey). The caller must seal and persist the vault afterwards.
    pub fn change_passphrase(
        &mut self,
        new_passphrase: &[u8],
        params: Argon2Params,
    ) -> Result<(), VaultError> {
        validate_passphrase(new_passphrase)?;
        params.validate().map_err(VaultError::Crypto)?;
        let salt = random_array::<SALT_LEN>()?;
        let kdf = KdfHeader::new(params, salt);
        let wrapped_root_key =
            wrap_root_with_passphrase(new_passphrase, &kdf, self.file.vault_id, &self.root_key)?;
        self.file.kdf = kdf;
        self.file.wrapped_root_key = wrapped_root_key;
        Ok(())
    }

    /// Re-encrypt the vault state and return a fresh `VaultFile`.
    ///
    /// Every item gets a fresh ItemKey and fresh nonces; the VaultKey is
    /// re-wrapped with a fresh nonce. Existing KDF headers and the wrapped
    /// RootKey (including the recovery wrap) are preserved.
    pub fn seal(&self) -> Result<VaultFile, VaultError> {
        validate_folder_tree(&self.folders)?;
        let context = epoch_context(self.file.vault_id, self.file.epoch);

        let meta_value = meta_to_value(&self.name, &self.folders)?;
        let meta_plaintext = cbor::encode(&meta_value)?;
        let meta_key =
            derive_subkey(&self.vault_key, &context, "vault-meta").map_err(VaultError::Crypto)?;
        let meta = seal(
            &meta_key,
            &meta_plaintext,
            &meta_aad(self.file.vault_id, self.file.epoch)?,
        )?
        .to_bytes();

        let item_wrapping_key =
            derive_subkey(&self.vault_key, &context, "wrap-item").map_err(VaultError::Crypto)?;
        let mut item_records = Vec::with_capacity(self.items.len());
        for (item_id, item) in &self.items {
            let payload = item.to_canonical_cbor()?;
            let item_key = SymmetricKey::generate()?;
            let wrapped_item_key = wrap_key(
                &item_wrapping_key,
                &item_key,
                &item_aad(self.file.vault_id, self.file.epoch, *item_id, "wrap-item")?,
            )?
            .to_bytes();
            let sealed_payload = seal(
                &item_key,
                &payload,
                &item_aad(
                    self.file.vault_id,
                    self.file.epoch,
                    *item_id,
                    "item-payload",
                )?,
            )?
            .to_bytes();
            let record = ItemRecord {
                vault_id: self.file.vault_id,
                epoch: self.file.epoch,
                item_id: *item_id,
                wrapped_item_key,
                payload: sealed_payload,
            };
            item_records.push(record.to_bytes()?);
        }

        let wrapped_vault_key = wrap_vault_key_bytes(
            &self.root_key,
            &self.vault_key,
            self.file.vault_id,
            self.file.epoch,
        )?;

        let attachment_wrapping_key = derive_subkey(&self.vault_key, &context, "wrap-attachment")
            .map_err(VaultError::Crypto)?;
        let mut attachment_records = Vec::with_capacity(self.attachments.len());
        for (attachment_id, bytes) in &self.attachments {
            let attachment_key = SymmetricKey::generate()?;
            let wrapped_attachment_key = wrap_key(
                &attachment_wrapping_key,
                &attachment_key,
                &attachment_aad(
                    self.file.vault_id,
                    self.file.epoch,
                    *attachment_id,
                    "wrap-attachment",
                )?,
            )?
            .to_bytes();
            let sealed_payload = seal(
                &attachment_key,
                bytes.as_slice(),
                &attachment_aad(
                    self.file.vault_id,
                    self.file.epoch,
                    *attachment_id,
                    "attachment-payload",
                )?,
            )?
            .to_bytes();
            let record = AttachmentRecord {
                vault_id: self.file.vault_id,
                epoch: self.file.epoch,
                attachment_id: *attachment_id,
                wrapped_attachment_key,
                payload: sealed_payload,
            };
            attachment_records.push(record.to_bytes()?);
        }

        let mut file = VaultFile {
            vault_id: self.file.vault_id,
            kdf: self.file.kdf.clone(),
            wrapped_root_key: self.file.wrapped_root_key.clone(),
            recovery_kdf: self.file.recovery_kdf.clone(),
            recovery_wrapped_root_key: self.file.recovery_wrapped_root_key.clone(),
            epoch: self.file.epoch,
            wrapped_vault_key,
            meta,
            items: item_records,
            attachments: attachment_records,
            manifest: Vec::new(),
        };
        let digest = file.manifest_digest()?;
        let manifest_key = derive_subkey(&self.vault_key, &context, "vault-manifest")
            .map_err(VaultError::Crypto)?;
        let manifest_plaintext = cbor::encode(&Value::Map(vec![
            kv("format", text(FORMAT_MANIFEST)),
            kv("digest", Value::Bytes(digest.to_vec())),
        ]))?;
        file.manifest = seal(
            &manifest_key,
            &manifest_plaintext,
            &manifest_aad(file.vault_id, file.epoch)?,
        )?
        .to_bytes();
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_id_encoding_is_strict() {
        let id = VaultId::from_slice(&[7u8; 16]).unwrap();
        assert_eq!(id, VaultId::from_bytes([7u8; 16]));
        assert!(VaultId::from_slice(&[7u8; 15]).is_err());
    }

    #[test]
    fn kdf_header_roundtrip_and_validation() {
        let header = KdfHeader::new(Argon2Params::new(8 * 1024, 1, 1).unwrap(), [3u8; 16]);
        let value = header.to_value().unwrap();
        assert_eq!(KdfHeader::from_value(value, "kdf").unwrap(), header);
    }

    #[test]
    fn kdf_headers_from_untrusted_files_are_bounded() {
        let salt_value = |m_cost_kib: u32, t_cost: u32, p_cost: u32| {
            Value::Map(vec![
                kv("algorithm", text("argon2id")),
                kv("salt", Value::Bytes(vec![0u8; SALT_LEN])),
                kv("m_cost_kib", Value::Int(i64::from(m_cost_kib))),
                kv("t_cost", Value::Int(i64::from(t_cost))),
                kv("p_cost", Value::Int(i64::from(p_cost))),
            ])
        };
        assert!(KdfHeader::from_value(salt_value(MAX_KDF_M_COST_KIB + 1, 1, 1), "kdf").is_err());
        assert!(KdfHeader::from_value(salt_value(8 * 1024, MAX_KDF_T_COST + 1, 1), "kdf").is_err());
        assert!(KdfHeader::from_value(salt_value(8 * 1024, 1, MAX_KDF_P_COST + 1), "kdf").is_err());
        // Individually valid but combined work factor exceeds the budget.
        assert!(KdfHeader::from_value(salt_value(512 * 1024, 16, 1), "kdf").is_err());
        assert!(KdfHeader::from_value(salt_value(8 * 1024, 1, 1), "kdf").is_ok());
    }

    #[test]
    fn attachment_blobs_and_folder_hierarchy_roundtrip_and_reseal() {
        let params = Argon2Params::new(8 * 1024, 1, 1).unwrap();
        let (file, recovery) =
            VaultFile::create(b"test-passphrase", "Attachments", params).unwrap();
        let mut unlocked = file.unlock(b"test-passphrase").unwrap();
        let attachment_id = AttachmentId::from_bytes([5u8; 16]);
        unlocked.put_attachment(attachment_id, b"secret blob bytes".to_vec());
        let parent = Folder {
            id: FolderId::from_bytes([1u8; 16]),
            name: "Parent".into(),
            parent_id: None,
        };
        unlocked.add_folder(parent.clone()).unwrap();
        let child = Folder {
            id: FolderId::from_bytes([2u8; 16]),
            name: "Child".into(),
            parent_id: Some(parent.id),
        };
        unlocked.add_folder(child.clone()).unwrap();
        let mut renamed = child.clone();
        renamed.name = "Child2".into();
        unlocked.update_folder(renamed.clone()).unwrap();
        // Cycle via update_folder is rejected without changing state.
        let mut cyclic = parent.clone();
        cyclic.parent_id = Some(child.id);
        assert!(unlocked.update_folder(cyclic).is_err());
        assert_eq!(unlocked.get_folder(&parent.id), Some(&parent));

        let sealed = unlocked.seal().unwrap();
        let bytes = sealed.to_bytes().unwrap();
        // The plaintext attachment must not appear in the container bytes.
        assert!(
            !bytes
                .windows(17)
                .any(|window| window == b"secret blob bytes")
        );
        let reopened = VaultFile::from_bytes(&bytes).unwrap();
        let reopened = reopened.unlock(b"test-passphrase").unwrap();
        assert_eq!(
            reopened.attachment(&attachment_id),
            Some(&b"secret blob bytes"[..])
        );
        assert_eq!(reopened.get_folder(&child.id), Some(&renamed));
        assert_eq!(reopened.get_folder(&parent.id), Some(&parent));

        // Recovery unlock still works and sees the same state.
        let via_recovery = sealed.unlock_with_recovery(&recovery).unwrap();
        assert_eq!(
            via_recovery.attachment(&attachment_id),
            Some(&b"secret blob bytes"[..])
        );

        // Reseal rotates attachment keys/nonces: ciphertext changes.
        let resealed = reopened.seal().unwrap().to_bytes().unwrap();
        assert_ne!(bytes, resealed);
        let reopened = VaultFile::from_bytes(&resealed)
            .unwrap()
            .unlock(b"test-passphrase")
            .unwrap();
        assert_eq!(
            reopened.attachment(&attachment_id),
            Some(&b"secret blob bytes"[..])
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn fixed_sealed(tag: u8, body_len: usize) -> Vec<u8> {
        let mut bytes = vec![tag; safeky_crypto::aead::NONCE_LEN];
        bytes.extend(std::iter::repeat_n(
            tag.wrapping_mul(37).wrapping_add(11),
            body_len,
        ));
        bytes
    }

    fn fixed_kdf(salt_tag: u8) -> KdfHeader {
        KdfHeader::new(
            Argon2Params::new(8 * 1024, 1, 1).unwrap(),
            [salt_tag; SALT_LEN],
        )
    }

    fn fixed_meta() -> Vec<u8> {
        let parent = Folder {
            id: FolderId::from_bytes([0x21; 16]),
            name: "Work".into(),
            parent_id: None,
        };
        let child = Folder {
            id: FolderId::from_bytes([0x22; 16]),
            name: "Child".into(),
            parent_id: Some(parent.id),
        };
        let mut folders = BTreeMap::new();
        folders.insert(parent.id, parent);
        folders.insert(child.id, child);
        cbor::encode(&meta_to_value("Drill Vault", &folders).unwrap()).unwrap()
    }

    /// Frozen v1 vault container and record encodings. Any change to the CBOR
    /// layout, field names, ordering or record/AAD construction must bump the
    /// format version and update `docs/vault-format.md`.
    #[test]
    fn container_record_and_aad_golden_vectors() {
        let record = ItemRecord {
            vault_id: VaultId::from_bytes([0x01; 16]),
            epoch: 7,
            item_id: ItemId::from_bytes([0x02; 16]),
            wrapped_item_key: fixed_sealed(0x11, 32),
            payload: fixed_sealed(0x22, 48),
        };
        let item_record = record.to_bytes().unwrap();
        assert_eq!(
            hex(&item_record),
            "a66565706f63680766666f726d61746e706173736b792d6974656d2d7631676974656d5f69645002020202020202020202020202020202677061796c6f61645848222222222222222222222222222222222222222222222222f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5687661756c745f6964500101010101010101010101010101010170777261707065645f6974656d5f6b657958381111111111111111111111111111111111111111111111118080808080808080808080808080808080808080808080808080808080808080"
        );
        assert_eq!(
            hex(&ItemRecord::from_bytes(&item_record)
                .unwrap()
                .to_bytes()
                .unwrap()),
            hex(&item_record)
        );

        let attachment = AttachmentRecord {
            vault_id: VaultId::from_bytes([0x01; 16]),
            epoch: 7,
            attachment_id: AttachmentId::from_bytes([0x03; 16]),
            wrapped_attachment_key: fixed_sealed(0x33, 32),
            payload: fixed_sealed(0x44, 64),
        };
        let attachment_record = attachment.to_bytes().unwrap();
        assert_eq!(
            hex(&attachment_record),
            "a66565706f63680766666f726d617474706173736b792d6174746163686d656e742d7631677061796c6f61645858444444444444444444444444444444444444444444444444dfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdf687661756c745f696450010101010101010101010101010101016d6174746163686d656e745f6964500303030303030303030303030303030376777261707065645f6174746163686d656e745f6b657958383333333333333333333333333333333333333333333333336a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a"
        );
        assert_eq!(
            hex(&AttachmentRecord::from_bytes(&attachment_record)
                .unwrap()
                .to_bytes()
                .unwrap()),
            hex(&attachment_record)
        );

        let meta = fixed_meta();
        assert_eq!(
            hex(&meta),
            "a2646e616d656b4472696c6c205661756c7467666f6c6465727382a36269645021212121212121212121212121212121646e616d6564576f726b66736368656d6101a46269645022222222222222222222222222222222646e616d65654368696c6466736368656d610169706172656e745f69645021212121212121212121212121212121"
        );

        let container = VaultFile {
            vault_id: VaultId::from_bytes([0x01; 16]),
            kdf: fixed_kdf(0x10),
            wrapped_root_key: fixed_sealed(0x55, 48),
            recovery_kdf: fixed_kdf(0x20),
            recovery_wrapped_root_key: fixed_sealed(0x66, 48),
            epoch: 7,
            wrapped_vault_key: fixed_sealed(0x77, 48),
            meta: fixed_sealed(0x88, 80),
            items: vec![item_record],
            attachments: vec![attachment_record],
            manifest: fixed_sealed(0x99, 48),
        };
        let container_bytes = container.to_bytes().unwrap();
        assert_eq!(
            hex(&container_bytes),
            "ac636b6466a56473616c74501010101010101010101010101010101066705f636f73740166745f636f73740169616c676f726974686d686172676f6e3269646a6d5f636f73745f6b6962192000646d6574615868888888888888888888888888888888888888888888888888b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b36565706f636807656974656d738158eea66565706f63680766666f726d61746e706173736b792d6974656d2d7631676974656d5f69645002020202020202020202020202020202677061796c6f61645848222222222222222222222222222222222222222222222222f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5687661756c745f6964500101010101010101010101010101010170777261707065645f6974656d5f6b65795838111111111111111111111111111111111111111111111111808080808080808080808080808080808080808080808080808080808080808065737569746569504153534b592d563166666f726d61746f706173736b792d7661756c742d7631686d616e69666573745848999999999999999999999999999999999999999999999999282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828282828687265636f76657279a2636b6466a56473616c74502020202020202020202020202020202066705f636f73740166745f636f73740169616c676f726974686d686172676f6e3269646a6d5f636f73745f6b696219200070777261707065645f726f6f745f6b65795848666666666666666666666666666666666666666666666666c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9687661756c745f696450010101010101010101010101010101016b6174746163686d656e747381590110a66565706f63680766666f726d617474706173736b792d6174746163686d656e742d7631677061796c6f61645858444444444444444444444444444444444444444444444444dfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdfdf687661756c745f696450010101010101010101010101010101016d6174746163686d656e745f6964500303030303030303030303030303030376777261707065645f6174746163686d656e745f6b657958383333333333333333333333333333333333333333333333336a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a70777261707065645f726f6f745f6b6579584855555555555555555555555555555555555555555555555554545454545454545454545454545454545454545454545454545454545454545454545454545454545454545454545471777261707065645f7661756c745f6b657958487777777777777777777777777777777777777777777777773e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e"
        );
        // The container round-trips byte-for-byte through the strict parser.
        let reparsed = VaultFile::from_bytes(&container_bytes).unwrap();
        assert_eq!(reparsed.to_bytes().unwrap(), container_bytes);

        let vault_id = VaultId::from_bytes([0x01; 16]);
        let item_id = ItemId::from_bytes([0x02; 16]);
        let attachment_id = AttachmentId::from_bytes([0x03; 16]);
        assert_eq!(
            hex(&item_aad(vault_id, 7, item_id, "item-payload").unwrap()),
            "a56565706f63680766666f726d61746e706173736b792d6974656d2d7631676974656d5f6964500202020202020202020202020202020267707572706f73656c6974656d2d7061796c6f6164687661756c745f69645001010101010101010101010101010101"
        );
        assert_eq!(
            hex(&attachment_aad(vault_id, 7, attachment_id, "attachment-payload").unwrap()),
            "a56565706f63680766666f726d617474706173736b792d6174746163686d656e742d763167707572706f7365726174746163686d656e742d7061796c6f6164687661756c745f696450010101010101010101010101010101016d6174746163686d656e745f69645003030303030303030303030303030303"
        );
        assert_eq!(
            hex(&meta_aad(vault_id, 7).unwrap()),
            "a46565706f63680766666f726d61746e706173736b792d6d6574612d763167707572706f73656a7661756c742d6d657461687661756c745f69645001010101010101010101010101010101"
        );
        assert_eq!(
            hex(&wrap_vault_aad(vault_id, 7).unwrap()),
            "a56565706f63680765737569746569504153534b592d563166666f726d61746f706173736b792d7661756c742d763167707572706f73656a777261702d7661756c74687661756c745f69645001010101010101010101010101010101"
        );
    }

    #[test]
    fn container_parser_is_canonical_and_never_panics_on_mutations() {
        let container = VaultFile::create(
            b"robustness-passphrase",
            "Robustness",
            Argon2Params::new(8 * 1024, 1, 1).unwrap(),
        )
        .unwrap()
        .0;
        let bytes = container.to_bytes().unwrap();
        // Every strict prefix is rejected without panicking.
        for end in 0..bytes.len() {
            assert!(VaultFile::from_bytes(&bytes[..end]).is_err());
        }
        // Deterministic byte-mutation sweep: accepted inputs must re-encode
        // identically because the container format is canonical CBOR.
        let mut state = 0x9e3779b97f4a7c15u64;
        for _ in 0..1500 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut mutated = bytes.clone();
            let index = (state as usize) % mutated.len();
            let mask = (state >> 32) as u8;
            mutated[index] ^= if mask == 0 { 0x01 } else { mask };
            if let Ok(parsed) = VaultFile::from_bytes(&mutated) {
                assert_eq!(
                    parsed.to_bytes().unwrap(),
                    mutated,
                    "accepted non-canonical container encoding"
                );
            }
        }
    }

    #[test]
    fn vault_manifest_detects_record_deletion_and_enforces_passphrase_minimum() {
        let params = Argon2Params::new(8 * 1024, 1, 1).unwrap();
        assert!(VaultFile::create(b"too-short", "Vault", params).is_err());
        let passphrase = b"long-enough-passphrase";
        let (file, _) = VaultFile::create(passphrase, "Manifest", params).unwrap();
        let mut unlocked = file.unlock(passphrase).unwrap();
        let item = Item {
            id: ItemId::from_bytes([7u8; 16]),
            title: "Protected".into(),
            folder_id: None,
            favorite: false,
            notes: "secret".into(),
            tags: Vec::new(),
            created_at: 1,
            updated_at: 2,
            kind: safeky_model::ItemKind::SecureNote,
            custom_fields: Vec::new(),
            attachments: Vec::new(),
        };
        unlocked.add_item(item).unwrap();
        let bytes = unlocked.seal().unwrap().to_bytes().unwrap();
        let value = cbor::decode(&bytes).unwrap();
        let Value::Map(mut entries) = value else {
            panic!("expected map");
        };
        for (key, val) in &mut entries {
            if *key == Value::Text("items".into()) {
                let Value::Array(items) = val else {
                    panic!("expected items array");
                };
                items.clear();
            }
        }
        let tampered = cbor::encode(&Value::Map(entries)).unwrap();
        let parsed = VaultFile::from_bytes(&tampered).unwrap();
        assert!(parsed.unlock(passphrase).is_err());
    }
}
