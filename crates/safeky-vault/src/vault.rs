// SPDX-License-Identifier: GPL-3.0-or-later
//! Single-file encrypted vault container and unlock/seal logic.

use std::collections::{BTreeMap, BTreeSet};

use safeky_crypto::aead::{SealedBytes, SymmetricKey, open, seal, unwrap_key, wrap_key};
use safeky_crypto::kdf::{Argon2Params, derive_key_from_passphrase, derive_subkey};
use safeky_crypto::random_array;
use safeky_model::cbor::{self, Value};
use safeky_model::{Folder, FolderId, Item, ItemId};

use crate::{RecoveryCode, VaultError};

const FORMAT_VAULT: &str = "safeky-vault-v1";
const FORMAT_META: &str = "safeky-meta-v1";
const FORMAT_ITEM: &str = "safeky-item-v1";
const SUITE: &str = "SAFEKY-V1";
const SALT_LEN: usize = 16;
const MAX_VAULT_NAME_LEN: usize = 1024;
/// Defensive upper bounds for KDF parameters read from untrusted vault files.
/// They prevent a crafted header from requesting unbounded CPU or memory.
const MAX_KDF_M_COST_KIB: u32 = 1024 * 1024; // 1 GiB
const MAX_KDF_T_COST: u32 = 32;
const MAX_KDF_P_COST: u32 = 16;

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
        if m_cost_kib > MAX_KDF_M_COST_KIB || t_cost > MAX_KDF_T_COST || p_cost > MAX_KDF_P_COST {
            return Err(VaultError::Format(format!(
                "{context} parameters exceed safety bounds (m_cost_kib <= {MAX_KDF_M_COST_KIB}, t_cost <= {MAX_KDF_T_COST}, p_cost <= {MAX_KDF_P_COST})"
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
}

impl VaultFile {
    /// Create a new empty vault with a fresh random RootKey, VaultKey, VaultId
    /// and recovery code. `params` controls Argon2id for both unlock paths.
    pub fn create(
        passphrase: &[u8],
        name: &str,
        params: Argon2Params,
    ) -> Result<(Self, RecoveryCode), VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::Format("passphrase must not be empty".into()));
        }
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
        };
        let unlocked = UnlockedVault {
            file,
            root_key,
            vault_key,
            name: name.to_owned(),
            folders: BTreeMap::new(),
            items: BTreeMap::new(),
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
        if passphrase.is_empty() {
            return Err(VaultError::Format("passphrase must not be empty".into()));
        }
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
        };
        let mut item_map = BTreeMap::new();
        for item in items {
            item.validate()?;
            let id = item.id;
            if item_map.insert(id, item).is_some() {
                return Err(VaultError::DuplicateItemId(id));
            }
        }
        let unlocked = UnlockedVault {
            file,
            root_key,
            vault_key,
            name: name.to_owned(),
            folders: BTreeMap::new(),
            items: item_map,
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

        Ok(UnlockedVault {
            file: self.clone(),
            root_key,
            vault_key,
            name,
            folders,
            items,
        })
    }

    /// Encode the vault container as canonical CBOR.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let item_values = self
            .items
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
        fields.finish()?;

        // Validate AEAD container lengths early so obviously malformed files
        // fail at parse time rather than deep inside unlock.
        SealedBytes::from_bytes(&wrapped_root_key)?;
        SealedBytes::from_bytes(&recovery_wrapped_root_key)?;
        SealedBytes::from_bytes(&wrapped_vault_key)?;
        SealedBytes::from_bytes(&meta)?;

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
        if passphrase.is_empty() {
            return Err(VaultError::Format("passphrase must not be empty".into()));
        }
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
        if new_passphrase.is_empty() {
            return Err(VaultError::Format("passphrase must not be empty".into()));
        }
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

        Ok(VaultFile {
            vault_id: self.file.vault_id,
            kdf: self.file.kdf.clone(),
            wrapped_root_key: self.file.wrapped_root_key.clone(),
            recovery_kdf: self.file.recovery_kdf.clone(),
            recovery_wrapped_root_key: self.file.recovery_wrapped_root_key.clone(),
            epoch: self.file.epoch,
            wrapped_vault_key,
            meta,
            items: item_records,
        })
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
        assert!(KdfHeader::from_value(salt_value(8 * 1024, 1, 1), "kdf").is_ok());
    }
}
