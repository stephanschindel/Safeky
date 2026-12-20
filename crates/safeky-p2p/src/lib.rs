// SPDX-License-Identifier: GPL-3.0-or-later
//! Sync core for Safeky: device identity, pairing handshake, signed device
//! list, epoch key grants, signed and encrypted sync bundles, and the causal
//! two-node sync flow over real `safeky-model::Item` values.
//!
//! Security properties of this draft:
//! - Device identity = hybrid Ed25519+ML-DSA-65 signing key and hybrid
//!   X25519+ML-KEM-768 KEM key; `device_id` is their SHA-512 hash.
//! - Pairing offers are signed and time-limited; SAS is derived from both
//!   offers; RootKey and VaultKey are transferred with hybrid KEM + AEAD bound
//!   to the pairing transcript and the signed device list.
//! - The signed device list is the trust anchor. Revocation increments the
//!   epoch, rotates RootKey/VaultKey and is distributed to remaining active
//!   devices via hybrid-KEM key grants bound to the new device list.
//! - Sync records are encrypted with the shared VaultKey and signed with the
//!   sending device's hybrid signature; import verifies both before merging.

#![forbid(unsafe_code)]

mod device;
mod item;
mod store;

use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use safeky_crypto::aead::{self, SealedBytes, SymmetricKey};
use safeky_crypto::hybrid_kem::{HybridKemCiphertext, HybridKemPublicKey, HybridKemSecretKey};
use safeky_crypto::hybrid_sig::{HybridSignature, HybridSigningKey, HybridVerifyingKey};
use safeky_crypto::kdf::derive_subkey;
use safeky_crypto::random_array;
use safeky_model::ModelError;
use safeky_model::cbor::{self, CborError, Value};
use safeky_model::{Folder, FolderId, Item, ItemId};
use safeky_sync::{CausalContext, Dot, ItemDoc, Lifecycle, MergeError, Register};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

pub use device::{DeviceEntry, DeviceList, DeviceStatus};
pub use item::{fields_to_item, item_to_fields};

/// 128-bit device identifier.
pub type DeviceId = [u8; 16];

const FORMAT_OFFER: &str = "safeky-pairing-offer-v1";
const FORMAT_BUNDLE: &str = "safeky-pairing-bundle-v1";
const FORMAT_SYNC_RECORD: &str = "safeky-sync-record-v1";
const FORMAT_SYNC_FOLDER_RECORD: &str = "safeky-sync-folder-record-v1";
const FORMAT_SYNC_ATTACHMENT_RECORD: &str = "safeky-sync-attachment-v1";
const FORMAT_SYNC_BUNDLE: &str = "safeky-sync-bundle-v1";
const FORMAT_EPOCH_GRANT: &str = "safeky-epoch-grant-v1";
const CTX_OFFER: &str = "pairing-offer";
const CTX_PAIRING_BUNDLE: &str = "pairing-bundle";
const CTX_EPOCH_GRANT: &str = "epoch-grant";
const CTX_SYNC_RECORD: &str = "sync-record";
const CTX_SYNC_FOLDER_RECORD: &str = "sync-folder-record";
const CTX_SYNC_ATTACHMENT_RECORD: &str = "sync-attachment-record";
const CTX_SYNC_BUNDLE: &str = "sync-bundle";
const PAIRING_OFFER_DEFAULT_TTL_SECS: u64 = 600;
const MAX_RELAY_HINTS: usize = 8;
const MAX_RELAY_HINT_LEN: usize = 512;
pub const MAX_SYNC_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SYNC_TOTAL_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;
const MAX_SYNC_BUNDLE_BYTES: usize = 80 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pError {
    Crypto(safeky_crypto::Error),
    Cbor(CborError),
    Model(ModelError),
    Merge(MergeError),
    Format(String),
    Conflict(String),
    Signature,
    Rng,
    Storage(String),
}

impl fmt::Display for P2pError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(err) => write!(f, "crypto error: {err}"),
            Self::Cbor(err) => write!(f, "CBOR error: {err}"),
            Self::Model(err) => write!(f, "model error: {err}"),
            Self::Merge(err) => write!(f, "merge error: {err}"),
            Self::Format(reason) => write!(f, "protocol error: {reason}"),
            Self::Conflict(reason) => write!(f, "item conflict: {reason}"),
            Self::Signature => write!(f, "signature verification failed"),
            Self::Rng => write!(f, "operating system RNG failed"),
            Self::Storage(reason) => write!(f, "sync store error: {reason}"),
        }
    }
}

impl std::error::Error for P2pError {}

impl From<safeky_crypto::Error> for P2pError {
    fn from(value: safeky_crypto::Error) -> Self {
        Self::Crypto(value)
    }
}

impl From<CborError> for P2pError {
    fn from(value: CborError) -> Self {
        Self::Cbor(value)
    }
}

impl From<ModelError> for P2pError {
    fn from(value: ModelError) -> Self {
        Self::Model(value)
    }
}

impl From<MergeError> for P2pError {
    fn from(value: MergeError) -> Self {
        Self::Merge(value)
    }
}

pub(crate) fn kv(key: &str, value: Value) -> (Value, Value) {
    (Value::Text(key.to_owned()), value)
}

pub(crate) fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub(crate) fn random16() -> Result<[u8; 16], P2pError> {
    random_array::<16>().map_err(|_| P2pError::Rng)
}

pub(crate) struct Fields {
    context: String,
    entries: BTreeMap<String, Value>,
}

impl Fields {
    pub(crate) fn new(value: Value, context: &str) -> Result<Self, P2pError> {
        let Value::Map(entries) = value else {
            return Err(P2pError::Format(format!("{context} must be a map")));
        };
        let mut map = BTreeMap::new();
        for (key, value) in entries {
            let Value::Text(key) = key else {
                return Err(P2pError::Format(format!("{context} has a non-text key")));
            };
            if map.insert(key.clone(), value).is_some() {
                return Err(P2pError::Format(format!(
                    "{context} has duplicate key {key:?}"
                )));
            }
        }
        Ok(Self {
            context: context.to_owned(),
            entries: map,
        })
    }

    pub(crate) fn required(&mut self, key: &str) -> Result<Value, P2pError> {
        self.entries
            .remove(key)
            .ok_or_else(|| P2pError::Format(format!("missing field {}.{key}", self.context)))
    }

    pub(crate) fn take(&mut self, key: &str) -> Option<Value> {
        self.entries.remove(key)
    }

    pub(crate) fn finish(self) -> Result<(), P2pError> {
        if let Some((key, _)) = self.entries.into_iter().next() {
            return Err(P2pError::Format(format!(
                "unexpected field {}.{key}",
                self.context
            )));
        }
        Ok(())
    }
}

pub(crate) fn expect_text(value: Value, field: &str) -> Result<String, P2pError> {
    match value {
        Value::Text(value) => Ok(value),
        _ => Err(P2pError::Format(format!("{field} must be text"))),
    }
}

pub(crate) fn expect_bytes(value: Value, field: &str) -> Result<Vec<u8>, P2pError> {
    match value {
        Value::Bytes(value) => Ok(value),
        _ => Err(P2pError::Format(format!("{field} must be bytes"))),
    }
}

pub(crate) fn expect_u64(value: Value, field: &str) -> Result<u64, P2pError> {
    match value {
        Value::Int(value) if value >= 0 => Ok(value as u64),
        _ => Err(P2pError::Format(format!(
            "{field} must be a non-negative integer"
        ))),
    }
}

pub(crate) fn expect_array(value: Value, field: &str) -> Result<Vec<Value>, P2pError> {
    match value {
        Value::Array(values) => Ok(values),
        _ => Err(P2pError::Format(format!("{field} must be an array"))),
    }
}

pub(crate) fn v_uint(value: u64, field: &str) -> Result<Value, P2pError> {
    let signed =
        i64::try_from(value).map_err(|_| P2pError::Format(format!("{field} exceeds i64::MAX")))?;
    Ok(Value::Int(signed))
}

pub(crate) fn parse_bytes16(value: Value, field: &str) -> Result<[u8; 16], P2pError> {
    let bytes = expect_bytes(value, field)?;
    if bytes.len() != 16 {
        return Err(P2pError::Format(format!(
            "{field} must be 16 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_bytes64(value: Value, field: &str) -> Result<[u8; 64], P2pError> {
    let bytes = expect_bytes(value, field)?;
    if bytes.len() != 64 {
        return Err(P2pError::Format(format!(
            "{field} must be 64 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_32_key(value: Value, field: &str) -> Result<SymmetricKey, P2pError> {
    let bytes = Zeroizing::new(expect_bytes(value, field)?);
    if bytes.len() != 32 {
        return Err(P2pError::Format(format!(
            "{field} must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(SymmetricKey::from_slice(&bytes)?)
}

fn compute_device_id(signing: &HybridVerifyingKey, kem: &HybridKemPublicKey) -> DeviceId {
    let mut hasher = Sha512::new();
    hasher.update(b"safeky/v1/device-id");
    hasher.update(signing.to_bytes());
    hasher.update(kem.to_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

// ---------------------------------------------------------------------------
// Device identity
// ---------------------------------------------------------------------------

/// Self-certifying public identity of a device.
#[derive(Clone, Debug)]
pub struct DevicePublicIdentity {
    device_id: DeviceId,
    signing_key: HybridVerifyingKey,
    kem_key: HybridKemPublicKey,
}

impl PartialEq for DevicePublicIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.device_id == other.device_id && self.to_bytes() == other.to_bytes()
    }
}

impl Eq for DevicePublicIdentity {}

impl DevicePublicIdentity {
    pub fn from_parts(signing_key: HybridVerifyingKey, kem_key: HybridKemPublicKey) -> Self {
        let device_id = compute_device_id(&signing_key, &kem_key);
        Self {
            device_id,
            signing_key,
            kem_key,
        }
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 1952 + 1216);
        out.extend_from_slice(&self.signing_key.to_bytes());
        out.extend_from_slice(&self.kem_key.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, P2pError> {
        let signing_len = safeky_crypto::hybrid_sig::SIG_PUBLIC_KEY_LEN;
        let kem_len = safeky_crypto::hybrid_kem::KEM_PUBLIC_KEY_LEN;
        if bytes.len() != signing_len + kem_len {
            return Err(P2pError::Format(format!(
                "device public identity must be {} bytes, got {}",
                signing_len + kem_len,
                bytes.len()
            )));
        }
        let signing_key = HybridVerifyingKey::from_bytes(&bytes[..signing_len])?;
        let kem_key = HybridKemPublicKey::from_bytes(&bytes[signing_len..])?;
        let identity = Self::from_parts(signing_key, kem_key);
        Ok(identity)
    }

    pub fn verify(
        &self,
        context: &str,
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), P2pError> {
        self.signing_key
            .verify(context.as_bytes(), message, signature)
            .map_err(|_| P2pError::Signature)
    }
}

/// Secret device identity.
pub struct DeviceIdentity {
    signing: HybridSigningKey,
    kem: HybridKemSecretKey,
}

impl DeviceIdentity {
    pub fn generate() -> Result<Self, P2pError> {
        Ok(Self {
            signing: HybridSigningKey::generate()?,
            kem: HybridKemSecretKey::generate()?,
        })
    }

    pub fn public_identity(&self) -> DevicePublicIdentity {
        DevicePublicIdentity::from_parts(self.signing.verifying_key(), self.kem.public_key())
    }

    pub fn device_id(&self) -> DeviceId {
        self.public_identity().device_id
    }

    pub fn sign(&self, context: &str, message: &[u8]) -> HybridSignature {
        self.signing.sign(context.as_bytes(), message)
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let signing = self.signing.to_bytes();
        let kem = self.kem.to_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(signing.len() + kem.len()));
        out.extend_from_slice(&signing);
        out.extend_from_slice(&kem);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, P2pError> {
        let signing_len = safeky_crypto::hybrid_sig::SIG_SECRET_KEY_LEN;
        let kem_len = safeky_crypto::hybrid_kem::KEM_SECRET_KEY_LEN;
        if bytes.len() != signing_len + kem_len {
            return Err(P2pError::Format(format!(
                "device identity must be {} bytes, got {}",
                signing_len + kem_len,
                bytes.len()
            )));
        }
        Ok(Self {
            signing: HybridSigningKey::from_bytes(&bytes[..signing_len])?,
            kem: HybridKemSecretKey::from_bytes(&bytes[signing_len..])?,
        })
    }
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceIdentity([REDACTED])")
    }
}

// ---------------------------------------------------------------------------
// Pairing
// ---------------------------------------------------------------------------

/// Signed pairing offer. Each device creates one; both offers are needed to
/// derive the transcript, SAS and pairing key. Offers are time-limited and may
/// carry relay hints used by the transport layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingOffer {
    pub identity: DevicePublicIdentity,
    pub nonce: [u8; 16],
    pub device_name: String,
    pub expires_at: u64,
    pub relay_hints: Vec<String>,
    signature: HybridSignature,
}

impl PairingOffer {
    fn body_entries(&self) -> Result<Vec<(Value, Value)>, P2pError> {
        let hints = self
            .relay_hints
            .iter()
            .map(|hint| Value::Text(hint.clone()))
            .collect();
        Ok(vec![
            kv("format", text(FORMAT_OFFER)),
            kv("device", Value::Bytes(self.identity.to_bytes())),
            kv("nonce", Value::Bytes(self.nonce.to_vec())),
            kv("device_name", text(&self.device_name)),
            kv("expires_at", v_uint(self.expires_at, "offer.expires_at")?),
            kv("relay_hints", Value::Array(hints)),
        ])
    }

    fn body_value(&self) -> Result<Value, P2pError> {
        Ok(Value::Map(self.body_entries()?))
    }

    fn body_bytes(&self) -> Result<Vec<u8>, P2pError> {
        Ok(cbor::encode(&self.body_value()?)?)
    }

    pub fn create(identity: &DeviceIdentity) -> Result<Self, P2pError> {
        Self::create_with_options(
            identity,
            "Safeky device",
            now_secs().saturating_add(PAIRING_OFFER_DEFAULT_TTL_SECS),
            Vec::new(),
        )
    }

    pub fn create_named(identity: &DeviceIdentity, device_name: &str) -> Result<Self, P2pError> {
        Self::create_with_options(
            identity,
            device_name,
            now_secs().saturating_add(PAIRING_OFFER_DEFAULT_TTL_SECS),
            Vec::new(),
        )
    }

    pub fn create_with_options(
        identity: &DeviceIdentity,
        device_name: &str,
        expires_at: u64,
        relay_hints: Vec<String>,
    ) -> Result<Self, P2pError> {
        device::validate_device_name(device_name)?;
        validate_relay_hints(&relay_hints)?;
        let nonce = random16()?;
        let mut offer = Self {
            identity: identity.public_identity(),
            nonce,
            device_name: device_name.to_owned(),
            expires_at,
            relay_hints,
            signature: identity.sign(CTX_OFFER, b""),
        };
        let body = offer.body_bytes()?;
        offer.signature = identity.sign(CTX_OFFER, &body);
        Ok(offer)
    }

    pub fn verify(&self) -> Result<(), P2pError> {
        let body = self.body_bytes()?;
        self.identity.verify(CTX_OFFER, &body, &self.signature)
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now > self.expires_at
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, P2pError> {
        let mut entries = self.body_entries()?;
        entries.push(kv("signature", Value::Bytes(self.signature.to_bytes())));
        Ok(cbor::encode(&Value::Map(entries))?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, P2pError> {
        let value = cbor::decode(bytes)?;
        let mut fields = Fields::new(value, "pairing offer")?;
        let format = expect_text(fields.required("format")?, "offer.format")?;
        if format != FORMAT_OFFER {
            return Err(P2pError::Format(format!(
                "unsupported pairing offer format {format:?}"
            )));
        }
        let device_bytes = expect_bytes(fields.required("device")?, "offer.device")?;
        let identity = DevicePublicIdentity::from_bytes(&device_bytes)?;
        let nonce = parse_bytes16(fields.required("nonce")?, "offer.nonce")?;
        let device_name = expect_text(fields.required("device_name")?, "offer.device_name")?;
        device::validate_device_name(&device_name)?;
        let expires_at = expect_u64(fields.required("expires_at")?, "offer.expires_at")?;
        let hint_values = expect_array(fields.required("relay_hints")?, "offer.relay_hints")?;
        let mut relay_hints = Vec::with_capacity(hint_values.len());
        for (index, value) in hint_values.into_iter().enumerate() {
            relay_hints.push(expect_text(value, &format!("offer.relay_hints[{index}]"))?);
        }
        validate_relay_hints(&relay_hints)?;
        let sig_bytes = expect_bytes(fields.required("signature")?, "offer.signature")?;
        let signature = HybridSignature::from_bytes(&sig_bytes)?;
        fields.finish()?;
        let offer = Self {
            identity,
            nonce,
            device_name,
            expires_at,
            relay_hints,
            signature,
        };
        offer.verify()?;
        Ok(offer)
    }
}

fn validate_relay_hints(hints: &[String]) -> Result<(), P2pError> {
    if hints.len() > MAX_RELAY_HINTS {
        return Err(P2pError::Format(format!(
            "too many relay hints (max {MAX_RELAY_HINTS})"
        )));
    }
    for hint in hints {
        if hint.is_empty() || hint.len() > MAX_RELAY_HINT_LEN {
            return Err(P2pError::Format("relay hint has invalid length".into()));
        }
        let lower = hint.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            return Err(P2pError::Format("relay hint must be an http(s) URL".into()));
        }
    }
    Ok(())
}

/// Canonical transcript hash binding both pairing offers (inviter first).
pub fn pairing_transcript_digest(
    inviter: &PairingOffer,
    joiner: &PairingOffer,
) -> Result<[u8; 64], P2pError> {
    inviter.verify()?;
    joiner.verify()?;
    let inviter_bytes = inviter.to_bytes()?;
    let joiner_bytes = joiner.to_bytes()?;
    let value = Value::Map(vec![
        kv("format", text("safeky-pairing-transcript-v1")),
        kv("inviter", Value::Bytes(inviter_bytes)),
        kv("joiner", Value::Bytes(joiner_bytes)),
    ]);
    let encoded = cbor::encode(&value)?;
    let mut hasher = Sha512::new();
    hasher.update(b"safeky/v1/pairing-transcript");
    hasher.update(encoded);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// 8-digit Short Authentication String shown on both devices.
pub fn pairing_sas(inviter: &PairingOffer, joiner: &PairingOffer) -> Result<String, P2pError> {
    let digest = pairing_transcript_digest(inviter, joiner)?;
    let mut hasher = Sha512::new();
    hasher.update(b"safeky/v1/pairing-sas");
    hasher.update(digest);
    let sas_digest = hasher.finalize();
    let value = u32::from_be_bytes([sas_digest[0], sas_digest[1], sas_digest[2], sas_digest[3]])
        % 100_000_000;
    Ok(format!("{value:08}"))
}

/// Commitment to a pairing offer, exchanged before either side reveals its
/// offer. This prevents a party from grinding its nonce/keys against the other
/// side's offer to manipulate the 8-digit SAS.
pub fn pairing_offer_commitment(offer: &PairingOffer) -> Result<[u8; 64], P2pError> {
    let offer_bytes = offer.to_bytes()?;
    let mut hasher = Sha512::new();
    hasher.update(b"safeky/v1/pairing-offer-commitment");
    hasher.update((offer_bytes.len() as u64).to_be_bytes());
    hasher.update(&offer_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn pairing_keys_aad(
    transcript: &[u8; 64],
    device_list_digest: &[u8; 64],
) -> Result<Vec<u8>, P2pError> {
    Ok(cbor::encode(&Value::Map(vec![
        kv("format", text("safeky-pairing-keys-v1")),
        kv("transcript", Value::Bytes(transcript.to_vec())),
        kv("device_list", Value::Bytes(device_list_digest.to_vec())),
    ]))?)
}

/// Vault material received by a newly paired device.
#[derive(Clone)]
pub struct PairedVault {
    pub vault_id: [u8; 16],
    pub epoch: u64,
    pub root_key: SymmetricKey,
    pub vault_key: SymmetricKey,
    pub device_list: DeviceList,
}

impl fmt::Debug for PairedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedVault")
            .field("vault_id", &self.vault_id)
            .field("epoch", &self.epoch)
            .field("root_key", &"[REDACTED]")
            .field("vault_key", &"[REDACTED]")
            .field("device_list_revision", &self.device_list.revision())
            .finish()
    }
}

/// Pairing message carrying the shared RootKey/VaultKey encrypted to the
/// joiner, the signed device list and the inviter's signature.
#[derive(Clone, Debug)]
pub struct PairingBundle {
    pub inviter_offer: PairingOffer,
    pub joiner_offer: PairingOffer,
    device_list: DeviceList,
    ciphertext: HybridKemCiphertext,
    sealed_key: SealedBytes,
    signature: HybridSignature,
}

impl PairingBundle {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        inviter_offer: &PairingOffer,
        joiner_offer: &PairingOffer,
        inviter_identity: &DeviceIdentity,
        vault_id: [u8; 16],
        epoch: u64,
        root_key: &SymmetricKey,
        vault_key: &SymmetricKey,
        device_list: DeviceList,
    ) -> Result<Self, P2pError> {
        inviter_offer.verify()?;
        joiner_offer.verify()?;
        let now = now_secs();
        if inviter_offer.is_expired(now) || joiner_offer.is_expired(now) {
            return Err(P2pError::Format("pairing offer is expired".into()));
        }
        if inviter_identity.public_identity() != inviter_offer.identity {
            return Err(P2pError::Signature);
        }
        device_list.verify_standalone()?;
        if device_list.vault_id() != vault_id {
            return Err(P2pError::Format(
                "pairing device list belongs to a different vault".into(),
            ));
        }
        if device_list.issuer() != inviter_offer.identity.device_id() {
            return Err(P2pError::Format(
                "pairing device list must be issued by the inviter".into(),
            ));
        }
        judge_device_membership(&device_list, inviter_offer, joiner_offer)?;

        let digest = pairing_transcript_digest(inviter_offer, joiner_offer)?;
        let list_digest = device_list.digest()?;
        let aad = pairing_keys_aad(&digest, &list_digest)?;
        let (ciphertext, pairing_key) = joiner_offer.identity.kem_key.encapsulate(&aad)?;
        let secrets = Zeroizing::new(
            cbor::encode(&Value::Map(vec![
                kv("vault_id", Value::Bytes(vault_id.to_vec())),
                kv("epoch", v_uint(epoch, "pairing.epoch")?),
                kv("root_key", Value::Bytes(root_key.as_bytes().to_vec())),
                kv("vault_key", Value::Bytes(vault_key.as_bytes().to_vec())),
            ]))?
            .to_vec(),
        );
        let sealed_key = aead::seal(&pairing_key, &secrets, &aad)?;
        let mut bundle = Self {
            inviter_offer: inviter_offer.clone(),
            joiner_offer: joiner_offer.clone(),
            device_list,
            ciphertext,
            sealed_key,
            signature: inviter_identity.sign(CTX_PAIRING_BUNDLE, b""),
        };
        let body = bundle.signature_body()?;
        bundle.signature = inviter_identity.sign(CTX_PAIRING_BUNDLE, &body);
        Ok(bundle)
    }

    pub fn device_list(&self) -> &DeviceList {
        &self.device_list
    }

    fn signature_body(&self) -> Result<Vec<u8>, P2pError> {
        let value = Value::Map(vec![
            kv("format", text(FORMAT_BUNDLE)),
            kv(
                "inviter_offer",
                Value::Bytes(self.inviter_offer.to_bytes()?),
            ),
            kv("joiner_offer", Value::Bytes(self.joiner_offer.to_bytes()?)),
            kv("device_list", Value::Bytes(self.device_list.to_bytes()?)),
            kv("ciphertext", Value::Bytes(self.ciphertext.to_bytes())),
            kv("sealed_key", Value::Bytes(self.sealed_key.to_bytes())),
        ]);
        Ok(cbor::encode(&value)?)
    }

    pub fn open(&self, joiner_identity: &DeviceIdentity) -> Result<PairedVault, P2pError> {
        let now = now_secs();
        if self.inviter_offer.is_expired(now) || self.joiner_offer.is_expired(now) {
            return Err(P2pError::Format("pairing offer is expired".into()));
        }
        if joiner_identity.device_id() != self.joiner_offer.identity.device_id() {
            return Err(P2pError::Format(
                "pairing bundle is addressed to a different joiner device".into(),
            ));
        }
        let body = self.signature_body()?;
        self.inviter_offer
            .identity
            .verify(CTX_PAIRING_BUNDLE, &body, &self.signature)?;
        self.device_list.verify_standalone()?;
        if self.device_list.issuer() != self.inviter_offer.identity.device_id() {
            return Err(P2pError::Format(
                "pairing device list issuer mismatch".into(),
            ));
        }
        judge_device_membership(&self.device_list, &self.inviter_offer, &self.joiner_offer)?;

        let digest = pairing_transcript_digest(&self.inviter_offer, &self.joiner_offer)?;
        let list_digest = self.device_list.digest()?;
        let aad = pairing_keys_aad(&digest, &list_digest)?;
        let pairing_key = joiner_identity.kem.decapsulate(&self.ciphertext, &aad)?;
        let plaintext = Zeroizing::new(aead::open(&pairing_key, &self.sealed_key, &aad)?);
        let value = cbor::decode(&plaintext)?;
        let mut fields = Fields::new(value, "pairing secrets")?;
        let vault_id = parse_bytes16(fields.required("vault_id")?, "pairing.vault_id")?;
        let epoch = expect_u64(fields.required("epoch")?, "pairing.epoch")?;
        let root_key = parse_32_key(fields.required("root_key")?, "pairing.root_key")?;
        let vault_key = parse_32_key(fields.required("vault_key")?, "pairing.vault_key")?;
        fields.finish()?;
        if vault_id != self.device_list.vault_id() {
            return Err(P2pError::Format(
                "pairing secrets belong to a different vault".into(),
            ));
        }
        Ok(PairedVault {
            vault_id,
            epoch,
            root_key,
            vault_key,
            device_list: self.device_list.clone(),
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, P2pError> {
        let value = Value::Map(vec![
            kv("format", text(FORMAT_BUNDLE)),
            kv(
                "inviter_offer",
                Value::Bytes(self.inviter_offer.to_bytes()?),
            ),
            kv("joiner_offer", Value::Bytes(self.joiner_offer.to_bytes()?)),
            kv("device_list", Value::Bytes(self.device_list.to_bytes()?)),
            kv("ciphertext", Value::Bytes(self.ciphertext.to_bytes())),
            kv("sealed_key", Value::Bytes(self.sealed_key.to_bytes())),
            kv("signature", Value::Bytes(self.signature.to_bytes())),
        ]);
        Ok(cbor::encode(&value)?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, P2pError> {
        let value = cbor::decode(bytes)?;
        let mut fields = Fields::new(value, "pairing bundle")?;
        let format = expect_text(fields.required("format")?, "bundle.format")?;
        if format != FORMAT_BUNDLE {
            return Err(P2pError::Format(format!(
                "unsupported pairing bundle format {format:?}"
            )));
        }
        let inviter_offer = PairingOffer::from_bytes(&expect_bytes(
            fields.required("inviter_offer")?,
            "bundle.inviter_offer",
        )?)?;
        let joiner_offer = PairingOffer::from_bytes(&expect_bytes(
            fields.required("joiner_offer")?,
            "bundle.joiner_offer",
        )?)?;
        let device_list = DeviceList::from_bytes(&expect_bytes(
            fields.required("device_list")?,
            "bundle.device_list",
        )?)?;
        let ciphertext = HybridKemCiphertext::from_bytes(&expect_bytes(
            fields.required("ciphertext")?,
            "bundle.ciphertext",
        )?)?;
        let sealed_key = SealedBytes::from_bytes(&expect_bytes(
            fields.required("sealed_key")?,
            "bundle.sealed_key",
        )?)?;
        let signature = HybridSignature::from_bytes(&expect_bytes(
            fields.required("signature")?,
            "bundle.signature",
        )?)?;
        fields.finish()?;
        let bundle = Self {
            inviter_offer,
            joiner_offer,
            device_list,
            ciphertext,
            sealed_key,
            signature,
        };
        let body = bundle.signature_body()?;
        bundle
            .inviter_offer
            .identity
            .verify(CTX_PAIRING_BUNDLE, &body, &bundle.signature)?;
        bundle.device_list.verify_standalone()?;
        judge_device_membership(
            &bundle.device_list,
            &bundle.inviter_offer,
            &bundle.joiner_offer,
        )?;
        Ok(bundle)
    }
}

fn judge_device_membership(
    device_list: &DeviceList,
    inviter: &PairingOffer,
    joiner: &PairingOffer,
) -> Result<(), P2pError> {
    if device_list.issuer() != inviter.identity.device_id() {
        return Err(P2pError::Format(
            "pairing bundle issuer does not match inviter".into(),
        ));
    }
    let Some(inviter_entry) = device_list.get(&inviter.identity.device_id()) else {
        return Err(P2pError::Format(
            "inviter is missing from device list".into(),
        ));
    };
    if inviter_entry.status != DeviceStatus::Active || inviter_entry.identity != inviter.identity {
        return Err(P2pError::Format(
            "inviter is not active in device list".into(),
        ));
    }
    let Some(joiner_entry) = device_list.get(&joiner.identity.device_id()) else {
        return Err(P2pError::Format(
            "joiner is missing from device list".into(),
        ));
    };
    if joiner_entry.status != DeviceStatus::Active || joiner_entry.identity != joiner.identity {
        return Err(P2pError::Format(
            "joiner is not active in device list".into(),
        ));
    }
    if inviter.identity.device_id() == joiner.identity.device_id() {
        return Err(P2pError::Format(
            "inviter and joiner must be different devices".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Epoch key grants (revocation key transfer)
// ---------------------------------------------------------------------------

fn grant_aad(
    vault_id: &[u8; 16],
    epoch: u64,
    sender: &DeviceId,
    recipient: &DeviceId,
    device_list_digest: &[u8; 64],
) -> Result<Vec<u8>, P2pError> {
    Ok(cbor::encode(&Value::Map(vec![
        kv("format", text(FORMAT_EPOCH_GRANT)),
        kv("vault_id", Value::Bytes(vault_id.to_vec())),
        kv("epoch", v_uint(epoch, "grant.epoch")?),
        kv("sender", Value::Bytes(sender.to_vec())),
        kv("recipient", Value::Bytes(recipient.to_vec())),
        kv("device_list", Value::Bytes(device_list_digest.to_vec())),
    ]))?)
}

/// Decrypted new-epoch keys.
#[derive(Clone)]
pub struct GrantedKeys {
    pub vault_id: [u8; 16],
    pub epoch: u64,
    pub root_key: SymmetricKey,
    pub vault_key: SymmetricKey,
}

impl fmt::Debug for GrantedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantedKeys")
            .field("vault_id", &self.vault_id)
            .field("epoch", &self.epoch)
            .field("root_key", &"[REDACTED]")
            .field("vault_key", &"[REDACTED]")
            .finish()
    }
}

/// New-epoch RootKey/VaultKey wrapped with hybrid KEM to one active device and
/// bound to the new signed device list.
#[derive(Clone, Debug)]
pub struct EpochKeyGrant {
    vault_id: [u8; 16],
    epoch: u64,
    sender: DeviceId,
    recipient: DeviceId,
    device_list_digest: [u8; 64],
    ciphertext: HybridKemCiphertext,
    sealed_keys: SealedBytes,
    signature: HybridSignature,
}

impl EpochKeyGrant {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        sender_identity: &DeviceIdentity,
        recipient_identity: &DevicePublicIdentity,
        device_list: &DeviceList,
        epoch: u64,
        root_key: &SymmetricKey,
        vault_key: &SymmetricKey,
    ) -> Result<Self, P2pError> {
        device_list.verify_standalone()?;
        let sender_id = sender_identity.device_id();
        let recipient_id = recipient_identity.device_id();
        let sender_entry = device_list
            .get(&sender_id)
            .filter(|entry| entry.status == DeviceStatus::Active)
            .ok_or_else(|| P2pError::Format("grant sender is not active".into()))?;
        if sender_entry.identity != sender_identity.public_identity() {
            return Err(P2pError::Signature);
        }
        let recipient_entry = device_list
            .get(&recipient_id)
            .filter(|entry| entry.status == DeviceStatus::Active)
            .ok_or_else(|| P2pError::Format("grant recipient is not active".into()))?;
        if recipient_entry.identity != *recipient_identity {
            return Err(P2pError::Format("grant recipient identity mismatch".into()));
        }
        let list_digest = device_list.digest()?;
        let aad = grant_aad(
            &device_list.vault_id(),
            epoch,
            &sender_id,
            &recipient_id,
            &list_digest,
        )?;
        let (ciphertext, kem_key) = recipient_identity.kem_key.encapsulate(&aad)?;
        let keys_plaintext = Zeroizing::new(
            cbor::encode(&Value::Map(vec![
                kv("root_key", Value::Bytes(root_key.as_bytes().to_vec())),
                kv("vault_key", Value::Bytes(vault_key.as_bytes().to_vec())),
            ]))?
            .to_vec(),
        );
        let sealed_keys = aead::seal(&kem_key, &keys_plaintext, &aad)?;
        let mut grant = Self {
            vault_id: device_list.vault_id(),
            epoch,
            sender: sender_id,
            recipient: recipient_id,
            device_list_digest: list_digest,
            ciphertext,
            sealed_keys,
            signature: sender_identity.sign(CTX_EPOCH_GRANT, b""),
        };
        let body = grant.signature_body()?;
        grant.signature = sender_identity.sign(CTX_EPOCH_GRANT, &body);
        Ok(grant)
    }

    fn signature_body(&self) -> Result<Vec<u8>, P2pError> {
        let value = Value::Map(vec![
            kv("format", text(FORMAT_EPOCH_GRANT)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "grant.epoch")?),
            kv("sender", Value::Bytes(self.sender.to_vec())),
            kv("recipient", Value::Bytes(self.recipient.to_vec())),
            kv(
                "device_list_digest",
                Value::Bytes(self.device_list_digest.to_vec()),
            ),
            kv("ciphertext", Value::Bytes(self.ciphertext.to_bytes())),
            kv("sealed_keys", Value::Bytes(self.sealed_keys.to_bytes())),
        ]);
        Ok(cbor::encode(&value)?)
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.vault_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn sender(&self) -> DeviceId {
        self.sender
    }

    pub fn recipient(&self) -> DeviceId {
        self.recipient
    }

    pub fn device_list_digest(&self) -> [u8; 64] {
        self.device_list_digest
    }

    pub fn open(
        &self,
        recipient_identity: &DeviceIdentity,
        sender_identity: &DevicePublicIdentity,
    ) -> Result<GrantedKeys, P2pError> {
        if recipient_identity.device_id() != self.recipient {
            return Err(P2pError::Format(
                "epoch key grant is addressed to a different device".into(),
            ));
        }
        if sender_identity.device_id() != self.sender {
            return Err(P2pError::Format("epoch key grant sender mismatch".into()));
        }
        let body = self.signature_body()?;
        sender_identity.verify(CTX_EPOCH_GRANT, &body, &self.signature)?;
        let aad = grant_aad(
            &self.vault_id,
            self.epoch,
            &self.sender,
            &self.recipient,
            &self.device_list_digest,
        )?;
        let kem_key = recipient_identity.kem.decapsulate(&self.ciphertext, &aad)?;
        let plaintext = Zeroizing::new(aead::open(&kem_key, &self.sealed_keys, &aad)?);
        let value = cbor::decode(&plaintext)?;
        let mut fields = Fields::new(value, "epoch grant keys")?;
        let root_key = parse_32_key(fields.required("root_key")?, "grant.root_key")?;
        let vault_key = parse_32_key(fields.required("vault_key")?, "grant.vault_key")?;
        fields.finish()?;
        Ok(GrantedKeys {
            vault_id: self.vault_id,
            epoch: self.epoch,
            root_key,
            vault_key,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, P2pError> {
        let value = Value::Map(vec![
            kv("format", text(FORMAT_EPOCH_GRANT)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "grant.epoch")?),
            kv("sender", Value::Bytes(self.sender.to_vec())),
            kv("recipient", Value::Bytes(self.recipient.to_vec())),
            kv(
                "device_list_digest",
                Value::Bytes(self.device_list_digest.to_vec()),
            ),
            kv("ciphertext", Value::Bytes(self.ciphertext.to_bytes())),
            kv("sealed_keys", Value::Bytes(self.sealed_keys.to_bytes())),
            kv("signature", Value::Bytes(self.signature.to_bytes())),
        ]);
        Ok(cbor::encode(&value)?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, P2pError> {
        let value = cbor::decode(bytes)?;
        let mut fields = Fields::new(value, "epoch key grant")?;
        let format = expect_text(fields.required("format")?, "grant.format")?;
        if format != FORMAT_EPOCH_GRANT {
            return Err(P2pError::Format(format!(
                "unsupported epoch grant format {format:?}"
            )));
        }
        let vault_id = parse_bytes16(fields.required("vault_id")?, "grant.vault_id")?;
        let epoch = expect_u64(fields.required("epoch")?, "grant.epoch")?;
        let sender = parse_bytes16(fields.required("sender")?, "grant.sender")?;
        let recipient = parse_bytes16(fields.required("recipient")?, "grant.recipient")?;
        let device_list_digest = parse_bytes64(
            fields.required("device_list_digest")?,
            "grant.device_list_digest",
        )?;
        let ciphertext = HybridKemCiphertext::from_bytes(&expect_bytes(
            fields.required("ciphertext")?,
            "grant.ciphertext",
        )?)?;
        let sealed_keys = SealedBytes::from_bytes(&expect_bytes(
            fields.required("sealed_keys")?,
            "grant.sealed_keys",
        )?)?;
        let signature = HybridSignature::from_bytes(&expect_bytes(
            fields.required("signature")?,
            "grant.signature",
        )?)?;
        fields.finish()?;
        Ok(Self {
            vault_id,
            epoch,
            sender,
            recipient,
            device_list_digest,
            ciphertext,
            sealed_keys,
            signature,
        })
    }
}

// ---------------------------------------------------------------------------
// Sync document serialization (ItemDoc<Value>)
// ---------------------------------------------------------------------------

fn dot_to_value(dot: Dot) -> Value {
    Value::Array(vec![
        Value::Bytes(dot.device.to_vec()),
        Value::Int(dot.counter as i64),
    ])
}

fn dot_from_value(value: Value, field: &str) -> Result<Dot, P2pError> {
    let values = expect_array(value, field)?;
    if values.len() != 2 {
        return Err(P2pError::Format(format!("{field} must have 2 elements")));
    }
    let mut iter = values.into_iter();
    let device = parse_bytes16(iter.next().expect("len checked"), field)?;
    let counter = expect_u64(iter.next().expect("len checked"), field)?;
    Ok(Dot { device, counter })
}

fn context_to_value(context: &CausalContext) -> Value {
    Value::Array(
        context
            .iter()
            .map(|(device, counter)| {
                Value::Array(vec![
                    Value::Bytes(device.to_vec()),
                    Value::Int((*counter).min(i64::MAX as u64) as i64),
                ])
            })
            .collect(),
    )
}

fn context_from_value(value: Value, field: &str) -> Result<CausalContext, P2pError> {
    let values = expect_array(value, field)?;
    let mut entries = Vec::with_capacity(values.len());
    for (index, entry) in values.into_iter().enumerate() {
        let parts = expect_array(entry, &format!("{field}[{index}]"))?;
        if parts.len() != 2 {
            return Err(P2pError::Format(
                "context entry must have 2 elements".into(),
            ));
        }
        let mut iter = parts.into_iter();
        let device = parse_bytes16(iter.next().expect("len checked"), field)?;
        let counter = expect_u64(iter.next().expect("len checked"), field)?;
        entries.push((device, counter));
    }
    Ok(CausalContext::from_entries(entries)?)
}

fn register_to_value<T>(
    register: &Register<T>,
    value_to_cbor: impl Fn(&T) -> Result<Value, P2pError>,
) -> Result<Value, P2pError> {
    let mut entries = Vec::new();
    for (dot, value) in register.entries() {
        entries.push(Value::Array(vec![
            dot_to_value(*dot),
            value_to_cbor(value)?,
        ]));
    }
    Ok(Value::Array(entries))
}

fn register_from_value<T>(
    value: Value,
    field: &str,
    cbor_to_value: impl Fn(Value) -> Result<T, P2pError>,
) -> Result<Register<T>, P2pError> {
    let values = expect_array(value, field)?;
    let mut entries = Vec::with_capacity(values.len());
    for (index, entry) in values.into_iter().enumerate() {
        let parts = expect_array(entry, &format!("{field}[{index}]"))?;
        if parts.len() != 2 {
            return Err(P2pError::Format(
                "register entry must have 2 elements".into(),
            ));
        }
        let mut iter = parts.into_iter();
        let dot = dot_from_value(iter.next().expect("len checked"), field)?;
        let value = cbor_to_value(iter.next().expect("len checked"))?;
        entries.push((dot, value));
    }
    Ok(Register::from_entries(entries)?)
}

/// Serialize a causal item document to canonical CBOR.
pub fn encode_item_doc(doc: &ItemDoc<Value>) -> Result<Vec<u8>, P2pError> {
    let mut fields = Vec::new();
    for name in doc.field_names() {
        let register = doc
            .field_register(name)
            .ok_or_else(|| P2pError::Format("missing field register".into()))?;
        fields.push(kv(name, register_to_value(register, |v| Ok(v.clone()))?));
    }
    let lifecycle = register_to_value(doc.lifecycle(), |lifecycle| {
        Ok(text(match lifecycle {
            Lifecycle::Active => "active",
            Lifecycle::Deleted => "deleted",
        }))
    })?;
    let value = Value::Map(vec![
        kv("context", context_to_value(doc.context())),
        kv("lifecycle", lifecycle),
        kv("fields", Value::Map(fields)),
    ]);
    Ok(cbor::encode(&value)?)
}

/// Decode and validate a causal item document from canonical CBOR.
pub fn decode_item_doc(bytes: &[u8]) -> Result<ItemDoc<Value>, P2pError> {
    let value = cbor::decode(bytes)?;
    let mut root = Fields::new(value, "sync document")?;
    let context = context_from_value(root.required("context")?, "document.context")?;
    let lifecycle =
        register_from_value(root.required("lifecycle")?, "document.lifecycle", |value| {
            match expect_text(value, "lifecycle value")?.as_str() {
                "active" => Ok(Lifecycle::Active),
                "deleted" => Ok(Lifecycle::Deleted),
                other => Err(P2pError::Format(format!("unknown lifecycle {other:?}"))),
            }
        })?;
    let fields_value = root.required("fields")?;
    let field_names = match fields_value {
        Value::Map(entries) => entries,
        _ => return Err(P2pError::Format("document.fields must be a map".into())),
    };
    let mut fields = BTreeMap::new();
    for (key, value) in field_names {
        let Value::Text(name) = key else {
            return Err(P2pError::Format("document.fields key must be text".into()));
        };
        let register = register_from_value(value, "document.fields", Ok)?;
        fields.insert(name, register);
    }
    root.finish()?;
    Ok(ItemDoc::from_parts(context, lifecycle, fields)?)
}

// ---------------------------------------------------------------------------
// Sync bundle header
// ---------------------------------------------------------------------------

/// Routing metadata of a sync bundle, readable before decryption/merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleHeader {
    pub vault_id: [u8; 16],
    pub epoch: u64,
    pub sender: DeviceId,
}

/// Strictly parse the top-level bundle envelope and return its routing header.
pub fn inspect_bundle(bundle_bytes: &[u8]) -> Result<BundleHeader, P2pError> {
    Ok(parse_bundle_parts(bundle_bytes)?.0)
}

type ParsedBundle = (
    BundleHeader,
    Vec<Value>,
    Vec<Value>,
    Vec<Value>,
    HybridSignature,
);

fn parse_bundle_parts(bundle_bytes: &[u8]) -> Result<ParsedBundle, P2pError> {
    let bundle_value = cbor::decode(bundle_bytes)?;
    let mut bundle = Fields::new(bundle_value, "sync bundle")?;
    let format = expect_text(bundle.required("format")?, "bundle.format")?;
    if format != FORMAT_SYNC_BUNDLE {
        return Err(P2pError::Format(format!(
            "unsupported sync bundle format {format:?}"
        )));
    }
    let vault_id = parse_bytes16(bundle.required("vault_id")?, "bundle.vault_id")?;
    let epoch = expect_u64(bundle.required("epoch")?, "bundle.epoch")?;
    let sender = parse_bytes16(bundle.required("sender")?, "bundle.sender")?;
    let records = expect_array(bundle.required("records")?, "bundle.records")?;
    let folders = expect_array(bundle.required("folders")?, "bundle.folders")?;
    let attachments = expect_array(bundle.required("attachments")?, "bundle.attachments")?;
    let signature = HybridSignature::from_bytes(&expect_bytes(
        bundle.required("signature")?,
        "bundle.signature",
    )?)?;
    bundle.finish()?;
    Ok((
        BundleHeader {
            vault_id,
            epoch,
            sender,
        },
        records,
        folders,
        attachments,
        signature,
    ))
}

fn bundle_signature_body(
    header: &BundleHeader,
    records: &[Value],
    folders: &[Value],
    attachments: &[Value],
) -> Result<Vec<u8>, P2pError> {
    let value = Value::Map(vec![
        kv("format", text(FORMAT_SYNC_BUNDLE)),
        kv("vault_id", Value::Bytes(header.vault_id.to_vec())),
        kv("epoch", v_uint(header.epoch, "bundle.epoch")?),
        kv("sender", Value::Bytes(header.sender.to_vec())),
        kv("records", Value::Array(records.to_vec())),
        kv("folders", Value::Array(folders.to_vec())),
        kv("attachments", Value::Array(attachments.to_vec())),
    ]);
    Ok(cbor::encode(&value)?)
}

fn verify_bundle_signature(
    identity: &DevicePublicIdentity,
    header: &BundleHeader,
    records: &[Value],
    folders: &[Value],
    attachments: &[Value],
    signature: &HybridSignature,
) -> Result<(), P2pError> {
    let body = bundle_signature_body(header, records, folders, attachments)?;
    identity.verify(CTX_SYNC_BUNDLE, &body, signature)
}

fn folder_to_fields(folder: &Folder) -> Result<BTreeMap<String, Value>, P2pError> {
    folder.validate()?;
    let mut fields = BTreeMap::new();
    fields.insert("name".into(), Value::Text(folder.name.clone()));
    fields.insert(
        "parent_id".into(),
        match folder.parent_id {
            Some(parent) => Value::Bytes(parent.to_bytes().to_vec()),
            None => Value::Null,
        },
    );
    Ok(fields)
}

// ---------------------------------------------------------------------------
// SyncNode
// ---------------------------------------------------------------------------

/// Local sync node with causal documents and a signed device list. It exports
/// and imports signed, encrypted bundles and supports pairing, revocation and
/// epoch key grants.
pub struct SyncNode {
    identity: DeviceIdentity,
    root_key: SymmetricKey,
    vault_key: SymmetricKey,
    vault_id: [u8; 16],
    epoch: u64,
    items: BTreeMap<[u8; 16], ItemDoc<Value>>,
    folders: BTreeMap<[u8; 16], ItemDoc<Value>>,
    attachments: BTreeMap<[u8; 16], Vec<u8>>,
    device_list: DeviceList,
    peer_contexts: BTreeMap<DeviceId, CausalContext>,
}

impl SyncNode {
    /// Create a bootstrap node whose device list contains only itself
    /// (revision 1). Additional devices join via pairing.
    pub fn new(
        identity: DeviceIdentity,
        root_key: SymmetricKey,
        vault_key: SymmetricKey,
        vault_id: [u8; 16],
        epoch: u64,
    ) -> Result<Self, P2pError> {
        Self::new_named(identity, "local", root_key, vault_key, vault_id, epoch)
    }

    pub fn new_named(
        identity: DeviceIdentity,
        device_name: &str,
        root_key: SymmetricKey,
        vault_key: SymmetricKey,
        vault_id: [u8; 16],
        epoch: u64,
    ) -> Result<Self, P2pError> {
        let device_list = DeviceList::bootstrap(&identity, device_name, vault_id)?;
        Self::from_device_list(identity, root_key, vault_key, epoch, device_list)
    }

    /// Create a node from the material received through device pairing. The
    /// device identity must be listed as an active device in the paired list.
    pub fn from_paired(identity: DeviceIdentity, paired: PairedVault) -> Result<Self, P2pError> {
        Self::from_device_list(
            identity,
            paired.root_key,
            paired.vault_key,
            paired.epoch,
            paired.device_list,
        )
    }

    pub fn from_device_list(
        identity: DeviceIdentity,
        root_key: SymmetricKey,
        vault_key: SymmetricKey,
        epoch: u64,
        device_list: DeviceList,
    ) -> Result<Self, P2pError> {
        device_list.verify_standalone()?;
        let public = identity.public_identity();
        let entry = device_list
            .get(&public.device_id())
            .ok_or_else(|| P2pError::Format("local device is not in the device list".into()))?;
        if entry.status != DeviceStatus::Active || entry.identity != public {
            return Err(P2pError::Format(
                "local device is not active in the device list".into(),
            ));
        }
        let vault_id = device_list.vault_id();
        Ok(Self {
            identity,
            root_key,
            vault_key,
            vault_id,
            epoch,
            items: BTreeMap::new(),
            folders: BTreeMap::new(),
            attachments: BTreeMap::new(),
            device_list,
            peer_contexts: BTreeMap::new(),
        })
    }

    pub fn device_id(&self) -> DeviceId {
        self.identity.device_id()
    }

    pub fn public_identity(&self) -> DevicePublicIdentity {
        self.identity.public_identity()
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.vault_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn device_list(&self) -> &DeviceList {
        &self.device_list
    }

    pub(crate) fn root_key(&self) -> &SymmetricKey {
        &self.root_key
    }

    pub(crate) fn vault_key(&self) -> &SymmetricKey {
        &self.vault_key
    }

    /// Clone the current epoch keys for adoption into the local vault after a
    /// revocation key grant. Callers must only use this while unlocked.
    pub fn epoch_keys(&self) -> (SymmetricKey, SymmetricKey) {
        (self.root_key.clone(), self.vault_key.clone())
    }

    /// Create a signed pairing offer for this device with the given expiry and
    /// relay hints. The device name from the device list is used.
    pub fn create_pairing_offer(
        &self,
        expires_at: u64,
        relay_hints: Vec<String>,
    ) -> Result<PairingOffer, P2pError> {
        let public = self.public_identity();
        let name = self
            .device_list
            .get(&public.device_id())
            .map(|entry| entry.name.clone())
            .unwrap_or_else(|| "Safeky device".to_owned());
        PairingOffer::create_with_options(&self.identity, &name, expires_at, relay_hints)
    }

    /// As the inviter, add the joiner to the device list and build the signed
    /// pairing bundle carrying RootKey, VaultKey, epoch and the new list.
    /// Updates the local device list on success.
    pub fn accept_joiner(
        &mut self,
        inviter_offer: &PairingOffer,
        joiner_offer: &PairingOffer,
    ) -> Result<PairingBundle, P2pError> {
        inviter_offer.verify()?;
        joiner_offer.verify()?;
        let now = now_secs();
        if inviter_offer.is_expired(now) || joiner_offer.is_expired(now) {
            return Err(P2pError::Format("pairing offer is expired".into()));
        }
        if inviter_offer.identity != self.public_identity() {
            return Err(P2pError::Format(
                "pairing offer does not belong to this device".into(),
            ));
        }
        if joiner_offer.identity.device_id() == self.device_id() {
            return Err(P2pError::Format("cannot pair a device with itself".into()));
        }
        if self
            .device_list
            .get(&joiner_offer.identity.device_id())
            .is_some()
        {
            return Err(P2pError::Format(
                "device is already paired in the device list".into(),
            ));
        }
        let next_list = self.device_list.add_device(
            &self.identity,
            joiner_offer.identity.clone(),
            &joiner_offer.device_name,
        )?;
        let bundle = PairingBundle::create(
            inviter_offer,
            joiner_offer,
            &self.identity,
            self.vault_id,
            self.epoch,
            &self.root_key,
            &self.vault_key,
            next_list.clone(),
        )?;
        self.device_list = next_list;
        Ok(bundle)
    }

    /// Create a key grant for an active recipient device in the current epoch.
    pub fn key_grant_for(&self, recipient: DeviceId) -> Result<EpochKeyGrant, P2pError> {
        let entry = self
            .device_list
            .get(&recipient)
            .filter(|entry| entry.status == DeviceStatus::Active)
            .ok_or_else(|| P2pError::Format("recipient is not an active device".into()))?;
        EpochKeyGrant::create(
            &self.identity,
            &entry.identity,
            &self.device_list,
            self.epoch,
            &self.root_key,
            &self.vault_key,
        )
    }

    /// Apply a newer signed device list from an active issuer. Same-revision
    /// forks are rejected; stale lists are rejected instead of rolling back.
    pub fn apply_device_list(&mut self, list: &DeviceList) -> Result<(), P2pError> {
        if list.vault_id() != self.vault_id {
            return Err(P2pError::Format(
                "device list belongs to a different vault".into(),
            ));
        }
        if list.revision() < self.device_list.revision() {
            return Err(P2pError::Format("device list update is stale".into()));
        }
        if list.revision() == self.device_list.revision() {
            if list.digest()? != self.device_list.digest()? {
                return Err(P2pError::Format(
                    "device list fork at the same revision".into(),
                ));
            }
            return Ok(());
        }
        list.verify_update(&self.device_list)?;
        self.device_list = list.clone();
        Ok(())
    }

    /// Adopt a new epoch from a signed device list and a key grant addressed to
    /// this device, then replace local item state with the sender's snapshot
    /// (old-epoch content is not merged). Rolls back completely on any error.
    pub fn apply_epoch_update(
        &mut self,
        device_list: &DeviceList,
        grant: &EpochKeyGrant,
        snapshot_bundle: &[u8],
    ) -> Result<(), P2pError> {
        if device_list.vault_id() != self.vault_id {
            return Err(P2pError::Format(
                "epoch update belongs to a different vault".into(),
            ));
        }
        let old_device_list = self.device_list.clone();
        if device_list.revision() == self.device_list.revision() {
            if device_list.digest()? != self.device_list.digest()? {
                return Err(P2pError::Format(
                    "device list fork at the same revision".into(),
                ));
            }
        } else if device_list.revision() > self.device_list.revision() {
            self.apply_device_list(device_list)?;
        } else {
            return Err(P2pError::Format(
                "epoch update carries a stale device list".into(),
            ));
        }
        if !self.device_list.is_active(&self.device_id()) {
            return Err(P2pError::Format("local device is revoked".into()));
        }
        let sender_id = grant.sender();
        let sender_identity = self
            .device_list
            .get(&sender_id)
            .filter(|entry| entry.status == DeviceStatus::Active)
            .map(|entry| entry.identity.clone())
            .ok_or_else(|| P2pError::Format("epoch grant sender is not active".into()))?;
        let granted = grant.open(&self.identity, &sender_identity)?;
        if granted.vault_id != self.vault_id {
            return Err(P2pError::Format(
                "epoch grant belongs to a different vault".into(),
            ));
        }
        if granted.epoch <= self.epoch {
            return Err(P2pError::Format(
                "epoch grant does not advance the epoch".into(),
            ));
        }
        if grant.device_list_digest() != device_list.digest()? {
            return Err(P2pError::Format(
                "epoch grant is not bound to this device list".into(),
            ));
        }

        let old_root = self.root_key.clone();
        let old_vault = self.vault_key.clone();
        let old_epoch = self.epoch;
        let old_items = std::mem::take(&mut self.items);
        let old_folders = std::mem::take(&mut self.folders);
        let old_attachments = std::mem::take(&mut self.attachments);
        let old_contexts = std::mem::take(&mut self.peer_contexts);
        self.root_key = granted.root_key;
        self.vault_key = granted.vault_key;
        self.epoch = granted.epoch;
        let result = (|| {
            let header = inspect_bundle(snapshot_bundle)?;
            if header.vault_id != self.vault_id
                || header.epoch != self.epoch
                || header.sender != sender_id
            {
                return Err(P2pError::Format(
                    "epoch snapshot routing metadata mismatch".into(),
                ));
            }
            self.import_bundle(snapshot_bundle, &sender_identity)?;
            Ok(())
        })();
        if result.is_err() {
            self.root_key = old_root;
            self.vault_key = old_vault;
            self.epoch = old_epoch;
            self.device_list = old_device_list;
            self.items = old_items;
            self.folders = old_folders;
            self.attachments = old_attachments;
            self.peer_contexts = old_contexts;
        }
        result
    }

    /// Revoke a device and rotate to new epoch keys. The caller (vault layer)
    /// is responsible for generating the new keys and re-encrypting items; the
    /// sync node switches its encryption/signing context and drops the revoked
    /// device from the trust set.
    pub fn revoke_device(
        &mut self,
        target: DeviceId,
        new_root_key: SymmetricKey,
        new_vault_key: SymmetricKey,
    ) -> Result<DeviceList, P2pError> {
        if target == self.device_id() {
            return Err(P2pError::Format("cannot revoke the local device".into()));
        }
        let next_list = self.device_list.revoke_device(&self.identity, target)?;
        let new_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| P2pError::Format("epoch overflow".into()))?;
        self.device_list = next_list.clone();
        self.epoch = new_epoch;
        self.root_key = new_root_key;
        self.vault_key = new_vault_key;
        self.peer_contexts.remove(&target);
        Ok(next_list)
    }

    pub fn item(&self, item_id: &[u8; 16]) -> Option<&ItemDoc<Value>> {
        self.items.get(item_id)
    }

    pub fn item_count(&self) -> usize {
        self.items.len()
    }

    pub fn item_ids(&self) -> impl Iterator<Item = &[u8; 16]> {
        self.items.keys()
    }

    pub fn create_item(
        &mut self,
        item_id: [u8; 16],
        field: &str,
        value: Value,
    ) -> Result<(), P2pError> {
        let device = self.identity.device_id();
        let mut doc = ItemDoc::new(device);
        doc.update_field(device, field, value);
        self.items.insert(item_id, doc);
        Ok(())
    }

    /// Insert or update a real model item field-by-field. Unchanged fields keep
    /// their causal dots; the edit asserts that the item is active.
    pub fn set_item(&mut self, item: &Item) -> Result<(), P2pError> {
        item.validate()?;
        let fields = item_to_fields(item)?;
        let device = self.identity.device_id();
        let item_id = item.id.to_bytes();
        let doc = self
            .items
            .entry(item_id)
            .or_insert_with(|| ItemDoc::new(device));
        let mut changed = false;
        for (name, value) in &fields {
            let current = doc.field_values(name);
            if current.len() == 1 && *current[0] == *value {
                continue;
            }
            doc.update_field(device, name.clone(), value.clone());
            changed = true;
        }
        if !changed && !doc.is_active() {
            doc.restore(device);
        }
        Ok(())
    }

    pub fn set_field(
        &mut self,
        item_id: &[u8; 16],
        field: &str,
        value: Value,
    ) -> Result<(), P2pError> {
        let device = self.identity.device_id();
        let doc = self
            .items
            .get_mut(item_id)
            .ok_or_else(|| P2pError::Format("item not found".into()))?;
        doc.update_field(device, field, value);
        Ok(())
    }

    /// Resolve a field conflict by choosing or entering one value.
    pub fn resolve_field(
        &mut self,
        item_id: &[u8; 16],
        field: &str,
        value: Value,
    ) -> Result<(), P2pError> {
        self.set_field(item_id, field, value)
    }

    pub fn delete_item(&mut self, item_id: &[u8; 16]) -> Result<(), P2pError> {
        let device = self.identity.device_id();
        let doc = self
            .items
            .get_mut(item_id)
            .ok_or_else(|| P2pError::Format("item not found".into()))?;
        doc.delete(device);
        Ok(())
    }

    pub fn restore_item(&mut self, item_id: &[u8; 16]) -> Result<(), P2pError> {
        let device = self.identity.device_id();
        let doc = self
            .items
            .get_mut(item_id)
            .ok_or_else(|| P2pError::Format("item not found".into()))?;
        doc.restore(device);
        Ok(())
    }

    /// Names of fields with unresolved concurrent values, plus `lifecycle` for
    /// a delete/edit conflict.
    pub fn item_conflicts(&self, item_id: &[u8; 16]) -> Result<Vec<String>, P2pError> {
        let doc = self
            .items
            .get(item_id)
            .ok_or_else(|| P2pError::Format("item not found".into()))?;
        let mut conflicts = Vec::new();
        if doc.has_lifecycle_conflict() {
            conflicts.push("lifecycle".to_owned());
        }
        for name in doc.field_names() {
            if name == "updated_at" {
                continue;
            }
            if doc.has_field_conflict(name) {
                conflicts.push(name.clone());
            }
        }
        conflicts.sort();
        Ok(conflicts)
    }

    /// Materialize the current item state. Returns `Ok(None)` when the item was
    /// deleted (or never existed) and an error when conflicts are unresolved.
    pub fn item_model(&self, item_id: &[u8; 16]) -> Result<Option<Item>, P2pError> {
        let Some(doc) = self.items.get(item_id) else {
            return Ok(None);
        };
        if doc.is_deleted() {
            return Ok(None);
        }
        if doc.has_lifecycle_conflict() {
            return Err(P2pError::Conflict(
                "item has an unresolved delete/edit conflict".into(),
            ));
        }
        let mut values = BTreeMap::new();
        for name in doc.field_names() {
            let field_values = doc.field_values(name);
            match field_values.len() {
                0 => {}
                1 => {
                    values.insert(name.clone(), field_values[0].clone());
                }
                len => {
                    // `updated_at` is non-critical metadata and merged
                    // deterministically by picking the newest timestamp.
                    if name == "updated_at" {
                        let newest = field_values
                            .iter()
                            .filter_map(|value| match value {
                                Value::Int(ts) => Some(*ts),
                                _ => None,
                            })
                            .max();
                        if let Some(ts) = newest {
                            values.insert(name.clone(), Value::Int(ts));
                            continue;
                        }
                    }
                    return Err(P2pError::Conflict(format!(
                        "field {name:?} has {len} concurrent values"
                    )));
                }
            }
        }
        let item = fields_to_item(ItemId::from_bytes(*item_id), &values)?;
        Ok(Some(item))
    }

    /// Materialize all active, conflict-free items (used to update a local
    /// vault from the sync state).
    pub fn resolved_items(&self) -> Result<Vec<Item>, P2pError> {
        let mut items = Vec::new();
        for item_id in self.items.keys() {
            if let Some(item) = self.item_model(item_id)? {
                items.push(item);
            }
        }
        Ok(items)
    }

    pub fn folder(&self, folder_id: &[u8; 16]) -> Option<&ItemDoc<Value>> {
        self.folders.get(folder_id)
    }

    pub fn folder_count(&self) -> usize {
        self.folders.len()
    }

    pub fn folder_ids(&self) -> impl Iterator<Item = &[u8; 16]> {
        self.folders.keys()
    }

    /// Insert or update a folder's mutable fields (`name`, `parent_id`).
    /// Unchanged fields keep their causal dots; edits restore deleted folders.
    pub fn set_folder(&mut self, folder: &Folder) -> Result<(), P2pError> {
        folder.validate()?;
        let fields = folder_to_fields(folder)?;
        let device = self.identity.device_id();
        let folder_id = folder.id.to_bytes();
        let doc = self
            .folders
            .entry(folder_id)
            .or_insert_with(|| ItemDoc::new(device));
        let mut changed = false;
        for (name, value) in &fields {
            let current = doc.field_values(name);
            if current.len() == 1 && *current[0] == *value {
                continue;
            }
            doc.update_field(device, name.clone(), value.clone());
            changed = true;
        }
        if !changed && !doc.is_active() {
            doc.restore(device);
        }
        Ok(())
    }

    /// Resolve a folder field conflict by choosing or entering one value.
    pub fn resolve_folder_field(
        &mut self,
        folder_id: &[u8; 16],
        field: &str,
        value: Value,
    ) -> Result<(), P2pError> {
        let device = self.identity.device_id();
        let doc = self
            .folders
            .get_mut(folder_id)
            .ok_or_else(|| P2pError::Format("folder not found".into()))?;
        doc.update_field(device, field, value);
        Ok(())
    }

    pub fn delete_folder(&mut self, folder_id: &[u8; 16]) -> Result<(), P2pError> {
        let device = self.identity.device_id();
        let doc = self
            .folders
            .get_mut(folder_id)
            .ok_or_else(|| P2pError::Format("folder not found".into()))?;
        doc.delete(device);
        Ok(())
    }

    pub fn restore_folder(&mut self, folder_id: &[u8; 16]) -> Result<(), P2pError> {
        let device = self.identity.device_id();
        let doc = self
            .folders
            .get_mut(folder_id)
            .ok_or_else(|| P2pError::Format("folder not found".into()))?;
        doc.restore(device);
        Ok(())
    }

    pub fn folder_conflicts(&self, folder_id: &[u8; 16]) -> Result<Vec<String>, P2pError> {
        let doc = self
            .folders
            .get(folder_id)
            .ok_or_else(|| P2pError::Format("folder not found".into()))?;
        let mut conflicts = Vec::new();
        if doc.has_lifecycle_conflict() {
            conflicts.push("lifecycle".to_owned());
        }
        for name in doc.field_names() {
            if doc.has_field_conflict(name) {
                conflicts.push(name.clone());
            }
        }
        conflicts.sort();
        Ok(conflicts)
    }

    pub fn folder_model(&self, folder_id: &[u8; 16]) -> Result<Option<Folder>, P2pError> {
        let Some(doc) = self.folders.get(folder_id) else {
            return Ok(None);
        };
        if doc.is_deleted() {
            return Ok(None);
        }
        if doc.has_lifecycle_conflict() {
            return Err(P2pError::Conflict(
                "folder has an unresolved delete/edit conflict".into(),
            ));
        }
        let name = match doc.field_values("name").as_slice() {
            [Value::Text(name)] => name.clone(),
            [] => return Err(P2pError::Format("folder has no name".into())),
            [_, _, ..] => {
                return Err(P2pError::Conflict(
                    "folder.name has concurrent values".into(),
                ));
            }
            _ => return Err(P2pError::Format("folder name has invalid type".into())),
        };
        let parent_id = match doc.field_values("parent_id").as_slice() {
            [] | [Value::Null] => None,
            [Value::Bytes(bytes)] => {
                let mut raw = [0u8; 16];
                if bytes.len() != 16 {
                    return Err(P2pError::Format("folder parent id must be 16 bytes".into()));
                }
                raw.copy_from_slice(bytes);
                Some(FolderId::from_bytes(raw))
            }
            [_, _, ..] => {
                return Err(P2pError::Conflict(
                    "folder.parent_id has concurrent values".into(),
                ));
            }
            _ => return Err(P2pError::Format("folder parent id has invalid type".into())),
        };
        let folder = Folder {
            id: FolderId::from_bytes(*folder_id),
            name,
            parent_id,
        };
        folder.validate()?;
        Ok(Some(folder))
    }

    /// Materialize all active, conflict-free folders.
    pub fn resolved_folders(&self) -> Result<Vec<Folder>, P2pError> {
        let mut folders = Vec::new();
        for folder_id in self.folders.keys() {
            if let Some(folder) = self.folder_model(folder_id)? {
                folders.push(folder);
            }
        }
        Ok(folders)
    }

    pub fn set_attachment(
        &mut self,
        attachment_id: [u8; 16],
        bytes: Vec<u8>,
    ) -> Result<(), P2pError> {
        if bytes.len() > MAX_SYNC_ATTACHMENT_BYTES {
            return Err(P2pError::Format(format!(
                "attachment exceeds {} byte sync limit",
                MAX_SYNC_ATTACHMENT_BYTES
            )));
        }
        let total: usize = self
            .attachments
            .iter()
            .filter(|(id, _)| **id != attachment_id)
            .map(|(_, existing)| existing.len())
            .sum();
        let new_total = total.saturating_add(bytes.len());
        if new_total > MAX_SYNC_TOTAL_ATTACHMENT_BYTES {
            return Err(P2pError::Format(format!(
                "total attachment size exceeds {} byte sync limit",
                MAX_SYNC_TOTAL_ATTACHMENT_BYTES
            )));
        }
        self.attachments.insert(attachment_id, bytes);
        Ok(())
    }

    pub fn attachment(&self, attachment_id: &[u8; 16]) -> Option<&[u8]> {
        self.attachments.get(attachment_id).map(Vec::as_slice)
    }

    pub fn attachment_count(&self) -> usize {
        self.attachments.len()
    }

    pub fn attachment_ids(&self) -> impl Iterator<Item = &[u8; 16]> {
        self.attachments.keys()
    }

    pub fn remove_attachment(&mut self, attachment_id: &[u8; 16]) -> Option<Vec<u8>> {
        self.attachments.remove(attachment_id)
    }

    fn record_aad(&self, item_id: &[u8; 16], sealed: &SealedBytes) -> Result<Vec<u8>, P2pError> {
        let value = Value::Map(vec![
            kv("format", text(FORMAT_SYNC_RECORD)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "epoch")?),
            kv("item_id", Value::Bytes(item_id.to_vec())),
            kv("sender", Value::Bytes(self.identity.device_id().to_vec())),
            kv("sealed", Value::Bytes(sealed.to_bytes())),
        ]);
        Ok(cbor::encode(&value)?)
    }

    fn make_record(&self, item_id: &[u8; 16], doc: &ItemDoc<Value>) -> Result<Vec<u8>, P2pError> {
        let doc_bytes = encode_item_doc(doc)?;
        let context = self.epoch_context()?;
        let aad_header = {
            let mut aad = Vec::new();
            aad.extend_from_slice(FORMAT_SYNC_RECORD.as_bytes());
            aad.push(0);
            aad.extend_from_slice(&self.vault_id);
            aad.extend_from_slice(&self.epoch.to_be_bytes());
            aad.extend_from_slice(item_id);
            aad
        };
        let key = derive_subkey(&self.vault_key, &context, "sync-record")?;
        let sealed = aead::seal(&key, &doc_bytes, &aad_header)?;
        let aad = self.record_aad(item_id, &sealed)?;
        let signature = self.identity.sign(CTX_SYNC_RECORD, &aad);
        let record = Value::Map(vec![
            kv("format", text(FORMAT_SYNC_RECORD)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "epoch")?),
            kv("item_id", Value::Bytes(item_id.to_vec())),
            kv("sender", Value::Bytes(self.identity.device_id().to_vec())),
            kv("sealed", Value::Bytes(sealed.to_bytes())),
            kv("signature", Value::Bytes(signature.to_bytes())),
        ]);
        Ok(cbor::encode(&record)?)
    }

    fn epoch_context(&self) -> Result<Vec<u8>, P2pError> {
        let mut context = Vec::with_capacity(24);
        context.extend_from_slice(&self.vault_id);
        context.extend_from_slice(&self.epoch.to_be_bytes());
        Ok(context)
    }

    fn make_folder_record(
        &self,
        folder_id: &[u8; 16],
        doc: &ItemDoc<Value>,
    ) -> Result<Vec<u8>, P2pError> {
        let doc_bytes = encode_item_doc(doc)?;
        let context = self.epoch_context()?;
        let mut aad_header = Vec::new();
        aad_header.extend_from_slice(FORMAT_SYNC_FOLDER_RECORD.as_bytes());
        aad_header.push(0);
        aad_header.extend_from_slice(&self.vault_id);
        aad_header.extend_from_slice(&self.epoch.to_be_bytes());
        aad_header.extend_from_slice(folder_id);
        let key = derive_subkey(&self.vault_key, &context, "sync-folder-record")?;
        let sealed = aead::seal(&key, &doc_bytes, &aad_header)?;
        let aad = cbor::encode(&Value::Map(vec![
            kv("format", text(FORMAT_SYNC_FOLDER_RECORD)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "epoch")?),
            kv("folder_id", Value::Bytes(folder_id.to_vec())),
            kv("sender", Value::Bytes(self.identity.device_id().to_vec())),
            kv("sealed", Value::Bytes(sealed.to_bytes())),
        ]))?;
        let signature = self.identity.sign(CTX_SYNC_FOLDER_RECORD, &aad);
        let record = Value::Map(vec![
            kv("format", text(FORMAT_SYNC_FOLDER_RECORD)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "epoch")?),
            kv("folder_id", Value::Bytes(folder_id.to_vec())),
            kv("sender", Value::Bytes(self.identity.device_id().to_vec())),
            kv("sealed", Value::Bytes(sealed.to_bytes())),
            kv("signature", Value::Bytes(signature.to_bytes())),
        ]);
        Ok(cbor::encode(&record)?)
    }

    fn make_attachment_record(
        &self,
        attachment_id: &[u8; 16],
        bytes: &[u8],
    ) -> Result<Vec<u8>, P2pError> {
        let context = self.epoch_context()?;
        let mut aad_header = Vec::new();
        aad_header.extend_from_slice(FORMAT_SYNC_ATTACHMENT_RECORD.as_bytes());
        aad_header.push(0);
        aad_header.extend_from_slice(&self.vault_id);
        aad_header.extend_from_slice(&self.epoch.to_be_bytes());
        aad_header.extend_from_slice(attachment_id);
        let key = derive_subkey(&self.vault_key, &context, "sync-attachment-record")?;
        let sealed = aead::seal(&key, bytes, &aad_header)?;
        let aad = cbor::encode(&Value::Map(vec![
            kv("format", text(FORMAT_SYNC_ATTACHMENT_RECORD)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "epoch")?),
            kv("attachment_id", Value::Bytes(attachment_id.to_vec())),
            kv("sender", Value::Bytes(self.identity.device_id().to_vec())),
            kv("sealed", Value::Bytes(sealed.to_bytes())),
        ]))?;
        let signature = self.identity.sign(CTX_SYNC_ATTACHMENT_RECORD, &aad);
        let record = Value::Map(vec![
            kv("format", text(FORMAT_SYNC_ATTACHMENT_RECORD)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "epoch")?),
            kv("attachment_id", Value::Bytes(attachment_id.to_vec())),
            kv("sender", Value::Bytes(self.identity.device_id().to_vec())),
            kv("sealed", Value::Bytes(sealed.to_bytes())),
            kv("signature", Value::Bytes(signature.to_bytes())),
        ]);
        Ok(cbor::encode(&record)?)
    }

    /// Export all local items, folders and attachments as signed, encrypted
    /// records in one canonical CBOR bundle. The bundle envelope is signed by
    /// the sending device so even an empty or cross-epoch bundle authenticates
    /// its sender before any response or peer-address learning.
    pub fn export_bundle(&self) -> Result<Vec<u8>, P2pError> {
        let mut records = Vec::with_capacity(self.items.len());
        for (item_id, doc) in &self.items {
            records.push(Value::Bytes(self.make_record(item_id, doc)?));
        }
        let mut folder_records = Vec::with_capacity(self.folders.len());
        for (folder_id, doc) in &self.folders {
            folder_records.push(Value::Bytes(self.make_folder_record(folder_id, doc)?));
        }
        let mut attachment_records = Vec::with_capacity(self.attachments.len());
        for (attachment_id, bytes) in &self.attachments {
            attachment_records.push(Value::Bytes(
                self.make_attachment_record(attachment_id, bytes)?,
            ));
        }
        let header = BundleHeader {
            vault_id: self.vault_id,
            epoch: self.epoch,
            sender: self.identity.device_id(),
        };
        let body_bytes =
            bundle_signature_body(&header, &records, &folder_records, &attachment_records)?;
        let signature = self.identity.sign(CTX_SYNC_BUNDLE, &body_bytes);
        let value = Value::Map(vec![
            kv("format", text(FORMAT_SYNC_BUNDLE)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "epoch")?),
            kv("sender", Value::Bytes(self.identity.device_id().to_vec())),
            kv("records", Value::Array(records)),
            kv("folders", Value::Array(folder_records)),
            kv("attachments", Value::Array(attachment_records)),
            kv("signature", Value::Bytes(signature.to_bytes())),
        ]);
        let encoded = cbor::encode(&value)?;
        if encoded.len() > MAX_SYNC_BUNDLE_BYTES {
            return Err(P2pError::Format(format!(
                "sync bundle exceeds {} byte limit; reduce attachment size",
                MAX_SYNC_BUNDLE_BYTES
            )));
        }
        Ok(encoded)
    }

    /// Authenticate a bundle envelope against the current active device list
    /// without decrypting or merging records. Used to reject unauthenticated
    /// stale-epoch requests before sending key grants/snapshots or learning
    /// peer addresses.
    pub fn verify_bundle_from_peer(&self, bundle_bytes: &[u8]) -> Result<BundleHeader, P2pError> {
        let (header, records, folders, attachments, signature) = parse_bundle_parts(bundle_bytes)?;
        if header.vault_id != self.vault_id {
            return Err(P2pError::Format(
                "sync bundle belongs to a different vault".into(),
            ));
        }
        let identity = self
            .device_list
            .get(&header.sender)
            .filter(|entry| entry.status == DeviceStatus::Active)
            .map(|entry| entry.identity.clone())
            .ok_or_else(|| P2pError::Format("sender is not an active device".into()))?;
        verify_bundle_signature(
            &identity,
            &header,
            &records,
            &folders,
            &attachments,
            &signature,
        )?;
        Ok(header)
    }

    /// Resolve the bundle sender against the current active device list and
    /// import it. Fails for revoked/unknown senders, wrong epochs or tampered
    /// records.
    pub fn import_bundle_from_peer(&mut self, bundle_bytes: &[u8]) -> Result<usize, P2pError> {
        let header = inspect_bundle(bundle_bytes)?;
        let identity = self
            .device_list
            .get(&header.sender)
            .filter(|entry| entry.status == DeviceStatus::Active)
            .map(|entry| entry.identity.clone())
            .ok_or_else(|| P2pError::Format("sender is not an active device".into()))?;
        self.import_bundle(bundle_bytes, &identity)
    }

    /// Import a bundle from a known peer. Every record must be signed by that
    /// peer, belong to the same vault/epoch, decrypt and pass validation. On
    /// any invalid record the import fails before merging any item.
    pub fn import_bundle(
        &mut self,
        bundle_bytes: &[u8],
        from_peer: &DevicePublicIdentity,
    ) -> Result<usize, P2pError> {
        let expected_peer = self
            .device_list
            .get(&from_peer.device_id())
            .filter(|entry| entry.status == DeviceStatus::Active)
            .map(|entry| &entry.identity)
            .ok_or_else(|| P2pError::Format("sender is not an active device".into()))?;
        if expected_peer != from_peer {
            return Err(P2pError::Signature);
        }
        let (header, record_values, folder_values, attachment_values, signature) =
            parse_bundle_parts(bundle_bytes)?;
        let vault_id = header.vault_id;
        let epoch = header.epoch;
        let sender = header.sender;
        if vault_id != self.vault_id || epoch != self.epoch {
            return Err(P2pError::Format(
                "sync bundle belongs to a different vault or epoch".into(),
            ));
        }
        if sender != from_peer.device_id() {
            return Err(P2pError::Format("sync bundle sender mismatch".into()));
        }
        verify_bundle_signature(
            from_peer,
            &header,
            &record_values,
            &folder_values,
            &attachment_values,
            &signature,
        )?;

        let context = self.epoch_context()?;
        let key = derive_subkey(&self.vault_key, &context, "sync-record")?;

        let mut parsed = Vec::with_capacity(record_values.len());
        for record_bytes in record_values {
            parsed.push(self.decrypt_item_record(record_bytes, from_peer, sender, &key)?);
        }

        let folder_key = derive_subkey(&self.vault_key, &context, "sync-folder-record")?;
        let mut parsed_folders = Vec::with_capacity(folder_values.len());
        for record_bytes in folder_values {
            parsed_folders.push(self.decrypt_folder_record(
                record_bytes,
                from_peer,
                sender,
                &folder_key,
            )?);
        }

        let attachment_key = derive_subkey(&self.vault_key, &context, "sync-attachment-record")?;
        let mut parsed_attachments = Vec::with_capacity(attachment_values.len());
        for record_bytes in attachment_values {
            parsed_attachments.push(self.decrypt_attachment_record(
                record_bytes,
                from_peer,
                sender,
                &attachment_key,
            )?);
        }

        let incoming_ids: std::collections::BTreeSet<[u8; 16]> =
            parsed_attachments.iter().map(|(id, _)| *id).collect();
        let mut projected_total: usize = self
            .attachments
            .iter()
            .filter(|(id, _)| !incoming_ids.contains(*id))
            .map(|(_, bytes)| bytes.len())
            .sum();
        for (_, bytes) in &parsed_attachments {
            projected_total = projected_total.saturating_add(bytes.len());
        }
        if projected_total > MAX_SYNC_TOTAL_ATTACHMENT_BYTES {
            return Err(P2pError::Format(format!(
                "total attachment size exceeds {} byte sync limit",
                MAX_SYNC_TOTAL_ATTACHMENT_BYTES
            )));
        }

        // Track what the peer has seen for tombstone pruning.
        for (_, doc) in parsed.iter().chain(parsed_folders.iter()) {
            let entry = self.peer_contexts.entry(sender).or_default();
            *entry = entry.merge(doc.context());
        }

        let mut merged = 0usize;
        for (item_id, incoming) in parsed {
            let new_doc = match self.items.get(&item_id) {
                Some(local) => local.merge(&incoming)?,
                None => incoming,
            };
            self.items.insert(item_id, new_doc);
            merged += 1;
        }
        for (folder_id, incoming) in parsed_folders {
            let new_doc = match self.folders.get(&folder_id) {
                Some(local) => local.merge(&incoming)?,
                None => incoming,
            };
            self.folders.insert(folder_id, new_doc);
        }
        for (attachment_id, bytes) in parsed_attachments {
            self.attachments.insert(attachment_id, bytes);
        }
        Ok(merged)
    }

    fn decrypt_item_record(
        &self,
        record_bytes: Value,
        from_peer: &DevicePublicIdentity,
        sender: DeviceId,
        key: &SymmetricKey,
    ) -> Result<([u8; 16], ItemDoc<Value>), P2pError> {
        let record_bytes = expect_bytes(record_bytes, "bundle.records[]")?;
        let record_value = cbor::decode(&record_bytes)?;
        let mut record = Fields::new(record_value, "sync record")?;
        let record_format = expect_text(record.required("format")?, "record.format")?;
        if record_format != FORMAT_SYNC_RECORD {
            return Err(P2pError::Format("unsupported sync record format".into()));
        }
        let r_vault = parse_bytes16(record.required("vault_id")?, "record.vault_id")?;
        let r_epoch = expect_u64(record.required("epoch")?, "record.epoch")?;
        let item_id = parse_bytes16(record.required("item_id")?, "record.item_id")?;
        let r_sender = parse_bytes16(record.required("sender")?, "record.sender")?;
        let sealed_bytes = expect_bytes(record.required("sealed")?, "record.sealed")?;
        let signature_bytes = expect_bytes(record.required("signature")?, "record.signature")?;
        record.finish()?;
        if r_vault != self.vault_id || r_epoch != self.epoch || r_sender != sender {
            return Err(P2pError::Format(
                "sync record routing metadata mismatch".into(),
            ));
        }
        let sealed = SealedBytes::from_bytes(&sealed_bytes)?;
        let signature = HybridSignature::from_bytes(&signature_bytes)?;
        let aad = cbor::encode(&Value::Map(vec![
            kv("format", text(FORMAT_SYNC_RECORD)),
            kv("vault_id", Value::Bytes(r_vault.to_vec())),
            kv("epoch", v_uint(r_epoch, "epoch")?),
            kv("item_id", Value::Bytes(item_id.to_vec())),
            kv("sender", Value::Bytes(r_sender.to_vec())),
            kv("sealed", Value::Bytes(sealed_bytes.clone())),
        ]))?;
        from_peer.verify(CTX_SYNC_RECORD, &aad, &signature)?;

        let mut aad_header = Vec::new();
        aad_header.extend_from_slice(FORMAT_SYNC_RECORD.as_bytes());
        aad_header.push(0);
        aad_header.extend_from_slice(&r_vault);
        aad_header.extend_from_slice(&r_epoch.to_be_bytes());
        aad_header.extend_from_slice(&item_id);
        let plaintext = aead::open(key, &sealed, &aad_header)?;
        let doc = decode_item_doc(&plaintext)?;
        Ok((item_id, doc))
    }

    fn decrypt_folder_record(
        &self,
        record_bytes: Value,
        from_peer: &DevicePublicIdentity,
        sender: DeviceId,
        key: &SymmetricKey,
    ) -> Result<([u8; 16], ItemDoc<Value>), P2pError> {
        let record_bytes = expect_bytes(record_bytes, "bundle.folders[]")?;
        let record_value = cbor::decode(&record_bytes)?;
        let mut record = Fields::new(record_value, "sync folder record")?;
        let record_format = expect_text(record.required("format")?, "folder_record.format")?;
        if record_format != FORMAT_SYNC_FOLDER_RECORD {
            return Err(P2pError::Format(
                "unsupported sync folder record format".into(),
            ));
        }
        let r_vault = parse_bytes16(record.required("vault_id")?, "folder_record.vault_id")?;
        let r_epoch = expect_u64(record.required("epoch")?, "folder_record.epoch")?;
        let folder_id = parse_bytes16(record.required("folder_id")?, "folder_record.folder_id")?;
        let r_sender = parse_bytes16(record.required("sender")?, "folder_record.sender")?;
        let sealed_bytes = expect_bytes(record.required("sealed")?, "folder_record.sealed")?;
        let signature_bytes =
            expect_bytes(record.required("signature")?, "folder_record.signature")?;
        record.finish()?;
        if r_vault != self.vault_id || r_epoch != self.epoch || r_sender != sender {
            return Err(P2pError::Format(
                "sync folder record routing metadata mismatch".into(),
            ));
        }
        let sealed = SealedBytes::from_bytes(&sealed_bytes)?;
        let signature = HybridSignature::from_bytes(&signature_bytes)?;
        let aad = cbor::encode(&Value::Map(vec![
            kv("format", text(FORMAT_SYNC_FOLDER_RECORD)),
            kv("vault_id", Value::Bytes(r_vault.to_vec())),
            kv("epoch", v_uint(r_epoch, "epoch")?),
            kv("folder_id", Value::Bytes(folder_id.to_vec())),
            kv("sender", Value::Bytes(r_sender.to_vec())),
            kv("sealed", Value::Bytes(sealed_bytes.clone())),
        ]))?;
        from_peer.verify(CTX_SYNC_FOLDER_RECORD, &aad, &signature)?;

        let mut aad_header = Vec::new();
        aad_header.extend_from_slice(FORMAT_SYNC_FOLDER_RECORD.as_bytes());
        aad_header.push(0);
        aad_header.extend_from_slice(&r_vault);
        aad_header.extend_from_slice(&r_epoch.to_be_bytes());
        aad_header.extend_from_slice(&folder_id);
        let plaintext = aead::open(key, &sealed, &aad_header)?;
        let doc = decode_item_doc(&plaintext)?;
        Ok((folder_id, doc))
    }

    fn decrypt_attachment_record(
        &self,
        record_bytes: Value,
        from_peer: &DevicePublicIdentity,
        sender: DeviceId,
        key: &SymmetricKey,
    ) -> Result<([u8; 16], Vec<u8>), P2pError> {
        let record_bytes = expect_bytes(record_bytes, "bundle.attachments[]")?;
        let record_value = cbor::decode(&record_bytes)?;
        let mut record = Fields::new(record_value, "sync attachment record")?;
        let record_format = expect_text(record.required("format")?, "attachment_record.format")?;
        if record_format != FORMAT_SYNC_ATTACHMENT_RECORD {
            return Err(P2pError::Format(
                "unsupported sync attachment record format".into(),
            ));
        }
        let r_vault = parse_bytes16(record.required("vault_id")?, "attachment_record.vault_id")?;
        let r_epoch = expect_u64(record.required("epoch")?, "attachment_record.epoch")?;
        let attachment_id = parse_bytes16(
            record.required("attachment_id")?,
            "attachment_record.attachment_id",
        )?;
        let r_sender = parse_bytes16(record.required("sender")?, "attachment_record.sender")?;
        let sealed_bytes = expect_bytes(record.required("sealed")?, "attachment_record.sealed")?;
        let signature_bytes =
            expect_bytes(record.required("signature")?, "attachment_record.signature")?;
        record.finish()?;
        if r_vault != self.vault_id || r_epoch != self.epoch || r_sender != sender {
            return Err(P2pError::Format(
                "sync attachment record routing metadata mismatch".into(),
            ));
        }
        let sealed = SealedBytes::from_bytes(&sealed_bytes)?;
        let signature = HybridSignature::from_bytes(&signature_bytes)?;
        let aad = cbor::encode(&Value::Map(vec![
            kv("format", text(FORMAT_SYNC_ATTACHMENT_RECORD)),
            kv("vault_id", Value::Bytes(r_vault.to_vec())),
            kv("epoch", v_uint(r_epoch, "epoch")?),
            kv("attachment_id", Value::Bytes(attachment_id.to_vec())),
            kv("sender", Value::Bytes(r_sender.to_vec())),
            kv("sealed", Value::Bytes(sealed_bytes.clone())),
        ]))?;
        from_peer.verify(CTX_SYNC_ATTACHMENT_RECORD, &aad, &signature)?;

        let mut aad_header = Vec::new();
        aad_header.extend_from_slice(FORMAT_SYNC_ATTACHMENT_RECORD.as_bytes());
        aad_header.push(0);
        aad_header.extend_from_slice(&r_vault);
        aad_header.extend_from_slice(&r_epoch.to_be_bytes());
        aad_header.extend_from_slice(&attachment_id);
        let plaintext = aead::open(key, &sealed, &aad_header)?;
        if plaintext.len() > MAX_SYNC_ATTACHMENT_BYTES {
            return Err(P2pError::Format(
                "sync attachment exceeds size limit".into(),
            ));
        }
        Ok((attachment_id, plaintext.to_vec()))
    }

    /// Complete an in-memory two-node sync: reconcile device lists and epochs
    /// (including key grants/snapshots for stale active devices), then exchange
    /// bundles, verify, decrypt and merge.
    pub fn sync_with(&mut self, peer: &mut SyncNode) -> Result<(), P2pError> {
        // Reconcile device lists; a revoked device or same-revision fork fails.
        if self.device_list.revision() > peer.device_list.revision() {
            let list = self.device_list.clone();
            peer.apply_device_list(&list)?;
        } else if peer.device_list.revision() > self.device_list.revision() {
            let list = peer.device_list.clone();
            self.apply_device_list(&list)?;
        } else if self.device_list.digest()? != peer.device_list.digest()? {
            return Err(P2pError::Format(
                "device list fork at the same revision".into(),
            ));
        }
        if !self.device_list.is_active(&self.device_id())
            || !self.device_list.is_active(&peer.device_id())
        {
            return Err(P2pError::Format(
                "device is not active in the device list".into(),
            ));
        }

        // Reconcile epochs. A stale active device receives the new list, a key
        // grant and the current snapshot and replaces its old-epoch state.
        if self.epoch > peer.epoch {
            let grant = self.key_grant_for(peer.device_id())?;
            let snapshot = self.export_bundle()?;
            let list = self.device_list.clone();
            peer.apply_epoch_update(&list, &grant, &snapshot)?;
        } else if peer.epoch > self.epoch {
            let grant = peer.key_grant_for(self.device_id())?;
            let snapshot = peer.export_bundle()?;
            let list = peer.device_list.clone();
            self.apply_epoch_update(&list, &grant, &snapshot)?;
        }

        let self_bundle = self.export_bundle()?;
        let peer_bundle = peer.export_bundle()?;
        let self_public = self.identity.public_identity();
        let peer_public = peer.identity.public_identity();
        self.import_bundle(&peer_bundle, &peer_public)?;
        peer.import_bundle(&self_bundle, &self_public)?;
        Ok(())
    }

    /// Tombstone pruning relies on the documented trust boundary: paired
    /// active devices are trusted to report their causal context truthfully.
    /// Production paths currently do not call this method automatically; a
    /// compromised paired device could otherwise claim coverage for dots it
    /// has not seen. Callers must only use it with trusted peers.
    pub fn prune_tombstones(&mut self) -> usize {
        let other_active: Vec<DeviceId> = self
            .device_list
            .active_identities()
            .map(|identity| identity.device_id())
            .filter(|id| *id != self.device_id())
            .collect();
        let mut removed = 0usize;
        self.items.retain(|_, doc| {
            if !doc.is_deleted() {
                return true;
            }
            let context = doc.context();
            let seen_by_all = other_active.iter().all(|peer| {
                let Some(peer_ctx) = self.peer_contexts.get(peer) else {
                    return false;
                };
                context
                    .iter()
                    .all(|(device, counter)| peer_ctx.get(device) >= *counter)
            });
            if seen_by_all {
                removed += 1;
                false
            } else {
                true
            }
        });
        removed
    }
}

impl Drop for SyncNode {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for doc in self.items.values_mut() {
            doc.zeroize_values();
        }
        for doc in self.folders.values_mut() {
            doc.zeroize_values();
        }
        for bytes in self.attachments.values_mut() {
            bytes.zeroize();
            bytes.clear();
        }
    }
}

#[cfg(test)]
mod tests;
