// SPDX-License-Identifier: GPL-3.0-or-later
//! Sync core for Safeky: device identity, pairing handshake, signed and
//! encrypted sync bundles, and the in-memory two-node sync flow.
//!
//! Status: M3 work in progress. This crate implements the protocol logic and
//! proves it with two independent nodes in memory. The iroh transport adapter
//! and the SQLite working store are the next layers and are not in this crate
//! yet.
//!
//! Security properties of this draft:
//! - Device identity = hybrid Ed25519+ML-DSA-65 signing key and hybrid
//!   X25519+ML-KEM-768 KEM key; `device_id` is their SHA-512 hash.
//! - Pairing offers are signed; SAS is derived from both offers; the VaultKey
//!   is transferred with hybrid KEM + AEAD bound to the pairing transcript.
//! - Sync records are encrypted with the shared VaultKey and signed with the
//!   sending device's hybrid signature; import verifies both before merging.

#![forbid(unsafe_code)]

mod store;

use std::collections::BTreeMap;
use std::fmt;

use safeky_crypto::aead::{self, SealedBytes, SymmetricKey};
use safeky_crypto::hybrid_kem::{HybridKemCiphertext, HybridKemPublicKey, HybridKemSecretKey};
use safeky_crypto::hybrid_sig::{HybridSignature, HybridSigningKey, HybridVerifyingKey};
use safeky_crypto::kdf::derive_subkey;
use safeky_crypto::random_array;
use safeky_model::ModelError;
use safeky_model::cbor::{self, CborError, Value};
use safeky_sync::{CausalContext, Dot, ItemDoc, Lifecycle, MergeError, Register};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

/// 128-bit device identifier.
pub type DeviceId = [u8; 16];

const FORMAT_OFFER: &str = "safeky-pairing-offer-v1";
const FORMAT_BUNDLE: &str = "safeky-pairing-bundle-v1";
const FORMAT_SYNC_RECORD: &str = "safeky-sync-record-v1";
const FORMAT_SYNC_BUNDLE: &str = "safeky-sync-bundle-v1";
const CTX_OFFER: &str = "pairing-offer";
const CTX_SYNC_RECORD: &str = "sync-record";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pError {
    Crypto(safeky_crypto::Error),
    Cbor(CborError),
    Model(ModelError),
    Merge(MergeError),
    Format(String),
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

fn kv(key: &str, value: Value) -> (Value, Value) {
    (Value::Text(key.to_owned()), value)
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn random16() -> Result<[u8; 16], P2pError> {
    random_array::<16>().map_err(|_| P2pError::Rng)
}

struct Fields {
    context: String,
    entries: BTreeMap<String, Value>,
}

impl Fields {
    fn new(value: Value, context: &str) -> Result<Self, P2pError> {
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

    fn required(&mut self, key: &str) -> Result<Value, P2pError> {
        self.entries
            .remove(key)
            .ok_or_else(|| P2pError::Format(format!("missing field {}.{key}", self.context)))
    }

    fn finish(self) -> Result<(), P2pError> {
        if let Some((key, _)) = self.entries.into_iter().next() {
            return Err(P2pError::Format(format!(
                "unexpected field {}.{key}",
                self.context
            )));
        }
        Ok(())
    }
}

fn expect_text(value: Value, field: &str) -> Result<String, P2pError> {
    match value {
        Value::Text(value) => Ok(value),
        _ => Err(P2pError::Format(format!("{field} must be text"))),
    }
}

fn expect_bytes(value: Value, field: &str) -> Result<Vec<u8>, P2pError> {
    match value {
        Value::Bytes(value) => Ok(value),
        _ => Err(P2pError::Format(format!("{field} must be bytes"))),
    }
}

fn expect_u64(value: Value, field: &str) -> Result<u64, P2pError> {
    match value {
        Value::Int(value) if value >= 0 => Ok(value as u64),
        _ => Err(P2pError::Format(format!(
            "{field} must be a non-negative integer"
        ))),
    }
}

fn expect_array(value: Value, field: &str) -> Result<Vec<Value>, P2pError> {
    match value {
        Value::Array(values) => Ok(values),
        _ => Err(P2pError::Format(format!("{field} must be an array"))),
    }
}

fn v_uint(value: u64, field: &str) -> Result<Value, P2pError> {
    let signed =
        i64::try_from(value).map_err(|_| P2pError::Format(format!("{field} exceeds i64::MAX")))?;
    Ok(Value::Int(signed))
}

fn parse_bytes16(value: Value, field: &str) -> Result<[u8; 16], P2pError> {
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
        // The device id is derived, never taken from the wire. If the caller
        // expected a specific id they compare it afterwards.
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
/// derive the transcript, SAS and pairing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingOffer {
    pub identity: DevicePublicIdentity,
    pub nonce: [u8; 16],
    signature: HybridSignature,
}

impl PairingOffer {
    fn body_value(&self) -> Value {
        Value::Map(vec![
            kv("format", text(FORMAT_OFFER)),
            kv("device", Value::Bytes(self.identity.to_bytes())),
            kv("nonce", Value::Bytes(self.nonce.to_vec())),
        ])
    }

    fn body_bytes(&self) -> Result<Vec<u8>, P2pError> {
        Ok(cbor::encode(&self.body_value())?)
    }

    pub fn create(identity: &DeviceIdentity) -> Result<Self, P2pError> {
        let nonce = random16()?;
        let mut offer = Self {
            identity: identity.public_identity(),
            nonce,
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

    pub fn to_bytes(&self) -> Result<Vec<u8>, P2pError> {
        let value = Value::Map(vec![
            kv("format", text(FORMAT_OFFER)),
            kv("device", Value::Bytes(self.identity.to_bytes())),
            kv("nonce", Value::Bytes(self.nonce.to_vec())),
            kv("signature", Value::Bytes(self.signature.to_bytes())),
        ]);
        Ok(cbor::encode(&value)?)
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
        let sig_bytes = expect_bytes(fields.required("signature")?, "offer.signature")?;
        let signature = HybridSignature::from_bytes(&sig_bytes)?;
        fields.finish()?;
        let offer = Self {
            identity,
            nonce,
            signature,
        };
        offer.verify()?;
        Ok(offer)
    }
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

/// Pairing message carrying the shared VaultKey encrypted to the joiner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingBundle {
    pub inviter_offer: PairingOffer,
    pub joiner_offer: PairingOffer,
    ciphertext: HybridKemCiphertext,
    sealed_key: SealedBytes,
}

impl PairingBundle {
    pub fn create(
        inviter_offer: &PairingOffer,
        joiner_offer: &PairingOffer,
        vault_key: &SymmetricKey,
    ) -> Result<Self, P2pError> {
        let digest = pairing_transcript_digest(inviter_offer, joiner_offer)?;
        let (ciphertext, pairing_key) = joiner_offer.identity.kem_key.encapsulate(&digest)?;
        let sealed_key = aead::seal(&pairing_key, vault_key.as_bytes(), &digest)?;
        Ok(Self {
            inviter_offer: inviter_offer.clone(),
            joiner_offer: joiner_offer.clone(),
            ciphertext,
            sealed_key,
        })
    }

    pub fn open(&self, joiner_identity: &DeviceIdentity) -> Result<SymmetricKey, P2pError> {
        if joiner_identity.device_id() != self.joiner_offer.identity.device_id() {
            return Err(P2pError::Format(
                "pairing bundle is addressed to a different joiner device".into(),
            ));
        }
        let digest = pairing_transcript_digest(&self.inviter_offer, &self.joiner_offer)?;
        let pairing_key = joiner_identity.kem.decapsulate(&self.ciphertext, &digest)?;
        let plaintext = aead::open(&pairing_key, &self.sealed_key, &digest)?;
        let key = SymmetricKey::from_slice(&plaintext)?;
        Ok(key)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, P2pError> {
        let value = Value::Map(vec![
            kv("format", text(FORMAT_BUNDLE)),
            kv(
                "inviter_offer",
                Value::Bytes(self.inviter_offer.to_bytes()?),
            ),
            kv("joiner_offer", Value::Bytes(self.joiner_offer.to_bytes()?)),
            kv("ciphertext", Value::Bytes(self.ciphertext.to_bytes())),
            kv("sealed_key", Value::Bytes(self.sealed_key.to_bytes())),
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
        let ciphertext = HybridKemCiphertext::from_bytes(&expect_bytes(
            fields.required("ciphertext")?,
            "bundle.ciphertext",
        )?)?;
        let sealed_key = SealedBytes::from_bytes(&expect_bytes(
            fields.required("sealed_key")?,
            "bundle.sealed_key",
        )?)?;
        fields.finish()?;
        Ok(Self {
            inviter_offer,
            joiner_offer,
            ciphertext,
            sealed_key,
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

fn value_map(entries: Vec<(Value, Value)>) -> Value {
    Value::Map(entries)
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
    let value = value_map(vec![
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
// SyncNode: two-node sync in memory
// ---------------------------------------------------------------------------

/// Local sync node with unencrypted causal documents in memory. It exports
/// and imports signed, encrypted bundles; transport and SQLite persistence are
/// layered on top of these methods later.
pub struct SyncNode {
    identity: DeviceIdentity,
    vault_key: SymmetricKey,
    vault_id: [u8; 16],
    epoch: u64,
    items: BTreeMap<[u8; 16], ItemDoc<Value>>,
    peers: BTreeMap<DeviceId, DevicePublicIdentity>,
}

impl SyncNode {
    pub fn new(
        identity: DeviceIdentity,
        vault_key: SymmetricKey,
        vault_id: [u8; 16],
        epoch: u64,
    ) -> Self {
        Self {
            identity,
            vault_key,
            vault_id,
            epoch,
            items: BTreeMap::new(),
            peers: BTreeMap::new(),
        }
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

    pub fn register_peer(&mut self, peer: &DevicePublicIdentity) -> Result<(), P2pError> {
        let derived = compute_device_id(&peer.signing_key, &peer.kem_key);
        if derived != peer.device_id {
            return Err(P2pError::Signature);
        }
        self.peers.insert(peer.device_id, peer.clone());
        Ok(())
    }

    pub fn item(&self, item_id: &[u8; 16]) -> Option<&ItemDoc<Value>> {
        self.items.get(item_id)
    }

    pub fn item_count(&self) -> usize {
        self.items.len()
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

    pub fn delete_item(&mut self, item_id: &[u8; 16]) -> Result<(), P2pError> {
        let device = self.identity.device_id();
        let doc = self
            .items
            .get_mut(item_id)
            .ok_or_else(|| P2pError::Format("item not found".into()))?;
        doc.delete(device);
        Ok(())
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
            // Encrypt with the VaultKey-derived record key; AAD binds routing
            // metadata and item id. The sealed bytes are then added to the
            // signed envelope.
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

    /// Export all local items as signed, encrypted records in one canonical
    /// CBOR bundle.
    pub fn export_bundle(&self) -> Result<Vec<u8>, P2pError> {
        let mut records = Vec::with_capacity(self.items.len());
        for (item_id, doc) in &self.items {
            records.push(Value::Bytes(self.make_record(item_id, doc)?));
        }
        let value = Value::Map(vec![
            kv("format", text(FORMAT_SYNC_BUNDLE)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv("epoch", v_uint(self.epoch, "epoch")?),
            kv("sender", Value::Bytes(self.identity.device_id().to_vec())),
            kv("records", Value::Array(records)),
        ]);
        Ok(cbor::encode(&value)?)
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
            .peers
            .get(&from_peer.device_id)
            .ok_or_else(|| P2pError::Format("sender is not a registered peer".into()))?;
        if expected_peer != from_peer {
            return Err(P2pError::Signature);
        }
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
        if vault_id != self.vault_id || epoch != self.epoch {
            return Err(P2pError::Format(
                "sync bundle belongs to a different vault or epoch".into(),
            ));
        }
        if sender != from_peer.device_id {
            return Err(P2pError::Format("sync bundle sender mismatch".into()));
        }
        let record_values = expect_array(bundle.required("records")?, "bundle.records")?;
        bundle.finish()?;

        let context = self.epoch_context()?;
        let key = derive_subkey(&self.vault_key, &context, "sync-record")?;

        // Verify/decrypt all records first, then merge atomically in memory.
        let mut parsed = Vec::with_capacity(record_values.len());
        for record_bytes in record_values {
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
            let aad = {
                let value = Value::Map(vec![
                    kv("format", text(FORMAT_SYNC_RECORD)),
                    kv("vault_id", Value::Bytes(r_vault.to_vec())),
                    kv("epoch", v_uint(r_epoch, "epoch")?),
                    kv("item_id", Value::Bytes(item_id.to_vec())),
                    kv("sender", Value::Bytes(r_sender.to_vec())),
                    kv("sealed", Value::Bytes(sealed_bytes.clone())),
                ]);
                cbor::encode(&value)?
            };
            from_peer.verify(CTX_SYNC_RECORD, &aad, &signature)?;

            let mut aad_header = Vec::new();
            aad_header.extend_from_slice(FORMAT_SYNC_RECORD.as_bytes());
            aad_header.push(0);
            aad_header.extend_from_slice(&r_vault);
            aad_header.extend_from_slice(&r_epoch.to_be_bytes());
            aad_header.extend_from_slice(&item_id);
            let plaintext = aead::open(&key, &sealed, &aad_header)?;
            let doc = decode_item_doc(&plaintext)?;
            parsed.push((item_id, doc));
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
        Ok(merged)
    }

    /// Complete an in-memory two-node sync: both nodes learn each other's
    /// public identities, exchange bundles, verify, decrypt and merge.
    pub fn sync_with(&mut self, peer: &mut SyncNode) -> Result<(), P2pError> {
        let self_public = self.identity.public_identity();
        let peer_public = peer.identity.public_identity();
        self.register_peer(&peer_public)?;
        peer.register_peer(&self_public)?;
        let self_bundle = self.export_bundle()?;
        let peer_bundle = peer.export_bundle()?;
        self.import_bundle(&peer_bundle, &peer_public)?;
        peer.import_bundle(&self_bundle, &self_public)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip_and_self_certification() {
        let device = DeviceIdentity::generate().unwrap();
        let public = device.public_identity();
        assert_eq!(public.device_id(), device.device_id());
        let public_bytes = public.to_bytes();
        let restored = DevicePublicIdentity::from_bytes(&public_bytes).unwrap();
        assert_eq!(restored, public);

        let secret_bytes = device.to_bytes();
        let restored_secret = DeviceIdentity::from_bytes(&secret_bytes).unwrap();
        assert_eq!(restored_secret.device_id(), device.device_id());

        let sig = device.sign("test", b"message");
        public.verify("test", b"message", &sig).unwrap();
        assert!(public.verify("other", b"message", &sig).is_err());
        assert_eq!(format!("{device:?}"), "DeviceIdentity([REDACTED])");
    }

    #[test]
    fn pairing_sas_and_vault_key_transfer() {
        let inviter = DeviceIdentity::generate().unwrap();
        let joiner = DeviceIdentity::generate().unwrap();
        let inviter_offer = PairingOffer::create(&inviter).unwrap();
        let joiner_offer = PairingOffer::create(&joiner).unwrap();

        let sas_inviter = pairing_sas(&inviter_offer, &joiner_offer).unwrap();
        let sas_joiner = pairing_sas(&inviter_offer, &joiner_offer).unwrap();
        assert_eq!(sas_inviter.len(), 8);
        assert_eq!(sas_inviter, sas_joiner);

        // Offers survive wire encoding and signature verification.
        let inviter_offer2 = PairingOffer::from_bytes(&inviter_offer.to_bytes().unwrap()).unwrap();
        let joiner_offer2 = PairingOffer::from_bytes(&joiner_offer.to_bytes().unwrap()).unwrap();
        assert_eq!(
            pairing_sas(&inviter_offer2, &joiner_offer2).unwrap(),
            sas_inviter
        );

        let vault_key = SymmetricKey::generate().unwrap();
        let bundle = PairingBundle::create(&inviter_offer, &joiner_offer, &vault_key).unwrap();
        let bundle_bytes = bundle.to_bytes().unwrap();
        let reopened = PairingBundle::from_bytes(&bundle_bytes).unwrap();
        let transferred = reopened.open(&joiner).unwrap();
        assert_eq!(transferred.as_bytes(), vault_key.as_bytes());

        // A third device cannot open the bundle; tampering with the offer fails.
        let stranger = DeviceIdentity::generate().unwrap();
        assert!(reopened.open(&stranger).is_err());
        let mut tampered = bundle_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let tampered_result = PairingBundle::from_bytes(&tampered).and_then(|b| b.open(&joiner));
        assert!(tampered_result.is_err());
    }

    #[test]
    fn item_doc_serialization_roundtrip() {
        let device = DeviceIdentity::generate().unwrap();
        let id = device.device_id();
        let mut doc = ItemDoc::new(id);
        doc.update_field(id, "title", Value::text("Hello"));
        let encoded = encode_item_doc(&doc).unwrap();
        let decoded = decode_item_doc(&encoded).unwrap();
        assert_eq!(decoded, doc);
    }

    #[test]
    fn two_nodes_sync_merge_conflicts_and_resolve() {
        let inviter = DeviceIdentity::generate().unwrap();
        let joiner = DeviceIdentity::generate().unwrap();
        let vault_key = SymmetricKey::generate().unwrap();
        let vault_id = [0x42u8; 16];

        let mut alice = SyncNode::new(inviter, vault_key.clone(), vault_id, 0);
        let mut bob = SyncNode::new(joiner, vault_key, vault_id, 0);
        let item_id = [0x01u8; 16];

        alice
            .create_item(item_id, "title", Value::text("Example"))
            .unwrap();
        alice
            .set_field(&item_id, "password", Value::text("alice-pw"))
            .unwrap();
        alice.sync_with(&mut bob).unwrap();
        assert_eq!(bob.item_count(), 1);
        assert_eq!(
            bob.item(&item_id).unwrap().field_values("password"),
            vec![&Value::text("alice-pw")]
        );

        // Concurrent offline edits on the same field.
        alice
            .set_field(&item_id, "password", Value::text("alice-new"))
            .unwrap();
        bob.set_field(&item_id, "password", Value::text("bob-new"))
            .unwrap();
        alice.sync_with(&mut bob).unwrap();

        let mut alice_values: Vec<String> = alice
            .item(&item_id)
            .unwrap()
            .field_values("password")
            .into_iter()
            .map(|v| match v {
                Value::Text(text) => text.clone(),
                _ => panic!("expected text"),
            })
            .collect();
        alice_values.sort();
        assert_eq!(alice_values, vec!["alice-new", "bob-new"]);
        assert_eq!(alice.item(&item_id).unwrap(), bob.item(&item_id).unwrap());

        // Bob resolves the conflict; a final sync removes it on both sides.
        bob.set_field(&item_id, "password", Value::text("resolved"))
            .unwrap();
        alice.sync_with(&mut bob).unwrap();
        for node in [&alice, &bob] {
            let doc = node.item(&item_id).unwrap();
            assert!(!doc.has_field_conflict("password"));
            assert_eq!(doc.field_values("password"), vec![&Value::text("resolved")]);
        }
    }

    #[test]
    fn import_rejects_unknown_sender_and_tampered_bundles() {
        let alice_id = DeviceIdentity::generate().unwrap();
        let bob_id = DeviceIdentity::generate().unwrap();
        let mallory_id = DeviceIdentity::generate().unwrap();
        let vault_key = SymmetricKey::generate().unwrap();
        let mut alice = SyncNode::new(alice_id, vault_key.clone(), [1u8; 16], 0);
        let mut bob = SyncNode::new(bob_id, vault_key, [1u8; 16], 0);
        alice
            .create_item([9u8; 16], "title", Value::text("secret"))
            .unwrap();
        bob.register_peer(&alice.public_identity()).unwrap();

        let bundle = alice.export_bundle().unwrap();
        // Unknown sender identity is rejected.
        assert!(
            bob.import_bundle(&bundle, &mallory_id.public_identity())
                .is_err()
        );
        // Tampering with the bundle is rejected.
        let mut tampered = bundle.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            bob.import_bundle(&tampered, &alice.public_identity())
                .is_err()
        );
        assert_eq!(bob.item_count(), 0);

        // The untampered bundle imports and decrypts.
        assert_eq!(
            bob.import_bundle(&bundle, &alice.public_identity())
                .unwrap(),
            1
        );
        assert_eq!(bob.item_count(), 1);
    }
}
