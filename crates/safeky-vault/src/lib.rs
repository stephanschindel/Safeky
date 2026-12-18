// SPDX-License-Identifier: GPL-3.0-or-later
//! Encrypted local vault for Safeky (schema v1 draft).
//!
//! Status: M1 work in progress. This crate connects `safeky-crypto` and
//! `safeky-model` into a single-file `.safeky` vault:
//!
//! - Argon2id-protected master passphrase → device-local KEK
//! - random RootKey, wrapped under the KEK (and separately under a recovery code)
//! - random VaultKey per epoch, wrapped under the RootKey
//! - per-item ContentKeys, wrapped under the VaultKey
//! - item payloads encrypted with XChaCha20-Poly1305 and canonical CBOR
//!
//! The single-file container is a local/backup artifact and **not yet** the
//! final multi-device sync record format. Sync causal metadata, device
//! signatures and conflict handling live in `safeky-sync`/`safeky-p2p` and are
//! added in later milestones.

#![forbid(unsafe_code)]

mod recovery;
mod vault;

use std::fmt;

pub use safeky_crypto::Error as CryptoError;
pub use safeky_model::ModelError;
pub use safeky_model::cbor::CborError;
pub use recovery::RecoveryCode;
pub use vault::{UnlockedVault, VaultFile, VaultId, VaultSyncKeys};

/// Errors returned by the vault layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultError {
    Crypto(CryptoError),
    Model(ModelError),
    Cbor(CborError),
    Format(String),
    InvalidRecoveryCode,
    ItemAlreadyExists(safeky_model::ItemId),
    ItemNotFound(safeky_model::ItemId),
    DuplicateItemId(safeky_model::ItemId),
    FolderAlreadyExists(safeky_model::FolderId),
    FolderNotFound(safeky_model::FolderId),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(err) => write!(f, "crypto error: {err}"),
            Self::Model(err) => write!(f, "model error: {err}"),
            Self::Cbor(err) => write!(f, "CBOR error: {err}"),
            Self::Format(reason) => write!(f, "invalid vault format: {reason}"),
            Self::InvalidRecoveryCode => write!(f, "invalid recovery code"),
            Self::ItemAlreadyExists(id) => write!(f, "item already exists: {id:?}"),
            Self::ItemNotFound(id) => write!(f, "item not found: {id:?}"),
            Self::DuplicateItemId(id) => write!(f, "duplicate item id: {id:?}"),
            Self::FolderAlreadyExists(id) => write!(f, "folder already exists: {id:?}"),
            Self::FolderNotFound(id) => write!(f, "folder not found: {id:?}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<CryptoError> for VaultError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<ModelError> for VaultError {
    fn from(value: ModelError) -> Self {
        Self::Model(value)
    }
}

impl From<CborError> for VaultError {
    fn from(value: CborError) -> Self {
        Self::Cbor(value)
    }
}
