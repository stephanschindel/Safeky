// SPDX-License-Identifier: GPL-3.0-or-later
//! Canonical data model and canonical CBOR serialization for Safeky.
//!
//! Status: M1 work in progress. The model covers the v1.0 item types
//! (login, secure note, card, identity), folders, passkeys and TOTP metadata.
//! Sync causal metadata, encrypted envelopes and attachments blobs live
//! outside this crate.
//!
//! ```
//! use safeky_model::{Item, ItemId, ItemKind, LoginData};
//!
//! let item = Item {
//!     id: ItemId::from_bytes([1; 16]),
//!     title: "Example".into(),
//!     folder_id: None,
//!     favorite: false,
//!     notes: String::new(),
//!     tags: vec![],
//!     created_at: 1_700_000_000,
//!     updated_at: 1_700_000_000,
//!     kind: ItemKind::Login(LoginData::empty()),
//!     custom_fields: vec![],
//!     attachments: vec![],
//! };
//! let bytes = item.to_canonical_cbor().unwrap();
//! assert_eq!(Item::from_canonical_cbor(&bytes).unwrap(), item);
//! ```

#![forbid(unsafe_code)]

pub mod cbor;
pub mod model;

pub use cbor::{CborError, Value};
pub use model::{
    AttachmentId, AttachmentRef, CardData, CustomField, Folder, FolderId, IdentityData, Item,
    ItemId, ItemKind, LoginData, ModelError, Passkey, PasskeyTransport, PasswordHistoryEntry, Totp,
    TotpAlgorithm,
};
