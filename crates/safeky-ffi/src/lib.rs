// SPDX-License-Identifier: GPL-3.0-or-later
//! UniFFI bindings for Safeky (Android / Kotlin and other native clients).
//!
//! The crate wraps the shared Rust core crates behind UniFFI:
//! - [`vault`]: encrypted `.safeky` container, item/folder/attachment CRUD,
//!   backup export and import application.
//! - [`sync`]: device identity, signed device list, pairing offer/SAS helpers,
//!   causal sync node with encrypted SQLite persistence and signed sync
//!   bundles.
//! - [`transport`]: iroh P2P transport (QUIC, mDNS, optional custom relays),
//!   QR/SAS pairing flows and peer sync bound to a persistent transport key.
//! - [`import_export`]: local import previews (Bitwarden JSON, CSV, KDBX,
//!   1PUX) and plaintext exports.
//! - [`otp`]: TOTP/HOTP generation and `otpauth://` parsing/formatting.

// UniFFI's generated scaffolding contains the minimal `unsafe` FFI boundary.
// All handwritten code in this crate is safe Rust.
#![deny(unsafe_code)]

mod convert;
mod error;
mod import_export;
mod otp;
mod records;
mod sync;
mod transport;
mod vault;

pub use error::FfiError;
pub use import_export::{
    import_bitwarden_json, import_csv_file, import_kdbx_file, import_onepux_file,
};
pub use otp::{
    format_totp_uri, generate_hotp, generate_totp, parse_totp_value, totp_code_from_uri,
};
pub use records::*;
pub use sync::{
    SyncSession, inspect_pairing_offer, open_sync_session, pairing_offer_commitment_from_offer,
    pairing_sas_from_offers,
};
pub use transport::{
    IrohSession, PairingJoin, generate_transport_key, open_iroh_session, qr_matrix,
    start_pairing_join,
};
pub use vault::{
    VaultSession, calibrated_kdf_config, create_vault, reset_passphrase_with_recovery,
    unlock_vault, unlock_vault_with_recovery,
};

uniffi::setup_scaffolding!();
