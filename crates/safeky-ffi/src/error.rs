// SPDX-License-Identifier: GPL-3.0-or-later
//! FFI error type shared by all Safeky bindings.
//!
//! Errors are flattened to a short, secret-free message. Passwords, keys,
//! TOTP secrets and item plaintext must never appear in error strings.

use std::fmt;

/// Error returned across the UniFFI boundary.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    InvalidInput { message: String },
    Crypto { message: String },
    Vault { message: String },
    Sync { message: String },
    Import { message: String },
    Export { message: String },
    Otp { message: String },
    Io { message: String },
    Conflict { message: String },
    NotFound { message: String },
    Internal { message: String },
}

impl FfiError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidInput {
            message: message.into(),
        }
    }

    pub(crate) fn crypto(message: impl Into<String>) -> Self {
        Self::Crypto {
            message: message.into(),
        }
    }

    pub(crate) fn vault(message: impl Into<String>) -> Self {
        Self::Vault {
            message: message.into(),
        }
    }

    pub(crate) fn sync(message: impl Into<String>) -> Self {
        Self::Sync {
            message: message.into(),
        }
    }

    pub(crate) fn import(message: impl Into<String>) -> Self {
        Self::Import {
            message: message.into(),
        }
    }

    pub(crate) fn export(message: impl Into<String>) -> Self {
        Self::Export {
            message: message.into(),
        }
    }

    pub(crate) fn otp(message: impl Into<String>) -> Self {
        Self::Otp {
            message: message.into(),
        }
    }

    pub(crate) fn io(message: impl Into<String>) -> Self {
        Self::Io {
            message: message.into(),
        }
    }

    pub(crate) fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict {
            message: message.into(),
        }
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound {
            message: message.into(),
        }
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
        }
    }
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, message) = match self {
            Self::InvalidInput { message } => ("invalid input", message),
            Self::Crypto { message } => ("crypto error", message),
            Self::Vault { message } => ("vault error", message),
            Self::Sync { message } => ("sync error", message),
            Self::Import { message } => ("import error", message),
            Self::Export { message } => ("export error", message),
            Self::Otp { message } => ("otp error", message),
            Self::Io { message } => ("I/O error", message),
            Self::Conflict { message } => ("conflict", message),
            Self::NotFound { message } => ("not found", message),
            Self::Internal { message } => ("internal error", message),
        };
        write!(f, "{kind}: {message}")
    }
}

impl std::error::Error for FfiError {}

impl From<safeky_vault::VaultError> for FfiError {
    fn from(value: safeky_vault::VaultError) -> Self {
        Self::vault(value.to_string())
    }
}

impl From<safeky_crypto::Error> for FfiError {
    fn from(value: safeky_crypto::Error) -> Self {
        Self::crypto(value.to_string())
    }
}

impl From<safeky_model::ModelError> for FfiError {
    fn from(value: safeky_model::ModelError) -> Self {
        Self::invalid(value.to_string())
    }
}

impl From<safeky_p2p::P2pError> for FfiError {
    fn from(value: safeky_p2p::P2pError) -> Self {
        match value {
            safeky_p2p::P2pError::Conflict(message) => Self::conflict(message),
            other => Self::sync(other.to_string()),
        }
    }
}

impl From<safeky_import::ImportError> for FfiError {
    fn from(value: safeky_import::ImportError) -> Self {
        Self::import(value.to_string())
    }
}

impl From<safeky_export::ExportError> for FfiError {
    fn from(value: safeky_export::ExportError) -> Self {
        Self::export(value.to_string())
    }
}

impl From<safeky_otp::OtpError> for FfiError {
    fn from(value: safeky_otp::OtpError) -> Self {
        Self::otp(value.to_string())
    }
}

impl From<rusqlite::Error> for FfiError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Io {
            message: "SQLite operation failed".into(),
        }
    }
}
