// SPDX-License-Identifier: GPL-3.0-or-later
//! Draft implementation of the Safeky v1 cryptographic building blocks.
//!
//! Status: M1 work in progress. This crate follows `docs/crypto-spec.md`
//! (draft v0.1) and MUST NOT be considered production-ready until the
//! hybrid combiners and formats have passed an independent crypto review.
//!
//! Included so far:
//! - XChaCha20-Poly1305 AEAD and key wrapping with random 192-bit nonces
//! - Argon2id password KDF and HKDF-SHA-512 key derivation
//! - Draft hybrid KEM: X25519 + ML-KEM-768
//! - Draft hybrid signature: Ed25519 + ML-DSA-65
//!
//! The hybrid combiners are a direct transcription of the draft spec and are
//! intentionally isolated in [`hybrid_kem`] and [`hybrid_sig`] so they can be
//! replaced after review without touching the rest of the crate.

#![forbid(unsafe_code)]

pub mod aead;
pub mod hybrid_kem;
pub mod hybrid_sig;
pub mod kdf;

#[cfg(test)]
mod test_support;

use std::fmt;

pub use aead::{SealedBytes, SymmetricKey};
pub use hybrid_kem::{HybridKemCiphertext, HybridKemPublicKey, HybridKemSecretKey};
pub use hybrid_sig::{HybridSignature, HybridSigningKey, HybridVerifyingKey};
pub use kdf::Argon2Params;

/// Errors returned by Safeky's crypto layer.
///
/// Error messages never contain key material or plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Rng,
    InvalidLength {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    InvalidEncoding(&'static str),
    InvalidArgon2Params(&'static str),
    Kdf,
    Hkdf,
    Aead,
    NonContributoryX25519,
    InvalidMlKemKey,
    InvalidMlDsaKey,
    Signature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => write!(f, "operating system RNG failed"),
            Self::InvalidLength {
                what,
                expected,
                got,
            } => write!(
                f,
                "invalid length for {what}: expected {expected}, got {got}"
            ),
            Self::InvalidEncoding(what) => write!(f, "invalid encoding for {what}"),
            Self::InvalidArgon2Params(what) => write!(f, "invalid Argon2 parameters: {what}"),
            Self::Kdf => write!(f, "Argon2 key derivation failed"),
            Self::Hkdf => write!(f, "HKDF expansion failed"),
            Self::Aead => write!(f, "AEAD authentication or encryption failed"),
            Self::NonContributoryX25519 => write!(f, "X25519 shared secret is non-contributory"),
            Self::InvalidMlKemKey => write!(f, "invalid ML-KEM-768 key encoding"),
            Self::InvalidMlDsaKey => write!(f, "invalid ML-DSA-65 key encoding"),
            Self::Signature => write!(f, "signature verification failed"),
        }
    }
}

impl std::error::Error for Error {}

pub(crate) fn fill_random(dest: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(dest).map_err(|_| Error::Rng)
}

/// Fill a fixed-size array from the operating system CSPRNG.
pub fn random_array<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

pub(crate) fn check_len(what: &'static str, bytes: &[u8], expected: usize) -> Result<(), Error> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(Error::InvalidLength {
            what,
            expected,
            got: bytes.len(),
        })
    }
}
