// SPDX-License-Identifier: GPL-3.0-or-later
//! Draft hybrid KEM: X25519 + ML-KEM-768.
//!
//! This is a direct transcription of `docs/crypto-spec.md` § 5. **It has not
//! been reviewed.** The combiner and transcript encoding must be validated
//! against an established construction (e.g. X-Wing / HPKE hybrid) before
//! production use. Both KEM components must succeed; there is no fallback.

use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, Key as KemKey, KeyExport},
    ml_kem_768::{
        Ciphertext as MlKemCiphertext, DecapsulationKey as MlKemDecapsulationKey,
        EncapsulationKey as MlKemEncapsulationKey,
    },
};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::kdf::derive_key_hkdf;
use crate::{Error, SymmetricKey, check_len, random_array};

pub const X25519_KEY_LEN: usize = 32;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
pub const MLKEM_SEED_LEN: usize = 64;
pub const KEM_PUBLIC_KEY_LEN: usize = X25519_KEY_LEN + MLKEM_EK_LEN;
pub const KEM_SECRET_KEY_LEN: usize = X25519_KEY_LEN + MLKEM_SEED_LEN;
pub const KEM_CIPHERTEXT_LEN: usize = X25519_KEY_LEN + MLKEM_CT_LEN;
pub const SHARED_KEY_LEN: usize = 32;

const KEM_TRANSCRIPT_LABEL: &[u8] = b"safeky/v1/kem";
const KEM_SHARED_INFO_LABEL: &[u8] = b"safeky/v1/kem/shared";

fn length_prefixed(out: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).expect("length-prefixed field exceeds u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

fn transcript(pk_x: &[u8], pk_m: &[u8], epk: &[u8], ct_m: &[u8], context: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        KEM_TRANSCRIPT_LABEL.len() + 4 * 4 + 32 + 1184 + 32 + 1088 + context.len(),
    );
    out.extend_from_slice(KEM_TRANSCRIPT_LABEL);
    for field in [pk_x, pk_m, epk, ct_m, context] {
        length_prefixed(&mut out, field);
    }
    out
}

fn derive_hybrid_secret(
    ss_x: &[u8],
    ss_m: &[u8],
    pk_x: &[u8],
    pk_m: &[u8],
    epk: &[u8],
    ct_m: &[u8],
    context: &[u8],
) -> Result<SymmetricKey, Error> {
    check_len("X25519 shared secret", ss_x, SHARED_KEY_LEN)?;
    check_len("ML-KEM shared secret", ss_m, SHARED_KEY_LEN)?;

    let salt = Sha512::digest(transcript(pk_x, pk_m, epk, ct_m, context));

    let mut ikm = Zeroizing::new(Vec::with_capacity(2 * SHARED_KEY_LEN));
    ikm.extend_from_slice(ss_x);
    ikm.extend_from_slice(ss_m);

    let mut info = Vec::with_capacity(KEM_SHARED_INFO_LABEL.len() + context.len());
    info.extend_from_slice(KEM_SHARED_INFO_LABEL);
    info.extend_from_slice(context);

    derive_key_hkdf(&ikm, Some(&salt), &info)
}

/// Public key of the hybrid KEM: `pk_X || pk_M`.
#[derive(Clone, Debug)]
pub struct HybridKemPublicKey {
    x25519: X25519PublicKey,
    mlkem: MlKemEncapsulationKey,
}

impl HybridKemPublicKey {
    /// Encode as `X25519 public key (32 B) || ML-KEM-768 encapsulation key (1184 B)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mlkem = self.mlkem.to_bytes();
        let mut out = Vec::with_capacity(KEM_PUBLIC_KEY_LEN);
        out.extend_from_slice(self.x25519.as_bytes());
        out.extend_from_slice(&mlkem);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        check_len("hybrid KEM public key", bytes, KEM_PUBLIC_KEY_LEN)?;
        let mut x25519_bytes = [0u8; X25519_KEY_LEN];
        x25519_bytes.copy_from_slice(&bytes[..X25519_KEY_LEN]);
        let mlkem_key: KemKey<MlKemEncapsulationKey> = bytes[X25519_KEY_LEN..]
            .try_into()
            .map_err(|_| Error::InvalidMlKemKey)?;
        let mlkem = MlKemEncapsulationKey::new(&mlkem_key).map_err(|_| Error::InvalidMlKemKey)?;
        Ok(Self {
            x25519: X25519PublicKey::from(x25519_bytes),
            mlkem,
        })
    }

    /// Encapsulate a fresh shared key to this public key.
    ///
    /// Returns the hybrid ciphertext and the derived 256-bit key.
    pub fn encapsulate(
        &self,
        context: &[u8],
    ) -> Result<(HybridKemCiphertext, SymmetricKey), Error> {
        let ephemeral_bytes = Zeroizing::new(random_array::<X25519_KEY_LEN>()?);
        let ephemeral = X25519StaticSecret::from(*ephemeral_bytes);
        let epk = X25519PublicKey::from(&ephemeral);
        let ss_x = ephemeral.diffie_hellman(&self.x25519);
        if !ss_x.was_contributory() {
            return Err(Error::NonContributoryX25519);
        }

        let (ct_mlkem, mut ss_m) = self.mlkem.encapsulate();
        let pk_x = self.x25519.to_bytes();
        let pk_m = self.mlkem.to_bytes();
        let ct_m = ct_mlkem.as_slice();

        let shared = derive_hybrid_secret(
            ss_x.as_bytes(),
            ss_m.as_slice(),
            &pk_x,
            pk_m.as_slice(),
            epk.as_bytes(),
            ct_m,
            context,
        )?;
        ss_m.zeroize();

        let mut ciphertext = Vec::with_capacity(KEM_CIPHERTEXT_LEN);
        ciphertext.extend_from_slice(epk.as_bytes());
        ciphertext.extend_from_slice(ct_m);

        Ok((HybridKemCiphertext { bytes: ciphertext }, shared))
    }
}

/// Secret key of the hybrid KEM: X25519 static secret + ML-KEM-768 seed.
/// The `Debug` implementation never prints key material.
pub struct HybridKemSecretKey {
    x25519: X25519StaticSecret,
    mlkem: MlKemDecapsulationKey,
}

impl HybridKemSecretKey {
    pub fn generate() -> Result<Self, Error> {
        let x25519_bytes = Zeroizing::new(random_array::<X25519_KEY_LEN>()?);
        let x25519 = X25519StaticSecret::from(*x25519_bytes);
        let (mlkem, _encapsulation_key) = MlKem768::generate_keypair();
        Ok(Self { x25519, mlkem })
    }

    pub fn public_key(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            x25519: X25519PublicKey::from(&self.x25519),
            mlkem: self.mlkem.encapsulation_key().clone(),
        }
    }

    /// Encode as `X25519 secret (32 B) || ML-KEM seed (64 B)`.
    ///
    /// The returned buffer is zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mlkem_seed = self.mlkem.to_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(KEM_SECRET_KEY_LEN));
        out.extend_from_slice(self.x25519.as_bytes());
        out.extend_from_slice(&mlkem_seed);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        check_len("hybrid KEM secret key", bytes, KEM_SECRET_KEY_LEN)?;
        let mut x25519_bytes = Zeroizing::new([0u8; X25519_KEY_LEN]);
        x25519_bytes.copy_from_slice(&bytes[..X25519_KEY_LEN]);
        let mlkem_seed = bytes[X25519_KEY_LEN..]
            .try_into()
            .map_err(|_| Error::InvalidMlKemKey)?;
        let mlkem = MlKemDecapsulationKey::from_seed(mlkem_seed);
        Ok(Self {
            x25519: X25519StaticSecret::from(*x25519_bytes),
            mlkem,
        })
    }

    /// Decapsulate a hybrid ciphertext. Invalid encodings fail; a well-formed
    /// ciphertext under the wrong key yields a different (implicitly
    /// rejected) shared key, which later fails AEAD authentication.
    pub fn decapsulate(
        &self,
        ciphertext: &HybridKemCiphertext,
        context: &[u8],
    ) -> Result<SymmetricKey, Error> {
        let bytes = ciphertext.as_bytes();
        if bytes.len() != KEM_CIPHERTEXT_LEN {
            return Err(Error::InvalidLength {
                what: "hybrid KEM ciphertext",
                expected: KEM_CIPHERTEXT_LEN,
                got: bytes.len(),
            });
        }
        let mut epk_bytes = [0u8; X25519_KEY_LEN];
        epk_bytes.copy_from_slice(&bytes[..X25519_KEY_LEN]);
        let epk = X25519PublicKey::from(epk_bytes);
        let ss_x = self.x25519.diffie_hellman(&epk);
        if !ss_x.was_contributory() {
            return Err(Error::NonContributoryX25519);
        }

        let ct_m = &bytes[X25519_KEY_LEN..];
        let ct_key: MlKemCiphertext = ct_m
            .try_into()
            .map_err(|_| Error::InvalidEncoding("ML-KEM ciphertext"))?;
        let mut ss_m = self.mlkem.decapsulate(&ct_key);

        let pk_x = X25519PublicKey::from(&self.x25519).to_bytes();
        let pk_m = self.mlkem.encapsulation_key().to_bytes();

        let shared = derive_hybrid_secret(
            ss_x.as_bytes(),
            ss_m.as_slice(),
            &pk_x,
            pk_m.as_slice(),
            epk.as_bytes(),
            ct_m,
            context,
        )?;
        ss_m.zeroize();
        Ok(shared)
    }
}

impl std::fmt::Debug for HybridKemSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridKemSecretKey([REDACTED])")
    }
}

/// Serialized hybrid KEM ciphertext: `ephemeral X25519 public key || ML-KEM ciphertext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemCiphertext {
    bytes: Vec<u8>,
}

impl HybridKemCiphertext {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        check_len("hybrid KEM ciphertext", bytes, KEM_CIPHERTEXT_LEN)?;
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulate_decapsulate_roundtrip() {
        let recipient = HybridKemSecretKey::generate().unwrap();
        let public = recipient.public_key();
        let context = b"pairing:vault-1";
        let (ciphertext, sender_key) = public.encapsulate(context).unwrap();
        let receiver_key = recipient.decapsulate(&ciphertext, context).unwrap();
        assert_eq!(sender_key.as_bytes(), receiver_key.as_bytes());
    }

    #[test]
    fn wrong_context_or_key_yields_different_secret() {
        let recipient = HybridKemSecretKey::generate().unwrap();
        let other = HybridKemSecretKey::generate().unwrap();
        let (ciphertext, key) = recipient.public_key().encapsulate(b"ctx-a").unwrap();

        let wrong_context = recipient.decapsulate(&ciphertext, b"ctx-b").unwrap();
        assert_ne!(key.as_bytes(), wrong_context.as_bytes());

        let wrong_key = other.decapsulate(&ciphertext, b"ctx-a").unwrap();
        assert_ne!(key.as_bytes(), wrong_key.as_bytes());
    }

    #[test]
    fn tampered_ciphertext_changes_secret() {
        let recipient = HybridKemSecretKey::generate().unwrap();
        let (ciphertext, key) = recipient.public_key().encapsulate(b"ctx").unwrap();
        let mut bytes = ciphertext.to_bytes();
        bytes[0] ^= 0x01;
        let tampered = HybridKemCiphertext::from_bytes(&bytes).unwrap();
        let other = recipient.decapsulate(&tampered, b"ctx").unwrap();
        assert_ne!(key.as_bytes(), other.as_bytes());
    }

    #[test]
    fn serialization_roundtrips_and_lengths() {
        let secret = HybridKemSecretKey::generate().unwrap();
        let public = secret.public_key();
        let public_bytes = public.to_bytes();
        let secret_bytes = secret.to_bytes();
        assert_eq!(public_bytes.len(), KEM_PUBLIC_KEY_LEN);
        assert_eq!(secret_bytes.len(), KEM_SECRET_KEY_LEN);

        let restored_public = HybridKemPublicKey::from_bytes(&public_bytes).unwrap();
        let restored_secret = HybridKemSecretKey::from_bytes(&secret_bytes).unwrap();

        let (ciphertext, key) = restored_public.encapsulate(b"ctx").unwrap();
        assert_eq!(ciphertext.as_bytes().len(), KEM_CIPHERTEXT_LEN);
        let decoded_ct = HybridKemCiphertext::from_bytes(ciphertext.as_bytes()).unwrap();
        let decapped = restored_secret.decapsulate(&decoded_ct, b"ctx").unwrap();
        assert_eq!(key.as_bytes(), decapped.as_bytes());
    }

    #[test]
    fn invalid_lengths_are_rejected() {
        assert!(HybridKemPublicKey::from_bytes(&[0u8; 10]).is_err());
        assert!(HybridKemSecretKey::from_bytes(&[0u8; 10]).is_err());
        assert!(HybridKemCiphertext::from_bytes(&[0u8; 10]).is_err());

        let recipient = HybridKemSecretKey::generate().unwrap();
        let (ciphertext, _) = recipient.public_key().encapsulate(b"ctx").unwrap();
        let truncated = HybridKemCiphertext {
            bytes: ciphertext.as_bytes()[..KEM_CIPHERTEXT_LEN - 1].to_vec(),
        };
        assert!(matches!(
            recipient.decapsulate(&truncated, b"ctx"),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    fn debug_does_not_leak_secret_material() {
        let secret = HybridKemSecretKey::generate().unwrap();
        assert_eq!(format!("{secret:?}"), "HybridKemSecretKey([REDACTED])");
    }
}
