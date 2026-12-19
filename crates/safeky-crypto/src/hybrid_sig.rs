// SPDX-License-Identifier: GPL-3.0-or-later
//! Draft hybrid signature: Ed25519 + ML-DSA-65.
//!
//! This is a direct transcription of `docs/crypto-spec.md` § 6. **It has not
//! been reviewed.** Both signatures over the same domain-separated message
//! are required; there is no fallback to a single algorithm.

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSignature, EncodedVerifyingKey as MlDsaEncodedVerifyingKey,
    KeyExport as _, Keypair as _, MlDsa65, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, Verifier as _, VerifyingKey as MlDsaVerifyingKey,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, check_len, random_array};

pub const ED25519_SEED_LEN: usize = 32;
pub const MLDSA_SEED_LEN: usize = 32;
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const MLDSA_PUBLIC_KEY_LEN: usize = 1952;
pub const ED25519_SIGNATURE_LEN: usize = 64;
pub const MLDSA_SIGNATURE_LEN: usize = 3309;
pub const SIG_PUBLIC_KEY_LEN: usize = ED25519_PUBLIC_KEY_LEN + MLDSA_PUBLIC_KEY_LEN;
pub const SIG_SECRET_KEY_LEN: usize = ED25519_SEED_LEN + MLDSA_SEED_LEN;
pub const SIG_SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + MLDSA_SIGNATURE_LEN;

const SIG_TRANSCRIPT_LABEL: &[u8] = b"safeky/v1/sig";

fn length_prefixed(out: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).expect("length-prefixed field exceeds u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

/// Domain-separated message: `"safeky/v1/sig" || lp(context) || lp(message)`.
fn signing_message(context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(SIG_TRANSCRIPT_LABEL.len() + 4 + context.len() + 4 + message.len());
    out.extend_from_slice(SIG_TRANSCRIPT_LABEL);
    length_prefixed(&mut out, context);
    length_prefixed(&mut out, message);
    out
}

/// Hybrid public key: Ed25519 (32 B) + ML-DSA-65 (1952 B).
#[derive(Clone, Debug)]
pub struct HybridVerifyingKey {
    ed25519: Ed25519VerifyingKey,
    ml_dsa: MlDsaVerifyingKey<MlDsa65>,
}

impl HybridVerifyingKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let ml_dsa = self.ml_dsa.to_bytes();
        let mut out = Vec::with_capacity(SIG_PUBLIC_KEY_LEN);
        out.extend_from_slice(self.ed25519.as_bytes());
        out.extend_from_slice(&ml_dsa);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        check_len("hybrid signature public key", bytes, SIG_PUBLIC_KEY_LEN)?;
        let mut ed_bytes = [0u8; ED25519_PUBLIC_KEY_LEN];
        ed_bytes.copy_from_slice(&bytes[..ED25519_PUBLIC_KEY_LEN]);
        let ed25519 = Ed25519VerifyingKey::from_bytes(&ed_bytes)
            .map_err(|_| Error::InvalidEncoding("Ed25519 public key"))?;

        let ml_encoded: MlDsaEncodedVerifyingKey<MlDsa65> = bytes[ED25519_PUBLIC_KEY_LEN..]
            .try_into()
            .map_err(|_| Error::InvalidMlDsaKey)?;
        let ml_dsa = MlDsaVerifyingKey::<MlDsa65>::decode(&ml_encoded);

        Ok(Self { ed25519, ml_dsa })
    }

    /// Verify a hybrid signature. Both signatures must be valid; there is no
    /// fallback to a single algorithm.
    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), Error> {
        let bytes = signature.as_bytes();
        if bytes.len() != SIG_SIGNATURE_LEN {
            return Err(Error::InvalidLength {
                what: "hybrid signature",
                expected: SIG_SIGNATURE_LEN,
                got: bytes.len(),
            });
        }

        let mut ed_sig_bytes = [0u8; ED25519_SIGNATURE_LEN];
        ed_sig_bytes.copy_from_slice(&bytes[..ED25519_SIGNATURE_LEN]);
        let ed_sig = Ed25519Signature::from_bytes(&ed_sig_bytes);

        let ml_encoded: MlDsaEncodedSignature<MlDsa65> = bytes[ED25519_SIGNATURE_LEN..]
            .try_into()
            .map_err(|_| Error::InvalidEncoding("ML-DSA signature"))?;
        let ml_sig = MlDsaSignature::<MlDsa65>::decode(&ml_encoded)
            .ok_or(Error::InvalidEncoding("ML-DSA signature"))?;

        let msg = signing_message(context, message);
        let ed_ok = self.ed25519.verify_strict(&msg, &ed_sig).is_ok();
        let ml_ok = self.ml_dsa.verify(&msg, &ml_sig).is_ok();

        if ed_ok && ml_ok {
            Ok(())
        } else {
            Err(Error::Signature)
        }
    }
}

/// Hybrid signing key: Ed25519 + ML-DSA-65 seed material.
/// `Debug` never prints secret material.
pub struct HybridSigningKey {
    ed25519: Ed25519SigningKey,
    ml_dsa: MlDsaSigningKey<MlDsa65>,
}

impl HybridSigningKey {
    pub fn generate() -> Result<Self, Error> {
        let mut ed_seed = Zeroizing::new(random_array::<ED25519_SEED_LEN>()?);
        let ed25519 = Ed25519SigningKey::from_bytes(&ed_seed);
        ed_seed.zeroize();

        let mut ml_seed_bytes = Zeroizing::new(random_array::<MLDSA_SEED_LEN>()?);
        let mut ml_seed = ml_dsa::Seed::from(*ml_seed_bytes);
        let ml_dsa = MlDsaSigningKey::<MlDsa65>::from_seed(&ml_seed);
        ml_seed_bytes.zeroize();
        ml_seed.zeroize();

        Ok(Self { ed25519, ml_dsa })
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            ed25519: self.ed25519.verifying_key(),
            ml_dsa: self.ml_dsa.verifying_key(),
        }
    }

    /// Encode as `Ed25519 seed (32 B) || ML-DSA seed (32 B)`.
    /// The returned buffer is zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let ed_seed = Zeroizing::new(self.ed25519.to_bytes());
        let mut out = Zeroizing::new(Vec::with_capacity(SIG_SECRET_KEY_LEN));
        out.extend_from_slice(&ed_seed[..]);
        out.extend_from_slice(self.ml_dsa.as_seed().as_slice());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        check_len("hybrid signature secret key", bytes, SIG_SECRET_KEY_LEN)?;
        let mut ed_array = [0u8; ED25519_SEED_LEN];
        ed_array.copy_from_slice(&bytes[..ED25519_SEED_LEN]);
        let ed25519 = Ed25519SigningKey::from_bytes(&ed_array);
        ed_array.zeroize();

        let mut ml_array = Zeroizing::new([0u8; MLDSA_SEED_LEN]);
        ml_array.copy_from_slice(&bytes[ED25519_SEED_LEN..]);
        let mut ml_seed = ml_dsa::Seed::from(*ml_array);
        let ml_dsa = MlDsaSigningKey::<MlDsa65>::from_seed(&ml_seed);
        ml_seed.zeroize();

        Ok(Self { ed25519, ml_dsa })
    }

    pub fn sign(&self, context: &[u8], message: &[u8]) -> HybridSignature {
        let msg = signing_message(context, message);
        let ed_sig: Ed25519Signature = self.ed25519.sign(&msg);
        let ml_sig: MlDsaSignature<MlDsa65> = self.ml_dsa.sign(&msg);

        let mut bytes = Vec::with_capacity(SIG_SIGNATURE_LEN);
        bytes.extend_from_slice(&ed_sig.to_bytes());
        bytes.extend_from_slice(&ml_sig.encode());
        HybridSignature { bytes }
    }
}

impl std::fmt::Debug for HybridSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HybridSigningKey([REDACTED])")
    }
}

/// Serialized hybrid signature: `Ed25519 (64 B) || ML-DSA-65 (3309 B)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    bytes: Vec<u8>,
}

impl HybridSignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        check_len("hybrid signature", bytes, SIG_SIGNATURE_LEN)?;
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

    fn signing_key() -> HybridSigningKey {
        HybridSigningKey::generate().unwrap()
    }

    #[test]
    fn sign_verify_roundtrip_and_determinism() {
        let key = signing_key();
        let vk = key.verifying_key();
        let sig1 = key.sign(b"sync-record", b"payload");
        let sig2 = key.sign(b"sync-record", b"payload");
        assert_eq!(sig1.as_bytes().len(), SIG_SIGNATURE_LEN);
        assert_eq!(sig1.as_bytes(), sig2.as_bytes());
        vk.verify(b"sync-record", b"payload", &sig1).unwrap();
    }

    #[test]
    fn wrong_context_or_message_fails() {
        let key = signing_key();
        let vk = key.verifying_key();
        let sig = key.sign(b"ctx-a", b"payload");
        assert_eq!(vk.verify(b"ctx-b", b"payload", &sig), Err(Error::Signature));
        assert_eq!(
            vk.verify(b"ctx-a", b"payload-modified", &sig),
            Err(Error::Signature)
        );
    }

    #[test]
    fn tampering_either_component_fails() {
        let key = signing_key();
        let vk = key.verifying_key();
        let sig = key.sign(b"ctx", b"payload");

        let mut ed_tampered = sig.to_bytes();
        ed_tampered[0] ^= 0x01;
        let ed_tampered = HybridSignature::from_bytes(&ed_tampered).unwrap();
        assert_eq!(
            vk.verify(b"ctx", b"payload", &ed_tampered),
            Err(Error::Signature)
        );

        let mut ml_tampered = sig.to_bytes();
        ml_tampered[ED25519_SIGNATURE_LEN] ^= 0x01;
        let ml_tampered = HybridSignature::from_bytes(&ml_tampered).unwrap();
        assert_eq!(
            vk.verify(b"ctx", b"payload", &ml_tampered),
            Err(Error::Signature)
        );
    }

    #[test]
    fn wrong_verifying_key_fails() {
        let key1 = signing_key();
        let key2 = signing_key();
        let sig = key1.sign(b"ctx", b"payload");
        assert_eq!(
            key2.verifying_key().verify(b"ctx", b"payload", &sig),
            Err(Error::Signature)
        );
    }

    #[test]
    fn serialization_roundtrips() {
        let key = signing_key();
        let vk = key.verifying_key();

        let vk_bytes = vk.to_bytes();
        let sk_bytes = key.to_bytes();
        assert_eq!(vk_bytes.len(), SIG_PUBLIC_KEY_LEN);
        assert_eq!(sk_bytes.len(), SIG_SECRET_KEY_LEN);

        let vk2 = HybridVerifyingKey::from_bytes(&vk_bytes).unwrap();
        let sk2 = HybridSigningKey::from_bytes(&sk_bytes).unwrap();
        assert_eq!(vk2.to_bytes(), vk_bytes);
        let sig = sk2.sign(b"ctx", b"payload");
        vk2.verify(b"ctx", b"payload", &sig).unwrap();
    }

    #[test]
    fn invalid_lengths_are_rejected() {
        assert!(HybridVerifyingKey::from_bytes(&[0u8; 10]).is_err());
        assert!(HybridSigningKey::from_bytes(&[0u8; 10]).is_err());
        assert!(HybridSignature::from_bytes(&[0u8; 10]).is_err());
    }

    #[test]
    fn debug_is_redacted_and_context_is_bound() {
        let key = signing_key();
        assert_eq!(format!("{key:?}"), "HybridSigningKey([REDACTED])");

        let vk = key.verifying_key();
        // Moving a signature into a different context must fail.
        let sig = key.sign(b"sync-record", b"payload");
        assert_eq!(
            vk.verify(b"device-list", b"payload", &sig),
            Err(Error::Signature)
        );
    }

    #[test]
    fn signing_message_is_domain_separated_and_unambiguous() {
        use crate::test_support::hex_decode;

        assert_eq!(
            signing_message(b"device-list", b"payload"),
            hex_decode(
                "706173736b792f76312f7369670000000b6465766963652d6c697374000000077061796c6f6164"
            )
        );

        // Length prefixes prevent moving bytes across the context/message boundary.
        let key = signing_key();
        let vk = key.verifying_key();
        let sig = key.sign(b"ab", b"c");
        assert_eq!(vk.verify(b"a", b"bc", &sig), Err(Error::Signature));
    }

    #[test]
    fn ed25519_rfc8032_known_answer() {
        use crate::test_support::hex_decode;
        use ed25519_dalek::Signer as _;

        // RFC 8032 § 7.1, TEST 1 (empty message).
        let seed: [u8; ED25519_SEED_LEN] =
            hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let signing = Ed25519SigningKey::from_bytes(&seed);
        assert_eq!(
            signing.verifying_key().to_bytes().as_slice(),
            hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        let signature: Ed25519Signature = signing.sign(b"");
        assert_eq!(
            signature.to_bytes().as_slice(),
            hex_decode(concat!(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ))
        );
    }

    #[test]
    fn mldsa65_fips204_keygen_known_answer() {
        use crate::test_support::{MLDSA65_KEYGEN, field, fixture_fields};

        // NIST ACVP ML-DSA-keyGen-FIPS204, ML-DSA-65 AFT tcId 26.
        let fields = fixture_fields(MLDSA65_KEYGEN);
        let seed: ml_dsa::Seed = field(&fields, "seed").try_into().unwrap();
        let signing = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
        assert_eq!(
            signing.verifying_key().to_bytes().as_slice(),
            field(&fields, "pk")
        );
    }

    #[test]
    fn mldsa65_fips204_siggen_known_answer() {
        use crate::test_support::{MLDSA65_SIGGEN, field, fixture_fields};
        use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes};

        // NIST ACVP ML-DSA-sigGen-FIPS204, ML-DSA-65 external/pure,
        // deterministic AFT tcId 31.
        let fields = fixture_fields(MLDSA65_SIGGEN);
        let sk: ExpandedSigningKeyBytes<MlDsa65> = field(&fields, "sk").try_into().unwrap();
        #[allow(deprecated)]
        let signing = ExpandedSigningKey::<MlDsa65>::from_expanded(&sk);
        let message = field(&fields, "message");
        let context = field(&fields, "context");
        let signature = signing.sign_deterministic(message, context).unwrap();
        assert_eq!(signature.encode().as_slice(), field(&fields, "signature"));

        let pk: MlDsaEncodedVerifyingKey<MlDsa65> = field(&fields, "pk").try_into().unwrap();
        let verifying = MlDsaVerifyingKey::<MlDsa65>::decode(&pk);
        assert!(verifying.verify_with_context(message, context, &signature));
        assert!(!verifying.verify_with_context(message, b"other-context", &signature));
    }

    #[test]
    fn mixing_components_from_different_keys_fails() {
        let key_a = signing_key();
        let key_b = signing_key();
        let vk_a = key_a.verifying_key().to_bytes();
        let vk_b = key_b.verifying_key().to_bytes();

        // Splice the Ed25519 key of A with the ML-DSA key of B.
        let mut mixed_bytes = Vec::with_capacity(SIG_PUBLIC_KEY_LEN);
        mixed_bytes.extend_from_slice(&vk_a[..ED25519_PUBLIC_KEY_LEN]);
        mixed_bytes.extend_from_slice(&vk_b[ED25519_PUBLIC_KEY_LEN..]);
        let mixed = HybridVerifyingKey::from_bytes(&mixed_bytes).unwrap();

        let sig_a = key_a.sign(b"ctx", b"payload");
        let sig_b = key_b.sign(b"ctx", b"payload");
        assert_eq!(
            mixed.verify(b"ctx", b"payload", &sig_a),
            Err(Error::Signature)
        );
        assert_eq!(
            mixed.verify(b"ctx", b"payload", &sig_b),
            Err(Error::Signature)
        );
    }
}
