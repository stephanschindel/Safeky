// SPDX-License-Identifier: GPL-3.0-or-later
//! XChaCha20-Poly1305 AEAD and symmetric key wrapping.
//!
//! Every encryption uses a fresh random 192-bit nonce. The nonce is stored
//! alongside the ciphertext (nonce || ciphertext || tag) for convenience;
//! callers must pass the exact AAD used during sealing.

use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, check_len, fill_random};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// 256-bit symmetric key. Zeroized on drop; `Debug` never prints key material.
/// Equality is constant-time to avoid leaking key material through timing.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    bytes: [u8; KEY_LEN],
}

impl PartialEq for SymmetricKey {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl Eq for SymmetricKey {}

impl SymmetricKey {
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0u8; KEY_LEN];
        fill_random(&mut bytes)?;
        Ok(Self { bytes })
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        check_len("symmetric key", bytes, KEY_LEN)?;
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(bytes);
        Ok(Self { bytes: key })
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

impl std::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymmetricKey([REDACTED])")
    }
}

/// Serialized AEAD output: `nonce || ciphertext || tag`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBytes {
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl SealedBytes {
    pub fn from_parts(nonce: [u8; NONCE_LEN], ciphertext: Vec<u8>) -> Result<Self, Error> {
        if ciphertext.len() < TAG_LEN {
            return Err(Error::InvalidLength {
                what: "ciphertext",
                expected: TAG_LEN,
                got: ciphertext.len(),
            });
        }
        Ok(Self { nonce, ciphertext })
    }

    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Encode as `nonce || ciphertext || tag`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NONCE_LEN + self.ciphertext.len());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode from `nonce || ciphertext || tag`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < NONCE_LEN + TAG_LEN {
            return Err(Error::InvalidLength {
                what: "sealed bytes",
                expected: NONCE_LEN + TAG_LEN,
                got: bytes.len(),
            });
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[..NONCE_LEN]);
        let ciphertext = bytes[NONCE_LEN..].to_vec();
        Ok(Self { nonce, ciphertext })
    }
}

/// Encrypt `plaintext` with a fresh random nonce.
pub fn seal(key: &SymmetricKey, plaintext: &[u8], aad: &[u8]) -> Result<SealedBytes, Error> {
    let nonce = crate::random_array::<NONCE_LEN>()?;
    let cipher = XChaCha20Poly1305::new(&Key::from(key.bytes));
    let xnonce = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Aead)?;
    Ok(SealedBytes { nonce, ciphertext })
}

/// Decrypt `sealed`. The returned plaintext buffer is zeroized on drop.
pub fn open(
    key: &SymmetricKey,
    sealed: &SealedBytes,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let cipher = XChaCha20Poly1305::new(&Key::from(key.bytes));
    let xnonce = XNonce::from(sealed.nonce);
    let plaintext = cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: &sealed.ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::Aead)?;
    Ok(Zeroizing::new(plaintext))
}

/// Wrap a symmetric key under another symmetric key.
pub fn wrap_key(
    wrapping_key: &SymmetricKey,
    key_to_wrap: &SymmetricKey,
    aad: &[u8],
) -> Result<SealedBytes, Error> {
    seal(wrapping_key, &key_to_wrap.bytes, aad)
}

/// Unwrap a symmetric key. Fails closed on wrong key or AAD.
pub fn unwrap_key(
    wrapping_key: &SymmetricKey,
    wrapped: &SealedBytes,
    aad: &[u8],
) -> Result<SymmetricKey, Error> {
    let plaintext = open(wrapping_key, wrapped, aad)?;
    if plaintext.len() != KEY_LEN {
        return Err(Error::InvalidLength {
            what: "wrapped key",
            expected: KEY_LEN,
            got: plaintext.len(),
        });
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&plaintext);
    Ok(SymmetricKey { bytes: key })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_with_aad() {
        let key = SymmetricKey::generate().unwrap();
        let sealed = seal(&key, b"secret payload", b"record-aad").unwrap();
        let opened = open(&key, &sealed, b"record-aad").unwrap();
        assert_eq!(&opened[..], b"secret payload");
    }

    #[test]
    fn wrong_aad_or_tampered_ciphertext_fails() {
        let key = SymmetricKey::generate().unwrap();
        let sealed = seal(&key, b"secret payload", b"aad-1").unwrap();
        assert_eq!(open(&key, &sealed, b"aad-2"), Err(Error::Aead));

        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert_eq!(open(&key, &tampered, b"aad-1"), Err(Error::Aead));
    }

    #[test]
    fn wrong_key_fails() {
        let key = SymmetricKey::generate().unwrap();
        let other = SymmetricKey::generate().unwrap();
        let sealed = seal(&key, b"secret payload", b"").unwrap();
        assert_eq!(open(&other, &sealed, b""), Err(Error::Aead));
    }

    #[test]
    fn fresh_nonce_for_each_encryption() {
        let key = SymmetricKey::generate().unwrap();
        let a = seal(&key, b"same", b"").unwrap();
        let b = seal(&key, b"same", b"").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn serialized_bytes_roundtrip() {
        let key = SymmetricKey::generate().unwrap();
        let sealed = seal(&key, b"payload", b"aad").unwrap();
        let encoded = sealed.to_bytes();
        let decoded = SealedBytes::from_bytes(&encoded).unwrap();
        assert_eq!(open(&key, &decoded, b"aad").unwrap().as_slice(), b"payload");
        assert!(SealedBytes::from_bytes(&encoded[..NONCE_LEN]).is_err());
    }

    #[test]
    fn key_wrap_roundtrip_and_wrong_aad() {
        let kek = SymmetricKey::generate().unwrap();
        let root = SymmetricKey::generate().unwrap();
        let wrapped = wrap_key(&kek, &root, b"wrap-root").unwrap();
        let unwrapped = unwrap_key(&kek, &wrapped, b"wrap-root").unwrap();
        assert_eq!(unwrapped.as_bytes(), root.as_bytes());
        assert_eq!(unwrap_key(&kek, &wrapped, b"wrap-vault"), Err(Error::Aead));
    }

    #[test]
    fn key_debug_is_redacted() {
        let key = SymmetricKey::from_bytes([7u8; 32]);
        assert_eq!(format!("{key:?}"), "SymmetricKey([REDACTED])");
        assert_eq!(key, SymmetricKey::from_bytes([7u8; 32]));
        assert_ne!(key, SymmetricKey::from_bytes([8u8; 32]));
    }

    #[test]
    fn xchacha20_poly1305_draft_known_answer() {
        use crate::test_support::hex_decode;

        // draft-irtf-cfrg-xchacha-03, Appendix A.3.1.
        let key = SymmetricKey::from_slice(&hex_decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        ))
        .unwrap();
        let nonce: [u8; NONCE_LEN] = hex_decode("404142434445464748494a4b4c4d4e4f5051525354555657")
            .try_into()
            .unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7");
        let plaintext =
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut ciphertext_and_tag = hex_decode(concat!(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
            "21f9664c97637da9768812f615c68b13b52e",
            "c0875924c1c7987947deafd8780acf49",
        ));
        let sealed = SealedBytes::from_parts(nonce, ciphertext_and_tag.clone()).unwrap();
        let opened = open(&key, &sealed, &aad).unwrap();
        assert_eq!(opened.as_slice(), plaintext);

        // Flipping any tag bit must fail authentication.
        let last = ciphertext_and_tag.len() - 1;
        ciphertext_and_tag[last] ^= 0x01;
        let bad = SealedBytes::from_parts(nonce, ciphertext_and_tag).unwrap();
        assert_eq!(open(&key, &bad, &aad), Err(Error::Aead));
    }
}
