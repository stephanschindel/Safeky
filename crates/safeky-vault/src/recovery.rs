// SPDX-License-Identifier: GPL-3.0-or-later
//! Human-transcribable recovery codes.
//!
//! A recovery code contains 32 random bytes plus a 2-byte SHA-512 checksum,
//! rendered as 17 groups of four uppercase hex characters separated by `-`.
//! The checksum detects typos; the code is still processed with Argon2id
//! before it wraps the RootKey.

use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::VaultError;

const SECRET_LEN: usize = 32;
const CHECKSUM_LEN: usize = 2;
const HEX_LEN: usize = (SECRET_LEN + CHECKSUM_LEN) * 2;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryCode {
    secret: [u8; SECRET_LEN],
}

impl RecoveryCode {
    pub fn generate() -> Result<Self, VaultError> {
        let secret = safeky_crypto::random_array::<SECRET_LEN>()?;
        Ok(Self { secret })
    }

    pub fn from_secret(secret: [u8; SECRET_LEN]) -> Self {
        Self { secret }
    }

    pub(crate) fn secret(&self) -> &[u8; SECRET_LEN] {
        &self.secret
    }

    /// Render as groups of four uppercase hex characters, e.g.
    /// `A1B2-C3D4-...` (17 groups).
    pub fn encode(&self) -> String {
        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(SECRET_LEN + CHECKSUM_LEN));
        bytes.extend_from_slice(&self.secret);
        bytes.extend_from_slice(&checksum(&self.secret));

        let mut hex = zeroize::Zeroizing::new(String::with_capacity(HEX_LEN));
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for byte in bytes.iter() {
            hex.push(HEX[(byte >> 4) as usize] as char);
            hex.push(HEX[(byte & 0x0f) as usize] as char);
        }

        let mut formatted = String::with_capacity(HEX_LEN + 16);
        for (index, chunk) in hex.as_bytes().chunks(4).enumerate() {
            if index > 0 {
                formatted.push('-');
            }
            formatted.push_str(std::str::from_utf8(chunk).expect("hex is ASCII"));
        }
        formatted
    }

    /// Parse a recovery code. Separators (`-`, spaces, tabs, newlines) are
    /// ignored; hex digits may be upper- or lowercase. Any other character is
    /// rejected. The checksum must match.
    pub fn parse(input: &str) -> Result<Self, VaultError> {
        let mut normalized = zeroize::Zeroizing::new(Vec::with_capacity(HEX_LEN));
        for byte in input.bytes() {
            if byte.is_ascii_hexdigit() {
                normalized.push(byte);
            } else if byte == b'-' || byte.is_ascii_whitespace() {
                continue;
            } else {
                return Err(VaultError::InvalidRecoveryCode);
            }
        }
        if normalized.len() != HEX_LEN {
            return Err(VaultError::InvalidRecoveryCode);
        }

        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(SECRET_LEN + CHECKSUM_LEN));
        for pair in normalized.as_chunks::<2>().0 {
            let hi = hex_value(pair[0]).ok_or(VaultError::InvalidRecoveryCode)?;
            let lo = hex_value(pair[1]).ok_or(VaultError::InvalidRecoveryCode)?;
            bytes.push((hi << 4) | lo);
        }
        if bytes.len() != SECRET_LEN + CHECKSUM_LEN {
            return Err(VaultError::InvalidRecoveryCode);
        }

        let mut secret = [0u8; SECRET_LEN];
        secret.copy_from_slice(&bytes[..SECRET_LEN]);
        let expected = checksum(&secret);
        if bytes[SECRET_LEN..] != expected[..] {
            return Err(VaultError::InvalidRecoveryCode);
        }
        Ok(Self { secret })
    }
}

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode([REDACTED])")
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn checksum(secret: &[u8; SECRET_LEN]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Sha512::new();
    hasher.update(b"safeky/v1/recovery-checksum");
    hasher.update(secret);
    let digest = hasher.finalize();
    [digest[0], digest[1]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encode_parse_and_case_separators() {
        let code = RecoveryCode::generate().unwrap();
        let encoded = code.encode();
        // 17 groups of 4 hex chars = 68 hex chars + 16 separators.
        assert_eq!(encoded.len(), HEX_LEN + 16);
        assert_eq!(encoded.split('-').count(), 17);

        let parsed = RecoveryCode::parse(&encoded).unwrap();
        assert_eq!(parsed.secret, code.secret);

        let lower = encoded.to_lowercase().replace('-', " ");
        let parsed_lower = RecoveryCode::parse(&lower).unwrap();
        assert_eq!(parsed_lower.secret, code.secret);
    }

    #[test]
    fn checksum_detects_typos() {
        let code = RecoveryCode::generate().unwrap();
        let mut encoded = code.encode().replace('-', "");
        let last = encoded.pop().unwrap();
        encoded.push(if last == '0' { '1' } else { '0' });
        assert!(matches!(
            RecoveryCode::parse(&encoded),
            Err(VaultError::InvalidRecoveryCode)
        ));
    }

    #[test]
    fn rejects_wrong_length_and_non_hex() {
        assert!(matches!(
            RecoveryCode::parse("ABC"),
            Err(VaultError::InvalidRecoveryCode)
        ));
        assert!(matches!(
            RecoveryCode::parse(&"Z".repeat(HEX_LEN)),
            Err(VaultError::InvalidRecoveryCode)
        ));
        // Invalid characters must not be silently ignored, even if enough
        // valid hex digits remain.
        let code = RecoveryCode::generate().unwrap();
        let mut with_garbage = code.encode();
        with_garbage.push('!');
        assert!(matches!(
            RecoveryCode::parse(&with_garbage),
            Err(VaultError::InvalidRecoveryCode)
        ));
    }

    #[test]
    fn debug_is_redacted() {
        let code = RecoveryCode::from_secret([1u8; 32]);
        assert_eq!(format!("{code:?}"), "RecoveryCode([REDACTED])");
    }
}
