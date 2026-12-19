// SPDX-License-Identifier: GPL-3.0-or-later
//! Password-based and symmetric key derivation.
//!
//! Argon2id parameters are stored in the vault header (not secret). Safeky's
//! baseline is 64 MiB, 3 iterations, 1 lane; production code should calibrate
//! and may raise these values.

use std::sync::OnceLock;
use std::time::Instant;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::{Error, SymmetricKey, check_len};

pub const SALT_LEN: usize = 16;

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Argon2Params {
    /// Calibrate time cost on this device against a 64 MiB baseline targeting
    /// roughly 0.5–1.5 seconds (probe target 750 ms), bounded to safe limits.
    /// The result is cached for the lifetime of the process.
    pub fn calibrated() -> Self {
        static CALIBRATED: OnceLock<Argon2Params> = OnceLock::new();
        *CALIBRATED.get_or_init(|| {
            let memory_kib = 64 * 1024;
            let probe = Self {
                m_cost_kib: memory_kib,
                t_cost: 1,
                p_cost: 1,
            };
            let salt = [0x5au8; SALT_LEN];
            let start = Instant::now();
            if derive_key_from_passphrase(b"safeky/v1/calibration-probe", &salt, &probe).is_err() {
                return Self::default();
            }
            let elapsed = start.elapsed().as_secs_f64().max(0.001);
            let t_cost = ((0.75 / elapsed).ceil() as u32).clamp(3, 16);
            Self {
                m_cost_kib: memory_kib,
                t_cost,
                p_cost: 1,
            }
        })
    }

    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, Error> {
        let params = Self {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        params.validate()?;
        Ok(params)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.p_cost == 0 {
            return Err(Error::InvalidArgon2Params("p_cost must be >= 1"));
        }
        if self.t_cost == 0 {
            return Err(Error::InvalidArgon2Params("t_cost must be >= 1"));
        }
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map(|_| ())
            .map_err(|_| Error::InvalidArgon2Params("parameters out of range"))
    }
}

/// Derive a 256-bit KEK from a passphrase with Argon2id v1.3.
pub fn derive_key_from_passphrase(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    params: &Argon2Params,
) -> Result<SymmetricKey, Error> {
    params.validate()?;
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| Error::InvalidArgon2Params("parameters out of range"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|_| Error::Kdf)?;
    Ok(SymmetricKey::from_bytes(*out))
}

/// HKDF-SHA-512 extract-and-expand into a 256-bit symmetric key.
pub fn derive_key_hkdf(
    input_key_material: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
) -> Result<SymmetricKey, Error> {
    let hkdf = Hkdf::<Sha512>::new(salt, input_key_material);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(info, out.as_mut()).map_err(|_| Error::Hkdf)?;
    Ok(SymmetricKey::from_bytes(*out))
}

/// HKDF-SHA-512 into an arbitrary-length buffer.
pub fn hkdf_expand(
    input_key_material: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let hkdf = Hkdf::<Sha512>::new(salt, input_key_material);
    hkdf.expand(info, out).map_err(|_| Error::Hkdf)
}

/// Expand a 32-byte symmetric key into a domain-separated subkey.
pub fn derive_subkey(
    key: &SymmetricKey,
    context: &[u8],
    purpose: &str,
) -> Result<SymmetricKey, Error> {
    let mut info = Vec::with_capacity(11 + purpose.len() + 1 + context.len());
    info.extend_from_slice(b"safeky/v1/");
    info.extend_from_slice(purpose.as_bytes());
    info.push(b'|');
    info.extend_from_slice(context);
    derive_key_hkdf(key.as_bytes(), Some(&[0u8; 32]), &info)
}

/// Parse a 16-byte salt.
pub fn salt_from_slice(bytes: &[u8]) -> Result<[u8; SALT_LEN], Error> {
    check_len("argon2 salt", bytes, SALT_LEN)?;
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(bytes);
    Ok(salt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fill_random;

    fn fast_params() -> Argon2Params {
        // Minimum-ish parameters only for unit tests. Production defaults are
        // much higher; see Argon2Params::default().
        Argon2Params::new(8 * 1024, 1, 1).unwrap()
    }

    #[test]
    fn argon2id_is_deterministic_and_salt_dependent() {
        let mut salt1 = [0u8; SALT_LEN];
        let mut salt2 = [0u8; SALT_LEN];
        fill_random(&mut salt1).unwrap();
        fill_random(&mut salt2).unwrap();
        let params = fast_params();

        let k1 =
            derive_key_from_passphrase(b"correct horse battery staple", &salt1, &params).unwrap();
        let k2 =
            derive_key_from_passphrase(b"correct horse battery staple", &salt1, &params).unwrap();
        let k3 =
            derive_key_from_passphrase(b"correct horse battery staple", &salt2, &params).unwrap();
        let k4 = derive_key_from_passphrase(b"wrong passphrase", &salt1, &params).unwrap();

        assert_eq!(k1.as_bytes(), k2.as_bytes());
        assert_ne!(k1.as_bytes(), k3.as_bytes());
        assert_ne!(k1.as_bytes(), k4.as_bytes());
    }

    #[test]
    fn invalid_argon2_params_are_rejected() {
        assert!(Argon2Params::new(1024, 0, 1).is_err());
        assert!(Argon2Params::new(1024, 1, 0).is_err());
        // Argon2 requires m_cost >= 8 * p_cost.
        assert!(Argon2Params::new(4, 1, 1).is_err());
        assert!(Argon2Params::new(8, 1, 1).is_ok());
        assert!(Argon2Params::default().validate().is_ok());
        let calibrated = Argon2Params::calibrated();
        assert!(calibrated.validate().is_ok());
        assert_eq!(calibrated.m_cost_kib, 64 * 1024);
        assert!((3..=16).contains(&calibrated.t_cost));
    }

    #[test]
    fn hkdf_is_deterministic_and_domain_separated() {
        let salt = [3u8; 32];
        let a = derive_key_hkdf(b"ikm", Some(&salt), b"safeky/v1/wrap-root").unwrap();
        let b = derive_key_hkdf(b"ikm", Some(&salt), b"safeky/v1/wrap-vault").unwrap();
        let c = derive_key_hkdf(b"ikm", Some(&salt), b"safeky/v1/wrap-root").unwrap();
        assert_eq!(a.as_bytes(), c.as_bytes());
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn subkeys_differ_by_purpose_and_context() {
        let key = SymmetricKey::from_bytes([5u8; 32]);
        let a = derive_subkey(&key, b"vault-1", "wrap-item").unwrap();
        let b = derive_subkey(&key, b"vault-2", "wrap-item").unwrap();
        let c = derive_subkey(&key, b"vault-1", "wrap-attachment").unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), c.as_bytes());
    }

    #[test]
    fn hkdf_expand_is_prefix_consistent() {
        let mut short = [0u8; 16];
        let mut long = [0u8; 64];
        assert!(hkdf_expand(b"ikm", None, b"info", &mut short).is_ok());
        assert!(hkdf_expand(b"ikm", Some(&[0u8; 32]), b"info", &mut long).is_ok());
        // Note: `None` salt means HashLen zero bytes, which is the same as an
        // all-zero salt of SHA-512 length. The first 16 bytes must match.
        assert_eq!(&short[..], &long[..16]);
    }

    #[test]
    fn salt_length_is_checked() {
        assert!(salt_from_slice(&[0u8; SALT_LEN]).is_ok());
        assert!(salt_from_slice(&[0u8; SALT_LEN - 1]).is_err());
        assert!(salt_from_slice(&[0u8; SALT_LEN + 1]).is_err());
    }

    #[test]
    fn argon2id_reference_known_answer() {
        use crate::test_support::hex_decode;

        // Generated with argon2-cffi 25.1.0 (reference Argon2 C implementation):
        // Argon2id v1.3, m=8192 KiB, t=2, p=1, salt=00..0f.
        let params = Argon2Params::new(8192, 2, 1).unwrap();
        let salt: [u8; SALT_LEN] = (0u8..16).collect::<Vec<_>>().try_into().unwrap();
        let key =
            derive_key_from_passphrase(b"correct horse battery staple", &salt, &params).unwrap();
        assert_eq!(
            key.as_bytes().as_slice(),
            hex_decode("a891dd91a3d123add6ea78ceedcc94a7f1dc1e4ca480e57e6f240a113662ea2f")
        );
    }

    #[test]
    fn hkdf_sha512_known_answer() {
        use crate::test_support::hex_decode;

        // Independent reference computation (HMAC-SHA-512 HKDF per RFC 5869).
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0u8..0x0d).collect();
        let info: Vec<u8> = (0xf0u8..0xfa).collect();
        let expected = hex_decode(
            "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb",
        );

        let key = derive_key_hkdf(&ikm, Some(&salt), &info).unwrap();
        assert_eq!(key.as_bytes().as_slice(), &expected[..32]);

        let mut out = [0u8; 42];
        hkdf_expand(&ikm, Some(&salt), &info, &mut out).unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());
    }
}
