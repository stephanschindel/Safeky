// SPDX-License-Identifier: GPL-3.0-or-later
//! Minimal Bitwarden password-protected export decryption.
//!
//! Bitwarden password-protected exports derive a 256-bit key from the export
//! password with either PBKDF2-HMAC-SHA256 (kdfType 0) or Argon2id
//! (kdfType 1), stretch it with HKDF-SHA256 into an encryption and MAC key,
//! and encrypt the export JSON with AES-256-CBC + HMAC-SHA256 EncStrings.
//!
//! This is a compatibility importer only; it never writes Bitwarden files and
//! never logs passwords, keys or plaintext.

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::ImportError;

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const MAX_PBKDF2_ITERATIONS: u64 = 2_000_000;
const MAX_ARGON2_ITERATIONS: u32 = 20;
const MAX_ARGON2_MEMORY_MIB: u32 = 512;
const MAX_ARGON2_PARALLELISM: u32 = 8;
const MAX_ARGON2_WORK_UNITS: u64 = 4_096;

fn invalid(message: impl Into<String>) -> ImportError {
    ImportError::InvalidInput(message.into())
}

fn base64_decode(input: &str) -> Result<Vec<u8>, ImportError> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    let mut padding = 0usize;
    for byte in input.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return Err(invalid(
                "invalid Base64 padding in encrypted Bitwarden export",
            ));
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(invalid(
                    "invalid Base64 character in encrypted Bitwarden export",
                ));
            }
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if bits >= 6 || (bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0) {
        return Err(invalid(
            "invalid Base64 length in encrypted Bitwarden export",
        ));
    }
    Ok(out)
}

fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(invalid(format!(
            "Bitwarden PBKDF2 iteration count {iterations} is outside supported bounds"
        )));
    }
    let prf = HmacSha256::new_from_slice(password)
        .map_err(|_| invalid("invalid PBKDF2 password length"))?;
    let mut block = Zeroizing::new([0u8; 32]);
    // First block: PRF(password, salt || INT_32_BE(1)).
    let mut first = prf.clone();
    first.update(salt);
    first.update(&1u32.to_be_bytes());
    let first = first.finalize().into_bytes();
    block.copy_from_slice(&first);
    let mut out = block.clone();
    let mut previous = first;
    for _ in 1..iterations {
        let mut mac = prf.clone();
        mac.update(&previous);
        previous = mac.finalize().into_bytes();
        for (target, byte) in out.iter_mut().zip(previous.iter()) {
            *target ^= *byte;
        }
    }
    Ok(out)
}

fn derive_bitwarden_key(
    password: &str,
    salt: &str,
    kdf_type: u64,
    iterations: u64,
    memory_mib: Option<u64>,
    parallelism: Option<u64>,
) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    match kdf_type {
        0 => pbkdf2_hmac_sha256(password.as_bytes(), salt.as_bytes(), iterations),
        1 => {
            let iterations = u32::try_from(iterations)
                .map_err(|_| invalid("Bitwarden Argon2 iteration count out of range"))?;
            let memory_mib = u32::try_from(memory_mib.unwrap_or(64))
                .map_err(|_| invalid("Bitwarden Argon2 memory out of range"))?;
            let parallelism = u32::try_from(parallelism.unwrap_or(4))
                .map_err(|_| invalid("Bitwarden Argon2 parallelism out of range"))?;
            if !(2..=MAX_ARGON2_ITERATIONS).contains(&iterations) {
                return Err(invalid(format!(
                    "Bitwarden Argon2 iteration count {iterations} is outside supported bounds"
                )));
            }
            if !(16..=MAX_ARGON2_MEMORY_MIB).contains(&memory_mib) {
                return Err(invalid(format!(
                    "Bitwarden Argon2 memory {memory_mib} MiB is outside supported bounds"
                )));
            }
            if !(1..=MAX_ARGON2_PARALLELISM).contains(&parallelism) {
                return Err(invalid(format!(
                    "Bitwarden Argon2 parallelism {parallelism} is outside supported bounds"
                )));
            }
            if u64::from(iterations).saturating_mul(u64::from(memory_mib)) > MAX_ARGON2_WORK_UNITS {
                return Err(invalid(
                    "Bitwarden Argon2 parameters exceed the resource budget",
                ));
            }
            // Bitwarden hashes the base64 salt string with SHA-256 first.
            let salt_hash = Sha256::digest(salt.as_bytes());
            let params = Params::new(memory_mib * 1024, iterations, parallelism, Some(32))
                .map_err(|_| invalid("invalid Bitwarden Argon2 parameters"))?;
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let mut out = Zeroizing::new([0u8; 32]);
            argon
                .hash_password_into(password.as_bytes(), &salt_hash, out.as_mut())
                .map_err(|_| invalid("Bitwarden Argon2 key derivation failed"))?;
            Ok(out)
        }
        other => Err(invalid(format!("unsupported Bitwarden KDF type {other}"))),
    }
}

type StretchedKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn stretch_key(key: &[u8; 32]) -> Result<StretchedKeys, ImportError> {
    let hkdf = Hkdf::<Sha256>::new(None, key);
    let mut enc = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"enc", enc.as_mut())
        .map_err(|_| invalid("Bitwarden HKDF expansion failed"))?;
    hkdf.expand(b"mac", mac.as_mut())
        .map_err(|_| invalid("Bitwarden HKDF expansion failed"))?;
    Ok((enc, mac))
}

fn decrypt_enc_string(
    encrypted: &str,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let (kind, rest) = encrypted
        .split_once('.')
        .ok_or_else(|| invalid("invalid Bitwarden EncString"))?;
    if kind != "2" {
        return Err(invalid(format!(
            "unsupported Bitwarden EncString type {kind:?}"
        )));
    }
    let parts: Vec<&str> = rest.split('|').collect();
    if parts.len() != 3 {
        return Err(invalid("invalid Bitwarden EncString layout"));
    }
    let iv = base64_decode(parts[0])?;
    let ciphertext = base64_decode(parts[1])?;
    let tag = base64_decode(parts[2])?;
    if iv.len() != 16 || tag.len() != 32 || ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(invalid("invalid Bitwarden EncString lengths"));
    }

    // HMAC-SHA256 over IV || ciphertext, compared in constant time.
    let mut mac =
        HmacSha256::new_from_slice(mac_key).map_err(|_| invalid("invalid Bitwarden MAC key"))?;
    mac.update(&iv);
    mac.update(&ciphertext);
    mac.verify_slice(&tag).map_err(|_| {
        invalid(
            "encrypted Bitwarden export authentication failed (wrong password or corrupted file)",
        )
    })?;

    let iv_array: [u8; 16] = iv
        .as_slice()
        .try_into()
        .map_err(|_| invalid("invalid Bitwarden EncString IV length"))?;
    let decryptor = Aes256CbcDec::new(enc_key.into(), (&iv_array).into());
    let plaintext = decryptor
        .decrypt_padded_vec::<Pkcs7>(&ciphertext)
        .map_err(|_| invalid("encrypted Bitwarden export could not be decrypted"))?;
    Ok(Zeroizing::new(plaintext))
}

/// Decrypt the `data` payload of a password-protected Bitwarden JSON export.
pub(crate) fn decrypt_password_protected_export(
    value: &serde_json::Value,
    password: &str,
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    if password.is_empty() {
        return Err(invalid(
            "encrypted Bitwarden export requires the export password",
        ));
    }
    let get_u64 = |key: &str| -> Result<u64, ImportError> {
        value
            .get(key)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| invalid(format!("encrypted Bitwarden export is missing {key}")))
    };
    let get_str = |key: &str| -> Result<&str, ImportError> {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid(format!("encrypted Bitwarden export is missing {key}")))
    };
    let salt = get_str("salt")?;
    let kdf_type = get_u64("kdfType")?;
    let iterations = get_u64("kdfIterations")?;
    let memory = value.get("kdfMemory").and_then(serde_json::Value::as_u64);
    let parallelism = value
        .get("kdfParallelism")
        .and_then(serde_json::Value::as_u64);
    let data = get_str("data")?;
    let validation = get_str("encKeyValidation_DO_NOT_EDIT")?;

    let master_key =
        derive_bitwarden_key(password, salt, kdf_type, iterations, memory, parallelism)?;
    let (enc_key, mac_key) = stretch_key(&master_key)?;

    let validation_plain = decrypt_enc_string(validation, &enc_key, &mac_key)?;
    let validation_text = std::str::from_utf8(&validation_plain)
        .map_err(|_| invalid("encrypted Bitwarden key validation is not UTF-8"))?;
    if validation_text.trim().is_empty() {
        return Err(invalid("encrypted Bitwarden key validation is empty"));
    }

    let data_plain = decrypt_enc_string(data, &enc_key, &mac_key)?;
    Ok(data_plain)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn encrypted_export_fixture(
        password: &str,
        payload: &str,
        kdf_type: u64,
    ) -> serde_json::Value {
        encrypted_export(password, payload, kdf_type)
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn encrypt_enc_string(plaintext: &[u8], enc_key: &[u8; 32], mac_key: &[u8; 32]) -> String {
        use cbc::cipher::BlockModeEncrypt;
        type Aes256CbcEnc = cbc::Encryptor<Aes256>;
        let iv = [7u8; 16];
        let encryptor = Aes256CbcEnc::new(enc_key.into(), (&iv).into());
        let ciphertext = encryptor.encrypt_padded_vec::<Pkcs7>(plaintext);
        let mut mac = HmacSha256::new_from_slice(mac_key).unwrap();
        mac.update(&iv);
        mac.update(&ciphertext);
        let tag = mac.finalize().into_bytes();
        format!(
            "2.{}|{}|{}",
            base64_encode(&iv),
            base64_encode(&ciphertext),
            base64_encode(&tag)
        )
    }

    fn encrypted_export(password: &str, payload: &str, kdf_type: u64) -> serde_json::Value {
        let salt = "c2FsdC1mb3ItdGVzdHM=";
        let (iterations, memory, parallelism) = if kdf_type == 0 {
            (5000, None, None)
        } else {
            (2, Some(16), Some(1))
        };
        let master =
            derive_bitwarden_key(password, salt, kdf_type, iterations, memory, parallelism)
                .unwrap();
        let (enc_key, mac_key) = stretch_key(&master).unwrap();
        let validation =
            encrypt_enc_string(b"123e4567-e89b-12d3-a456-426614174000", &enc_key, &mac_key);
        let data = encrypt_enc_string(payload.as_bytes(), &enc_key, &mac_key);
        serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": salt,
            "kdfType": kdf_type,
            "kdfIterations": iterations,
            "kdfMemory": memory,
            "kdfParallelism": parallelism,
            "encKeyValidation_DO_NOT_EDIT": validation,
            "data": data,
        })
    }

    #[test]
    fn decrypts_pbkdf2_and_argon2_password_protected_exports() {
        let payload =
            r#"{"encrypted":false,"folders":[],"items":[{"type":2,"name":"Note","notes":"x"}]}"#;
        for kdf in [0u64, 1] {
            let value = encrypted_export("export-pass-123", payload, kdf);
            let plain = decrypt_password_protected_export(&value, "export-pass-123").unwrap();
            assert_eq!(std::str::from_utf8(&plain).unwrap(), payload);
            assert!(decrypt_password_protected_export(&value, "wrong").is_err());
        }
    }

    #[test]
    fn rejects_unsafe_kdf_parameters_and_bad_payloads() {
        let payload = r#"{"items":[]}"#;
        let mut value = encrypted_export("pw", payload, 0);
        value["kdfIterations"] = serde_json::json!(999_999_999u64);
        assert!(decrypt_password_protected_export(&value, "pw").is_err());

        let mut value = encrypted_export("pw", payload, 0);
        let data = value["data"].as_str().unwrap().to_owned();
        value["data"] = serde_json::json!(format!("{}x", &data[..data.len() - 1]));
        assert!(decrypt_password_protected_export(&value, "pw").is_err());

        let mut value = encrypted_export("pw", payload, 0);
        value["data"] = serde_json::json!("1.abc|def");
        assert!(decrypt_password_protected_export(&value, "pw").is_err());
    }
}
