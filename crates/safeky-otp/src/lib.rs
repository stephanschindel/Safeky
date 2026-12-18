// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 6238 TOTP / RFC 4226 HOTP generation for Safeky (M1/M2 draft).
//!
//! The OTP secret and metadata live in `safeky_model::Totp`; this crate only
//! computes codes from that model. It does not persist, log or transmit codes
//! or secrets.

#![forbid(unsafe_code)]

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use safeky_model::{Totp, TotpAlgorithm};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OtpError {
    InvalidDigits(u8),
    InvalidPeriod(u32),
    InvalidSecret,
    InvalidTimestamp,
}

impl fmt::Display for OtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDigits(digits) => {
                write!(f, "TOTP digits must be between 6 and 8, got {digits}")
            }
            Self::InvalidPeriod(period) => {
                write!(f, "TOTP period must be between 1 and 3600, got {period}")
            }
            Self::InvalidSecret => write!(f, "TOTP secret must not be empty"),
            Self::InvalidTimestamp => write!(f, "timestamp does not fit into the TOTP counter"),
        }
    }
}

impl std::error::Error for OtpError {}

fn hmac_digest(algorithm: TotpAlgorithm, secret: &[u8], counter: u64) -> Result<Vec<u8>, OtpError> {
    let message = counter.to_be_bytes();
    match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac =
                Hmac::<Sha1>::new_from_slice(secret).map_err(|_| OtpError::InvalidSecret)?;
            mac.update(&message);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha256 => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(secret).map_err(|_| OtpError::InvalidSecret)?;
            mac.update(&message);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha512 => {
            let mut mac =
                Hmac::<Sha512>::new_from_slice(secret).map_err(|_| OtpError::InvalidSecret)?;
            mac.update(&message);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

/// RFC 4226 HOTP: HMAC-based one-time password for an explicit counter.
pub fn hotp(
    secret: &[u8],
    counter: u64,
    digits: u8,
    algorithm: TotpAlgorithm,
) -> Result<String, OtpError> {
    if !(6..=8).contains(&digits) {
        return Err(OtpError::InvalidDigits(digits));
    }
    if secret.is_empty() {
        return Err(OtpError::InvalidSecret);
    }
    let digest = hmac_digest(algorithm, secret, counter)?;
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    if offset + 4 > digest.len() {
        return Err(OtpError::InvalidSecret);
    }
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulo = 10u32.pow(u32::from(digits));
    let code = binary % modulo;
    Ok(format!("{code:0width$}", width = usize::from(digits)))
}

/// RFC 6238 TOTP for a Unix timestamp in seconds.
pub fn totp_at(totp: &Totp, unix_seconds: u64) -> Result<String, OtpError> {
    if !(6..=8).contains(&totp.digits) {
        return Err(OtpError::InvalidDigits(totp.digits));
    }
    if totp.period == 0 || totp.period > 3600 {
        return Err(OtpError::InvalidPeriod(totp.period));
    }
    let period = u64::from(totp.period);
    let counter = unix_seconds / period;
    hotp(&totp.secret, counter, totp.digits, totp.algorithm)
}

/// TOTP code for the current Unix time.
pub fn totp_now(totp: &Totp) -> Result<String, OtpError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    totp_at(totp, now)
}

/// Seconds remaining until the current TOTP period ends (1..=period).
pub fn seconds_remaining(totp: &Totp, unix_seconds: u64) -> Result<u32, OtpError> {
    if totp.period == 0 || totp.period > 3600 {
        return Err(OtpError::InvalidPeriod(totp.period));
    }
    let period = u64::from(totp.period);
    let elapsed = unix_seconds % period;
    Ok((period - elapsed) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn totp(secret: &[u8], algorithm: TotpAlgorithm) -> Totp {
        Totp {
            secret: secret.to_vec(),
            algorithm,
            digits: 8,
            period: 30,
            issuer: None,
            account: None,
        }
    }

    #[test]
    fn rfc6238_sha1_test_vectors() {
        let secret = b"12345678901234567890";
        let t = totp(secret, TotpAlgorithm::Sha1);
        let vectors = [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (time, expected) in vectors {
            assert_eq!(totp_at(&t, time).unwrap(), expected, "SHA1 at {time}");
        }
    }

    #[test]
    fn rfc6238_sha256_test_vectors() {
        let secret = b"12345678901234567890123456789012";
        let t = totp(secret, TotpAlgorithm::Sha256);
        let vectors = [
            (59u64, "46119246"),
            (1_111_111_109, "68084774"),
            (1_111_111_111, "67062674"),
            (1_234_567_890, "91819424"),
            (2_000_000_000, "90698825"),
            (20_000_000_000, "77737706"),
        ];
        for (time, expected) in vectors {
            assert_eq!(totp_at(&t, time).unwrap(), expected, "SHA256 at {time}");
        }
    }

    #[test]
    fn rfc6238_sha512_test_vectors() {
        let secret = b"1234567890123456789012345678901234567890123456789012345678901234";
        let t = totp(secret, TotpAlgorithm::Sha512);
        let vectors = [
            (59u64, "90693936"),
            (1_111_111_109, "25091201"),
            (1_111_111_111, "99943326"),
            (1_234_567_890, "93441116"),
            (2_000_000_000, "38618901"),
            (20_000_000_000, "47863826"),
        ];
        for (time, expected) in vectors {
            assert_eq!(totp_at(&t, time).unwrap(), expected, "SHA512 at {time}");
        }
    }

    #[test]
    fn six_digit_codes_are_zero_padded() {
        // RFC 4226 Appendix D, counter 0, truncates to 755224 with 6 digits.
        let code = hotp(b"12345678901234567890", 0, 6, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(code, "755224");
        assert_eq!(code.len(), 6);
    }

    #[test]
    fn seconds_remaining_counts_down_within_period() {
        let t = totp(b"12345678901234567890", TotpAlgorithm::Sha1);
        assert_eq!(seconds_remaining(&t, 0).unwrap(), 30);
        assert_eq!(seconds_remaining(&t, 1).unwrap(), 29);
        assert_eq!(seconds_remaining(&t, 29).unwrap(), 1);
        assert_eq!(seconds_remaining(&t, 30).unwrap(), 30);
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        let mut t = totp(b"secret", TotpAlgorithm::Sha1);
        t.digits = 5;
        assert_eq!(totp_at(&t, 0), Err(OtpError::InvalidDigits(5)));
        let mut t = totp(b"secret", TotpAlgorithm::Sha1);
        t.period = 0;
        assert_eq!(totp_at(&t, 0), Err(OtpError::InvalidPeriod(0)));
        assert_eq!(
            hotp(b"", 0, 6, TotpAlgorithm::Sha1),
            Err(OtpError::InvalidSecret)
        );
    }
}
