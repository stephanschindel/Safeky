// SPDX-License-Identifier: GPL-3.0-or-later
//! UniFFI wrappers for TOTP/HOTP generation and parsing.

use safeky_export::format_otpauth;
use safeky_import::parse_totp;
use safeky_otp::{hotp as compute_hotp, seconds_remaining, totp_at};

use crate::convert::{
    i64_to_u64, now_secs, totp_algorithm_from_record, totp_from_record, totp_to_record,
};
use crate::error::FfiError;
use crate::records::{TotpAlgorithm, TotpCode, TotpData};

fn timestamp_or_now(unix_seconds: Option<i64>) -> Result<u64, FfiError> {
    match unix_seconds {
        Some(value) => i64_to_u64(value, "unix_seconds"),
        None => Ok(now_secs()),
    }
}

/// Compute the current TOTP code for explicit TOTP parameters.
#[uniffi::export]
pub fn generate_totp(totp: TotpData, unix_seconds: Option<i64>) -> Result<TotpCode, FfiError> {
    let timestamp = timestamp_or_now(unix_seconds)?;
    let totp = totp_from_record(&totp)?;
    let code = totp_at(&totp, timestamp)?;
    let remaining = seconds_remaining(&totp, timestamp)?;
    Ok(TotpCode {
        code,
        seconds_remaining: remaining,
    })
}

/// Parse an `otpauth://totp/...` URI or bare Base32 secret and return the
/// current code.
#[uniffi::export]
pub fn totp_code_from_uri(uri: String, unix_seconds: Option<i64>) -> Result<TotpCode, FfiError> {
    let timestamp = timestamp_or_now(unix_seconds)?;
    let totp = parse_totp(&uri).map_err(FfiError::otp)?;
    let code = totp_at(&totp, timestamp)?;
    let remaining = seconds_remaining(&totp, timestamp)?;
    Ok(TotpCode {
        code,
        seconds_remaining: remaining,
    })
}

/// Compute an RFC 4226 HOTP code for an explicit counter.
#[uniffi::export]
pub fn generate_hotp(
    secret: Vec<u8>,
    counter: i64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> Result<String, FfiError> {
    let counter = i64_to_u64(counter, "counter")?;
    let digits =
        u8::try_from(digits).map_err(|_| FfiError::invalid("digits must fit into 8 bits"))?;
    let algorithm = totp_algorithm_from_record(algorithm);
    Ok(compute_hotp(&secret, counter, digits, algorithm)?)
}

/// Parse an `otpauth://totp/...` URI or Base32 secret into TOTP parameters.
#[uniffi::export]
pub fn parse_totp_value(input: String) -> Result<TotpData, FfiError> {
    let totp = parse_totp(&input).map_err(FfiError::otp)?;
    Ok(totp_to_record(&totp))
}

/// Format TOTP parameters as an `otpauth://totp/...` URI.
#[uniffi::export]
pub fn format_totp_uri(totp: TotpData) -> Result<String, FfiError> {
    Ok(format_otpauth(&totp_from_record(&totp)?))
}
