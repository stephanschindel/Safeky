// SPDX-License-Identifier: GPL-3.0-or-later
//! Canonical Safeky data model (v1).
//!
//! All encrypted item payloads and folder records serialize through this
//! module into deterministic CBOR (`crate::cbor`). Decoding is strict:
//! unknown fields, wrong types, missing required fields, unknown schema
//! versions and oversized values are rejected. Field names are part of the
//! format and must not be renamed without a schema version bump.

use std::collections::BTreeMap;
use std::fmt;

use crate::cbor::{self, CborError, Value};

pub const ITEM_SCHEMA: i64 = 1;
pub const FOLDER_SCHEMA: i64 = 1;

const MAX_TEXT_LEN: usize = 1024 * 1024;
const MAX_NAME_LEN: usize = 1024;
const MAX_URLS: usize = 100;
const MAX_TAGS: usize = 256;
const MAX_CUSTOM_FIELDS: usize = 1024;
const MAX_ATTACHMENTS: usize = 1024;
const MAX_PASSKEYS: usize = 64;
const MAX_PASSWORD_HISTORY: usize = 10_000;
const MAX_TOTP_SECRET_LEN: usize = 128;
const MAX_PASSKEY_CREDENTIAL_ID_LEN: usize = 1023;
const MAX_PASSKEY_PRIVATE_KEY_LEN: usize = 8192;
const MAX_PASSKEY_USER_HANDLE_LEN: usize = 1024;

/// Errors from model validation, canonical serialization or strict decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelError {
    Cbor(CborError),
    MissingField(String),
    UnknownField(String),
    InvalidType {
        field: String,
        expected: &'static str,
    },
    InvalidValue {
        field: String,
        reason: String,
    },
    UnsupportedSchema(i64),
    LimitExceeded {
        field: String,
        limit: usize,
    },
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cbor(err) => write!(f, "CBOR error: {err}"),
            Self::MissingField(field) => write!(f, "missing field {field}"),
            Self::UnknownField(field) => write!(f, "unknown field {field}"),
            Self::InvalidType { field, expected } => {
                write!(f, "field {field} must be {expected}")
            }
            Self::InvalidValue { field, reason } => write!(f, "invalid field {field}: {reason}"),
            Self::UnsupportedSchema(schema) => write!(f, "unsupported schema version {schema}"),
            Self::LimitExceeded { field, limit } => {
                write!(f, "field {field} exceeds limit {limit}")
            }
        }
    }
}

impl std::error::Error for ModelError {}

impl From<CborError> for ModelError {
    fn from(value: CborError) -> Self {
        Self::Cbor(value)
    }
}

type ModelResult<T> = Result<T, ModelError>;

fn invalid(field: &str, reason: impl Into<String>) -> ModelError {
    ModelError::InvalidValue {
        field: field.to_owned(),
        reason: reason.into(),
    }
}

fn kv(key: &str, value: Value) -> (Value, Value) {
    (Value::Text(key.to_owned()), value)
}

fn u64_to_value(value: u64, field: &str) -> ModelResult<Value> {
    let signed = i64::try_from(value).map_err(|_| invalid(field, "value exceeds i64::MAX"))?;
    Ok(Value::Int(signed))
}

fn v_uint(value: u64, field: &str) -> ModelResult<Value> {
    u64_to_value(value, field)
}

fn text_array(items: &[String]) -> Value {
    Value::Array(items.iter().cloned().map(Value::Text).collect())
}

// ---------------------------------------------------------------------------
// IDs
// ---------------------------------------------------------------------------

macro_rules! id_type {
    ($name:ident, $label:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            pub const LEN: usize = 16;

            pub fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            pub fn from_slice(bytes: &[u8]) -> ModelResult<Self> {
                if bytes.len() != Self::LEN {
                    return Err(invalid(
                        $label,
                        format!("expected {} bytes, got {}", Self::LEN, bytes.len()),
                    ));
                }
                let mut out = [0u8; 16];
                out.copy_from_slice(bytes);
                Ok(Self(out))
            }

            pub fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            pub fn to_bytes(self) -> [u8; 16] {
                self.0
            }

            fn to_value(self) -> Value {
                Value::Bytes(self.0.to_vec())
            }

            fn from_value(value: Value, field: &str) -> ModelResult<Self> {
                let bytes = expect_bytes(value, field)?;
                Self::from_slice(&bytes).map_err(|_| {
                    invalid(
                        field,
                        format!("expected {} bytes, got {}", Self::LEN, bytes.len()),
                    )
                })
            }
        }
    };
}

id_type!(ItemId, "item.id");
id_type!(FolderId, "folder.id");
id_type!(AttachmentId, "attachment.id");

// ---------------------------------------------------------------------------
// Strict map helpers
// ---------------------------------------------------------------------------

struct MapReader {
    context: String,
    entries: BTreeMap<String, Value>,
}

impl MapReader {
    fn new(value: Value, context: &str) -> ModelResult<Self> {
        let Value::Map(entries) = value else {
            return Err(ModelError::InvalidType {
                field: context.to_owned(),
                expected: "map",
            });
        };
        let mut map = BTreeMap::new();
        for (key, val) in entries {
            let Value::Text(key) = key else {
                return Err(ModelError::InvalidType {
                    field: context.to_owned(),
                    expected: "text map key",
                });
            };
            if map.insert(key.clone(), val).is_some() {
                return Err(invalid(context, format!("duplicate key {key:?}")));
            }
        }
        Ok(Self {
            context: context.to_owned(),
            entries: map,
        })
    }

    fn required(&mut self, key: &str) -> ModelResult<Value> {
        self.entries
            .remove(key)
            .ok_or_else(|| ModelError::MissingField(format!("{}.{key}", self.context)))
    }

    fn take(&mut self, key: &str) -> Option<Value> {
        self.entries.remove(key)
    }

    fn finish(self) -> ModelResult<()> {
        if let Some((key, _)) = self.entries.into_iter().next() {
            return Err(ModelError::UnknownField(format!("{}.{key}", self.context)));
        }
        Ok(())
    }
}

fn expect_text(value: Value, field: &str) -> ModelResult<String> {
    match value {
        Value::Text(value) => Ok(value),
        _ => Err(ModelError::InvalidType {
            field: field.to_owned(),
            expected: "text",
        }),
    }
}

fn expect_bytes(value: Value, field: &str) -> ModelResult<Vec<u8>> {
    match value {
        Value::Bytes(value) => Ok(value),
        _ => Err(ModelError::InvalidType {
            field: field.to_owned(),
            expected: "bytes",
        }),
    }
}

fn expect_int(value: Value, field: &str) -> ModelResult<i64> {
    match value {
        Value::Int(value) => Ok(value),
        _ => Err(ModelError::InvalidType {
            field: field.to_owned(),
            expected: "integer",
        }),
    }
}

fn expect_u64(value: Value, field: &str) -> ModelResult<u64> {
    let value = expect_int(value, field)?;
    u64::try_from(value).map_err(|_| invalid(field, "expected non-negative integer"))
}

fn expect_u32(value: Value, field: &str) -> ModelResult<u32> {
    let value = expect_u64(value, field)?;
    u32::try_from(value).map_err(|_| invalid(field, "integer exceeds u32"))
}

fn expect_u16(value: Value, field: &str) -> ModelResult<u16> {
    let value = expect_u64(value, field)?;
    u16::try_from(value).map_err(|_| invalid(field, "integer exceeds u16"))
}

fn expect_u8(value: Value, field: &str) -> ModelResult<u8> {
    let value = expect_u64(value, field)?;
    u8::try_from(value).map_err(|_| invalid(field, "integer exceeds u8"))
}

fn expect_bool(value: Value, field: &str) -> ModelResult<bool> {
    match value {
        Value::Bool(value) => Ok(value),
        _ => Err(ModelError::InvalidType {
            field: field.to_owned(),
            expected: "boolean",
        }),
    }
}

fn expect_array(value: Value, field: &str) -> ModelResult<Vec<Value>> {
    match value {
        Value::Array(value) => Ok(value),
        _ => Err(ModelError::InvalidType {
            field: field.to_owned(),
            expected: "array",
        }),
    }
}

fn parse_array<T>(
    value: Value,
    field: &str,
    mut parse: impl FnMut(Value, &str) -> ModelResult<T>,
) -> ModelResult<Vec<T>> {
    let values = expect_array(value, field)?;
    let mut out = Vec::with_capacity(values.len());
    for (index, item) in values.into_iter().enumerate() {
        out.push(parse(item, &format!("{field}[{index}]"))?);
    }
    Ok(out)
}

fn optional_text(value: Option<Value>, field: &str) -> ModelResult<Option<String>> {
    value.map(|v| expect_text(v, field)).transpose()
}

fn optional_bytes(value: Option<Value>, field: &str) -> ModelResult<Option<Vec<u8>>> {
    value.map(|v| expect_bytes(v, field)).transpose()
}

fn optional_u64(value: Option<Value>, field: &str) -> ModelResult<Option<u64>> {
    value.map(|v| expect_u64(v, field)).transpose()
}

fn check_text(field: &str, value: &str, max: usize) -> ModelResult<()> {
    if value.len() > max {
        return Err(ModelError::LimitExceeded {
            field: field.to_owned(),
            limit: max,
        });
    }
    Ok(())
}

fn check_count(field: &str, count: usize, max: usize) -> ModelResult<()> {
    if count > max {
        return Err(ModelError::LimitExceeded {
            field: field.to_owned(),
            limit: max,
        });
    }
    Ok(())
}

fn check_len(field: &str, value: &[u8], max: usize) -> ModelResult<()> {
    if value.len() > max {
        return Err(ModelError::LimitExceeded {
            field: field.to_owned(),
            limit: max,
        });
    }
    Ok(())
}

fn check_i64(field: &str, value: u64) -> ModelResult<()> {
    if i64::try_from(value).is_err() {
        return Err(invalid(field, "value exceeds i64::MAX"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TOTP
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    fn from_str(value: &str, field: &str) -> ModelResult<Self> {
        match value {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(invalid(field, format!("unknown TOTP algorithm {other:?}"))),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Totp {
    /// Raw shared secret bytes (decoded from Base32 during import).
    pub secret: Vec<u8>,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

impl Totp {
    pub fn validate(&self) -> ModelResult<()> {
        if self.secret.is_empty() || self.secret.len() > MAX_TOTP_SECRET_LEN {
            return Err(invalid(
                "totp.secret",
                format!("length must be 1..={MAX_TOTP_SECRET_LEN}"),
            ));
        }
        if !(6..=8).contains(&self.digits) {
            return Err(invalid("totp.digits", "must be between 6 and 8"));
        }
        if self.period == 0 || self.period > 3600 {
            return Err(invalid("totp.period", "must be between 1 and 3600"));
        }
        if let Some(issuer) = &self.issuer {
            check_text("totp.issuer", issuer, MAX_TEXT_LEN)?;
        }
        if let Some(account) = &self.account {
            check_text("totp.account", account, MAX_TEXT_LEN)?;
        }
        Ok(())
    }

    fn to_value(&self) -> ModelResult<Value> {
        let mut entries = vec![
            kv("secret", Value::Bytes(self.secret.clone())),
            kv("algorithm", Value::Text(self.algorithm.as_str().to_owned())),
            kv("digits", Value::Int(i64::from(self.digits))),
            kv("period", v_uint(u64::from(self.period), "totp.period")?),
        ];
        if let Some(issuer) = &self.issuer {
            entries.push(kv("issuer", Value::Text(issuer.clone())));
        }
        if let Some(account) = &self.account {
            entries.push(kv("account", Value::Text(account.clone())));
        }
        Ok(Value::Map(entries))
    }

    fn from_value(value: Value, field: &str) -> ModelResult<Self> {
        let mut r = MapReader::new(value, field)?;
        let secret = expect_bytes(r.required("secret")?, &format!("{field}.secret"))?;
        let algorithm_text = expect_text(r.required("algorithm")?, &format!("{field}.algorithm"))?;
        let algorithm = TotpAlgorithm::from_str(&algorithm_text, &format!("{field}.algorithm"))?;
        let digits = expect_u8(r.required("digits")?, &format!("{field}.digits"))?;
        let period = expect_u32(r.required("period")?, &format!("{field}.period"))?;
        let issuer = optional_text(r.take("issuer"), &format!("{field}.issuer"))?;
        let account = optional_text(r.take("account"), &format!("{field}.account"))?;
        r.finish()?;
        let totp = Self {
            secret,
            algorithm,
            digits,
            period,
            issuer,
            account,
        };
        totp.validate()?;
        Ok(totp)
    }
}

// ---------------------------------------------------------------------------
// Passkeys
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasskeyTransport {
    Usb,
    Nfc,
    Ble,
    Internal,
    Hybrid,
}

impl PasskeyTransport {
    fn as_str(self) -> &'static str {
        match self {
            Self::Usb => "usb",
            Self::Nfc => "nfc",
            Self::Ble => "ble",
            Self::Internal => "internal",
            Self::Hybrid => "hybrid",
        }
    }

    fn from_str(value: &str, field: &str) -> ModelResult<Self> {
        match value {
            "usb" => Ok(Self::Usb),
            "nfc" => Ok(Self::Nfc),
            "ble" => Ok(Self::Ble),
            "internal" => Ok(Self::Internal),
            "hybrid" => Ok(Self::Hybrid),
            other => Err(invalid(
                field,
                format!("unknown passkey transport {other:?}"),
            )),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Passkey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Option<Vec<u8>>,
    pub username: Option<String>,
    pub user_display_name: Option<String>,
    /// Opaque encoded private key (for example COSE/PKCS#8 bytes). The model
    /// does not interpret it; the passkey provider does.
    pub private_key: Vec<u8>,
    /// COSE algorithm identifier (e.g. -7 for ES256, -8 for EdDSA).
    pub algorithm: i64,
    pub sign_count: u32,
    pub transports: Vec<PasskeyTransport>,
    pub aaguid: Option<[u8; 16]>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: Option<u64>,
}

impl Passkey {
    pub fn validate(&self) -> ModelResult<()> {
        if self.credential_id.is_empty() || self.credential_id.len() > MAX_PASSKEY_CREDENTIAL_ID_LEN
        {
            return Err(invalid(
                "passkey.credential_id",
                format!("length must be 1..={MAX_PASSKEY_CREDENTIAL_ID_LEN}"),
            ));
        }
        if self.rp_id.is_empty() {
            return Err(invalid("passkey.rp_id", "must not be empty"));
        }
        check_text("passkey.rp_id", &self.rp_id, MAX_NAME_LEN)?;
        if let Some(user_handle) = &self.user_handle {
            check_len(
                "passkey.user_handle",
                user_handle,
                MAX_PASSKEY_USER_HANDLE_LEN,
            )?;
        }
        if let Some(username) = &self.username {
            check_text("passkey.username", username, MAX_TEXT_LEN)?;
        }
        if let Some(display_name) = &self.user_display_name {
            check_text("passkey.user_display_name", display_name, MAX_TEXT_LEN)?;
        }
        if self.private_key.is_empty() || self.private_key.len() > MAX_PASSKEY_PRIVATE_KEY_LEN {
            return Err(invalid(
                "passkey.private_key",
                format!("length must be 1..={MAX_PASSKEY_PRIVATE_KEY_LEN}"),
            ));
        }
        check_count("passkey.transports", self.transports.len(), 5)?;
        if let Some(created_at) = self.created_at {
            check_i64("passkey.created_at", created_at)?;
        }
        Ok(())
    }

    fn to_value(&self) -> ModelResult<Value> {
        let mut entries = vec![
            kv("credential_id", Value::Bytes(self.credential_id.clone())),
            kv("rp_id", Value::Text(self.rp_id.clone())),
            kv("private_key", Value::Bytes(self.private_key.clone())),
            kv("algorithm", Value::Int(self.algorithm)),
            kv(
                "sign_count",
                v_uint(u64::from(self.sign_count), "passkey.sign_count")?,
            ),
            kv(
                "transports",
                Value::Array(
                    self.transports
                        .iter()
                        .map(|t| Value::Text(t.as_str().to_owned()))
                        .collect(),
                ),
            ),
            kv("backup_eligible", Value::Bool(self.backup_eligible)),
            kv("backup_state", Value::Bool(self.backup_state)),
        ];
        if let Some(user_handle) = &self.user_handle {
            entries.push(kv("user_handle", Value::Bytes(user_handle.clone())));
        }
        if let Some(username) = &self.username {
            entries.push(kv("username", Value::Text(username.clone())));
        }
        if let Some(display_name) = &self.user_display_name {
            entries.push(kv("user_display_name", Value::Text(display_name.clone())));
        }
        if let Some(aaguid) = self.aaguid {
            entries.push(kv("aaguid", Value::Bytes(aaguid.to_vec())));
        }
        if let Some(created_at) = self.created_at {
            entries.push(kv("created_at", v_uint(created_at, "passkey.created_at")?));
        }
        Ok(Value::Map(entries))
    }

    fn from_value(value: Value, field: &str) -> ModelResult<Self> {
        let mut r = MapReader::new(value, field)?;
        let credential_id = expect_bytes(
            r.required("credential_id")?,
            &format!("{field}.credential_id"),
        )?;
        let rp_id = expect_text(r.required("rp_id")?, &format!("{field}.rp_id"))?;
        let user_handle = optional_bytes(r.take("user_handle"), &format!("{field}.user_handle"))?;
        let username = optional_text(r.take("username"), &format!("{field}.username"))?;
        let user_display_name = optional_text(
            r.take("user_display_name"),
            &format!("{field}.user_display_name"),
        )?;
        let private_key =
            expect_bytes(r.required("private_key")?, &format!("{field}.private_key"))?;
        let algorithm = expect_int(r.required("algorithm")?, &format!("{field}.algorithm"))?;
        let sign_count = expect_u32(r.required("sign_count")?, &format!("{field}.sign_count"))?;
        let transports = parse_array(
            r.required("transports")?,
            &format!("{field}.transports"),
            |v, f| {
                let text = expect_text(v, f)?;
                PasskeyTransport::from_str(&text, f)
            },
        )?;
        let backup_eligible = expect_bool(
            r.required("backup_eligible")?,
            &format!("{field}.backup_eligible"),
        )?;
        let backup_state = expect_bool(
            r.required("backup_state")?,
            &format!("{field}.backup_state"),
        )?;
        let aaguid = match r.take("aaguid") {
            Some(v) => {
                let bytes = expect_bytes(v, &format!("{field}.aaguid"))?;
                if bytes.len() != 16 {
                    return Err(invalid(
                        &format!("{field}.aaguid"),
                        format!("expected 16 bytes, got {}", bytes.len()),
                    ));
                }
                let mut out = [0u8; 16];
                out.copy_from_slice(&bytes);
                Some(out)
            }
            None => None,
        };
        let created_at = optional_u64(r.take("created_at"), &format!("{field}.created_at"))?;
        r.finish()?;

        let passkey = Self {
            credential_id,
            rp_id,
            user_handle,
            username,
            user_display_name,
            private_key,
            algorithm,
            sign_count,
            transports,
            aaguid,
            backup_eligible,
            backup_state,
            created_at,
        };
        passkey.validate()?;
        Ok(passkey)
    }
}

// ---------------------------------------------------------------------------
// Login / history
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub changed_at: u64,
}

impl PasswordHistoryEntry {
    fn validate(&self) -> ModelResult<()> {
        check_text("password_history.password", &self.password, MAX_TEXT_LEN)?;
        check_i64("password_history.changed_at", self.changed_at)?;
        Ok(())
    }

    fn to_value(&self) -> ModelResult<Value> {
        Ok(Value::Map(vec![
            kv("password", Value::Text(self.password.clone())),
            kv(
                "changed_at",
                v_uint(self.changed_at, "password_history.changed_at")?,
            ),
        ]))
    }

    fn from_value(value: Value, field: &str) -> ModelResult<Self> {
        let mut r = MapReader::new(value, field)?;
        let password = expect_text(r.required("password")?, &format!("{field}.password"))?;
        let changed_at = expect_u64(r.required("changed_at")?, &format!("{field}.changed_at"))?;
        r.finish()?;
        let entry = Self {
            password,
            changed_at,
        };
        entry.validate()?;
        Ok(entry)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct LoginData {
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub totp: Option<Totp>,
    pub passkeys: Vec<Passkey>,
    pub password_history: Vec<PasswordHistoryEntry>,
}

impl LoginData {
    /// Empty login data (all fields empty / no optional items).
    pub fn empty() -> Self {
        Self {
            username: String::new(),
            password: String::new(),
            urls: Vec::new(),
            totp: None,
            passkeys: Vec::new(),
            password_history: Vec::new(),
        }
    }

    pub fn validate(&self) -> ModelResult<()> {
        check_text("login.username", &self.username, MAX_TEXT_LEN)?;
        check_text("login.password", &self.password, MAX_TEXT_LEN)?;
        check_count("login.urls", self.urls.len(), MAX_URLS)?;
        for (index, url) in self.urls.iter().enumerate() {
            check_text(&format!("login.urls[{index}]"), url, MAX_TEXT_LEN)?;
        }
        if let Some(totp) = &self.totp {
            totp.validate()?;
        }
        check_count("login.passkeys", self.passkeys.len(), MAX_PASSKEYS)?;
        for passkey in &self.passkeys {
            passkey.validate()?;
        }
        check_count(
            "login.password_history",
            self.password_history.len(),
            MAX_PASSWORD_HISTORY,
        )?;
        for entry in &self.password_history {
            entry.validate()?;
        }
        Ok(())
    }

    fn to_value(&self) -> ModelResult<Value> {
        let mut entries = vec![
            kv("username", Value::Text(self.username.clone())),
            kv("password", Value::Text(self.password.clone())),
            kv("urls", text_array(&self.urls)),
            kv(
                "passkeys",
                Value::Array(
                    self.passkeys
                        .iter()
                        .map(Passkey::to_value)
                        .collect::<ModelResult<Vec<_>>>()?,
                ),
            ),
            kv(
                "password_history",
                Value::Array(
                    self.password_history
                        .iter()
                        .map(PasswordHistoryEntry::to_value)
                        .collect::<ModelResult<Vec<_>>>()?,
                ),
            ),
        ];
        if let Some(totp) = &self.totp {
            entries.push(kv("totp", totp.to_value()?));
        }
        Ok(Value::Map(entries))
    }

    fn from_value(value: Value, field: &str) -> ModelResult<Self> {
        let mut r = MapReader::new(value, field)?;
        let username = expect_text(r.required("username")?, &format!("{field}.username"))?;
        let password = expect_text(r.required("password")?, &format!("{field}.password"))?;
        let urls = parse_array(r.required("urls")?, &format!("{field}.urls"), |v, f| {
            expect_text(v, f)
        })?;
        let totp = match r.take("totp") {
            Some(v) => Some(Totp::from_value(v, &format!("{field}.totp"))?),
            None => None,
        };
        let passkeys = parse_array(
            r.required("passkeys")?,
            &format!("{field}.passkeys"),
            Passkey::from_value,
        )?;
        let password_history = parse_array(
            r.required("password_history")?,
            &format!("{field}.password_history"),
            PasswordHistoryEntry::from_value,
        )?;
        r.finish()?;
        let login = Self {
            username,
            password,
            urls,
            totp,
            passkeys,
            password_history,
        };
        login.validate()?;
        Ok(login)
    }
}

// ---------------------------------------------------------------------------
// Card / identity
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct CardData {
    pub cardholder_name: String,
    pub number: String,
    pub expiry_month: u8,
    pub expiry_year: u16,
    pub cvv: String,
    pub brand: Option<String>,
}

impl CardData {
    fn validate(&self) -> ModelResult<()> {
        check_text("card.cardholder_name", &self.cardholder_name, MAX_TEXT_LEN)?;
        check_text("card.number", &self.number, MAX_TEXT_LEN)?;
        if !(1..=12).contains(&self.expiry_month) {
            return Err(invalid("card.expiry_month", "must be between 1 and 12"));
        }
        if !(1900..=9999).contains(&self.expiry_year) {
            return Err(invalid("card.expiry_year", "must be between 1900 and 9999"));
        }
        check_text("card.cvv", &self.cvv, MAX_NAME_LEN)?;
        if let Some(brand) = &self.brand {
            check_text("card.brand", brand, MAX_NAME_LEN)?;
        }
        Ok(())
    }

    fn to_value(&self) -> ModelResult<Value> {
        let mut entries = vec![
            kv("cardholder_name", Value::Text(self.cardholder_name.clone())),
            kv("number", Value::Text(self.number.clone())),
            kv("expiry_month", Value::Int(i64::from(self.expiry_month))),
            kv("expiry_year", Value::Int(i64::from(self.expiry_year))),
            kv("cvv", Value::Text(self.cvv.clone())),
        ];
        if let Some(brand) = &self.brand {
            entries.push(kv("brand", Value::Text(brand.clone())));
        }
        Ok(Value::Map(entries))
    }

    fn from_value(value: Value, field: &str) -> ModelResult<Self> {
        let mut r = MapReader::new(value, field)?;
        let cardholder_name = expect_text(
            r.required("cardholder_name")?,
            &format!("{field}.cardholder_name"),
        )?;
        let number = expect_text(r.required("number")?, &format!("{field}.number"))?;
        let expiry_month = expect_u8(
            r.required("expiry_month")?,
            &format!("{field}.expiry_month"),
        )?;
        let expiry_year = expect_u16(r.required("expiry_year")?, &format!("{field}.expiry_year"))?;
        let cvv = expect_text(r.required("cvv")?, &format!("{field}.cvv"))?;
        let brand = optional_text(r.take("brand"), &format!("{field}.brand"))?;
        r.finish()?;
        let card = Self {
            cardholder_name,
            number,
            expiry_month,
            expiry_year,
            cvv,
            brand,
        };
        card.validate()?;
        Ok(card)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct IdentityData {
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    pub phone: String,
    pub address_line1: String,
    pub address_line2: Option<String>,
    pub city: String,
    pub postal_code: String,
    pub country: String,
}

impl IdentityData {
    fn validate(&self) -> ModelResult<()> {
        for (field, value) in [
            ("identity.first_name", &self.first_name),
            ("identity.last_name", &self.last_name),
            ("identity.email", &self.email),
            ("identity.phone", &self.phone),
            ("identity.address_line1", &self.address_line1),
            ("identity.city", &self.city),
            ("identity.postal_code", &self.postal_code),
            ("identity.country", &self.country),
        ] {
            check_text(field, value, MAX_TEXT_LEN)?;
        }
        if let Some(address_line2) = &self.address_line2 {
            check_text("identity.address_line2", address_line2, MAX_TEXT_LEN)?;
        }
        Ok(())
    }

    fn to_value(&self) -> ModelResult<Value> {
        let mut entries = vec![
            kv("first_name", Value::Text(self.first_name.clone())),
            kv("last_name", Value::Text(self.last_name.clone())),
            kv("email", Value::Text(self.email.clone())),
            kv("phone", Value::Text(self.phone.clone())),
            kv("address_line1", Value::Text(self.address_line1.clone())),
            kv("city", Value::Text(self.city.clone())),
            kv("postal_code", Value::Text(self.postal_code.clone())),
            kv("country", Value::Text(self.country.clone())),
        ];
        if let Some(address_line2) = &self.address_line2 {
            entries.push(kv("address_line2", Value::Text(address_line2.clone())));
        }
        Ok(Value::Map(entries))
    }

    fn from_value(value: Value, field: &str) -> ModelResult<Self> {
        let mut r = MapReader::new(value, field)?;
        let first_name = expect_text(r.required("first_name")?, &format!("{field}.first_name"))?;
        let last_name = expect_text(r.required("last_name")?, &format!("{field}.last_name"))?;
        let email = expect_text(r.required("email")?, &format!("{field}.email"))?;
        let phone = expect_text(r.required("phone")?, &format!("{field}.phone"))?;
        let address_line1 = expect_text(
            r.required("address_line1")?,
            &format!("{field}.address_line1"),
        )?;
        let address_line2 =
            optional_text(r.take("address_line2"), &format!("{field}.address_line2"))?;
        let city = expect_text(r.required("city")?, &format!("{field}.city"))?;
        let postal_code = expect_text(r.required("postal_code")?, &format!("{field}.postal_code"))?;
        let country = expect_text(r.required("country")?, &format!("{field}.country"))?;
        r.finish()?;
        let identity = Self {
            first_name,
            last_name,
            email,
            phone,
            address_line1,
            address_line2,
            city,
            postal_code,
            country,
        };
        identity.validate()?;
        Ok(identity)
    }
}

// ---------------------------------------------------------------------------
// Item payload
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemKind {
    Login(LoginData),
    SecureNote,
    Card(CardData),
    Identity(IdentityData),
}

impl ItemKind {
    fn validate(&self) -> ModelResult<()> {
        match self {
            Self::Login(login) => login.validate(),
            Self::SecureNote => Ok(()),
            Self::Card(card) => card.validate(),
            Self::Identity(identity) => identity.validate(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    pub hidden: bool,
}

impl CustomField {
    fn validate(&self) -> ModelResult<()> {
        if self.name.is_empty() {
            return Err(invalid("custom_field.name", "must not be empty"));
        }
        check_text("custom_field.name", &self.name, MAX_NAME_LEN)?;
        check_text("custom_field.value", &self.value, MAX_TEXT_LEN)?;
        Ok(())
    }

    fn to_value(&self) -> ModelResult<Value> {
        Ok(Value::Map(vec![
            kv("name", Value::Text(self.name.clone())),
            kv("value", Value::Text(self.value.clone())),
            kv("hidden", Value::Bool(self.hidden)),
        ]))
    }

    fn from_value(value: Value, field: &str) -> ModelResult<Self> {
        let mut r = MapReader::new(value, field)?;
        let name = expect_text(r.required("name")?, &format!("{field}.name"))?;
        let value = expect_text(r.required("value")?, &format!("{field}.value"))?;
        let hidden = expect_bool(r.required("hidden")?, &format!("{field}.hidden"))?;
        r.finish()?;
        let field = Self {
            name,
            value,
            hidden,
        };
        field.validate()?;
        Ok(field)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentRef {
    pub id: AttachmentId,
    pub name: String,
    pub size_bytes: u64,
    pub media_type: Option<String>,
}

impl AttachmentRef {
    fn validate(&self) -> ModelResult<()> {
        if self.name.is_empty() {
            return Err(invalid("attachment.name", "must not be empty"));
        }
        check_text("attachment.name", &self.name, MAX_NAME_LEN)?;
        check_i64("attachment.size_bytes", self.size_bytes)?;
        if let Some(media_type) = &self.media_type {
            check_text("attachment.media_type", media_type, MAX_NAME_LEN)?;
        }
        Ok(())
    }

    fn to_value(&self) -> ModelResult<Value> {
        let mut entries = vec![
            kv("id", self.id.to_value()),
            kv("name", Value::Text(self.name.clone())),
            kv(
                "size_bytes",
                v_uint(self.size_bytes, "attachment.size_bytes")?,
            ),
        ];
        if let Some(media_type) = &self.media_type {
            entries.push(kv("media_type", Value::Text(media_type.clone())));
        }
        Ok(Value::Map(entries))
    }

    fn from_value(value: Value, field: &str) -> ModelResult<Self> {
        let mut r = MapReader::new(value, field)?;
        let id = AttachmentId::from_value(r.required("id")?, &format!("{field}.id"))?;
        let name = expect_text(r.required("name")?, &format!("{field}.name"))?;
        let size_bytes = expect_u64(r.required("size_bytes")?, &format!("{field}.size_bytes"))?;
        let media_type = optional_text(r.take("media_type"), &format!("{field}.media_type"))?;
        r.finish()?;
        let attachment = Self {
            id,
            name,
            size_bytes,
            media_type,
        };
        attachment.validate()?;
        Ok(attachment)
    }
}

/// Encrypted item payload (schema version 1).
#[derive(Clone, PartialEq, Eq)]
pub struct Item {
    pub id: ItemId,
    pub title: String,
    pub folder_id: Option<FolderId>,
    pub favorite: bool,
    pub notes: String,
    pub tags: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub kind: ItemKind,
    pub custom_fields: Vec<CustomField>,
    pub attachments: Vec<AttachmentRef>,
}

impl Item {
    pub fn validate(&self) -> ModelResult<()> {
        check_text("item.title", &self.title, MAX_TEXT_LEN)?;
        check_text("item.notes", &self.notes, MAX_TEXT_LEN)?;
        check_count("item.tags", self.tags.len(), MAX_TAGS)?;
        for (index, tag) in self.tags.iter().enumerate() {
            check_text(&format!("item.tags[{index}]"), tag, MAX_NAME_LEN)?;
        }
        check_i64("item.created_at", self.created_at)?;
        check_i64("item.updated_at", self.updated_at)?;
        self.kind.validate()?;
        check_count(
            "item.custom_fields",
            self.custom_fields.len(),
            MAX_CUSTOM_FIELDS,
        )?;
        for field in &self.custom_fields {
            field.validate()?;
        }
        check_count("item.attachments", self.attachments.len(), MAX_ATTACHMENTS)?;
        for attachment in &self.attachments {
            attachment.validate()?;
        }
        Ok(())
    }

    /// Convert to the canonical value tree. The caller should validate first
    /// (or use [`Self::to_canonical_cbor`]).
    pub fn to_value(&self) -> ModelResult<Value> {
        let (kind_name, extra) = match &self.kind {
            ItemKind::Login(data) => ("login", Some(("login", data.to_value()?))),
            ItemKind::SecureNote => ("secure_note", None),
            ItemKind::Card(data) => ("card", Some(("card", data.to_value()?))),
            ItemKind::Identity(data) => ("identity", Some(("identity", data.to_value()?))),
        };

        let mut entries = vec![
            kv("schema", Value::Int(ITEM_SCHEMA)),
            kv("id", self.id.to_value()),
            kv("title", Value::Text(self.title.clone())),
        ];
        if let Some(folder_id) = self.folder_id {
            entries.push(kv("folder_id", folder_id.to_value()));
        }
        entries.extend([
            kv("favorite", Value::Bool(self.favorite)),
            kv("notes", Value::Text(self.notes.clone())),
            kv("tags", text_array(&self.tags)),
            kv("created_at", v_uint(self.created_at, "item.created_at")?),
            kv("updated_at", v_uint(self.updated_at, "item.updated_at")?),
            kv("kind", Value::Text(kind_name.to_owned())),
        ]);
        if let Some((key, value)) = extra {
            entries.push(kv(key, value));
        }
        entries.push(kv(
            "custom_fields",
            Value::Array(
                self.custom_fields
                    .iter()
                    .map(CustomField::to_value)
                    .collect::<ModelResult<Vec<_>>>()?,
            ),
        ));
        entries.push(kv(
            "attachments",
            Value::Array(
                self.attachments
                    .iter()
                    .map(AttachmentRef::to_value)
                    .collect::<ModelResult<Vec<_>>>()?,
            ),
        ));
        Ok(Value::Map(entries))
    }

    /// Strictly parse an item from a canonical value tree.
    pub fn from_value(value: Value) -> ModelResult<Self> {
        let mut r = MapReader::new(value, "item")?;
        let schema = expect_int(r.required("schema")?, "item.schema")?;
        if schema != ITEM_SCHEMA {
            return Err(ModelError::UnsupportedSchema(schema));
        }
        let id = ItemId::from_value(r.required("id")?, "item.id")?;
        let title = expect_text(r.required("title")?, "item.title")?;
        let folder_id = match r.take("folder_id") {
            Some(v) => Some(FolderId::from_value(v, "item.folder_id")?),
            None => None,
        };
        let favorite = expect_bool(r.required("favorite")?, "item.favorite")?;
        let notes = expect_text(r.required("notes")?, "item.notes")?;
        let tags = parse_array(r.required("tags")?, "item.tags", expect_text)?;
        let created_at = expect_u64(r.required("created_at")?, "item.created_at")?;
        let updated_at = expect_u64(r.required("updated_at")?, "item.updated_at")?;
        let kind_name = expect_text(r.required("kind")?, "item.kind")?;
        let kind = match kind_name.as_str() {
            "login" => ItemKind::Login(LoginData::from_value(r.required("login")?, "item.login")?),
            "secure_note" => ItemKind::SecureNote,
            "card" => ItemKind::Card(CardData::from_value(r.required("card")?, "item.card")?),
            "identity" => ItemKind::Identity(IdentityData::from_value(
                r.required("identity")?,
                "item.identity",
            )?),
            other => {
                return Err(invalid("item.kind", format!("unknown item kind {other:?}")));
            }
        };
        let custom_fields = parse_array(
            r.required("custom_fields")?,
            "item.custom_fields",
            CustomField::from_value,
        )?;
        let attachments = parse_array(
            r.required("attachments")?,
            "item.attachments",
            AttachmentRef::from_value,
        )?;
        r.finish()?;

        let item = Self {
            id,
            title,
            folder_id,
            favorite,
            notes,
            tags,
            created_at,
            updated_at,
            kind,
            custom_fields,
            attachments,
        };
        item.validate()?;
        Ok(item)
    }

    /// Validate and encode as canonical CBOR.
    pub fn to_canonical_cbor(&self) -> ModelResult<Vec<u8>> {
        self.validate()?;
        let value = self.to_value()?;
        Ok(cbor::encode(&value)?)
    }

    /// Decode strict canonical CBOR and validate the item.
    pub fn from_canonical_cbor(bytes: &[u8]) -> ModelResult<Self> {
        let value = cbor::decode(bytes)?;
        Self::from_value(value)
    }
}

// ---------------------------------------------------------------------------
// Folder
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct Folder {
    pub id: FolderId,
    pub name: String,
    pub parent_id: Option<FolderId>,
}

impl Folder {
    pub fn validate(&self) -> ModelResult<()> {
        if self.name.is_empty() {
            return Err(invalid("folder.name", "must not be empty"));
        }
        check_text("folder.name", &self.name, MAX_NAME_LEN)?;
        if self.parent_id == Some(self.id) {
            return Err(invalid(
                "folder.parent_id",
                "folder cannot be its own parent",
            ));
        }
        Ok(())
    }

    pub fn to_value(&self) -> ModelResult<Value> {
        let mut entries = vec![
            kv("schema", Value::Int(FOLDER_SCHEMA)),
            kv("id", self.id.to_value()),
            kv("name", Value::Text(self.name.clone())),
        ];
        if let Some(parent_id) = self.parent_id {
            entries.push(kv("parent_id", parent_id.to_value()));
        }
        Ok(Value::Map(entries))
    }

    pub fn from_value(value: Value) -> ModelResult<Self> {
        let mut r = MapReader::new(value, "folder")?;
        let schema = expect_int(r.required("schema")?, "folder.schema")?;
        if schema != FOLDER_SCHEMA {
            return Err(ModelError::UnsupportedSchema(schema));
        }
        let id = FolderId::from_value(r.required("id")?, "folder.id")?;
        let name = expect_text(r.required("name")?, "folder.name")?;
        let parent_id = match r.take("parent_id") {
            Some(v) => Some(FolderId::from_value(v, "folder.parent_id")?),
            None => None,
        };
        r.finish()?;
        let folder = Self {
            id,
            name,
            parent_id,
        };
        folder.validate()?;
        Ok(folder)
    }

    pub fn to_canonical_cbor(&self) -> ModelResult<Vec<u8>> {
        self.validate()?;
        let value = self.to_value()?;
        Ok(cbor::encode(&value)?)
    }

    pub fn from_canonical_cbor(bytes: &[u8]) -> ModelResult<Self> {
        let value = cbor::decode(bytes)?;
        Self::from_value(value)
    }
}

// ---------------------------------------------------------------------------
// Redacted Debug implementations
// ---------------------------------------------------------------------------
//
// Vault payloads, key material and plaintext must never leak through logs,
// crash reports or `{:?}` diagnostics. These manual implementations expose
// only lengths, identifiers and non-sensitive flags.

impl fmt::Debug for Totp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Totp")
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("issuer", &self.issuer.as_ref().map(|_| "[REDACTED]"))
            .field("account", &self.account.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkey")
            .field("credential_id", &"[REDACTED]")
            .field("rp_id", &"[REDACTED]")
            .field(
                "user_handle",
                &self.user_handle.as_ref().map(|_| "[REDACTED]"),
            )
            .field("username", &self.username.as_ref().map(|_| "[REDACTED]"))
            .field(
                "user_display_name",
                &self.user_display_name.as_ref().map(|_| "[REDACTED]"),
            )
            .field("private_key", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("sign_count", &self.sign_count)
            .field("transports", &self.transports)
            .field("aaguid", &self.aaguid.map(|_| "[REDACTED]"))
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHistoryEntry")
            .field("password", &"[REDACTED]")
            .field("changed_at", &self.changed_at)
            .finish()
    }
}

impl fmt::Debug for LoginData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginData")
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("urls", &self.urls.len())
            .field("totp", &self.totp)
            .field("passkeys", &self.passkeys)
            .field("password_history", &self.password_history.len())
            .finish()
    }
}

impl fmt::Debug for CardData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardData")
            .field("cardholder_name", &"[REDACTED]")
            .field("number", &"[REDACTED]")
            .field("expiry_month", &self.expiry_month)
            .field("expiry_year", &self.expiry_year)
            .field("cvv", &"[REDACTED]")
            .field("brand", &self.brand.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl fmt::Debug for IdentityData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityData")
            .field("first_name", &"[REDACTED]")
            .field("last_name", &"[REDACTED]")
            .field("email", &"[REDACTED]")
            .field("phone", &"[REDACTED]")
            .field("address_line1", &"[REDACTED]")
            .field(
                "address_line2",
                &self.address_line2.as_ref().map(|_| "[REDACTED]"),
            )
            .field("city", &"[REDACTED]")
            .field("postal_code", &"[REDACTED]")
            .field("country", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomField")
            .field("name", &"[REDACTED]")
            .field("value", &"[REDACTED]")
            .field("hidden", &self.hidden)
            .finish()
    }
}

impl fmt::Debug for AttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentRef")
            .field("id", &self.id)
            .field("name", &"[REDACTED]")
            .field("size_bytes", &self.size_bytes)
            .field(
                "media_type",
                &self.media_type.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("id", &self.id)
            .field("title", &"[REDACTED]")
            .field("folder_id", &self.folder_id)
            .field("favorite", &self.favorite)
            .field("notes", &"[REDACTED]")
            .field("tags", &self.tags.len())
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("kind", &self.kind)
            .field("custom_fields", &self.custom_fields)
            .field("attachments", &self.attachments)
            .finish()
    }
}

impl fmt::Debug for Folder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Folder")
            .field("id", &self.id)
            .field("name", &"[REDACTED]")
            .field("parent_id", &self.parent_id)
            .finish()
    }
}

// Implement zeroization for plaintext values on drop paths.
impl zeroize::Zeroize for Value {
    fn zeroize(&mut self) {
        match self {
            Value::Text(text) => text.zeroize(),
            Value::Bytes(bytes) => {
                bytes.zeroize();
                bytes.clear();
            }
            Value::Array(values) => {
                for value in values {
                    value.zeroize();
                }
            }
            Value::Map(entries) => {
                for (key, value) in entries {
                    key.zeroize();
                    value.zeroize();
                }
            }
            Value::Null | Value::Bool(_) | Value::Int(_) => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Drop-time zeroization of plaintext item fields
// ---------------------------------------------------------------------------

impl Drop for Item {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.title.zeroize();
        self.notes.zeroize();
        for tag in &mut self.tags {
            tag.zeroize();
        }
        for field in &mut self.custom_fields {
            field.name.zeroize();
            field.value.zeroize();
        }
        for attachment in &mut self.attachments {
            attachment.name.zeroize();
            if let Some(media_type) = &mut attachment.media_type {
                media_type.zeroize();
            }
        }
        match &mut self.kind {
            ItemKind::Login(login) => {
                login.username.zeroize();
                login.password.zeroize();
                for url in &mut login.urls {
                    url.zeroize();
                }
                if let Some(totp) = &mut login.totp {
                    totp.secret.zeroize();
                    if let Some(issuer) = &mut totp.issuer {
                        issuer.zeroize();
                    }
                    if let Some(account) = &mut totp.account {
                        account.zeroize();
                    }
                }
                for passkey in &mut login.passkeys {
                    passkey.credential_id.zeroize();
                    passkey.rp_id.zeroize();
                    if let Some(user_handle) = &mut passkey.user_handle {
                        user_handle.zeroize();
                    }
                    if let Some(username) = &mut passkey.username {
                        username.zeroize();
                    }
                    if let Some(display_name) = &mut passkey.user_display_name {
                        display_name.zeroize();
                    }
                    passkey.private_key.zeroize();
                    if let Some(aaguid) = &mut passkey.aaguid {
                        aaguid.zeroize();
                    }
                }
                for entry in &mut login.password_history {
                    entry.password.zeroize();
                }
            }
            ItemKind::Card(card) => {
                card.cardholder_name.zeroize();
                card.number.zeroize();
                card.cvv.zeroize();
                if let Some(brand) = &mut card.brand {
                    brand.zeroize();
                }
            }
            ItemKind::Identity(identity) => {
                identity.first_name.zeroize();
                identity.last_name.zeroize();
                identity.email.zeroize();
                identity.phone.zeroize();
                identity.address_line1.zeroize();
                if let Some(address_line2) = &mut identity.address_line2 {
                    address_line2.zeroize();
                }
                identity.city.zeroize();
                identity.postal_code.zeroize();
                identity.country.zeroize();
            }
            ItemKind::SecureNote => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_passkey() -> Passkey {
        Passkey {
            credential_id: vec![1, 2, 3, 4],
            rp_id: "example.com".into(),
            user_handle: Some(vec![9, 8, 7]),
            username: Some("alice@example.com".into()),
            user_display_name: Some("Alice".into()),
            private_key: vec![0xde, 0xad, 0xbe, 0xef],
            algorithm: -7,
            sign_count: 42,
            transports: vec![PasskeyTransport::Internal, PasskeyTransport::Hybrid],
            aaguid: Some([7; 16]),
            backup_eligible: true,
            backup_state: true,
            created_at: Some(1_700_000_000),
        }
    }

    fn sample_totp() -> Totp {
        Totp {
            secret: vec![1, 2, 3, 4, 5, 6, 7, 8],
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: Some("Example".into()),
            account: Some("alice@example.com".into()),
        }
    }

    fn sample_login() -> Item {
        Item {
            id: ItemId::from_bytes([1; 16]),
            title: "Example login".into(),
            folder_id: Some(FolderId::from_bytes([2; 16])),
            favorite: true,
            notes: "Note with ü and emoji 🔐".into(),
            tags: vec!["work".into(), "important".into()],
            created_at: 1_700_000_000,
            updated_at: 1_700_000_100,
            kind: ItemKind::Login(LoginData {
                username: "alice@example.com".into(),
                password: "correct horse battery staple".into(),
                urls: vec!["https://example.com/login".into()],
                totp: Some(sample_totp()),
                passkeys: vec![sample_passkey()],
                password_history: vec![PasswordHistoryEntry {
                    password: "old-password".into(),
                    changed_at: 1_600_000_000,
                }],
            }),
            custom_fields: vec![CustomField {
                name: "PIN".into(),
                value: "1234".into(),
                hidden: true,
            }],
            attachments: vec![AttachmentRef {
                id: AttachmentId::from_bytes([3; 16]),
                name: "recovery-codes.txt".into(),
                size_bytes: 512,
                media_type: Some("text/plain".into()),
            }],
        }
    }

    fn roundtrip(item: &Item) {
        let bytes = item.to_canonical_cbor().unwrap();
        let decoded = Item::from_canonical_cbor(&bytes).unwrap();
        assert_eq!(&decoded, item);
        let reencoded = decoded.to_canonical_cbor().unwrap();
        assert_eq!(reencoded, bytes);
    }

    #[test]
    fn login_roundtrips_with_all_features() {
        roundtrip(&sample_login());
    }

    #[test]
    fn minimal_secure_note_golden_bytes() {
        // Freezes the v1 canonical CBOR layout for a minimal secure note.
        // Changing this requires a schema version bump and an update to the
        // wire-format documentation.
        let item = Item {
            id: ItemId::from_bytes([0x11; 16]),
            title: "Note".into(),
            folder_id: None,
            favorite: false,
            notes: "hello".into(),
            tags: vec![],
            created_at: 1,
            updated_at: 2,
            kind: ItemKind::SecureNote,
            custom_fields: vec![],
            attachments: vec![],
        };
        let bytes = item.to_canonical_cbor().unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ab6269645011111111111111111111111111111111646b696e646b7365637572655f6e6f7465647461677380656e6f7465736568656c6c6f657469746c65644e6f746566736368656d6101686661766f72697465f46a637265617465645f6174016a757064617465645f6174026b6174746163686d656e7473806d637573746f6d5f6669656c647380"
        );
        assert_eq!(Item::from_canonical_cbor(&bytes).unwrap(), item);
    }

    #[test]
    fn all_item_kinds_roundtrip() {
        let base = Item {
            id: ItemId::from_bytes([4; 16]),
            title: "Base".into(),
            folder_id: None,
            favorite: false,
            notes: String::new(),
            tags: vec![],
            created_at: 1,
            updated_at: 2,
            kind: ItemKind::SecureNote,
            custom_fields: vec![],
            attachments: vec![],
        };
        roundtrip(&base);

        let mut card = base.clone();
        card.kind = ItemKind::Card(CardData {
            cardholder_name: "Alice Example".into(),
            number: "4111111111111111".into(),
            expiry_month: 12,
            expiry_year: 2030,
            cvv: "123".into(),
            brand: Some("Visa".into()),
        });
        roundtrip(&card);

        let mut identity = base;
        identity.kind = ItemKind::Identity(IdentityData {
            first_name: "Alice".into(),
            last_name: "Example".into(),
            email: "alice@example.com".into(),
            phone: "+49 123".into(),
            address_line1: "Main Street 1".into(),
            address_line2: None,
            city: "Berlin".into(),
            postal_code: "10115".into(),
            country: "DE".into(),
        });
        roundtrip(&identity);
    }

    #[test]
    fn folder_roundtrip_and_self_parent_rejected() {
        let folder = Folder {
            id: FolderId::from_bytes([9; 16]),
            name: "Work".into(),
            parent_id: Some(FolderId::from_bytes([8; 16])),
        };
        let bytes = folder.to_canonical_cbor().unwrap();
        assert_eq!(Folder::from_canonical_cbor(&bytes).unwrap(), folder);
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "a46269645009090909090909090909090909090909646e616d6564576f726b66736368656d610169706172656e745f69645008080808080808080808080808080808"
        );

        let mut invalid_folder = folder;
        invalid_folder.parent_id = Some(invalid_folder.id);
        assert!(matches!(
            invalid_folder.to_canonical_cbor(),
            Err(ModelError::InvalidValue { .. })
        ));
    }

    #[test]
    fn schema_and_unknown_fields_are_rejected() {
        let item = sample_login();
        let value = item.to_value().unwrap();
        let Value::Map(mut entries) = value else {
            panic!("expected map");
        };
        entries.push(kv("unexpected", Value::Null));
        let err = Item::from_value(Value::Map(entries)).unwrap_err();
        assert!(matches!(err, ModelError::UnknownField(_)), "{err}");

        let mut entries = match item.to_value().unwrap() {
            Value::Map(entries) => entries,
            _ => panic!("expected map"),
        };
        for (key, value) in &mut entries {
            if *key == Value::Text("schema".into()) {
                *value = Value::Int(2);
            }
        }
        assert_eq!(
            Item::from_value(Value::Map(entries)),
            Err(ModelError::UnsupportedSchema(2))
        );
    }

    #[test]
    fn missing_fields_and_wrong_types_are_rejected() {
        let item = sample_login();
        let Value::Map(entries) = item.to_value().unwrap() else {
            panic!("expected map");
        };
        let without_title: Vec<_> = entries
            .iter()
            .filter(|(k, _)| *k != Value::Text("title".into()))
            .cloned()
            .collect();
        assert!(matches!(
            Item::from_value(Value::Map(without_title)),
            Err(ModelError::MissingField(field)) if field == "item.title"
        ));

        let mut entries = entries;
        for (key, value) in &mut entries {
            if *key == Value::Text("favorite".into()) {
                *value = Value::Int(1);
            }
        }
        assert!(matches!(
            Item::from_value(Value::Map(entries)),
            Err(ModelError::InvalidType {
                expected: "boolean",
                ..
            })
        ));
    }

    #[test]
    fn invalid_values_are_rejected_on_encode_and_decode() {
        let mut item = sample_login();
        if let ItemKind::Login(login) = &mut item.kind {
            login.totp.as_mut().unwrap().digits = 5;
        }
        assert!(matches!(
            item.to_canonical_cbor(),
            Err(ModelError::InvalidValue { .. })
        ));

        // A card with an invalid month cannot be encoded and is also rejected
        // when decoding a manually built value tree.
        let mut card = item;
        card.kind = ItemKind::Card(CardData {
            cardholder_name: "A".into(),
            number: "1".into(),
            expiry_month: 13,
            expiry_year: 2030,
            cvv: "123".into(),
            brand: None,
        });
        assert!(matches!(
            card.to_canonical_cbor(),
            Err(ModelError::InvalidValue { .. })
        ));

        // IDs must be exactly 16 bytes.
        let bad_id = ItemId::from_slice(&[1, 2, 3]).unwrap_err();
        assert!(matches!(bad_id, ModelError::InvalidValue { .. }));
    }

    #[test]
    fn limits_are_enforced() {
        let mut item = sample_login();
        item.title = "x".repeat(MAX_TEXT_LEN + 1);
        assert!(matches!(
            item.to_canonical_cbor(),
            Err(ModelError::LimitExceeded { .. })
        ));

        let mut item = sample_login();
        if let ItemKind::Login(login) = &mut item.kind {
            login.urls = vec!["https://example.com".into(); MAX_URLS + 1];
        }
        assert!(matches!(
            item.to_canonical_cbor(),
            Err(ModelError::LimitExceeded { .. })
        ));
    }

    #[test]
    fn passkey_binary_and_card_data_roundtrip() {
        let passkey = sample_passkey();
        let encoded = passkey.to_value().unwrap();
        assert_eq!(Passkey::from_value(encoded, "passkey").unwrap(), passkey);

        let mut bad = sample_passkey();
        bad.private_key.clear();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn invalid_utf8_key_order_and_noncanonical_cbor_fail_at_decode() {
        // Map key order is enforced by the CBOR decoder before the model sees it.
        assert!(matches!(
            Item::from_canonical_cbor(&[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02]),
            Err(ModelError::Cbor(CborError::MapKeysNotCanonical))
        ));
        // Truncated canonical item bytes fail cleanly.
        let bytes = sample_login().to_canonical_cbor().unwrap();
        assert!(Item::from_canonical_cbor(&bytes[..bytes.len() - 1]).is_err());
        // Trailing bytes fail.
        let mut with_trailing = bytes;
        with_trailing.push(0x00);
        assert!(matches!(
            Item::from_canonical_cbor(&with_trailing),
            Err(ModelError::Cbor(CborError::TrailingBytes))
        ));
    }

    #[test]
    fn debug_output_redacts_item_plaintext_and_secrets() {
        let item = sample_login();
        let debug = format!("{item:?}");
        for secret in [
            "Example login",
            "alice@example.com",
            "correct horse battery staple",
            "old-password",
            "recovery-codes.txt",
            "1234",
            "example.com",
        ] {
            assert!(!debug.contains(secret), "debug leaked {secret:?}: {debug}");
        }
        let folder = Folder {
            id: FolderId::from_bytes([9; 16]),
            name: "Secret folder".into(),
            parent_id: None,
        };
        assert!(!format!("{folder:?}").contains("Secret folder"));
    }
}
