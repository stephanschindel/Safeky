// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared WebAuthn ES256 passkey creation and assertion logic for Safeky's
//! native passkey providers.
//!
//! The private key stays in the encrypted vault as a 32-byte P-256 scalar.
//! Both the Chrome extension/WASM path and the desktop vault store passkeys
//! in the same `safeky-model::Passkey` shape; this crate implements the
//! provider-facing WebAuthn/CTAP2 encoding so the Windows plugin and the
//! macOS credential provider share identical cryptography.

#![forbid(unsafe_code)]

pub mod ctap;

use std::fmt;

use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use safeky_crypto::random_array;
use safeky_model::cbor::{self, Value as CborValue};
use safeky_model::{Passkey, PasskeyTransport};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

pub const ES256: i64 = -7;
pub const CREDENTIAL_ID_LEN: usize = 32;
pub const USER_HANDLE_MAX_LEN: usize = 1024;

/// Safeky software authenticator AAGUID (not registered with the FIDO
/// Metadata Service; used only as an authenticator identifier).
pub const SAFEKY_AAGUID: [u8; 16] = [
    0x7d, 0x3f, 0x5b, 0x2a, 0x6c, 0x1e, 0x4f, 0x80, 0x9a, 0x5d, 0x2b, 0x8e, 0x4c, 0x7f, 0x1a, 0x63,
];

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasskeyError {
    InvalidRpId,
    InvalidOrigin,
    InvalidUserHandle,
    InvalidClientDataHash,
    UnsupportedAlgorithm,
    PasskeyAlreadyExists,
    PasskeyNotFound,
    UnsupportedKeyFormat,
    InvalidRequest(&'static str),
    Crypto(&'static str),
    Model(String),
}

impl fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRpId => f.write_str("invalid RP ID"),
            Self::InvalidOrigin => f.write_str("invalid or mismatched origin"),
            Self::InvalidUserHandle => f.write_str("invalid user handle"),
            Self::InvalidClientDataHash => f.write_str("client data hash must be 32 bytes"),
            Self::UnsupportedAlgorithm => f.write_str("ES256 is not supported by the request"),
            Self::PasskeyAlreadyExists => f.write_str("passkey already exists"),
            Self::PasskeyNotFound => f.write_str("passkey not found"),
            Self::UnsupportedKeyFormat => f.write_str("unsupported passkey key format"),
            Self::InvalidRequest(message) => write!(f, "invalid passkey request: {message}"),
            Self::Crypto(message) => write!(f, "passkey cryptography: {message}"),
            Self::Model(message) => write!(f, "invalid passkey model: {message}"),
        }
    }
}

impl std::error::Error for PasskeyError {}

impl From<safeky_crypto::Error> for PasskeyError {
    fn from(_: safeky_crypto::Error) -> Self {
        Self::Crypto("random number generation failed")
    }
}

impl From<safeky_model::ModelError> for PasskeyError {
    fn from(value: safeky_model::ModelError) -> Self {
        Self::Model(value.to_string())
    }
}

impl From<cbor::CborError> for PasskeyError {
    fn from(_: cbor::CborError) -> Self {
        Self::Crypto("CBOR encoding failed")
    }
}

/// Normalize and validate a WebAuthn RP ID (ASCII hostname). The ID is
/// compared exactly after lowercasing and stripping a trailing dot.
pub fn validate_rp_id(rp_id: &str) -> Result<String, PasskeyError> {
    let rp_id = rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
    if rp_id.is_empty() || rp_id.len() > 253 {
        return Err(PasskeyError::InvalidRpId);
    }
    if rp_id.contains('/') || rp_id.contains(':') || rp_id.contains(char::is_whitespace) {
        return Err(PasskeyError::InvalidRpId);
    }
    for label in rp_id.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(PasskeyError::InvalidRpId);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(PasskeyError::InvalidRpId);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(PasskeyError::InvalidRpId);
        }
    }
    Ok(rp_id)
}

/// Validate a secure HTTPS (or localhost HTTP) origin and ensure it is
/// allowed to use the given RP ID.
pub fn validate_origin_for_rp_id(origin: &str, rp_id: &str) -> Result<(String, String), PasskeyError> {
    let parsed = Url::parse(origin).map_err(|_| PasskeyError::InvalidOrigin)?;
    let host = parsed
        .host_str()
        .ok_or(PasskeyError::InvalidOrigin)?
        .to_ascii_lowercase();
    let secure = parsed.scheme() == "https"
        || (parsed.scheme() == "http" && matches!(host.as_str(), "localhost" | "127.0.0.1"));
    if !secure {
        return Err(PasskeyError::InvalidOrigin);
    }
    let rp_id = validate_rp_id(rp_id)?;
    let suffix = format!(".{rp_id}");
    if host != rp_id && !host.ends_with(&suffix) {
        return Err(PasskeyError::InvalidOrigin);
    }
    Ok((parsed.origin().ascii_serialization(), rp_id))
}

#[derive(Clone, Debug)]
pub struct CreateRequest {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: Vec<u8>,
    pub username: String,
    pub user_display_name: Option<String>,
    pub client_data_hash: [u8; 32],
    pub user_verified: bool,
}

#[derive(Clone, Debug)]
pub struct CreatedCredential {
    pub passkey: Passkey,
    pub cose_public_key: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct GetRequest {
    pub rp_id: String,
    pub client_data_hash: [u8; 32],
    pub allow_credentials: Vec<Vec<u8>>,
    pub user_verified: bool,
}

#[derive(Clone, Debug)]
pub struct SignedAssertion {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub sign_count: u32,
    pub user_handle: Option<Vec<u8>>,
    pub username: Option<String>,
    pub user_display_name: Option<String>,
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn generate_p256_signing_key() -> Result<P256SigningKey, PasskeyError> {
    for _ in 0..32 {
        let candidate = Zeroizing::new(random_array::<32>()?);
        if let Ok(signing) = P256SigningKey::from_slice(&candidate[..]) {
            return Ok(signing);
        }
    }
    Err(PasskeyError::Crypto("failed to generate P-256 key"))
}

fn cose_public_key(signing: &P256SigningKey) -> Result<Vec<u8>, PasskeyError> {
    let public = signing.verifying_key().to_encoded_point(false);
    let public_bytes = public.as_bytes();
    if public_bytes.len() != 65 || public_bytes[0] != 0x04 {
        return Err(PasskeyError::Crypto("failed to encode P-256 public key"));
    }
    let public_x = &public_bytes[1..33];
    let public_y = &public_bytes[33..65];
    let cose_key = CborValue::Map(vec![
        (CborValue::Int(1), CborValue::Int(2)),
        (CborValue::Int(3), CborValue::Int(ES256)),
        (CborValue::Int(-1), CborValue::Int(1)),
        (CborValue::Int(-2), CborValue::Bytes(public_x.to_vec())),
        (CborValue::Int(-3), CborValue::Bytes(public_y.to_vec())),
    ]);
    Ok(cbor::encode(&cose_key)?)
}

fn cose_public_key_from_private(private_key: &[u8]) -> Result<Vec<u8>, PasskeyError> {
    if private_key.len() != 32 {
        return Err(PasskeyError::UnsupportedKeyFormat);
    }
    let signing = P256SigningKey::from_slice(private_key)
        .map_err(|_| PasskeyError::UnsupportedKeyFormat)?;
    cose_public_key(&signing)
}

fn flags(user_verified: bool, attested: bool, backup: bool) -> u8 {
    let mut flags = FLAG_UP;
    if user_verified {
        flags |= FLAG_UV;
    }
    if backup {
        flags |= FLAG_BE | FLAG_BS;
    }
    if attested {
        flags |= FLAG_AT;
    }
    flags
}

/// Create a new ES256 passkey and its `fmt: none` WebAuthn attestation. The
/// caller invokes this only after user verification was performed for a
/// native provider operation (or passes `false` explicitly for lower-level
/// tests; the broker requires `true`).
pub fn create_credential(
    request: &CreateRequest,
    now: u64,
) -> Result<CreatedCredential, PasskeyError> {
    let rp_id = validate_rp_id(&request.rp_id)?;
    if request.user_handle.is_empty() || request.user_handle.len() > USER_HANDLE_MAX_LEN {
        return Err(PasskeyError::InvalidUserHandle);
    }
    let signing = generate_p256_signing_key()?;
    let cose_public_key = cose_public_key(&signing)?;
    let credential_id = random_array::<CREDENTIAL_ID_LEN>()?.to_vec();
    let private_key = Zeroizing::new(signing.to_bytes().to_vec());
    let username = request.username.trim();
    let display_name = request
        .user_display_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    let passkey = Passkey {
        credential_id: credential_id.clone(),
        rp_id: rp_id.clone(),
        user_handle: Some(request.user_handle.clone()),
        username: (!username.is_empty()).then(|| username.to_owned()),
        user_display_name: display_name,
        private_key: private_key.to_vec(),
        algorithm: ES256,
        sign_count: 0,
        transports: vec![PasskeyTransport::Internal],
        aaguid: Some(SAFEKY_AAGUID),
        backup_eligible: true,
        backup_state: true,
        created_at: Some(now),
    };
    passkey.validate()?;

    let mut attested = Vec::with_capacity(16 + 2 + credential_id.len() + cose_public_key.len());
    attested.extend_from_slice(&SAFEKY_AAGUID);
    let credential_len =
        u16::try_from(credential_id.len()).map_err(|_| PasskeyError::InvalidRequest("credential id too long"))?;
    attested.extend_from_slice(&credential_len.to_be_bytes());
    attested.extend_from_slice(&credential_id);
    attested.extend_from_slice(&cose_public_key);

    let mut auth_data = sha256(rp_id.as_bytes()).to_vec();
    auth_data.push(flags(request.user_verified, true, true));
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&attested);

    let attestation = CborValue::Map(vec![
        (
            CborValue::Text("fmt".into()),
            CborValue::Text("none".into()),
        ),
        (
            CborValue::Text("attStmt".into()),
            CborValue::Map(Vec::new()),
        ),
        (
            CborValue::Text("authData".into()),
            CborValue::Bytes(auth_data.clone()),
        ),
    ]);
    let attestation_object = cbor::encode(&attestation)?;

    Ok(CreatedCredential {
        passkey,
        cose_public_key,
        auth_data,
        attestation_object,
    })
}

/// Sign a WebAuthn assertion with a stored ES256 passkey and advance its sign
/// counter. The caller persists the mutated passkey.
pub fn sign_assertion(
    passkey: &mut Passkey,
    request: &GetRequest,
) -> Result<SignedAssertion, PasskeyError> {
    let rp_id = validate_rp_id(&request.rp_id)?;
    if passkey.rp_id != rp_id {
        return Err(PasskeyError::InvalidRequest("RP ID mismatch"));
    }
    if !request.allow_credentials.is_empty()
        && !request
            .allow_credentials
            .iter()
            .any(|allowed| allowed == &passkey.credential_id)
    {
        return Err(PasskeyError::PasskeyNotFound);
    }
    if passkey.algorithm != ES256 || passkey.private_key.len() != 32 {
        return Err(PasskeyError::UnsupportedKeyFormat);
    }
    let signing = P256SigningKey::from_slice(&passkey.private_key)
        .map_err(|_| PasskeyError::UnsupportedKeyFormat)?;
    let new_count = passkey.sign_count.wrapping_add(1);
    let mut auth_data = sha256(rp_id.as_bytes()).to_vec();
    auth_data.push(flags(
        request.user_verified,
        false,
        passkey.backup_eligible || passkey.backup_state,
    ));
    auth_data.extend_from_slice(&new_count.to_be_bytes());
    let mut to_sign = Vec::with_capacity(auth_data.len() + request.client_data_hash.len());
    to_sign.extend_from_slice(&auth_data);
    to_sign.extend_from_slice(&request.client_data_hash);
    let signature: P256Signature = signing.sign(&to_sign);
    let der = signature.to_der();

    passkey.sign_count = new_count;
    Ok(SignedAssertion {
        credential_id: passkey.credential_id.clone(),
        rp_id,
        auth_data,
        signature: der.as_bytes().to_vec(),
        sign_count: new_count,
        user_handle: passkey.user_handle.clone(),
        username: passkey.username.clone(),
        user_display_name: passkey.user_display_name.clone(),
    })
}

/// Construct the WebAuthn JSON-shaped attestation response returned by the
/// extension and broker JSON paths.
pub fn cose_public_key_for_passkey(passkey: &Passkey) -> Result<Vec<u8>, PasskeyError> {
    if passkey.algorithm != ES256 {
        return Err(PasskeyError::UnsupportedKeyFormat);
    }
    cose_public_key_from_private(&passkey.private_key)
}

/// Encode the CTAP2 `authenticatorGetInfo` CBOR map advertised to Windows.
pub fn authenticator_get_info_cbor() -> Result<Vec<u8>, PasskeyError> {
    let info = CborValue::Map(vec![
        (
            CborValue::Int(1),
            CborValue::Array(vec![
                CborValue::Text("FIDO_2_0".into()),
                CborValue::Text("FIDO_2_1".into()),
            ]),
        ),
        (CborValue::Int(2), CborValue::Array(Vec::new())),
        (
            CborValue::Int(3),
            CborValue::Bytes(SAFEKY_AAGUID.to_vec()),
        ),
        (
            CborValue::Int(4),
            CborValue::Map(vec![
                (CborValue::Text("rk".into()), CborValue::Bool(true)),
                (CborValue::Text("up".into()), CborValue::Bool(true)),
                (CborValue::Text("uv".into()), CborValue::Bool(true)),
            ]),
        ),
        (
            CborValue::Int(9),
            CborValue::Array(vec![CborValue::Text("internal".into())]),
        ),
        (
            CborValue::Int(10),
            CborValue::Array(vec![CborValue::Map(vec![
                (CborValue::Text("alg".into()), CborValue::Int(ES256)),
                (
                    CborValue::Text("type".into()),
                    CborValue::Text("public-key".into()),
                ),
            ])]),
        ),
    ]);
    Ok(cbor::encode(&info)?)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>, PasskeyError> {
    let bytes = text.trim().as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(PasskeyError::InvalidRequest("invalid hex length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| PasskeyError::InvalidRequest("invalid hex digits"))?;
        out.push(
            u8::from_str_radix(pair, 16)
                .map_err(|_| PasskeyError::InvalidRequest("invalid hex digits"))?,
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};

    fn sample_create() -> CreateRequest {
        CreateRequest {
            rp_id: "Example.COM".into(),
            rp_name: Some("Example".into()),
            user_handle: vec![1, 2, 3, 4],
            username: "alice".into(),
            user_display_name: Some("Alice".into()),
            client_data_hash: [0x42; 32],
            user_verified: true,
        }
    }

    #[test]
    fn rp_id_validation_normalizes_and_rejects_invalid() {
        assert_eq!(validate_rp_id("Example.COM.").unwrap(), "example.com");
        assert_eq!(validate_rp_id("localhost").unwrap(), "localhost");
        assert!(validate_rp_id("").is_err());
        assert!(validate_rp_id("https://example.com").is_err());
        assert!(validate_rp_id("exa_mple.com").is_err());
        assert!(validate_rp_id("-bad.example").is_err());
    }

    #[test]
    fn origin_rp_binding_is_strict() {
        let (origin, rp) =
            validate_origin_for_rp_id("https://login.example.com/path", "example.com").unwrap();
        assert_eq!(origin, "https://login.example.com");
        assert_eq!(rp, "example.com");
        assert!(validate_origin_for_rp_id("http://example.com", "example.com").is_err());
        assert!(validate_origin_for_rp_id("https://evil-example.com", "example.com").is_err());
        assert!(validate_origin_for_rp_id("http://localhost:8080", "localhost").is_ok());
        assert!(validate_origin_for_rp_id("https://other.example", "example.com").is_err());
    }

    #[test]
    fn create_and_verify_assertion_signature() {
        let created = create_credential(&sample_create(), 1_700_000_000).unwrap();
        assert_eq!(created.passkey.rp_id, "example.com");
        assert_eq!(created.passkey.algorithm, -7);
        assert_eq!(created.passkey.transports, vec![PasskeyTransport::Internal]);
        assert!(created.passkey.backup_eligible && created.passkey.backup_state);
        assert_eq!(created.passkey.aaguid, Some(SAFEKY_AAGUID));
        assert_eq!(created.passkey.sign_count, 0);
        assert_eq!(created.auth_data[32], 0x5d);
        assert_eq!(&created.auth_data[..32], &sha256(b"example.com"));

        // Attestation object decodes to fmt=none with matching authData.
        let decoded = cbor::decode(&created.attestation_object).unwrap();
        let entries = match decoded {
            CborValue::Map(entries) => entries,
            other => panic!("expected map, got {other:?}"),
        };
        let get_text = |entries: &[(CborValue, CborValue)], key: &str| {
            entries
                .iter()
                .find(|(k, _)| matches!(k, CborValue::Text(value) if value == key))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get_text(&entries, "fmt"), Some(CborValue::Text("none".into())));
        assert_eq!(
            get_text(&entries, "authData"),
            Some(CborValue::Bytes(created.auth_data.clone()))
        );

        let mut passkey = created.passkey.clone();
        let client_data_hash = [0x24; 32];
        let credential_id = passkey.credential_id.clone();
        let assertion = sign_assertion(
            &mut passkey,
            &GetRequest {
                rp_id: "example.com".into(),
                client_data_hash,
                allow_credentials: vec![credential_id],
                user_verified: true,
            },
        )
        .unwrap();
        assert_eq!(passkey.sign_count, 1);
        assert_eq!(assertion.sign_count, 1);
        assert_eq!(assertion.auth_data[32], 0x1d);

        // Verify ES256 signature over authData || clientDataHash.
        let signing = P256SigningKey::from_slice(&created.passkey.private_key).unwrap();
        let verifying: P256VerifyingKey = *signing.verifying_key();
        let parsed = P256Signature::from_der(&assertion.signature).unwrap();
        let mut message = assertion.auth_data.clone();
        message.extend_from_slice(&client_data_hash);
        verifying.verify(&message, &parsed).unwrap();

        // Second assertion increments the counter again.
        let second = sign_assertion(
            &mut passkey,
            &GetRequest {
                rp_id: "example.com".into(),
                client_data_hash,
                allow_credentials: Vec::new(),
                user_verified: false,
            },
        )
        .unwrap();
        assert_eq!(second.sign_count, 2);
        assert_eq!(second.auth_data[32], 0x19);
    }

    #[test]
    fn rejects_mismatches_and_bad_inputs() {
        let created = create_credential(&sample_create(), 1).unwrap();
        let mut passkey = created.passkey.clone();
        let base = GetRequest {
            rp_id: "example.com".into(),
            client_data_hash: [0; 32],
            allow_credentials: Vec::new(),
            user_verified: true,
        };
        let mut wrong_rp = base.clone();
        wrong_rp.rp_id = "other.example".into();
        assert_eq!(
            sign_assertion(&mut passkey.clone(), &wrong_rp).unwrap_err(),
            PasskeyError::InvalidRequest("RP ID mismatch")
        );
        let mut wrong_allow = base.clone();
        wrong_allow.allow_credentials = vec![vec![9; 32]];
        assert_eq!(
            sign_assertion(&mut passkey.clone(), &wrong_allow).unwrap_err(),
            PasskeyError::PasskeyNotFound
        );
        let mut empty_handle = sample_create();
        empty_handle.user_handle.clear();
        assert_eq!(
            create_credential(&empty_handle, 1).unwrap_err(),
            PasskeyError::InvalidUserHandle
        );
        let mut bad_rp = sample_create();
        bad_rp.rp_id = "https://example.com".into();
        assert_eq!(create_credential(&bad_rp, 1).unwrap_err(), PasskeyError::InvalidRpId);
        passkey.algorithm = -8;
        assert_eq!(
            sign_assertion(&mut passkey, &base).unwrap_err(),
            PasskeyError::UnsupportedKeyFormat
        );
    }

    #[test]
    fn authenticator_get_info_contains_expected_fields() {
        let bytes = authenticator_get_info_cbor().unwrap();
        let decoded = cbor::decode(&bytes).unwrap();
        let CborValue::Map(entries) = decoded else {
            panic!("expected map");
        };
        let has = |key: i64| {
            entries
                .iter()
                .any(|(k, _)| matches!(k, CborValue::Int(v) if *v == key))
        };
        assert!(has(1) && has(3) && has(4) && has(9) && has(10));
        assert_eq!(hex_encode(&SAFEKY_AAGUID).len(), 32);
    }

    #[test]
    fn hex_roundtrip_and_rejection() {
        assert_eq!(hex_decode("00ff10").unwrap(), vec![0, 255, 16]);
        assert_eq!(hex_encode(&[0, 255, 16]), "00ff10");
        assert!(hex_decode("0").is_err());
        assert!(hex_decode("zz").is_err());
    }
}
