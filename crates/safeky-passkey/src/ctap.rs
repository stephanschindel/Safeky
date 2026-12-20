// SPDX-License-Identifier: GPL-3.0-or-later
//! CTAP2 CBOR request parsing and response encoding for the Windows WebAuthn
//! plugin API. Windows hands plugins CTAP2-encoded `authenticatorMakeCredential`
//! and `authenticatorGetAssertion` requests; this module converts them to the
//! shared Safeky request types and encodes the CTAP2 responses.
//!
//! Request decoding deliberately accepts any definite-length CBOR map key
//! ordering (CTAP2 uses RFC 7049 length-first canonical encoding, whereas
//! Safeky's canonical vault format uses RFC 8949 bytewise ordering). Duplicate
//! map keys, tags, floats, indefinite lengths and trailing bytes are rejected.

use safeky_model::cbor::Value as CborValue;

use crate::{PasskeyError, ES256};

pub const MAKE_CREDENTIAL_REQUEST_MAX_BYTES: usize = 65_536;
pub const GET_ASSERTION_REQUEST_MAX_BYTES: usize = 65_536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakeCredentialRequest {
    pub client_data_hash: [u8; 32],
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: Vec<u8>,
    pub username: String,
    pub user_display_name: Option<String>,
    pub supported_algorithms: Vec<i64>,
    pub exclude_credentials: Vec<Vec<u8>>,
    pub resident_key: Option<bool>,
    pub user_verification: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetAssertionRequest {
    pub rp_id: String,
    pub client_data_hash: [u8; 32],
    pub allow_credentials: Vec<Vec<u8>>,
    pub user_verification: Option<bool>,
}

impl MakeCredentialRequest {
    /// Validate that the relying party requested ES256 and return it.
    pub fn ensure_es256(&self) -> Result<(), PasskeyError> {
        if self.supported_algorithms.contains(&ES256) {
            Ok(())
        } else {
            Err(PasskeyError::UnsupportedAlgorithm)
        }
    }
}

pub fn parse_make_credential_request(input: &[u8]) -> Result<MakeCredentialRequest, PasskeyError> {
    if input.is_empty() || input.len() > MAKE_CREDENTIAL_REQUEST_MAX_BYTES {
        return Err(PasskeyError::InvalidRequest("CTAP request size out of range"));
    }
    let value = decode_ctap(input)?;
    let entries = expect_map(&value, "makeCredential request")?;
    let client_data_hash = expect_bytes32(map_get(entries, 1), "clientDataHash")?;

    let rp = expect_map(
        map_get(entries, 2).ok_or(PasskeyError::InvalidRequest("missing rp"))?,
        "rp",
    )?;
    let rp_id = expect_text(map_get(rp, "id"), "rp.id")?.to_owned();
    if rp_id.is_empty() {
        return Err(PasskeyError::InvalidRequest("empty rp.id"));
    }
    let rp_name = optional_text(map_get(rp, "name"))?;

    let user = expect_map(
        map_get(entries, 3)
            .ok_or(PasskeyError::InvalidRequest("missing user"))?,
        "user",
    )?;
    let user_handle = expect_bytes(map_get(user, "id"), "user.id")?.to_vec();
    let username = expect_text(map_get(user, "name"), "user.name")?.to_owned();
    let user_display_name = optional_text(map_get(user, "displayName"))?;

    let params = match map_get(entries, 4) {
        Some(CborValue::Array(items)) => items,
        _ => return Err(PasskeyError::InvalidRequest("missing pubKeyCredParams")),
    };
    if params.len() > 64 {
        return Err(PasskeyError::InvalidRequest("too many credential parameters"));
    }
    let mut supported_algorithms = Vec::new();
    for param in params {
        let map = expect_map(param, "credential parameter")?;
        if let Some(cred_type) = map_get(map, "type")
            && expect_text(Some(cred_type), "credential type")? != "public-key"
        {
            continue;
        }
        if let Some(CborValue::Int(alg)) = map_get(map, "alg") {
            supported_algorithms.push(*alg);
        }
    }

    let exclude_credentials = match map_get(entries, 5) {
        Some(CborValue::Array(items)) => {
            if items.len() > 256 {
                return Err(PasskeyError::InvalidRequest("too many excluded credentials"));
            }
            let mut out = Vec::new();
            for item in items {
                let map = expect_map(item, "excludeList entry")?;
                out.push(expect_bytes(map_get(map, "id"), "excluded credential id")?.to_vec());
            }
            out
        }
        Some(_) => return Err(PasskeyError::InvalidRequest("invalid excludeList")),
        None => Vec::new(),
    };

    let (resident_key, user_verification) = match map_get(entries, 7) {
        Some(CborValue::Map(options)) => (
            optional_bool(map_get(options, "rk"))?,
            optional_bool(map_get(options, "uv"))?,
        ),
        Some(_) => return Err(PasskeyError::InvalidRequest("invalid options map")),
        None => (None, None),
    };

    Ok(MakeCredentialRequest {
        client_data_hash,
        rp_id,
        rp_name,
        user_handle,
        username,
        user_display_name,
        supported_algorithms,
        exclude_credentials,
        resident_key,
        user_verification,
    })
}

pub fn parse_get_assertion_request(input: &[u8]) -> Result<GetAssertionRequest, PasskeyError> {
    if input.is_empty() || input.len() > GET_ASSERTION_REQUEST_MAX_BYTES {
        return Err(PasskeyError::InvalidRequest("CTAP request size out of range"));
    }
    let value = decode_ctap(input)?;
    let entries = expect_map(&value, "getAssertion request")?;
    let rp_id = expect_text(map_get(entries, 1), "rpId")?.to_owned();
    if rp_id.is_empty() {
        return Err(PasskeyError::InvalidRequest("empty rpId"));
    }
    let client_data_hash = expect_bytes32(map_get(entries, 2), "clientDataHash")?;
    let allow_credentials = match map_get(entries, 3) {
        Some(CborValue::Array(items)) => {
            if items.len() > 256 {
                return Err(PasskeyError::InvalidRequest("too many allowed credentials"));
            }
            let mut out = Vec::new();
            for item in items {
                let map = expect_map(item, "allowList entry")?;
                out.push(expect_bytes(map_get(map, "id"), "allowed credential id")?.to_vec());
            }
            out
        }
        Some(_) => return Err(PasskeyError::InvalidRequest("invalid allowList")),
        None => Vec::new(),
    };
    let user_verification = match map_get(entries, 5) {
        Some(CborValue::Map(options)) => optional_bool(map_get(options, "uv"))?,
        Some(_) => return Err(PasskeyError::InvalidRequest("invalid options map")),
        None => None,
    };
    Ok(GetAssertionRequest {
        rp_id,
        client_data_hash,
        allow_credentials,
        user_verification,
    })
}

/// Encode a CTAP2 `authenticatorMakeCredential` response with `fmt: none`.
pub fn encode_make_credential_response(auth_data: &[u8]) -> Result<Vec<u8>, PasskeyError> {
    let value = CborValue::Map(vec![
        (CborValue::Int(1), CborValue::Text("none".into())),
        (CborValue::Int(2), CborValue::Bytes(auth_data.to_vec())),
        (CborValue::Int(3), CborValue::Map(Vec::new())),
    ]);
    encode_ctap(&value)
}

/// Encode a CTAP2 `authenticatorGetAssertion` response.
pub struct GetAssertionResponse<'a> {
    pub credential_id: &'a [u8],
    pub auth_data: &'a [u8],
    pub signature: &'a [u8],
    pub user_handle: Option<&'a [u8]>,
    pub username: Option<&'a str>,
    pub user_display_name: Option<&'a str>,
    pub number_of_credentials: Option<u32>,
}

pub fn encode_get_assertion_response(
    response: &GetAssertionResponse<'_>,
) -> Result<Vec<u8>, PasskeyError> {
    let credential = CborValue::Map(vec![
        (
            CborValue::Text("id".into()),
            CborValue::Bytes(response.credential_id.to_vec()),
        ),
        (
            CborValue::Text("type".into()),
            CborValue::Text("public-key".into()),
        ),
    ]);
    let mut entries = vec![
        (CborValue::Int(1), credential),
        (
            CborValue::Int(2),
            CborValue::Bytes(response.auth_data.to_vec()),
        ),
        (
            CborValue::Int(3),
            CborValue::Bytes(response.signature.to_vec()),
        ),
    ];
    if let Some(user_handle) = response.user_handle {
        let mut user = vec![(
            CborValue::Text("id".into()),
            CborValue::Bytes(user_handle.to_vec()),
        )];
        if let Some(username) = response.username {
            user.push((
                CborValue::Text("name".into()),
                CborValue::Text(username.to_owned()),
            ));
        }
        if let Some(display_name) = response.user_display_name {
            user.push((
                CborValue::Text("displayName".into()),
                CborValue::Text(display_name.to_owned()),
            ));
        }
        entries.push((CborValue::Int(4), CborValue::Map(user)));
    }
    if let Some(count) = response.number_of_credentials {
        entries.push((
            CborValue::Int(5),
            CborValue::Int(i64::from(count)),
        ));
    }
    encode_ctap(&CborValue::Map(entries))
}

fn map_get(entries: &[(CborValue, CborValue)], key: impl IntoCborKey) -> Option<&CborValue> {
    let wanted = key.into_key();
    entries
        .iter()
        .find(|(candidate, _)| *candidate == wanted)
        .map(|(_, value)| value)
}

trait IntoCborKey {
    fn into_key(self) -> CborValue;
}

impl IntoCborKey for i64 {
    fn into_key(self) -> CborValue {
        CborValue::Int(self)
    }
}

impl IntoCborKey for &str {
    fn into_key(self) -> CborValue {
        CborValue::Text(self.to_owned())
    }
}

fn expect_map<'a>(
    value: &'a CborValue,
    what: &'static str,
) -> Result<&'a [(CborValue, CborValue)], PasskeyError> {
    match value {
        CborValue::Map(entries) => Ok(entries),
        _ => Err(PasskeyError::InvalidRequest(what)),
    }
}

fn expect_bytes<'a>(value: Option<&'a CborValue>, what: &'static str) -> Result<&'a [u8], PasskeyError> {
    match value {
        Some(CborValue::Bytes(bytes)) => Ok(bytes),
        _ => Err(PasskeyError::InvalidRequest(what)),
    }
}

fn expect_bytes32(value: Option<&CborValue>, what: &'static str) -> Result<[u8; 32], PasskeyError> {
    let bytes = expect_bytes(value, what)?;
    if bytes.len() != 32 {
        return Err(PasskeyError::InvalidClientDataHash);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn expect_text<'a>(value: Option<&'a CborValue>, what: &'static str) -> Result<&'a str, PasskeyError> {
    match value {
        Some(CborValue::Text(text)) => Ok(text),
        _ => Err(PasskeyError::InvalidRequest(what)),
    }
}

fn optional_text(value: Option<&CborValue>) -> Result<Option<String>, PasskeyError> {
    match value {
        Some(CborValue::Text(text)) => Ok(Some(text.clone())),
        Some(_) => Err(PasskeyError::InvalidRequest("expected text")),
        None => Ok(None),
    }
}

fn optional_bool(value: Option<&CborValue>) -> Result<Option<bool>, PasskeyError> {
    match value {
        Some(CborValue::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(PasskeyError::InvalidRequest("expected boolean option")),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Minimal relaxed CSOR decoder for CTAP2 requests.
// ---------------------------------------------------------------------------

struct Decoder<'a> {
    input: &'a [u8],
    position: usize,
    items: usize,
}

impl<'a> Decoder<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            position: 0,
            items: 0,
        }
    }

    fn read_u8(&mut self) -> Result<u8, PasskeyError> {
        let byte = *self
            .input
            .get(self.position)
            .ok_or(PasskeyError::InvalidRequest("truncated CTAP CBOR"))?;
        self.position += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], PasskeyError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(PasskeyError::InvalidRequest("CTAP CBOR length overflow"))?;
        let slice = self
            .input
            .get(self.position..end)
            .ok_or(PasskeyError::InvalidRequest("truncated CTAP CBOR"))?;
        self.position = end;
        Ok(slice)
    }

    fn read_argument(&mut self, additional: u8) -> Result<u64, PasskeyError> {
        match additional {
            0..=23 => Ok(u64::from(additional)),
            24 => Ok(u64::from(self.read_u8()?)),
            25 => {
                let bytes = self.read_exact(2)?;
                Ok(u64::from(u16::from_be_bytes([bytes[0], bytes[1]])))
            }
            26 => {
                let bytes = self.read_exact(4)?;
                Ok(u64::from(u32::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ])))
            }
            27 => {
                let bytes = self.read_exact(8)?;
                let mut array = [0u8; 8];
                array.copy_from_slice(bytes);
                Ok(u64::from_be_bytes(array))
            }
            _ => Err(PasskeyError::InvalidRequest("unsupported CBOR additional info")),
        }
    }

    fn count_item(&mut self) -> Result<(), PasskeyError> {
        self.items += 1;
        if self.items > 20_000 {
            return Err(PasskeyError::InvalidRequest("CTAP CBOR item limit exceeded"));
        }
        Ok(())
    }

    fn decode_value(&mut self, depth: usize) -> Result<CborValue, PasskeyError> {
        if depth > 24 {
            return Err(PasskeyError::InvalidRequest("CTAP CBOR nesting too deep"));
        }
        self.count_item()?;
        let initial = self.read_u8()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        match major {
            0 => {
                let argument = self.read_argument(additional)?;
                let value = i64::try_from(argument)
                    .map_err(|_| PasskeyError::InvalidRequest("CBOR integer out of range"))?;
                Ok(CborValue::Int(value))
            }
            1 => {
                let argument = self.read_argument(additional)?;
                let value = i64::try_from(argument)
                    .map_err(|_| PasskeyError::InvalidRequest("CBOR integer out of range"))?;
                Ok(CborValue::Int(-1 - value))
            }
            2 => {
                let len = self.read_length(additional)?;
                Ok(CborValue::Bytes(self.read_exact(len)?.to_vec()))
            }
            3 => {
                let len = self.read_length(additional)?;
                let bytes = self.read_exact(len)?;
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| PasskeyError::InvalidRequest("invalid UTF-8 in CBOR"))?;
                Ok(CborValue::Text(text.to_owned()))
            }
            4 => {
                let len = self.read_length(additional)?;
                if len > self.input.len() - self.position {
                    return Err(PasskeyError::InvalidRequest("truncated CTAP CBOR array"));
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.decode_value(depth + 1)?);
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                let len = self.read_length(additional)?;
                if len > (self.input.len() - self.position) / 2 {
                    return Err(PasskeyError::InvalidRequest("truncated CTAP CBOR map"));
                }
                let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(len);
                for _ in 0..len {
                    let key = self.decode_value(depth + 1)?;
                    if entries.iter().any(|(existing, _)| *existing == key) {
                        return Err(PasskeyError::InvalidRequest("duplicate CBOR map key"));
                    }
                    let value = self.decode_value(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(CborValue::Map(entries))
            }
            6 => Err(PasskeyError::InvalidRequest("CBOR tags are not supported")),
            7 => match additional {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                _ => Err(PasskeyError::InvalidRequest("unsupported CBOR simple value")),
            },
            _ => Err(PasskeyError::InvalidRequest("invalid CBOR major type")),
        }
    }

    fn read_length(&mut self, additional: u8) -> Result<usize, PasskeyError> {
        let value = self.read_argument(additional)?;
        usize::try_from(value).map_err(|_| PasskeyError::InvalidRequest("CBOR length overflow"))
    }
}

fn decode_ctap(input: &[u8]) -> Result<CborValue, PasskeyError> {
    let mut decoder = Decoder::new(input);
    let value = decoder.decode_value(0)?;
    if decoder.position != input.len() {
        return Err(PasskeyError::InvalidRequest("trailing bytes after CBOR value"));
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Order-preserving CTAP2 encoder (RFC 7049 canonical map order is constructed
// explicitly by the response builders above).
// ---------------------------------------------------------------------------

fn push_type_and_argument(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major_bits = major << 5;
    if argument < 24 {
        out.push(major_bits | argument as u8);
    } else if argument <= u64::from(u8::MAX) {
        out.push(major_bits | 24);
        out.push(argument as u8);
    } else if argument <= u64::from(u16::MAX) {
        out.push(major_bits | 25);
        out.extend_from_slice(&(argument as u16).to_be_bytes());
    } else if argument <= u64::from(u32::MAX) {
        out.push(major_bits | 26);
        out.extend_from_slice(&(argument as u32).to_be_bytes());
    } else {
        out.push(major_bits | 27);
        out.extend_from_slice(&argument.to_be_bytes());
    }
}

fn encode_value(value: &CborValue, out: &mut Vec<u8>) -> Result<(), PasskeyError> {
    match value {
        CborValue::Null => out.push(0xf6),
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Int(number) if *number >= 0 => {
            push_type_and_argument(out, 0, *number as u64);
        }
        CborValue::Int(number) => {
            let argument = (-1i128 - i128::from(*number)) as u64;
            push_type_and_argument(out, 1, argument);
        }
        CborValue::Bytes(bytes) => {
            push_type_and_argument(out, 2, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        CborValue::Text(text) => {
            push_type_and_argument(out, 3, text.len() as u64);
            out.extend_from_slice(text.as_bytes());
        }
        CborValue::Array(items) => {
            push_type_and_argument(out, 4, items.len() as u64);
            for item in items {
                encode_value(item, out)?;
            }
        }
        CborValue::Map(entries) => {
            push_type_and_argument(out, 5, entries.len() as u64);
            for (key, val) in entries {
                encode_value(key, out)?;
                encode_value(val, out)?;
            }
        }
    }
    Ok(())
}

fn encode_ctap(value: &CborValue) -> Result<Vec<u8>, PasskeyError> {
    let mut out = Vec::new();
    encode_value(value, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: Vec<(CborValue, CborValue)>) -> CborValue {
        CborValue::Map(entries)
    }

    fn text(value: &str) -> CborValue {
        CborValue::Text(value.into())
    }

    fn sample_make_credential(client_data_hash: [u8; 32]) -> Vec<u8> {
        // Deliberately non-canonical key order for some nested maps to make
        // sure CTAP requests are parsed regardless of RFC 7049/8949 ordering.
        let request = map(vec![
            (CborValue::Int(1), CborValue::Bytes(client_data_hash.to_vec())),
            (
                CborValue::Int(2),
                map(vec![
                    (text("name"), text("Example Corp")),
                    (text("id"), text("example.com")),
                ]),
            ),
            (
                CborValue::Int(3),
                map(vec![
                    (text("displayName"), text("Alice Example")),
                    (text("name"), text("alice@example.com")),
                    (text("id"), CborValue::Bytes(vec![1, 2, 3, 4])),
                ]),
            ),
            (
                CborValue::Int(4),
                CborValue::Array(vec![map(vec![
                    (text("type"), text("public-key")),
                    (CborValue::Text("alg".into()), CborValue::Int(-7)),
                ])]),
            ),
            (
                CborValue::Int(5),
                CborValue::Array(vec![map(vec![
                    (text("type"), text("public-key")),
                    (text("id"), CborValue::Bytes(vec![9, 9, 9])),
                ])]),
            ),
            (
                CborValue::Int(7),
                map(vec![
                    (text("uv"), CborValue::Bool(true)),
                    (text("rk"), CborValue::Bool(true)),
                ]),
            ),
        ]);
        encode_ctap(&request).unwrap()
    }

    #[test]
    fn parses_make_credential_request() {
        let hash = [0x33; 32];
        let bytes = sample_make_credential(hash);
        let parsed = parse_make_credential_request(&bytes).unwrap();
        assert_eq!(parsed.client_data_hash, hash);
        assert_eq!(parsed.rp_id, "example.com");
        assert_eq!(parsed.rp_name.as_deref(), Some("Example Corp"));
        assert_eq!(parsed.user_handle, vec![1, 2, 3, 4]);
        assert_eq!(parsed.username, "alice@example.com");
        assert_eq!(parsed.user_display_name.as_deref(), Some("Alice Example"));
        assert_eq!(parsed.supported_algorithms, vec![-7]);
        assert_eq!(parsed.exclude_credentials, vec![vec![9, 9, 9]]);
        assert_eq!(parsed.resident_key, Some(true));
        assert_eq!(parsed.user_verification, Some(true));
        parsed.ensure_es256().unwrap();

        let mut unsupported = parsed.clone();
        unsupported.supported_algorithms = vec![-257];
        assert_eq!(
            unsupported.ensure_es256().unwrap_err(),
            PasskeyError::UnsupportedAlgorithm
        );
    }

    #[test]
    fn rejects_malformed_make_credential_requests() {
        let hash = [0x44; 32];
        let mut bytes = sample_make_credential(hash);
        bytes.push(0);
        assert!(parse_make_credential_request(&bytes).is_err());
        assert!(parse_make_credential_request(&[]).is_err());

        // Truncated every way through the request must fail without panicking.
        let complete = sample_make_credential(hash);
        for length in 0..complete.len() {
            assert!(parse_make_credential_request(&complete[..length]).is_err());
        }
        let decoded = decode_ctap(&complete).unwrap();
        let CborValue::Map(entries) = decoded else {
            panic!("map expected");
        };
        let mut wrong_hash = entries.clone();
        wrong_hash[0].1 = CborValue::Bytes(vec![1; 31]);
        assert!(parse_make_credential_request(&encode_ctap(&CborValue::Map(wrong_hash)).unwrap()).is_err());
    }

    #[test]
    fn parses_get_assertion_request_and_encodes_response() {
        let hash = [0x55; 32];
        let request = map(vec![
            (CborValue::Int(1), text("example.com")),
            (CborValue::Int(2), CborValue::Bytes(hash.to_vec())),
            (
                CborValue::Int(3),
                CborValue::Array(vec![map(vec![
                    (text("type"), text("public-key")),
                    (text("id"), CborValue::Bytes(vec![7; 32])),
                ])]),
            ),
            (
                CborValue::Int(5),
                map(vec![(text("uv"), CborValue::Bool(true))]),
            ),
        ]);
        let bytes = encode_ctap(&request).unwrap();
        let parsed = parse_get_assertion_request(&bytes).unwrap();
        assert_eq!(parsed.rp_id, "example.com");
        assert_eq!(parsed.client_data_hash, hash);
        assert_eq!(parsed.allow_credentials, vec![vec![7; 32]]);
        assert_eq!(parsed.user_verification, Some(true));

        let response = encode_get_assertion_response(&GetAssertionResponse {
            credential_id: &[7; 32],
            auth_data: &[1, 2, 3],
            signature: &[4, 5, 6],
            user_handle: Some(&[8, 9]),
            username: Some("alice"),
            user_display_name: Some("Alice"),
            number_of_credentials: Some(1),
        })
        .unwrap();
        let decoded = decode_ctap(&response).unwrap();
        let CborValue::Map(entries) = decoded else {
            panic!("map expected");
        };
        assert!(map_get(&entries, 1).is_some());
        assert_eq!(
            map_get(&entries, 2),
            Some(&CborValue::Bytes(vec![1, 2, 3]))
        );
        assert_eq!(map_get(&entries, 5), Some(&CborValue::Int(1)));
        let Some(CborValue::Map(user)) = map_get(&entries, 4) else {
            panic!("user map expected");
        };
        assert_eq!(map_get(user, "id"), Some(&CborValue::Bytes(vec![8, 9])));
        assert_eq!(map_get(user, "name"), Some(&text("alice")));

        let make_response = encode_make_credential_response(&[0xaa, 0xbb]).unwrap();
        let decoded = decode_ctap(&make_response).unwrap();
        let CborValue::Map(entries) = decoded else {
            panic!("map expected");
        };
        assert_eq!(map_get(&entries, 1), Some(&text("none")));
        assert_eq!(
            map_get(&entries, 2),
            Some(&CborValue::Bytes(vec![0xaa, 0xbb]))
        );
        assert_eq!(map_get(&entries, 3), Some(&CborValue::Map(Vec::new())));
    }

    #[test]
    fn rejects_duplicate_keys_and_tags_and_floats() {
        // {1: 1, 1: 2}
        let duplicate = [0xa2, 0x01, 0x01, 0x01, 0x02];
        assert!(parse_get_assertion_request(&duplicate).is_err());
        let tag = [0xc0, 0x00];
        assert!(parse_get_assertion_request(&tag).is_err());
        let float = [0xf9, 0x3c, 0x00];
        assert!(parse_get_assertion_request(&float).is_err());
        let indefinite = [0xbf, 0xff];
        assert!(parse_get_assertion_request(&indefinite).is_err());
    }
}
