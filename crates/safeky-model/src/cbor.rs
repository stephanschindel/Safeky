// SPDX-License-Identifier: GPL-3.0-or-later
//! Strict canonical CBOR codec for Safeky's encrypted and signed structures.
//!
//! Implements the subset of RFC 8949 needed by Safeky:
//! - integers (major types 0 and 1), byte strings, text strings, arrays, maps,
//!   `false`, `true`, `null`;
//! - definite lengths only;
//! - preferred (shortest) integer and length encodings;
//! - map keys sorted bytewise lexicographically by their encoded form
//!   (RFC 8949 § 4.2.1 Core Deterministic Encoding).
//!
//! Deliberately unsupported: tags, floats, indefinite lengths, other simple
//! values. Decoding rejects non-canonical input, duplicate map keys and
//! trailing bytes. Limits guard against resource exhaustion from untrusted
//! input.

use std::fmt;

/// Maximum nesting depth for decoded values.
pub const DEFAULT_MAX_DEPTH: usize = 32;
/// Maximum number of CBOR data items in a decoded value.
pub const DEFAULT_MAX_ITEMS: usize = 100_000;

/// A CBOR value in Safeky's canonical subset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Non-negative values encode as major type 0, negative as major type 1.
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Entries are emitted sorted by the canonical encoding of their keys.
    Map(Vec<(Value, Value)>),
}

impl Value {
    pub fn text(value: impl Into<String>) -> Self {
        Self::Text(value.into())
    }

    pub fn bytes(value: impl Into<Vec<u8>>) -> Self {
        Self::Bytes(value.into())
    }

    pub fn uint(value: u64) -> Result<Self, CborError> {
        let value = i64::try_from(value).map_err(|_| CborError::IntegerOutOfRange)?;
        Ok(Self::Int(value))
    }

    pub fn map(entries: Vec<(Value, Value)>) -> Self {
        Self::Map(entries)
    }
}

/// Decoder resource limits.
#[derive(Clone, Copy, Debug)]
pub struct DecodeLimits {
    pub max_depth: usize,
    pub max_items: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_items: DEFAULT_MAX_ITEMS,
        }
    }
}

/// Reasons canonical CBOR encoding or decoding failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborError {
    UnexpectedEnd,
    TrailingBytes,
    NonCanonicalInteger { major: u8 },
    IndefiniteLength,
    ReservedAdditionalInfo(u8),
    UnsupportedMajorType(u8),
    UnsupportedSimpleValue(u8),
    IntegerOutOfRange,
    InvalidUtf8,
    DuplicateMapKey,
    MapKeysNotCanonical,
    LengthOverflow,
    LimitExceeded(&'static str),
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEnd => write!(f, "unexpected end of CBOR input"),
            Self::TrailingBytes => write!(f, "trailing bytes after CBOR value"),
            Self::NonCanonicalInteger { major } => {
                write!(f, "non-canonical integer encoding for major type {major}")
            }
            Self::IndefiniteLength => write!(f, "indefinite lengths are not allowed"),
            Self::ReservedAdditionalInfo(ai) => {
                write!(f, "reserved additional information value {ai}")
            }
            Self::UnsupportedMajorType(major) => write!(f, "unsupported CBOR major type {major}"),
            Self::UnsupportedSimpleValue(value) => {
                write!(
                    f,
                    "unsupported simple value or float (additional info {value})"
                )
            }
            Self::IntegerOutOfRange => write!(f, "integer outside Safeky's supported range"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in CBOR text string"),
            Self::DuplicateMapKey => write!(f, "duplicate CBOR map key"),
            Self::MapKeysNotCanonical => write!(f, "CBOR map keys are not in canonical order"),
            Self::LengthOverflow => write!(f, "CBOR length does not fit in memory"),
            Self::LimitExceeded(what) => write!(f, "CBOR decode limit exceeded: {what}"),
        }
    }
}

impl std::error::Error for CborError {}

fn write_type_and_argument(out: &mut Vec<u8>, major: u8, argument: u64) {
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

fn encode_into(value: &Value, out: &mut Vec<u8>) -> Result<(), CborError> {
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Int(n) if *n >= 0 => {
            write_type_and_argument(out, 0, *n as u64);
        }
        Value::Int(n) => {
            // -1 - n fits in u64 for every i64, including i64::MIN.
            let argument = (-1i128 - i128::from(*n)) as u64;
            write_type_and_argument(out, 1, argument);
        }
        Value::Bytes(bytes) => {
            write_type_and_argument(out, 2, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            write_type_and_argument(out, 3, text.len() as u64);
            out.extend_from_slice(text.as_bytes());
        }
        Value::Array(items) => {
            write_type_and_argument(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out)?;
            }
        }
        Value::Map(entries) => {
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (key, val) in entries {
                let mut key_bytes = Vec::new();
                encode_into(key, &mut key_bytes)?;
                let mut value_bytes = Vec::new();
                encode_into(val, &mut value_bytes)?;
                encoded.push((key_bytes, value_bytes));
            }
            // RFC 8949 § 4.2.1: bytewise lexicographic order of encoded keys.
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in encoded.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(CborError::DuplicateMapKey);
                }
            }
            write_type_and_argument(out, 5, encoded.len() as u64);
            for (key, val) in encoded {
                out.extend_from_slice(&key);
                out.extend_from_slice(&val);
            }
        }
    }
    Ok(())
}

/// Encode a value in canonical CBOR.
///
/// Map entries are sorted canonically regardless of input order. Duplicate map
/// keys (after encoding) are rejected instead of silently overwritten.
pub fn encode(value: &Value) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    encode_into(value, &mut out)?;
    Ok(out)
}

struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
    items: usize,
    limits: DecodeLimits,
}

impl<'a> Decoder<'a> {
    fn new(input: &'a [u8], limits: DecodeLimits) -> Self {
        Self {
            input,
            pos: 0,
            items: 0,
            limits,
        }
    }

    fn read_u8(&mut self) -> Result<u8, CborError> {
        let byte = *self.input.get(self.pos).ok_or(CborError::UnexpectedEnd)?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], CborError> {
        let end = self.pos.checked_add(len).ok_or(CborError::LengthOverflow)?;
        if end > self.input.len() {
            return Err(CborError::UnexpectedEnd);
        }
        let slice = &self.input[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_argument(&mut self, ai: u8, major: u8) -> Result<u64, CborError> {
        let value = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = u64::from(self.read_u8()?);
                if v < 24 {
                    return Err(CborError::NonCanonicalInteger { major });
                }
                v
            }
            25 => {
                let bytes: [u8; 2] = self.read_exact(2)?.try_into().expect("length checked");
                let v = u64::from(u16::from_be_bytes(bytes));
                if v <= u64::from(u8::MAX) {
                    return Err(CborError::NonCanonicalInteger { major });
                }
                v
            }
            26 => {
                let bytes: [u8; 4] = self.read_exact(4)?.try_into().expect("length checked");
                let v = u64::from(u32::from_be_bytes(bytes));
                if v <= u64::from(u16::MAX) {
                    return Err(CborError::NonCanonicalInteger { major });
                }
                v
            }
            27 => {
                let bytes: [u8; 8] = self.read_exact(8)?.try_into().expect("length checked");
                let v = u64::from_be_bytes(bytes);
                if v <= u64::from(u32::MAX) {
                    return Err(CborError::NonCanonicalInteger { major });
                }
                v
            }
            28..=30 => return Err(CborError::ReservedAdditionalInfo(ai)),
            31 => return Err(CborError::IndefiniteLength),
            _ => unreachable!("5-bit additional info"),
        };
        Ok(value)
    }

    fn to_len(value: u64) -> Result<usize, CborError> {
        let len = usize::try_from(value).map_err(|_| CborError::LengthOverflow)?;
        Ok(len)
    }

    fn count_item(&mut self) -> Result<(), CborError> {
        self.items = self.items.saturating_add(1);
        if self.items > self.limits.max_items {
            return Err(CborError::LimitExceeded("maximum number of items"));
        }
        Ok(())
    }

    fn decode_value(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > self.limits.max_depth {
            return Err(CborError::LimitExceeded("maximum nesting depth"));
        }
        self.count_item()?;
        let initial = self.read_u8()?;
        let major = initial >> 5;
        let ai = initial & 0x1f;

        match major {
            0 => {
                let argument = self.read_argument(ai, major)?;
                let value = i64::try_from(argument).map_err(|_| CborError::IntegerOutOfRange)?;
                Ok(Value::Int(value))
            }
            1 => {
                let argument = self.read_argument(ai, major)?;
                let argument = i64::try_from(argument).map_err(|_| CborError::IntegerOutOfRange)?;
                Ok(Value::Int(-1 - argument))
            }
            2 => {
                let len = Self::to_len(self.read_argument(ai, major)?)?;
                let bytes = self.read_exact(len)?;
                Ok(Value::Bytes(bytes.to_vec()))
            }
            3 => {
                let len = Self::to_len(self.read_argument(ai, major)?)?;
                let bytes = self.read_exact(len)?;
                let text = std::str::from_utf8(bytes).map_err(|_| CborError::InvalidUtf8)?;
                Ok(Value::Text(text.to_owned()))
            }
            4 => {
                let len = Self::to_len(self.read_argument(ai, major)?)?;
                // Each element consumes at least one byte; this also prevents
                // huge allocations for impossible lengths.
                if len > self.input.len() - self.pos {
                    return Err(CborError::UnexpectedEnd);
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.decode_value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let len = Self::to_len(self.read_argument(ai, major)?)?;
                // Each pair consumes at least two bytes.
                if len > (self.input.len() - self.pos) / 2 {
                    return Err(CborError::UnexpectedEnd);
                }
                let mut entries = Vec::with_capacity(len);
                let mut previous_key: Option<(usize, usize)> = None;
                for _ in 0..len {
                    let key_start = self.pos;
                    let key = self.decode_value(depth + 1)?;
                    let key_end = self.pos;
                    if let Some((prev_start, prev_end)) = previous_key {
                        let prev = &self.input[prev_start..prev_end];
                        let current = &self.input[key_start..key_end];
                        if current == prev {
                            return Err(CborError::DuplicateMapKey);
                        }
                        if current < prev {
                            return Err(CborError::MapKeysNotCanonical);
                        }
                    }
                    previous_key = Some((key_start, key_end));
                    let value = self.decode_value(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            6 => Err(CborError::UnsupportedMajorType(6)),
            7 => match ai {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                28..=30 => Err(CborError::ReservedAdditionalInfo(ai)),
                31 => Err(CborError::IndefiniteLength),
                other => Err(CborError::UnsupportedSimpleValue(other)),
            },
            _ => unreachable!("CBOR major type is 3 bits"),
        }
    }
}

/// Decode canonical CBOR with default limits. Rejects any non-canonical input
/// and trailing bytes.
pub fn decode(input: &[u8]) -> Result<Value, CborError> {
    decode_with_limits(input, DecodeLimits::default())
}

/// Decode canonical CBOR with explicit resource limits.
pub fn decode_with_limits(input: &[u8], limits: DecodeLimits) -> Result<Value, CborError> {
    let mut decoder = Decoder::new(input, limits);
    let value = decoder.decode_value(0)?;
    if decoder.pos != input.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn t(s: &str) -> Value {
        Value::Text(s.to_owned())
    }

    #[test]
    fn rfc8949_integer_examples() {
        let cases: &[(i64, &str)] = &[
            (0, "00"),
            (1, "01"),
            (10, "0a"),
            (23, "17"),
            (24, "1818"),
            (25, "1819"),
            (100, "1864"),
            (1000, "1903e8"),
            (1_000_000, "1a000f4240"),
            (1_000_000_000_000, "1b000000e8d4a51000"),
            (-1, "20"),
            (-10, "29"),
            (-24, "37"),
            (-25, "3818"),
            (-100, "3863"),
            (-1000, "3903e7"),
            (i64::MAX, "1b7fffffffffffffff"),
            (i64::MIN, "3b7fffffffffffffff"),
        ];
        for (value, expected) in cases {
            let encoded = encode(&Value::Int(*value)).unwrap();
            assert_eq!(hex(&encoded), *expected, "encoding {value}");
            assert_eq!(decode(&encoded).unwrap(), Value::Int(*value));
        }
    }

    #[test]
    fn rfc8949_simple_values_and_strings() {
        assert_eq!(hex(&encode(&Value::Bool(false)).unwrap()), "f4");
        assert_eq!(hex(&encode(&Value::Bool(true)).unwrap()), "f5");
        assert_eq!(hex(&encode(&Value::Null).unwrap()), "f6");
        assert_eq!(hex(&encode(&Value::Bytes(vec![])).unwrap()), "40");
        assert_eq!(
            hex(&encode(&Value::Bytes(vec![1, 2, 3, 4])).unwrap()),
            "4401020304"
        );
        assert_eq!(hex(&encode(&Value::Text(String::new())).unwrap()), "60");
        assert_eq!(hex(&encode(&t("a")).unwrap()), "6161");
        assert_eq!(hex(&encode(&t("IETF")).unwrap()), "6449455446");
        assert_eq!(hex(&encode(&t("ü")).unwrap()), "62c3bc");
    }

    #[test]
    fn arrays_and_canonical_map_key_order() {
        let array = Value::Array(vec![Value::Int(1), Value::Int(2), Value::Int(3)]);
        assert_eq!(hex(&encode(&array).unwrap()), "83010203");

        // RFC 8949 § 4.2.3 example: bytewise lexicographic order puts 10 (0x0a)
        // before "a" (0x6161), unlike length-first order.
        let map = Value::Map(vec![
            (t("a"), Value::Int(1)),
            (Value::Int(10), Value::Int(2)),
        ]);
        let encoded = encode(&map).unwrap();
        assert_eq!(hex(&encoded), "a20a02616101");
        assert_eq!(
            decode(&encoded).unwrap(),
            Value::Map(vec![
                (Value::Int(10), Value::Int(2)),
                (t("a"), Value::Int(1))
            ])
        );

        // Input order does not matter for the encoder: output is canonical.
        let unsorted = Value::Map(vec![(t("b"), Value::Int(2)), (t("a"), Value::Int(1))]);
        assert_eq!(hex(&encode(&unsorted).unwrap()), "a2616101616202");
    }

    #[test]
    fn encoder_rejects_duplicate_keys_and_decoder_rejects_unsorted_or_duplicate() {
        let duplicate = Value::Map(vec![(t("a"), Value::Int(1)), (t("a"), Value::Int(2))]);
        assert_eq!(encode(&duplicate), Err(CborError::DuplicateMapKey));

        // {"b": 2, "a": 1} is not in canonical key order.
        let unsorted = [0xa2, 0x61, b'b', 0x02, 0x61, b'a', 0x01];
        assert_eq!(decode(&unsorted), Err(CborError::MapKeysNotCanonical));

        // {"a": 1, "a": 2} duplicate key.
        let duplicate = [0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
        assert_eq!(decode(&duplicate), Err(CborError::DuplicateMapKey));
    }

    #[test]
    fn decoder_rejects_non_canonical_integers_and_lengths() {
        // 23 encoded in one byte instead of inline.
        assert_eq!(
            decode(&[0x18, 0x17]),
            Err(CborError::NonCanonicalInteger { major: 0 })
        );
        // 255 encoded in two bytes.
        assert_eq!(
            decode(&[0x19, 0x00, 0xff]),
            Err(CborError::NonCanonicalInteger { major: 0 })
        );
        // -1 encoded with an extra argument width.
        assert_eq!(
            decode(&[0x38, 0x00]),
            Err(CborError::NonCanonicalInteger { major: 1 })
        );
        // Indefinite array.
        assert_eq!(decode(&[0x9f, 0xff]), Err(CborError::IndefiniteLength));
        // Reserved additional info.
        assert_eq!(decode(&[0x1c]), Err(CborError::ReservedAdditionalInfo(28)));
    }

    #[test]
    fn decoder_rejects_unsupported_types_and_malformed_input() {
        assert_eq!(
            decode(&[0xc0, 0x00]),
            Err(CborError::UnsupportedMajorType(6))
        );
        assert_eq!(
            decode(&[0xf9, 0x3c, 0x00]),
            Err(CborError::UnsupportedSimpleValue(25))
        );
        assert_eq!(
            decode(&[0x63, 0xff, 0xfe, 0xfd]),
            Err(CborError::InvalidUtf8)
        );
        assert_eq!(decode(&[0x82, 0x01]), Err(CborError::UnexpectedEnd));
        assert_eq!(decode(&[0x01, 0x02]), Err(CborError::TrailingBytes));
        assert_eq!(decode(&[]), Err(CborError::UnexpectedEnd));
        // Huge declared array length cannot allocate its way to success.
        assert_eq!(
            decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Err(CborError::UnexpectedEnd)
        );
    }

    #[test]
    fn limits_are_enforced() {
        let deep = [0x81, 0x81, 0x81, 0x81, 0x01];
        assert_eq!(
            decode_with_limits(
                &deep,
                DecodeLimits {
                    max_depth: 2,
                    max_items: 100
                }
            ),
            Err(CborError::LimitExceeded("maximum nesting depth"))
        );
        let items = [0x83, 0x01, 0x02, 0x03];
        assert_eq!(
            decode_with_limits(
                &items,
                DecodeLimits {
                    max_depth: 10,
                    max_items: 2
                }
            ),
            Err(CborError::LimitExceeded("maximum number of items"))
        );
    }

    #[test]
    fn nested_roundtrip_and_idempotent_reencoding() {
        let value = Value::Map(vec![
            (
                t("z"),
                Value::Array(vec![
                    Value::Map(vec![
                        (t("b"), Value::Int(-5)),
                        (t("a"), Value::Bytes(vec![0, 1, 2])),
                    ]),
                    Value::Null,
                    Value::Bool(true),
                ]),
            ),
            (t("a"), Value::Text("hello".into())),
        ]);
        let encoded = encode(&value).unwrap();
        let decoded = decode(&encoded).unwrap();
        // The decoder returns maps in canonical key order, so compare via a
        // second canonical encoding instead of comparing to the unsorted input.
        assert_eq!(encode(&decoded).unwrap(), encoded);
        assert_eq!(encode(&value).unwrap(), encode(&decoded).unwrap());
    }
}
