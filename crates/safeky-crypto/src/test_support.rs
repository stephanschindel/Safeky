// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared helpers for known-answer tests.

use std::collections::BTreeMap;

pub const MLKEM768_KEYGEN: &str = include_str!("../tests/fixtures/mlkem768_keygen_tc26.txt");
pub const MLKEM768_ENCAP: &str = include_str!("../tests/fixtures/mlkem768_encap_tc26.txt");
pub const MLKEM768_DECAP: &str = include_str!("../tests/fixtures/mlkem768_decap_tc86.txt");
pub const MLDSA65_KEYGEN: &str = include_str!("../tests/fixtures/mldsa65_keygen_tc26.txt");
pub const MLDSA65_SIGGEN: &str = include_str!("../tests/fixtures/mldsa65_siggen_tc31.txt");

pub fn hex_decode(text: &str) -> Vec<u8> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(cleaned.len().is_multiple_of(2), "odd hex length");
    cleaned
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII hex");
            u8::from_str_radix(pair, 16).expect("valid hex")
        })
        .collect()
}

/// Parse a `key=hexvalue` fixture file, ignoring comments and blank lines.
pub fn fixture_fields(text: &str) -> BTreeMap<String, Vec<u8>> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').expect("fixture line has '='");
        assert!(
            fields.insert(key.to_owned(), hex_decode(value)).is_none(),
            "duplicate fixture field {key}"
        );
    }
    fields
}

pub fn field<'a>(fields: &'a BTreeMap<String, Vec<u8>>, name: &str) -> &'a [u8] {
    fields
        .get(name)
        .unwrap_or_else(|| panic!("missing fixture field {name}"))
        .as_slice()
}
