// SPDX-License-Identifier: GPL-3.0-or-later
//! Mapping between canonical [`safeky_model::Item`] values and the per-field
//! causal registers stored in a [`SyncNode`](crate::SyncNode).
//!
//! Each top-level item field and each kind-specific subfield gets its own
//! register so concurrent offline edits to e.g. `login.password` surface as a
//! field conflict. Optional fields are represented as `Value::Null` when absent
//! so removing an optional value is a regular causal update.

use std::collections::BTreeMap;

use safeky_model::cbor::{self, Value};
use safeky_model::{Item, ItemId};

use crate::P2pError;

const OPTIONAL_FIELDS: &[&str] = &["folder_id"];
const LOGIN_OPTIONAL: &[&str] = &["totp"];
const CARD_OPTIONAL: &[&str] = &["brand"];
const IDENTITY_OPTIONAL: &[&str] = &["address_line2"];

fn optional_fields_for_kind(kind: &str) -> &'static [&'static str] {
    match kind {
        "login" => LOGIN_OPTIONAL,
        "card" => CARD_OPTIONAL,
        "identity" => IDENTITY_OPTIONAL,
        _ => &[],
    }
}

/// Convert a validated model item into causal field registers.
pub fn item_to_fields(item: &Item) -> Result<BTreeMap<String, Value>, P2pError> {
    let value = item.to_value()?;
    let Value::Map(entries) = value else {
        return Err(P2pError::Format("item value must be a map".into()));
    };
    let mut fields = BTreeMap::new();
    let mut kind = String::new();
    for (key, value) in entries {
        let Value::Text(key) = key else {
            return Err(P2pError::Format("item map key must be text".into()));
        };
        match key.as_str() {
            "schema" | "id" => {}
            "kind" => {
                let Value::Text(name) = &value else {
                    return Err(P2pError::Format("item.kind must be text".into()));
                };
                kind = name.clone();
                fields.insert("kind".into(), value);
            }
            "login" | "card" | "identity" => {
                let Value::Map(nested) = value else {
                    return Err(P2pError::Format("item kind block must be a map".into()));
                };
                for (subkey, subvalue) in nested {
                    let Value::Text(subkey) = subkey else {
                        return Err(P2pError::Format("item kind block key must be text".into()));
                    };
                    fields.insert(format!("{key}.{subkey}"), subvalue);
                }
            }
            _ => {
                fields.insert(key, value);
            }
        }
    }
    if kind.is_empty() {
        return Err(P2pError::Format("item has no kind".into()));
    }
    for optional in OPTIONAL_FIELDS {
        fields.entry((*optional).to_owned()).or_insert(Value::Null);
    }
    for optional in optional_fields_for_kind(&kind) {
        fields
            .entry(format!("{kind}.{optional}"))
            .or_insert(Value::Null);
    }
    // Normalize nested maps to canonical key order so that a locally built
    // value compares equal to the same value after a CBOR wire round-trip.
    let mut normalized = BTreeMap::new();
    for (name, value) in fields {
        normalized.insert(name, canonicalize_value(value)?);
    }
    Ok(normalized)
}

fn canonicalize_value(value: Value) -> Result<Value, P2pError> {
    let encoded = cbor::encode(&value)?;
    Ok(cbor::decode(&encoded)?)
}

/// Reconstruct a validated model item from single-valued field registers.
pub fn fields_to_item(item_id: ItemId, fields: &BTreeMap<String, Value>) -> Result<Item, P2pError> {
    let Some(Value::Text(kind)) = fields.get("kind") else {
        return Err(P2pError::Format("item has no kind field".into()));
    };
    let kind = kind.clone();
    let mut entries: Vec<(Value, Value)> = vec![
        (Value::Text("schema".into()), Value::Int(1)),
        (
            Value::Text("id".into()),
            Value::Bytes(item_id.to_bytes().to_vec()),
        ),
    ];
    let mut nested: Vec<(Value, Value)> = Vec::new();
    for (name, value) in fields {
        if name == "kind" {
            entries.push((Value::Text("kind".into()), Value::Text(kind.clone())));
            continue;
        }
        if matches!(value, Value::Null) {
            // Null represents an absent optional field.
            continue;
        }
        if let Some((prefix, subkey)) = name.split_once('.') {
            if prefix == kind {
                nested.push((Value::Text(subkey.to_owned()), value.clone()));
            }
            continue;
        }
        entries.push((Value::Text(name.clone()), value.clone()));
    }
    if kind != "secure_note" {
        entries.push((Value::Text(kind), Value::Map(nested)));
    }
    let item = Item::from_value(Value::Map(entries))?;
    if item.id != item_id {
        return Err(P2pError::Format("item id mismatch".into()));
    }
    Ok(item)
}
