// SPDX-License-Identifier: GPL-3.0-or-later
//! Prints the canonical CBOR encoding of a minimal secure note.
//! Used to inspect and freeze the v1 wire format in tests.

use safeky_model::{Item, ItemId, ItemKind};

fn main() {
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
    let bytes = item.to_canonical_cbor().expect("encode item");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    println!("{hex}");
    println!("{} bytes", bytes.len());
}
