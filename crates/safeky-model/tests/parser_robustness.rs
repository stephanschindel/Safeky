// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic parser-robustness properties for the canonical model.
//!
//! These tests are a lightweight, dependency-free stand-in for full fuzzing:
//! deterministic bit/byte mutations, every strict prefix, and random short
//! inputs must never panic. Accepted canonical CBOR must re-encode byte-for-byte
//! identically (strict canonicality property).

#![forbid(unsafe_code)]

use safeky_model::{
    AttachmentId, AttachmentRef, CustomField, Folder, FolderId, Item, ItemId, ItemKind, LoginData,
    Totp, TotpAlgorithm,
};

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn sample_item() -> Item {
    Item {
        id: ItemId::from_bytes([0x11; 16]),
        title: "Robustness".into(),
        folder_id: Some(FolderId::from_bytes([0x22; 16])),
        favorite: true,
        notes: "hello".into(),
        tags: vec!["work".into()],
        created_at: 100,
        updated_at: 200,
        kind: ItemKind::Login(LoginData {
            username: "alice".into(),
            password: "secret".into(),
            urls: vec!["https://example.com".into()],
            totp: Some(Totp {
                secret: vec![1, 2, 3, 4],
                algorithm: TotpAlgorithm::Sha256,
                digits: 6,
                period: 30,
                issuer: Some("Example".into()),
                account: Some("alice".into()),
            }),
            passkeys: Vec::new(),
            password_history: Vec::new(),
        }),
        custom_fields: vec![CustomField {
            name: "PIN".into(),
            value: "1234".into(),
            hidden: true,
        }],
        attachments: vec![AttachmentRef {
            id: AttachmentId::from_bytes([0x33; 16]),
            name: "file.txt".into(),
            size_bytes: 5,
            media_type: Some("text/plain".into()),
        }],
    }
}

#[test]
fn item_and_folder_parsers_stay_canonical_and_never_panic() {
    let item_bytes = sample_item().to_canonical_cbor().unwrap();
    let folder_bytes = Folder {
        id: FolderId::from_bytes([0x44; 16]),
        name: "Work".into(),
        parent_id: Some(FolderId::from_bytes([0x55; 16])),
    }
    .to_canonical_cbor()
    .unwrap();

    for end in 0..item_bytes.len() {
        assert!(Item::from_canonical_cbor(&item_bytes[..end]).is_err());
    }
    for end in 0..folder_bytes.len() {
        assert!(Folder::from_canonical_cbor(&folder_bytes[..end]).is_err());
    }

    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..3000 {
        let mut mutated = item_bytes.clone();
        let mutations = (next(&mut state) % 3) as usize + 1;
        for _ in 0..mutations {
            let index = (next(&mut state) as usize) % mutated.len();
            let value = next(&mut state) as u8;
            mutated[index] ^= if value == 0 { 0x80 } else { value };
        }
        if let Ok(item) = Item::from_canonical_cbor(&mutated) {
            assert_eq!(item.to_canonical_cbor().unwrap(), mutated);
        }
    }

    for _ in 0..1500 {
        let mut mutated = folder_bytes.clone();
        let index = (next(&mut state) as usize) % mutated.len();
        mutated[index] ^= (next(&mut state) as u8).max(1);
        if let Ok(folder) = Folder::from_canonical_cbor(&mutated) {
            assert_eq!(folder.to_canonical_cbor().unwrap(), mutated);
        }
    }
}

#[test]
fn arbitrary_short_byte_inputs_never_panic() {
    let mut state = 0x0ddc_0ffe_e15e_beefu64;
    for _ in 0..2000 {
        let len = (next(&mut state) % 80) as usize;
        let mut bytes = vec![0u8; len];
        for byte in &mut bytes {
            *byte = next(&mut state) as u8;
        }
        let _ = Item::from_canonical_cbor(&bytes);
        let _ = Folder::from_canonical_cbor(&bytes);
        let _ = safeky_model::cbor::decode(&bytes);
    }
}
