// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end tests for the encrypted local vault.

use safeky_crypto::aead::SymmetricKey;
use safeky_crypto::kdf::Argon2Params;
use safeky_model::{Folder, FolderId, Item, ItemId, ItemKind, LoginData, Totp, TotpAlgorithm};
use safeky_vault::{RecoveryCode, VaultError, VaultFile, VaultId};

fn fast_params() -> Argon2Params {
    // Minimum-ish Argon2id cost for fast unit tests. Production defaults are
    // Argon2Params::default() (64 MiB, t=3, p=1).
    Argon2Params::new(8 * 1024, 1, 1).unwrap()
}

fn sample_login(id: u8, title: &str, password: &str) -> Item {
    Item {
        id: ItemId::from_bytes([id; 16]),
        title: title.into(),
        folder_id: None,
        favorite: false,
        notes: "integration test note".into(),
        tags: vec!["test".into()],
        created_at: 1_700_000_000,
        updated_at: 1_700_000_010,
        kind: ItemKind::Login(LoginData {
            username: "alice@example.com".into(),
            password: password.into(),
            urls: vec!["https://example.com".into()],
            totp: Some(Totp {
                secret: vec![1, 2, 3, 4, 5, 6, 7, 8],
                algorithm: TotpAlgorithm::Sha1,
                digits: 6,
                period: 30,
                issuer: Some("Example".into()),
                account: Some("alice@example.com".into()),
            }),
            passkeys: vec![],
            password_history: vec![],
        }),
        custom_fields: vec![],
        attachments: vec![],
    }
}

#[test]
fn create_add_seal_unlock_roundtrip() {
    let params = fast_params();
    let (file, recovery) =
        VaultFile::create(b"correct horse battery staple", "My Vault", params).unwrap();
    assert_eq!(file.item_record_count(), 0);
    assert!(!file.vault_id().as_bytes().iter().all(|b| *b == 0));

    let mut unlocked = file.unlock(b"correct horse battery staple").unwrap();
    assert_eq!(unlocked.name(), "My Vault");
    assert_eq!(unlocked.items().count(), 0);

    let folder = Folder {
        id: FolderId::from_bytes([9; 16]),
        name: "Work".into(),
        parent_id: None,
    };
    unlocked.add_folder(folder.clone()).unwrap();

    let mut item = sample_login(1, "Example login", "s3cret-password");
    item.folder_id = Some(folder.id);
    unlocked.add_item(item.clone()).unwrap();
    assert_eq!(unlocked.get_item(&item.id), Some(&item));
    assert_eq!(
        unlocked.add_item(item.clone()),
        Err(VaultError::ItemAlreadyExists(item.id))
    );

    let sealed = unlocked.seal().unwrap();
    let bytes = sealed.to_bytes().unwrap();
    let parsed = VaultFile::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.vault_id(), sealed.vault_id());
    assert_eq!(parsed.item_record_count(), 1);

    let unlocked = parsed.unlock(b"correct horse battery staple").unwrap();
    assert_eq!(unlocked.name(), "My Vault");
    assert_eq!(
        unlocked.folders().cloned().collect::<Vec<_>>(),
        vec![folder]
    );
    assert_eq!(unlocked.get_item(&item.id), Some(&item));

    // Wrong passphrase fails at the AEAD layer.
    assert!(matches!(
        parsed.unlock(b"wrong passphrase"),
        Err(VaultError::Crypto(_))
    ));

    // Recovery code works and can be parsed from its human-readable form.
    let parsed_code = RecoveryCode::parse(&recovery.encode()).unwrap();
    let recovered = parsed.unlock_with_recovery(&parsed_code).unwrap();
    assert_eq!(recovered.get_item(&item.id), Some(&item));
    assert_eq!(
        recovered.folders().next().map(|f| f.name.as_str()),
        Some("Work")
    );

    // Wrong recovery code fails.
    let wrong_code = RecoveryCode::from_secret([0u8; 32]);
    assert!(matches!(
        parsed.unlock_with_recovery(&wrong_code),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn update_delete_and_folders_survive_reencryption() {
    let params = fast_params();
    let (file, recovery) = VaultFile::create(b"passphrase-1", "Vault", params).unwrap();
    let mut unlocked = file.unlock(b"passphrase-1").unwrap();

    let parent = Folder {
        id: FolderId::from_bytes([10; 16]),
        name: "Parent".into(),
        parent_id: None,
    };
    let child = Folder {
        id: FolderId::from_bytes([11; 16]),
        name: "Child".into(),
        parent_id: Some(parent.id),
    };
    unlocked.add_folder(parent.clone()).unwrap();
    unlocked.add_folder(child.clone()).unwrap();
    assert!(matches!(
        unlocked.add_folder(parent.clone()),
        Err(VaultError::FolderAlreadyExists(_))
    ));
    assert!(matches!(
        unlocked.remove_folder(&parent.id),
        Err(VaultError::Format(_))
    ));

    let mut item = sample_login(2, "Old title", "old-password");
    item.folder_id = Some(parent.id);
    unlocked.add_item(item.clone()).unwrap();
    assert!(matches!(
        unlocked.update_item(sample_login(99, "Missing", "x")),
        Err(VaultError::ItemNotFound(_))
    ));

    let mut updated = item.clone();
    updated.title = "New title".into();
    if let ItemKind::Login(login) = &mut updated.kind {
        login.password = "new-password".into();
    }
    unlocked.update_item(updated.clone()).unwrap();

    let file = unlocked.seal().unwrap();
    let bytes = file.to_bytes().unwrap();
    let parsed = VaultFile::from_bytes(&bytes).unwrap();
    let mut unlocked = parsed.unlock(b"passphrase-1").unwrap();
    assert_eq!(unlocked.get_item(&item.id), Some(&updated));

    // Adding a second item, then deleting the first, re-encrypts every record.
    let second = sample_login(3, "Second", "second-password");
    unlocked.add_item(second.clone()).unwrap();
    assert!(unlocked.delete_item(&item.id).is_some());
    assert!(unlocked.delete_item(&item.id).is_none());
    let file = unlocked.seal().unwrap();
    let bytes = file.to_bytes().unwrap();
    let parsed = VaultFile::from_bytes(&bytes).unwrap();
    let mut unlocked = parsed.unlock(b"passphrase-1").unwrap();
    assert!(unlocked.get_item(&item.id).is_none());
    assert_eq!(unlocked.get_item(&second.id), Some(&second));
    assert_eq!(unlocked.folders().count(), 2);

    // Child folder can be removed; parent still in use by the second item's
    // sibling? second has no folder, so first remove parent usage by editing.
    assert!(unlocked.remove_folder(&child.id).is_ok());
    let mut second_without_folder = second.clone();
    second_without_folder.folder_id = None;
    unlocked.update_item(second_without_folder).unwrap();
    assert!(unlocked.remove_folder(&parent.id).is_ok());
    assert_eq!(unlocked.folders().count(), 0);

    // Recovery code remains valid after ordinary save/reopen cycles.
    let recovered = parsed.unlock_with_recovery(&RecoveryCode::parse(&recovery.encode()).unwrap());
    assert!(recovered.is_ok());
}

#[test]
fn change_passphrase_rewraps_root_key() {
    let params = fast_params();
    let (file, recovery) = VaultFile::create(b"old passphrase", "Vault", params).unwrap();
    let code = RecoveryCode::parse(&recovery.encode()).unwrap();

    let mut unlocked = file.unlock_with_recovery(&code).unwrap();
    let item = sample_login(4, "Login", "pw");
    unlocked.add_item(item.clone()).unwrap();
    unlocked
        .change_passphrase(b"new passphrase", params)
        .unwrap();
    let file = unlocked.seal().unwrap();
    let bytes = file.to_bytes().unwrap();
    let parsed = VaultFile::from_bytes(&bytes).unwrap();

    assert!(parsed.unlock(b"old passphrase").is_err());
    let unlocked = parsed.unlock(b"new passphrase").unwrap();
    assert_eq!(unlocked.get_item(&item.id), Some(&item));
    // Recovery wrap is independent of the passphrase wrap.
    assert!(parsed.unlock_with_recovery(&code).is_ok());

    let mut unlocked = parsed.unlock(b"new passphrase").unwrap();
    assert!(unlocked.change_passphrase(b"", params).is_err());
}

#[test]
fn wrong_recovery_code_checksum_and_invalid_inputs_are_rejected() {
    assert!(matches!(
        RecoveryCode::parse("not-a-code"),
        Err(VaultError::InvalidRecoveryCode)
    ));

    let (file, recovery) = VaultFile::create(b"passphrase-123", "Vault", fast_params()).unwrap();
    let encoded = recovery.encode();
    let mut tampered = encoded.clone();
    // Flip the last hex digit (part of the checksum).
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    assert!(matches!(
        RecoveryCode::parse(&tampered),
        Err(VaultError::InvalidRecoveryCode)
    ));

    assert!(VaultFile::from_bytes(&[0u8; 5]).is_err());
    assert!(VaultFile::create(b"", "Vault", fast_params()).is_err());
    assert!(file.unlock(b"").is_err());
}

#[test]
fn tampering_with_ciphertext_is_detected() {
    let params = fast_params();
    let (file, _recovery) = VaultFile::create(b"passphrase-123", "Vault", params).unwrap();
    let mut unlocked = file.unlock(b"passphrase-123").unwrap();
    unlocked.add_item(sample_login(5, "Login", "pw")).unwrap();
    let sealed = unlocked.seal().unwrap();
    let mut bytes = sealed.to_bytes().unwrap();

    // Flip a byte in the final item ciphertext. The CBOR container still
    // decodes, but AEAD authentication of the item payload must fail.
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let parsed = VaultFile::from_bytes(&bytes).expect("outer container remains valid CBOR");
    assert!(parsed.unlock(b"passphrase-123").is_err());
}

#[test]
fn invalid_meta_and_record_variants_are_rejected() {
    // A vault with no records and a non-empty name can be created; an empty
    // item ID cannot be added because model validation rejects it.
    let (file, _) = VaultFile::create(b"passphrase-123", "Vault", fast_params()).unwrap();
    let mut unlocked = file.unlock(b"passphrase-123").unwrap();

    let mut bad = sample_login(7, "Bad", "pw");
    if let ItemKind::Login(login) = &mut bad.kind {
        login.totp.as_mut().unwrap().digits = 5;
    }
    assert!(matches!(unlocked.add_item(bad), Err(VaultError::Model(_))));
}

#[test]
fn sync_keys_rotation_and_paired_vault_restore() {
    let params = fast_params();
    let passphrase = b"correct horse battery staple";
    let (file, recovery) = VaultFile::create(passphrase, "Vault", params).unwrap();
    let mut unlocked = file.unlock(passphrase).unwrap();
    unlocked
        .add_item(sample_login(1, "Before rotation", "pw-1"))
        .unwrap();

    let keys = unlocked.sync_keys();
    assert_eq!(keys.epoch(), 0);
    assert_eq!(keys.vault_id(), unlocked.vault_id());
    assert!(format!("{keys:?}").contains("[REDACTED]"));

    // Rotation advances the epoch, replaces both keys and rewraps the recovery
    // code for the new RootKey. The old VaultKey no longer opens the new seal.
    let old_vault_key = keys.vault_key().clone();
    let new_root = SymmetricKey::generate().unwrap();
    let new_vault = SymmetricKey::generate().unwrap();
    unlocked
        .rotate_keys(
            1,
            new_root.clone(),
            new_vault.clone(),
            passphrase,
            &recovery,
            params,
        )
        .unwrap();
    unlocked
        .add_item(sample_login(2, "After rotation", "pw-2"))
        .unwrap();
    let sealed = unlocked.seal().unwrap();
    assert_eq!(sealed.epoch(), 1);

    let reloaded = VaultFile::from_bytes(&sealed.to_bytes().unwrap()).unwrap();
    let mut unlocked2 = reloaded.unlock(passphrase).unwrap();
    assert_eq!(unlocked2.epoch(), 1);
    assert_eq!(
        unlocked2.sync_keys().root_key().as_bytes(),
        new_root.as_bytes()
    );
    assert_eq!(
        unlocked2.sync_keys().vault_key().as_bytes(),
        new_vault.as_bytes()
    );
    assert!(unlocked2.get_item(&ItemId::from_bytes([1; 16])).is_some());
    assert_ne!(old_vault_key.as_bytes(), new_vault.as_bytes());
    // The recovery code stays valid because it was rewrapped for the new RootKey.
    assert!(reloaded.unlock_with_recovery(&recovery).is_ok());
    assert!(
        unlocked2
            .rotate_keys(1, new_root, new_vault, passphrase, &recovery, params)
            .is_err()
    );

    // A newly paired device starts from paired keys, a fresh local passphrase
    // and a fresh recovery code, and keeps the vault id and epoch.
    let paired_id = VaultId::from_bytes([0x44; 16]);
    let paired_root = SymmetricKey::generate().unwrap();
    let paired_vault = SymmetricKey::generate().unwrap();
    let (paired_file, paired_recovery) = VaultFile::from_paired(
        b"new device passphrase",
        "Joiner",
        paired_id,
        3,
        paired_root.clone(),
        paired_vault.clone(),
        vec![sample_login(3, "Synced", "pw-3")],
        params,
    )
    .unwrap();
    assert_eq!(paired_file.vault_id(), paired_id);
    assert_eq!(paired_file.epoch(), 3);
    let joined = paired_file.unlock(b"new device passphrase").unwrap();
    assert_eq!(
        joined.sync_keys().root_key().as_bytes(),
        paired_root.as_bytes()
    );
    assert_eq!(
        joined.sync_keys().vault_key().as_bytes(),
        paired_vault.as_bytes()
    );
    assert_eq!(joined.items().count(), 1);
    assert!(paired_file.unlock_with_recovery(&paired_recovery).is_ok());
}
