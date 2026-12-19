// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end integration tests for the UniFFI-facing Rust API.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use safeky_ffi::*;

fn fast_kdf() -> KdfConfig {
    KdfConfig {
        m_cost_kib: 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

fn login_kind(username: &str, password: &str, url: &str, totp: Option<TotpData>) -> ItemKindRecord {
    ItemKindRecord::Login(LoginDataRecord {
        username: username.to_owned(),
        password: password.to_owned(),
        urls: vec![url.to_owned()],
        totp,
        passkeys: Vec::new(),
        password_history: Vec::new(),
    })
}

fn login_kind_with_totp(username: &str, password: &str) -> ItemKindRecord {
    login_kind(
        username,
        password,
        "https://example.com",
        Some(TotpData {
            secret: b"12345678901234567890".to_vec(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 8,
            period: 30,
            issuer: Some("Example".into()),
            account: Some(username.to_owned()),
        }),
    )
}

fn temp_db_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "safeky-ffi-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("sync.db")
}

#[test]
fn vault_lifecycle_crud_attachments_and_recovery() {
    let passphrase = "correct-horse-battery";
    let creation = create_vault(passphrase.into(), "Demo".into(), Some(fast_kdf())).unwrap();
    let recovery_code = creation.recovery_code.clone();
    assert_eq!(recovery_code.split('-').count(), 17);

    let wrong = unlock_vault(creation.vault_bytes.clone(), "wrong-passphrase".into())
        .err()
        .unwrap();
    assert!(!wrong.to_string().contains("wrong-passphrase"));
    assert!(!wrong.to_string().contains("correct-horse-battery"));
    let session = unlock_vault(creation.vault_bytes.clone(), passphrase.into()).unwrap();
    let summary = session.summary().unwrap();
    assert_eq!(summary.name, "Demo");
    assert_eq!(summary.epoch, 0);
    assert_eq!(summary.item_count, 0);

    let work = session.add_folder("Work".into(), None).unwrap();
    let child = session
        .add_folder("Child".into(), Some(work.id.clone()))
        .unwrap();
    assert_eq!(child.parent_id.as_deref(), Some(work.id.as_str()));

    let login = session
        .add_item(
            "Example".into(),
            Some(child.id.clone()),
            true,
            "notes".into(),
            vec!["tag1".into()],
            login_kind_with_totp("alice", "s3cret-pw"),
            Some(1_700_000_000),
        )
        .unwrap();
    assert_eq!(login.id.len(), 32);
    assert_eq!(login.created_at, 1_700_000_000);
    assert_eq!(login.folder_id.as_deref(), Some(child.id.as_str()));

    let note = session
        .add_item(
            "Secure note".into(),
            None,
            false,
            "secret note body".into(),
            Vec::new(),
            ItemKindRecord::SecureNote,
            Some(1_700_000_100),
        )
        .unwrap();

    let fetched = session.get_item(login.id.clone()).unwrap().unwrap();
    assert!(matches!(fetched.kind, ItemKindRecord::Login(_)));
    assert_eq!(session.list_items(None).unwrap().len(), 2);
    let filtered = session.list_items(Some("example".into())).unwrap();
    assert_eq!(filtered.len(), 1);
    assert!(filtered[0].has_totp);

    // TOTP at RFC 6238 timestamp 59 must produce the known 8-digit code.
    let totp = session.totp_for_item(login.id.clone(), Some(59)).unwrap();
    assert_eq!(totp.code, "94287082");
    assert_eq!(totp.seconds_remaining, 1);

    // Update title and check persistence after seal/unlock.
    let mut edited = fetched.clone();
    edited.title = "Example edited".into();
    let updated = session.update_item(edited).unwrap();
    assert_eq!(updated.title, "Example edited");

    // Attachments.
    let attachment = session
        .add_attachment(
            login.id.clone(),
            "recovery.txt".into(),
            Some("text/plain".into()),
            b"attachment bytes".to_vec(),
        )
        .unwrap();
    assert_eq!(attachment.size_bytes, 16);
    assert_eq!(
        session.attachment_bytes(attachment.id.clone()).unwrap(),
        Some(b"attachment bytes".to_vec())
    );

    // Seal, reopen, verify encrypted container kept everything.
    let sealed = session.export_backup().unwrap();
    let reopened = unlock_vault(sealed.clone(), passphrase.into()).unwrap();
    let reopened_summary = reopened.summary().unwrap();
    assert_eq!(reopened_summary.item_count, 2);
    assert_eq!(reopened_summary.folder_count, 2);
    assert_eq!(reopened_summary.attachment_count, 1);
    let reopened_item = reopened.get_item(login.id.clone()).unwrap().unwrap();
    assert_eq!(reopened_item.title, "Example edited");
    assert_eq!(reopened_item.attachments.len(), 1);
    assert_eq!(
        reopened
            .attachment_bytes(attachment.id.clone())
            .unwrap()
            .unwrap(),
        b"attachment bytes"
    );

    // Removing an attachment deletes the blob.
    assert!(
        reopened
            .remove_attachment(login.id.clone(), attachment.id.clone())
            .unwrap()
    );
    assert!(
        reopened
            .attachment_bytes(attachment.id.clone())
            .unwrap()
            .is_none()
    );
    assert_eq!(reopened.summary().unwrap().attachment_count, 0);

    // Deleting items and folders.
    assert!(reopened.delete_item(note.id.clone()).unwrap());
    assert!(!reopened.delete_item(note.id).unwrap());
    assert!(reopened.delete_folder(child.id.clone()).is_err());
    let mut login_now = reopened.get_item(login.id.clone()).unwrap().unwrap();
    login_now.folder_id = None;
    reopened.update_item(login_now).unwrap();
    assert!(reopened.delete_folder(child.id.clone()).unwrap());
    assert!(!reopened.delete_folder(child.id.clone()).unwrap());
    assert!(reopened.delete_folder(work.id.clone()).unwrap());

    // Passphrase change re-wraps the vault; old passphrase stops working.
    reopened
        .change_passphrase("new-passphrase-123".into(), Some(fast_kdf()))
        .unwrap();
    let changed = reopened.export_backup().unwrap();
    assert!(unlock_vault(changed.clone(), passphrase.into()).is_err());
    let new_session = unlock_vault(changed.clone(), "new-passphrase-123".into()).unwrap();
    assert_eq!(new_session.summary().unwrap().item_count, 1);

    // Recovery unlock + passphrase reset on the sealed vault.
    let recovered = unlock_vault_with_recovery(changed.clone(), recovery_code.clone()).unwrap();
    assert_eq!(recovered.summary().unwrap().item_count, 1);
    assert_eq!(recovered.summary().unwrap().folder_count, 0);
    let reset = reset_passphrase_with_recovery(
        changed,
        recovery_code.clone(),
        "reset-passphrase-456".into(),
        Some(fast_kdf()),
    )
    .unwrap();
    assert!(unlock_vault(reset.clone(), "new-passphrase-123".into()).is_err());
    assert!(unlock_vault(reset.clone(), "reset-passphrase-456".into()).is_ok());
    assert!(unlock_vault_with_recovery(reset, recovery_code).is_ok());
}

#[test]
fn import_preview_apply_and_plaintext_export() {
    let creation =
        create_vault("passphrase-12345".into(), "Import".into(), Some(fast_kdf())).unwrap();
    let session = unlock_vault(creation.vault_bytes, "passphrase-12345".into()).unwrap();
    let now = 1_700_000_000i64;

    let csv = b"name,url,username,password,note,group\nGrouped,https://grouped.example,user,pw,note,Team\nPlain,https://plain.example,bob,pw2,note2,\n";
    let preview = import_csv_file(csv.to_vec(), now).unwrap();
    assert_eq!(preview.items.len(), 2);
    assert_eq!(preview.folders.len(), 1);
    assert_eq!(preview.folders[0].name, "Team");

    let applied = session
        .apply_import(preview, Some("Import 2026".into()))
        .unwrap();
    assert_eq!(applied.added_items, 2);
    assert_eq!(applied.added_folders, 2);
    let folders = session.list_folders().unwrap();
    let root = folders.iter().find(|f| f.name == "Import 2026").unwrap();
    let team = folders.iter().find(|f| f.name == "Team").unwrap();
    assert_eq!(team.parent_id.as_deref(), Some(root.id.as_str()));
    let items = session.list_items(None).unwrap();
    let grouped = items.iter().find(|i| i.title == "Grouped").unwrap();
    let plain = items.iter().find(|i| i.title == "Plain").unwrap();
    assert_eq!(grouped.folder_id.as_deref(), Some(team.id.as_str()));
    assert_eq!(plain.folder_id.as_deref(), Some(root.id.as_str()));

    // Plaintext export requires explicit confirmation.
    assert!(session.export_plaintext_csv(false).is_err());
    assert!(session.export_plaintext_bitwarden_json(false).is_err());
    let csv_out = session.export_plaintext_csv(true).unwrap();
    let csv_text = String::from_utf8(csv_out.bytes).unwrap();
    assert!(csv_text.contains("Grouped"));
    let json_out = session.export_plaintext_bitwarden_json(true).unwrap();
    let json_text = String::from_utf8(json_out.bytes).unwrap();
    assert!(json_text.contains("Grouped"));
    assert!(json_text.contains("Import 2026"));

    // Bitwarden JSON import preview (unencrypted fixture).
    let bitwarden = br#"{"encrypted":false,"folders":[{"id":"f1","name":"Folder"}],"items":[{"type":1,"name":"BW Login","folderId":"f1","login":{"username":"u","password":"p","uris":[{"uri":"https://bw.example"}]}}]}"#;
    let bw_preview = import_bitwarden_json(bitwarden.to_vec(), None, now).unwrap();
    assert_eq!(bw_preview.items.len(), 1);
    assert_eq!(bw_preview.folders.len(), 1);

    // 1PUX fixture is bundled with the import crate tests.
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../safeky-import/tests/fixtures/sample.1pux");
    let one_pux = std::fs::read(fixture).unwrap();
    let pux_preview = import_onepux_file(one_pux, now).unwrap();
    assert!(!pux_preview.items.is_empty());

    // Invalid KDBX input surfaces a clean error instead of panicking.
    assert!(import_kdbx_file(b"not a kdbx".to_vec(), Some("pw".into()), None, now).is_err());
}

#[test]
fn otp_helpers_match_rfc_vectors() {
    let parsed = parse_totp_value(
        "otpauth://totp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8&period=30&issuer=ACME"
            .into(),
    )
    .unwrap();
    assert_eq!(parsed.algorithm, TotpAlgorithm::Sha1);
    assert_eq!(parsed.digits, 8);
    assert_eq!(parsed.period, 30);
    assert_eq!(parsed.issuer.as_deref(), Some("ACME"));

    let code = generate_totp(parsed.clone(), Some(59)).unwrap();
    assert_eq!(code.code, "94287082");
    assert_eq!(code.seconds_remaining, 1);

    let from_uri = totp_code_from_uri(
        "otpauth://totp/ACME:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8&period=30".into(),
        Some(59),
    )
    .unwrap();
    assert_eq!(from_uri.code, "94287082");

    let hotp = generate_hotp(b"12345678901234567890".to_vec(), 0, 6, TotpAlgorithm::Sha1).unwrap();
    assert_eq!(hotp, "755224");

    let uri = format_totp_uri(parsed).unwrap();
    assert!(uri.starts_with("otpauth://totp/"));
    assert!(uri.contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
    assert!(uri.contains("issuer=ACME"));

    assert!(parse_totp_value("otpauth://hotp/foo?secret=GEZDGNBVGY3TQOJQ".into()).is_err());
    assert!(generate_hotp(Vec::new(), 0, 6, TotpAlgorithm::Sha1).is_err());
}

#[test]
fn sync_core_session_persists_bundles_and_pairing_helpers() {
    let creation_a =
        create_vault("passphrase-a-123".into(), "Shared".into(), Some(fast_kdf())).unwrap();
    let vault_a = unlock_vault(creation_a.vault_bytes, "passphrase-a-123".into()).unwrap();
    let folder = vault_a.add_folder("Sync Folder".into(), None).unwrap();
    let login = vault_a
        .add_item(
            "Synced Login".into(),
            Some(folder.id.clone()),
            false,
            "sync notes".into(),
            vec!["sync".into()],
            login_kind_with_totp("alice", "pw-sync"),
            Some(1_700_000_000),
        )
        .unwrap();
    let attachment = vault_a
        .add_attachment(
            login.id.clone(),
            "sync.txt".into(),
            Some("text/plain".into()),
            b"synced attachment bytes".to_vec(),
        )
        .unwrap();

    let db_path = temp_db_path("sync");
    let db_path_string = db_path.display().to_string();
    let session =
        open_sync_session(vault_a.clone(), db_path_string.clone(), "Laptop".into()).unwrap();
    let device_id = session.device_id().unwrap();
    assert_eq!(device_id.len(), 32);
    let devices = session.device_list().unwrap();
    assert_eq!(devices.len(), 1);
    assert!(devices[0].active);
    assert!(devices[0].is_local);

    session.publish_vault(vault_a.clone()).unwrap();
    session.save().unwrap();
    assert_eq!(session.resolved_items().unwrap().len(), 1);
    assert_eq!(session.resolved_folders().unwrap().len(), 1);
    assert!(session.item_conflicts().unwrap().is_empty());
    assert!(session.folder_conflicts().unwrap().is_empty());

    let bundle = session.export_bundle().unwrap();
    assert!(!bundle.is_empty());
    let imported = session.import_bundle(bundle).unwrap();
    assert!(imported > 0);
    assert!(session.item_conflicts().unwrap().is_empty());

    // Applying the sync node to the vault is idempotent for matching state.
    let applied = session.apply_to_vault(vault_a.clone()).unwrap();
    assert_eq!(applied.item_count, 1);
    assert_eq!(applied.folder_count, 1);
    assert_eq!(applied.attachment_count, 1);
    let item = vault_a.get_item(login.id.clone()).unwrap().unwrap();
    assert_eq!(item.title, "Synced Login");
    assert_eq!(item.attachments[0].id, attachment.id);
    assert_eq!(
        vault_a
            .attachment_bytes(attachment.id.clone())
            .unwrap()
            .unwrap(),
        b"synced attachment bytes"
    );

    // Deleting the item in the vault creates a tombstone when published.
    assert!(vault_a.delete_item(login.id.clone()).unwrap());
    session.publish_vault(vault_a.clone()).unwrap();
    session.save().unwrap();
    assert!(session.resolved_items().unwrap().is_empty());
    let applied = session.apply_to_vault(vault_a.clone()).unwrap();
    assert_eq!(applied.item_count, 0);
    assert!(vault_a.get_item(login.id).unwrap().is_none());

    // Reopening the same store restores the encrypted identity and state.
    drop(session);
    let reopened =
        open_sync_session(vault_a.clone(), db_path_string.clone(), "Laptop".into()).unwrap();
    assert_eq!(reopened.device_id().unwrap(), device_id);
    assert_eq!(reopened.resolved_items().unwrap().len(), 0);
    assert_eq!(reopened.resolved_folders().unwrap().len(), 1);

    // Pairing offer helpers and accept_joiner across two sessions.
    let offer_a = reopened
        .create_pairing_offer(None, vec!["https://relay.example".into()])
        .unwrap();
    let info = inspect_pairing_offer(offer_a.clone()).unwrap();
    assert_eq!(info.device_id, device_id);
    assert_eq!(info.device_name, "Laptop");
    assert_eq!(info.relay_hints, vec!["https://relay.example".to_owned()]);
    let commitment = pairing_offer_commitment_from_offer(offer_a.clone()).unwrap();
    assert_eq!(commitment.len(), 64);

    let creation_b =
        create_vault("passphrase-b-123".into(), "Other".into(), Some(fast_kdf())).unwrap();
    let vault_b = unlock_vault(creation_b.vault_bytes, "passphrase-b-123".into()).unwrap();
    let db_b = temp_db_path("sync-b").display().to_string();
    let session_b = open_sync_session(vault_b, db_b.clone(), "Phone".into()).unwrap();
    let offer_b = session_b.create_pairing_offer(None, Vec::new()).unwrap();
    let sas = pairing_sas_from_offers(offer_a.clone(), offer_b.clone()).unwrap();
    assert_eq!(sas.len(), 8);
    let pairing_bundle = reopened.accept_joiner(offer_a, offer_b).unwrap();
    assert!(!pairing_bundle.is_empty());
    reopened.save().unwrap();
    assert_eq!(reopened.device_list().unwrap().len(), 2);

    let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    let _ = std::fs::remove_dir_all(PathBuf::from(&db_b).parent().unwrap());
}
