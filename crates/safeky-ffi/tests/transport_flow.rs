// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration test for the iroh transport and QR/SAS pairing FFI layer.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use safeky_ffi::*;

fn fast_kdf() -> KdfConfig {
    KdfConfig {
        m_cost_kib: 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

fn temp_db_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "safeky-ffi-transport-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("sync.db")
}

fn wrong_sas(sas: &str) -> String {
    let mut chars: Vec<char> = sas.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

fn wait_for_pending(session: &IrohSession) -> PendingPairingRecord {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(pending) = session.pending_pairing().unwrap() {
            return pending;
        }
        assert!(
            Instant::now() < deadline,
            "joiner offer did not reach the inviter in time"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn pair_device(
    inviter: &IrohSession,
    device_name: &str,
    passphrase: &str,
    label: &str,
) -> (JoinResultRecord, PendingPairingRecord, LearnedPeerRecord) {
    let invite = inviter.create_invite(None).unwrap();
    let db = temp_db_path(label);
    let join = start_pairing_join(
        invite.invite_text,
        device_name.into(),
        generate_transport_key().unwrap(),
        Vec::new(),
        TransportDiscovery::Disabled,
    )
    .unwrap();
    let start = join.start_info().unwrap();
    let pending = wait_for_pending(inviter);
    assert_eq!(pending.sas, start.sas);
    inviter.confirm_pairing(pending.sas.clone()).unwrap();
    let joined = join
        .confirm(
            pending.sas.clone(),
            "Shared".into(),
            passphrase.into(),
            db.display().to_string(),
            Some(fast_kdf()),
        )
        .unwrap();
    let learned = inviter
        .wait_for_peer(pending.joiner_device.clone(), 10_000)
        .unwrap()
        .expect("inviter should learn the joiner's endpoint");
    inviter.save().unwrap();
    (joined, pending, learned)
}

#[test]
fn iroh_pairing_qr_sas_and_bidirectional_sync() {
    let passphrase_a = "laptop-passphrase-123";
    let passphrase_b = "phone-passphrase-456";

    let creation_a = create_vault(passphrase_a.into(), "Shared".into(), Some(fast_kdf())).unwrap();
    let vault_a = unlock_vault(creation_a.vault_bytes, passphrase_a.into()).unwrap();
    vault_a
        .add_item(
            "From Laptop".into(),
            None,
            false,
            "notes".into(),
            vec!["sync".into()],
            ItemKindRecord::SecureNote,
            Some(1_700_000_000),
        )
        .unwrap();

    let db_a = temp_db_path("a");
    let transport_key_a = generate_transport_key().unwrap();
    let session_a = open_iroh_session(
        vault_a.clone(),
        db_a.display().to_string(),
        "Laptop".into(),
        transport_key_a.clone(),
        Vec::new(),
        TransportDiscovery::Disabled,
    )
    .unwrap();
    session_a.publish_vault(vault_a.clone()).unwrap();
    session_a.save().unwrap();

    let invite = session_a.create_invite(None).unwrap();
    assert_eq!(invite.endpoint_id, session_a.endpoint_id().unwrap());
    assert!(invite.invite_text.starts_with("safeky-invite-v1"));
    assert!(invite.expires_at > 0);
    // Hybrid post-quantum signed invites exceed QR capacity; the client still
    // offers the invite text for copy/share.
    assert!(invite.qr.is_none());
    let qr = qr_matrix("safeky-short".into()).unwrap();
    assert_eq!(
        u64::from(qr.size) * u64::from(qr.size),
        qr.modules.len() as u64
    );
    assert!(qr.modules.contains(&1));
    assert!(qr_matrix(String::new()).is_err());

    let db_b = temp_db_path("b");
    let join = start_pairing_join(
        invite.invite_text.clone(),
        "Phone".into(),
        generate_transport_key().unwrap(),
        Vec::new(),
        TransportDiscovery::Disabled,
    )
    .unwrap();
    let start = join.start_info().unwrap();
    assert_eq!(start.sas.len(), 8);
    assert_eq!(start.inviter_name, "Laptop");
    assert_eq!(start.inviter_device_id, session_a.device_id().unwrap());

    let pending = wait_for_pending(&session_a);
    assert_eq!(pending.sas, start.sas);
    assert_eq!(pending.joiner_name, "Phone");
    assert_eq!(pending.joiner_device.len(), 32);
    assert_ne!(pending.joiner_device, start.inviter_device_id);

    // Wrong SAS is rejected on both sides and leaves pairing pending.
    let wrong = wrong_sas(&pending.sas);
    assert!(session_a.confirm_pairing(wrong.clone()).is_err());
    assert!(
        join.confirm(
            wrong,
            "Shared".into(),
            passphrase_b.into(),
            db_b.display().to_string(),
            Some(fast_kdf()),
        )
        .is_err()
    );

    session_a.confirm_pairing(pending.sas.clone()).unwrap();
    let joined = join
        .confirm(
            pending.sas.clone(),
            "Shared".into(),
            passphrase_b.into(),
            db_b.display().to_string(),
            Some(fast_kdf()),
        )
        .unwrap();
    assert_eq!(joined.inviter_name, "Laptop");
    assert_eq!(joined.inviter_endpoint_id, invite.endpoint_id);
    assert_eq!(joined.recovery_code.split('-').count(), 17);
    let joined_items = joined.vault.list_items(None).unwrap();
    assert_eq!(joined_items.len(), 1);
    assert_eq!(joined_items[0].title, "From Laptop");
    assert_eq!(joined.sync.device_id().unwrap().len(), 32);
    assert_eq!(joined.sync.device_list().unwrap().len(), 2);

    // Inviter learns the joiner's endpoint after the initial sync.
    let learned = session_a
        .wait_for_peer(pending.joiner_device.clone(), 10_000)
        .unwrap()
        .expect("inviter should learn the joiner's endpoint");
    assert_eq!(learned.device_id, pending.joiner_device);
    assert_eq!(learned.endpoint_id, joined.sync.endpoint_id().unwrap());
    session_a.save().unwrap();
    assert_eq!(session_a.device_list().unwrap().len(), 2);

    // Joiner edits and syncs back to the inviter with full publish/apply.
    joined
        .vault
        .add_item(
            "From Phone".into(),
            None,
            false,
            String::new(),
            Vec::new(),
            ItemKindRecord::SecureNote,
            Some(1_700_000_100),
        )
        .unwrap();
    let summary = joined
        .sync
        .sync_with_peer(
            joined.vault.clone(),
            start.inviter_endpoint_id.clone(),
            start.inviter_addresses.clone(),
        )
        .unwrap();
    assert_eq!(summary.item_count, 2);

    let applied_a = session_a.apply_to_vault(vault_a.clone()).unwrap();
    assert_eq!(applied_a.item_count, 2);
    session_a.save().unwrap();
    let mut titles: Vec<String> = vault_a
        .list_items(None)
        .unwrap()
        .into_iter()
        .map(|item| item.title)
        .collect();
    titles.sort();
    assert_eq!(
        titles,
        vec!["From Laptop".to_owned(), "From Phone".to_owned()]
    );
    assert!(session_a.item_conflicts().unwrap().is_empty());
    assert!(session_a.folder_conflicts().unwrap().is_empty());

    // Closing and reopening with the same transport key keeps the endpoint id.
    let endpoint_id = session_a.endpoint_id().unwrap();
    session_a.shutdown().unwrap();
    drop(session_a);
    let reopened = open_iroh_session(
        vault_a.clone(),
        db_a.display().to_string(),
        "Laptop".into(),
        transport_key_a,
        Vec::new(),
        TransportDiscovery::Disabled,
    )
    .unwrap();
    assert_eq!(reopened.endpoint_id().unwrap(), endpoint_id);
    reopened.shutdown().unwrap();

    joined.sync.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(db_a.parent().unwrap());
    let _ = std::fs::remove_dir_all(db_b.parent().unwrap());
}

#[test]
fn conflict_resolution_revocation_and_epoch_update() {
    let pass_a = "laptop-passphrase-123";
    let pass_b = "phone-passphrase-456";
    let pass_c = "tablet-passphrase-789";

    let creation_a = create_vault(pass_a.into(), "Shared".into(), Some(fast_kdf())).unwrap();
    let vault_a = unlock_vault(creation_a.vault_bytes, pass_a.into()).unwrap();
    let item = vault_a
        .add_item(
            "Shared Note".into(),
            None,
            false,
            "base notes".into(),
            vec!["sync".into()],
            ItemKindRecord::SecureNote,
            Some(1_700_000_000),
        )
        .unwrap();
    let item_id = item.id.clone();

    let db_a = temp_db_path("conf-a");
    let session_a = open_iroh_session(
        vault_a.clone(),
        db_a.display().to_string(),
        "Laptop".into(),
        generate_transport_key().unwrap(),
        Vec::new(),
        TransportDiscovery::Disabled,
    )
    .unwrap();
    session_a.publish_vault(vault_a.clone()).unwrap();
    session_a.save().unwrap();

    let (joined_b, pending_b, learned_b) =
        pair_device(&session_a, "Phone", pass_b, "conf-b");
    let (joined_c, pending_c, _learned_c) =
        pair_device(&session_a, "Tablet", pass_c, "conf-c");
    assert_eq!(pending_b.joiner_device.len(), 32);
    assert_eq!(pending_c.joiner_device.len(), 32);
    assert_eq!(session_a.device_list().unwrap().len(), 3);

    // Concurrent offline edits of the same field produce a visible conflict.
    let mut edit_a = vault_a.get_item(item_id.clone()).unwrap().unwrap();
    edit_a.notes = "alice notes".into();
    edit_a.updated_at += 10;
    vault_a.update_item(edit_a).unwrap();
    session_a.publish_vault(vault_a.clone()).unwrap();
    session_a.save().unwrap();

    let mut edit_b = joined_b
        .vault
        .get_item(item_id.clone())
        .unwrap()
        .unwrap();
    edit_b.notes = "bob notes".into();
    edit_b.updated_at += 20;
    joined_b.vault.update_item(edit_b).unwrap();
    let conflict_error = joined_b
        .sync
        .sync_with_peer(
            joined_b.vault.clone(),
            joined_b.inviter_endpoint_id.clone(),
            joined_b.inviter_addresses.clone(),
        )
        .unwrap_err();
    assert!(
        conflict_error.to_string().contains("conflict") || conflict_error.to_string().contains("concurrent"),
        "{conflict_error}"
    );

    let conflicts = session_a.item_conflicts().unwrap();
    let conflict = conflicts
        .iter()
        .find(|conflict| conflict.item_id == item_id)
        .expect("item conflict should be visible on the inviter");
    assert_eq!(conflict.title, "Shared Note");
    assert!(!conflict.lifecycle_conflict);
    let notes_field = conflict
        .fields
        .iter()
        .find(|field| field.name == "notes")
        .expect("notes conflict");
    assert_eq!(notes_field.values.len(), 2);
    assert!(notes_field.values.iter().all(|value| value == "[Text redacted]"));

    // Selecting one candidate resolves the field conflict and applies the
    // merged state to the local vault.
    session_a
        .resolve_item_conflict_field(item_id.clone(), "notes".into(), 0)
        .unwrap();
    session_a.save().unwrap();
    assert!(session_a.item_conflicts().unwrap().is_empty());
    let applied = session_a.apply_to_vault(vault_a.clone()).unwrap();
    assert_eq!(applied.item_count, 1);
    let resolved = vault_a.get_item(item_id.clone()).unwrap().unwrap();
    assert!(resolved.notes == "alice notes" || resolved.notes == "bob notes");

    // Propagate the resolution to the peer.
    session_a
        .sync_with_peer(
            vault_a.clone(),
            learned_b.endpoint_id.clone(),
            learned_b.addresses.clone(),
        )
        .unwrap();
    let applied_b = joined_b
        .sync
        .apply_to_vault(joined_b.vault.clone())
        .unwrap();
    assert_eq!(applied_b.item_count, 1);
    assert!(joined_b.sync.item_conflicts().unwrap().is_empty());
    assert_eq!(
        joined_b
            .vault
            .get_item(item_id.clone())
            .unwrap()
            .unwrap()
            .notes,
        resolved.notes
    );
    assert!(
        joined_b.sync.resolve_item_conflict_field(
            item_id.clone(),
            "notes".into(),
            9
        )
        .is_err()
    );

    // Revocation requires the correct passphrase and rotates the epoch.
    let wrong = session_a
        .revoke_device(
            vault_a.clone(),
            pending_c.joiner_device.clone(),
            "wrong-passphrase-123".into(),
            creation_a.recovery_code.clone(),
            Some(fast_kdf()),
        )
        .unwrap_err();
    assert!(wrong.to_string().contains("passphrase"), "{wrong}");
    assert_eq!(session_a.epoch().unwrap(), 0);

    session_a
        .revoke_device(
            vault_a.clone(),
            pending_c.joiner_device.clone(),
            pass_a.into(),
            creation_a.recovery_code.clone(),
            Some(fast_kdf()),
        )
        .unwrap();
    assert_eq!(session_a.epoch().unwrap(), 1);
    assert_eq!(vault_a.summary().unwrap().epoch, 1);
    let devices = session_a.device_list().unwrap();
    assert!(
        devices
            .iter()
            .any(|device| device.device_id == pending_c.joiner_device && !device.active)
    );
    assert!(
        devices
            .iter()
            .any(|device| device.device_id == pending_b.joiner_device && device.active)
    );

    // The active stale device syncs with the new epoch, receives the key grant
    // and must rotate its local keys before applying the snapshot.
    let epoch_error = joined_b
        .sync
        .sync_with_peer(
            joined_b.vault.clone(),
            joined_b.inviter_endpoint_id.clone(),
            joined_b.inviter_addresses.clone(),
        )
        .unwrap_err();
    assert!(
        epoch_error.to_string().contains("EPOCH_UPDATE_REQUIRED"),
        "{epoch_error}"
    );
    assert_eq!(joined_b.sync.epoch().unwrap(), 1);
    assert_eq!(joined_b.vault.summary().unwrap().epoch, 0);

    let rotated = joined_b
        .sync
        .complete_epoch_rotation(
            joined_b.vault.clone(),
            pass_b.into(),
            joined_b.recovery_code.clone(),
            Some(fast_kdf()),
        )
        .unwrap();
    assert_eq!(rotated.item_count, 1);
    assert_eq!(joined_b.vault.summary().unwrap().epoch, 1);
    assert_eq!(joined_b.sync.epoch().unwrap(), 1);
    let list_b = joined_b.sync.device_list().unwrap();
    assert!(
        list_b
            .iter()
            .any(|device| device.device_id == pending_c.joiner_device && !device.active)
    );

    // The revoked device is rejected by the active device.
    let revoked_result = joined_c.sync.sync_with_peer(
        joined_c.vault.clone(),
        joined_c.inviter_endpoint_id.clone(),
        joined_c.inviter_addresses.clone(),
    );
    assert!(revoked_result.is_err());

    session_a.shutdown().unwrap();
    joined_b.sync.shutdown().unwrap();
    joined_c.sync.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(db_a.parent().unwrap());
}
