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
