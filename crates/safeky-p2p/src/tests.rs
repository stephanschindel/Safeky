// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit and integration tests for the `safeky-p2p` core.

use super::*;
use safeky_model::{CardData, CustomField, IdentityData, ItemKind, LoginData, Totp, TotpAlgorithm};

fn sample_login(id: u8) -> Item {
    Item {
        id: ItemId::from_bytes([id; 16]),
        title: "Example login".into(),
        folder_id: None,
        favorite: false,
        notes: "initial notes".into(),
        tags: vec!["work".into()],
        created_at: 100,
        updated_at: 100,
        kind: ItemKind::Login(LoginData {
            username: "alice@example.com".into(),
            password: "initial-pw".into(),
            urls: vec!["https://example.com".into()],
            totp: Some(Totp {
                secret: vec![1, 2, 3, 4],
                algorithm: TotpAlgorithm::Sha1,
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
        attachments: Vec::new(),
    }
}

fn sample_note(id: u8, title: &str, notes: &str) -> Item {
    Item {
        id: ItemId::from_bytes([id; 16]),
        title: title.into(),
        folder_id: None,
        favorite: false,
        notes: notes.into(),
        tags: Vec::new(),
        created_at: 100,
        updated_at: 100,
        kind: ItemKind::SecureNote,
        custom_fields: Vec::new(),
        attachments: Vec::new(),
    }
}

fn copy_identity(identity: &DeviceIdentity) -> DeviceIdentity {
    DeviceIdentity::from_bytes(&identity.to_bytes()).unwrap()
}

fn shared_list(
    issuer: &DeviceIdentity,
    devices: &[(&DeviceIdentity, &str)],
    vault_id: [u8; 16],
) -> DeviceList {
    let mut list = DeviceList::bootstrap(issuer, devices[0].1, vault_id).unwrap();
    for (identity, name) in &devices[1..] {
        list = list
            .add_device(issuer, identity.public_identity(), name)
            .unwrap();
    }
    list
}

struct TestVault {
    vault_id: [u8; 16],
    root_key: SymmetricKey,
    vault_key: SymmetricKey,
}

impl TestVault {
    fn new() -> Self {
        Self {
            vault_id: [0x42u8; 16],
            root_key: SymmetricKey::generate().unwrap(),
            vault_key: SymmetricKey::generate().unwrap(),
        }
    }

    fn node(&self, identity: DeviceIdentity, epoch: u64, list: DeviceList) -> SyncNode {
        SyncNode::from_device_list(
            identity,
            self.root_key.clone(),
            self.vault_key.clone(),
            epoch,
            list,
        )
        .unwrap()
    }
}

fn login_password(item: &Item) -> &str {
    match &item.kind {
        ItemKind::Login(login) => &login.password,
        _ => panic!("expected login"),
    }
}

#[test]
fn identity_roundtrip_and_self_certification() {
    let device = DeviceIdentity::generate().unwrap();
    let public = device.public_identity();
    assert_eq!(public.device_id(), device.device_id());
    let public_bytes = public.to_bytes();
    let restored = DevicePublicIdentity::from_bytes(&public_bytes).unwrap();
    assert_eq!(restored, public);

    let secret_bytes = device.to_bytes();
    let restored_secret = DeviceIdentity::from_bytes(&secret_bytes).unwrap();
    assert_eq!(restored_secret.device_id(), device.device_id());

    let sig = device.sign("test", b"message");
    public.verify("test", b"message", &sig).unwrap();
    assert!(public.verify("other", b"message", &sig).is_err());
    assert_eq!(format!("{device:?}"), "DeviceIdentity([REDACTED])");
}

#[test]
fn pairing_offer_is_signed_time_limited_and_carries_hints() {
    let device = DeviceIdentity::generate().unwrap();
    let now = now_secs();
    let offer = PairingOffer::create_with_options(
        &device,
        "My laptop",
        now + 60,
        vec!["https://relay.example.org".into()],
    )
    .unwrap();
    assert!(!offer.is_expired(now));
    assert!(offer.is_expired(now + 61));
    let decoded = PairingOffer::from_bytes(&offer.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded, offer);
    assert_eq!(decoded.device_name, "My laptop");
    assert_eq!(decoded.relay_hints, vec!["https://relay.example.org"]);

    // Invalid relay hint and tampering are rejected.
    assert!(
        PairingOffer::create_with_options(&device, "Laptop", now + 60, vec!["not-a-url".into()])
            .is_err()
    );
    let mut bytes = offer.to_bytes().unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    assert!(PairingOffer::from_bytes(&bytes).is_err());
}

#[test]
fn pairing_bundle_transfers_vault_keys_and_signed_device_list() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let mut alice = SyncNode::new_named(
        alice_id,
        "Alice laptop",
        vault.root_key.clone(),
        vault.vault_key.clone(),
        vault.vault_id,
        0,
    )
    .unwrap();
    let alice_offer = alice
        .create_pairing_offer(now_secs() + 600, Vec::new())
        .unwrap();
    let bob_offer = PairingOffer::create_named(&bob_id, "Bob phone").unwrap();
    assert_eq!(alice_offer.device_name, "Alice laptop");
    assert_eq!(bob_offer.device_name, "Bob phone");

    let sas_inviter = pairing_sas(&alice_offer, &bob_offer).unwrap();
    let sas_joiner = pairing_sas(&alice_offer, &bob_offer).unwrap();
    assert_eq!(sas_inviter.len(), 8);
    assert_eq!(sas_inviter, sas_joiner);

    let bob_public = bob_id.public_identity();
    let bundle = alice.accept_joiner(&alice_offer, &bob_offer).unwrap();
    assert_eq!(alice.device_list().revision(), 2);
    assert!(alice.device_list().is_active(&bob_public.device_id()));

    let bundle_bytes = bundle.to_bytes().unwrap();
    let reopened = PairingBundle::from_bytes(&bundle_bytes).unwrap();
    let paired = reopened.open(&bob_id).unwrap();
    assert_eq!(paired.vault_id, vault.vault_id);
    assert_eq!(paired.epoch, 0);
    assert_eq!(paired.root_key.as_bytes(), vault.root_key.as_bytes());
    assert_eq!(paired.vault_key.as_bytes(), vault.vault_key.as_bytes());
    assert_eq!(paired.device_list.revision(), 2);
    assert_eq!(paired.device_list.active_entries().count(), 2);
    let bob_node = SyncNode::from_paired(bob_id, paired).unwrap();
    assert_eq!(bob_node.device_id(), bob_public.device_id());
    assert_eq!(bob_node.epoch(), 0);

    // A stranger cannot open the bundle. Tampering fails.
    let stranger = DeviceIdentity::generate().unwrap();
    assert!(reopened.open(&stranger).is_err());
    let mut tampered = bundle_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(PairingBundle::from_bytes(&tampered).is_err());
}

#[test]
fn item_doc_serialization_roundtrip() {
    let device = DeviceIdentity::generate().unwrap();
    let id = device.device_id();
    let mut doc = ItemDoc::new(id);
    doc.update_field(id, "title", Value::text("Hello"));
    let encoded = encode_item_doc(&doc).unwrap();
    let decoded = decode_item_doc(&encoded).unwrap();
    assert_eq!(decoded, doc);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn item_doc_and_folder_fields_golden_vectors() {
    // Frozen causal document encoding (v1). Changing field names, dot/context
    // serialization or lifecycle encoding requires a sync format version bump.
    let device = [0x33u8; 16];
    let mut doc = ItemDoc::new(device);
    doc.update_field(device, "title", Value::text("Hello"));
    doc.update_field(device, "folder_id", Value::Null);
    doc.update_field(device, "login.password", Value::text("secret"));
    let encoded = encode_item_doc(&doc).unwrap();
    assert_eq!(
        hex(&encoded),
        "a3666669656c6473a3657469746c658182825033333333333333333333333333333333026548656c6c6f69666f6c6465725f6964818282503333333333333333333333333333333304f66e6c6f67696e2e70617373776f72648182825033333333333333333333333333333333066673656372657467636f6e746578748182503333333333333333333333333333333307696c6966656379636c6581828250333333333333333333333333333333330766616374697665"
    );
    assert_eq!(decode_item_doc(&encoded).unwrap(), doc);

    let folder = Folder {
        id: FolderId::from_bytes([0x21; 16]),
        name: "Work".into(),
        parent_id: Some(FolderId::from_bytes([0x22; 16])),
    };
    let fields = folder_to_fields(&folder).unwrap();
    let value = Value::Map(
        fields
            .into_iter()
            .map(|(key, value)| (Value::Text(key), value))
            .collect(),
    );
    let encoded = cbor::encode(&value).unwrap();
    assert_eq!(
        hex(&encoded),
        "a2646e616d6564576f726b69706172656e745f69645022222222222222222222222222222222"
    );
}

#[test]
fn sync_parsers_stay_canonical_and_never_panic_on_mutations() {
    let device = [0x44u8; 16];
    let mut doc = ItemDoc::new(device);
    doc.update_field(device, "title", Value::text("Hello"));
    doc.update_field(device, "notes", Value::Null);
    let valid_doc = encode_item_doc(&doc).unwrap();
    for end in 0..valid_doc.len() {
        assert!(decode_item_doc(&valid_doc[..end]).is_err());
    }
    let mut state = 0xdead_beef_1234_5678u64;
    for _ in 0..2000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let mut mutated = valid_doc.clone();
        let index = (state as usize) % mutated.len();
        let value = (state >> 32) as u8;
        mutated[index] ^= if value == 0 { 0x01 } else { value };
        if let Ok(decoded) = decode_item_doc(&mutated) {
            assert_eq!(encode_item_doc(&decoded).unwrap(), mutated);
        }
    }

    // Bundle header inspection and full bundle import reject arbitrary bytes
    // without panicking; accepted bundles must stay canonical.
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob")],
        vault.vault_id,
    );
    let mut alice = vault.node(copy_identity(&alice_id), 0, list.clone());
    let mut bob = vault.node(copy_identity(&bob_id), 0, list);
    alice.set_item(&sample_login(1)).unwrap();
    let bundle = alice.export_bundle().unwrap();
    assert_eq!(inspect_bundle(&bundle).unwrap().sender, alice.device_id());
    for end in 0..bundle.len() {
        assert!(inspect_bundle(&bundle[..end]).is_err());
    }
    for _ in 0..600 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let mut mutated = bundle.clone();
        let index = (state as usize) % mutated.len();
        mutated[index] ^= ((state >> 24) as u8).max(1);
        let _ = inspect_bundle(&mutated);
        let _ = bob.import_bundle_from_peer(&mutated);
    }

    // Pairing-offer parser: random mutations fail closed without panicking.
    let offer = PairingOffer::create_named(&alice_id, "alice").unwrap();
    let offer_bytes = offer.to_bytes().unwrap();
    for _ in 0..300 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let mut mutated = offer_bytes.clone();
        let index = (state as usize) % mutated.len();
        mutated[index] ^= ((state >> 24) as u8).max(1);
        let _ = PairingOffer::from_bytes(&mutated);
    }
}

#[test]
fn item_field_mapping_roundtrips_all_kinds() {
    let login = sample_login(1);
    let fields = item_to_fields(&login).unwrap();
    let single: BTreeMap<String, Value> = fields
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    assert_eq!(fields_to_item(login.id, &single).unwrap(), login);

    let note = sample_note(2, "Note", "Secret notes");
    let fields = item_to_fields(&note).unwrap();
    assert!(fields.contains_key("folder_id"));
    assert_eq!(fields_to_item(note.id, &fields).unwrap(), note);

    let card = Item {
        id: ItemId::from_bytes([3; 16]),
        title: "Card".into(),
        folder_id: None,
        favorite: true,
        notes: String::new(),
        tags: vec![],
        created_at: 1,
        updated_at: 2,
        kind: ItemKind::Card(CardData {
            cardholder_name: "Alice".into(),
            number: "4111111111111111".into(),
            expiry_month: 12,
            expiry_year: 2030,
            cvv: "123".into(),
            brand: None,
        }),
        custom_fields: vec![],
        attachments: vec![],
    };
    let fields = item_to_fields(&card).unwrap();
    assert_eq!(fields_to_item(card.id, &fields).unwrap(), card);

    let identity = Item {
        id: ItemId::from_bytes([4; 16]),
        title: "Identity".into(),
        folder_id: None,
        favorite: false,
        notes: String::new(),
        tags: vec![],
        created_at: 1,
        updated_at: 2,
        kind: ItemKind::Identity(IdentityData {
            first_name: "Alice".into(),
            last_name: "Example".into(),
            email: "alice@example.com".into(),
            phone: "+49".into(),
            address_line1: "Street 1".into(),
            address_line2: None,
            city: "Berlin".into(),
            postal_code: "10115".into(),
            country: "DE".into(),
        }),
        custom_fields: vec![],
        attachments: vec![],
    };
    let fields = item_to_fields(&identity).unwrap();
    assert_eq!(fields_to_item(identity.id, &fields).unwrap(), identity);
}

#[test]
fn two_nodes_sync_merge_conflicts_and_resolve() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob")],
        vault.vault_id,
    );
    let mut alice = vault.node(alice_id, 0, list.clone());
    let mut bob = vault.node(bob_id, 0, list);
    let item_id = [0x01u8; 16];

    alice
        .create_item(item_id, "title", Value::text("Example"))
        .unwrap();
    alice
        .set_field(&item_id, "password", Value::text("alice-pw"))
        .unwrap();
    alice.sync_with(&mut bob).unwrap();
    assert_eq!(bob.item_count(), 1);
    assert_eq!(
        bob.item(&item_id).unwrap().field_values("password"),
        vec![&Value::text("alice-pw")]
    );

    alice
        .set_field(&item_id, "password", Value::text("alice-new"))
        .unwrap();
    bob.set_field(&item_id, "password", Value::text("bob-new"))
        .unwrap();
    alice.sync_with(&mut bob).unwrap();

    let mut alice_values: Vec<String> = alice
        .item(&item_id)
        .unwrap()
        .field_values("password")
        .into_iter()
        .map(|v| match v {
            Value::Text(text) => text.clone(),
            _ => panic!("expected text"),
        })
        .collect();
    alice_values.sort();
    assert_eq!(alice_values, vec!["alice-new", "bob-new"]);
    assert_eq!(alice.item(&item_id).unwrap(), bob.item(&item_id).unwrap());

    bob.set_field(&item_id, "password", Value::text("resolved"))
        .unwrap();
    alice.sync_with(&mut bob).unwrap();
    for node in [&alice, &bob] {
        let doc = node.item(&item_id).unwrap();
        assert!(!doc.has_field_conflict("password"));
        assert_eq!(doc.field_values("password"), vec![&Value::text("resolved")]);
    }
}

#[test]
fn real_items_sync_and_surface_field_and_lifecycle_conflicts() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob")],
        vault.vault_id,
    );
    let mut alice = vault.node(alice_id, 0, list.clone());
    let mut bob = vault.node(bob_id, 0, list);

    let base = sample_login(1);
    let item_id = base.id.to_bytes();
    alice.set_item(&base).unwrap();
    alice.sync_with(&mut bob).unwrap();
    assert_eq!(bob.item_model(&item_id).unwrap().as_ref(), Some(&base));

    // Concurrent password edits on two devices.
    let mut alice_edit = base.clone();
    alice_edit.updated_at = 200;
    if let ItemKind::Login(login) = &mut alice_edit.kind {
        login.password = "alice-secret".into();
    }
    let mut bob_edit = base.clone();
    bob_edit.updated_at = 150;
    if let ItemKind::Login(login) = &mut bob_edit.kind {
        login.password = "bob-secret".into();
    }
    alice.set_item(&alice_edit).unwrap();
    bob.set_item(&bob_edit).unwrap();
    alice.sync_with(&mut bob).unwrap();

    assert_eq!(
        alice.item_conflicts(&item_id).unwrap(),
        vec!["login.password"]
    );
    assert!(matches!(
        alice.item_model(&item_id),
        Err(P2pError::Conflict(_))
    ));
    assert_eq!(
        alice
            .item(&item_id)
            .unwrap()
            .field_values("login.password")
            .len(),
        2
    );

    // Resolve the password conflict; updated_at merges deterministically.
    alice
        .resolve_field(&item_id, "login.password", Value::text("final-secret"))
        .unwrap();
    alice.sync_with(&mut bob).unwrap();
    for node in [&alice, &bob] {
        assert!(node.item_conflicts(&item_id).unwrap().is_empty());
        let item = node.item_model(&item_id).unwrap().unwrap();
        assert_eq!(login_password(&item), "final-secret");
        assert_eq!(item.updated_at, 200);
    }

    // Delete on Alice vs edit on Bob is a visible lifecycle conflict.
    alice.delete_item(&item_id).unwrap();
    let mut bob_note_edit = bob.item_model(&item_id).unwrap().unwrap();
    bob_note_edit.notes = "bob edited notes".into();
    bob.set_item(&bob_note_edit).unwrap();
    alice.sync_with(&mut bob).unwrap();
    for node in [&alice, &bob] {
        let conflicts = node.item_conflicts(&item_id).unwrap();
        assert!(conflicts.contains(&"lifecycle".to_owned()), "{conflicts:?}");
        assert!(matches!(
            node.item_model(&item_id),
            Err(P2pError::Conflict(_))
        ));
    }

    // User chooses to restore on Alice; conflict resolves and edit is kept.
    alice.restore_item(&item_id).unwrap();
    alice.sync_with(&mut bob).unwrap();
    for node in [&alice, &bob] {
        assert!(node.item_conflicts(&item_id).unwrap().is_empty());
        let item = node.item_model(&item_id).unwrap().unwrap();
        assert_eq!(item.notes, "bob edited notes");
    }

    // After both have seen the restore, deletion dominates.
    alice.delete_item(&item_id).unwrap();
    alice.sync_with(&mut bob).unwrap();
    for node in [&alice, &bob] {
        assert!(node.item_conflicts(&item_id).unwrap().is_empty());
        assert!(node.item_model(&item_id).unwrap().is_none());
    }
}

#[test]
fn three_devices_offline_edits_deletions_and_conflicts_converge() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let carol_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob"), (&carol_id, "carol")],
        vault.vault_id,
    );
    let mut alice = vault.node(alice_id, 0, list.clone());
    let mut bob = vault.node(bob_id, 0, list.clone());
    let mut carol = vault.node(carol_id, 0, list);

    let base = sample_note(7, "Shared note", "v1");
    let item_id = base.id.to_bytes();
    alice.set_item(&base).unwrap();
    alice.sync_with(&mut bob).unwrap();
    alice.sync_with(&mut carol).unwrap();
    bob.sync_with(&mut carol).unwrap();
    assert_eq!(alice.item(&item_id), carol.item(&item_id));

    // Offline edits on all three devices:
    // Alice edits the title, Bob edits notes, Carol edits notes and deletes.
    let mut alice_edit = base.clone();
    alice_edit.title = "Alice title".into();
    if let ItemKind::Login(_) = &alice_edit.kind {
        unreachable!()
    }
    alice.set_item(&alice_edit).unwrap();

    let mut bob_edit = base.clone();
    bob_edit.notes = "bob notes".into();
    bob.set_item(&bob_edit).unwrap();

    let mut carol_edit = base.clone();
    carol_edit.notes = "carol notes".into();
    carol.set_item(&carol_edit).unwrap();
    carol.delete_item(&item_id).unwrap();
    // Carol also deletes a second item while offline.
    let second = sample_note(8, "To delete", "bye");
    alice.set_item(&second).unwrap();

    // Sync in a non-trivial order with a repeat, like an unreliable network.
    alice.sync_with(&mut bob).unwrap();
    bob.sync_with(&mut carol).unwrap();
    carol.sync_with(&mut alice).unwrap();
    alice.sync_with(&mut bob).unwrap();
    bob.sync_with(&mut carol).unwrap();
    alice.sync_with(&mut carol).unwrap();

    for node in [&alice, &bob, &carol] {
        let conflicts = node.item_conflicts(&item_id).unwrap();
        assert!(conflicts.contains(&"lifecycle".to_owned()), "{conflicts:?}");
        assert!(conflicts.contains(&"notes".to_owned()), "{conflicts:?}");
        assert_eq!(node.item(&item_id).unwrap().field_values("notes").len(), 2);
        assert!(matches!(
            node.item_model(&item_id),
            Err(P2pError::Conflict(_))
        ));
    }
    assert_eq!(alice.item(&item_id), bob.item(&item_id));
    assert_eq!(bob.item(&item_id), carol.item(&item_id));

    // Resolve on Bob: choose a merged note and restore the item.
    bob.resolve_field(&item_id, "notes", Value::text("merged notes"))
        .unwrap();
    bob.restore_item(&item_id).unwrap();
    bob.sync_with(&mut carol).unwrap();
    alice.sync_with(&mut bob).unwrap();
    carol.sync_with(&mut alice).unwrap();
    bob.sync_with(&mut alice).unwrap();
    carol.sync_with(&mut bob).unwrap();
    for node in [&alice, &bob, &carol] {
        assert!(node.item_conflicts(&item_id).unwrap().is_empty());
        let item = node.item_model(&item_id).unwrap().unwrap();
        assert_eq!(item.title, "Alice title");
        assert_eq!(item.notes, "merged notes");
    }
    assert_eq!(alice.item(&item_id), bob.item(&item_id));
    assert_eq!(bob.item(&item_id), carol.item(&item_id));
}

#[test]
fn import_rejects_unknown_sender_and_tampered_bundles() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob")],
        vault.vault_id,
    );
    let mut alice = vault.node(alice_id, 0, list.clone());
    let mut bob = vault.node(bob_id, 0, list);
    let mallory = DeviceIdentity::generate().unwrap();
    alice
        .create_item([9u8; 16], "title", Value::text("secret"))
        .unwrap();

    let bundle = alice.export_bundle().unwrap();
    assert!(
        bob.import_bundle(&bundle, &mallory.public_identity())
            .is_err()
    );
    let mut tampered = bundle.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        bob.import_bundle(&tampered, &alice.public_identity())
            .is_err()
    );
    assert_eq!(bob.item_count(), 0);

    assert_eq!(
        bob.import_bundle(&bundle, &alice.public_identity())
            .unwrap(),
        1
    );
    // Replaying the same bundle is idempotent.
    assert_eq!(
        bob.import_bundle(&bundle, &alice.public_identity())
            .unwrap(),
        1
    );
    assert_eq!(bob.item_count(), 1);
}

#[test]
fn revocation_rotates_epoch_keys_and_blocks_revoked_device() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let carol_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob"), (&carol_id, "carol")],
        vault.vault_id,
    );
    let mut alice = vault.node(alice_id, 0, list.clone());
    let mut bob = vault.node(bob_id, 0, list.clone());
    let mut carol = vault.node(carol_id, 0, list);

    let base = sample_login(1);
    let item_id = base.id.to_bytes();
    alice.set_item(&base).unwrap();
    alice.sync_with(&mut bob).unwrap();
    alice.sync_with(&mut carol).unwrap();

    // Alice revokes Carol and rotates to fresh epoch keys.
    let new_root = SymmetricKey::generate().unwrap();
    let new_vault = SymmetricKey::generate().unwrap();
    let next_list = alice
        .revoke_device(carol.device_id(), new_root.clone(), new_vault.clone())
        .unwrap();
    assert_eq!(alice.epoch(), 1);
    assert_eq!(next_list.revision(), 4);
    assert!(!next_list.is_active(&carol.device_id()));

    // A revoked device cannot push old-epoch data or update the list.
    let carol_bundle = carol.export_bundle().unwrap();
    assert!(alice.import_bundle_from_peer(&carol_bundle).is_err());
    let carol_list = carol.device_list().clone();
    assert!(carol.apply_device_list(&next_list).is_ok());
    // Carol now knows she is revoked and every further sync fails.
    assert!(carol.sync_with(&mut alice).is_err());
    // Also Carol cannot import new-epoch bundles (wrong epoch + revoked).
    assert!(
        carol
            .import_bundle(&alice.export_bundle().unwrap(), &alice.public_identity())
            .is_err()
    );

    // Bob was offline at epoch 0 and receives list, key grant and snapshot.
    assert_eq!(bob.epoch(), 0);
    bob.sync_with(&mut alice).unwrap();
    assert_eq!(bob.epoch(), 1);
    assert_eq!(bob.vault_key().as_bytes(), new_vault.as_bytes());
    assert_eq!(bob.root_key().as_bytes(), new_root.as_bytes());
    assert_eq!(bob.device_list().revision(), 4);
    assert!(!bob.device_list().is_active(&carol.device_id()));
    assert_eq!(bob.item_model(&item_id).unwrap().as_ref(), Some(&base));

    // New edits in epoch 1 sync between the remaining active devices.
    let mut new_item = sample_note(2, "New epoch", "only for active devices");
    new_item.updated_at = 200;
    bob.set_item(&new_item).unwrap();
    bob.sync_with(&mut alice).unwrap();
    assert_eq!(
        alice.item_model(&new_item.id.to_bytes()).unwrap().as_ref(),
        Some(&new_item)
    );
    // Carol never learns the new epoch keys or new items.
    assert!(carol.item(&new_item.id.to_bytes()).is_none());
    assert!(carol.epoch() == 0);
    assert!(
        carol
            .import_bundle(&alice.export_bundle().unwrap(), &alice.public_identity())
            .is_err()
    );

    // The old list is rejected as stale on Bob.
    let stale = carol_list;
    assert!(bob.apply_device_list(&stale).is_err());
}

#[test]
fn tampered_epoch_update_rolls_back_state() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let carol_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob"), (&carol_id, "carol")],
        vault.vault_id,
    );
    let mut alice = vault.node(alice_id, 0, list.clone());
    let mut bob = vault.node(bob_id, 0, list);
    let base = sample_note(1, "Note", "before");
    alice.set_item(&base).unwrap();

    let new_root = SymmetricKey::generate().unwrap();
    let new_vault = SymmetricKey::generate().unwrap();
    alice
        .revoke_device(carol_id.device_id(), new_root.clone(), new_vault.clone())
        .unwrap();
    let list = alice.device_list().clone();
    let grant = alice.key_grant_for(bob.device_id()).unwrap();
    let snapshot = alice.export_bundle().unwrap();

    // A corrupted snapshot must not leave Bob half-updated.
    let old_digest = bob.device_list().digest().unwrap();
    let mut corrupted = snapshot.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x01;
    assert!(bob.apply_epoch_update(&list, &grant, &corrupted).is_err());
    assert_eq!(bob.epoch(), 0);
    assert_eq!(bob.vault_key().as_bytes(), vault.vault_key.as_bytes());
    assert_eq!(bob.root_key().as_bytes(), vault.root_key.as_bytes());
    assert_eq!(bob.item(&[1u8; 16]), None);
    // The rejected epoch update must not leave the newer device list applied.
    assert_eq!(bob.device_list().digest().unwrap(), old_digest);

    // A grant re-addressed/replayed for another device fails.
    let carol_grant = alice.key_grant_for(carol_id.device_id());
    assert!(carol_grant.is_err());

    // The untampered update works and keeps the new keys.
    bob.apply_epoch_update(&list, &grant, &snapshot).unwrap();
    assert_eq!(bob.epoch(), 1);
    assert_eq!(bob.vault_key().as_bytes(), new_vault.as_bytes());
    assert_eq!(bob.item_model(&[1u8; 16]).unwrap().as_ref(), Some(&base));
}

#[test]
fn tombstone_pruning_waits_until_all_active_devices_have_seen_it() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let carol_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob"), (&carol_id, "carol")],
        vault.vault_id,
    );
    let mut alice = vault.node(alice_id, 0, list.clone());
    let mut bob = vault.node(bob_id, 0, list.clone());
    let mut carol = vault.node(carol_id, 0, list);

    let item = sample_note(1, "Tombstone", "delete me");
    let item_id = item.id.to_bytes();
    alice.set_item(&item).unwrap();
    alice.sync_with(&mut bob).unwrap();
    alice.sync_with(&mut carol).unwrap();

    alice.delete_item(&item_id).unwrap();
    // Bob receives the tombstone, Carol is offline.
    alice.sync_with(&mut bob).unwrap();
    bob.sync_with(&mut alice).unwrap();
    assert_eq!(alice.prune_tombstones(), 0);
    assert!(alice.item(&item_id).unwrap().is_deleted());

    // Carol syncs with Alice twice: she receives the tombstone and then
    // reports back that she has seen it.
    alice.sync_with(&mut carol).unwrap();
    assert_eq!(alice.prune_tombstones(), 0);
    carol.sync_with(&mut alice).unwrap();
    assert_eq!(alice.prune_tombstones(), 1);
    assert!(alice.item(&item_id).is_none());
    assert_eq!(alice.item_count(), 0);
}

#[test]
fn device_list_rejects_revoked_reactivation_and_same_revision_forks() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let carol_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob"), (&carol_id, "carol")],
        vault.vault_id,
    );
    let revoked = list.revoke_device(&alice_id, carol_id.device_id()).unwrap();
    assert_eq!(revoked.revision(), 4);
    assert!(revoked.verify_update(&list).is_ok());

    // A same-revision fork is rejected by verify_update and by sync.
    let fork = list.revoke_device(&bob_id, carol_id.device_id()).unwrap();
    assert!(fork.verify_update(&revoked).is_err());

    let alice_pub_id = alice_id.device_id();
    let bob_pub_id = bob_id.device_id();
    let carol_pub_id = carol_id.device_id();
    let mut alice = vault.node(copy_identity(&alice_id), 0, list.clone());
    let mut bob = vault.node(copy_identity(&bob_id), 0, list.clone());
    let carol_node = vault.node(copy_identity(&carol_id), 0, list);
    assert!(alice.apply_device_list(&revoked).is_ok());
    assert!(bob.apply_device_list(&revoked).is_ok());
    assert!(alice.apply_device_list(&fork).is_err());

    // Carol cannot issue a higher revision after being revoked.
    assert_eq!(carol_node.device_id(), carol_pub_id);
    assert!(revoked.revoke_device(&alice_id, bob_pub_id).is_ok());
    assert!(revoked.revoke_device(&carol_id, bob_pub_id).is_err());
    // Self-revocation and updates from a revoked issuer are rejected.
    let bob_only = revoked.revoke_device(&alice_id, bob_pub_id).unwrap();
    assert!(bob_only.revoke_device(&alice_id, alice_pub_id).is_err());
    assert!(bob_only.revoke_device(&bob_id, alice_pub_id).is_err());
}

#[test]
fn folders_and_attachments_sync_with_conflict_resolution() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let list = shared_list(
        &alice_id,
        &[(&alice_id, "alice"), (&bob_id, "bob")],
        vault.vault_id,
    );
    let mut alice = vault.node(copy_identity(&alice_id), 0, list.clone());
    let mut bob = vault.node(copy_identity(&bob_id), 0, list);

    let work_id = FolderId::from_bytes([9u8; 16]);
    let child_id = FolderId::from_bytes([10u8; 16]);
    let work = Folder {
        id: work_id,
        name: "Work".into(),
        parent_id: None,
    };
    let child = Folder {
        id: child_id,
        name: "Child".into(),
        parent_id: Some(work_id),
    };
    alice.set_folder(&work).unwrap();
    alice.set_folder(&child).unwrap();
    alice
        .set_attachment([0xAAu8; 16], b"secret attachment".to_vec())
        .unwrap();

    alice.sync_with(&mut bob).unwrap();
    assert_eq!(bob.resolved_folders().unwrap().len(), 2);
    assert_eq!(
        bob.folder_model(&work_id.to_bytes()).unwrap(),
        Some(work.clone())
    );
    assert_eq!(
        bob.folder_model(&child_id.to_bytes()).unwrap(),
        Some(child.clone())
    );
    assert_eq!(
        bob.attachment(&[0xAAu8; 16]),
        Some(&b"secret attachment"[..])
    );

    // Concurrent rename of the same folder becomes a visible conflict.
    let mut renamed_alice = work.clone();
    renamed_alice.name = "Arbeit".into();
    let mut renamed_bob = work.clone();
    renamed_bob.name = "Job".into();
    alice.set_folder(&renamed_alice).unwrap();
    bob.set_folder(&renamed_bob).unwrap();
    alice.sync_with(&mut bob).unwrap();
    let conflicts = alice.folder_conflicts(&work_id.to_bytes()).unwrap();
    assert_eq!(conflicts, vec!["name".to_owned()]);
    assert!(alice.folder_model(&work_id.to_bytes()).is_err());

    // Choosing one value resolves the conflict on both nodes.
    alice
        .resolve_folder_field(&work_id.to_bytes(), "name", Value::text("Arbeit"))
        .unwrap();
    alice.sync_with(&mut bob).unwrap();
    assert_eq!(
        bob.folder_model(&work_id.to_bytes()).unwrap(),
        Some(renamed_alice)
    );

    // Folder deletion propagates as a tombstone.
    alice.delete_folder(&child_id.to_bytes()).unwrap();
    alice.sync_with(&mut bob).unwrap();
    assert_eq!(bob.folder_model(&child_id.to_bytes()).unwrap(), None);
    assert_eq!(alice.folder_model(&child_id.to_bytes()).unwrap(), None);
}

#[test]
fn sqlite_persists_folders_and_attachments() {
    let vault = TestVault::new();
    let alice_id = DeviceIdentity::generate().unwrap();
    let list = DeviceList::bootstrap(&alice_id, "alice", vault.vault_id).unwrap();
    let mut alice = vault.node(copy_identity(&alice_id), 0, list);
    let folder = Folder {
        id: FolderId::from_bytes([4u8; 16]),
        name: "Synced".into(),
        parent_id: None,
    };
    alice.set_folder(&folder).unwrap();
    alice
        .set_attachment([7u8; 16], b"blob bytes".to_vec())
        .unwrap();
    let mut conn = rusqlite::Connection::open_in_memory().unwrap();
    alice.save_sqlite(&mut conn).unwrap();
    let loaded = SyncNode::load_sqlite(&mut conn, &vault.root_key, &vault.vault_key).unwrap();
    assert_eq!(loaded.folder_count(), 1);
    assert_eq!(loaded.folder_model(&[4u8; 16]).unwrap(), Some(folder));
    assert_eq!(loaded.attachment(&[7u8; 16]), Some(&b"blob bytes"[..]));
    assert_eq!(loaded.attachment_count(), 1);
}
