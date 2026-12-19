// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for the iroh transport adapter.

use super::*;
use safeky_model::cbor::Value;
use safeky_model::{Item, ItemId, ItemKind};
use safeky_p2p::{DeviceIdentity, DeviceList, PairingOffer};
use std::time::Duration;

fn sample_note(id: u8, title: &str, notes: &str) -> Item {
    Item {
        id: ItemId::from_bytes([id; 16]),
        title: title.into(),
        folder_id: None,
        favorite: false,
        notes: notes.into(),
        tags: Vec::new(),
        created_at: 1,
        updated_at: 2,
        kind: ItemKind::SecureNote,
        custom_fields: Vec::new(),
        attachments: Vec::new(),
    }
}

fn copy_identity(identity: &DeviceIdentity) -> DeviceIdentity {
    DeviceIdentity::from_bytes(&identity.to_bytes()).unwrap()
}

fn linked_nodes(
    vault_id: [u8; 16],
    root_key: SymmetricKey,
    vault_key: SymmetricKey,
    identities: Vec<(DeviceIdentity, &str)>,
) -> Vec<SyncNode> {
    let owner = &identities[0].0;
    let mut list = DeviceList::bootstrap(owner, identities[0].1, vault_id).unwrap();
    for (identity, name) in &identities[1..] {
        list = list
            .add_device(owner, identity.public_identity(), name)
            .unwrap();
    }
    identities
        .into_iter()
        .map(|(identity, _)| {
            SyncNode::from_device_list(
                identity,
                root_key.clone(),
                vault_key.clone(),
                0,
                list.clone(),
            )
            .unwrap()
        })
        .collect()
}

fn wrong_sas(sas: &str) -> String {
    let mut chars: Vec<char> = sas.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

#[test]
fn endpoint_config_never_uses_n0_defaults() {
    let lan = EndpointConfig::lan();
    assert!(lan.relay_urls().is_empty());
    assert_eq!(lan.discovery(), DiscoveryMode::Mdns);
    assert_eq!(lan.relay_mode().unwrap(), RelayMode::Disabled);

    let local = EndpointConfig::local_only();
    assert_eq!(local.discovery(), DiscoveryMode::None);
    assert_eq!(local.relay_mode().unwrap(), RelayMode::Disabled);

    let custom = EndpointConfig::with_relays(["https://relay.example.org"]).unwrap();
    assert_eq!(custom.relay_urls(), &["https://relay.example.org/"]);
    assert!(matches!(custom.relay_mode().unwrap(), RelayMode::Custom(_)));
    assert!(EndpointConfig::with_relays(["not a relay url"]).is_err());
}

#[test]
fn pairing_invite_roundtrips_with_address_hints() {
    let identity = DeviceIdentity::generate().unwrap();
    let offer = PairingOffer::create_named(&identity, "Laptop").unwrap();
    let addr = EndpointAddr::new(EndpointId::from(iroh::SecretKey::generate().public()))
        .with_ip_addr("127.0.0.1:4444".parse().unwrap());
    let invite = PairingInvite {
        offer: offer.clone(),
        addr: addr.clone(),
    };
    let encoded = invite.encode().unwrap();
    let decoded = PairingInvite::decode(&encoded).unwrap();
    assert_eq!(decoded.offer, offer);
    assert_eq!(decoded.addr.id, addr.id);
    assert!(decoded.addr.ip_addrs().any(|a| a.port() == 4444));
    assert!(PairingInvite::decode("garbage").is_err());
    let tampered = encoded.replace("offer:", "offer:00");
    assert!(PairingInvite::decode(&tampered).is_err());
}

#[test]
fn frame_parser_enforces_limits_and_never_panics() {
    assert!(parse_frame(&[]).is_err());

    // Round-trip and canonical re-encoding.
    let encoded = encode_frame(7, &[b"alpha", b"", b"beta"]);
    let (kind, fields) = parse_frame(&encoded).unwrap();
    assert_eq!(kind, 7);
    assert_eq!(fields, vec![&b"alpha"[..], &b""[..], &b"beta"[..]]);
    assert_eq!(encode_frame(kind, &fields), encoded);

    // More than the field limit is rejected before allocating unbounded state.
    let mut too_many = vec![0u8];
    for _ in 0..(MAX_FRAME_FIELDS + 4) {
        too_many.extend_from_slice(&0u32.to_be_bytes());
    }
    assert!(parse_frame(&too_many).is_err());

    // Truncated lengths, truncated fields and oversized lengths fail closed.
    assert!(parse_frame(&[0, 0, 0, 0, 1]).is_err());
    assert!(parse_frame(&[0, 0, 0, 0, 0, 5, 1, 2, 3, 4]).is_err());
    assert!(parse_frame(&[0, 0xff, 0xff, 0xff, 0xff]).is_err());

    // Deterministic mutation sweep: no panics, accepted bytes stay canonical.
    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..2000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let mut mutated = encoded.clone();
        let index = (state as usize) % mutated.len();
        mutated[index] ^= ((state >> 24) as u8).max(1);
        if let Ok((kind, fields)) = parse_frame(&mutated) {
            assert_eq!(encode_frame(kind, &fields), mutated);
        }
    }
}

#[test]
fn pairing_invite_decode_rejects_malformed_and_oversized_inputs() {
    let identity = DeviceIdentity::generate().unwrap();
    let offer = PairingOffer::create_named(&identity, "Laptop").unwrap();
    let addr = EndpointAddr::new(EndpointId::from(iroh::SecretKey::generate().public()));
    let invite = PairingInvite {
        offer: offer.clone(),
        addr,
    };
    let encoded = invite.encode().unwrap();

    assert!(PairingInvite::decode("").is_err());
    assert!(PairingInvite::decode(&"x".repeat(MAX_INVITE_BYTES + 1)).is_err());

    let mut too_many_addrs = encoded.clone();
    for i in 0..=MAX_INVITE_ADDRS {
        too_many_addrs.push_str(&format!("\naddr:ip:127.0.0.1:{}", 4000 + i));
    }
    assert!(PairingInvite::decode(&too_many_addrs).is_err());

    let duplicate_offer = format!("{encoded}\n{}", encoded.lines().nth(1).unwrap());
    assert!(PairingInvite::decode(&duplicate_offer).is_err());
    let duplicate_endpoint = format!("{encoded}\n{}", encoded.lines().nth(2).unwrap());
    assert!(PairingInvite::decode(&duplicate_endpoint).is_err());
    assert!(PairingInvite::decode(&format!("{encoded}\nunknown:x")).is_err());
    assert!(PairingInvite::decode(&format!("{encoded}\naddr:unix:/tmp/x")).is_err());

    // Deterministic mutation sweep over the invite text and offer hex.
    let mut state = 0x5555_aaaa_1234_9876u64;
    for _ in 0..1000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let mut bytes = encoded.as_bytes().to_vec();
        let index = (state as usize) % bytes.len();
        bytes[index] ^= ((state >> 24) as u8).max(1);
        let text = String::from_utf8_lossy(&bytes);
        let _ = PairingInvite::decode(&text);
    }
}

#[tokio::test]
async fn pairing_over_iroh_requires_sas_and_delivers_initial_snapshot() -> Result<()> {
    let vault_id = [0x31u8; 16];
    let root_key = SymmetricKey::generate().unwrap();
    let vault_key = SymmetricKey::generate().unwrap();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let bob_device = bob_id.device_id();
    let base = sample_note(1, "From Alice", "initial snapshot secret");

    let mut alice_node = SyncNode::new_named(
        alice_id,
        "Alice laptop",
        root_key.clone(),
        vault_key.clone(),
        vault_id,
        0,
    )
    .unwrap();
    alice_node.set_item(&base).unwrap();
    let alice = IrohSyncNode::bind(alice_node, EndpointConfig::local_only()).await?;

    let invite = alice.create_pairing_invite(now_secs() + 600).await?;
    let encoded = invite.encode()?;
    let decoded = PairingInvite::decode(&encoded)?;

    let joiner = PendingJoiner::start(
        &decoded,
        copy_identity(&bob_id),
        "Bob phone",
        &EndpointConfig::local_only(),
    )
    .await?;
    let pending = alice
        .pending_pairing()
        .await?
        .expect("joiner offer should be pending");
    assert_eq!(pending.joiner_name, "Bob phone");
    assert_eq!(pending.sas, joiner.sas());
    assert_eq!(pending.sas.len(), 8);

    // Wrong SAS on the inviter must not release a bundle.
    assert!(
        alice
            .confirm_pairing(&wrong_sas(joiner.sas()))
            .await
            .is_err()
    );
    assert!(joiner.sas() == pending.sas);
    // Correct confirmation succeeds on the inviter, then the joiner fetches
    // the one-time bundle and pulls the initial snapshot.
    alice.confirm_pairing(&pending.sas).await?;
    let joined = joiner.finish().await?;

    assert_eq!(joined.material.vault_id, vault_id);
    assert_eq!(joined.material.epoch, 0);
    assert_eq!(joined.material.root_key.as_bytes(), root_key.as_bytes());
    assert_eq!(joined.material.vault_key.as_bytes(), vault_key.as_bytes());
    assert_eq!(joined.material.device_list.active_entries().count(), 2);
    assert_eq!(joined.node.item_count().await, 1);
    let item_id = base.id.to_bytes();
    let bob_item = joined
        .node
        .with_node(|node| node.item_model(&item_id))
        .await?
        .unwrap();
    assert_eq!(bob_item, base);

    // The inviter's device list now contains Bob as active too.
    let alice_list = alice.device_list().await;
    assert_eq!(alice_list.revision(), 2);
    assert!(alice_list.is_active(&bob_device));

    // Bidirectional sync after pairing: Bob creates an item, Alice pulls it.
    let new_item = sample_note(2, "From Bob", "created on phone");
    joined
        .node
        .with_node(|node| node.set_item(&new_item))
        .await?;
    alice.sync_with(joined.node.addr()).await?;
    let alice_item = alice
        .with_node(|node| node.item_model(&new_item.id.to_bytes()))
        .await?
        .unwrap();
    assert_eq!(alice_item, new_item);

    // The invitation is one-time use: a second join attempt fails.
    let second_bob = DeviceIdentity::generate().unwrap();
    let retry = PendingJoiner::start(
        &decoded,
        second_bob,
        "Bob second",
        &EndpointConfig::local_only(),
    )
    .await;
    assert!(retry.is_err());

    // Expired invitations are rejected before any network exchange.
    let expired_invite = alice.create_pairing_invite(now_secs() - 1).await?;
    assert!(
        PendingJoiner::start(
            &expired_invite,
            DeviceIdentity::generate().unwrap(),
            "Late device",
            &EndpointConfig::local_only(),
        )
        .await
        .is_err()
    );
    alice.cancel_pairing().await;

    alice.shutdown().await?;
    joined.node.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn revocation_and_stale_epoch_grant_sync_over_iroh() -> Result<()> {
    let vault_id = [0x52u8; 16];
    let root_key = SymmetricKey::generate().unwrap();
    let vault_key = SymmetricKey::generate().unwrap();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let carol_id = DeviceIdentity::generate().unwrap();
    let carol_device = carol_id.device_id();
    let nodes = linked_nodes(
        vault_id,
        root_key,
        vault_key,
        vec![(alice_id, "alice"), (bob_id, "bob"), (carol_id, "carol")],
    );
    let mut nodes = nodes.into_iter();
    let mut alice_node = nodes.next().unwrap();
    let bob_node = nodes.next().unwrap();
    let carol_node = nodes.next().unwrap();
    let base = sample_note(1, "Shared", "before revocation");
    let item_id = base.id.to_bytes();
    alice_node.set_item(&base).unwrap();

    let alice = IrohSyncNode::bind(alice_node, EndpointConfig::local_only()).await?;
    let bob = IrohSyncNode::bind(bob_node, EndpointConfig::local_only()).await?;
    let carol = IrohSyncNode::bind(carol_node, EndpointConfig::local_only()).await?;

    // Initial sync.
    alice.sync_with(bob.addr()).await?;
    alice.sync_with(carol.addr()).await?;
    assert_eq!(bob.item_count().await, 1);
    assert_eq!(carol.item_count().await, 1);

    // Alice revokes Carol and rotates epoch keys.
    let new_root = SymmetricKey::generate().unwrap();
    let new_vault = SymmetricKey::generate().unwrap();
    let list = alice
        .revoke_device(carol_device, new_root.clone(), new_vault.clone())
        .await?;
    assert_eq!(list.revision(), 4);
    assert!(!list.is_active(&carol_device));
    assert_eq!(alice.epoch().await, 1);

    // Revoked Carol is rejected as initiator by Alice.
    assert!(carol.sync_with(alice.addr()).await.is_err());

    // Bob is stale at epoch 0 and active: he receives list, grant and snapshot.
    bob.sync_with(alice.addr()).await?;
    assert_eq!(bob.epoch().await, 1);
    assert_eq!(bob.device_list().await.revision(), 4);
    assert!(!bob.device_list().await.is_active(&carol_device));
    // Once Bob knows the revocation, he also rejects Carol.
    assert!(bob.sync_with(carol.addr()).await.is_err());
    assert!(carol.sync_with(bob.addr()).await.is_err());
    let bob_item = bob
        .with_node(|node| node.item_model(&item_id))
        .await?
        .unwrap();
    assert_eq!(bob_item, base);

    // New epoch-1 data flows between Alice and Bob only.
    let new_item = sample_note(2, "New epoch", "active devices only");
    alice.with_node(|node| node.set_item(&new_item)).await?;
    bob.sync_with(alice.addr()).await?;
    assert_eq!(bob.item_count().await, 2);
    // Carol remains at epoch 0 without the new data.
    assert_eq!(carol.epoch().await, 0);
    assert_eq!(carol.item_count().await, 1);

    alice.shutdown().await?;
    bob.shutdown().await?;
    carol.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn sync_over_relay_only_with_custom_relay_and_no_plaintext_on_wire() -> Result<()> {
    let (relay_map, relay_url, _relay_guard) = iroh::test_utils::run_relay_server().await?;
    let config =
        EndpointConfig::with_relays([relay_url.to_string()])?.with_discovery(DiscoveryMode::None);
    let overrides = BindOverrides {
        relay_mode: Some(RelayMode::Custom(relay_map)),
        ca: Some(CaTlsConfig::insecure_skip_verify()),
        force_relay_only: true,
        transport_key: None,
    };
    let vault_id = [0x77u8; 16];
    let root_key = SymmetricKey::generate().unwrap();
    let vault_key = SymmetricKey::generate().unwrap();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let mut nodes = linked_nodes(
        vault_id,
        root_key,
        vault_key,
        vec![(alice_id, "alice"), (bob_id, "bob")],
    )
    .into_iter();
    let mut alice_node = nodes.next().unwrap();
    let bob_node = nodes.next().unwrap();
    let secret = "relay-must-never-see-this-plaintext";
    let item = sample_note(1, "Relay test", secret);
    alice_node.set_item(&item).unwrap();
    let exported = alice_node.export_bundle().unwrap();
    assert!(
        !exported
            .windows(secret.len())
            .any(|window| window == secret.as_bytes())
    );

    let alice = IrohSyncNode::bind_internal(alice_node, config.clone(), overrides.clone()).await?;
    let bob = IrohSyncNode::bind_internal(bob_node, config, overrides).await?;
    tokio::time::timeout(Duration::from_secs(10), async {
        alice.wait_online().await;
        bob.wait_online().await;
    })
    .await
    .map_err(|_| anyerr!("relay endpoint did not come online in time"))?;

    // Both endpoints have no direct IP transports, so the sync must traverse
    // the custom relay.
    assert_eq!(alice.addr().ip_addrs().count(), 0);
    assert_eq!(bob.addr().ip_addrs().count(), 0);
    tokio::time::timeout(Duration::from_secs(10), alice.sync_with(bob.addr()))
        .await
        .map_err(|_| anyerr!("relay sync timed out"))??;
    assert_eq!(alice.item_count().await, 1);
    assert_eq!(bob.item_count().await, 1);
    let bob_item = bob
        .with_node(|node| node.item_model(&item.id.to_bytes()))
        .await?
        .unwrap();
    assert_eq!(bob_item, item);

    alice.shutdown().await?;
    bob.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn discovery_by_endpoint_id_uses_address_lookup() -> Result<()> {
    use iroh::address_lookup::MemoryLookup;

    let vault_id = [0x19u8; 16];
    let root_key = SymmetricKey::generate().unwrap();
    let vault_key = SymmetricKey::generate().unwrap();
    let alice_id = DeviceIdentity::generate().unwrap();
    let bob_id = DeviceIdentity::generate().unwrap();
    let mut nodes = linked_nodes(
        vault_id,
        root_key,
        vault_key,
        vec![(alice_id, "alice"), (bob_id, "bob")],
    )
    .into_iter();
    let mut alice_node = nodes.next().unwrap();
    let bob_node = nodes.next().unwrap();
    alice_node
        .create_item([3u8; 16], "title", Value::text("discovered"))
        .unwrap();

    let alice = IrohSyncNode::bind(alice_node, EndpointConfig::local_only()).await?;
    let bob = IrohSyncNode::bind(bob_node, EndpointConfig::local_only()).await?;

    // Give Bob a memory lookup that resolves Alice's endpoint id to Alice's
    // listening address; Bob then connects using only Alice's endpoint id.
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(alice.addr());
    bob.router.endpoint().address_lookup().anyerr()?.add(lookup);

    bob.sync_with_id(alice.endpoint_id()).await?;
    assert_eq!(bob.item_count().await, 1);
    alice.shutdown().await?;
    bob.shutdown().await?;
    Ok(())
}
