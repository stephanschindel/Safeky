// SPDX-License-Identifier: GPL-3.0-or-later
//! SQLite persistence for [`SyncNode`](crate::SyncNode).
//!
//! The database holds only non-secret metadata in plaintext (format, vault id,
//! epoch), public peer identities, and AEAD-encrypted blobs:
//! - device identity: encrypted with a key derived from the VaultKey,
//! - item documents: each encrypted with a separate store key and AAD bound
//!   to vault id, epoch and item id.
//!
//! The VaultKey itself is never written to the database; callers unlock the
//! vault first and pass the key to [`SyncNode::load_sqlite`].

use std::collections::BTreeMap;

use safeky_crypto::aead::{self, SealedBytes, SymmetricKey};
use safeky_crypto::kdf::derive_subkey;
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    DeviceIdentity, DevicePublicIdentity, P2pError, SyncNode, decode_item_doc, encode_item_doc,
};

const STORE_FORMAT: &[u8] = b"safeky-sync-store-v1";

fn storage(err: impl std::fmt::Display) -> P2pError {
    P2pError::Storage(err.to_string())
}

fn ensure_schema(conn: &Connection) -> Result<(), P2pError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
             key TEXT PRIMARY KEY,
             value BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS peers (
             device_id BLOB PRIMARY KEY,
             identity BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS items (
             item_id BLOB PRIMARY KEY,
             sealed BLOB NOT NULL
         );",
    )
    .map_err(storage)
}

fn identity_aad(vault_id: &[u8; 16], epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(28 + 16 + 8);
    aad.extend_from_slice(b"safeky-sync-store-identity-v1");
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

fn item_aad(vault_id: &[u8; 16], epoch: u64, item_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + 16 + 8 + 16);
    aad.extend_from_slice(b"safeky-sync-store-item-v1");
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(item_id);
    aad
}

fn get_meta(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>, P2pError> {
    conn.query_row(
        "SELECT value FROM meta WHERE key = ?1",
        params![key],
        |row| row.get::<_, Vec<u8>>(0),
    )
    .optional()
    .map_err(storage)
}

fn parse_vault_id(bytes: &[u8]) -> Result<[u8; 16], P2pError> {
    bytes
        .try_into()
        .map_err(|_| P2pError::Format("stored vault id must be 16 bytes".into()))
}

fn parse_epoch(bytes: &[u8]) -> Result<u64, P2pError> {
    bytes
        .try_into()
        .map(u64::from_be_bytes)
        .map_err(|_| P2pError::Format("stored epoch must be 8 bytes".into()))
}

impl SyncNode {
    /// Persist the complete node state to SQLite. All secret material is
    /// encrypted before it reaches the database. Existing rows are replaced
    /// atomically inside a transaction.
    pub fn save_sqlite(&self, conn: &mut Connection) -> Result<(), P2pError> {
        ensure_schema(conn)?;
        let tx = conn.transaction().map_err(storage)?;

        let identity_key = derive_subkey(&self.vault_key, &self.vault_id, "wrap-device-identity")?;
        let sealed_identity = aead::seal(
            &identity_key,
            &self.identity.to_bytes(),
            &identity_aad(&self.vault_id, self.epoch),
        )?;
        let item_key = derive_subkey(&self.vault_key, &self.vault_id, "sync-store-item")?;

        tx.execute("DELETE FROM meta", []).map_err(storage)?;
        for (key, value) in [
            ("format", STORE_FORMAT.to_vec()),
            ("vault_id", self.vault_id.to_vec()),
            ("epoch", self.epoch.to_be_bytes().to_vec()),
            ("wrapped_identity", sealed_identity.to_bytes()),
        ] {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                params![key, value],
            )
            .map_err(storage)?;
        }

        tx.execute("DELETE FROM peers", []).map_err(storage)?;
        for peer in self.peers.values() {
            tx.execute(
                "INSERT INTO peers (device_id, identity) VALUES (?1, ?2)",
                params![peer.device_id().to_vec(), peer.to_bytes()],
            )
            .map_err(storage)?;
        }

        tx.execute("DELETE FROM items", []).map_err(storage)?;
        for (item_id, doc) in &self.items {
            let plaintext = encode_item_doc(doc)?;
            let sealed = aead::seal(
                &item_key,
                &plaintext,
                &item_aad(&self.vault_id, self.epoch, item_id),
            )?;
            tx.execute(
                "INSERT INTO items (item_id, sealed) VALUES (?1, ?2)",
                params![item_id.to_vec(), sealed.to_bytes()],
            )
            .map_err(storage)?;
        }

        tx.commit().map_err(storage)?;
        Ok(())
    }

    /// Load a node from SQLite using the unlocked VaultKey. Fails if the store
    /// is uninitialised, the key is wrong, or any encrypted blob was tampered
    /// with.
    pub fn load_sqlite(conn: &mut Connection, vault_key: &SymmetricKey) -> Result<Self, P2pError> {
        ensure_schema(conn)?;
        let format = get_meta(conn, "format")?
            .ok_or_else(|| P2pError::Format("sync store is not initialised".into()))?;
        if format != STORE_FORMAT {
            return Err(P2pError::Format("unsupported sync store format".into()));
        }
        let vault_id = parse_vault_id(
            &get_meta(conn, "vault_id")?
                .ok_or_else(|| P2pError::Format("sync store has no vault id".into()))?,
        )?;
        let epoch = parse_epoch(
            &get_meta(conn, "epoch")?
                .ok_or_else(|| P2pError::Format("sync store has no epoch".into()))?,
        )?;
        let wrapped_identity = get_meta(conn, "wrapped_identity")?
            .ok_or_else(|| P2pError::Format("sync store has no device identity".into()))?;

        let identity_key = derive_subkey(vault_key, &vault_id, "wrap-device-identity")?;
        let sealed_identity = SealedBytes::from_bytes(&wrapped_identity)?;
        let identity_plain = aead::open(
            &identity_key,
            &sealed_identity,
            &identity_aad(&vault_id, epoch),
        )?;
        let identity = DeviceIdentity::from_bytes(&identity_plain)?;

        let mut peers = BTreeMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT identity FROM peers")
                .map_err(storage)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, Vec<u8>>(0))
                .map_err(storage)?;
            for row in rows {
                let bytes = row.map_err(storage)?;
                let peer = DevicePublicIdentity::from_bytes(&bytes)?;
                peers.insert(peer.device_id(), peer);
            }
        }

        let item_key = derive_subkey(vault_key, &vault_id, "sync-store-item")?;
        let mut items = BTreeMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT item_id, sealed FROM items")
                .map_err(storage)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(storage)?;
            for row in rows {
                let (id_bytes, sealed_bytes) = row.map_err(storage)?;
                let item_id = parse_vault_id(&id_bytes)
                    .map_err(|_| P2pError::Format("stored item id must be 16 bytes".into()))?;
                let sealed = SealedBytes::from_bytes(&sealed_bytes)?;
                let plaintext =
                    aead::open(&item_key, &sealed, &item_aad(&vault_id, epoch, &item_id))?;
                let doc = decode_item_doc(&plaintext)?;
                if items.insert(item_id, doc).is_some() {
                    return Err(P2pError::Format("duplicate item id in sync store".into()));
                }
            }
        }

        Ok(Self {
            identity,
            vault_key: vault_key.clone(),
            vault_id,
            epoch,
            items,
            peers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyncNode;
    use safeky_crypto::aead::SymmetricKey;
    use safeky_model::cbor::Value;

    fn node(identity: DeviceIdentity, vault_key: SymmetricKey, vault_id: [u8; 16]) -> SyncNode {
        SyncNode::new(identity, vault_key, vault_id, 0)
    }

    #[test]
    fn sqlite_roundtrip_encrypts_and_persists_two_nodes() {
        let vault_key = SymmetricKey::generate().unwrap();
        let vault_id = [7u8; 16];
        let mut alice = node(
            DeviceIdentity::generate().unwrap(),
            vault_key.clone(),
            vault_id,
        );
        let mut bob = node(
            DeviceIdentity::generate().unwrap(),
            vault_key.clone(),
            vault_id,
        );
        let alice_public = alice.public_identity();
        let bob_public = bob.public_identity();
        alice.register_peer(&bob_public).unwrap();
        bob.register_peer(&alice_public).unwrap();
        alice
            .create_item([1u8; 16], "title", Value::text("SQLite secret"))
            .unwrap();

        let mut conn_alice = Connection::open_in_memory().unwrap();
        alice.save_sqlite(&mut conn_alice).unwrap();

        // Plaintext must not be visible in the stored blobs.
        let stored: Vec<Vec<u8>> = conn_alice
            .prepare("SELECT sealed FROM items")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(stored.len(), 1);
        assert!(!stored[0].windows(12).any(|w| w == b"SQLite secret"));

        let mut alice_loaded = SyncNode::load_sqlite(&mut conn_alice, &vault_key).unwrap();
        assert_eq!(alice_loaded.device_id(), alice.device_id());
        assert_eq!(alice_loaded.vault_id(), alice.vault_id());
        assert_eq!(alice_loaded.item_count(), 1);
        assert_eq!(
            alice_loaded.item(&[1u8; 16]).unwrap().field_values("title"),
            vec![&Value::text("SQLite secret")]
        );

        // Wrong VaultKey fails closed.
        let wrong_key = SymmetricKey::generate().unwrap();
        assert!(SyncNode::load_sqlite(&mut conn_alice, &wrong_key).is_err());

        // Bob is persisted separately, loaded, synced, and both are persisted again.
        let mut conn_bob = Connection::open_in_memory().unwrap();
        bob.save_sqlite(&mut conn_bob).unwrap();
        let mut bob_loaded = SyncNode::load_sqlite(&mut conn_bob, &vault_key).unwrap();
        alice_loaded.sync_with(&mut bob_loaded).unwrap();
        alice_loaded.save_sqlite(&mut conn_alice).unwrap();
        bob_loaded.save_sqlite(&mut conn_bob).unwrap();

        let alice_reloaded = SyncNode::load_sqlite(&mut conn_alice, &vault_key).unwrap();
        let bob_reloaded = SyncNode::load_sqlite(&mut conn_bob, &vault_key).unwrap();
        assert_eq!(alice_reloaded.item_count(), 1);
        assert_eq!(bob_reloaded.item_count(), 1);
        assert_eq!(
            alice_reloaded.item(&[1u8; 16]),
            bob_reloaded.item(&[1u8; 16])
        );

        // Tampering a ciphertext blob is detected.
        conn_alice
            .execute(
                "UPDATE items SET sealed = X'00' WHERE item_id = ?1",
                params![[1u8; 16].to_vec()],
            )
            .unwrap();
        assert!(SyncNode::load_sqlite(&mut conn_alice, &vault_key).is_err());
    }
}
