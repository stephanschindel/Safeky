// SPDX-License-Identifier: GPL-3.0-or-later
//! SQLite persistence for [`SyncNode`](crate::SyncNode).
//!
//! The database holds only non-secret metadata in plaintext (format, vault id,
//! epoch, the public signed device list), and AEAD-encrypted blobs:
//! - device identity: encrypted with a key derived from the VaultKey,
//! - item documents: each encrypted with a separate store key and AAD bound
//!   to vault id, epoch and item id,
//! - a root-key verifier bound to the RootKey.
//!
//! RootKey and VaultKey are never written to the database; callers unlock the
//! vault first and pass both keys to [`SyncNode::load_sqlite`].

use std::collections::BTreeMap;

use safeky_crypto::aead::{self, SealedBytes, SymmetricKey};
use safeky_crypto::kdf::derive_subkey;
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    DeviceIdentity, DeviceList, MAX_SYNC_ATTACHMENT_BYTES, P2pError, SyncNode, decode_item_doc,
    encode_item_doc,
};

const STORE_FORMAT: &[u8] = b"safeky-sync-store-v3";
const ROOT_CHECK_PLAINTEXT: &[u8] = b"safeky-sync-root-check-v1";

fn storage(err: impl std::fmt::Display) -> P2pError {
    P2pError::Storage(err.to_string())
}

fn ensure_schema(conn: &Connection) -> Result<(), P2pError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
             key TEXT PRIMARY KEY,
             value BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS items (
             item_id BLOB PRIMARY KEY,
             sealed BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS folders (
             folder_id BLOB PRIMARY KEY,
             sealed BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS attachments (
             attachment_id BLOB PRIMARY KEY,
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

fn root_check_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(28 + 16);
    aad.extend_from_slice(b"safeky-sync-store-root-check-v1");
    aad.extend_from_slice(vault_id);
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

fn folder_aad(vault_id: &[u8; 16], epoch: u64, folder_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + 16 + 8 + 16);
    aad.extend_from_slice(b"safeky-sync-store-folder-v1");
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(folder_id);
    aad
}

fn attachment_aad(vault_id: &[u8; 16], epoch: u64, attachment_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + 16 + 8 + 16);
    aad.extend_from_slice(b"safeky-sync-store-attachment-v1");
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(attachment_id);
    aad
}

fn device_list_aad(vault_id: &[u8; 16], epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(33 + 16 + 8);
    aad.extend_from_slice(b"safeky-sync-store-device-list-v1");
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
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

        let identity_key =
            derive_subkey(self.vault_key(), &self.vault_id(), "wrap-device-identity")?;
        let sealed_identity = aead::seal(
            &identity_key,
            &self.identity.to_bytes(),
            &identity_aad(&self.vault_id(), self.epoch()),
        )?;
        let root_check_key =
            derive_subkey(self.root_key(), &self.vault_id(), "sync-store-root-check")?;
        let root_check = aead::seal(
            &root_check_key,
            ROOT_CHECK_PLAINTEXT,
            &root_check_aad(&self.vault_id()),
        )?;
        let item_key = derive_subkey(self.vault_key(), &self.vault_id(), "sync-store-item")?;
        let device_list_key =
            derive_subkey(self.root_key(), &self.vault_id(), "sync-store-device-list")?;
        let sealed_device_list = aead::seal(
            &device_list_key,
            &self.device_list().to_bytes()?,
            &device_list_aad(&self.vault_id(), self.epoch()),
        )?;

        tx.execute("DELETE FROM meta", []).map_err(storage)?;
        for (key, value) in [
            ("format", STORE_FORMAT.to_vec()),
            ("vault_id", self.vault_id().to_vec()),
            ("epoch", self.epoch().to_be_bytes().to_vec()),
            ("wrapped_identity", sealed_identity.to_bytes()),
            ("root_key_check", root_check.to_bytes()),
            ("device_list", sealed_device_list.to_bytes()),
        ] {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                params![key, value],
            )
            .map_err(storage)?;
        }

        tx.execute("DELETE FROM items", []).map_err(storage)?;
        for item_id in self.item_ids() {
            let doc = self
                .item(item_id)
                .ok_or_else(|| P2pError::Format("item disappeared during save".into()))?;
            let plaintext = encode_item_doc(doc)?;
            let sealed = aead::seal(
                &item_key,
                &plaintext,
                &item_aad(&self.vault_id(), self.epoch(), item_id),
            )?;
            tx.execute(
                "INSERT INTO items (item_id, sealed) VALUES (?1, ?2)",
                params![item_id.to_vec(), sealed.to_bytes()],
            )
            .map_err(storage)?;
        }

        let folder_key = derive_subkey(self.vault_key(), &self.vault_id(), "sync-store-folder")?;
        tx.execute("DELETE FROM folders", []).map_err(storage)?;
        for folder_id in self.folder_ids() {
            let doc = self
                .folder(folder_id)
                .ok_or_else(|| P2pError::Format("folder disappeared during save".into()))?;
            let plaintext = encode_item_doc(doc)?;
            let sealed = aead::seal(
                &folder_key,
                &plaintext,
                &folder_aad(&self.vault_id(), self.epoch(), folder_id),
            )?;
            tx.execute(
                "INSERT INTO folders (folder_id, sealed) VALUES (?1, ?2)",
                params![folder_id.to_vec(), sealed.to_bytes()],
            )
            .map_err(storage)?;
        }

        let attachment_key =
            derive_subkey(self.vault_key(), &self.vault_id(), "sync-store-attachment")?;
        tx.execute("DELETE FROM attachments", []).map_err(storage)?;
        for attachment_id in self.attachment_ids() {
            let bytes = self
                .attachment(attachment_id)
                .ok_or_else(|| P2pError::Format("attachment disappeared during save".into()))?;
            let sealed = aead::seal(
                &attachment_key,
                bytes,
                &attachment_aad(&self.vault_id(), self.epoch(), attachment_id),
            )?;
            tx.execute(
                "INSERT INTO attachments (attachment_id, sealed) VALUES (?1, ?2)",
                params![attachment_id.to_vec(), sealed.to_bytes()],
            )
            .map_err(storage)?;
        }

        tx.commit().map_err(storage)?;
        Ok(())
    }

    /// Load a node from SQLite using the unlocked RootKey and VaultKey. Fails
    /// if the store is uninitialised, either key is wrong, or any encrypted
    /// blob or the device list was tampered with.
    pub fn load_sqlite(
        conn: &mut Connection,
        root_key: &SymmetricKey,
        vault_key: &SymmetricKey,
    ) -> Result<Self, P2pError> {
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

        // Verify the RootKey against the stored root-key check.
        let root_check = get_meta(conn, "root_key_check")?
            .ok_or_else(|| P2pError::Format("sync store has no root key check".into()))?;
        let root_check_key = derive_subkey(root_key, &vault_id, "sync-store-root-check")?;
        let sealed_check = SealedBytes::from_bytes(&root_check)?;
        let plain = aead::open(&root_check_key, &sealed_check, &root_check_aad(&vault_id))?;
        if plain.as_slice() != ROOT_CHECK_PLAINTEXT {
            return Err(P2pError::Format("sync store root key mismatch".into()));
        }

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

        let sealed_device_list = get_meta(conn, "device_list")?
            .ok_or_else(|| P2pError::Format("sync store has no device list".into()))?;
        let device_list_key = derive_subkey(root_key, &vault_id, "sync-store-device-list")?;
        let sealed_device_list = SealedBytes::from_bytes(&sealed_device_list)?;
        let device_list_bytes = aead::open(
            &device_list_key,
            &sealed_device_list,
            &device_list_aad(&vault_id, epoch),
        )?;
        let device_list = DeviceList::from_bytes(&device_list_bytes)?;
        if device_list.vault_id() != vault_id {
            return Err(P2pError::Format(
                "stored device list vault id mismatch".into(),
            ));
        }
        let local_entry = device_list
            .get(&identity.device_id())
            .filter(|entry| entry.status == crate::DeviceStatus::Active)
            .ok_or_else(|| P2pError::Format("local device is not active in sync store".into()))?;
        if local_entry.identity != identity.public_identity() {
            return Err(P2pError::Format(
                "local device identity does not match sync store device list".into(),
            ));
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

        let folder_key = derive_subkey(vault_key, &vault_id, "sync-store-folder")?;
        let mut folders = BTreeMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT folder_id, sealed FROM folders")
                .map_err(storage)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(storage)?;
            for row in rows {
                let (id_bytes, sealed_bytes) = row.map_err(storage)?;
                let folder_id = parse_vault_id(&id_bytes)
                    .map_err(|_| P2pError::Format("stored folder id must be 16 bytes".into()))?;
                let sealed = SealedBytes::from_bytes(&sealed_bytes)?;
                let plaintext = aead::open(
                    &folder_key,
                    &sealed,
                    &folder_aad(&vault_id, epoch, &folder_id),
                )?;
                let doc = decode_item_doc(&plaintext)?;
                if folders.insert(folder_id, doc).is_some() {
                    return Err(P2pError::Format("duplicate folder id in sync store".into()));
                }
            }
        }

        let attachment_key = derive_subkey(vault_key, &vault_id, "sync-store-attachment")?;
        let mut attachments = BTreeMap::new();
        {
            let mut stmt = conn
                .prepare("SELECT attachment_id, sealed FROM attachments")
                .map_err(storage)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(storage)?;
            for row in rows {
                let (id_bytes, sealed_bytes) = row.map_err(storage)?;
                let attachment_id = parse_vault_id(&id_bytes).map_err(|_| {
                    P2pError::Format("stored attachment id must be 16 bytes".into())
                })?;
                let sealed = SealedBytes::from_bytes(&sealed_bytes)?;
                let plaintext = aead::open(
                    &attachment_key,
                    &sealed,
                    &attachment_aad(&vault_id, epoch, &attachment_id),
                )?;
                if plaintext.len() > MAX_SYNC_ATTACHMENT_BYTES {
                    return Err(P2pError::Format(
                        "stored attachment exceeds size limit".into(),
                    ));
                }
                if attachments
                    .insert(attachment_id, plaintext.to_vec())
                    .is_some()
                {
                    return Err(P2pError::Format(
                        "duplicate attachment id in sync store".into(),
                    ));
                }
            }
        }

        Ok(Self {
            identity,
            root_key: root_key.clone(),
            vault_key: vault_key.clone(),
            vault_id,
            epoch,
            items,
            folders,
            attachments,
            device_list,
            peer_contexts: BTreeMap::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyncNode;
    use safeky_crypto::aead::SymmetricKey;
    use safeky_model::cbor::Value;

    fn pair_identities(
        alice: &DeviceIdentity,
        bob: &DeviceIdentity,
        vault_id: [u8; 16],
    ) -> DeviceList {
        let list = DeviceList::bootstrap(alice, "alice", vault_id).unwrap();
        list.add_device(alice, bob.public_identity(), "bob")
            .unwrap()
    }

    #[test]
    fn sqlite_roundtrip_encrypts_and_persists_two_nodes() {
        let root_key = SymmetricKey::generate().unwrap();
        let vault_key = SymmetricKey::generate().unwrap();
        let vault_id = [7u8; 16];
        let alice_id = DeviceIdentity::generate().unwrap();
        let bob_id = DeviceIdentity::generate().unwrap();
        let list = pair_identities(&alice_id, &bob_id, vault_id);
        let mut alice = SyncNode::from_device_list(
            alice_id,
            root_key.clone(),
            vault_key.clone(),
            0,
            list.clone(),
        )
        .unwrap();
        let bob = SyncNode::from_device_list(bob_id, root_key.clone(), vault_key.clone(), 0, list)
            .unwrap();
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

        let mut alice_loaded =
            SyncNode::load_sqlite(&mut conn_alice, &root_key, &vault_key).unwrap();
        assert_eq!(alice_loaded.device_id(), alice.device_id());
        assert_eq!(alice_loaded.vault_id(), alice.vault_id());
        assert_eq!(alice_loaded.epoch(), 0);
        assert_eq!(alice_loaded.device_list().revision(), 2);
        assert_eq!(alice_loaded.device_list().active_entries().count(), 2);
        assert_eq!(alice_loaded.item_count(), 1);
        assert_eq!(
            alice_loaded.item(&[1u8; 16]).unwrap().field_values("title"),
            vec![&Value::text("SQLite secret")]
        );

        // Wrong keys fail closed.
        let wrong_root = SymmetricKey::generate().unwrap();
        let wrong_vault = SymmetricKey::generate().unwrap();
        assert!(SyncNode::load_sqlite(&mut conn_alice, &wrong_root, &vault_key).is_err());
        assert!(SyncNode::load_sqlite(&mut conn_alice, &root_key, &wrong_vault).is_err());

        // Bob is persisted separately, loaded, synced, and both are persisted again.
        let mut conn_bob = Connection::open_in_memory().unwrap();
        bob.save_sqlite(&mut conn_bob).unwrap();
        let mut bob_loaded = SyncNode::load_sqlite(&mut conn_bob, &root_key, &vault_key).unwrap();
        alice_loaded.sync_with(&mut bob_loaded).unwrap();
        alice_loaded.save_sqlite(&mut conn_alice).unwrap();
        bob_loaded.save_sqlite(&mut conn_bob).unwrap();

        let alice_reloaded = SyncNode::load_sqlite(&mut conn_alice, &root_key, &vault_key).unwrap();
        let bob_reloaded = SyncNode::load_sqlite(&mut conn_bob, &root_key, &vault_key).unwrap();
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
        assert!(SyncNode::load_sqlite(&mut conn_alice, &root_key, &vault_key).is_err());
    }

    #[test]
    fn sqlite_persists_epoch_rotation_and_device_list() {
        let root_key = SymmetricKey::generate().unwrap();
        let vault_key = SymmetricKey::generate().unwrap();
        let vault_id = [9u8; 16];
        let alice_id = DeviceIdentity::generate().unwrap();
        let bob_id = DeviceIdentity::generate().unwrap();
        let carol_id = DeviceIdentity::generate().unwrap();
        let mut list = DeviceList::bootstrap(&alice_id, "alice", vault_id).unwrap();
        list = list
            .add_device(&alice_id, bob_id.public_identity(), "bob")
            .unwrap();
        list = list
            .add_device(&alice_id, carol_id.public_identity(), "carol")
            .unwrap();
        let mut alice =
            SyncNode::from_device_list(alice_id, root_key.clone(), vault_key.clone(), 0, list)
                .unwrap();
        let new_root = SymmetricKey::generate().unwrap();
        let new_vault = SymmetricKey::generate().unwrap();
        let next_list = alice
            .revoke_device(carol_id.device_id(), new_root.clone(), new_vault.clone())
            .unwrap();
        assert_eq!(alice.epoch(), 1);
        assert_eq!(next_list.revision(), 4);

        let mut conn = Connection::open_in_memory().unwrap();
        alice.save_sqlite(&mut conn).unwrap();
        // Old keys no longer open the store; new keys do and keep the epoch/list.
        assert!(SyncNode::load_sqlite(&mut conn, &root_key, &vault_key).is_err());
        let loaded = SyncNode::load_sqlite(&mut conn, &new_root, &new_vault).unwrap();
        assert_eq!(loaded.epoch(), 1);
        assert_eq!(loaded.device_list().revision(), 4);
        assert!(!loaded.device_list().is_active(&carol_id.device_id()));
    }
}
