// SPDX-License-Identifier: GPL-3.0-or-later
//! Signed device list for a personal vault.
//!
//! The device list is the authoritative trust set of a [`SyncNode`](crate::SyncNode).
//! Every mutation increments the revision, is signed by an active device and
//! can only be applied on top of a previously accepted list. Revoked devices
//! cannot become active again through a newer list.

use std::collections::BTreeMap;

use safeky_crypto::hybrid_sig::HybridSignature;
use safeky_model::cbor::{self, Value};
use sha2::{Digest, Sha512};

use crate::{
    DeviceId, DeviceIdentity, DevicePublicIdentity, Fields, P2pError, expect_array, expect_bytes,
    expect_text, expect_u64, kv, parse_bytes16, text, v_uint,
};

const FORMAT_DEVICE_LIST: &str = "safeky-device-list-v1";
const CTX_DEVICE_LIST: &str = "device-list";
const MAX_DEVICE_NAME_LEN: usize = 128;

pub(crate) fn validate_device_name(name: &str) -> Result<(), P2pError> {
    if name.is_empty() {
        return Err(P2pError::Format("device name must not be empty".into()));
    }
    if name.len() > MAX_DEVICE_NAME_LEN {
        return Err(P2pError::Format(format!(
            "device name exceeds {MAX_DEVICE_NAME_LEN} bytes"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(P2pError::Format(
            "device name must not contain control characters".into(),
        ));
    }
    Ok(())
}

/// Active or revoked status of a device entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceStatus {
    Active,
    Revoked,
}

impl DeviceStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    fn from_str(value: &str) -> Result<Self, P2pError> {
        match value {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            other => Err(P2pError::Format(format!("unknown device status {other:?}"))),
        }
    }
}

/// One device in the signed device list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub identity: DevicePublicIdentity,
    pub name: String,
    pub status: DeviceStatus,
    pub added_revision: u64,
    pub revoked_revision: Option<u64>,
}

impl DeviceEntry {
    fn to_value(&self) -> Value {
        let mut entries = vec![
            kv(
                "device_id",
                Value::Bytes(self.identity.device_id().to_vec()),
            ),
            kv("identity", Value::Bytes(self.identity.to_bytes())),
            kv("name", text(&self.name)),
            kv("status", text(self.status.as_str())),
            kv("added_revision", Value::Int(self.added_revision as i64)),
        ];
        if let Some(revision) = self.revoked_revision {
            entries.push(kv("revoked_revision", Value::Int(revision as i64)));
        }
        Value::Map(entries)
    }

    fn from_value(value: Value) -> Result<Self, P2pError> {
        let mut fields = Fields::new(value, "device entry")?;
        let device_id = parse_bytes16(fields.required("device_id")?, "entry.device_id")?;
        let identity_bytes = expect_bytes(fields.required("identity")?, "entry.identity")?;
        let identity = DevicePublicIdentity::from_bytes(&identity_bytes)?;
        if identity.device_id() != device_id {
            return Err(P2pError::Format(
                "device entry id does not match identity".into(),
            ));
        }
        let name = expect_text(fields.required("name")?, "entry.name")?;
        validate_device_name(&name)?;
        let status =
            DeviceStatus::from_str(&expect_text(fields.required("status")?, "entry.status")?)?;
        let added_revision =
            expect_u64(fields.required("added_revision")?, "entry.added_revision")?;
        let revoked_revision = match fields.take("revoked_revision") {
            Some(value) => Some(expect_u64(value, "entry.revoked_revision")?),
            None => None,
        };
        fields.finish()?;
        Ok(Self {
            identity,
            name,
            status,
            added_revision,
            revoked_revision,
        })
    }
}

/// Signed device list of a vault. The issuer signature covers the canonical
/// CBOR body (without the signature).
#[derive(Clone, Debug)]
pub struct DeviceList {
    vault_id: [u8; 16],
    revision: u64,
    issuer: DeviceId,
    entries: BTreeMap<DeviceId, DeviceEntry>,
    signature: HybridSignature,
}

impl DeviceList {
    fn body_value(&self) -> Value {
        let entries = self
            .entries
            .values()
            .map(DeviceEntry::to_value)
            .collect::<Vec<_>>();
        Value::Map(vec![
            kv("format", text(FORMAT_DEVICE_LIST)),
            kv("vault_id", Value::Bytes(self.vault_id.to_vec())),
            kv(
                "revision",
                v_uint(self.revision, "device_list.revision").expect("revision fits i64"),
            ),
            kv("issuer", Value::Bytes(self.issuer.to_vec())),
            kv("entries", Value::Array(entries)),
        ])
    }

    fn body_bytes(&self) -> Result<Vec<u8>, P2pError> {
        Ok(cbor::encode(&self.body_value())?)
    }

    fn sign(mut self, issuer: &DeviceIdentity) -> Result<Self, P2pError> {
        let body = self.body_bytes()?;
        self.signature = issuer.sign(CTX_DEVICE_LIST, &body);
        Ok(self)
    }

    /// Create the initial device list for a brand-new vault (revision 1),
    /// containing only the owner device.
    pub fn bootstrap(
        owner: &DeviceIdentity,
        owner_name: &str,
        vault_id: [u8; 16],
    ) -> Result<Self, P2pError> {
        validate_device_name(owner_name)?;
        let public = owner.public_identity();
        let mut entries = BTreeMap::new();
        entries.insert(
            public.device_id(),
            DeviceEntry {
                identity: public,
                name: owner_name.to_owned(),
                status: DeviceStatus::Active,
                added_revision: 1,
                revoked_revision: None,
            },
        );
        let list = Self {
            vault_id,
            revision: 1,
            issuer: owner.device_id(),
            entries,
            signature: owner.sign(CTX_DEVICE_LIST, b""),
        };
        list.sign(owner)
    }

    fn signer_entry<'a>(&'a self, issuer: &DeviceIdentity) -> Result<&'a DeviceEntry, P2pError> {
        let public = issuer.public_identity();
        let entry = self
            .entries
            .get(&public.device_id())
            .ok_or_else(|| P2pError::Format("issuer is not in the device list".into()))?;
        if entry.identity != public || entry.status != DeviceStatus::Active {
            return Err(P2pError::Format(
                "issuer is not an active device in the list".into(),
            ));
        }
        Ok(entry)
    }

    /// Return a new list revision that adds an active device.
    pub fn add_device(
        &self,
        issuer: &DeviceIdentity,
        identity: DevicePublicIdentity,
        name: &str,
    ) -> Result<Self, P2pError> {
        self.verify_standalone()?;
        validate_device_name(name)?;
        if self.signer_entry(issuer)?.identity != issuer.public_identity() {
            return Err(P2pError::Signature);
        }
        if self.entries.contains_key(&identity.device_id()) {
            return Err(P2pError::Format(
                "device is already present in the device list".into(),
            ));
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| P2pError::Format("device list revision overflow".into()))?;
        let mut next = self.clone();
        next.revision = revision;
        next.issuer = issuer.device_id();
        next.entries.insert(
            identity.device_id(),
            DeviceEntry {
                identity,
                name: name.to_owned(),
                status: DeviceStatus::Active,
                added_revision: revision,
                revoked_revision: None,
            },
        );
        next.sign(issuer)
    }

    /// Return a new list revision that marks `target` as revoked.
    pub fn revoke_device(
        &self,
        issuer: &DeviceIdentity,
        target: DeviceId,
    ) -> Result<Self, P2pError> {
        self.verify_standalone()?;
        let _ = self.signer_entry(issuer)?;
        if target == issuer.device_id() {
            return Err(P2pError::Format(
                "a device cannot revoke itself; revoke it from another device".into(),
            ));
        }
        let Some(entry) = self.entries.get(&target) else {
            return Err(P2pError::Format(
                "device to revoke is not in the list".into(),
            ));
        };
        if entry.status == DeviceStatus::Revoked {
            return Err(P2pError::Format("device is already revoked".into()));
        }
        let active_count = self
            .entries
            .values()
            .filter(|e| e.status == DeviceStatus::Active)
            .count();
        if active_count <= 1 {
            return Err(P2pError::Format(
                "cannot revoke the last active device".into(),
            ));
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| P2pError::Format("device list revision overflow".into()))?;
        let mut next = self.clone();
        next.revision = revision;
        next.issuer = issuer.device_id();
        let entry = next.entries.get_mut(&target).expect("checked present");
        entry.status = DeviceStatus::Revoked;
        entry.revoked_revision = Some(revision);
        next.sign(issuer)
    }

    /// Verify the issuer signature and structural invariants.
    pub fn verify_standalone(&self) -> Result<(), P2pError> {
        if self.revision == 0 {
            return Err(P2pError::Format("device list revision must be > 0".into()));
        }
        if self.entries.is_empty() {
            return Err(P2pError::Format("device list is empty".into()));
        }
        let Some(issuer_entry) = self.entries.get(&self.issuer) else {
            return Err(P2pError::Format("device list issuer is missing".into()));
        };
        if issuer_entry.status != DeviceStatus::Active {
            return Err(P2pError::Format("device list issuer must be active".into()));
        }
        let mut active = 0usize;
        for (device_id, entry) in &self.entries {
            if &entry.identity.device_id() != device_id {
                return Err(P2pError::Format("device entry id mismatch".into()));
            }
            validate_device_name(&entry.name)?;
            if entry.added_revision == 0 || entry.added_revision > self.revision {
                return Err(P2pError::Format(
                    "device entry has invalid added_revision".into(),
                ));
            }
            match entry.status {
                DeviceStatus::Active => {
                    active += 1;
                    if entry.revoked_revision.is_some() {
                        return Err(P2pError::Format(
                            "active device has a revoked_revision".into(),
                        ));
                    }
                }
                DeviceStatus::Revoked => {
                    let Some(revoked) = entry.revoked_revision else {
                        return Err(P2pError::Format(
                            "revoked device has no revoked_revision".into(),
                        ));
                    };
                    if revoked < entry.added_revision || revoked > self.revision {
                        return Err(P2pError::Format(
                            "revoked device has invalid revoked_revision".into(),
                        ));
                    }
                }
            }
        }
        if active == 0 {
            return Err(P2pError::Format("device list has no active device".into()));
        }
        let body = self.body_bytes()?;
        issuer_entry
            .identity
            .verify(CTX_DEVICE_LIST, &body, &self.signature)
    }

    /// Verify that `self` is a valid successor of the already accepted list
    /// `current`. Revocations are monotonic and existing entries are immutable
    /// except for an active-to-revoked transition in this revision.
    pub fn verify_update(&self, current: &Self) -> Result<(), P2pError> {
        self.verify_standalone()?;
        current.verify_standalone()?;
        if self.vault_id != current.vault_id {
            return Err(P2pError::Format(
                "device list belongs to a different vault".into(),
            ));
        }
        if self.revision <= current.revision {
            return Err(P2pError::Format(
                "device list update must have a higher revision".into(),
            ));
        }
        let Some(current_issuer) = current.entries.get(&self.issuer) else {
            return Err(P2pError::Format(
                "device list issuer is not known to the previous list".into(),
            ));
        };
        if current_issuer.status != DeviceStatus::Active {
            return Err(P2pError::Format(
                "revoked device cannot issue device list updates".into(),
            ));
        }
        if current_issuer.identity.device_id() != self.issuer {
            return Err(P2pError::Signature);
        }

        for (device_id, old) in &current.entries {
            let Some(new) = self.entries.get(device_id) else {
                return Err(P2pError::Format(
                    "device list update may not remove devices".into(),
                ));
            };
            if new.identity != old.identity
                || new.name != old.name
                || new.added_revision != old.added_revision
            {
                return Err(P2pError::Format(
                    "device list update changed immutable device fields".into(),
                ));
            }
            match (old.status, new.status) {
                (DeviceStatus::Active, DeviceStatus::Active) => {}
                (DeviceStatus::Active, DeviceStatus::Revoked) => {
                    let Some(revoked) = new.revoked_revision else {
                        return Err(P2pError::Format(
                            "revocation must reference a revision".into(),
                        ));
                    };
                    if revoked <= current.revision || revoked > self.revision {
                        return Err(P2pError::Format(
                            "revocation revision is out of range".into(),
                        ));
                    }
                }
                (DeviceStatus::Revoked, DeviceStatus::Revoked) => {
                    if old.revoked_revision != new.revoked_revision {
                        return Err(P2pError::Format(
                            "device revocation may not be changed".into(),
                        ));
                    }
                }
                (DeviceStatus::Revoked, DeviceStatus::Active) => {
                    return Err(P2pError::Format(
                        "a revoked device cannot be reactivated".into(),
                    ));
                }
            }
        }

        for (device_id, new) in &self.entries {
            if !current.entries.contains_key(device_id) {
                if new.added_revision <= current.revision || new.added_revision > self.revision {
                    return Err(P2pError::Format(
                        "new device entry has an invalid added_revision".into(),
                    ));
                }
                if let Some(revoked) = new.revoked_revision
                    && (revoked < new.added_revision || revoked > self.revision)
                {
                    return Err(P2pError::Format(
                        "new revoked device entry has an invalid revoked_revision".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.vault_id
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn issuer(&self) -> DeviceId {
        self.issuer
    }

    pub fn entries(&self) -> impl Iterator<Item = &DeviceEntry> {
        self.entries.values()
    }

    pub fn get(&self, device_id: &DeviceId) -> Option<&DeviceEntry> {
        self.entries.get(device_id)
    }

    pub fn is_active(&self, device_id: &DeviceId) -> bool {
        self.entries
            .get(device_id)
            .is_some_and(|entry| entry.status == DeviceStatus::Active)
    }

    pub fn active_entries(&self) -> impl Iterator<Item = &DeviceEntry> {
        self.entries
            .values()
            .filter(|entry| entry.status == DeviceStatus::Active)
    }

    pub fn active_identities(&self) -> impl Iterator<Item = &DevicePublicIdentity> {
        self.active_entries().map(|entry| &entry.identity)
    }

    /// Keyed-independent digest of the canonical body. Used to bind key grants
    /// and to detect same-revision forks.
    pub fn digest(&self) -> Result<[u8; 64], P2pError> {
        let body = self.body_bytes()?;
        let mut hasher = Sha512::new();
        hasher.update(b"safeky/v1/device-list-digest");
        hasher.update(body);
        let digest = hasher.finalize();
        let mut out = [0u8; 64];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, P2pError> {
        let body = self.body_bytes()?;
        let value = Value::Map(vec![
            kv("body", Value::Bytes(body)),
            kv("signature", Value::Bytes(self.signature.to_bytes())),
        ]);
        Ok(cbor::encode(&value)?)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, P2pError> {
        let value = cbor::decode(bytes)?;
        let mut outer = Fields::new(value, "device list envelope")?;
        let body_bytes = expect_bytes(outer.required("body")?, "device_list.body")?;
        let signature_bytes = expect_bytes(outer.required("signature")?, "device_list.signature")?;
        outer.finish()?;
        let signature = HybridSignature::from_bytes(&signature_bytes)?;
        let body_value = cbor::decode(&body_bytes)?;
        let mut fields = Fields::new(body_value, "device list")?;
        let format = expect_text(fields.required("format")?, "device_list.format")?;
        if format != FORMAT_DEVICE_LIST {
            return Err(P2pError::Format(format!(
                "unsupported device list format {format:?}"
            )));
        }
        let vault_id = parse_bytes16(fields.required("vault_id")?, "device_list.vault_id")?;
        let revision = expect_u64(fields.required("revision")?, "device_list.revision")?;
        let issuer = parse_bytes16(fields.required("issuer")?, "device_list.issuer")?;
        let entry_values = expect_array(fields.required("entries")?, "device_list.entries")?;
        fields.finish()?;
        let mut entries = BTreeMap::new();
        for value in entry_values {
            let entry = DeviceEntry::from_value(value)?;
            if entries.insert(entry.identity.device_id(), entry).is_some() {
                return Err(P2pError::Format("duplicate device in device list".into()));
            }
        }
        let list = Self {
            vault_id,
            revision,
            issuer,
            entries,
            signature,
        };
        list.verify_standalone()?;
        Ok(list)
    }
}
