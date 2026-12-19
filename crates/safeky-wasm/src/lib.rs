// SPDX-License-Identifier: GPL-3.0-or-later
//! Browser-extension core bindings for Safeky.
//!
//! This crate wraps the encrypted `.safeky` container (`safeky-vault`),
//! strict URL/origin matching for autofill, TOTP generation and encrypted
//! backup export/import so the Manifest V3 extensions can run fully locally
//! without a desktop app. The native Rust API is covered by unit tests; on
//! `wasm32` a thin `wasm-bindgen` wrapper exposes the same operations to the
//! extension service worker.

#![forbid(unsafe_code)]

use std::fmt;

use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use safeky_crypto::{Argon2Params, random_array};
use safeky_model::cbor::{self, Value as CborValue};
use safeky_model::{
    Item, ItemId, ItemKind, LoginData, Passkey, PasskeyTransport, PasswordHistoryEntry, Totp,
    TotpAlgorithm,
};
use safeky_otp::{seconds_remaining, totp_at};
use safeky_vault::{UnlockedVault, VaultError, VaultFile};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

pub const MIN_PASSPHRASE_LEN: usize = 12;
const MAX_SAVED_LOGIN_TITLE_LEN: usize = 256;

/// Extension-facing error. Messages never contain passwords, keys or item
/// plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionError {
    message: String,
}

impl ExtensionError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExtensionError {}

impl From<VaultError> for ExtensionError {
    fn from(value: VaultError) -> Self {
        Self::new(value.to_string())
    }
}

impl From<safeky_crypto::Error> for ExtensionError {
    fn from(value: safeky_crypto::Error) -> Self {
        Self::new(value.to_string())
    }
}

impl From<serde_json::Error> for ExtensionError {
    fn from(_: serde_json::Error) -> Self {
        Self::new("failed to encode response")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VaultSummary {
    pub name: String,
    pub vault_id: String,
    pub epoch: u64,
    pub item_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub kind: &'static str,
    pub username: Option<String>,
    pub urls: Vec<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub passkey_count: usize,
    pub updated_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PasskeyView {
    pub item_id: String,
    pub item_title: String,
    pub index: usize,
    pub credential_id: String,
    pub rp_id: String,
    pub username: Option<String>,
    pub algorithm: i64,
    pub sign_count: u32,
    pub transports: Vec<&'static str>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TotpView {
    pub code: String,
    pub seconds_remaining: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LoginMatch {
    pub id: String,
    pub title: String,
    pub username: String,
    pub urls: Vec<String>,
    pub totp: Option<TotpView>,
}

/// Explicitly revealed credentials for fill/copy actions. Not `Debug`.
#[derive(Serialize)]
pub struct LoginCredentials {
    pub username: String,
    pub password: String,
    pub totp: Option<TotpView>,
}

#[derive(Serialize)]
pub struct CreateResponse {
    pub recovery_code: String,
    pub summary: VaultSummary,
}

/// In-memory extension vault session. Locking drops the decrypted vault and
/// key material; the caller persists only the encrypted container.
pub struct ExtensionVault {
    session: Option<UnlockedVault>,
}

impl Default for ExtensionVault {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtensionVault {
    pub fn new() -> Self {
        Self { session: None }
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.is_some()
    }

    /// Create a new vault with production-default Argon2id parameters
    /// (64 MiB, t=3, p=1). The extension service worker uses this entry point.
    pub fn create(passphrase: &str, name: &str) -> Result<(Self, String), ExtensionError> {
        Self::create_with_params(passphrase, name, Argon2Params::default())
    }

    /// Create a new vault with explicit Argon2id parameters (used by tests and
    /// future calibrated clients).
    pub fn create_with_params(
        passphrase: &str,
        name: &str,
        params: Argon2Params,
    ) -> Result<(Self, String), ExtensionError> {
        let (file, recovery) = VaultFile::create(passphrase.as_bytes(), name, params)?;
        let session = file.unlock(passphrase.as_bytes())?;
        Ok((
            Self {
                session: Some(session),
            },
            recovery.encode(),
        ))
    }

    /// Unlock an existing encrypted `.safeky` container. Also used to restore
    /// a backup without a desktop app.
    pub fn unlock(bytes: &[u8], passphrase: &str) -> Result<Self, ExtensionError> {
        let file = VaultFile::from_bytes(bytes)?;
        let session = file.unlock(passphrase.as_bytes())?;
        Ok(Self {
            session: Some(session),
        })
    }

    pub fn lock(&mut self) {
        self.session = None;
    }

    fn session(&self) -> Result<&UnlockedVault, ExtensionError> {
        self.session
            .as_ref()
            .ok_or_else(|| ExtensionError::new("vault is locked"))
    }

    fn session_mut(&mut self) -> Result<&mut UnlockedVault, ExtensionError> {
        self.session
            .as_mut()
            .ok_or_else(|| ExtensionError::new("vault is locked"))
    }

    pub fn summary(&self) -> Result<VaultSummary, ExtensionError> {
        let session = self.session()?;
        Ok(VaultSummary {
            name: session.name().to_owned(),
            vault_id: hex_encode(session.vault_id().as_bytes()),
            epoch: session.epoch(),
            item_count: session.items().count(),
        })
    }

    /// Seal and return the encrypted `.safeky` container for local storage or
    /// encrypted backup export. Only ciphertext leaves this call.
    pub fn export_backup(&self) -> Result<Vec<u8>, ExtensionError> {
        let file = self.session()?.seal()?;
        Ok(file.to_bytes()?)
    }

    /// Decrypt all items and return summaries, optionally filtered by a
    /// case-insensitive title/username/URL/tag query.
    pub fn list_items(&self, query: &str) -> Result<Vec<ItemSummary>, ExtensionError> {
        let session = self.session()?;
        let needle = query.trim().to_lowercase();
        let mut out: Vec<ItemSummary> = session
            .items()
            .filter(|item| needle.is_empty() || item_matches_query(item, &needle))
            .map(item_summary)
            .collect();
        out.sort_by(|a, b| {
            a.title
                .to_lowercase()
                .cmp(&b.title.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Return logins whose stored URL has exactly the same HTTP(S) origin
    /// (scheme + host + normalized port) as `url`. Passwords are not included;
    /// use [`Self::get_credentials`] only for explicit fill/copy actions.
    pub fn match_logins(&self, url: &str, now: u64) -> Result<Vec<LoginMatch>, ExtensionError> {
        let origin = parse_origin(url)?;
        let session = self.session()?;
        let mut matches: Vec<LoginMatch> = Vec::new();
        for item in session.items() {
            let ItemKind::Login(login) = &item.kind else {
                continue;
            };
            let origin_matches = login
                .urls
                .iter()
                .filter_map(|stored| stored_origin(stored))
                .any(|stored| stored == origin);
            if !origin_matches {
                continue;
            }
            matches.push(LoginMatch {
                id: hex_encode(item.id.as_bytes()),
                title: item.title.clone(),
                username: login.username.clone(),
                urls: login.urls.clone(),
                totp: login.totp.as_ref().and_then(|totp| totp_view(totp, now)),
            });
        }
        matches.sort_by(|a, b| {
            a.title
                .to_lowercase()
                .cmp(&b.title.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(matches)
    }

    /// Explicitly reveal username/password/TOTP for a login item after an
    /// authorized user action in the extension UI.
    pub fn get_credentials(
        &self,
        item_id: &str,
        now: u64,
    ) -> Result<LoginCredentials, ExtensionError> {
        let id = parse_item_id(item_id)?;
        let session = self.session()?;
        let item = session
            .get_item(&id)
            .ok_or_else(|| ExtensionError::new("item not found"))?;
        let ItemKind::Login(login) = &item.kind else {
            return Err(ExtensionError::new("item is not a login"));
        };
        Ok(LoginCredentials {
            username: login.username.clone(),
            password: login.password.clone(),
            totp: login.totp.as_ref().and_then(|totp| totp_view(totp, now)),
        })
    }

    /// Save a login captured from the active tab. The URL must be `http` or
    /// `https`; embedded credentials and fragments are stripped. Existing
    /// logins with the same origin and username are updated and the previous
    /// password is appended to the password history.
    pub fn save_login(
        &mut self,
        url: &str,
        username: &str,
        password: &str,
        title: &str,
        now: u64,
    ) -> Result<ItemSummary, ExtensionError> {
        let stored_url = normalize_stored_url(url)?;
        let origin = parse_origin(&stored_url)?;
        if username.trim().is_empty() && password.is_empty() {
            return Err(ExtensionError::new("username and password are both empty"));
        }
        if title.chars().count() > MAX_SAVED_LOGIN_TITLE_LEN {
            return Err(ExtensionError::new("title is too long"));
        }
        let default_title = Url::parse(&stored_url)
            .ok()
            .and_then(|parsed| parsed.host_str().map(str::to_owned))
            .unwrap_or_else(|| "Login".to_owned());
        let title = if title.trim().is_empty() {
            default_title
        } else {
            title.trim().to_owned()
        };

        let session = self.session_mut()?;
        let existing_id = session.items().find_map(|item| {
            let ItemKind::Login(login) = &item.kind else {
                return None;
            };
            if login.username != username {
                return None;
            }
            let same_origin = login
                .urls
                .iter()
                .filter_map(|stored| stored_origin(stored))
                .any(|stored| stored == origin);
            same_origin.then_some(item.id)
        });

        if let Some(id) = existing_id {
            let mut item = session
                .get_item(&id)
                .cloned()
                .ok_or_else(|| ExtensionError::new("item not found"))?;
            if !title.is_empty() {
                item.title = title;
            }
            if let ItemKind::Login(login) = &mut item.kind {
                if login.password != password && !login.password.is_empty() {
                    login.password_history.push(PasswordHistoryEntry {
                        password: std::mem::take(&mut login.password),
                        changed_at: item.updated_at,
                    });
                }
                login.password = password.to_owned();
                if !login.urls.iter().any(|stored| stored == &stored_url) {
                    login.urls.push(stored_url);
                }
            }
            item.updated_at = now;
            session.update_item(item.clone())?;
            Ok(item_summary(&item))
        } else {
            let item = Item {
                id: ItemId::from_bytes(random_array::<16>()?),
                title,
                folder_id: None,
                favorite: false,
                notes: String::new(),
                tags: Vec::new(),
                created_at: now,
                updated_at: now,
                kind: ItemKind::Login(LoginData {
                    username: username.to_owned(),
                    password: password.to_owned(),
                    urls: vec![stored_url],
                    totp: None,
                    passkeys: Vec::new(),
                    password_history: Vec::new(),
                }),
                custom_fields: Vec::new(),
                attachments: Vec::new(),
            };
            session.add_item(item.clone())?;
            Ok(item_summary(&item))
        }
    }

    /// Attach or replace a TOTP secret on a login item. `secret_base32` is
    /// decoded per RFC 4648 (spaces, hyphens and optional padding ignored).
    pub fn set_totp(
        &mut self,
        item_id: &str,
        secret_base32: &str,
        algorithm: &str,
        digits: u8,
        period: u32,
        now: u64,
    ) -> Result<(), ExtensionError> {
        let id = parse_item_id(item_id)?;
        let secret = decode_base32(secret_base32)?;
        let algorithm = match algorithm.to_ascii_lowercase().as_str() {
            "sha1" => TotpAlgorithm::Sha1,
            "sha256" => TotpAlgorithm::Sha256,
            "sha512" => TotpAlgorithm::Sha512,
            _ => return Err(ExtensionError::new("unsupported TOTP algorithm")),
        };
        let totp = Totp {
            secret,
            algorithm,
            digits,
            period,
            issuer: None,
            account: None,
        };
        totp.validate()
            .map_err(|_| ExtensionError::new("invalid TOTP parameters"))?;
        let session = self.session_mut()?;
        let mut item = session
            .get_item(&id)
            .cloned()
            .ok_or_else(|| ExtensionError::new("item not found"))?;
        let ItemKind::Login(login) = &mut item.kind else {
            return Err(ExtensionError::new("item is not a login"));
        };
        login.totp = Some(totp);
        item.updated_at = now;
        session.update_item(item)?;
        Ok(())
    }

    /// List passkey metadata across all login items. Private keys are never
    /// returned.
    pub fn list_passkeys(&self) -> Result<Vec<PasskeyView>, ExtensionError> {
        let session = self.session()?;
        let mut out = Vec::new();
        for item in session.items() {
            let ItemKind::Login(login) = &item.kind else {
                continue;
            };
            for (index, passkey) in login.passkeys.iter().enumerate() {
                out.push(PasskeyView {
                    item_id: hex_encode(item.id.as_bytes()),
                    item_title: item.title.clone(),
                    index,
                    credential_id: hex_encode(&passkey.credential_id),
                    rp_id: passkey.rp_id.clone(),
                    username: passkey.username.clone(),
                    algorithm: passkey.algorithm,
                    sign_count: passkey.sign_count,
                    transports: passkey
                        .transports
                        .iter()
                        .map(|transport| passkey_transport_label(*transport))
                        .collect(),
                    backup_eligible: passkey.backup_eligible,
                    backup_state: passkey.backup_state,
                    created_at: passkey.created_at,
                });
            }
        }
        out.sort_by(|a, b| {
            a.rp_id
                .to_lowercase()
                .cmp(&b.rp_id.to_lowercase())
                .then_with(|| {
                    a.item_title
                        .to_lowercase()
                        .cmp(&b.item_title.to_lowercase())
                })
                .then_with(|| a.index.cmp(&b.index))
        });
        Ok(out)
    }

    /// Remove a passkey by its position within a login item.
    pub fn remove_passkey(
        &mut self,
        item_id: &str,
        index: usize,
        now: u64,
    ) -> Result<(), ExtensionError> {
        let id = parse_item_id(item_id)?;
        let session = self.session_mut()?;
        let mut item = session
            .get_item(&id)
            .cloned()
            .ok_or_else(|| ExtensionError::new("item not found"))?;
        let ItemKind::Login(login) = &mut item.kind else {
            return Err(ExtensionError::new("item is not a login"));
        };
        if index >= login.passkeys.len() {
            return Err(ExtensionError::new("passkey not found"));
        }
        login.passkeys.remove(index);
        item.updated_at = now;
        session.update_item(item)?;
        Ok(())
    }

    /// Manually attach an opaque passkey (same raw-hex shape as the desktop
    /// vault import). WebAuthn provider assertions are supported for ES256
    /// keys stored as a 32-byte P-256 scalar.
    #[allow(clippy::too_many_arguments)]
    pub fn add_passkey(
        &mut self,
        item_id: &str,
        rp_id: &str,
        username: &str,
        credential_id_hex: &str,
        private_key_hex: &str,
        user_handle_hex: &str,
        algorithm: i64,
        sign_count: u32,
        transports: &str,
        now: u64,
    ) -> Result<(), ExtensionError> {
        let id = parse_item_id(item_id)?;
        let rp_id = rp_id.trim().to_ascii_lowercase();
        if rp_id.is_empty() || rp_id.len() > 253 || rp_id.contains('/') || rp_id.contains(' ') {
            return Err(ExtensionError::new("invalid RP ID"));
        }
        let credential_id = hex_decode(credential_id_hex.trim())
            .ok_or_else(|| ExtensionError::new("invalid credential id"))?;
        let private_key = hex_decode(private_key_hex.trim())
            .ok_or_else(|| ExtensionError::new("invalid private key"))?;
        let user_handle = if user_handle_hex.trim().is_empty() {
            None
        } else {
            Some(
                hex_decode(user_handle_hex.trim())
                    .ok_or_else(|| ExtensionError::new("invalid user handle"))?,
            )
        };
        if user_handle
            .as_ref()
            .is_some_and(|handle| handle.len() > 1024)
        {
            return Err(ExtensionError::new("user handle too long"));
        }
        let mut parsed_transports = Vec::new();
        for raw in transports.split([',', ' ', ';']) {
            let name = raw.trim().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            let transport = parse_passkey_transport(&name)?;
            if !parsed_transports.contains(&transport) {
                parsed_transports.push(transport);
            }
        }
        let passkey = Passkey {
            credential_id,
            rp_id,
            user_handle,
            username: if username.trim().is_empty() {
                None
            } else {
                Some(username.trim().to_owned())
            },
            user_display_name: None,
            private_key,
            algorithm,
            sign_count,
            transports: parsed_transports,
            aaguid: None,
            backup_eligible: false,
            backup_state: false,
            created_at: Some(now),
        };
        passkey
            .validate()
            .map_err(|_| ExtensionError::new("invalid passkey data"))?;
        let session = self.session_mut()?;
        let mut item = session
            .get_item(&id)
            .cloned()
            .ok_or_else(|| ExtensionError::new("item not found"))?;
        let ItemKind::Login(login) = &mut item.kind else {
            return Err(ExtensionError::new("item is not a login"));
        };
        if login.passkeys.len() >= 64 {
            return Err(ExtensionError::new("too many passkeys on item"));
        }
        login.passkeys.push(passkey);
        item.updated_at = now;
        session.update_item(item)?;
        Ok(())
    }

    /// Beta WebAuthn provider: create an ES256 passkey for the active secure
    /// origin and return a `PublicKeyCredential.toJSON()`-shaped JSON string.
    /// The private key stays in the encrypted vault as a 32-byte P-256 scalar.
    pub fn webauthn_create(
        &mut self,
        origin: &str,
        request_details_json: &str,
        now: u64,
    ) -> Result<String, ExtensionError> {
        let (origin_string, host) = parse_webauthn_origin(origin)?;
        let options: CreationOptions = serde_json::from_str(request_details_json)
            .map_err(|_| ExtensionError::new("invalid passkey create options"))?;
        let rp_id = options
            .rp
            .id
            .as_deref()
            .unwrap_or(&host)
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        validate_rp_id(&host, &rp_id)?;
        if !options
            .pub_key_cred_params
            .iter()
            .any(|param| param.alg == -7 && param.typ.as_deref().is_none_or(|t| t == "public-key"))
        {
            return Err(ExtensionError::new("ES256 is not supported by the request"));
        }
        let challenge = canonical_b64url(&options.challenge)?;
        let user_handle = b64url_decode(&options.user.id)?;
        if user_handle.len() > 1024 {
            return Err(ExtensionError::new("user handle too long"));
        }
        let username = options.user.name.trim().to_owned();
        let user_display_name = options
            .user
            .display_name
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty());
        let mut excluded_ids = Vec::new();
        for credential in &options.exclude_credentials {
            if let Ok(id) = b64url_decode(&credential.id) {
                excluded_ids.push(id);
            }
        }

        let session = self.session_mut()?;
        if session.items().any(|item| {
            let ItemKind::Login(login) = &item.kind else {
                return false;
            };
            login.passkeys.iter().any(|passkey| {
                passkey.rp_id == rp_id
                    && excluded_ids
                        .iter()
                        .any(|excluded| excluded == &passkey.credential_id)
            })
        }) {
            return Err(ExtensionError::new("passkey already exists"));
        }

        let signing = generate_p256_signing_key()?;
        let public = signing.verifying_key().to_encoded_point(false);
        let public_bytes = public.as_bytes();
        if public_bytes.len() != 65 || public_bytes[0] != 0x04 {
            return Err(ExtensionError::new("failed to encode passkey public key"));
        }
        let public_x = &public_bytes[1..33];
        let public_y = &public_bytes[33..65];
        let credential_id = random_array::<32>()?.to_vec();
        let private_key = Zeroizing::new(signing.to_bytes().to_vec());
        let passkey = Passkey {
            credential_id: credential_id.clone(),
            rp_id: rp_id.clone(),
            user_handle: Some(user_handle.clone()),
            username: if username.is_empty() {
                None
            } else {
                Some(username.clone())
            },
            user_display_name,
            private_key: private_key.to_vec(),
            algorithm: -7,
            sign_count: 0,
            transports: vec![PasskeyTransport::Internal],
            aaguid: None,
            backup_eligible: false,
            backup_state: false,
            created_at: Some(now),
        };
        passkey
            .validate()
            .map_err(|_| ExtensionError::new("invalid generated passkey"))?;

        let client_data_bytes = serde_json::to_vec(&ClientDataJson {
            typ: "webauthn.create",
            challenge: &challenge,
            origin: &origin_string,
            cross_origin: false,
        })?;
        let cose_key = CborValue::Map(vec![
            (CborValue::Int(1), CborValue::Int(2)),
            (CborValue::Int(3), CborValue::Int(-7)),
            (CborValue::Int(-1), CborValue::Int(1)),
            (CborValue::Int(-2), CborValue::Bytes(public_x.to_vec())),
            (CborValue::Int(-3), CborValue::Bytes(public_y.to_vec())),
        ]);
        let cose_key_bytes = cbor::encode(&cose_key)
            .map_err(|_| ExtensionError::new("failed to encode passkey public key"))?;
        let mut attested = Vec::with_capacity(16 + 2 + credential_id.len() + cose_key_bytes.len());
        attested.extend_from_slice(&[0u8; 16]);
        let credential_len = u16::try_from(credential_id.len())
            .map_err(|_| ExtensionError::new("credential id too long"))?;
        attested.extend_from_slice(&credential_len.to_be_bytes());
        attested.extend_from_slice(&credential_id);
        attested.extend_from_slice(&cose_key_bytes);

        let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
        auth_data.push(0x41); // UP + AT
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&attested);

        let attestation = CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (
                CborValue::Text("attStmt".into()),
                CborValue::Map(Vec::new()),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(auth_data.clone()),
            ),
        ]);
        let attestation_bytes = cbor::encode(&attestation)
            .map_err(|_| ExtensionError::new("failed to encode attestation"))?;

        let existing_id = session.items().find_map(|item| {
            let ItemKind::Login(login) = &item.kind else {
                return None;
            };
            if login.username != username {
                return None;
            }
            let origin_matches = login
                .urls
                .iter()
                .filter_map(|url| stored_origin(url))
                .any(|stored| stored == origin_string);
            origin_matches.then_some(item.id)
        });
        if let Some(id) = existing_id {
            let mut item = session
                .get_item(&id)
                .cloned()
                .ok_or_else(|| ExtensionError::new("item not found"))?;
            let ItemKind::Login(login) = &mut item.kind else {
                return Err(ExtensionError::new("item is not a login"));
            };
            login.passkeys.push(passkey);
            item.updated_at = now;
            session.update_item(item)?;
        } else {
            let title = options
                .rp
                .name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .unwrap_or(&rp_id)
                .to_owned();
            let item = Item {
                id: ItemId::from_bytes(random_array::<16>()?),
                title,
                folder_id: None,
                favorite: false,
                notes: String::new(),
                tags: Vec::new(),
                created_at: now,
                updated_at: now,
                kind: ItemKind::Login(LoginData {
                    username: username.clone(),
                    password: String::new(),
                    urls: vec![origin_string.clone()],
                    totp: None,
                    passkeys: vec![passkey],
                    password_history: Vec::new(),
                }),
                custom_fields: Vec::new(),
                attachments: Vec::new(),
            };
            session.add_item(item)?;
        }

        let credential_id_b64 = b64url_encode(&credential_id);
        let mut spki = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        spki.extend_from_slice(public_bytes);
        let response = CreateCredentialJson {
            id: credential_id_b64.clone(),
            raw_id: credential_id_b64,
            typ: "public-key",
            authenticator_attachment: "platform",
            client_extension_results: EmptyObject {},
            response: CreateResponseJson {
                client_data_json: b64url_encode(&client_data_bytes),
                attestation_object: b64url_encode(&attestation_bytes),
                authenticator_data: b64url_encode(&auth_data),
                public_key: b64url_encode(&spki),
                public_key_algorithm: -7,
                transports: vec!["internal"],
            },
        };
        serde_json::to_string(&response).map_err(ExtensionError::from)
    }

    /// Beta WebAuthn provider: assert with a stored ES256 passkey for the
    /// active secure origin and return a `PublicKeyCredential.toJSON()` shape.
    /// Only credentials bound to the requested RP ID and allowed credential
    /// IDs are considered.
    pub fn webauthn_get(
        &mut self,
        origin: &str,
        request_details_json: &str,
        now: u64,
    ) -> Result<String, ExtensionError> {
        let (origin_string, host) = parse_webauthn_origin(origin)?;
        let options: RequestOptions = serde_json::from_str(request_details_json)
            .map_err(|_| ExtensionError::new("invalid passkey get options"))?;
        let rp_id = options
            .rp_id
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        validate_rp_id(&host, &rp_id)?;
        let challenge = canonical_b64url(&options.challenge)?;
        let mut allowed_ids = Vec::new();
        for descriptor in &options.allow_credentials {
            if let Ok(id) = b64url_decode(&descriptor.id) {
                allowed_ids.push(id);
            }
        }

        let session = self.session_mut()?;
        let mut found: Option<(ItemId, usize)> = None;
        for item in session.items() {
            let ItemKind::Login(login) = &item.kind else {
                continue;
            };
            if let Some((index, _)) = login.passkeys.iter().enumerate().find(|(_, passkey)| {
                passkey.rp_id == rp_id
                    && (allowed_ids.is_empty()
                        || allowed_ids
                            .iter()
                            .any(|allowed| allowed == &passkey.credential_id))
            }) {
                found = Some((item.id, index));
                break;
            }
        }
        let (item_id, index) =
            found.ok_or_else(|| ExtensionError::new("no matching passkey found"))?;
        let mut item = session
            .get_item(&item_id)
            .cloned()
            .ok_or_else(|| ExtensionError::new("item not found"))?;
        let ItemKind::Login(login) = &mut item.kind else {
            return Err(ExtensionError::new("item is not a login"));
        };
        let passkey = login
            .passkeys
            .get(index)
            .cloned()
            .ok_or_else(|| ExtensionError::new("passkey not found"))?;
        if passkey.algorithm != -7 || passkey.private_key.len() != 32 {
            return Err(ExtensionError::new("unsupported passkey key format"));
        }
        let signing = P256SigningKey::from_slice(&passkey.private_key)
            .map_err(|_| ExtensionError::new("invalid passkey private key"))?;
        let new_count = passkey.sign_count.wrapping_add(1);
        let client_data_bytes = serde_json::to_vec(&ClientDataJson {
            typ: "webauthn.get",
            challenge: &challenge,
            origin: &origin_string,
            cross_origin: false,
        })?;
        let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
        auth_data.push(0x01); // UP
        auth_data.extend_from_slice(&new_count.to_be_bytes());
        let client_data_hash = Sha256::digest(&client_data_bytes);
        let mut to_sign = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        to_sign.extend_from_slice(&auth_data);
        to_sign.extend_from_slice(&client_data_hash);
        let signature: P256Signature = signing.sign(&to_sign);
        let der = signature.to_der();

        login.passkeys[index].sign_count = new_count;
        item.updated_at = now;
        session.update_item(item)?;

        let credential_b64 = b64url_encode(&passkey.credential_id);
        let response = GetCredentialJson {
            id: credential_b64.clone(),
            raw_id: credential_b64,
            typ: "public-key",
            authenticator_attachment: "platform",
            client_extension_results: EmptyObject {},
            response: GetResponseJson {
                authenticator_data: b64url_encode(&auth_data),
                client_data_json: b64url_encode(&client_data_bytes),
                signature: b64url_encode(der.as_bytes()),
                user_handle: passkey.user_handle.map(|handle| b64url_encode(&handle)),
            },
        };
        serde_json::to_string(&response).map_err(ExtensionError::from)
    }
}

#[derive(Deserialize)]
struct CreationOptions {
    rp: RelyingPartyOptions,
    user: UserOptions,
    challenge: String,
    #[serde(rename = "pubKeyCredParams", default)]
    pub_key_cred_params: Vec<CredentialParam>,
    #[serde(rename = "excludeCredentials", default)]
    exclude_credentials: Vec<CredentialDescriptor>,
}

#[derive(Deserialize)]
struct RelyingPartyOptions {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct UserOptions {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(rename = "displayName", default)]
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct CredentialParam {
    #[serde(rename = "type", default)]
    typ: Option<String>,
    alg: i64,
}

#[derive(Deserialize)]
struct CredentialDescriptor {
    id: String,
}

#[derive(Deserialize)]
struct RequestOptions {
    challenge: String,
    #[serde(rename = "rpId")]
    rp_id: String,
    #[serde(rename = "allowCredentials", default)]
    allow_credentials: Vec<CredentialDescriptor>,
}

#[derive(Serialize)]
struct ClientDataJson<'a> {
    #[serde(rename = "type")]
    typ: &'a str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

#[derive(Serialize, Default)]
struct EmptyObject {}

#[derive(Serialize)]
struct CreateCredentialJson<'a> {
    id: String,
    #[serde(rename = "rawId")]
    raw_id: String,
    #[serde(rename = "type")]
    typ: &'a str,
    #[serde(rename = "authenticatorAttachment")]
    authenticator_attachment: &'a str,
    #[serde(rename = "clientExtensionResults")]
    client_extension_results: EmptyObject,
    response: CreateResponseJson<'a>,
}

#[derive(Serialize)]
struct CreateResponseJson<'a> {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    #[serde(rename = "publicKey")]
    public_key: String,
    #[serde(rename = "publicKeyAlgorithm")]
    public_key_algorithm: i64,
    transports: Vec<&'a str>,
}

#[derive(Serialize)]
struct GetCredentialJson<'a> {
    id: String,
    #[serde(rename = "rawId")]
    raw_id: String,
    #[serde(rename = "type")]
    typ: &'a str,
    #[serde(rename = "authenticatorAttachment")]
    authenticator_attachment: &'a str,
    #[serde(rename = "clientExtensionResults")]
    client_extension_results: EmptyObject,
    response: GetResponseJson,
}

#[derive(Serialize)]
struct GetResponseJson {
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    signature: String,
    #[serde(rename = "userHandle", skip_serializing_if = "Option::is_none")]
    user_handle: Option<String>,
}

fn parse_webauthn_origin(origin: &str) -> Result<(String, String), ExtensionError> {
    let parsed = Url::parse(origin).map_err(|_| ExtensionError::new("invalid origin URL"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| ExtensionError::new("origin has no host"))?
        .to_ascii_lowercase();
    let secure = parsed.scheme() == "https"
        || (parsed.scheme() == "http" && matches!(host.as_str(), "localhost" | "127.0.0.1"));
    if !secure {
        return Err(ExtensionError::new(
            "WebAuthn requires a secure https (or localhost http) origin",
        ));
    }
    Ok((parsed.origin().ascii_serialization(), host))
}

fn validate_rp_id(host: &str, rp_id: &str) -> Result<(), ExtensionError> {
    if rp_id.is_empty()
        || rp_id.len() > 253
        || rp_id.contains('/')
        || rp_id.contains(':')
        || rp_id.contains(char::is_whitespace)
    {
        return Err(ExtensionError::new("invalid RP ID"));
    }
    let suffix = format!(".{rp_id}");
    if host == rp_id || host.ends_with(&suffix) {
        Ok(())
    } else {
        Err(ExtensionError::new("RP ID does not match origin"))
    }
}

fn generate_p256_signing_key() -> Result<P256SigningKey, ExtensionError> {
    for _ in 0..32 {
        let candidate = Zeroizing::new(random_array::<32>()?);
        if let Ok(signing) = P256SigningKey::from_slice(&candidate[..]) {
            return Ok(signing);
        }
    }
    Err(ExtensionError::new("failed to generate passkey key"))
}

fn canonical_b64url(input: &str) -> Result<String, ExtensionError> {
    let bytes = b64url_decode(input)?;
    Ok(b64url_encode(&bytes))
}

fn b64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut index = 0;
    while index < data.len() {
        let b0 = data[index];
        let b1 = data.get(index + 1).copied().unwrap_or(0);
        let b2 = data.get(index + 2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if index + 1 < data.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if index + 2 < data.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
        index += 3;
    }
    out
}

fn b64url_decode(input: &str) -> Result<Vec<u8>, ExtensionError> {
    let bytes = input.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
    }
    if end % 4 == 1 {
        return Err(ExtensionError::new("invalid base64url value"));
    }
    let mut out = Vec::with_capacity(end * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in &bytes[..end] {
        let value = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(ExtensionError::new("invalid base64url value")),
        };
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if bits > 0 && buffer != 0 {
        return Err(ExtensionError::new("non-canonical base64url value"));
    }
    Ok(out)
}

fn passkey_transport_label(transport: PasskeyTransport) -> &'static str {
    match transport {
        PasskeyTransport::Usb => "usb",
        PasskeyTransport::Nfc => "nfc",
        PasskeyTransport::Ble => "ble",
        PasskeyTransport::Internal => "internal",
        PasskeyTransport::Hybrid => "hybrid",
    }
}

fn parse_passkey_transport(name: &str) -> Result<PasskeyTransport, ExtensionError> {
    match name {
        "usb" => Ok(PasskeyTransport::Usb),
        "nfc" => Ok(PasskeyTransport::Nfc),
        "ble" => Ok(PasskeyTransport::Ble),
        "internal" => Ok(PasskeyTransport::Internal),
        "hybrid" => Ok(PasskeyTransport::Hybrid),
        _ => Err(ExtensionError::new("unknown passkey transport")),
    }
}

fn item_summary(item: &Item) -> ItemSummary {
    let (kind, username, urls, has_totp, passkey_count) = match &item.kind {
        ItemKind::Login(login) => (
            "login",
            Some(login.username.clone()),
            login.urls.clone(),
            login.totp.is_some(),
            login.passkeys.len(),
        ),
        ItemKind::SecureNote => ("secure_note", None, Vec::new(), false, 0),
        ItemKind::Card(_) => ("card", None, Vec::new(), false, 0),
        ItemKind::Identity(_) => ("identity", None, Vec::new(), false, 0),
    };
    ItemSummary {
        id: hex_encode(item.id.as_bytes()),
        title: item.title.clone(),
        kind,
        username,
        urls,
        favorite: item.favorite,
        has_totp,
        passkey_count,
        updated_at: item.updated_at,
    }
}

fn item_matches_query(item: &Item, needle: &str) -> bool {
    if item.title.to_lowercase().contains(needle) {
        return true;
    }
    if item
        .tags
        .iter()
        .any(|tag| tag.to_lowercase().contains(needle))
    {
        return true;
    }
    match &item.kind {
        ItemKind::Login(login) => {
            login.username.to_lowercase().contains(needle)
                || login
                    .urls
                    .iter()
                    .any(|url| url.to_lowercase().contains(needle))
        }
        _ => false,
    }
}

fn totp_view(totp: &Totp, now: u64) -> Option<TotpView> {
    let code = totp_at(totp, now).ok()?;
    let remaining = seconds_remaining(totp, now).ok()?;
    Some(TotpView {
        code,
        seconds_remaining: remaining,
    })
}

fn parse_origin(url: &str) -> Result<String, ExtensionError> {
    let parsed = Url::parse(url).map_err(|_| ExtensionError::new("invalid URL"))?;
    origin_from_url(&parsed).ok_or_else(|| ExtensionError::new("only http(s) URLs are supported"))
}

fn stored_origin(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    origin_from_url(&parsed)
}

fn origin_from_url(parsed: &Url) -> Option<String> {
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return None,
    }
    parsed.host_str()?;
    Some(parsed.origin().ascii_serialization())
}

fn normalize_stored_url(url: &str) -> Result<String, ExtensionError> {
    let mut parsed = Url::parse(url).map_err(|_| ExtensionError::new("invalid URL"))?;
    if origin_from_url(&parsed).is_none() {
        return Err(ExtensionError::new("only http(s) URLs are supported"));
    }
    parsed
        .set_username("")
        .map_err(|_| ExtensionError::new("cannot normalize URL"))?;
    parsed
        .set_password(None)
        .map_err(|_| ExtensionError::new("cannot normalize URL"))?;
    parsed.set_fragment(None);
    Ok(parsed.to_string())
}

fn parse_item_id(text: &str) -> Result<ItemId, ExtensionError> {
    let bytes = hex_decode(text).ok_or_else(|| ExtensionError::new("invalid item id"))?;
    ItemId::from_slice(&bytes).map_err(|_| ExtensionError::new("invalid item id"))
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let pair = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(pair, 16).ok()?);
    }
    Some(out)
}

fn decode_base32(input: &str) -> Result<Vec<u8>, ExtensionError> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'-')
        .map(|byte| byte.to_ascii_uppercase())
        .collect();
    let trimmed = cleaned
        .iter()
        .rposition(|byte| *byte != b'=')
        .map_or(&cleaned[..0], |end| &cleaned[..=end]);
    if trimmed.is_empty() || trimmed.len() > 205 {
        return Err(ExtensionError::new("invalid TOTP secret"));
    }
    let mut out = Vec::with_capacity(trimmed.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in trimmed {
        let value = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'2'..=b'7' => u32::from(byte - b'2') + 26,
            _ => return Err(ExtensionError::new("invalid TOTP secret")),
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if bits > 0 && buffer != 0 {
        return Err(ExtensionError::new("invalid TOTP secret"));
    }
    if out.is_empty() || out.len() > 128 {
        return Err(ExtensionError::new("invalid TOTP secret"));
    }
    Ok(out)
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use wasm_bindgen::prelude::*;

    use crate::{CreateResponse, ExtensionError, ExtensionVault};

    fn js_err(err: ExtensionError) -> JsValue {
        JsValue::from_str(&err.to_string())
    }

    #[wasm_bindgen]
    pub struct WasmVault {
        inner: ExtensionVault,
    }

    impl Default for WasmVault {
        fn default() -> Self {
            Self::new()
        }
    }

    #[wasm_bindgen]
    impl WasmVault {
        #[wasm_bindgen(constructor)]
        pub fn new() -> Self {
            Self {
                inner: ExtensionVault::new(),
            }
        }

        pub fn create(&mut self, passphrase: &str, name: &str) -> Result<String, JsValue> {
            let (vault, recovery_code) =
                ExtensionVault::create(passphrase, name).map_err(js_err)?;
            self.inner = vault;
            let response = CreateResponse {
                recovery_code,
                summary: self.inner.summary().map_err(js_err)?,
            };
            serde_json::to_string(&response).map_err(|_| JsValue::from_str("response error"))
        }

        pub fn unlock(&mut self, bytes: &[u8], passphrase: &str) -> Result<String, JsValue> {
            let vault = ExtensionVault::unlock(bytes, passphrase).map_err(js_err)?;
            self.inner = vault;
            let summary = self.inner.summary().map_err(js_err)?;
            serde_json::to_string(&summary).map_err(|_| JsValue::from_str("response error"))
        }

        pub fn lock(&mut self) {
            self.inner.lock();
        }

        pub fn is_unlocked(&self) -> bool {
            self.inner.is_unlocked()
        }

        pub fn summary(&self) -> Result<String, JsValue> {
            let summary = self.inner.summary().map_err(js_err)?;
            serde_json::to_string(&summary).map_err(|_| JsValue::from_str("response error"))
        }

        pub fn export_backup(&self) -> Result<Vec<u8>, JsValue> {
            self.inner.export_backup().map_err(js_err)
        }

        pub fn list_items(&self, query: &str) -> Result<String, JsValue> {
            let items = self.inner.list_items(query).map_err(js_err)?;
            serde_json::to_string(&items).map_err(|_| JsValue::from_str("response error"))
        }

        pub fn match_logins(&self, url: &str, now: u64) -> Result<String, JsValue> {
            let matches = self.inner.match_logins(url, now).map_err(js_err)?;
            serde_json::to_string(&matches).map_err(|_| JsValue::from_str("response error"))
        }

        pub fn get_credentials(&self, item_id: &str, now: u64) -> Result<String, JsValue> {
            let credentials = self.inner.get_credentials(item_id, now).map_err(js_err)?;
            serde_json::to_string(&credentials).map_err(|_| JsValue::from_str("response error"))
        }

        pub fn save_login(
            &mut self,
            url: &str,
            username: &str,
            password: &str,
            title: &str,
            now: u64,
        ) -> Result<String, JsValue> {
            let summary = self
                .inner
                .save_login(url, username, password, title, now)
                .map_err(js_err)?;
            serde_json::to_string(&summary).map_err(|_| JsValue::from_str("response error"))
        }

        pub fn set_totp(
            &mut self,
            item_id: &str,
            secret_base32: &str,
            algorithm: &str,
            digits: u8,
            period: u32,
            now: u64,
        ) -> Result<(), JsValue> {
            self.inner
                .set_totp(item_id, secret_base32, algorithm, digits, period, now)
                .map_err(js_err)
        }

        pub fn list_passkeys(&self) -> Result<String, JsValue> {
            let passkeys = self.inner.list_passkeys().map_err(js_err)?;
            serde_json::to_string(&passkeys).map_err(|_| JsValue::from_str("response error"))
        }

        pub fn remove_passkey(
            &mut self,
            item_id: &str,
            index: u32,
            now: u64,
        ) -> Result<(), JsValue> {
            self.inner
                .remove_passkey(item_id, index as usize, now)
                .map_err(js_err)
        }

        #[allow(clippy::too_many_arguments)]
        pub fn add_passkey(
            &mut self,
            item_id: &str,
            rp_id: &str,
            username: &str,
            credential_id_hex: &str,
            private_key_hex: &str,
            user_handle_hex: &str,
            algorithm: i64,
            sign_count: u32,
            transports: &str,
            now: u64,
        ) -> Result<(), JsValue> {
            self.inner
                .add_passkey(
                    item_id,
                    rp_id,
                    username,
                    credential_id_hex,
                    private_key_hex,
                    user_handle_hex,
                    algorithm,
                    sign_count,
                    transports,
                    now,
                )
                .map_err(js_err)
        }

        pub fn webauthn_create(
            &mut self,
            origin: &str,
            request_details_json: &str,
            now: u64,
        ) -> Result<String, JsValue> {
            self.inner
                .webauthn_create(origin, request_details_json, now)
                .map_err(js_err)
        }

        pub fn webauthn_get(
            &mut self,
            origin: &str,
            request_details_json: &str,
            now: u64,
        ) -> Result<String, JsValue> {
            self.inner
                .webauthn_get(origin, request_details_json, now)
                .map_err(js_err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_params() -> Argon2Params {
        Argon2Params::new(8 * 1024, 1, 1).unwrap()
    }

    fn test_vault() -> (ExtensionVault, String) {
        ExtensionVault::create_with_params(
            "correct horse battery staple",
            "Extension Test",
            fast_params(),
        )
        .unwrap()
    }

    #[test]
    fn create_list_lock_and_summary_roundtrip() {
        let (mut vault, recovery_code) = test_vault();
        assert!(vault.is_unlocked());
        assert!(recovery_code.split('-').count() == 17);
        let summary = vault.summary().unwrap();
        assert_eq!(summary.name, "Extension Test");
        assert_eq!(summary.item_count, 0);

        let saved = vault
            .save_login(
                "https://Example.com/login?next=/app#frag",
                "alice",
                "s3cret-pw",
                "",
                1_700_000_000,
            )
            .unwrap();
        assert_eq!(saved.title, "example.com");
        assert_eq!(saved.username.as_deref(), Some("alice"));
        assert_eq!(vault.summary().unwrap().item_count, 1);

        let items = vault.list_items("ALICE").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, "login");
        assert_eq!(vault.list_items("nomatch").unwrap().len(), 0);

        vault.lock();
        assert!(!vault.is_unlocked());
        assert_eq!(vault.summary(), Err(ExtensionError::new("vault is locked")));
        assert!(vault.list_items("").is_err());
    }

    #[test]
    fn strict_origin_matching() {
        let (mut vault, _) = test_vault();
        let now = 1_700_000_000;
        let saved = vault
            .save_login(
                "https://example.com/login",
                "alice",
                "pw-https",
                "Example",
                now,
            )
            .unwrap();
        vault
            .save_login("http://example.com/", "bob", "pw-http", "HTTP", now)
            .unwrap();
        vault
            .save_login("https://example.com:8443/", "carol", "pw-port", "Port", now)
            .unwrap();

        let https_matches = vault
            .match_logins("https://example.com/other?x=1", now)
            .unwrap();
        assert_eq!(https_matches.len(), 1);
        assert_eq!(https_matches[0].id, saved.id);
        assert_eq!(https_matches[0].username, "alice");

        // Scheme, host, subdomain and port must match exactly.
        assert_eq!(
            vault
                .match_logins("http://example.com/", now)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            vault.match_logins("http://example.com/", now).unwrap()[0].username,
            "bob"
        );
        assert!(
            vault
                .match_logins("https://www.example.com/", now)
                .unwrap()
                .is_empty()
        );
        assert!(
            vault
                .match_logins("https://example.com.evil.test/", now)
                .unwrap()
                .is_empty()
        );
        assert!(
            vault
                .match_logins("https://example.com:8443/", now)
                .unwrap()
                .iter()
                .any(|m| m.username == "carol")
        );
        assert!(vault.match_logins("file:///etc/passwd", now).is_err());
        assert!(
            vault
                .match_logins("chrome-extension://abc/popup.html", now)
                .is_err()
        );
        assert!(vault.match_logins("javascript:alert(1)", now).is_err());
        assert!(vault.match_logins("not a url", now).is_err());
    }

    #[test]
    fn saving_updates_existing_login_and_keeps_history() {
        let (mut vault, _) = test_vault();
        let first = vault
            .save_login("https://example.com/", "alice", "old-pw", "Example", 100)
            .unwrap();
        let second = vault
            .save_login("https://example.com/signin", "alice", "new-pw", "", 200)
            .unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(vault.summary().unwrap().item_count, 1);

        let credentials = vault.get_credentials(&first.id, 200).unwrap();
        assert_eq!(credentials.password, "new-pw");
        let session = vault.session().unwrap();
        let item = session
            .get_item(&parse_item_id(&first.id).unwrap())
            .unwrap();
        let ItemKind::Login(login) = &item.kind else {
            panic!("expected login");
        };
        assert_eq!(login.password_history.len(), 1);
        assert_eq!(login.password_history[0].password, "old-pw");
        assert!(login.urls.iter().any(|u| u.contains("/signin")));
    }

    #[test]
    fn match_results_never_include_passwords_and_credentials_require_item_id() {
        let (mut vault, _) = test_vault();
        let saved = vault
            .save_login("https://example.com/", "alice", "top-secret", "Example", 50)
            .unwrap();
        let json = serde_json::to_string(&vault.match_logins("https://example.com/", 50).unwrap())
            .unwrap();
        assert!(!json.contains("top-secret"));
        assert!(json.contains("alice"));

        let creds = vault.get_credentials(&saved.id, 50).unwrap();
        assert_eq!(creds.username, "alice");
        assert_eq!(creds.password, "top-secret");
        assert!(vault.get_credentials("00", 50).is_err());
        assert!(vault.get_credentials(&"ff".repeat(16), 50).is_err());
    }

    #[test]
    fn encrypted_backup_roundtrip_and_restore() {
        let (mut vault, _) = test_vault();
        vault
            .save_login(
                "https://example.com/",
                "alice",
                "backup-secret",
                "Example",
                10,
            )
            .unwrap();
        let backup = vault.export_backup().unwrap();
        // The container is encrypted: plaintext must not leak into the backup.
        assert!(
            !backup
                .windows(b"backup-secret".len())
                .any(|w| w == b"backup-secret")
        );
        assert!(!backup.windows(b"alice".len()).any(|w| w == b"alice"));

        let restored = ExtensionVault::unlock(&backup, "correct horse battery staple").unwrap();
        let items = restored.list_items("").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].username.as_deref(), Some("alice"));
        let creds = restored.get_credentials(&items[0].id, 10).unwrap();
        assert_eq!(creds.password, "backup-secret");

        assert!(ExtensionVault::unlock(&backup, "wrong passphrase").is_err());
        assert!(
            ExtensionVault::unlock(b"not a container", "correct horse battery staple").is_err()
        );
    }

    #[test]
    fn totp_secret_update_and_code_generation() {
        let (mut vault, _) = test_vault();
        let saved = vault
            .save_login("https://example.com/", "alice", "pw", "Example", 10)
            .unwrap();
        // RFC 6238 SHA-1 test secret base32 ("12345678901234567890").
        vault
            .set_totp(
                &saved.id,
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                "sha1",
                6,
                30,
                59,
            )
            .unwrap();
        let match_ = &vault.match_logins("https://example.com/", 59).unwrap()[0];
        assert_eq!(match_.totp.as_ref().unwrap().code, "287082");
        assert_eq!(match_.totp.as_ref().unwrap().seconds_remaining, 1);
        let creds = vault.get_credentials(&saved.id, 59).unwrap();
        assert_eq!(creds.totp.unwrap().code, "287082");

        assert!(
            vault
                .set_totp(&saved.id, "not-base32!", "sha1", 6, 30, 59)
                .is_err()
        );
        assert!(
            vault
                .set_totp(&saved.id, "GEZDGNBVGY3TQOJQ", "md5", 6, 30, 59)
                .is_err()
        );
        assert!(
            vault
                .set_totp(&saved.id, "GEZDGNBVGY3TQOJQ", "sha1", 5, 30, 59)
                .is_err()
        );
    }

    #[test]
    fn rejects_non_http_urls_and_empty_logins() {
        let (mut vault, _) = test_vault();
        let now = 1;
        assert!(
            vault
                .save_login("file:///tmp/x", "a", "b", "", now)
                .is_err()
        );
        assert!(
            vault
                .save_login("chrome-extension://id/popup.html", "a", "b", "", now)
                .is_err()
        );
        assert!(
            vault
                .save_login("https://example.com/", "", "", "", now)
                .is_err()
        );
        assert!(
            vault
                .save_login(
                    "https://example.com/",
                    "a",
                    "b",
                    &"x".repeat(MAX_SAVED_LOGIN_TITLE_LEN + 1),
                    now
                )
                .is_err()
        );
        // Embedded credentials are stripped before storing.
        let saved = vault
            .save_login(
                "https://user:pass@example.com/path#frag",
                "alice",
                "pw",
                "",
                now,
            )
            .unwrap();
        assert_eq!(saved.urls, vec!["https://example.com/path".to_owned()]);
    }

    #[test]
    fn passkey_management_list_add_remove_without_leaking_private_key() {
        let (mut vault, _) = test_vault();
        let login = vault
            .save_login("https://example.com/", "alice", "pw", "Example", 10)
            .unwrap();
        vault
            .add_passkey(
                &login.id,
                "example.com",
                "alice",
                "aabbccdd",
                "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                "deadbeef",
                -7,
                0,
                "internal,hybrid",
                100,
            )
            .unwrap();
        let passkeys = vault.list_passkeys().unwrap();
        assert_eq!(passkeys.len(), 1);
        assert_eq!(passkeys[0].rp_id, "example.com");
        assert_eq!(passkeys[0].username.as_deref(), Some("alice"));
        assert_eq!(passkeys[0].transports, vec!["internal", "hybrid"]);
        let json = serde_json::to_string(&passkeys).unwrap();
        assert!(!json.contains("010203040506"));
        assert!(!json.contains("deadbeef"));
        assert_eq!(vault.list_items("").unwrap()[0].passkey_count, 1);

        assert!(
            vault
                .add_passkey(
                    &login.id,
                    "example.com",
                    "",
                    "",
                    "00",
                    "",
                    -7,
                    0,
                    "internal",
                    1
                )
                .is_err()
        );
        assert!(
            vault
                .add_passkey(
                    &login.id,
                    "example.com",
                    "",
                    "00",
                    "00",
                    "",
                    -7,
                    0,
                    "unknown",
                    1
                )
                .is_err()
        );

        vault.remove_passkey(&login.id, 0, 200).unwrap();
        assert!(vault.list_passkeys().unwrap().is_empty());
        assert!(vault.remove_passkey(&login.id, 0, 200).is_err());
    }

    fn create_options(challenge: &str, rp_id: &str, alg: i64) -> String {
        serde_json::json!({
            "rp": {"name": "Example", "id": rp_id},
            "user": {
                "id": b64url_encode(b"user-handle-1"),
                "name": "alice",
                "displayName": "Alice"
            },
            "challenge": b64url_encode(challenge.as_bytes()),
            "pubKeyCredParams": [{"type": "public-key", "alg": alg}],
            "excludeCredentials": []
        })
        .to_string()
    }

    fn get_options(challenge: &str, rp_id: &str, allow_ids: &[String]) -> String {
        serde_json::json!({
            "challenge": b64url_encode(challenge.as_bytes()),
            "rpId": rp_id,
            "allowCredentials": allow_ids
                .iter()
                .map(|id| serde_json::json!({"type": "public-key", "id": id}))
                .collect::<Vec<_>>(),
            "userVerification": "preferred"
        })
        .to_string()
    }

    #[test]
    fn webauthn_create_and_get_roundtrip_es256() {
        use p256::ecdsa::signature::Verifier as _;
        use p256::ecdsa::{Signature as VerifySignature, VerifyingKey};

        let (mut vault, _) = test_vault();
        let created = vault
            .webauthn_create(
                "https://login.example.com/app",
                &create_options("create-challenge", "example.com", -7),
                1_000,
            )
            .unwrap();
        let created_json: serde_json::Value = serde_json::from_str(&created).unwrap();
        assert_eq!(created_json["type"], "public-key");
        assert_eq!(created_json["authenticatorAttachment"], "platform");
        assert_eq!(created_json["id"], created_json["rawId"]);
        let attestation = b64url_decode(
            created_json["response"]["attestationObject"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let decoded = cbor::decode(&attestation).unwrap();
        let CborValue::Map(entries) = decoded else {
            panic!("expected attestation map");
        };
        let mut fmt_seen = false;
        let mut auth_data = None;
        for (key, value) in entries {
            match &key {
                CborValue::Text(name) if name == "fmt" => {
                    assert_eq!(value, CborValue::Text("none".into()));
                    fmt_seen = true;
                }
                CborValue::Text(name) if name == "authData" => {
                    if let CborValue::Bytes(bytes) = value {
                        auth_data = Some(bytes);
                    }
                }
                _ => {}
            }
        }
        assert!(fmt_seen);
        let auth_data = auth_data.unwrap();
        assert!(auth_data.len() >= 37 + 18);
        assert_eq!(&auth_data[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(auth_data[32] & 0x41, 0x41);
        assert_eq!(&auth_data[33..37], &[0, 0, 0, 0]);
        assert_eq!(&auth_data[37..53], &[0u8; 16]);
        let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        let credential_id = &auth_data[55..55 + cred_len];
        assert_eq!(
            b64url_encode(credential_id),
            created_json["id"].as_str().unwrap()
        );
        let cose = cbor::decode(&auth_data[55 + cred_len..]).unwrap();
        let CborValue::Map(cose_entries) = cose else {
            panic!("expected COSE key map");
        };
        let mut x = None;
        let mut y = None;
        for (key, value) in cose_entries {
            match key {
                CborValue::Int(-2) => {
                    if let CborValue::Bytes(bytes) = value {
                        x = Some(bytes);
                    }
                }
                CborValue::Int(-3) => {
                    if let CborValue::Bytes(bytes) = value {
                        y = Some(bytes);
                    }
                }
                CborValue::Int(3) => assert_eq!(value, CborValue::Int(-7)),
                _ => {}
            }
        }
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&x.unwrap());
        sec1.extend_from_slice(&y.unwrap());
        let verifying_key = VerifyingKey::from_sec1_bytes(&sec1).unwrap();

        let passkeys = vault.list_passkeys().unwrap();
        assert_eq!(passkeys.len(), 1);
        assert_eq!(passkeys[0].rp_id, "example.com");
        assert_eq!(passkeys[0].username.as_deref(), Some("alice"));
        assert_eq!(passkeys[0].algorithm, -7);
        assert_eq!(passkeys[0].sign_count, 0);
        assert_eq!(passkeys[0].credential_id, hex_encode(credential_id));
        assert!(!created.contains("private"));

        let get_request = get_options(
            "assert-challenge",
            "example.com",
            &[created_json["id"].as_str().unwrap().to_owned()],
        );
        let asserted = vault
            .webauthn_get("https://login.example.com/login", &get_request, 2_000)
            .unwrap();
        let asserted_json: serde_json::Value = serde_json::from_str(&asserted).unwrap();
        assert_eq!(asserted_json["id"], created_json["id"]);
        let response = &asserted_json["response"];
        let response_auth_data =
            b64url_decode(response["authenticatorData"].as_str().unwrap()).unwrap();
        assert_eq!(
            &response_auth_data[..32],
            Sha256::digest(b"example.com").as_slice()
        );
        assert_eq!(response_auth_data[32] & 0x05, 0x01);
        assert_eq!(&response_auth_data[33..37], &1u32.to_be_bytes());
        let client_data = b64url_decode(response["clientDataJSON"].as_str().unwrap()).unwrap();
        let client_value: serde_json::Value = serde_json::from_slice(&client_data).unwrap();
        assert_eq!(client_value["type"], "webauthn.get");
        assert_eq!(client_value["origin"], "https://login.example.com");
        assert_eq!(
            client_value["challenge"],
            b64url_encode(b"assert-challenge")
        );
        assert_eq!(client_value["crossOrigin"], false);
        let signature_bytes = b64url_decode(response["signature"].as_str().unwrap()).unwrap();
        let signature = VerifySignature::from_der(&signature_bytes).unwrap();
        let mut signed = response_auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        verifying_key.verify(&signed, &signature).unwrap();
        assert_eq!(response["userHandle"], b64url_encode(b"user-handle-1"));
        assert_eq!(vault.list_passkeys().unwrap()[0].sign_count, 1);

        // Second assertion increments the counter and signs the new authData.
        let asserted2 = vault
            .webauthn_get("https://example.com/", &get_request, 3_000)
            .unwrap();
        let json2: serde_json::Value = serde_json::from_str(&asserted2).unwrap();
        let auth_data2 =
            b64url_decode(json2["response"]["authenticatorData"].as_str().unwrap()).unwrap();
        assert_eq!(&auth_data2[33..37], &2u32.to_be_bytes());
        let client_data2 =
            b64url_decode(json2["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
        let sig2 = VerifySignature::from_der(
            &b64url_decode(json2["response"]["signature"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let mut signed2 = auth_data2.clone();
        signed2.extend_from_slice(&Sha256::digest(&client_data2));
        verifying_key.verify(&signed2, &sig2).unwrap();
        assert_eq!(vault.list_passkeys().unwrap()[0].sign_count, 2);
    }

    #[test]
    fn webauthn_rejects_wrong_origin_algorithm_and_unknown_credentials() {
        let (mut vault, _) = test_vault();
        let created = vault
            .webauthn_create(
                "https://login.example.com/",
                &create_options("c1", "example.com", -7),
                1,
            )
            .unwrap();
        let created_json: serde_json::Value = serde_json::from_str(&created).unwrap();
        let credential_id = created_json["id"].as_str().unwrap().to_owned();

        // Wrong host, insecure http, RP mismatch and missing allow-list match.
        let get_request = get_options("c2", "example.com", std::slice::from_ref(&credential_id));
        assert!(
            vault
                .webauthn_get("https://evil.example.org/", &get_request, 2)
                .is_err()
        );
        assert!(
            vault
                .webauthn_get("http://login.example.com/", &get_request, 2)
                .is_err()
        );
        assert!(
            vault
                .webauthn_get(
                    "https://login.example.com/",
                    &get_options("c2", "other.example", std::slice::from_ref(&credential_id)),
                    2
                )
                .is_err()
        );
        assert!(
            vault
                .webauthn_get(
                    "https://login.example.com/",
                    &get_options("c2", "example.com", &["AAAA".to_owned()]),
                    2
                )
                .is_err()
        );
        assert!(
            vault
                .webauthn_get(
                    "http://localhost:8080/",
                    &get_options("c2", "localhost", std::slice::from_ref(&credential_id)),
                    2
                )
                .is_err()
        );

        // Duplicate excluded credential and unsupported algorithms fail closed.
        let duplicate = serde_json::json!({
            "rp": {"name": "Example", "id": "example.com"},
            "user": {"id": b64url_encode(b"user"), "name": "alice"},
            "challenge": b64url_encode(b"c3"),
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "excludeCredentials": [{"type": "public-key", "id": credential_id}]
        })
        .to_string();
        assert!(
            vault
                .webauthn_create("https://login.example.com/", &duplicate, 3)
                .is_err()
        );
        assert!(
            vault
                .webauthn_create(
                    "https://login.example.com/",
                    &create_options("c4", "example.com", -8),
                    3
                )
                .is_err()
        );
        assert!(
            vault
                .webauthn_get("https://login.example.com/", "not-json", 3)
                .is_err()
        );

        // HTTP localhost is a secure WebAuthn origin and can create a passkey.
        let local = vault
            .webauthn_create(
                "http://localhost:8080/",
                &create_options("c5", "localhost", -7),
                4,
            )
            .unwrap();
        assert!(local.contains("public-key"));
        assert_eq!(vault.list_passkeys().unwrap().len(), 2);
    }
}
