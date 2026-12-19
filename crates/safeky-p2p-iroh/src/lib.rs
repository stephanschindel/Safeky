// SPDX-License-Identifier: GPL-3.0-or-later
//! `iroh` transport adapter for `safeky-p2p`.
//!
//! Production preset: no `N0` preset and no public n0 relay/DNS dependency.
//! Endpoints use `presets::Minimal` with either relays disabled (LAN/direct) or
//! a configurable list of relay URLs (self-hosted or custom relays), plus
//! optional mDNS LAN address discovery on a dedicated service name.
//!
//! The adapter exposes two ALPNs:
//! - `safeky-sync/1`: authenticated bundle exchange with device-list updates,
//!   stale-epoch key grants and snapshots.
//! - `safeky-pair/1`: interactive pairing (offer exchange, SAS confirmation on
//!   both devices, one-time pairing bundle).
//!
//! All vault payloads are already end-to-end encrypted and signed by
//! `safeky-p2p`; the transport only moves ciphertext.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::{
    Endpoint, RelayMode, TransportAddr,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
    tls::CaTlsConfig,
};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use n0_error::{Result, StdResultExt, anyerr};
use safeky_crypto::aead::SymmetricKey;
use safeky_p2p::{
    DeviceId, DeviceIdentity, DeviceList, EpochKeyGrant, PairedVault, PairingBundle, PairingOffer,
    SyncNode, pairing_offer_commitment, pairing_sas,
};
use tokio::sync::Mutex;

pub use iroh::{EndpointAddr, EndpointId};

/// Parse address hints (`ip:host:port` or `relay:https://...`) into an
/// [`EndpointAddr`] for a given endpoint id.
pub fn endpoint_addr_from_hints(endpoint_id: &str, hints: &[String]) -> Result<EndpointAddr> {
    let id: EndpointId = endpoint_id
        .parse()
        .map_err(|err| anyerr!("invalid endpoint id: {err}"))?;
    let mut addrs = Vec::new();
    for hint in hints {
        if let Some(ip) = hint.strip_prefix("ip:") {
            let socket = ip
                .parse()
                .map_err(|err| anyerr!("invalid ip address hint: {err}"))?;
            addrs.push(TransportAddr::Ip(socket));
        } else if let Some(relay) = hint.strip_prefix("relay:") {
            let url: iroh::RelayUrl = relay
                .parse()
                .map_err(|err| anyerr!("invalid relay hint: {err}"))?;
            addrs.push(TransportAddr::Relay(url));
        } else if hint.is_empty() {
            continue;
        } else {
            return Err(anyerr!(
                "invalid address hint {hint:?}; expected ip:<addr> or relay:<url>"
            ));
        }
    }
    Ok(EndpointAddr::from_parts(id, addrs))
}

/// Serialize an endpoint address into stable `ip:`/`relay:` hints.
pub fn endpoint_addr_hints(addr: &EndpointAddr) -> Vec<String> {
    let mut hints = Vec::new();
    for transport in &addr.addrs {
        match transport {
            TransportAddr::Ip(socket) => hints.push(format!("ip:{socket}")),
            TransportAddr::Relay(url) => hints.push(format!("relay:{url}")),
            _ => {}
        }
    }
    hints
}

/// Stable iroh endpoint id string for a persisted 32-byte transport key.
pub fn endpoint_id_for_key(transport_key: [u8; 32]) -> String {
    iroh::SecretKey::from_bytes(&transport_key)
        .public()
        .to_string()
}

const ALPN_SYNC: &[u8] = b"safeky-sync/1";
const ALPN_PAIR: &[u8] = b"safeky-pair/1";
const MAX_MESSAGE_BYTES: usize = 96 * 1024 * 1024;
const MAX_FRAME_FIELDS: usize = 8;
const MAX_INVITE_BYTES: usize = 64 * 1024;
const MAX_INVITE_ADDRS: usize = 16;
const MAX_SYNC_ROUNDS: usize = 4;
const INVITE_PREFIX: &str = "safeky-invite-v1";
const MDNS_SERVICE: &str = "safeky-sync";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Endpoint configuration (production preset)
// ---------------------------------------------------------------------------

/// Address discovery mode for an endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiscoveryMode {
    /// No discovery; peers are addressed by explicit hints or endpoint id with
    /// a pre-configured lookup.
    #[default]
    None,
    /// LAN discovery via mDNS on the dedicated `safeky-sync` service name.
    Mdns,
}

/// Transport endpoint configuration. Never selects the n0 preset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointConfig {
    relay_urls: Vec<String>,
    discovery: DiscoveryMode,
}

impl Default for EndpointConfig {
    fn default() -> Self {
        Self::lan()
    }
}

impl EndpointConfig {
    /// LAN/direct preset: relay disabled, mDNS discovery enabled.
    pub fn lan() -> Self {
        Self {
            relay_urls: Vec::new(),
            discovery: DiscoveryMode::Mdns,
        }
    }

    /// Direct-only preset without discovery (tests, explicit addresses).
    pub fn local_only() -> Self {
        Self {
            relay_urls: Vec::new(),
            discovery: DiscoveryMode::None,
        }
    }

    /// Production preset with one or more self-hosted/custom relay URLs for
    /// NAT traversal fallback. Validates URLs early.
    pub fn with_relays<I, S>(relays: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut relay_urls = Vec::new();
        for relay in relays {
            let url = relay.into();
            let parsed: iroh::RelayUrl = url
                .parse()
                .map_err(|err| anyerr!("invalid relay URL {url:?}: {err}"))?;
            relay_urls.push(parsed.to_string());
        }
        if relay_urls.len() > 8 {
            return Err(anyerr!("too many relay URLs (max 8)"));
        }
        Ok(Self {
            relay_urls,
            discovery: DiscoveryMode::Mdns,
        })
    }

    /// Add an mDNS discovery toggle to an existing configuration.
    pub fn with_discovery(mut self, discovery: DiscoveryMode) -> Self {
        self.discovery = discovery;
        self
    }

    pub fn relay_urls(&self) -> &[String] {
        &self.relay_urls
    }

    pub fn discovery(&self) -> DiscoveryMode {
        self.discovery
    }

    fn relay_mode(&self) -> Result<RelayMode> {
        if self.relay_urls.is_empty() {
            return Ok(RelayMode::Disabled);
        }
        let mut parsed = Vec::with_capacity(self.relay_urls.len());
        for url in &self.relay_urls {
            let relay: iroh::RelayUrl = url
                .parse()
                .map_err(|err| anyerr!("invalid relay URL {url:?}: {err}"))?;
            parsed.push(relay);
        }
        Ok(RelayMode::custom(parsed))
    }
}

fn build_endpoint(
    config: &EndpointConfig,
    relay_override: Option<RelayMode>,
    ca: Option<CaTlsConfig>,
    force_relay_only: bool,
    transport_key: Option<[u8; 32]>,
) -> impl std::future::Future<Output = Result<Endpoint>> {
    let relay_mode = relay_override
        .clone()
        .map(Ok)
        .unwrap_or_else(|| config.relay_mode());
    let config = config.clone();
    async move {
        let mut builder = Endpoint::builder(presets::Minimal);
        if force_relay_only {
            builder = builder.clear_ip_transports();
        }
        if let Some(ca) = ca {
            builder = builder.ca_tls_config(ca);
        }
        if let Some(key) = transport_key {
            builder = builder.secret_key(iroh::SecretKey::from_bytes(&key));
        }
        builder = builder.relay_mode(relay_mode?);
        if config.discovery == DiscoveryMode::Mdns {
            builder =
                builder.address_lookup(MdnsAddressLookup::builder().service_name(MDNS_SERVICE));
        }
        Ok(builder.bind().await?)
    }
}

// ---------------------------------------------------------------------------
// Framing helpers
// ---------------------------------------------------------------------------

fn encode_frame(kind: u8, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + fields.iter().map(|f| 4 + f.len()).sum::<usize>());
    out.push(kind);
    for field in fields {
        let len = u32::try_from(field.len()).expect("frame field fits u32");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn parse_frame(bytes: &[u8]) -> Result<(u8, Vec<&[u8]>)> {
    let Some((&kind, mut rest)) = bytes.split_first() else {
        return Err(anyerr!("empty frame"));
    };
    let mut fields = Vec::new();
    while !rest.is_empty() {
        if fields.len() >= MAX_FRAME_FIELDS {
            return Err(anyerr!("frame has too many fields"));
        }
        if rest.len() < 4 {
            return Err(anyerr!("truncated frame length"));
        }
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        rest = &rest[4..];
        if rest.len() < len {
            return Err(anyerr!("truncated frame field"));
        }
        fields.push(&rest[..len]);
        rest = &rest[len..];
    }
    Ok((kind, fields))
}

fn error_frame(message: &str) -> Vec<u8> {
    encode_frame(1, &[message.as_bytes()])
}

fn parse_address_hint_lines(bytes: &[u8]) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(16)
        .map(str::to_owned)
        .collect()
}

fn parse_hex(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(anyerr!("invalid hex length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).map_err(|_| anyerr!("invalid hex"))?;
        out.push(u8::from_str_radix(pair, 16).map_err(|_| anyerr!("invalid hex"))?);
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

// ---------------------------------------------------------------------------
// Pairing invite (text/QR/file form)
// ---------------------------------------------------------------------------

/// Pairing invitation: signed offer plus transport address hints. Encodes to a
/// text block suitable for a QR code or invite file.
#[derive(Clone, Debug)]
pub struct PairingInvite {
    offer: PairingOffer,
    addr: EndpointAddr,
}

impl PairingInvite {
    pub fn offer(&self) -> &PairingOffer {
        &self.offer
    }

    pub fn addr(&self) -> &EndpointAddr {
        &self.addr
    }

    pub fn encode(&self) -> Result<String> {
        let offer_hex = to_hex(&self.offer.to_bytes().anyerr()?);
        let mut lines = vec![
            INVITE_PREFIX.to_owned(),
            format!("offer:{offer_hex}"),
            format!("endpoint:{}", self.addr.id),
        ];
        for transport in &self.addr.addrs {
            match transport {
                TransportAddr::Ip(socket) => lines.push(format!("addr:ip:{socket}")),
                TransportAddr::Relay(url) => lines.push(format!("addr:relay:{url}")),
                _ => {}
            }
        }
        Ok(lines.join("\n"))
    }

    pub fn decode(text: &str) -> Result<Self> {
        if text.len() > MAX_INVITE_BYTES {
            return Err(anyerr!("pairing invite exceeds size limit"));
        }
        let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        let Some(header) = lines.next() else {
            return Err(anyerr!("empty pairing invite"));
        };
        if header != INVITE_PREFIX {
            return Err(anyerr!("unsupported pairing invite format"));
        }
        let mut offer = None;
        let mut endpoint_id = None;
        let mut addrs = Vec::new();
        for line in lines {
            let Some((key, value)) = line.split_once(':') else {
                return Err(anyerr!("malformed pairing invite line"));
            };
            match key {
                "offer" => {
                    if offer.is_some() {
                        return Err(anyerr!("duplicate offer in pairing invite"));
                    }
                    let bytes = parse_hex(value)?;
                    offer = Some(PairingOffer::from_bytes(&bytes).anyerr()?);
                }
                "endpoint" => {
                    if endpoint_id.is_some() {
                        return Err(anyerr!("duplicate endpoint in pairing invite"));
                    }
                    endpoint_id = Some(
                        value
                            .parse::<EndpointId>()
                            .map_err(|err| anyerr!("invalid endpoint id: {err}"))?,
                    );
                }
                "addr" => {
                    if addrs.len() >= MAX_INVITE_ADDRS {
                        return Err(anyerr!("too many address hints in pairing invite"));
                    }
                    if let Some(ip) = value.strip_prefix("ip:") {
                        let socket = ip
                            .parse()
                            .map_err(|err| anyerr!("invalid ip address: {err}"))?;
                        addrs.push(TransportAddr::Ip(socket));
                    } else if let Some(url) = value.strip_prefix("relay:") {
                        let relay: iroh::RelayUrl = url
                            .parse()
                            .map_err(|err| anyerr!("invalid relay URL: {err}"))?;
                        addrs.push(TransportAddr::Relay(relay));
                    } else {
                        return Err(anyerr!("unsupported address hint in pairing invite"));
                    }
                }
                _ => return Err(anyerr!("unknown field in pairing invite")),
            }
        }
        let offer = offer.ok_or_else(|| anyerr!("pairing invite has no offer"))?;
        offer.verify().anyerr()?;
        let endpoint_id = endpoint_id.ok_or_else(|| anyerr!("pairing invite has no endpoint"))?;
        Ok(Self {
            offer,
            addr: EndpointAddr::from_parts(endpoint_id, addrs),
        })
    }
}

// ---------------------------------------------------------------------------
// Internal state and handlers
// ---------------------------------------------------------------------------

struct PairingSession {
    inviter_offer: PairingOffer,
    inviter_commit: [u8; 64],
    joiner_commit: Option<[u8; 64]>,
    joiner_offer: Option<PairingOffer>,
    sas: Option<String>,
    confirmed: bool,
    bundle: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct LearnedPeer {
    endpoint_id: EndpointId,
    addresses: Vec<String>,
}

struct HandlerState {
    node: Option<SyncNode>,
    pairing: Option<PairingSession>,
    learned_peers: BTreeMap<DeviceId, LearnedPeer>,
}

impl HandlerState {
    fn node(&self) -> Result<&SyncNode> {
        self.node
            .as_ref()
            .ok_or_else(|| anyerr!("sync node is unavailable"))
    }

    fn node_mut(&mut self) -> Result<&mut SyncNode> {
        self.node
            .as_mut()
            .ok_or_else(|| anyerr!("sync node is unavailable"))
    }
}

/// Public view of a pending pairing after the joiner offered its keys. The
/// inviter UI displays `sas` and calls [`IrohSyncNode::confirm_pairing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPairingInfo {
    pub inviter_device: DeviceId,
    pub joiner_device: DeviceId,
    pub joiner_name: String,
    pub sas: String,
}

#[derive(Clone)]
struct SyncHandler {
    state: Arc<Mutex<HandlerState>>,
}

impl std::fmt::Debug for SyncHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SyncHandler")
    }
}

#[derive(Clone)]
struct PairHandler {
    state: Arc<Mutex<HandlerState>>,
}

impl std::fmt::Debug for PairHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairHandler")
    }
}

impl ProtocolHandler for SyncHandler {
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        let Ok((mut send, mut recv)) = connection.accept_bi().await else {
            return Ok(());
        };
        let Ok(request) = recv.read_to_end(MAX_MESSAGE_BYTES).await else {
            return Ok(());
        };
        let remote = Some(connection.remote_id());
        let response = match handle_sync_frame(&self.state, &request, remote).await {
            Ok(response) => response,
            Err(err) => error_frame(&err.to_string()),
        };
        let _ = send.write_all(&response).await;
        let _ = send.finish();
        connection.closed().await;
        Ok(())
    }
}

impl ProtocolHandler for PairHandler {
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        let Ok((mut send, mut recv)) = connection.accept_bi().await else {
            return Ok(());
        };
        let Ok(request) = recv.read_to_end(MAX_MESSAGE_BYTES).await else {
            return Ok(());
        };
        let response = match handle_pair_frame(&self.state, &request).await {
            Ok(response) => response,
            Err(err) => error_frame(&err.to_string()),
        };
        let _ = send.write_all(&response).await;
        let _ = send.finish();
        connection.closed().await;
        Ok(())
    }
}

fn apply_incoming_list(node: &mut SyncNode, list_bytes: &[u8]) -> Result<()> {
    let list = DeviceList::from_bytes(list_bytes).anyerr()?;
    if list.vault_id() != node.vault_id() {
        return Err(anyerr!("device list belongs to a different vault"));
    }
    if list.revision() > node.device_list().revision() {
        node.apply_device_list(&list).anyerr()?;
    } else if list.revision() == node.device_list().revision()
        && list.digest().anyerr()? != node.device_list().digest().anyerr()?
    {
        return Err(anyerr!("device list fork at the same revision"));
    }
    Ok(())
}

fn sync_response(node: &SyncNode) -> Result<Vec<u8>> {
    let list = node.device_list().to_bytes().anyerr()?;
    let bundle = node.export_bundle().anyerr()?;
    Ok(encode_frame(0, &[&list, &bundle]))
}

fn key_update_response(node: &SyncNode, recipient: DeviceId) -> Result<Vec<u8>> {
    let list = node.device_list().to_bytes().anyerr()?;
    let grant = node
        .key_grant_for(recipient)
        .anyerr()?
        .to_bytes()
        .anyerr()?;
    let snapshot = node.export_bundle().anyerr()?;
    Ok(encode_frame(2, &[&list, &grant, &snapshot]))
}

async fn handle_sync_frame(
    state: &Arc<Mutex<HandlerState>>,
    request: &[u8],
    remote: Option<EndpointId>,
) -> Result<Vec<u8>> {
    let (kind, fields) = parse_frame(request)?;
    let mut guard = state.lock().await;
    match kind {
        0 => {
            if fields.len() != 2 && fields.len() != 3 {
                return Err(anyerr!("sync request must carry device list and bundle"));
            }
            let hints = fields
                .get(2)
                .map(|bytes| parse_address_hint_lines(bytes))
                .unwrap_or_default();
            let node = guard.node_mut()?;
            apply_incoming_list(node, fields[0])?;
            let bundle = fields[1];
            let header = node.verify_bundle_from_peer(bundle).anyerr()?;
            let result = if header.epoch == node.epoch() {
                node.import_bundle_from_peer(bundle).anyerr()?;
                sync_response(node)
            } else if header.epoch < node.epoch() {
                // Sender is active but stale: send new list, grant, snapshot.
                key_update_response(node, header.sender)
            } else {
                // We are behind: ask the sender to push list, grant, snapshot.
                Ok(encode_frame(3, &[&node.device_id()]))
            };
            if result.is_ok()
                && let Some(remote) = remote
            {
                guard.learned_peers.insert(
                    header.sender,
                    LearnedPeer {
                        endpoint_id: remote,
                        addresses: hints,
                    },
                );
            }
            result
        }
        1 => {
            if fields.len() != 3 && fields.len() != 4 {
                return Err(anyerr!(
                    "key update request must carry device list, grant and snapshot"
                ));
            }
            let hints = fields
                .get(3)
                .map(|bytes| parse_address_hint_lines(bytes))
                .unwrap_or_default();
            let (sender, response) = {
                let node = guard.node_mut()?;
                let list = DeviceList::from_bytes(fields[0]).anyerr()?;
                let grant = EpochKeyGrant::from_bytes(fields[1]).anyerr()?;
                let sender = grant.sender();
                node.apply_epoch_update(&list, &grant, fields[2]).anyerr()?;
                (sender, sync_response(node))
            };
            if let Some(remote) = remote {
                guard.learned_peers.insert(
                    sender,
                    LearnedPeer {
                        endpoint_id: remote,
                        addresses: hints,
                    },
                );
            }
            response
        }
        _ => Err(anyerr!("unknown sync frame type {kind}")),
    }
}

async fn handle_pair_frame(state: &Arc<Mutex<HandlerState>>, request: &[u8]) -> Result<Vec<u8>> {
    let (kind, fields) = parse_frame(request)?;
    let mut guard = state.lock().await;
    match kind {
        // 0: commit exchange. The joiner commits to its offer before either
        // side reveals its offer; this prevents SAS grinding.
        0 => {
            if fields.len() != 1 || fields[0].len() != 64 {
                return Err(anyerr!("pair commit must carry one 64-byte commitment"));
            }
            let mut joiner_commit = [0u8; 64];
            joiner_commit.copy_from_slice(fields[0]);
            let node_public = guard.node()?.public_identity();
            let Some(session) = guard.pairing.as_mut() else {
                return Err(anyerr!("no pairing invitation is active"));
            };
            if session.inviter_offer.is_expired(now_secs()) {
                return Err(anyerr!("pairing invitation is expired"));
            }
            if session.inviter_offer.identity != node_public {
                return Err(anyerr!("pairing session is inconsistent"));
            }
            if let Some(existing) = session.joiner_commit {
                if existing != joiner_commit {
                    return Err(anyerr!("pairing already in progress with another device"));
                }
            } else {
                session.joiner_commit = Some(joiner_commit);
            }
            Ok(encode_frame(0, &[&session.inviter_commit]))
        }
        // 1: offer reveal after commitment exchange.
        1 => {
            if fields.len() != 1 {
                return Err(anyerr!("pair reveal must carry one offer"));
            }
            let joiner_offer = PairingOffer::from_bytes(fields[0]).anyerr()?;
            if joiner_offer.is_expired(now_secs()) {
                return Err(anyerr!("joiner pairing offer is expired"));
            }
            let node_public = guard.node()?.public_identity();
            let Some(session) = guard.pairing.as_mut() else {
                return Err(anyerr!("no pairing invitation is active"));
            };
            if session.inviter_offer.is_expired(now_secs()) {
                return Err(anyerr!("pairing invitation is expired"));
            }
            if session.inviter_offer.identity != node_public {
                return Err(anyerr!("pairing session is inconsistent"));
            }
            let Some(expected_commit) = session.joiner_commit else {
                return Err(anyerr!("pairing commitment has not been received"));
            };
            let actual_commit = pairing_offer_commitment(&joiner_offer).anyerr()?;
            if actual_commit != expected_commit {
                return Err(anyerr!("joiner offer does not match its commitment"));
            }
            if joiner_offer.identity.device_id() == node_public.device_id() {
                return Err(anyerr!("cannot pair a device with itself"));
            }
            if let Some(existing) = &session.joiner_offer {
                if existing != &joiner_offer {
                    return Err(anyerr!("pairing already in progress with another device"));
                }
            } else {
                let sas = pairing_sas(&session.inviter_offer, &joiner_offer).anyerr()?;
                session.joiner_offer = Some(joiner_offer);
                session.sas = Some(sas);
            }
            let inviter_offer_bytes = session.inviter_offer.to_bytes().anyerr()?;
            Ok(encode_frame(0, &[&inviter_offer_bytes]))
        }
        // 2: one-time bundle fetch after the inviter confirmed the SAS.
        2 => {
            if fields.len() != 1 {
                return Err(anyerr!("pair fetch must carry one offer"));
            }
            let joiner_offer = PairingOffer::from_bytes(fields[0]).anyerr()?;
            let Some(session) = guard.pairing.as_mut() else {
                return Err(anyerr!("no pairing invitation is active"));
            };
            if session.inviter_offer.is_expired(now_secs())
                || session
                    .joiner_offer
                    .as_ref()
                    .is_some_and(|offer| offer.is_expired(now_secs()))
            {
                return Err(anyerr!("pairing offers are expired"));
            }
            let Some(existing) = &session.joiner_offer else {
                return Err(anyerr!("pairing has not been started by the joiner"));
            };
            if existing != &joiner_offer {
                return Err(anyerr!("pairing offer mismatch"));
            }
            if !session.confirmed {
                return Err(anyerr!("pairing was not confirmed on the inviter device"));
            }
            let Some(bundle) = session.bundle.take() else {
                return Err(anyerr!("pairing bundle is not available"));
            };
            // One-time invitation: drop the session after release.
            guard.pairing = None;
            Ok(encode_frame(0, &[&bundle]))
        }
        _ => Err(anyerr!("unknown pair frame type {kind}")),
    }
}

// ---------------------------------------------------------------------------
// IrohSyncNode
// ---------------------------------------------------------------------------

/// Sync node bound to an iroh endpoint with sync and pairing handlers.
pub struct IrohSyncNode {
    router: Router,
    state: Arc<Mutex<HandlerState>>,
    config: EndpointConfig,
}

#[derive(Clone, Default)]
struct BindOverrides {
    relay_mode: Option<RelayMode>,
    ca: Option<CaTlsConfig>,
    force_relay_only: bool,
    transport_key: Option<[u8; 32]>,
}

impl IrohSyncNode {
    /// Bind an endpoint using the production/custom endpoint configuration.
    pub async fn bind(node: SyncNode, config: EndpointConfig) -> Result<Self> {
        Self::bind_internal(node, config, BindOverrides::default()).await
    }

    /// Bind with a persistent 32-byte transport key so the iroh endpoint id
    /// stays stable across restarts (needed for peer hints and mDNS discovery).
    pub async fn bind_with_key(
        node: SyncNode,
        config: EndpointConfig,
        transport_key: [u8; 32],
    ) -> Result<Self> {
        Self::bind_internal(
            node,
            config,
            BindOverrides {
                transport_key: Some(transport_key),
                ..BindOverrides::default()
            },
        )
        .await
    }

    async fn bind_internal(
        node: SyncNode,
        config: EndpointConfig,
        overrides: BindOverrides,
    ) -> Result<Self> {
        let endpoint = build_endpoint(
            &config,
            overrides.relay_mode,
            overrides.ca,
            overrides.force_relay_only,
            overrides.transport_key,
        )
        .await?;
        let state = Arc::new(Mutex::new(HandlerState {
            node: Some(node),
            pairing: None,
            learned_peers: BTreeMap::new(),
        }));
        let router = Router::builder(endpoint)
            .accept(
                ALPN_SYNC,
                SyncHandler {
                    state: state.clone(),
                },
            )
            .accept(
                ALPN_PAIR,
                PairHandler {
                    state: state.clone(),
                },
            )
            .spawn();
        Ok(Self {
            router,
            state,
            config,
        })
    }

    pub fn addr(&self) -> EndpointAddr {
        self.router.endpoint().addr()
    }

    pub fn endpoint_id(&self) -> EndpointId {
        self.router.endpoint().id()
    }

    pub fn config(&self) -> &EndpointConfig {
        &self.config
    }

    /// Wait until a configured relay connection is online (custom relays).
    pub async fn wait_online(&self) {
        self.router.endpoint().online().await;
    }

    /// Run a synchronous action against the local sync node under the state
    /// lock.
    pub async fn with_node<R>(
        &self,
        action: impl FnOnce(&mut SyncNode) -> std::result::Result<R, safeky_p2p::P2pError>,
    ) -> Result<R> {
        let mut guard = self.state.lock().await;
        action(guard.node_mut()?).anyerr()
    }

    pub async fn item_count(&self) -> usize {
        self.state
            .lock()
            .await
            .node()
            .map(|node| node.item_count())
            .unwrap_or(0)
    }

    pub async fn epoch(&self) -> u64 {
        self.state
            .lock()
            .await
            .node()
            .map(|node| node.epoch())
            .unwrap_or(0)
    }

    pub async fn device_list(&self) -> DeviceList {
        self.state
            .lock()
            .await
            .node()
            .expect("sync node is available while endpoint is running")
            .device_list()
            .clone()
    }

    /// Endpoint id and address hints most recently observed for a device
    /// during an accepted sync.
    pub async fn learned_peer(&self, device_id: &DeviceId) -> Option<(EndpointId, Vec<String>)> {
        self.state
            .lock()
            .await
            .learned_peers
            .get(device_id)
            .map(|peer| (peer.endpoint_id, peer.addresses.clone()))
    }

    /// Endpoint id most recently observed for a device during an accepted sync.
    pub async fn learned_endpoint(&self, device_id: &DeviceId) -> Option<EndpointId> {
        self.learned_peer(device_id)
            .await
            .map(|(endpoint_id, _)| endpoint_id)
    }

    /// Shut down the endpoint and return ownership of the sync node.
    pub async fn shutdown_into_node(self) -> Result<SyncNode> {
        let Self { router, state, .. } = self;
        router.shutdown().await.anyerr()?;
        let mut guard = state.lock().await;
        guard
            .node
            .take()
            .ok_or_else(|| anyerr!("sync node was already taken"))
    }

    /// Create a one-time pairing invitation bound to this endpoint's current
    /// address. Only one pairing session can be active at a time.
    pub async fn create_pairing_invite(&self, expires_at: u64) -> Result<PairingInvite> {
        let mut guard = self.state.lock().await;
        if let Some(session) = &guard.pairing
            && !session.inviter_offer.is_expired(now_secs())
        {
            return Err(anyerr!("a pairing session is already active"));
        }
        let offer = guard
            .node()?
            .create_pairing_offer(expires_at, self.config.relay_urls().to_vec())
            .anyerr()?;
        let inviter_commit = pairing_offer_commitment(&offer).anyerr()?;
        guard.pairing = Some(PairingSession {
            inviter_offer: offer.clone(),
            inviter_commit,
            joiner_commit: None,
            joiner_offer: None,
            sas: None,
            confirmed: false,
            bundle: None,
        });
        Ok(PairingInvite {
            offer,
            addr: self.addr(),
        })
    }

    /// Return pending pairing details once the joiner's offer has arrived.
    pub async fn pending_pairing(&self) -> Result<Option<PendingPairingInfo>> {
        let guard = self.state.lock().await;
        let Some(session) = &guard.pairing else {
            return Ok(None);
        };
        let Some(joiner_offer) = &session.joiner_offer else {
            return Ok(None);
        };
        let Some(sas) = &session.sas else {
            return Ok(None);
        };
        Ok(Some(PendingPairingInfo {
            inviter_device: session.inviter_offer.identity.device_id(),
            joiner_device: joiner_offer.identity.device_id(),
            joiner_name: joiner_offer.device_name.clone(),
            sas: sas.clone(),
        }))
    }

    /// Confirm the displayed SAS on the inviter device and prepare the signed
    /// pairing bundle. A wrong SAS leaves the session unconfirmed.
    pub async fn confirm_pairing(&self, sas: &str) -> Result<()> {
        let mut guard = self.state.lock().await;
        let (inviter_offer, joiner_offer, expected_sas) = {
            let Some(session) = &guard.pairing else {
                return Err(anyerr!("no pairing session is active"));
            };
            let Some(joiner_offer) = &session.joiner_offer else {
                return Err(anyerr!("joiner has not offered its keys yet"));
            };
            let Some(expected_sas) = &session.sas else {
                return Err(anyerr!("pairing SAS is not ready"));
            };
            if session.inviter_offer.is_expired(now_secs()) || joiner_offer.is_expired(now_secs()) {
                return Err(anyerr!("pairing offers are expired"));
            }
            (
                session.inviter_offer.clone(),
                joiner_offer.clone(),
                expected_sas.clone(),
            )
        };
        if expected_sas != sas {
            return Err(anyerr!("SAS mismatch; pairing not confirmed"));
        }
        let bundle = guard
            .node_mut()?
            .accept_joiner(&inviter_offer, &joiner_offer)
            .anyerr()?;
        let bundle_bytes = bundle.to_bytes().anyerr()?;
        if let Some(session) = guard.pairing.as_mut() {
            session.confirmed = true;
            session.bundle = Some(bundle_bytes);
        }
        Ok(())
    }

    /// Cancel the current pairing session.
    pub async fn cancel_pairing(&self) {
        self.state.lock().await.pairing = None;
    }

    async fn rpc(&self, addr: EndpointAddr, alpn: &[u8], request: &[u8]) -> Result<Vec<u8>> {
        let endpoint = self.router.endpoint();
        let conn = endpoint.connect(addr, alpn).await.anyerr()?;
        let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
        send.write_all(request).await.anyerr()?;
        send.finish().anyerr()?;
        let response = recv.read_to_end(MAX_MESSAGE_BYTES).await.anyerr()?;
        conn.close(0u32.into(), b"bye");
        Ok(response)
    }

    /// Send our device list and bundle to a peer, process list updates, stale
    /// epoch key grants/snapshots and errors, then merge the peer's bundle.
    pub async fn sync_with(&self, peer: EndpointAddr) -> Result<()> {
        let mut rounds = 0usize;
        loop {
            rounds += 1;
            if rounds > MAX_SYNC_ROUNDS {
                return Err(anyerr!(
                    "sync did not converge within {MAX_SYNC_ROUNDS} rounds"
                ));
            }
            let (list_bytes, bundle_bytes) = {
                let guard = self.state.lock().await;
                let node = guard.node()?;
                (
                    node.device_list().to_bytes().anyerr()?,
                    node.export_bundle().anyerr()?,
                )
            };
            let own_hints = endpoint_addr_hints(&self.addr()).join("\n");
            let request = encode_frame(0, &[&list_bytes, &bundle_bytes, own_hints.as_bytes()]);
            let response = self.rpc(peer.clone(), ALPN_SYNC, &request).await?;
            let (kind, fields) = parse_frame(&response)?;
            match kind {
                0 => {
                    if fields.len() != 2 {
                        return Err(anyerr!("sync response is malformed"));
                    }
                    let mut guard = self.state.lock().await;
                    let node = guard.node_mut()?;
                    apply_incoming_list(node, fields[0])?;
                    node.import_bundle_from_peer(fields[1]).anyerr()?;
                    return Ok(());
                }
                1 => {
                    let message = fields
                        .first()
                        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                        .unwrap_or_else(|| "unknown peer error".into());
                    return Err(anyerr!("peer rejected sync: {message}"));
                }
                2 => {
                    if fields.len() != 3 {
                        return Err(anyerr!("key update response is malformed"));
                    }
                    let mut guard = self.state.lock().await;
                    let list = DeviceList::from_bytes(fields[0]).anyerr()?;
                    let grant = EpochKeyGrant::from_bytes(fields[1]).anyerr()?;
                    guard
                        .node_mut()?
                        .apply_epoch_update(&list, &grant, fields[2])
                        .anyerr()?;
                    // Retry so the peer receives our (new-epoch) bundle too.
                }
                3 => {
                    if fields.len() != 1 || fields[0].len() != 16 {
                        return Err(anyerr!("stale epoch response is malformed"));
                    }
                    let mut peer_id = [0u8; 16];
                    peer_id.copy_from_slice(fields[0]);
                    let (list_bytes, grant_bytes, snapshot) = {
                        let guard = self.state.lock().await;
                        let node = guard.node()?;
                        (
                            node.device_list().to_bytes().anyerr()?,
                            node.key_grant_for(peer_id).anyerr()?.to_bytes().anyerr()?,
                            node.export_bundle().anyerr()?,
                        )
                    };
                    let own_hints = endpoint_addr_hints(&self.addr()).join("\n");
                    let request = encode_frame(
                        1,
                        &[&list_bytes, &grant_bytes, &snapshot, own_hints.as_bytes()],
                    );
                    let response = self.rpc(peer.clone(), ALPN_SYNC, &request).await?;
                    let (kind, fields) = parse_frame(&response)?;
                    match kind {
                        0 if fields.len() == 2 => {
                            let mut guard = self.state.lock().await;
                            let node = guard.node_mut()?;
                            apply_incoming_list(node, fields[0])?;
                            node.import_bundle_from_peer(fields[1]).anyerr()?;
                            return Ok(());
                        }
                        1 => {
                            let message = fields
                                .first()
                                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                                .unwrap_or_else(|| "unknown peer error".into());
                            return Err(anyerr!("peer rejected key update: {message}"));
                        }
                        _ => return Err(anyerr!("unexpected key update response")),
                    }
                }
                other => return Err(anyerr!("unknown sync response type {other}")),
            }
        }
    }

    /// Sync with a peer addressed only by its endpoint id using the configured
    /// address lookup (for example mDNS on the LAN).
    pub async fn sync_with_id(&self, endpoint_id: EndpointId) -> Result<()> {
        self.sync_with(EndpointAddr::new(endpoint_id)).await
    }

    pub async fn revoke_device(
        &self,
        target: DeviceId,
        new_root_key: SymmetricKey,
        new_vault_key: SymmetricKey,
    ) -> Result<DeviceList> {
        let mut guard = self.state.lock().await;
        guard
            .node_mut()?
            .revoke_device(target, new_root_key, new_vault_key)
            .anyerr()
    }

    pub async fn shutdown(self) -> Result<()> {
        self.router.shutdown().await.anyerr()?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Joiner side
// ---------------------------------------------------------------------------

/// Result of a successful pairing join: the bound node and the vault keys to
/// adopt into the local vault.
pub struct JoinedSession {
    pub node: IrohSyncNode,
    pub material: PairedVault,
}

/// Joiner-side pairing state after the inviter's offer was received. The UI
/// displays [`Self::sas`]; after the user confirms on both devices,
/// [`Self::finish`] fetches the signed pairing bundle and performs the initial
/// sync.
pub struct PendingJoiner {
    identity: DeviceIdentity,
    joiner_offer: PairingOffer,
    inviter_offer: PairingOffer,
    sas: String,
    inviter_addr: EndpointAddr,
    config: EndpointConfig,
    transport_key: Option<[u8; 32]>,
}

async fn ephemeral_rpc(
    addr: EndpointAddr,
    config: &EndpointConfig,
    overrides: BindOverrides,
    alpn: &[u8],
    request: &[u8],
) -> Result<Vec<u8>> {
    let needs_relay = overrides.relay_mode.is_some() || !config.relay_urls().is_empty();
    let endpoint = build_endpoint(
        config,
        overrides.relay_mode,
        overrides.ca,
        overrides.force_relay_only,
        overrides.transport_key,
    )
    .await?;
    if needs_relay {
        tokio::time::timeout(Duration::from_secs(10), endpoint.online())
            .await
            .map_err(|_| anyerr!("relay connection timed out"))?;
    }
    let conn = endpoint.connect(addr, alpn).await.anyerr()?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    send.write_all(request).await.anyerr()?;
    send.finish().anyerr()?;
    let response = recv.read_to_end(MAX_MESSAGE_BYTES).await.anyerr()?;
    conn.close(0u32.into(), b"bye");
    endpoint.close().await;
    Ok(response)
}

impl PendingJoiner {
    /// Start pairing by sending our signed offer to the inviter. This is the
    /// normal-TLS production entry point.
    pub async fn start(
        invite: &PairingInvite,
        identity: DeviceIdentity,
        device_name: &str,
        config: &EndpointConfig,
    ) -> Result<Self> {
        Self::start_internal(
            invite,
            identity,
            device_name,
            config,
            BindOverrides::default(),
        )
        .await
    }

    /// Like [`Self::start`], but binds the final node with a persistent
    /// transport key so its endpoint id stays stable.
    pub async fn start_with_key(
        invite: &PairingInvite,
        identity: DeviceIdentity,
        device_name: &str,
        config: &EndpointConfig,
        transport_key: [u8; 32],
    ) -> Result<Self> {
        Self::start_internal(
            invite,
            identity,
            device_name,
            config,
            BindOverrides {
                transport_key: Some(transport_key),
                ..BindOverrides::default()
            },
        )
        .await
    }

    fn pairing_offers_equal(actual: &PairingOffer, expected: &PairingOffer) -> bool {
        actual == expected
    }

    async fn start_internal(
        invite: &PairingInvite,
        identity: DeviceIdentity,
        device_name: &str,
        config: &EndpointConfig,
        overrides: BindOverrides,
    ) -> Result<Self> {
        if invite.offer.is_expired(now_secs()) {
            return Err(anyerr!("pairing invitation is expired"));
        }
        let transport_key = overrides.transport_key;
        let joiner_offer = PairingOffer::create_named(&identity, device_name).anyerr()?;
        let offer_bytes = joiner_offer.to_bytes().anyerr()?;
        let joiner_commit = pairing_offer_commitment(&joiner_offer).anyerr()?;

        // Step 1: exchange commitments before revealing either offer.
        let commit_request = encode_frame(0, &[&joiner_commit]);
        let commit_response = ephemeral_rpc(
            invite.addr.clone(),
            config,
            overrides.clone(),
            ALPN_PAIR,
            &commit_request,
        )
        .await?;
        let (kind, fields) = parse_frame(&commit_response)?;
        let inviter_commit = match kind {
            0 if fields.len() == 1 && fields[0].len() == 64 => {
                let mut commit = [0u8; 64];
                commit.copy_from_slice(fields[0]);
                commit
            }
            1 => {
                let message = fields
                    .first()
                    .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                    .unwrap_or_else(|| "unknown inviter error".into());
                return Err(anyerr!("inviter rejected pairing commitment: {message}"));
            }
            _ => return Err(anyerr!("unexpected pairing commitment response")),
        };

        // Step 2: reveal our offer and verify the inviter's revealed offer
        // against its commitment and the signed invitation.
        let reveal_request = encode_frame(1, &[&offer_bytes]);
        let reveal_response = ephemeral_rpc(
            invite.addr.clone(),
            config,
            overrides,
            ALPN_PAIR,
            &reveal_request,
        )
        .await?;
        let (kind, fields) = parse_frame(&reveal_response)?;
        let inviter_offer = match kind {
            0 if fields.len() == 1 => PairingOffer::from_bytes(fields[0]).anyerr()?,
            1 => {
                let message = fields
                    .first()
                    .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                    .unwrap_or_else(|| "unknown inviter error".into());
                return Err(anyerr!("inviter rejected pairing reveal: {message}"));
            }
            _ => return Err(anyerr!("unexpected pairing reveal response")),
        };
        let actual_inviter_commit = pairing_offer_commitment(&inviter_offer).anyerr()?;
        if actual_inviter_commit != inviter_commit {
            return Err(anyerr!(
                "inviter offer does not match its pairing commitment"
            ));
        }
        if !Self::pairing_offers_equal(&inviter_offer, invite.offer()) {
            return Err(anyerr!(
                "inviter offer does not match the signed pairing invitation"
            ));
        }
        if inviter_offer.is_expired(now_secs()) {
            return Err(anyerr!("inviter pairing offer is expired"));
        }
        if inviter_offer.identity == joiner_offer.identity {
            return Err(anyerr!("inviter and joiner must be different devices"));
        }
        let sas = pairing_sas(&inviter_offer, &joiner_offer).anyerr()?;
        Ok(Self {
            identity,
            joiner_offer,
            inviter_offer,
            sas,
            inviter_addr: invite.addr.clone(),
            config: config.clone(),
            transport_key,
        })
    }

    pub fn sas(&self) -> &str {
        &self.sas
    }

    pub fn inviter_offer(&self) -> &PairingOffer {
        &self.inviter_offer
    }

    pub fn joiner_offer(&self) -> &PairingOffer {
        &self.joiner_offer
    }

    pub fn inviter_addr(&self) -> &EndpointAddr {
        &self.inviter_addr
    }

    fn join_overrides(&self) -> BindOverrides {
        BindOverrides {
            transport_key: self.transport_key,
            ..BindOverrides::default()
        }
    }

    /// Fetch the inviter-approved pairing bundle, adopt the paired vault
    /// material, bind the new node and pull the initial snapshot.
    pub async fn finish(self) -> Result<JoinedSession> {
        let overrides = self.join_overrides();
        let bundle_bytes = self.fetch_bundle_once(&overrides).await?;
        self.adopt_bundle(&bundle_bytes, overrides).await
    }

    /// Like [`Self::finish`], but waits up to `timeout` for the inviter's SAS
    /// confirmation before giving up. Useful for interactive pairing UIs.
    pub async fn finish_waiting(self, timeout: Duration) -> Result<JoinedSession> {
        let overrides = self.join_overrides();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.fetch_bundle_once(&overrides).await {
                Ok(bundle_bytes) => {
                    return self.adopt_bundle(&bundle_bytes, overrides).await;
                }
                Err(err) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(err);
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }

    async fn fetch_bundle_once(&self, overrides: &BindOverrides) -> Result<Vec<u8>> {
        let offer_bytes = self.joiner_offer.to_bytes().anyerr()?;
        let request = encode_frame(2, &[&offer_bytes]);
        let response = ephemeral_rpc(
            self.inviter_addr.clone(),
            &self.config,
            overrides.clone(),
            ALPN_PAIR,
            &request,
        )
        .await?;
        let (kind, fields) = parse_frame(&response)?;
        let bundle_bytes = match kind {
            0 if fields.len() == 1 => fields[0],
            1 => {
                let message = fields
                    .first()
                    .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                    .unwrap_or_else(|| "unknown inviter error".into());
                return Err(anyerr!("inviter rejected pair fetch: {message}"));
            }
            _ => return Err(anyerr!("unexpected pair fetch response")),
        };
        Ok(bundle_bytes.to_vec())
    }

    async fn adopt_bundle(
        self,
        bundle_bytes: &[u8],
        overrides: BindOverrides,
    ) -> Result<JoinedSession> {
        let bundle = PairingBundle::from_bytes(bundle_bytes).anyerr()?;
        if !Self::pairing_offers_equal(&bundle.inviter_offer, &self.inviter_offer)
            || !Self::pairing_offers_equal(&bundle.joiner_offer, &self.joiner_offer)
        {
            return Err(anyerr!(
                "pairing bundle offers do not match this pairing session"
            ));
        }
        let material = bundle.open(&self.identity).anyerr()?;
        let node = SyncNode::from_paired(self.identity, material.clone()).anyerr()?;
        let node = IrohSyncNode::bind_internal(node, self.config, overrides).await?;
        node.sync_with(self.inviter_addr).await?;
        Ok(JoinedSession { node, material })
    }
}

#[cfg(test)]
mod tests;
