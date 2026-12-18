// SPDX-License-Identifier: GPL-3.0-or-later
//! `iroh` transport adapter for `safeky-p2p` (M3 draft).
//!
//! This adapter exposes a minimal request/response exchange over an iroh QUIC
//! connection:
//! - each node runs an iroh endpoint with a dedicated ALPN,
//! - a sync request carries the sender's sync bundle,
//! - the receiving handler verifies/imports it with its trusted peer identity,
//!   then returns its own (updated) bundle.
//!
//! The current prototype uses local/direct endpoint addresses and a
//! pre-registered trusted peer identity. Discovery, relay configuration via
//! pairing invites, and cross-network hole-punching tests are the next steps.

#![forbid(unsafe_code)]

use std::sync::Arc;

use iroh::{
    Endpoint, EndpointAddr,
    endpoint::{Connection, RelayMode, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
use n0_error::{Result, StdResultExt};
use safeky_p2p::{DevicePublicIdentity, SyncNode};
use tokio::sync::Mutex;

const ALPN: &[u8] = b"safeky-sync/1";
const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

struct Inner {
    node: SyncNode,
    trusted_peer: DevicePublicIdentity,
}

#[derive(Clone)]
struct SyncHandler {
    state: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for SyncHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SyncHandler")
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

        let response = {
            let mut guard = self.state.lock().await;
            let Inner { node, trusted_peer } = &mut *guard;
            match node.import_bundle(&request, trusted_peer) {
                Ok(_) => match node.export_bundle() {
                    Ok(bundle) => {
                        let mut out = Vec::with_capacity(1 + bundle.len());
                        out.push(0);
                        out.extend_from_slice(&bundle);
                        out
                    }
                    Err(err) => error_frame(&err.to_string()),
                },
                Err(err) => error_frame(&err.to_string()),
            }
        };

        let _ = send.write_all(&response).await;
        let _ = send.finish();
        connection.closed().await;
        Ok(())
    }
}

fn error_frame(message: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + message.len());
    out.push(1);
    out.extend_from_slice(message.as_bytes());
    out
}

/// A sync node bound to an iroh endpoint with a peer handler.
pub struct IrohSyncNode {
    router: Router,
    state: Arc<Mutex<Inner>>,
}

impl IrohSyncNode {
    /// Bind an iroh endpoint in local/direct mode (relay disabled) and start
    /// accepting sync requests from the given trusted peer.
    pub async fn bind_local(node: SyncNode, trusted_peer: DevicePublicIdentity) -> Result<Self> {
        let endpoint = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await?;
        let state = Arc::new(Mutex::new(Inner { node, trusted_peer }));
        let router = Router::builder(endpoint)
            .accept(
                ALPN,
                SyncHandler {
                    state: state.clone(),
                },
            )
            .spawn();
        Ok(Self { router, state })
    }

    pub fn addr(&self) -> EndpointAddr {
        self.router.endpoint().addr()
    }

    pub fn endpoint_id(&self) -> iroh::EndpointId {
        self.router.endpoint().id()
    }

    pub async fn item_count(&self) -> usize {
        self.state.lock().await.node.item_count()
    }

    /// Send our bundle to the peer and import the peer's response bundle.
    pub async fn sync_with(&self, peer: EndpointAddr) -> Result<()> {
        let outbound = {
            let guard = self.state.lock().await;
            guard.node.export_bundle().anyerr()?
        };
        let response = request(peer, &outbound).await?;
        match response.first() {
            Some(0) => {
                let bundle = &response[1..];
                let mut guard = self.state.lock().await;
                let Inner { node, trusted_peer } = &mut *guard;
                node.import_bundle(bundle, trusted_peer).anyerr()?;
                Ok(())
            }
            Some(1) => {
                let message = String::from_utf8_lossy(&response[1..]);
                Err(n0_error::anyerr!("peer rejected sync: {message}"))
            }
            _ => Err(n0_error::anyerr!("empty sync response")),
        }
    }

    pub async fn shutdown(self) -> Result<()> {
        self.router.shutdown().await.anyerr()?;
        Ok(())
    }
}

async fn request(addr: EndpointAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await?;
    let conn = endpoint.connect(addr, ALPN).await.anyerr()?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    send.write_all(payload).await.anyerr()?;
    send.finish().anyerr()?;
    let response = recv.read_to_end(MAX_MESSAGE_BYTES).await.anyerr()?;
    conn.close(0u32.into(), b"bye");
    endpoint.close().await;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use safeky_crypto::aead::SymmetricKey;
    use safeky_model::cbor::Value;
    use safeky_p2p::DeviceIdentity;

    #[tokio::test]
    async fn two_nodes_sync_over_iroh_local_direct() -> Result<()> {
        let vault_key = SymmetricKey::generate().unwrap();
        let vault_id = [0x55u8; 16];
        let mut alice_node = SyncNode::new(
            DeviceIdentity::generate().unwrap(),
            vault_key.clone(),
            vault_id,
            0,
        );
        let mut bob_node =
            SyncNode::new(DeviceIdentity::generate().unwrap(), vault_key, vault_id, 0);
        let alice_public = alice_node.public_identity();
        let bob_public = bob_node.public_identity();
        alice_node.register_peer(&bob_public).unwrap();
        bob_node.register_peer(&alice_public).unwrap();
        alice_node
            .create_item([1u8; 16], "title", Value::text("iroh sync secret"))
            .unwrap();

        let alice = IrohSyncNode::bind_local(alice_node, bob_public).await?;
        let bob = IrohSyncNode::bind_local(bob_node, alice_public).await?;
        let bob_addr = bob.addr();

        alice.sync_with(bob_addr).await?;
        assert_eq!(alice.item_count().await, 1);
        assert_eq!(bob.item_count().await, 1);

        alice.shutdown().await?;
        bob.shutdown().await?;
        Ok(())
    }
}
