// SPDX-License-Identifier: GPL-3.0-or-later
//! M0 transport spike: two iroh endpoints echo one message.
//!
//! Run with: cargo run --release
//! Uses iroh's `N0` preset (public relay + DNS lookup) by default, matching
//! the default deployment model. Set `SAFEKY_SPIKE_LOCAL=1` to disable relay
//! and address lookup and test direct local addresses only.

use std::time::Instant;

use iroh::{
    Endpoint, EndpointAddr, RelayMode,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
use n0_error::{Result, StdResultExt};

const ALPN: &[u8] = b"safeky-spike/echo/0";
const PAYLOAD: &[u8] = b"safeky-transport-spike";

#[tokio::main]
async fn main() -> Result<()> {
    let started = Instant::now();

    let local_only = std::env::var_os("SAFEKY_SPIKE_LOCAL").is_some();
    let router = start_accept_side().await?;
    if !local_only {
        // `online()` waits for a connected home relay; with the relay disabled
        // in local mode there is nothing to wait for.
        router.endpoint().online().await;
    }

    let addr = router.endpoint().addr();
    println!("spike_version={}", env!("CARGO_PKG_VERSION"));
    println!("endpoint_id={}", router.endpoint().id());
    println!("online_ms={}", started.elapsed().as_millis());
    println!("addr={addr:?}");

    let roundtrip_started = Instant::now();
    connect_side(addr).await?;
    println!("echo_ok=true");
    println!("roundtrip_ms={}", roundtrip_started.elapsed().as_millis());

    router.shutdown().await.anyerr()?;
    Ok(())
}

async fn connect_side(addr: EndpointAddr) -> Result<()> {
    let endpoint = if std::env::var_os("SAFEKY_SPIKE_LOCAL").is_some() {
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await?
    } else {
        Endpoint::bind(presets::N0).await?
    };
    let conn = endpoint.connect(addr, ALPN).await.anyerr()?;
    let (mut send, mut recv) = conn.open_bi().await.anyerr()?;
    send.write_all(PAYLOAD).await.anyerr()?;
    send.finish().anyerr()?;
    let response = recv.read_to_end(1024).await.anyerr()?;
    assert_eq!(&response, PAYLOAD);
    conn.close(0u32.into(), b"bye");
    endpoint.close().await;
    Ok(())
}

async fn start_accept_side() -> Result<Router> {
    let endpoint = if std::env::var_os("SAFEKY_SPIKE_LOCAL").is_some() {
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await?
    } else {
        Endpoint::bind(presets::N0).await?
    };
    Ok(Router::builder(endpoint).accept(ALPN, Echo).spawn())
}

#[derive(Debug, Clone)]
struct Echo;

impl ProtocolHandler for Echo {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = connection.accept_bi().await?;
        let bytes_sent = tokio::io::copy(&mut recv, &mut send).await?;
        println!("accepted_bytes={bytes_sent}");
        send.finish()?;
        connection.closed().await;
        Ok(())
    }
}
