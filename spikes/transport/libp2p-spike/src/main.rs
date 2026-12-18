// SPDX-License-Identifier: GPL-3.0-or-later
//! M0 transport spike: two libp2p swarms connect over QUIC on localhost and ping.
//!
//! Run with: cargo run --release
//! This only validates local QUIC + ping. NAT traversal, circuit relay and
//! mDNS/discovery would need additional behaviour composition and networked
//! peers; they are not covered by this smoke test.

use std::{error::Error, time::Duration};

use futures::StreamExt;
use libp2p::{
    Multiaddr, Swarm, SwarmBuilder, ping,
    swarm::{SwarmEvent, Config},
};

fn build_swarm() -> Result<Swarm<ping::Behaviour>, Box<dyn Error>> {
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| ping::Behaviour::new(ping::Config::new()))?
        .with_swarm_config(|cfg: Config| cfg.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();
    Ok(swarm)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let started = std::time::Instant::now();

    let mut listener = build_swarm()?;
    listener.listen_on("/ip4/127.0.0.1/udp/0/quic-v1".parse::<Multiaddr>()?)?;
    let listen_addr = loop {
        match listener.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => break address,
            SwarmEvent::ListenerError { error, .. } => return Err(format!("listener error: {error}").into()),
            _ => {}
        }
    };
    println!("listen_addr={listen_addr}");

    let mut dialer = build_swarm()?;
    dialer.dial(listen_addr)?;

    let deadline = tokio::time::sleep(Duration::from_secs(20));
    tokio::pin!(deadline);

    let mut ping_ok = false;
    let mut connected = false;

    while !ping_ok {
        tokio::select! {
            _ = &mut deadline => break,
            event = listener.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    println!("listener_connected_peer={peer_id}");
                }
                SwarmEvent::Behaviour(event) => {
                    println!("listener_ping_ok={}", event.result.is_ok());
                    if event.result.is_ok() { ping_ok = true; }
                }
                _ => {}
            },
            event = dialer.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    connected = true;
                    println!("dialer_connected_peer={peer_id}");
                }
                SwarmEvent::Behaviour(event) => {
                    println!("dialer_ping_ok={}", event.result.is_ok());
                    if event.result.is_ok() { ping_ok = true; }
                }
                _ => {}
            },
        }
    }

    println!("connected={connected}");
    println!("ping_ok={ping_ok}");
    println!("elapsed_ms={}", started.elapsed().as_millis());
    if !ping_ok {
        return Err("libp2p ping did not succeed within 20s".into());
    }
    Ok(())
}
