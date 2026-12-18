<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# M0-Spike: P2P-Transport (`iroh` vs. `libp2p`)

Datum: 2026-12-18  
Umgebung: Windows 11 Build 26200, Rust 1.100.0, x86_64-pc-windows-msvc, Cold-Build im Release-Profil.

## iroh-spike

- Crate: `iroh = "1.7.0"` (Default-Features inkl. `tls-ring-ml-kem`)
- Start: `cargo run --release` im Ordner `iroh-spike`
- Lokaler Direktmodus: `SAFEKY_SPIKE_LOCAL=1 cargo run --release` (Relay deaktiviert, `presets::Minimal`)

Beobachtete Ausgaben:

```text
# Lokaler Direktmodus (Auszug)
echo_ok=true
roundtrip_ms=48

# N0-Preset (Auszug)
online_ms=484
addr=EndpointAddr { ..., addrs: {Relay(https://euc1-1.relay.n0.iroh.link./), ... } }
echo_ok=true
roundtrip_ms=117
```

Hinweis: `Endpoint::online()` wartet auf einen verbundenen Home-Relay. Im Modus `RelayMode::Disabled` kehrt es nie zurück; der Spike ruft `online()` deshalb nur im Relay-Modus auf. Beide Endpunkte liefen auf derselben Maschine; echte NAT-Traversal-Tests stehen aus.

Messwerte:

- Cargo-Lock-Pakete: 369
- Eindeutige normale Crates: 244
- Binary: 13,1 MiB
- Kalter Release-Build: 13m 42s

## libp2p-spike

- Crate: `libp2p = "0.57.1"` mit Features `tokio`, `quic`, `ping`
- Start: `cargo run --release` im Ordner `libp2p-spike`

Beobachtete Ausgaben:

```text
listen_addr=/ip4/127.0.0.1/udp/57121/quic-v1
dialer_connected_peer=12D3KooWLGBnyLfcQaC4HoEzkXDYQNSbC6RVYL2unQJHJvw1jNfs
listener_connected_peer=12D3KooWNqYQyvNsWdKP4HNNh17MM4VryKfZ8KEz6k43GzP8szJA
dialer_ping_ok=true
connected=true
ping_ok=true
elapsed_ms=43
```

Messwerte:

- Cargo-Lock-Pakete: 309
- Eindeutige normale Crates: 185
- Binary: 5,4 MiB
- Kalter Release-Build: 8m 03s

Dieser Spike nutzt nur QUIC + Ping. Relay, AutoNAT, DCUtR, mDNS und Identify sind nicht komponiert und nicht getestet.

## Entscheidung

Siehe [`docs/adr/0005-p2p-transport-iroh.md`](../../docs/adr/0005-p2p-transport-iroh.md): iroh 1.7 wird primärer Transport, ohne `N0`-Preset in Produktion. Echte NAT-Traversal- und Relay-Tests folgen in M3.
