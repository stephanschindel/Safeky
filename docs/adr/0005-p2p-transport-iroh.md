<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# ADR-0005: P2P-Transport mit iroh

- **Status:** Accepted
- **Datum:** 18. Dezember 2026
- **Entscheidung:** `iroh` 1.7 wird als primärer P2P-Transport verwendet; Produktionskonfiguration nutzt eigene bzw. explizit konfigurierte Relays und vermeidet die `N0`-Preset-Abhängigkeiten (n0-DNS/Pkarr und öffentliche Relays).

## Kontext

Safeky benötigt direkte QUIC-Verbindungen zwischen gepaarten Desktop- und Android-Geräten, LAN-Discovery, NAT-Traversal und einen verschlüsselten Relay-Fallback. Zwei Rust-Kandidaten wurden in M0 untersucht:

- **`iroh` 1.7.0** (MIT OR Apache-2.0, MSRV 1.91)
- **`libp2p` 0.57.1** (MIT, MSRV 1.88)

Die Spikes liegen unter `spikes/transport/iroh-spike` und `spikes/transport/libp2p-spike`. Beide wurden auf Windows 11 (Build 26200) mit Rust 1.100.0 im Release-Profil gebaut und lokal ausgeführt.

### Messergebnisse (erster Smoke-Spike, kein Lasttest)

| Kriterium | iroh 1.7.0 | libp2p 0.57.1 |
|---|---|---|
| Cargo-Lock-Pakete (inkl. Dev/Platform) | 369 | 309 |
| Eindeutige normale Crates im Baum | 244 | 185 |
| Release-Binary (Windows x86_64) | 13,1 MiB | 5,4 MiB |
| Kalter Release-Build auf dieser Maschine | 13m 42s | 8m 03s |
| Lokaler QUIC-Echo-/Ping-Test | Erfolg: Echo 22 B, 48 ms | Erfolg: QUIC-Ping, 43 ms |
| Relay-/Online-Pfad im Spike | `N0`-Preset: online nach 484 ms über `euc1-1.relay.n0.iroh.link`; Echo 117 ms | Nicht Teil des Spikes |
| NAT-Traversal / Hole Punching | In iroh integriert (Relay-gestütztes QUIC-Multipath/NAT-Traversal) | Muss aus `autonat`, `relay`, `dcutr`, `identify`, `mdns` etc. komponiert werden |
| Relay-Betrieb | Stateless Relay eingebaut; Selfhosting mit `iroh-relay`; n0-Public-Relays nur eingeschränkt/Dev | Circuit-Relay-v2 und eigene Relays; Discovery/Hole-Punching muss selbst orchestriert werden |
| TLS / PQ | QUIC/TLS 1.3; Default-Feature `tls-ring-ml-kem` | QUIC/TLS 1.3; PQ-Unterstützung abhängig von TLS-Konfiguration |

### Wichtige Einschränkung des Spikes

Der Spike testet **nicht** NAT-Traversal zwischen getrennten Netzwerken, Android, CGNAT oder restriktive Firmennetze. Beide iroh-Endpunkte liefen auf derselben Maschine. Der `N0`-Lauf belegt nur, dass der Relay-/Online-Pfad im Netz erreichbar ist. Echte Hole-Punching- und Relay-Tests mit getrennten Netzen folgen in M3.

## Entscheidung

1. **`iroh` 1.7** wird als Transport unter der Abstraktion `SyncTransport` in `safeky-p2p` verwendet. Die genaue Version wird im Lockfile gepinnt.
2. **Kein `presets::N0` in Produktion.** Safeky verwendet ein eigenes Preset mit:
   - explizit konfigurierten Relay-URLs (selfhosted `iroh-relay` oder ein von Safeky betriebener Relay),
   - Relay-URLs und optionalen direkten Adressen in der Pairing-Einladung,
   - LAN-Discovery (mDNS oder gleichwertig) und direkten Adressen für lokale Verbindungen,
   - keinem standardmäßigen n0-DNS-/Pkarr-Lookup und keinen öffentlichen n0-Relays ohne ausdrückliche Nutzerentscheidung.
3. **Relays sind nur Transport-Fallback.** Sie speichern keine Vault-Daten; alle Nutzlasten sind zusätzlich Ende-zu-Ende verschlüsselt und signiert.
4. Die Transport-Abstraktion bleibt erhalten. Sollte iroh die Anforderungen in M3 nicht erfüllen, wird die Entscheidung durch ein neues ADR revidiert; der Sync-Core bleibt unverändert.
5. Die Lizenz von iroh (MIT OR Apache-2.0) ist mit GPL-3.0-or-later kompatibel; Abhängigkeiten werden in die Lizenzprüfung aufgenommen.

## Konsequenzen

### Positiv

- Deutlich weniger eigene Netzwerk-Orchestrierung als bei libp2p: Verbinden per öffentlichem Schlüssel, QUIC, NAT-Traversal und Relay-Fallback sind Teil der Bibliothek.
- Relays sind stateless und einfach selbst zu hosten; die Relay-URL kann in die Paarungseinladung aufgenommen werden.
- QUIC mit TLS 1.3 und standardmäßig aktiviertem PQ-KEM-Feature passt zur hybriden Sicherheitsstrategie.
- Rust-native API vereinfacht Desktop- und Android-Anbindung über denselben Core.

### Negativ / Risiken

- Größerer Dependency-Baum und längere Kaltbuilds als libp2p in unserem Spike.
- Das Standard-`N0`-Preset würde Infrastruktur von n0 nutzen (DNS/Pkarr, Relays). Das muss durch ein eigenes Preset und Selfhosting-Dokumentation aktiv vermieden werden.
- Produktions-Relays sind zusätzlicher Betriebsaufwand (Docker/Server, Erreichbarkeit, Rate-Limits, Missbrauchsschutz).
- iroh hat eine schnellere Release-Kadenz; API-Änderungen zwischen Minor-Versionen sind möglich. Lockfile, Updateroutine und regelmäßige Spikes sind nötig.
- Hole-Punching-Erfolgsquoten unter realen NATs sind noch nicht durch Safeky gemessen.

## Alternativen

| Alternative | Warum verworfen? |
|---|---|
| `libp2p` 0.57 | Reif und modular, aber NAT-Traversal, Relay-Reservierung, AutoNAT und Discovery müssen selbst komponiert und betrieben werden. Der Spike war kleiner, zeigt aber nicht den deutlich größeren Integrationsaufwand. |
| Eigener QUIC-Stack (Quinn) + eigenes Relay | Maximale Kontrolle, aber NAT-Traversal und Discovery selbst zu bauen wäre unverhältnismäßig riskant und teuer. |
| WebRTC | Für Tauri-Hintergrundprozesse und Extensions ungeeignet; Signalling-Infrastruktur und Browser-Abhängigkeiten. |
| Zentraler Sync-Server | Durch ADR-0001 ausgeschlossen. |

## Referenzen

- [`../ARCHITECTURE.md`](../ARCHITECTURE.md)
- [`../sync-protocol.md`](../sync-protocol.md)
- [`../../spikes/transport/README.md`](../../spikes/transport/README.md)
- iroh 1.7.0: <https://crates.io/crates/iroh/1.7.0>
- libp2p 0.57.1: <https://crates.io/crates/libp2p/0.57.1>
