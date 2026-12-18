<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# ADR-0007: Relay- und Discovery-Strategie ohne n0-Abhängigkeit

- **Status:** Accepted
- **Datum:** 18. Dezember 2026
- **Entscheidung:** Der Produktions-Endpunkt verwendet `iroh::endpoint::presets::Minimal` mit explizit konfigurierten Relays (oder deaktiviertem Relay im LAN/Direktmodus) und optionalem mDNS-LAN-Lookup. Das `N0`-Preset mit n0-DNS/Pkarr und öffentlichen n0-Relays wird nicht verwendet.

## Kontext

ADR-0005 hat iroh 1.7 als Transport gewählt und einen Produktions-Preset ohne n0-Abhängigkeit verlangt. In M3 wurde der Adapter `safeky-p2p-iroh` gebaut. Er muss drei Fälle abdecken:

- LAN/Direktverbindung ohne Relay,
- Verbindungen über NAT mit einem vom Nutzer selbst gehosteten oder explizit konfigurierten Relay als Fallback,
- Auffindbarkeit im LAN, ohne Discovery-Ergebnisse als Vertrauensbeweis zu behandeln.

## Entscheidung

1. **Endpoint-Preset:** `EndpointConfig` kennt:
   - `lan()`: Relay deaktiviert, mDNS-Discovery aktiv (Standard),
   - `local_only()`: Relay deaktiviert, keine Discovery (Tests, explizite Adressen),
   - `with_relays([...])`: explizite Relay-URLs (max. 8, validiert), mDNS-Discovery aktiv, Relay nur als Transport-Fallback.
   Kein Pfad verwendet `presets::N0`; es gibt keinen Standard-Relay und keinen n0-DNS-/Pkarr-Lookup.
2. **Relay-Hinweise in der Einladung:** Erstellte Pairing-Angebote tragen die konfigurierten Relay-URLs (`relay_hints`), die Einladung zusätzlich Endpoint-ID und aktuelle direkte IP-/Relay-Adressen. Ein Peer kann damit auch hinter NAT erreicht werden, ohne einen Verzeichnisdienst zu fragen.
3. **LAN-Discovery:** mDNS über `iroh-mdns-address-lookup` mit eigenem Dienstnamen `safeky-sync`. Discovery liefert nur Adresshinweise; die Authentifizierung erfolgt ausschließlich über die gepaarten Geräteschlüssel und die signierte Geräteliste. Ein fremdes Gerät im LAN wird nie akzeptiert.
4. **Relay-Sicherheit:** Relays leiten ausschließlich QUIC/TLS-1.3-Verkehr weiter (iroh mit `tls-ring-ml-kem`-Default). Zusätzlich sind alle Vault-Nutzlasten Ende-zu-Ende verschlüsselt und hybrid signiert; der Relay sieht keine Item-Inhalte, keine Schlüssel und keine Klartext-Metadaten der Vault-Daten.
5. **Nachweise in M3:** Ein Test startet einen lokalen, selbst gehosteten `iroh-relay`-Server, deaktiviert direkte IP-Transporte an beiden Endpunkten und synchronisiert zwei Geräte ausschließlich über das Custom-Relay. Der exportierte Sync-Bundle enthält den Klartext des Test-Items nicht. Ein weiterer Test injiziert einen `MemoryLookup`, um die Verbindung per Endpoint-ID ohne Adresshinweise zu prüfen. mDNS ist konfiguriert, wird aber in dieser Umgebung nicht als automatisierter LAN-Test beansprucht.
6. **Grenzen:** Echte Hole-Punching-/CGNAT-/IPv6-Feldtests zwischen getrennten Netzwerken, Android und restriktiven Firmennetzen stehen weiter aus und sind vor einer Beta/GA nachzuholen. Selfhosting-Dokumentation für `iroh-relay` (TLS, Zugriffskontrolle, Rate-Limits, Metadatenminimierung) ist noch zu erstellen.

## Konsequenzen

### Positiv

- Keine Abhängigkeit von n0-Infrastruktur oder einem Safeky-zentraldienst; Nutzer kontrollieren Relays selbst.
- Einladungen transportieren die nötigen Verbindungsdaten; NAT-Fallback funktioniert ohne globales Verzeichnis.
- Discovery ist unverbindlich und kann die Vertrauensgrenze nicht umgehen.
- Lokaler Relay-Test belegt den Relay-only-Pfad und die Ende-zu-Ende-Verschlüsselung der Nutzlasten.

### Negativ / Risiken

- Ohne konfiguriertes Relay funktioniert Sync nur im LAN oder über erreichbare direkte Adressen; für das Internet muss der Nutzer ein Relay betreiben oder angeben.
- Relay-Betrieb ist zusätzlicher Aufwand und sieht Verbindungsmetadaten (IP-Adressen, Zeitpunkte, Größen), auch wenn er keine Inhalte entschlüsseln kann.
- mDNS kann in restriktiven Netzen blockiert sein; dann bleiben Einladung/explizite Adressen nötig.
- Echte NAT-Traversal-Erfolgsquoten sind noch nicht gemessen.

## Alternativen

| Alternative | Warum verworfen? |
|---|---|
| `presets::N0` mit öffentlichen n0-Relays/DNS | Widerspricht der Unabhängigkeit von Drittinfrastruktur und Metadatenminimierung; wäre als Standard nicht selbst hostbar. |
| Eigener zentraler Standard-Relay von Safeky | Widerspricht ADR-0001 (kein zentraler Dienst) und erzeugt Betriebs-/Missbrauchsaufwand. |
| Nur direkte Verbindungen ohne Relay | Scheitert hinter NAT/CGNAT und in vielen Firmennetzen. |
| WebRTC-Signalling | Ungeeignet für Hintergrund-Sync in Tauri/Android und würde Signalling-Dienst benötigen. |

## Referenzen

- [`0005-p2p-transport-iroh.md`](0005-p2p-transport-iroh.md)
- [`../sync-protocol.md`](../sync-protocol.md)
- [`../../crates/safeky-p2p-iroh/src/lib.rs`](../../crates/safeky-p2p-iroh/src/lib.rs)
- iroh 1.7 `EndpointConfig`, `RelayMode::custom`, `MdnsAddressLookup`
