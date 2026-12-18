<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# ADR-0001: P2P-Synchronisation ohne zentralen Server

- **Status:** Accepted
- **Datum:** 2026-12-18
- **Entscheidung:** Direkte P2P-Synchronisation zwischen gepaarten Geräten; Relays nur als verschlüsselter Transport-Fallback.

## Kontext

Safeky soll einen persönlichen Vault über mehrere Geräte synchronisieren. Ursprünglich stand ein eigener, self-hostbarer Zero-Knowledge-Sync-Server zur Diskussion. Der Projektumfang ist inzwischen auf einen einzelnen Eigentümer ohne Teilen und ohne Konten begrenzt. Ein dauerhaft zu betreibender Server wäre dafür zusätzliche Infrastruktur, Angriffsfläche und Betriebsaufwand.

Gleichzeitig muss Sync zuverlässig funktionieren, offline edits und Konflikte verlustfrei behandeln und darf keine Klartextdaten preisgeben.

## Entscheidung

1. **Kein zentraler Sync-Server, kein Benutzerkonto.** Safeky betreibt keine Vault-Speicherung in der Cloud. Es gibt keine serverseitige Anmeldung (kein OPAQUE, keine E-Mail, kein Passwort-Reset).
2. **Direkte P2P-Verbindungen** zwischen gepaarten Geräten (Desktop und Android) über QUIC; im LAN mit lokaler Discovery, im Internet mit NAT-Traversal.
3. **Relays sind nur Transport-Fallback.** Sie leiten transportverschlüsselten Verkehr weiter, speichern keine Vault-Daten und müssen austauschbar und selfhostbar sein.
4. **Browser-Extensions sind keine P2P-Knoten.** Sie synchronisieren über Native Messaging mit der Desktop-App als Broker. Ohne Desktop-App bleiben sie lokal.
5. **Kein asynchroner Briefkasten in v1.0.** Geräte müssen gleichzeitig erreichbar sein. Ein optionaler Store-and-Forward-Dienst bleibt eine mögliche spätere Erweiterung.
6. **Backups bleiben Nutzerpflicht.** Verschlüsselte `.safeky`-Backups und der Recovery-Code sind der einzige Schutz gegen Verlust aller Geräte.

## Konsequenzen

### Positiv

- Keine Server-Infrastruktur, keine Konten, keine Passwort-Hashes auf einem Server.
- Kein Lock-in und keine Betriebskosten für ein Hosting.
- Teilen und Teams entfallen als Komplexitätstreiber; die Schlüsselhierarchie bleibt einfach.
- Direkte Ende-zu-Ende-Verschlüsselung zwischen gepaarten Geräten.

### Negativ / Risiken

- Geräte müssen gleichzeitig erreichbar sein; Sync ist opportunistisch, nicht in Echtzeit.
- Ohne Desktop-App synchronisieren Browser-Extensions nicht.
- NAT-Traversal und Relay-Fallback sind technisch anspruchsvoll und müssen intensiv getestet werden.
- Kein zentraler Backupschutz; Datenverlust bei Verlust aller Geräte ohne Backup/Recovery-Code.
- Widerruf eines Geräts kann bereits kopierte lokale Daten nicht löschen.
- Relay-Betreiber sehen Metadaten (IP-Adressen, Zeitpunkte, Größen).

## Alternativen

| Alternative | Warum verworfen? |
|---|---|
| Eigener E2EE-Sync-Server | Mehr Betrieb, Infrastruktur und Account-Logik; für einen Einzelvault ohne Teilen nicht nötig |
| Cloud-Speicher als Blob-Speicher | Konfliktanfällig, kein sauberes Pairing/Revoke, abhängig von Drittanbieter-Sync |
| Reines P2P ohne Relay | Hinter NAT praktisch nicht zuverlässig erreichbar |
| Managed SaaS | Widerspricht dem persönlichen, serverlosen Scope |

## Referenzen

- [`../ARCHITECTURE.md`](../ARCHITECTURE.md)
- [`../sync-protocol.md`](../sync-protocol.md)
- [`../ROADMAP.md`](../ROADMAP.md)
