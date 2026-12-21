<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Safeky – Architektur und Roadmap

Stand: 20. Dezember 2026

> **Status:** Planung (M0). Verbindliche Detaildokumente: [`ARCHITECTURE.md`](ARCHITECTURE.md), [`crypto-spec.md`](crypto-spec.md), [`sync-protocol.md`](sync-protocol.md), [`threat-model.md`](threat-model.md). Entscheidungen stehen in [`adr/`](adr/README.md).

## 1. Festgelegte Entscheidungen

| Thema | Entscheidung |
|---|---|
| Nutzung | Persönlicher Vault, ein Eigentümer, mehrere Geräte ([ADR-0003](adr/0003-single-user-scope.md)) |
| Synchronisation | Peer-to-Peer (P2P), kein zentraler Safeky-Sync-Server und kein Safeky-Benutzerkonto ([ADR-0001](adr/0001-p2p-sync.md)) |
| Desktop | Tauri 2 für Windows, macOS und Linux ([ADR-0002](adr/0002-tauri-desktop.md)) |
| Weitere Plattformen | Android, Chrome-Extension, Firefox-Extension |
| Funktionen | Passwörter, Passkeys, TOTP; Import/Export; verschlüsselte Backups; Farbschemata |
| Backups | Verschlüsselte `.safeky`-Dateien, manuell oder optional geplant in vom Nutzer gewählten Speicherorten; kein Safeky-Cloudspeicher |
| Darstellung | Farbschemata Hell, Dunkel, System und Hoher Kontrast mit gemeinsamen Design-Tokens auf allen Clients |
| Kryptografie | Hybride Post-Quantum-Kryptografie, Zero Knowledge |
| Lizenz | GPL-3.0-or-later ([ADR-0004](adr/0004-gpl-3.0-or-later.md)) |
| Termin | Kein Zieltermin; Fortschritt über Meilensteine und Exit-Kriterien |
| Nicht in v1.0 | Teilen, Familien/Teams, SaaS, Enterprise-Funktionen, iOS, P2P-Briefkasten |

### Dokumentationsstatus

| Dokument | Inhalt | Status |
|---|---|---|
| [`../README.md`](../README.md) | Projektüberblick, Einstieg, Lizenz | Entwurf |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Systemarchitektur, Komponenten, Datenmodell | Entwurf |
| [`crypto-spec.md`](crypto-spec.md) | Krypto-Suite, Schlüsselhierarchie, Envelopes, Key Lifecycle | Suite `SAFEKY-V1` v0.2, intern eingefroren (ADR-0008); externe Prüfung bewusst nicht beauftragt |
| [`sync-protocol.md`](sync-protocol.md) | Paarung, Merge-Modell, Sync-Sitzung, Widerruf | Protokoll v1, intern eingefroren (ADR-0008); externe Prüfung bewusst nicht beauftragt |
| [`threat-model.md`](threat-model.md) | Assets, Angreifer, Trust Boundaries, Risiken | Entwurf v0.1, interne Prüfung erfolgt; externes Audit bewusst nicht beauftragt |
| [`vault-format.md`](vault-format.md) | Kanonisches CBOR, Item-/Ordner-Payloads v1, Container, Grenzwerte, Golden Vector | v1, intern eingefroren (ADR-0008) |
| [`import-export.md`](import-export.md) | Import-/Exportformate, Mapping, Sicherheitsregeln, offene Formate | Entwurf v0.1 |
| [`adr/`](adr/README.md) | ADRs 0001–0009 akzeptiert; weitere Entscheidungen offen | laufend |
| [`../CONTRIBUTING.md`](../CONTRIBUTING.md), [`../SECURITY.md`](../SECURITY.md) | Beiträge, DCO, Schwachstellenmeldung | Entwurf |

## 2. Was P2P konkret bedeutet

P2P ist die richtige Wahl für ein privates Einzelvault-Projekt ohne Betriebskosten. Es hat aber Konsequenzen, die von Anfang an im Produkt sichtbar sein müssen:

- **Geräte müssen gleichzeitig erreichbar sein.** Es gibt keinen Server, der Änderungen zwischenspeichert. Synchronisiert wird, wenn sich zwei Geräte direkt erreichen – im LAN oder über das Internet mit NAT-Traversal.
- **Relays sind nur Transport-Fallback.** Für Verbindungen hinter NAT ist meist ein Relay nötig. Es leitet verschlüsselten QUIC-Verkehr weiter, speichert keine Vault-Daten und sieht keine Klartextinhalte. Es sieht aber Verbindungsmetadaten wie IP-Adressen, Zeitpunkte und Größen. Relays müssen austauschbar und selbst hostbar sein.
- **Browser-Extensions sind keine vollwertigen P2P-Knoten.** Extensions können keine UDP/TCP-P2P-Verbindungen wie eine native App betreiben. Sie sprechen über Native Messaging mit der Desktop-App als Sync- und Passkey-Broker. Ohne Desktop-App bleibt die Extension lokal (eigener Vault, Import/Export, Autofill), synchronisiert aber nicht direkt.
- **Desktop und Android sind die Sync-Knoten.** Die Desktop-App betreibt einen optionalen Hintergrund-Agenten (Tray), damit Sync und Passkey-Provider auch ohne sichtbares Fenster funktionieren. Android synchronisiert beim Öffnen der App, optional über einen vom Nutzer aktivierten Foreground-Service.
- **Kein Konto, keine Server-Anmeldung.** Es gibt kein OPAQUE, keine E-Mail, kein Passwort-Reset und keine 2FA gegenüber einem Server. Identität und Vertrauen entstehen ausschließlich durch Gerätepaarung und Geräteschlüssel.
- **Backups bleiben Pflicht.** Fällt das letzte Gerät aus, gibt es keinen Cloud-Stand. Der Recovery-Code und verschlüsselte `.safeky`-Backups sind der einzige Weg zurück.
- **Teilen ist ausgeschlossen.** Die Schlüsselhierarchie wird nicht für Sharing oder Key-Directory-Verfahren ausgelegt. Das hält das Projekt deutlich kleiner.

### Optional, aber nicht Teil von v1.0

Ein **verschlüsselter Briefkasten** (Store-and-Forward) würde asynchrones Sync ermöglichen: Geräte hinterlassen Ende-zu-Ende-verschlüsselte Änderungen bei einem kleinen, selbst hostbaren Dienst oder in einem vom Nutzer gewählten Speicher und holen sie später ab. Die Architektur hält diese Option offen, v1.0 wird aber ohne sie gebaut.

## 3. Architektur

### Leitprinzipien

- **Local-first:** Jede App funktioniert vollständig offline.
- **Zero Knowledge:** Klartext und Schlüssel verlassen das Gerät nie.
- **Ein Rust-Core, dünne Plattformschalen:** Krypto, Datenmodell, Vault, P2P-Sync und Import/Export sind plattformunabhängig.
- **Krypto-Agilität:** Versionierte Formate und Algorithmus-IDs; kein stiller Fallback von hybrid auf klassisch.
- **Keine Eigenbau-Kryptografie:** Etablierte Bausteine und klar spezifizierte Kombinationen.
- **Kanonische Serialisierung:** Deterministisches CBOR (RFC 8949) für verschlüsselte und signierte Strukturen; JSON nur für Import/Export und Diagnose.
- **Open Source von Beginn an:** Öffentliches Repository, ADRs, Threat Model, reproduzierbare Builds, Security-Policy, GPL-3.0-or-later.

Die ausführliche Architekturbeschreibung steht in [`ARCHITECTURE.md`](ARCHITECTURE.md).

### Komponenten

| Bereich | Umsetzung |
|---|---|
| Gemeinsamer Core | Rust-Workspace: `crypto`, `model`, `vault`, `sync`, `p2p`, `import`, `export`, `ffi`, `wasm`, `cli` |
| Desktop | Tauri 2 mit Rust-Host; UI in TypeScript; Tray-Agent für Sync und Passkey-Broker; native Adapter für Windows-Passkey-Plugin und macOS-Credential-Provider |
| Android | Kotlin + Jetpack Compose; Rust-Core per UniFFI; Autofill-Service, Credential Manager, BiometricPrompt/Keystore |
| Browser-Extensions | TypeScript mit Manifest V3; Rust-Core als WebAssembly; Native-Messaging-Host für Desktop-Brücke; Chrome `webAuthenticationProxy` |
| P2P-Transport | `iroh` 1.7 (ADR-0005, ADR-0007); QUIC, NAT-Traversal und Relay-Fallback; Produktions-Preset ohne n0-Abhängigkeit; LAN-Discovery (mDNS) und konfigurierbare Custom-Relays in `safeky-p2p-iroh` umgesetzt; echte Cross-NAT-Feldtests offen |
| Lokaler Speicher | SQLite mit verschlüsselten Inhalten; Suchindex nur im Speicher nach dem Entsperren |
| Backup | Verschlüsselter `.safeky`-Container; manuell oder optional geplant in einem selbst gewählten Speicherort; Integritätsprüfung, Rotation und Restore-Ablauf |
| Darstellung | Gemeinsame Design-Tokens; Farbschemata Hell, Dunkel, System und Hoher Kontrast für Desktop, Extensions und Android |

### Repository-Struktur (Vorschlag)

```text
crates/
  safeky-crypto/      Krypto-Primitive, Envelopes, Schlüsselableitung
  safeky-model/       Kanonisches Datenmodell
  safeky-vault/       Vault, Historie, Suche, lokale Persistenz
  safeky-sync/        Merge-Logik, Konflikte, Sync-Zustandsmaschine
  safeky-p2p/         Transport, Discovery, Paarung, Relay-Anbindung
  safeky-import/      Importeure
  safeky-export/      Exporte
  safeky-wasm/        WebAssembly-Bindings für Extensions
  safeky-ffi/         UniFFI-Bindings für Android
  safeky-cli/         Referenz-Client, Tests, Admin-/Diagnosewerkzeuge
apps/
  desktop/            Tauri-App
  android/            Kotlin-App
  extension/          gemeinsame Extension-Basis, Chrome-/Firefox-Manifeste
docs/
  README.md
  ROADMAP.md
  ARCHITECTURE.md
  crypto-spec.md
  sync-protocol.md
  threat-model.md
  adr/
```

## 4. P2P-Synchronisation

### 4.1 Transport und Discovery

- **LAN:** mDNS/Discovery, direkte QUIC-Verbindung.
- **Internet:** Adressierung über Geräteschlüssel; NAT-Traversal (Hole Punching); Relay nur als Fallback, wenn keine direkte Verbindung zustande kommt.
- **Relay:** leitet ausschließlich transportverschlüsselten Verkehr weiter, speichert nichts. Standard-Relay und Selfhosting-Konfiguration werden in einem ADR festgelegt.
- **Kein WebRTC:** nicht für Hintergrund-Sync in Tauri oder Extensions geeignet.
- **Discovery ist nur ein Hinweis:** Vertrauen entsteht ausschließlich über die gepaarte Geräteliste und Gerätesignaturen. Ein fremdes Gerät im LAN wird nie automatisch akzeptiert.

### 4.2 Paarung und Vertrauen

- Jedes Gerät besitzt einen hybriden Identitätsschlüssel: Signatur (Ed25519 + ML-DSA-65) und Verschlüsselung (X25519 + ML-KEM-768).
- Ein neues Gerät wird per **QR-Code plus Short Authentication String (SAS)** gepaart: Beide Geräte zeigen denselben kurzen Code, der Nutzer bestätigt ihn auf beiden Seiten. Damit wird ein Man-in-the-Middle beim Schlüsselaustausch erkannt.
- Die Paarung überträgt den Root-Key ausschließlich mit hybrider KEM-Verpackung an das neue Gerät. Das neue Gerät wrappt ihn unter seiner eigenen lokalen KEK (Master-Passphrase).
- Für Desktop-zu-Desktop ohne Kamera gibt es einen Einladungs-String oder eine Einladungsdatei mit demselben SAS-Verfahren.
- Die Geräteliste wird als signierte, synchronisierte Struktur geführt. Jedes vertrauenswürdige Gerät kann ein weiteres Gerät hinzufügen oder widerrufen; die UI macht die Liste auf jedem Gerät sichtbar.
- Detailprotokoll: [`sync-protocol.md`](sync-protocol.md), [`crypto-spec.md`](crypto-spec.md).

### 4.3 Widerruf und Schlüsselrotation

- Widerruf entfernt ein Gerät aus der Vertrauensliste und **rotiert den Root-Key, den Vault-Key (neue Epoche) sowie alle Item- und Attachment-Keys**. Bestehende Items und Anhänge werden dabei neu verschlüsselt.
- Ehrliche Grenze: Bereits heruntergeladene Daten auf einem widerrufenen oder verlorenen Gerät lassen sich nicht löschen. Widerruf schützt nur davor, dass das Gerät künftige Änderungen entschlüsseln kann.
- Ein Master-Passphrase-Wechsel wrappt nur den Root-Key neu; eine Schlüsselrotation wegen Gerätewiderruf ist ein eigener Vorgang.

### 4.4 Merge-Modell und Konflikte

Ohne zentralen Server gibt es keine globale Reihenfolge. Deshalb braucht Sync eine kausal geordnete, CRDT-artige Merge-Schicht:

- Jede Änderung trägt kausale Metadaten (Version Vector bzw. Abhängigkeiten) und eine Geräte-ID.
- Beim Verbinden tauschen Geräte zuerst nur Zusammenfassungen aus (welche Items in welcher Version vorliegen), danach die fehlenden verschlüsselten Änderungen.
- **Kein stilles Last-Write-Wins für Geheimnisse:** Bei gleichzeitigen Änderungen am selben Feld bleiben beide Werte erhalten und werden in der UI als Konflikt angezeigt. Der Nutzer entscheidet.
- Unkritische Metadaten dürfen deterministisch zusammengeführt werden; Löschungen sind Tombstones. Gleichzeitiges Löschen und Ändern führt zu einem sichtbaren Konflikt statt zu Datenverlust.
- Anhänge werden separat verschlüsselt und über ihre Attachment-ID referenziert; die Zuordnung zum Item wird mit synchronisiert.
- Neue oder lange offline gewesene Geräte erhalten einen verschlüsselten Snapshot. Tombstones bleiben erhalten, bis alle aktiven Geräte sie übernommen haben.
- Die Merge-Logik wird mit Netzwerksimulationen getestet: Paketverlust, Reihenfolge, Duplikate, gleichzeitige Offline-Edits, Uhrzeitabweichungen und Abstürze mitten im Sync.
- Detailbeschreibung: [`sync-protocol.md`](sync-protocol.md).

### 4.5 Sync-Sicherheit

- Alle Sync-Nutzlasten sind Ende-zu-Ende verschlüsselt (Item-/Attachment-Keys, gewrappt unter dem Vault-Key). Der Transport ist zusätzlich hybrid PQ-geschützt.
- Jede Änderung wird vom sendenden Gerät hybrid signiert; Empfänger prüfen Signatur, Gerätezugehörigkeit und kausale Abhängigkeiten vor dem Anwenden.
- Der Relay sieht nur Verbindungsmetadaten. Keine Vault-Inhalte, keine Item-Namen, keine Dateinamen, keine Logs mit Klartext.
- Metadatenminimierung: keine sprechenden IDs, keine Klartext-Metadaten in Sync-Nachrichten, optionales Padding für Nutzlasten.

## 5. Kryptografie

Die vollständige Spezifikation (Entwurf) steht in [`crypto-spec.md`](crypto-spec.md).

### Schlüsselhierarchie

1. **Master-Passphrase → Argon2id → KEK** (gerätelokal, kalibrierte Parameter, im Format versioniert).
2. Zufälliger **Root-Key**, mit der KEK gewrappt. Der Root-Key ist der vaultweite Vertrauensanker.
3. Zufälliger **Vault-Key** pro Epoche, mit dem Root-Key gewrappt. Bei Gerätewiderruf werden Root-Key, Vault-Key und alle Item- sowie Attachment-Keys rotiert.
4. Pro Item und Anhang ein eigener **Item-Key / Attachment-Key**, gewrappt unter dem Vault-Key. Inhalte werden mit **XChaCha20-Poly1305** (256 Bit) verschlüsselt; die AAD bindet Format, Suite, Vault-ID, Epoche, Record-Typ und Record-ID.
5. Passwörter, TOTP-Secrets, Passkey-Private-Keys und Notizen liegen gemeinsam im verschlüsselten Item.
6. **Recovery-Code** wrappt den Root-Key ebenfalls. Ohne Master-Passphrase, Recovery-Code oder Backup ist der Vault nicht wiederherstellbar. Jedes Gerät hat eine eigene KEK; die Master-Passphrase ist kein Konto-Passwort.

### Post-Quantum-Sicherheit

| Zweck | Verfahren |
|---|---|
| Symmetrische Verschlüsselung | 256-Bit-Schlüssel, XChaCha20-Poly1305 |
| Passwort-KDF | Argon2id |
| Schlüsselaustausch / Key Wrapping | Hybrid X25519 + ML-KEM-768 (FIPS 203), Kombination über HKDF mit Domain Separation |
| Signaturen für Geräte, Sync-Änderungen und Paarung | Hybrid Ed25519 + ML-DSA-65 (FIPS 204) |
| Transport | QUIC/TLS 1.3, hybrid PQ wo verfügbar; Vertraulichkeit hängt zusätzlich an der Payload-Verschlüsselung |

Regeln:

- Hybrid heißt: **beide** Verfahren müssen erfolgreich sein. Kein Downhill-Fallback.
- Nur etablierte Konstruktionen und geprüfte Implementierungen verwenden; Kandidaten sind libcrux und RustCrypto. Auswahl und Auditlage kommen in die Crypto-Spezifikation.
- Testvektoren (FIPS 203/204, weitere etablierte Vektoren), Property-Tests, Downgrade-Tests und Fuzzing der Parser.
- **Passkeys sind heute nicht PQ-sicher:** WebAuthn-Relying-Parties unterstützen ES256, EdDSA und RS256. Safeky schützt die Passkey-Private-Keys im PQ-hybriden Vault, kann aber keine PQ-Passkeys erzeugen, solange die WebAuthn-Welt sie nicht unterstützt. Das wird in der Außenkommunikation klar getrennt.
- **Grenzen:** Kompromittiertes Endgerät, schwaches Master-Passwort und Metadaten bleiben Angriffsflächen. Speicher-Hygiene (Zeroize, keine Secrets in Logs/Crash-Reports, Auto-Lock) ist Teil des Designs.

## 6. Plattformen und Passkeys

| Plattform | Umsetzung | Einschränkung |
|---|---|---|
| Chrome/Chromium-Extension | `chrome.webAuthenticationProxy` (Chrome 115+) für Passkey-Erstellung und -Nutzung; Sync und native Provider über Desktop-Broker | Kein Standalone-P2P-Sync in der Extension |
| Firefox-Extension | Passwörter, TOTP, Autofill, lokaler Vault, Sync über Desktop-Broker; Passkeys speichern und verwalten | Kein Provider-API für beliebige Websites (Stand Dezember 2026); kein Passkey-Login als Provider |
| Android 14+ | Credential Manager (`CredentialProviderService`) für Passwörter und Passkeys; klassischer Autofill für ältere Versionen; P2P-Knoten | Zuverlässige Drittanbieter-Provider ab Android 15/GMS-zertifiziert; OEM-Matrix testen |
| Windows 11 (24H2/25H2+) | Plugin-Passkey-API, Windows Hello, paketierte App (MSIX); lokaler Broker | Tauri-MSIX-Paketierung in M0 prüfen |
| macOS 14+ | Native Swift-Credential-Provider-Extension; Tauri-App als Broker | Zusätzlicher Swift-Code und App-Extension nötig |
| Linux | Chromium-Extension für Passkeys; Desktop-App speichert/verwaltet | Keine OS-weite Passkey-Provider-API |

**Broker-Anforderung:** Der lokale Broker zwischen OS-Provider/Extension und Vault-Core nutzt authentifizierte IPC (Named Pipe/Unix-Socket mit Peer-Prüfung), keinen offenen localhost-Port. Secrets werden nur so lange wie nötig im Speicher gehalten.

## 7. Import und Export

### Import – Priorität P0

- Safeky-Backup (`.safeky`)
- Bitwarden JSON/CSV
- 1Password 1PUX/CSV
- KeePass KDBX 3.1/4 (Passwort und optionales Keyfile)
- LastPass CSV
- Chrome/Edge/Firefox CSV
- Generisches CSV mit Spaltenzuordnung

Später: Dashlane, NordPass, Enpass, RoboForm, Apple Passwords CSV und weitere Formate über ein Parser-Modul.

Regeln:

- Immer lokal und offline parsen; niemals Inhalte an Dritte senden.
- Vorschau mit Zusammenfassung, Konflikten, Duplikaten und nicht unterstützten Feldern; Import in einen eigenen Ordner, kein automatisches Überschreiben.
- TOTP-Secrets, Ordner, Custom Fields, Passwort-Historie und Anhänge übernehmen, soweit das Quellformat sie hergibt.
- Passkeys nur importieren, wenn das Quellformat sie exportierbar enthält.
- Parser als untrusted Input behandeln: Größenlimits, Schutz vor Zip-Bombs/Path Traversal, Fuzzing.

### Export

- Standard: verschlüsseltes `.safeky` (Backup und Geräteumzug).
- Zusätzlich Bitwarden-kompatibles JSON für Umzüge.
- Klartext-CSV/JSON nur nach erneuter Authentifizierung, mit deutlicher Warnung und ohne Zwischenspeicherung.

## 8. Backups und Wiederherstellung

Backups sind der einzige Schutz gegen Verlust aller Geräte; einen Safeky-Cloudspeicher gibt es nicht.

- **Format:** Verschlüsselter `.safeky`-Container gemäß [`vault-format.md`](vault-format.md) und [`crypto-spec.md`](crypto-spec.md) § 9.5; keine Klartext-Metadaten, keine Serverabhängigkeit.
- **Auslösung:** Manuelles Backup und optional geplante Backups (z. B. täglich oder wöchentlich) sowie Backup-Erinnerungen, wenn länger kein erfolgreiches Backup vorliegt.
- **Speicherorte:** Vom Nutzer gewählter Ordner, Wechseldatenträger oder Cloud-Sync-Ordner; Safeky greift nur als Datei darauf zu und integriert keine Cloud-APIs.
- **Aufbewahrung:** Konfigurierbare Rotation (z. B. letzte N Backups oder Zeitfenster); atomares Schreiben über temporäre Datei und Umbenennen, keine Klartext-Zwischendateien.
- **Integrität und Restore:** Prüfung von Containerstruktur, AAD und AEAD-Tags vor dem Überschreiben; Wiederherstellung in einen leeren Vault und Merge-Import in einen bestehenden Vault; Backup kann alternativ mit dem Recovery-Code entsperrt werden.
- **Schutzgrenzen:** Backup-Passphrase (bzw. Vault-Passphrase) und Recovery-Code müssen getrennt und sicher aufbewahrt werden; ein Backup an einem kompromittierten Ziel oder in einem Cloud-Sync-Ordner schützt nicht vor Löschung oder Diebstahl. Kein Safeky-Konto, kein Passwort-Reset.
- **Nachweise:** Erfolgreicher Backup-Restore-Drill in der Alpha und im Release Candidate; UI und Doku weisen auf die Backup-Pflicht und nicht wiederherstellbare Fälle hin.
- **Offene Detailfragen:** Separate Backup-Passphrase oder Vault-Passphrase, Zeitplan- und Retention-Defaults, automatische Backups unter Desktop und Android sowie Merge-Import; werden in einer Backup-Spezifikation und einem ADR festgehalten.

## 9. Farbschemata und Darstellung

- **Schemata:** Hell, Dunkel, System (folgt Betriebssystem bzw. Browser) und Hoher Kontrast. Standard ist System; die Auswahl ist eine gerätelokale Einstellung und wird nicht synchronisiert.
- **Design-Tokens:** Gemeinsame semantische Tokens (Hintergrund, Fläche, Text, Akzent, Fokus, Erfolg/Warnung/Fehler, Deaktiviert) als CSS-Variablen für Desktop-UI und Extensions sowie als Compose-Farbrollen für Android; keine hartkodierten Farben in Komponenten.
- **Plattform-Mapping:** Desktop nutzt die System-Theme-Erkennung, Extensions `prefers-color-scheme` plus manuelle Auswahl, Android Material 3 (Dynamic Color optional, nur wenn Kontrastanforderungen erfüllt sind).
- **Barrierefreiheit:** Kontrast mindestens WCAG 2.2 AA (4,5:1 für Text, 3:1 für große Texte und UI-Elemente), sichtbare Fokusindikatoren in jedem Schema, Farbe nie als einziger Bedeutungsträger (Status zusätzlich mit Icon/Text), `prefers-reduced-motion` respektieren.
- **Umfang v1.0:** Vordefinierte Schemata, optional eine kontrastgeprüfte Akzentfarbe; keine freie Theme-Engine und keine vom Nutzer geladenen Themes.
- **Prüfung:** Automatisierte Kontrast-Checks und visuelle Snapshot-/Review-Tests pro Schema in den Client-Repositories.
- **Offene Detailfragen:** Token-Benennung, Umfang der Anpassbarkeit (z. B. eigene Akzentfarbe) und Abgrenzung von Dynamic Color unter Android; werden in einer Design-Spezifikation bzw. einem ADR festgehalten.

## 10. Roadmap

Die Reihenfolge ist wichtiger als ein Kalender. Jeder Meilenstein beginnt erst, wenn die Exit-Kriterien des vorherigen erfüllt sind. Kein Zieltermin.

### M0 – Planung, ADRs und Spikes

**Ziel:** Größte Risiken empirisch klären und den Scope für v1.0 einfrieren.

- Dokumentationsbasis (angelegt): [`README.md`](../README.md), [`ARCHITECTURE.md`](ARCHITECTURE.md), [`crypto-spec.md`](crypto-spec.md), [`sync-protocol.md`](sync-protocol.md), [`threat-model.md`](threat-model.md), [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`SECURITY.md`](../SECURITY.md), ADRs 0001–0005.
- Threat Model v1: Entwurf [`threat-model.md`](threat-model.md) reviewen, STRIDE-Analyse pro Vertrauensgrenze ergänzen.
- ADRs: Merge-Modell und Konflikt-UI, Paarungsverfahren, Schlüsselrotation/Widerruf, Relay-/Discovery-Strategie, Tauri-Paketierung (MSIX), Repository-Struktur, Backup-Verfahren, Farbschemata/Design-System. **Erledigt:** P2P-Transport ([ADR-0005](adr/0005-p2p-transport-iroh.md)).
- Spezifikationen: Crypto-Spec v1, Vault-Format v1, P2P-Sync-Protokoll v0, Plattformmatrix; Entwürfe reviewen und einfrieren. **Review-Fix:** MV-Register-Merge und Lifecycle-Regeln in [`sync-protocol.md`](sync-protocol.md) korrigiert und in [`crates/safeky-sync`](../crates/safeky-sync/src/lib.rs) mit Tests hinterlegt.
- Spikes (Status siehe [`spikes/README.md`](../spikes/README.md)):
  - **Durchgeführt (Smoke):** `iroh` vs. `libp2p`; lokale QUIC-Verbindung und iroh-`N0`-Relay-Pfad. Ergebnis: [`ADR-0005`](adr/0005-p2p-transport-iroh.md).
  - **Erledigt (Basis):** Tauri-Tray-App baut und startet unter Windows ([`spikes/tauri-tray`](../spikes/tauri-tray/README.md)); MSIX-Paketierung (winapp CLI / Bundle-Tool) und Passkey-Plugin-Adapter bleiben offen.
  - Chrome-`webAuthenticationProxy` mit einem lokalen Test-RP (Skelett vorhanden, Test offen).
  - Android `CredentialProviderService` mit einem Test-RP (in dieser Umgebung blockiert: kein Android SDK/Gerät).
  - Windows-Passkey-Plugin und macOS-Provider-Extension (macOS in dieser Umgebung blockiert).
  - Zwei Geräte synchronisieren im LAN und über das Internet via Hole Punching/Relay (M3).
  - KDBX- und 1PUX-Import mit echten Beispieldateien.
  - **Durchgeführt (Desktop x86_64):** Hybrid-KEM/Signaturen in Rust implementiert und vermessen ([`spikes/crypto-benchmark.md`](../spikes/crypto-benchmark.md)); `ml-kem`/`ml-dsa` sind laut Crate-Hinweis nicht unabhängig auditiert. WASM- und Android-Benchmarks stehen aus; ein externes Audit wird bewusst nicht beauftragt (Restrisiko dokumentiert).

**Exit:** Go/No-Go für alle Plattformen; Specs reviewed; größte Risiken geklärt; bekannte Lücken dokumentiert.

### M1 – Rust-Core, Krypto und Vault-Format

**Status:** M1-Kern und interner Format-Freeze abgeschlossen (ADR-0008, 19. Dezember 2026); offene Restpunkte (WASM-/Android-Benchmarks, Coverage-guided Fuzzing, Signatur-Overhead-Klärung, CLI-Platzhalter) sind Härtungs-/Folgearbeiten.

- **Umgesetzt:** Root-Workspace ([`Cargo.toml`](../Cargo.toml)); [`safeky-sync`](../crates/safeky-sync/src/lib.rs) (kausales MV-Register, 11 Tests); [`safeky-crypto`](../crates/safeky-crypto/src/lib.rs) als Entwurf (AEAD, Argon2id/HKDF, Hybrid-KEM, Hybrid-Signatur, 40 Tests inkl. externer KATs für FIPS 203/204, RFC 7748/8032, XChaCha20-Poly1305, Argon2id, HKDF-SHA-512 und Hybrid-Kombiner, Desktop-Benchmark); [`safeky-model`](../crates/safeky-model/src/lib.rs) (kanonisches CBOR, Item-/Ordner-Payloads v1, 19 Tests + Doc-Test, Golden Vectors für Item und Ordner, deterministische Parser-Robustheitstests); [`safeky-vault`](../crates/safeky-vault/src/lib.rs) (Single-File-Container, RootKey/VaultKey/Item-/AttachmentKeys, Recovery-Code, Sync-Schlüssel-Hooks, 10 Unit- + 7 Integrationstests inkl. Golden Vectors für Container/Records/AADs, Manifest-Tamper-Test und Mutationsrobustheit); [`safeky-otp`](../crates/safeky-otp/src/lib.rs) (RFC-6238-TOTP/RFC-4226-HOTP, 6 Tests); [`safeky-cli`](../crates/safeky-cli/src/main.rs) (interaktives Entwicklungs-CLI `safeky`: init, add-login, add-note, list, show, totp, delete, import, export, reset-passphrase). Details in [`vault-format.md`](vault-format.md). `clippy -D warnings` und `fmt --check` sauber.
- Vault-Format v1: Payload-Schema, CBOR-Profil, AAD-Konstruktion, Single-File-Container und verschlüsselte Attachment-Records (AttachmentKey-Wrap + Blob) umgesetzt und mit [ADR-0008](adr/0008-internal-format-freeze.md) intern eingefroren. Sync-Metadaten im Container und Device-Signaturen sind nicht Teil von v1 (neues Container-Format nötig).
- Lokaler verschlüsselter Store: Single-File-Container mit vollständiger Neuverschlüsselung bei jedem Speichern umgesetzt. **Offen:** inkrementeller SQLite-Record-Store, Item-Historie, Auto-Lock-Grundlagen, Schutz vor Abstürzen bei parallelen Instanzen.
- Testvektoren: Golden Vectors für Item-/Ordner-Payload, Vault-Metadaten, Item-/Attachment-Records, Vault-Container, AAD-Konstruktionen und Sync-ItemDoc vorhanden; NIST-ACVP-KATs für ML-KEM-768 (KeyGen/Encaps/Decaps) und ML-DSA-65 (KeyGen/SigGen) sowie RFC-/Referenzvektoren für X25519, Ed25519, XChaCha20-Poly1305, Argon2id, HKDF-SHA-512 und die Hybrid-Kombiner vorhanden; deterministische Mutations-/Truncation-Tests für Modell-, Container-, Sync-, Transport-Frame-, Pairing-Invite- und Importparser (inkl. Bitwarden/KDBX/1PUX) vorhanden. **Offen:** vollständiges Coverage-guided Fuzzing mit Fuzzer-Toolchain.
- Interne kryptografische und Parser-Tiefenprüfung in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md) durchgeführt (Hybrid-Kombiner vs. X-Wing/HPKE, Composite-Signatur-Bindung, ACVP-KATs, Low-Order-/Mischungs-/Parser-Negativtests, konstante Zeit für Schlüsselvergleich, zusätzliche Zeroize-Schritte). **Kein unabhängiges externes Audit** (bewusst nicht beauftragt, Restrisiko dokumentiert und akzeptiert). Klärung der Signatur-Overhead-Frage (Batch/Merkle-Root) offen; Passkey-/Card-/Identity-Volldarstellung in der CLI ist noch ein Entwicklungs-Platzhalter.

**Exit:** KATs und Property-Tests grün; interne Crypto-Tiefenprüfung bestanden (externes Audit bewusst nicht beauftragt, Restrisiko akzeptiert); Format für die Beta intern eingefroren. **Erreicht am 19. Dezember 2026 mit [ADR-0008](adr/0008-internal-format-freeze.md).**

### M2 – Desktop-Alpha (lokal, Tauri)

**Status:** begonnen – Desktop-App mit Onboarding, Vault-UI, Pairing/Sync-UI, Konfliktlöse-UI und Tray-Agent umgesetzt; die lokalen M2-Funktionslücken sind geschlossen. Offen bleiben nur plattform-/organisationsabhängige Nachweise (macOS/Linux-Smoke-Tests, Signierung/Notarisierung, formales Barrierefreiheits-Audit).

- **Umgesetzt (M2-Vorarbeit):** [`safeky-import`](../crates/safeky-import/src/lib.rs) (Bitwarden JSON unverschlüsselt und passwortgeschützt verschlüsselt, flexibles CSV für Chrome/Edge/Firefox/LastPass/1Password/Bitwarden/Apple/generisch, KeePass KDBX mit Passwort/Keyfile inkl. Gruppenhierarchie, Historie, Zeitstempeln und Anhängen, 1Password 1PUX inkl. Dokument-/Datei-Anhängen; ISO-8601-Parsing; extrahierte Anhangs-Blobs in `ImportResult.attachments`) und [`safeky-export`](../crates/safeky-export/src/lib.rs) (Bitwarden JSON, CSV); CLI `import`/`export`; Spezifikation in [`import-export.md`](import-export.md).
- **Umgesetzt (Format-Freeze M1, ADR-0008):** Golden Vectors für Item-/Ordner-Payload, Vault-Metadaten, Item-/Attachment-Records, Vault-Container, AAD-Konstruktionen und Sync-ItemDoc; deterministische Mutations-/Truncation-Robustheitstests für Modell-, Container-, Sync-, Transport-Frame-, Pairing-Invite- und Importparser; Backup-Restore-Drill als automatisierter Test und [`backup-drill.md`](backup-drill.md); interne Sicherheits-/Protokoll-Review in [`reviews/2026-12-19-internal-security-review.md`](reviews/2026-12-19-internal-security-review.md) (F-01–F-16 behoben, F-17 Info akzeptiert) und vertiefte interne Krypto-/Parser-Tiefenprüfung in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md); kein unabhängiges Audit (bewusst nicht beauftragt, Restrisiko akzeptiert).
- **Umgesetzt (Desktop-App, Alpha):** [`apps/desktop`](../apps/desktop/README.md) – Tauri-2-App mit statischer UI (strikte CSP, keine Plugins außer `core:default`, native Dateidialoge über `rfd` im Rust-Host); Onboarding (Vault erstellen oder per Einladung paaren), Sperren/Entsperren, Item-CRUD für Logins, sichere Notizen, Karten und Identitäten mit Suche, Passwort-Anzeigen/Kopieren und Generator, TOTP-Editor (otpauth-URI/Base32) mit Code-Anzeige/Kopieren, Passwort-Historie, Ordnerverwaltung mit Hierarchie/Umbenennen/Verschieben/Löschen und Filter; Backup & Restore (verschlüsseltes `.safeky`-Backup inkl. Anhängen, Wiederherstellen in leeren/bestehenden Vault, Backup-Merge mit Vorschau und optionalem „neuere Version übernehmen“, Restore auch vom Sperrbildschirm); Import (Bitwarden JSON unverschlüsselt/passwortgeschützt, CSV, 1Password 1PUX, KeePass KDBX mit Passwort/Keyfile) mit Vorschau/Warnungen/Dublettenhinweisen, Quellordner-Hierarchie unter dem Import-Ordner und verschlüsselter Übernahme extrahierter Anhänge; Klartext-Export (Bitwarden JSON, CSV) nur nach erneuter Passphrase-Bestätigung; Geräteverwaltung mit Widerruf/Rotation, QR-/SAS-Pairing, Peer-Verwaltung, manueller und automatischer Sync, Konflikt-UI, Epochenübernahme mit Recovery-Code, Auto-Lock nach Inaktivität, Clipboard-Auto-Clear (best effort, 30 s), Farbschemata Hell/Dunkel/System/Hoher Kontrast, Einstellungen und Tray-Agent (Fenster anzeigen, Jetzt synchronisieren, Sperren, Beenden; Schließen blendet in den Tray aus; Hintergrund-Sync-Intervall). Anhangs-GUI (Datei hinzufügen, verschlüsselt speichern/synchronisieren, herunterladen, entfernen; max. 16 MiB pro Datei, 64 MiB gesamt) und Passkey-GUI (hinzufügen/ansehen/entfernen; Private Key bleibt verborgen) sind umgesetzt. Ordner-Metadaten werden über den Sync-Kern (kausale Dokumente, SQLite-Persistenz, verschlüsselte Bundles) zwischen Geräten synchronisiert; Anhangs-Blobs werden signiert/verschlüsselt im Sync-Bundle übertragen. Debug-Ausgaben von Modell-/Detailtypen redigieren Geheimnisse; 6 Backend-Tests (Adresshinweise/QR/Hex; CRUD inkl. TOTP/Generator/Ordner/Historie, Lock/Unlock, Settings/Auto-Lock, Peers; Backup/Restore/Merge und Import/Export; Backup-Restore-Drill mit Ordnern/Passkey/Anhang/Recovery/Merge; M2-Lücken: Ordnerhierarchie, Karten/Identitäten, Passkeys, Anhänge, Import-Hierarchie; Pairing, bidirektionaler Sync mit Ordnern/Passkeys/Anhängen und Widerruf mit Epochenrotation über drei App-Instanzen).
- **Umgesetzt (Cross-Platform-Builds):** [`apps/desktop/BUILDING.md`](../apps/desktop/BUILDING.md), plattformspezifische Tauri-Configs (`tauri.windows.conf.json` NSIS, `tauri.macos.conf.json` Universal app/dmg mit Mindestversion 10.15, `tauri.linux.conf.json` deb/AppImage), Build-Skripte (`scripts/build-linux.sh`, `scripts/build-macos.sh`), macOS-Standardmenü, best-effort-Tray mit normalem Fenster-Schließen ohne AppIndicator, Unix-Dateiberechtigungen `0700`/`0600`, Linux-GTK3-Dateidialoge ohne Portal-Abhängigkeit und GitHub-Actions-Workflow [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) für Linux, macOS (Universal) und Windows inkl. Tests/Clippy/Artefakt-Upload.
- **Offen (extern/plattformabhängig):** plattformspezifische Smoke-Tests auf macOS/Linux (Tray, Dateidialoge, Gatekeeper/Notarisierung, Paketinstallation), Code-Signing/Notarisierung, formales Barrierefreiheits-Audit (automatisierte Kontrast-/Fokus- und statische Barrierefreiheits-Checks laufen in CI), vollständige Zip-Bomb-/Fuzzing-Härtung der Importer (deterministische Mutations-/Truncation-Tests vorhanden), Passkey-Provider-Integration (M6). Noch nicht ausgebaut: Ordner-Konfliktauflösung in der UI und Tombstones für gelöschte Anhangs-Blobs.

**Exit:** Nutzbare lokale Alpha auf allen drei Betriebssystemen; Backup-Restore-Drill erfolgreich; Farbschemata inklusive Hoher Kontrast und Kontrast-Checks bestanden; Security-Checkliste erfüllt. Lokale Kriterien sind umgesetzt; Exit hängt an den genannten externen Nachweisen.

### M3 – P2P-Sync, Paarung und Geräteverwaltung

**Status:** Kern, Transport, Geräteverwaltung, GUI-/Tray-Integration und CLI-Referenzfluss umgesetzt; Sync-/Pairing-Wire-Format v1 intern eingefroren (ADR-0008); interne Sicherheits-/Protokollprüfung und Tiefenprüfung abgeschlossen (kein externes Audit, Restrisiko akzeptiert); echte Cross-NAT-Feldtests und Live-Endpunkt-Neubindung bleiben offen. Details: ADR-0006, ADR-0007, [`sync-protocol.md`](sync-protocol.md), [`apps/desktop/README.md`](../apps/desktop/README.md).

- **Umgesetzt (Sync-Kern):** [`safeky-p2p`](../crates/safeky-p2p/src/lib.rs) – Geräteidentität, signierte, zeitlich begrenzte Pairing-Angebote mit Gerätename/Relay-Hinweisen, 8-stelliger SAS, hybrid verschlüsseltes und signiertes Pairing-Bundle mit RootKey/VaultKey/Epoche/Geräteliste, signierte monotone Geräteliste (`DeviceList`) als Trust Anchor, `EpochKeyGrant` mit hybridem KEM + Listenbindung, Widerruf mit Epochenrotation und atomarem Rollback, Item-Abbildung auf `safeky-model::Item` (feldweise Multi-Value-Register, Lifecycle-Konflikte, `updated_at`-Metadaten-Merge), Tombstone-Bereinigung, signierte/verschlüsselte Sync-Bundles inkl. kausaler Ordner-Dokumente und verschlüsselter Anhangs-Blobs, 3-Geräte-Offline-Edits/Löschungen/Konflikte, verschlüsselte SQLite-Persistenz (`save_sqlite`/`load_sqlite` mit Root-Key-Verifier, VaultKey/RootKey werden nie gespeichert). 19 Tests inkl. Golden Vector für ItemDoc und Mutationsrobustheit.
- **Umgesetzt (Transport):** [`safeky-p2p-iroh`](../crates/safeky-p2p-iroh/src/lib.rs) – `EndpointConfig` mit `presets::Minimal`, deaktiviertem oder explizit konfiguriertem Custom-Relay, mDNS-Lookup (`safeky-sync`, `iroh-mdns-address-lookup`), kein `N0`-Preset; Sync über ALPN `safeky-sync/1` inkl. Gerätelisten-Update, Stale-Epoch-Key-Grant/Snapshot; Pairing über ALPN `safeky-pair/1` (Invite-Datei/QR-Text, SAS-Bestätigung beidseitig, einmaliges Bundle); Relay-only-Test mit lokalem `iroh-relay` und ohne Klartext im Bundle; Discovery-Test per MemoryLookup; Parser-Robustheitstests für Transport-Frames und Pairing-Invites. 8 Tests.
- **Umgesetzt (Vault-Anbindung):** [`safeky-vault`](../crates/safeky-vault/src/lib.rs) – `sync_keys()`, `rotate_keys(...)` (RootKey/VaultKey/Epoche, Neu-Wrap von Passphrase und Recovery-Code), `from_paired(...)`/`from_paired_with_attachments(...)`, `replace_items(...)`, `replace_folders(...)`, verschlüsselte Attachment-Records (`put_attachment`/`attachment`/`remove_attachment`); [`safeky-cli`](../crates/safeky-cli/src/main.rs) – `sync-init`, `sync-invite`, `sync-join`, `sync-now`, `devices`, `revoke` (interaktiver Referenzfluss).
- **Umgesetzt (GUI & Tray):** [`apps/desktop`](../apps/desktop/README.md) – Tauri-2-Desktop-App mit QR-/SAS-Pairing-Dialog, Geräteliste mit Widerruf/Rotation, Peer-Verwaltung, Konflikt-UI, „Jetzt synchronisieren“, automatischem Hintergrund-Sync und Tray-Menü (Fenster anzeigen, Jetzt synchronisieren, Sperren, Beenden; Schließen blendet in den Tray aus). Langlebiger iroh-Endpunkt mit stabilem Transport-Schlüssel; Peer-Adresshinweise werden beim authentifizierten Sync gelernt; Epochenwechsel werden von der App mit Passphrase/Recovery-Code lokal nachgezogen (`complete_epoch_rotation`). Ordner-Metadaten und Anhangs-Blobs werden über den Sync-Kern übertragen. 5 Backend-Tests inkl. Drei-Geräte-Pairing, bidirektionalem Sync mit Ordnern/Passkeys/Anhängen und Widerruf mit Epochenrotation.
- **Offen:** echte Cross-NAT-/CGNAT-/IPv6-/Android-Feldtests; Delta-/Chunking-Optimierung; Live-Neubindung des Endpunkts bei Relay-Änderungen (bisher wirksam nach Neu-Entsperren); Auto-Lock/Benachrichtigungen im Tray. Intern geprüft: Commitment-Reveal vor SAS-Anzeige, authentisierte Sync-Antwort/Peer-Lernen, Rollback-Schutz (siehe [`reviews/2026-12-19-internal-security-review.md`](reviews/2026-12-19-internal-security-review.md)); externes Audit bewusst nicht beauftragt.

**Exit:** Kernkriterien erfüllt und getestet (drei Geräte synchronisieren Offline-Edits, Löschungen und Konflikte ohne Datenverlust; Widerruf/Rotation funktionieren; Relay-Test ohne Klartext; Pairing per SAS in GUI/CLI verständlich; Tray-Agent synchronisiert im Hintergrund). Für die Beta/GA fehlen echte Cross-NAT-Tests; die interne Prüfung ist abgeschlossen, das Restrisiko ohne externes Audit ist dokumentiert und akzeptiert.

### M4 – Browser-Extensions

**Status:** umgesetzt (intern abgeschlossen am 19. Dezember 2026; Exit-Kriterien lokal erfüllt). Umgesetzt: `crates/safeky-wasm` (WASM-Bindings um `safeky-vault`, strikte Origin-Prüfung, Autofill-/TOTP-Logik, Backup-Export/-Import, Passkey-Verwaltung sowie WebAuthn-ES256-Erstellung/-Assertion mit RP-/Origin-Bindung), `apps/extension` (gemeinsame Manifest-V3-Basis für Chrome/Firefox, Popup/Options-UI, verschlüsselter lokaler Vault in `chrome.storage.local`, On-Demand-Autofill über `activeTab`/`scripting`, Login-Speichern inkl. Formular-Submit-Erfassung mit flüchtigem Kandidaten im Hintergrunddienst, TOTP, Passkey-Verwaltung, opt-in Chrome-Passkey-Provider-Beta über `webAuthenticationProxy`, verschlüsseltes Backup/Restore, vier Farbschemata, Node-/WASM-Smoke- und Browser-E2E-Tests inkl. Passkey-Create/Get) sowie `crates/safeky-bridge` + Desktop-Broker (authentifizierte Native-Messaging-Brücke für Status/Sync-Anstoß/Lock, Named Pipe/Unix-Socket, kein TCP-Port, Host↔Broker-Integrationstest). Store-Review-Checkliste und Datenschutzerklärung liegen in [`apps/extension/store/STORE_REVIEW.md`](../apps/extension/store/STORE_REVIEW.md) und [`apps/extension/PRIVACY.md`](../apps/extension/PRIVACY.md). Details/Grenzen in [`apps/extension/README.md`](../apps/extension/README.md). **Extern/ausstehend:** Store-Konten/Einreichung/Review, Installer-Integration des Native Hosts, Firefox-Real-Browser-Smoke-Test, Ausbau der Desktop-Brücke zur Vault-/Passkey-Delegation sowie UV-Flag/Attestierung der Passkey-Beta.

- Chrome- und Firefox-Extension (Manifest V3), lokaler Vault über WASM-Core.
- Autofill und Speichern mit strikter Origin-/RP-Prüfung; TOTP-Autofill.
- Native-Messaging-Brücke zur Desktop-App für P2P-Sync und Passkey-Broker.
- Chrome: Passkey-Erstellung und -Nutzung als Beta über `webAuthenticationProxy`.
- Firefox: Passkeys speichern/verwalten, kein Provider für fremde Websites.
- Farbschemata Hell, Dunkel, System und Hoher Kontrast für Popup, Optionen und Autofill-UI; Theme folgt dem Browser bzw. der manuellen Auswahl.
- Verschlüsseltes Backup (`.safeky`-Export/-Import) und Restore auch ohne Desktop-App.

**Exit:** Autofill-Sicherheitstests bestanden; Store-Review-Anforderungen erfüllt; Chrome-Passkey-E2E-Tests grün; Firefox-Lücke dokumentiert und in der UI sichtbar; Farbschemata und Backup-Export/-Import getestet. **Lokal erfüllt am 19. Dezember 2026:** Origin-/Autofill-Tests, Chromium-/Edge-E2E inkl. `webAuthenticationProxy` Create/Get und Backup-Restore, Kontrast-/Barrierefreiheitsprüfungen, Store-Checkliste/Datenschutzerklärung; Store-Einreichung und Firefox-Smoke-Test bleiben externe Schritte.

### M5 – Android

**Status:** Android-Alpha (19. Dezember 2026, erweitert 20. Dezember 2026) – gemeinsame Rust-Core-Bindings für Kotlin über UniFFI in [`crates/safeky-ffi`](../crates/safeky-ffi/README.md) (6 Integrationstests inkl. `transport_flow` und `conflict_resolution_revocation_and_epoch_update`) und Compose-App in [`apps/android`](../apps/android/README.md) (lokaler Vault, Onboarding/Auto-Lock, Biometrie/Keystore, SAF-Backup/Import, Web-Autofill, P2P-Sync und Invite-/SAS-Pairing über iroh, Gerätewiderruf mit Schlüsselrotation, Übernahme neuer Epochen, Konfliktlöse-UI, manueller Bundle-Fallback). Debug-APK mit iroh-Nativlibs gebaut, Lint fehlerfrei, Emulator-Smoke-Test (Android 36 x86_64: Installation, Start, Vault-Anlage/Recovery, iroh-Endpunkt/Geräteliste, Invite-Erstellung) erfolgreich. Offen: echte Zwei-Geräte-/Cross-NAT-Feldtests, QR-Scanner, CredentialProviderService/Passkeys, Anhangs-/Karten-/Identitäts-UI, Ordner-Umbenennen/-Löschen.

- **Umgesetzt (Vorarbeit):** `crates/safeky-ffi` – UniFFI-0.33-Bindings (`VaultSession`, `SyncSession`, `IrohSession`/`PairingJoin`, Records/Enums/`FfiError`, `uniffi-bindgen`-Binary), Klartext-Export nur mit Bestätigungsflag, 16-/64-MiB-Anhangsgrenzen, Sync-Bundles/Tombstones/Konflikte, Pairing-Angebot/Commitment/SAS/`accept_joiner`, iroh-Endpunkt mit persistentem Transportschlüssel, optionalen Custom-Relays und mDNS, Invite-/SAS-Pairing beidseitig, Peer-Lernen, `sync_with_peer` und `qr_matrix`; Kotlin-Bindings erfolgreich generiert (JNA). Der hybride PQ-signierte Einladungstext überschreitet die QR-Kapazität (`InviteRecord.qr = None`); Einladungen werden als Text übertragen.
- **Umgesetzt (Android-App, Alpha):** `apps/android` – Kotlin/Jetpack Compose (minSdk 26, `INTERNET`/`ACCESS_NETWORK_STATE` nur für optionalen iroh-P2P-Sync, Android-Backup deaktiviert) mit Onboarding/Unlock/Recovery inkl. Pairing als neues Gerät, Vault-Liste/Suche/Ordnerfilter, Login-/Notiz-Editor inkl. TOTP, Detailansicht/Kopieren/Passwort-Historie, verschlüsseltem Backup/Restore und Importen (Bitwarden JSON/CSV/KDBX/1PUX) via SAF, Klartext-Export nach erneuter Passphrase, optionaler Biometrie (Android Keystore AES-GCM, `BIOMETRIC_STRONG`, per-use Auth), Hintergrund-Auto-Lock, vier Farbschemata, lokalem `AutofillService` (exakter WebDomain-Hostabgleich, nur entsperrt), P2P-Sync-/Pairing-UI (Einladung, SAS, Peers, optionale Relays) und manuellem Sync-Bundle-Fallback; Skripte für UniFFI-Kotlin-Bindings (`java_8_compatible` für API 26+) und cargo-ndk-Build; Debug-APK (ca. 71 MB) inkl. `libsafeky_ffi.so`, `libiroh.so` und `libiroh_relay.so` für arm64-v8a/armeabi-v7a/x86_64, `clean assembleDebug lintDebug` erfolgreich (Windows, 19. Dezember 2026), Emulator-Smoke-Test auf Android 36 x86_64 (Installation, Start, Vault/Recovery, Sync-Screen mit iroh-Endpunkt/Geräteliste, Invite-Erstellung) ohne Crash.
- **Umgesetzt (M5-Ausbau, 20. Dezember 2026):** High-Level-Gerätewiderruf mit Epochenrotation (`IrohSession::revoke_device`, Passphrase + Recovery-Code geprüft), Übernahme neuer Epochen nach Sync (`complete_epoch_rotation`) sowie Konfliktlöse-UI in Android für Item-/Ordner-Feldkonflikte und Lösch-/Bearbeiten-Konflikte (Kandidatenwerte, Auswahl, Wiederherstellen/Löschen, Übernahme in den Vault); FFI-Integrationstest `conflict_resolution_revocation_and_epoch_update`. Zusätzlich Android-UI: Ordnerverwaltung (Umbenennen, Verschieben, Löschen), Anhänge (Hinzufügen/Herunterladen/Entfernen über SAF), Karten-/Identitätsanzeige und -Editor, KDBX-Keyfile-Auswahl beim Import.
- **Offen (M5-Ausbau):** echte Zwei-Geräte-/Cross-NAT-Feldtests, CredentialProviderService/Passkey-Provider, QR-Scanner, Instrumentation-/Compose-UI-Tests und UI-/Autofill-/Biometrie-Geräte-Smoke-Tests.
- Kotlin-App mit Compose, Rust-Core per UniFFI.
- Lokaler Vault, Autofill-Service, Biometrie/Keystore, Import, verschlüsseltes Backup/Restore über den System-Dateiauswähler (Storage Access Framework), optional geplante Backups.
- Credential Manager für Passwörter und Passkeys (Android 14+, zuverlässig ab 15).
- P2P-Knoten über iroh, Invite-/SAS-Paarung (QR-Code aktuell wegen PQ-Größe nur als Text), Sync mit Desktop und weiteren Android-Geräten.
- Farbschemata Hell, Dunkel, System und Hoher Kontrast mit Material 3 / Compose-Farbrollen; Dynamic Color optional, wenn die Kontrastanforderungen erfüllt sind.

**Exit:** Closed Testing im Play Store; OEM-Testmatrix; Multi-Device-Sync und Passkey-Flows gegen echte Relying Parties funktionieren; Backup-Restore und Farbschemata (inkl. Hoher Kontrast) getestet.

### M6 – Native Passkey-Provider (Windows/macOS)

**Status:** umgesetzt (20. Dezember 2026, erweitert 21. Dezember 2026) – Windows-Provider/MSIX, macOS-Extension bauen in CI und Windows-Paket-Smoke-Test sind automatisiert; der interaktive Windows-Hello-/Browser-Durchlauf, Developer-ID-Signierung/Notarisierung und die macOS-Xcode-Einbettung mit Team-Provisioning bleiben plattformabhängig offen. Details: [ADR-0009](adr/0009-native-passkey-provider.md).

- **Umgesetzt (gemeinsamer Kern):** [`crates/safeky-passkey`](../crates/safeky-passkey/src/lib.rs) – ES256-Passkey-Erstellung (`fmt: none`, COSE EC2/P-256, AAGUID, UP/UV/BE/BS/AT-Flags, Backup-Flags), Assertion-Signatur mit Sign-Counter, strikte RP-ID-/Origin-Prüfung, CTAP2-CBOR-Parser/Encoder (relaxed Map-Reihenfolge, Ressourcenlimits, Mutations-/Truncation-Tests) und `authenticatorGetInfo`.
- **Umgesetzt (Broker & Vault):** `safeky-bridge`/Broker-Methoden `passkey_status`, `passkeys_list`, `passkey_create`, `passkey_get`; Desktop-Backend erstellt/aktualisiert Passkeys im entsperrten Vault (bestehender Login nach Origin/RP + Benutzername oder neues Login), prüft `user_verified = true`, Exclusion-Listen, Sign-Counter, Persistenz und P2P-Sync. Native-Messaging-Host erlaubt die Passkey-Methoden. Backend-Test `passkey_provider_create_get_and_broker_requirements`.
- **Umgesetzt (Windows):** [`apps/desktop/windows-provider`](../apps/desktop/windows-provider/src/main.rs) – COM-Server `IPluginAuthenticator`/`IClassFactory`, CTAP2-Request-Signaturprüfung (CNG), Windows-Hello-UV über `WebAuthNPluginPerformUserVerification` inkl. UV-Signaturprüfung, Broker-IPC (Named Pipe + Token), Lock-Status, Cancel, Credential-Metadaten-Sync (`WebAuthNPluginAuthenticatorAddCredentials`/`RemoveAllCredentials`), Plugin-Registrierung (inkl. Dev-Registry-Weg); [`AppxManifest.xml.template`](../apps/desktop/windows/AppxManifest.xml.template) mit COM-`ExeServer` und [`scripts/build-windows-msix.ps1`](../apps/desktop/scripts/build-windows-msix.ps1) für MSIX-Paketierung; Desktop-App startet Provider-Registrierung und Metadaten-Sync.
- **Umgesetzt (macOS-Quellen):** [`apps/desktop/macos/CredentialProvider`](../apps/desktop/macos/CredentialProvider/README.md) – Swift-Credential-Provider-Extension (`ProvidesPasskeys`), `BrokerClient` über Unix-Socket/Token im App-Group-Container, Create/Get-/Assertion-Konvertierung, `provideCredentialWithoutUserInteraction` mit `user_verified = false`; Broker spiegelt Token/Socket auf macOS in den App-Group-Container.
- **Umgesetzt (Windows/macOS-Build & Tests, 21. Dezember 2026):** `scripts/new-windows-dev-cert.ps1` (Dev-Signaturzertifikat, elevated LocalMachine-Trust), `scripts/test-windows-provider.ps1` (MSIX-Installation, Shell-Activation, `WebAuthNPluginGetAuthenticatorState`-Prüfung, Broker-Token/Provider-Log, optional `-OpenTestPage`/`-Uninstall`), `windows/test-rp.html` (lokale WebAuthn-Testseite). CI `windows-latest` signiert ein Test-MSIX mit temporärem Dev-Zertifikat, installiert/startet es im Smoke-Test und veröffentlicht ein unsigniertes MSIX-Artefakt. macOS CI installiert XcodeGen, baut die Extension via `macos/project.yml`/`xcodebuild` und bettet sie ad-hoc über `scripts/embed-macos-credential-provider.sh` in `Safeky.app` ein; `scripts/build-macos-credential-provider.sh` und `scripts/build-windows-msix.ps1` sind dokumentiert. Provider-Fehler werden ohne Geheimnisse in `%APPDATA%/org.safeky.desktop/passkey-provider.log` protokolliert.
- **Offen (plattformabhängig):** Interaktive OS-/Browser-Testmatrix auf echter Windows-11-Client-Desktop-Sitzung (Windows Hello Erstellen/Anmelden mit `test-rp.html`, Abbrechen/Falsch-RP/gesperrter Vault) – Hosted-CI prüft Paketierung/Manifest, kann den Hello-Dialog nicht bedienen; macOS 14+ mit Team-Provisioning/Developer-ID-Signierung/Notarisierung und echten Relying Parties; MSIX-Produktionszertifikat (CA/Store) und Verteilung; nur ES256/`fmt: none`/keine Extensions.
- Windows-11-Plugin (MSIX, COM, Windows Hello) und macOS-Provider-Extension (Swift).
- Authentifizierter lokaler Broker zwischen Provider und Vault-Core.
- Linux bleibt bei der Chromium-Extension; Firefox bleibt bei „speichern/verwalten“.

**Exit:** OS-Testmatrix; Passkey-Erstellung und Login über Systemdialoge funktionieren; keine offenen High-Findings.

### M7 – Hardening, interne Sicherheitsprüfung und v1.0

- Interne/KI-gestützte Sicherheitsprüfungen: Krypto/Protokoll, Desktop/Android/Extensions, P2P-Sync und Importeure (kein externes Audit beauftragt; Restrisiko dokumentiert und akzeptiert).
- Findings beheben; Fuzzing (inkl. Coverage-guided, falls Toolchain verfügbar) und Chaos-Tests erweitern.
- Reproduzierbare Builds, SBOM, Abhängigkeitsprüfung, Code-Signing/Notarization, Store-Listings.
- Dokumentation: Nutzerhandbuch, Backup/Recovery, Plattformgrenzen, Datenschutz, Security-Policy, Contribution Guide sowie Darstellung/Barrierefreiheit (Farbschemata, Kontrast).
- Barrierefreiheits-Review: Kontrast, Fokus und Statusfarben über alle Farbschemata auf allen Clients.
- Release Candidate, finaler Recovery- und Backup-Restore-Drill, Incident-Response-Plan.

**Exit:** Keine offenen Critical/High-Findings; interne Sicherheitsprüfung bestanden (Restrisiko ohne externes Audit dokumentiert und akzeptiert); Barrierefreiheits-Review bestanden; signierte Builds für alle Kanäle; v1.0 veröffentlicht.

**Abhängigkeiten:** M1 → M2 → M3; M2 → M4; M3 → M4 (Sync-Brücke) und M5; M6 kann nach M3/M4 parallel zu M5 laufen; M7 erst wenn alle Plattformen ihren Exit erreicht haben.

## 11. Definition of Done für v1.0

- **Funktional:** Windows/macOS/Linux-Desktop, Android, Chrome- und Firefox-Extension; Passwörter, TOTP und Passkeys gemäß Plattformmatrix; P2P-Sync zwischen Desktop- und Android-Knoten; Extensions über Desktop-Broker; Import P0 und Export; verschlüsselte Backups (manuell und optional geplant) mit getestetem Restore; Farbschemata Hell, Dunkel, System und Hoher Kontrast auf Desktop, Extensions und Android.
- **Sicherheit:** Hybride PQ-Kryptografie mit versionierten Formaten; interne/KI-gestützte Sicherheitsprüfung (kein externes Audit, Restrisiko dokumentiert und akzeptiert); keine Klartext-Lecks in Logs, Crash-Reports oder Telemetrie; Gerätewiderruf und Schlüsselrotation getestet; Recovery und Backup-Restore getestet.
- **Open Source:** Öffentliches Repository mit Lizenz, ADRs, Threat Model, Crypto-Spec, Sync-Protokoll, Security-Policy und Contribution Guide; reproduzierbare Builds und SBOM.
- **Qualität:** Barrierefreiheit (inkl. WCAG 2.2 AA in allen Farbschemata), Internationalisierung (Deutsch/Englisch als Start), Offline-Zuverlässigkeit, nachvollziehbare Fehlermeldungen ohne Secrets, Plattform-Testmatrix.
- **Grenzen sichtbar:** Firefox-Passkey-Provider-Lücke, Linux-Passkey-Situation, „Geräte müssen erreichbar sein“, Backup-Pflicht, kein Cloud-Backup und fehlende Wiederherstellung ohne Recovery-Code sind in UI und Doku klar benannt.

## 12. Nach v1.0

- Optionaler verschlüsselter Briefkasten für asynchrones Sync.
- iOS-App.
- Weitere Importeure und Exportformate.
- Firefox-Passkey-Provider, sobald Mozilla eine API liefert.
- Linux-Passkey-Provider, falls eine OS-API entsteht.
- PQ-Passkeys, sobald WebAuthn und Relying Parties sie unterstützen.
- Hardware-Key-/PRF-basierter Unlock und SSH-Agent/CLI-Komfortfunktionen.
- Niemals in der persönlichen Linie: Teilen, Teams, Enterprise-SSO.

## 13. Offene Entscheidungen (ADRs)

Bereits entschieden und in [`adr/`](adr/README.md) dokumentiert:

- **ADR-0001:** P2P-Synchronisation ohne zentralen Server
- **ADR-0002:** Tauri 2 als Desktop-Framework
- **ADR-0003:** Persönlicher Vault für einen Eigentümer
- **ADR-0004:** Lizenz GPL-3.0-or-later
- **ADR-0005:** P2P-Transport mit iroh (Produktions-Preset ohne n0-Abhängigkeit)
- **ADR-0006:** Pairing, Geräteliste, Widerruf und Epochenregeln
- **ADR-0007:** Relay- und Discovery-Strategie ohne n0-Abhängigkeit
- **ADR-0008:** Interner Format-Freeze für Safeky v1 (Vault-, Krypto- und Sync-Formate)

Noch offen:

1. **Merge-Modell und Konflikt-UI:** Merge-Logik und feldweise Item-Abbildung sind implementiert und getestet; die Konflikt-UI (Desktop/Android/Extensions) fehlt noch.
2. **Paarungsprotokoll:** In ADR-0006/v0.2 konkretisiert und implementiert; offen sind Commitment-Reveal vor der SAS-Anzeige, formale QR-Code-Struktur und UI-Texte.
3. **Relay-/Discovery-Strategie:** In ADR-0007 entschieden und implementiert (Custom-Relay, LAN-mDNS, kein Standard-Relay, kein n0-Preset); Selfhosting-Dokumentation und echte Cross-NAT-Feldtests offen.
4. **Briefkasten:** Nur als Post-1.0-Option bestätigen oder später streichen.
5. **Tauri-Paketierung:** MSIX-fähiger Build für Windows-Passkey-Provider; macOS-App-Extension mit Tauri bündeln.
6. **Extension ohne Desktop-App:** Bestätigen, dass die Extension dann lokal bleibt und nicht per P2P synchronisiert; Backup/Restore erfolgt in diesem Fall direkt über `.safeky`-Dateien.
7. **Audit-Partner und Budget:** Entfällt (Entscheidung vom 19. Dezember 2026): Kein externes Audit; die Prüfung erfolgt intern/KI-gestützt, die verbleibenden Risiken werden bewusst akzeptiert und in [`reviews/2026-12-19-internal-deep-review.md`](reviews/2026-12-19-internal-deep-review.md) dokumentiert.
8. **Backup-Verfahren:** Separate Backup-Passphrase oder Vault-Passphrase, Zeitplan- und Retention-Defaults, atomares Schreiben/Integritätsprüfung, automatische Backups unter Desktop und Android sowie Merge-Restore; als Backup-Spezifikation und ADR festhalten.
9. **Farbschemata und Design-System:** Token-Benennung, Umfang der Anpassbarkeit (vordefinierte Schemata, optionale Akzentfarbe), Dynamic Color unter Android und Verbindlichkeit der Kontrast-Checks; als Design-Spezifikation bzw. ADR festhalten.
